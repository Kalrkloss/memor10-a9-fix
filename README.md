# Datalogic Memor 10 (MT6763) — boot fix for a dead/missing fuel gauge

Kernel patch + boot image + notes for running a **Datalogic Memor 10** (`dl35eu`,
MediaTek MT6763, Android 9 build `2.06.08.20201105`, kernel 4.4.146) **without the
original battery pack / bq27542 fuel gauge** (e.g. on a plain cell), and for
cross-flashing the Android 10 / AVB20 units back to the Android 9 firmware set.

Status: verified on four units (all four now boot Android on battery alone with
just a ~3.7–4.0 V cell — no gauge pack, no NTC resistor).

---

## The problem

The bq27542 fuel gauge sits inside the removable battery pack (i2c-2 @ 0x55).
Without a healthy pack the gauge disappears from the bus, so the kernel's
battery supply attributes fail to read (EIO). In particular
`/sys/class/power_supply/battery/capacity` returns nothing, the framework sees
**0 %**, and the unit powers off right after the boot logo:

* with USB attached: Android's `BatteryService` sees level 0 / not charging and
  shuts the system down,
* cold boot on battery alone: the kernel's own battery/low-battery shutdown
  path powers off ~30–40 s into the boot.

(`init`-level workarounds like calling `dumpsys battery set level 100` from an
`init.rc` service only work while USB is plugged; they lose the race on a
battery-only boot.)

## The fix

One function in the kernel: `battery_get_property()` — the `CAPACITY`
(`POWER_SUPPLY_PROP_CAPACITY`, enum/attr index 42) case is replaced so it always
stores **100** and returns 0:

```
VA 0xffffff800895dd2c   (kernel base 0xffffff8008080000, image offset 0x8ddd2c)
original:  81 a2 01 91  80 05 80 52  b0 bd ee 97  89 6a 40 b9  e8 03 00 2a  92 00 00 14
patched:   89 0c 80 52  69 02 00 b9  e0 03 1f 2a  a3 00 00 14  1f 20 03 d5  1f 20 03 d5
           mov w9,#0x64 ; str w9,[x19] ; mov w0,wzr ; b 0xffffff800895dfc4 ; nop ; nop
```

The resulting boot image is **`boot_kpat2.bin`** in this repo
(sha256 `2bf18614b04d0efdab0806174616d3703dd5c8ea01073df41037d22c5cbe0430`,
32 MB; stock A9 ramdisk, no other changes).

### boot.img layout trap (important!)

The "kernel" region of this boot image is **gzip(ARM64 Image) + a raw DTB
appended inside `kernel_size`**:

```
kernel_size = len(gzip stream) + len(dtb)      (e.g. 9,236,215 = 9,130,734 + 105,481)
```

If you decompress the Image, patch it and re-gzip only the Image (dropping the
DTB), LK loads a kernel with no device tree and the unit silently boot-loops —
this looks exactly like a signature/verification rejection. Keep the DTB
(`zlib.decompressobj(...).unused_data`, starts `d0 0d fe ed`).

`tools/kernel_patch_build.py <orig_boot.bin> <out_boot.bin>` does the whole
procedure (decode gzip, verify the patch site, patch, re-gzip, re-append DTB,
rebuild header/ramdisk/signature tail). It needs an unpatched A9 `boot.img`
from any Memor 10 dump.

### Flashing

Prerequisites: an unlocked device (`seccfg` `lock_state = 3`; unlock with
mtkclient `da seccfg unlock` through a BROM window) — or do it via mtkclient
directly.

```
# from fastboot (adb reboot bootloader):
fastboot flash boot boot_kpat2.bin
fastboot reboot

# or with mtkclient (BROM/EDL, no fastboot needed):
python mtk.py w boot boot_kpat2.bin
```

A battery **cell must be connected** (see below). After flashing, verify:

```
adb shell cat /sys/class/power_supply/battery/capacity   # -> 100 (boot_kpat2) or voltage-based (boot_ocv)
adb shell dumpsys battery                                 # level follows, no "UPDATES STOPPED"
```

### Optional: real battery percentage from PMIC voltage (`boot_ocv.bin`)

`boot_kpat2.bin` reports a constant 100 %. If you want an actual (estimated)
percentage without the gauge, `boot_ocv.bin` replaces that constant with a
PMIC-voltage → OCV-table lookup:

* the capacity branch (same site, 0xffffff800895dd2c) now does
  `bl helper ; str w0,[x19] ; mov w0,wzr ; b epilogue`,
* `helper` lives in 284 bytes of zero padding inside `.text` at
  `0xffffff8008cf8440` (after `__lock_text_end`) and calls
  `pmic_get_battery_voltage()` → `mt6356_get_auxadc_value()` (PMIC VBAT, mV —
  the same source LK uses), then maps mV → %:

  | VBAT (mV) | <3450 | 3500 | 3550 | 3600 | 3650 | 3700 | 3750 | 3800 | 3850 | 3900 | 3950 | 4000 | 4050 | 4100 | 4150 | ≥4150 |
  |---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
  | % | 0 | 5 | 10 | 17 | 25 | 33 | 40 | 47 | 55 | 63 | 71 | 78 | 85 | 90 | 95 | 100 |

  (ADC read failure / <2500 mV → 50 % fallback, so a failed read can never
  report 0 and trigger a shutdown.)

Verified on hardware: `capacity` 71 % at ~3.93 V under load (4.14 V at rest),
`dumpsys battery` level follows (a few % of cache lag). This is an estimate
only — load sag and the flat Li-ion plateau make it ±10–20 %, and note there is
still **no** voltage attribute in sysfs with `boot_kpat2.bin` (`batt_vol` is
gauge-backed, EIO) — the calc is done in the kernel. Rebuild with
`tools/build_ocv.py`.

This does **not** enable charging: the charger stack checks the gauge SHA-1
`doAuth` result (`fg_27542_driver_probe doAuth Auth failed` /
`[BATTERY] bat_auth fail`), a separate gate.

### Battery voltage in Android + status bar (`boot_volt.bin` + VoltBar app)

`boot_volt.bin` (built on top of `boot_ocv.bin`) additionally makes the
`batt_vol` property (jump-table idx 68; originally bq27542 command 8 → EIO)
return `pmic_get_battery_voltage() * 1000` µV from a second helper in the same
`.text` cave. After flashing:

```
adb shell cat /sys/class/power_supply/battery/batt_vol   # -> 3913000 (µV)
adb shell dumpsys battery | grep voltage                  # -> voltage: 3936
```

so `BatteryManager.EXTRA_VOLTAGE` / `ACTION_BATTERY_CHANGED` give apps the real
voltage (the health HAL is
`/vendor/bin/hw/android.hardware.health@2.0-service.override`, which reads
`/sys/class/power_supply/battery/{capacity,voltage_now,batt_vol,batt_temp}`).

`voltbar/` is a tiny (~12 KB) overlay app that shows the voltage in the status
bar (just left of the WiFi/battery icons), e.g. `3.95V 71%`:

* foreground service + `TextView` via `WindowManager` `TYPE_APPLICATION_OVERLAY`
  (`FLAG_NOT_FOCUSABLE|NOT_TOUCHABLE|LAYOUT_IN_SCREEN|LAYOUT_NO_LIMITS`,
  `gravity TOP|END`, `x=200 y=14` on this 720p panel),
* listens to `ACTION_BATTERY_CHANGED` (`voltage` extra), `BOOT_COMPLETED`
  receiver starts it with `startForegroundService`,
* install/grant:
  ```
  adb install -r voltbar/voltbar.apk
  adb shell appops set org.kalrkloss.voltbar SYSTEM_ALERT_WINDOW allow
  adb shell am start -n org.kalrkloss.voltbar/.MainActivity
  ```
  (after that it starts by itself on every boot; the enabled overlay permission
  persists).

### What still needs a battery

`VBUS`-only boot (no cell connected) is impossible by design: the preloader
(`battery doesn't exist` / `Wait for battery inserted...` / `[PMIC]disable usbdl
wo battery`) and LK (`[BATTERY] No battry plug-in. Power Off.`,
`battery voltage(%dmV) <= CLV`) both gate on battery presence. With **any cell
(~3.7–4.0 V) connected** it boots fine — the NTC/resistor is not needed.

Notes / caveats:

* battery level: constant 100 % with `boot_kpat2.bin`; with `boot_ocv.bin` it is
  a voltage-based estimate (rough). Charging stays blocked by the gauge auth
  path.
* the unit shows the unlocked-bootloader warning at boot.
* you do this at your own risk — keep full dumps before flashing.

## Cross-flashing Android 10 / AVB20 units down to the Android 9 set

Newer Memor 10 units ship Android 10 (`3.01.05.20220217`, AVB20 `vbmeta`).
They have a different LK/tee/boot and (locked) a different preloader. They can
be brought to the same A9 state (this is what was done to the later units):

1. Get a BROM window via mtkclient (`mtk.py printgpt` retry loop works; a unit
   parks in a stale `0e8d:0003` between sessions — power-cycle it).
2. Dump everything before touching the unit:
   `mtk.py multi "r preloader preloader_boot1.bin --parttype boot1;rl --skip userdata parts"`
3. `mtk.py da seccfg unlock`
4. Write the 16-partition A9 payload set from an A9 donor unit
   (`boot.bin` = `boot_kpat2.bin`, `lk`, `lk2`, `tee1`, `tee2`, `gz1`, `gz2`,
   `md1img`, `md1dsp`, `spmfw`, `sspm_1`, `sspm_2`, `odmdtbo`, `recovery`,
   `system`, `vendor`):
   `mtk.py multi "wl <payload dir>;e userdata;e cache;e metadata"`
   (The payload is ~4.5 GB because of `system`/`vendor`, so it is not in this
   repo — extract those partitions from a dump of an A9 unit.)
5. **Write the A9 preloader to `boot1`** — the preloader is not a GPT partition;
   without this the unit keeps its old preloader paired with the new LK and
   never boots:
   `mtk.py w preloader <A9 preloader_boot1.bin> --parttype boot1`
6. Power-cycle. First boot may stop at the charging-mode USB ID `0e8d:20ff`
   — press Power briefly. The "device unlocked" warning then Android 9 setup.

`docs/technical-notes.md` has the detailed reverse-engineering notes (how the
boot chain, seccfg, LK battery strings and the kernel capacity path were
analysed, plus the mtkclient/BROM quirks).

## Repo contents

```
README.md                  this file
LICENSE                    MIT
boot_kpat2.bin             patched A9 boot image (kernel capacity -> 100)
boot_ocv.bin               variant: capacity from PMIC VBAT via OCV table
boot_volt.bin              variant: boot_ocv + batt_vol (real voltage, uV) for Android
tools/kernel_patch_build.py  rebuild boot_kpat2.bin from an unpatched A9 boot.img
tools/build_ocv.py         rebuild boot_ocv.bin (helper in .text cave; keystone)
tools/build_volt.py        rebuild boot_volt.bin (adds batt_vol handler patch)
voltbar/                   overlay app showing voltage in the status bar (src + build.sh + apk)
tools/batinfo.py           print Android boot.img header/layout
tools/kdis.py              annotate AArch64 kernel disassembly (capstone)
tools/lk_string_xrefs.py   find string xrefs in raw LK (Thumb-2)
tools/fdt_dump.py          inspect DTB
docs/technical-notes.md    full technical/RE notes
```

## License

MIT — see [LICENSE](LICENSE).
