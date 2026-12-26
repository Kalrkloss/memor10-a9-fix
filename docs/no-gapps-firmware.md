# De-Googled (no-GApps) AOSP-style system image — Memor 10, Android 9 (SDK 28)

Notes on what was changed in `/system` to turn the Datalogic Android 9 firmware
(`2.06.08.20201105`) into a Google-free, near-AOSP system image that still boots,
survives a factory reset and comes up with working adb + Developer options.
Everything was verified on hardware; the final image is `system_ng20.bin`
(3 GB, flashed with `mtk.py w system`).

The system image is ext4 + dm-verity, so **every** edit must be followed by a
fresh hash tree + signature (own key, `veritysetup format` + the `/verity_key`
in the boot ramdisk) — otherwise the unit lands on the recovery screen. This
file only covers the content changes; the verity/signing mechanics are in the
project notes referenced from the README.

## 1. Removing Google apps without crashing the framework

Deleting the Google packages from `/system` breaks PackageManagerService (PMS)
unless four pieces stay:

* **an installer** — without it system_server dies with
  `FATAL EXCEPTION IN SYSTEM PROCESS: ... java.lang.RuntimeException:
  There must be exactly one installer; found []` (PMS `getRequiredInstallerLPr`);
* **android.ext.services** — next PMS boot check:
  `Missing required shared library: android.ext.services`;
* **android.ext.shared** — then the same for `android.ext.shared`;
* **FusedLocationProvider** — the location provider check ends in `BOOT FAILURE`
  without it.

So the minimal de-Googled set keeps the Google-namespace builds of those four:
`GooglePackageInstaller`, `GoogleExtServices`, `GoogleExtShared`,
`FusedLocationProvider` (all other ~36 Google apps removed).
The next step swapped them for the AOSP equivalents from the AOSP 9 emulator
image: `com.android.packageinstaller`, `android.ext.services`,
`android.ext.shared` (package names/types changed with them; the permissions
whitelist `/system/etc/permissions/privapp-permissions-google.xml` must cover
the kept packages). FusedLocation stays.

There is no Play Services / GMS afterwards; Play-free apps installing via
`adb install` still work (`adb install -r F-Droid.apk` verified).

## 2. WebView

The AOSP WebView (`com.android.webview` 66.0.3359.158) APK is **dex-stripped**:
its classes live only in the odex/vdex of the build it came with
(emulator `boot.art` image checksum 0x1304e225 — the device ART rejects the
emulator odex silently: `No original dex files found for dex location
/system/app/webview/webview.apk`).

What worked:

1. `vdexextractor` (`anestisb/vdexextractor`, `./make.sh`, drop `-Werror` from
   `src/Makefile`) on the webview `.vdex` → `wv_classes.cdex` (CompactDex);
2. push the cdex to the device and run the AOSP `compact_dex_converter` for
   arm64 (`./cdc wv_classes.cdex` → `wv_classes.cdex.new`, dex 039) → pull;
3. put that as `classes.dex` into the AOSP `webview.apk` and delete
   `/system/app/webview/oat/` (the stale emulator odex wins otherwise);
4. patch the compiled `res/xml/config_webview_packages.xml` inside
   `/system/framework/framework-res.apk`: add the `com.android.webview` provider
   (`availableByDefault=true`, no signature requirement). Without this
   WebViewUpdateService reports "Current WebView package is null".

Check: `adb shell dumpsys webviewupdate` → `Current WebView package =
com.android.webview 66.0.3359.158`; the AOSP settings license screen
(`am start -a android.settings.LICENSE`) renders.

## 3. Provisioning after a factory reset (no SetupWizard, no Google)

After a factory reset `device_provisioned=0`, and AOSP's
`BuildNumberPreferenceController` refuses the Build-number tap while
not provisioned ("nothing happens" → no Developer options). Two AOSP
emulator packages fix the whole post-reset flow (their "already run" state
lives in `/data`, so a reset re-enables them automatically):

* `/system/priv-app/Provision/Provision.apk` (com.android.provision):
  `DefaultActivity` sets `Settings.Global DEVICE_PROVISIONED=1` and
  `Secure.USER_SETUP_COMPLETE=1`, then disables itself.
  (Its `WRITE_SECURE_SETTINGS` is already in
  `privapp-permissions-platform.xml`.) Tap Build number 7× afterwards and
  Developer options opens.
* `/system/priv-app/SdkSetup/SdkSetup.apk`: sets `adb_enabled=1`.
  Without `adb_enabled=1` even a pre-authorised key does not authorise.

**adb without the Allow dialog**: put the host's adb public key as `/adb_keys`
(0644) in the boot ramdisk — `adbd_auth_verify()` checks `/adb_keys` before
`/data/misc/adb/adb_keys` and the dialog. Combined with `adb_enabled=1` from
SdkSetup, `adb devices` shows `device` with no prompt (survives factory reset,
the ramdisk lives in `/boot`).

Keep `ro.debuggable` at its stock `0`: setting `1` exposes the "persist logging"
preference in Developer options, whose `SystemProperties.set("persist.logd.
logpersistd.buffer", …)` is SELinux-denied → `RuntimeException` → Settings
crashes to home (and `adb root` still does not work on a user build).

## 4. Removed non-Google vendor/kiosk apps

Removed from the image together with their `<privapp-permissions>` blocks
(in `/system/etc/permissions/privapp-permissions-mediatek.xml` and
`privapp-permissions-datalogic.xml`):

* `SureFox` (`com.gears42.surefox`) and `SureLock` (`com.gears42.surelock`) —
  42Gears kiosk browser / kiosk launcher, `/system/priv-app/SureFox`,
  `/system/priv-app/SureLock`;
* `DXU` (`com.datalogic.dxu`, "DXU Agent") — Datalogic DXU Desktop agent
  (config push, VNC, firmware update, MDM intents), `/system/app/DXU`;
* `Scan2Deploy` (`com.datalogic.scan2deploy`) — barcode-driven staging agent,
  `/system/app/Scan2Deploy`;
* plus `oat/` dirs whenever an APK was touched.

## 5. Home-screen search bar removed (SearchLauncher)

The default launcher is the Datalogic **SearchLauncher**
(`com.android.launcher3`, `/system/priv-app/SearchLauncher/SearchLauncher.apk`,
versionName "9"). Its home-screen search widget (QSB) is not a launcher item in
the database: `Workspace.bindAndInitFirstWorkspaceScreen(qsb)` — called with
null from `Launcher` — inflates `res/layout/search_container_workspace`
(QSBContainerView, id `search_container_workspace`) and adds it at cell (0,0),
spanning the page width.

Patch: in `Workspace.smali`, insert `return-void` right after the
`insertNewWorkspaceScreen(...)` result (`.line 489`, inside
`bindAndInitFirstWorkspaceScreen`) — the page is created, the QSB inflate+add
never runs. Rebuild the APK (baksmali 2.5.2 → smali 2.5.2 → repack without
META-INF → apksigner), delete
`/system/priv-app/SearchLauncher/oat/`, put the APK in the image, re-sign
verity. Verified: launcher home shows only wallpaper, the Datalogic folder and
the 3 dock icons.

## 6. Battery Manager app (com.datalogic.battery) patch

The app is patched (`BatteryManagerLifeTimePolling.getManufacturerData()` →
constant `ManufacturerData`) because `DLBatteryManager.getManufacturerInfo()`
hangs the `battery_manager` service in system_server. This is the same
rebuild/re-sign/remove-oat workflow as above; see README
"Remaining dead battery attributes + the Battery Manager app" and
`docs/technical-notes.md` §6d–6e.

## 7. Tooling summary (all without root)

* image edits: `debugfs -w -f <cmds> system.img` (`rm`, `rmdir`, `write`,
  `sif … mode 0100644`, `ea_set … security.selinux u:object_r:system_file:s0`);
* APK decompile: baksmali 2.5.2 (+ util, dexlib2, guava-27.1-android,
  jcommander); assemble: smali 2.5.2 (+ antlr-runtime 3.5.2);
* repack: plain python zipfile (drop `META-INF/` and old `classes.dex`,
  add the new classes.dex); sign: `apksigner.jar` from build-tools
  r29.0.3 (`java -jar lib/apksigner.jar sign --key k.pk8 --cert c.pem`,
  openssl makes the key: `genrsa` → `req -x509` → `pkcs8 -topk8 -nocrypt`);
* verity re-sign after each image edit (cryptsetup `veritysetup format` tree +
  RSA signature, `/verity_key` in the boot ramdisk);
* flash: `mtk.py w system system_ng20.bin` (BROM, ~5 min at ~10.9 MB/s).
  After the write the unit often comes up as `0e8d:20ff` (charging kernel) —
  a brief Power press boots Android. After every boot the keyguard is showing;
  dismiss it (`input keyevent 82; wm dismiss-keyguard; input swipe …`) before
  testing that an activity got focus.
