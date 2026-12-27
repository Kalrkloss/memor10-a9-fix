#!/usr/bin/env python3
"""Build boot_fgp3.bin from boot_batt2.bin: battery-less charging fix.

Three in-place kernel patches (kernel base 0xffffff8008080000, Image offset 0):

1. fg_27542_get_lifetime entry (0xffffff800850dff0) -> `mov w0,#-5; ret`.
   Without the bq27542 the i2c retry loop (msleep(5)+retry) never returns and
   blocks charger_thread, so charger_check_status never runs.

2. battery_legal show (0xffffff800896369c): `ldr w8,[x8,#0x8a4]` -> `mov w8,#1`.

3. All 9 reads of the auth global 0xffffff8009e348a4 (`ldr wN,[xN,#0x8a4]`,
   imm12 0x229) -> `mov wN,#1`.  This bypasses Datalogic's
   "DLCP battery authority fail, mt6370_enable_charging :0" gate (the driver
   otherwise picks the disable path: CHG_EN=0).
   sites: 0x858c564, 0x858c66c, 0x858c788, 0x858e8a8, 0x89789dc,
          0x8ba4768, 0x8ba47c4, 0x8ba49f8, 0x8ba4a54

Result: DLCP authority passes, CHG_EN=1, DLCP PID runs.  A CHG_STATUS=fault
that remains is the MT6370 TS/floating-NTC condition — fit a 10 k resistor
from the battery connector NTC pin to GND (see docs/technical-notes.md §8).

Usage: ./build_chargefix.py     (reads ./boot_batt2.bin, writes ./boot_fgp3.bin)
Requires: keystone-engine (same venv as the other tools).
"""
import struct, zlib, gzip, hashlib
from keystone import Ks, KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN

BASE = 0xffffff8008080000
SRC = 'boot_batt2.bin'
DST = 'boot_fgp3.bin'

ks = Ks(KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN)

orig = open(SRC, 'rb').read()
PAGE = 2048
ksize, = struct.unpack_from('<I', orig, 8)
rsize, = struct.unpack_from('<I', orig, 16)
rstart = PAGE + ((ksize + PAGE - 1) // PAGE) * PAGE
d = zlib.decompressobj(16 + zlib.MAX_WBITS)
kb = bytearray(d.decompress(orig[PAGE:PAGE + ksize]))
dtb = d.unused_data


def patch(va, expect, asm):
    off = va - BASE
    cur, = struct.unpack_from('<I', kb, off)
    if cur != expect:
        raise SystemExit('unexpected insn at %x: %x (want %x)' % (va, cur, expect))
    enc, _ = ks.asm(asm, addr=va)
    kb[off:off + len(enc)] = bytes(enc)


# 1. fg_27542_get_lifetime -> return -EIO immediately
cur, = struct.unpack_from('<I', kb, 0xffffff800850dff0 - BASE)
assert cur == 0xd101c3ff, hex(cur)   # sub sp, sp, #0x70
enc, _ = ks.asm('mov w0, #-5; ret', addr=0xffffff800850dff0)
kb[0xffffff800850dff0 - BASE:0xffffff800850dff0 - BASE + len(enc)] = bytes(enc)

# 2. battery_legal show: always 1
patch(0xffffff800896369c, 0xb948a508, 'mov w8, #1')

# 3. all 9 reads of the DLCP auth global -> always 1
for va in (0xffffff800858c564, 0xffffff800858c66c, 0xffffff800858c788,
           0xffffff800858e8a8, 0xffffff80089789dc):
    patch(va, 0xb948a508, 'mov w8, #1')
for va in (0xffffff8008ba4768, 0xffffff8008ba47c4, 0xffffff8008ba49f8,
           0xffffff8008ba4a54):
    patch(va, 0xb948a529, 'mov w9, #1')

newk = gzip.compress(bytes(kb), 9, mtime=0) + dtb
hdr = bytearray(orig[:PAGE])
struct.pack_into('<I', hdr, 8, len(newk))
rd = orig[rstart:rstart + rsize]
tail_start = rstart + ((rsize + PAGE - 1) // PAGE) * PAGE
out = bytes(hdr) + newk + b'\0' * ((-len(newk)) % PAGE) + rd + b'\0' * ((-rsize) % PAGE) + orig[tail_start:]
if len(out) < 0x2000000:
    out += b'\0' * (0x2000000 - len(out))
open(DST, 'wb').write(out)
print('wrote', DST, len(out), hashlib.sha256(out).hexdigest()[:16])
