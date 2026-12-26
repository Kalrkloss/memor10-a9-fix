#!/usr/bin/env python3
"""Build boot_batt2.bin from boot_volt.bin: spoof the remaining dead battery
sysfs attributes (charge_full_design, charge_full, charge_now,
energy_full_design, time_to_empty_now, production_data_year/weeks,
state_of_health, total_discharge).

Technique: the first instruction of each attribute's handler body (inside
battery_get_property) is replaced with `b <cave>`; the cave writes the constant
into *val (x19), returns 0 and jumps to the shared epilogue.
Rewriting the jump-table entries themselves (dispatch table at
0xffffff8008df5760) has no effect — do not use that.

Usage: ./build_batt.py            (reads ./boot_volt.bin, writes ./boot_batt2.bin)
Requires: keystone-engine, capstone (same venv as the other tools).
"""
import struct, zlib, gzip, hashlib
from keystone import Ks, KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN

BASE = 0xffffff8008080000      # kernel link base (Image offset 0)
EPILOGUE = 0xffffff800895dfc4   # shared epilogue in battery_get_property
OCV = 0xffffff8008cf8440        # helper from boot_ocv.bin (VBAT->% table)
CAVE = 0xffffff8008cf8680       # zero padding in .text (after boot_ocv/boot_volt helpers)
SRC = 'boot_volt.bin'
DST = 'boot_batt2.bin'

ks = Ks(KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN)
cs = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)


def asm_lines(lines, start):
    out = b''
    cur = start
    for ln in lines:
        enc, _ = ks.asm(ln, addr=cur)
        b = bytes(enc)
        out += b
        cur += len(b)
    return out


def load_w(val):
    lo = val & 0xffff
    hi = (val >> 16) & 0xffff
    out = ['movz w0, #%d' % lo]
    if hi:
        out.append('movk w0, #%d, lsl #16' % hi)
    return out


def const_cave(val):
    return load_w(val) + ['str w0, [x19]', 'mov w0, wzr', 'b %s' % hex(EPILOGUE)]


def dyn_cave():   # charge_now = capacity% * 6000  (= 426000 at 71 %)
    return ['bl %s' % hex(OCV), 'mov w1, #6000', 'mul w0, w0, w1',
            'str w0, [x19]', 'mov w0, wzr', 'b %s' % hex(EPILOGUE)]


# power_supply attr index -> (name, handler entry VA, cave lines)
PATCH = {
    22: ('charge_full_design', 0xffffff800895dcd4, const_cave(600000)),
    24: ('charge_full', 0xffffff800895dce4, const_cave(600000)),
    26: ('charge_now', 0xffffff800895dcf4, dyn_cave()),
    36: ('energy_full_design', 0xffffff800895dd20, const_cave(22200000)),
    54: ('time_to_empty_now', 0xffffff800895dd7c, const_cave(18000)),
    84: ('production_data_year', 0xffffff800895de8c, const_cave(2020)),
    85: ('production_data_weeks', 0xffffff800895de98, const_cave(10)),
    95: ('state_of_health', 0xffffff800895df44, const_cave(95)),
    96: ('total_discharge', 0xffffff800895df64, const_cave(1500000)),
}

cur = CAVE
blob = b''
cave_of = {}
for idx in sorted(PATCH):
    name, handler, lines = PATCH[idx]
    code = asm_lines(lines, cur)
    cave_of[idx] = cur
    print('idx %3d %-20s handler %x cave %x (%d bytes)' % (idx, name, handler, cur, len(code)))
    blob += code
    cur += len(code)

orig = open(SRC, 'rb').read()
PAGE = 2048
ksize, = struct.unpack_from('<I', orig, 8)
rsize, = struct.unpack_from('<I', orig, 16)
rstart = PAGE + ((ksize + PAGE - 1) // PAGE) * PAGE
d = zlib.decompressobj(16 + zlib.MAX_WBITS)
kb = bytearray(d.decompress(orig[PAGE:PAGE + ksize]))
dtb = d.unused_data

co = CAVE - BASE
assert kb[co:co + len(blob)] == b'\0' * len(blob), 'cave not zero (already patched?)'
kb[co:co + len(blob)] = blob

for idx in sorted(PATCH):
    name, handler, lines = PATCH[idx]
    ho = handler - BASE
    enc, _ = ks.asm('b %s' % hex(cave_of[idx]), addr=handler)
    b = bytes(enc)
    assert len(b) == 4
    print('handler %x (%s): %s -> b %x' % (handler, name, kb[ho:ho+4].hex(), cave_of[idx]))
    kb[ho:ho+4] = b

newk = gzip.compress(bytes(kb), 9, mtime=0) + dtb
hdr = bytearray(orig[:PAGE])
struct.pack_into('<I', hdr, 8, len(newk))
rd = orig[rstart:rstart + rsize]
tail_start = rstart + ((rsize + PAGE - 1) // PAGE) * PAGE
out = bytes(hdr) + newk + b'\0' * ((-len(newk)) % PAGE) + rd + b'\0' * ((-rsize) % PAGE) + orig[tail_start:]
if len(out) < 0x2000000:
    out += b'\0' * (0x2000000 - len(out))
open(DST, 'wb').write(out)
print('wrote', DST, len(out), hashlib.sha256(out).hexdigest())
