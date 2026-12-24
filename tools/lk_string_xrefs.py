#!/usr/bin/env python3
"""Find string references inside a raw MediaTek LK (lk.bin, Thumb-2, linked at file-offset base 0).

Usage:
    python lk_string_xrefs.py lk.bin "No battry plug-in"
    python lk_string_xrefs.py lk.bin 0x6f63c

Why this exists: LK message strings are not referenced by plain 32-bit literals, so a
byte search for the string's file offset finds nothing. The code loads them pc-relative:

    ldr  rX, [pc, #imm8]      ; 16-bit Thumb: encoding (H & 0xF800) == 0x4800
                              ; effective address = ((instr_off + 4) & ~3) + (imm8 << 2)
    add  rX, pc               ; same register; target = word + (add_instr_off + 4)

Capstone prints the raw imm8 for the 16-bit LDR (do NOT use it unscaled) and its LDR
annotation is therefore wrong; this script computes the effective address by hand.

Prints every hit with a disassembly window around the referencing code so the 2-4
instructions that decide whether the gate fires (cmp/bne) are visible.
"""
import struct
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB


def string_offset(blob, needle):
    if isinstance(needle, int) or needle.startswith('0x'):
        return int(needle, 0)
    i = blob.find(needle.encode())
    if i < 0:
        raise SystemExit('string not found: %r' % needle)
    return i


def xrefs(blob, target, tol=0x40):
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    hits = []
    for off in range(0, len(blob) - 8, 2):
        h = struct.unpack_from('<H', blob, off)[0]
        if (h & 0xF800) != 0x4800:
            continue
        eff = ((off + 4) & ~3) + ((h & 0xFF) << 2)
        if eff + 4 > len(blob):
            continue
        word = struct.unpack_from('<I', blob, eff)[0]
        try:
            i1 = next(md.disasm(blob[off:off + 4], off))
            i2 = next(md.disasm(blob[off + 2:off + 8], off + 2))
        except StopIteration:
            continue
        if i1.mnemonic != 'ldr' or '[pc' not in i1.op_str:
            continue
        if i2.mnemonic != 'add' or 'pc' not in i2.op_str:
            continue
        if i1.op_str.split(',')[0].strip() != i2.op_str.split(',')[0].strip():
            continue
        got = word + (off + 2 + 4)
        if abs(got - target) <= tol:
            hits.append((off, eff, got))
    return hits


def main():
    if len(sys.argv) < 3:
        raise SystemExit(__doc__)
    blob = open(sys.argv[1], 'rb').read()
    target = string_offset(blob, sys.argv[2])
    print('target string offset: %#x' % target)
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    hits = xrefs(blob, target)
    print('hits: %d' % len(hits))
    for off, eff, got in hits:
        print('--- ldr@%#x pool@%#x computed=%#x' % (off, eff, got))
        start = max(0, off - 32)
        for ins in md.disasm(blob[start:off + 24], start):
            print('    %05x: %-10s %s' % (ins.address, ins.mnemonic, ins.op_str))


if __name__ == '__main__':
    main()
