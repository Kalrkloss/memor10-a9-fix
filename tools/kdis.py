#!/usr/bin/env python3
"""kdis.py - annotate a capstone AArch64 disassembly of kernel.elf (vmlinux-to-elf output).

Usage:
  kdis.py <kernel.elf> <symbol_name>          # function up to the next symbol (capped 16 KB)
  kdis.py <kernel.elf> <start_hex> <end_hex>  # explicit address range

Annotations: adrp+add strings (reads the bytes at the computed address, so MTK
log prefix bytes like \x01 + level digit do not hide the text), symbol names for
adrp+add data addresses, and nearest-symbol names for branch/cbz targets.

Deps: pyelftools + capstone (both present in ~/tools/mtkclient/.venv).
"""
import sys, bisect
from elftools.elf.elffile import ELFFile
from capstone import *
from capstone.arm64 import *


def load(path):
    e = ELFFile(open(path, 'rb'))
    segs = [(s['p_vaddr'], s.data()) for s in e.iter_segments()
            if s['p_type'] == 'PT_LOAD' and s['p_filesz']]
    st = e.get_section_by_name('.symtab')
    syms = sorted((s['st_value'], s.name) for s in st.iter_symbols() if s['st_value']) if st else []
    return segs, syms


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        return
    path = sys.argv[1]
    segs, syms = load(path)
    addrs = [a for a, _ in syms]

    def rd(a, n):
        for va, d in segs:
            if va <= a < va + len(d):
                o = a - va
                return d[o:o + n]
        return None

    def nearest(a):
        i = bisect.bisect_right(addrs, a) - 1
        if i >= 0 and a - syms[i][0] < 0x20000:
            return f"{syms[i][1]}+0x{a - syms[i][0]:x}"
        return None

    def as_str(a):
        d = rd(a, 120)
        if not d:
            return None
        s = d.split(b'\0')[0]
        if len(s) < 3 or not all(32 <= c < 127 or c in (9, 10) for c in s):
            return None
        return s.decode('ascii', 'replace').strip()

    if len(sys.argv) == 3:
        name = sys.argv[2]
        idx = next((i for i, (_, n) in enumerate(syms) if n == name), None)
        if idx is None:
            print("not found; matches:", [(hex(a), n) for a, n in syms if name.lower() in n.lower()][:60])
            return
        start = syms[idx][0]
        end = syms[idx + 1][0] if idx + 1 < len(syms) else start + 0x200
        if end <= start or end - start > 0x4000:
            end = start + 0x4000
        label = name
    else:
        start, end = int(sys.argv[2], 16), int(sys.argv[3], 16)
        label = f"range {start:#x}-{end:#x}"

    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    md.detail = True
    print(f"== {label} @ {hex(start)} - {hex(end)}")
    vals = {}  # reg name -> computed address (ADRP imm is SIGNED in capstone: mask it)
    for insn in md.disasm(rd(start, end - start) or b'', start):
        note = ""
        try:
            if insn.mnemonic in ('adr', 'adrp'):
                vals[insn.reg_name(insn.operands[0].reg)] = insn.operands[1].imm & 0xffffffffffffffff
            elif insn.mnemonic == 'add' and len(insn.operands) >= 3 and insn.operands[2].type == ARM64_OP_IMM:
                rn = insn.reg_name(insn.operands[1].reg)
                if rn in vals:
                    a = (vals[rn] + insn.operands[2].imm) & 0xffffffffffffffff
                    vals[insn.reg_name(insn.operands[0].reg)] = a
                    s = as_str(a)
                    if s:
                        note = f' ; "{s}"'
                    else:
                        nm = nearest(a)
                        if nm:
                            note = f" ; {nm}"
            if insn.mnemonic.startswith('b') or insn.mnemonic in ('cbz', 'cbnz', 'tbz', 'tbnz'):
                for op in insn.operands:
                    if op.type == ARM64_OP_IMM and op.imm > 0x1000:
                        nm = nearest(op.imm & 0xffffffffffffffff)
                        if nm:
                            note += f"   ; -> {nm}"
        except Exception:
            pass
        print(f"  {insn.address:016x}:  {insn.mnemonic:8s} {insn.op_str}{note}")


if __name__ == '__main__':
    main()
