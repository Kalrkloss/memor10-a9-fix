#!/usr/bin/env python3
# Minimal flattened-device-tree (FDT/DTB/DTBO entry) dumper - no dtc/libfdt needed.
# Usage: fdt_dump.py file.dtb|file.dtbo
import struct, sys

def parse(path, off=0):
    d = open(path, 'rb').read()
    if d[:4] == b'\xd7\xb7\xab\x1e':  # DTBO
        magic, total, hdr, esz, ecnt, eoff, psz, ver = struct.unpack('>IIIIIIII', d[:32])
        sz, off, idv, rev, cust = struct.unpack('>IIIII', d[eoff:eoff+20])
    magic, totalsize, off_struct, off_strings, off_rsv, ver, lastcomp, cpu, sz_str, sz_struct = struct.unpack('>10I', d[off:off+40])
    assert magic == 0xd00dfeed, hex(magic)
    strings = d[off+off_strings:off+off_strings+sz_str]
    pos = off + off_struct
    depth = 0
    def s(o):
        e = strings.find(b'\0', o)
        return strings[o:e].decode('utf-8', 'replace')
    while True:
        tok = struct.unpack('>I', d[pos:pos+4])[0]; pos += 4
        if tok == 1:
            e = d.find(b'\0', pos)
            print('  '*depth + d[pos:e].decode('utf-8', 'replace') + ' {')
            pos = (e + 4) & ~3; depth += 1
        elif tok == 2:
            depth -= 1; print('  '*depth + '}')
        elif tok == 3:
            plen, noff = struct.unpack('>II', d[pos:pos+8]); pos += 8
            data = d[pos:pos+plen]; pos = (pos + plen + 3) & ~3
            if plen and all(32 <= c < 127 or c == 0 for c in data):
                val = data.rstrip(b'\0').decode('ascii', 'replace').replace('\0', '\\0')
            else:
                val = data.hex()
            print('  '*depth + f'{s(noff)} = {val}')
        elif tok == 4:
            pass
        elif tok == 9:
            break
        else:
            print('?? token', tok, hex(pos-4)); break

if __name__ == '__main__':
    parse(sys.argv[1])
