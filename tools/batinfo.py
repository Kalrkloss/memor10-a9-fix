import struct, sys

p = sys.argv[1] if len(sys.argv) > 1 else 'boot.bin'
b = open(p, 'rb').read()
print('size', len(b), 'magic', b[:8])
ks, ka, rs, ra, ss, sa, ta, ps = struct.unpack_from('<8I', b, 8)
print('kernel_size %#x kernel_addr %#x ramdisk_size %#x ramdisk_addr %#x' % (ks, ka, rs, ra))
print('second_size %#x second_addr %#x tags_addr %#x page_size %d' % (ss, sa, ta, ps))
print('header_version', struct.unpack_from('<I', b, 40)[0] if ps >= 2048 else '?')
def align(x, a): return (x + a - 1) // a * a
ko = ps
ro = ko + align(ks, ps)
so = ro + align(rs, ps)
print('kernel@%#x .. %#x  ramdisk@%#x .. %#x  second@%#x' % (ko, ko+ks, ro, ro+rs, so))
print('content end (after second) %#x' % (so + align(ss, ps)))
# show non-zero regions after content end
end = so + align(ss, ps)
nz = []
i = end
while i < len(b):
    if b[i] != 0:
        j = i
        while j < len(b) and (b[j] != 0 or any(b[j:j+64])):
            j += 1
        nz.append((i, j))
        i = j
    i += 1
print('non-zero regions after content end:', [(hex(x), hex(y)) for x, y in nz[:10]])
print('cmdline', b[0x40:0x40+512].split(b'\0')[0][:200])
