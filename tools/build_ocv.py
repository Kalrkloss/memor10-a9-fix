import struct, zlib, gzip, hashlib
from keystone import Ks, KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN

BASE = 0xffffff8008080000
SITE = 0xffffff800895dd2c      # battery_get_property CAPACITY case (currently const-100 patch in boot_kpat2)
CAVE = 0xffffff8008cf8440      # zero padding after __lock_text_end, inside .text
EPILOGUE = 0xffffff800895dfc4
PMIC_VOLT = 0xffffff800858fcb4  # pmic_get_battery_voltage() -> mt6356_get_auxadc_value(), mV
SITE_CUR = bytes.fromhex('890c8052690200b9e0031f2aa30000141f2003d51f2003d5')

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

table = [(2500, 50), (3450, 0), (3500, 5), (3550, 10), (3600, 17), (3650, 25),
         (3700, 33), (3750, 40), (3800, 47), (3850, 55), (3900, 63), (3950, 71),
         (4000, 78), (4050, 85), (4100, 90), (4150, 95)]

def helper_lines(done):
    ls = ['stp x29, x30, [sp, #-16]!', 'mov x29, sp', f'bl {hex(PMIC_VOLT)}']
    for t, p in table:
        ls += [f'mov w1, #{p}', f'mov w2, #{t}', 'cmp w0, w2', f'b.lt {hex(done)}']
    ls += ['mov w1, #100', 'mov w0, w1', 'ldp x29, x30, [sp], #16', 'ret']
    return ls

b1 = asm_lines(helper_lines(CAVE), CAVE)
done = CAVE + len(b1) - 12
helper_bin = asm_lines(helper_lines(done), CAVE)
assert len(helper_bin) == len(b1) and len(helper_bin) < 3000
print('helper', len(helper_bin), 'bytes, done =', hex(done))
for i in cs.disasm(helper_bin[:40], CAVE):
    print('  %x: %s %s' % (i.address, i.mnemonic, i.op_str))

site_bin = asm_lines([f'bl {hex(CAVE)}', 'str w0, [x19]', 'mov w0, wzr',
                      f'b {hex(EPILOGUE)}', 'nop', 'nop'], SITE)
print('site', len(site_bin), site_bin.hex())
for i in cs.disasm(site_bin, SITE):
    print('  %x: %s %s' % (i.address, i.mnemonic, i.op_str))
assert len(site_bin) == 24

orig = open('boot_kpat2.bin', 'rb').read()
PAGE = 2048
ksize, = struct.unpack_from('<I', orig, 8)
rsize, = struct.unpack_from('<I', orig, 16)
rstart = PAGE + ((ksize + PAGE - 1) // PAGE) * PAGE
d = zlib.decompressobj(16 + zlib.MAX_WBITS)
k = d.decompress(orig[PAGE:PAGE+ksize])
dtb = d.unused_data
kb = bytearray(k)
soff = SITE - BASE
coff = CAVE - BASE
assert kb[soff:soff+24] == SITE_CUR, kb[soff:soff+24].hex()
assert kb[coff:coff+len(helper_bin)] == b'\0' * len(helper_bin)
kb[coff:coff+len(helper_bin)] = helper_bin
kb[soff:soff+24] = site_bin

newk = gzip.compress(bytes(kb), 9, mtime=0) + dtb
hdr = bytearray(orig[:PAGE])
struct.pack_into('<I', hdr, 8, len(newk))
rd = orig[rstart:rstart+rsize]
tail_start = rstart + ((rsize + PAGE - 1) // PAGE) * PAGE
out = bytes(hdr) + newk + b'\0' * ((-len(newk)) % PAGE) + rd + b'\0' * ((-rsize) % PAGE) + orig[tail_start:]
if len(out) < 0x2000000:
    out += b'\0' * (0x2000000 - len(out))
open('boot_ocv.bin', 'wb').write(out)
print('wrote boot_ocv.bin', len(out), hashlib.sha256(out).hexdigest())
