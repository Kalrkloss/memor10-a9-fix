import struct, zlib, gzip, hashlib
from keystone import Ks, KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN

BASE = 0xffffff8008080000
CAVE2 = 0xffffff8008cf8640      # second cave (zero padding in .text, after helper1 ends 0x8cf855c)
HANDLER = 0xffffff800895ddb8    # battery_get_property case 68 (batt_vol), was: bq27542_set_commands(8,...)
HANDLER_END = 0xffffff800895ddd4
EPILOGUE = 0xffffff800895dfc4
PMIC_VOLT = 0xffffff800858fcb4

ks = Ks(KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN)
cs = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)

def asm_lines(lines, start):
    out = b''; cur = start
    for ln in lines:
        enc, _ = ks.asm(ln, addr=cur); b = bytes(enc); out += b; cur += len(b)
    return out

helper_lines = [
    'stp x29, x30, [sp, #-16]!',
    'mov x29, sp',
    f'bl {hex(PMIC_VOLT)}',        # w0 = mV
    'cmp w0, #2500',
    'b.lt zero',
    'mov w1, #1000',
    'mul w0, w0, w1',              # uV
    'ldp x29, x30, [sp], #16',
    'ret',
    'zero:',
    'mov w0, #0',
    'ldp x29, x30, [sp], #16',
    'ret',
]
# labels not supported by keystone here -> resolve branch manually
def build_helper():
    # assemble all instr except branch first
    body_no_branch = ['stp x29, x30, [sp, #-16]!', 'mov x29, sp', f'bl {hex(PMIC_VOLT)}',
                      'cmp w0, #2500', 'B_PLACEHOLDER', 'mov w1, #1000', 'mul w0, w0, w1',
                      'ldp x29, x30, [sp], #16', 'ret',
                      'mov w0, #0', 'ldp x29, x30, [sp], #16', 'ret']
    # measure with placeholder = CAVE2 (same size)
    b = asm_lines([x.replace('B_PLACEHOLDER', f'b.lt {hex(CAVE2)}') for x in body_no_branch], CAVE2)
    zero_addr = CAVE2 + len(b) - 12   # last 3 insns: mov w0,#0 / ldp / ret
    body = [x.replace('B_PLACEHOLDER', f'b.lt {hex(zero_addr)}') for x in body_no_branch]
    return asm_lines(body, CAVE2)

helper = build_helper()
print('helper', len(helper))
for i in cs.disasm(helper, CAVE2):
    print('  %x: %s %s' % (i.address, i.mnemonic, i.op_str))

hs = asm_lines([f'bl {hex(CAVE2)}', 'str w0, [x19]', 'mov w0, wzr', f'b {hex(EPILOGUE)}', 'nop', 'nop', 'nop'], HANDLER)
print('handler', len(hs), hs.hex())
for i in cs.disasm(hs, HANDLER):
    print('  %x: %s %s' % (i.address, i.mnemonic, i.op_str))
assert len(hs) == HANDLER_END - HANDLER

orig = open('boot_ocv.bin', 'rb').read()
PAGE = 2048
ksize, = struct.unpack_from('<I', orig, 8)
rsize, = struct.unpack_from('<I', orig, 16)
rstart = PAGE + ((ksize + PAGE - 1) // PAGE) * PAGE
d = zlib.decompressobj(16 + zlib.MAX_WBITS)
k = d.decompress(orig[PAGE:PAGE+ksize])
dtb = d.unused_data
kb = bytearray(k)
ho = HANDLER - BASE
co = CAVE2 - BASE
assert kb[co:co+len(helper)] == b'\0' * len(helper), 'cave2 not zero'
print('handler orig bytes:', kb[ho:ho+28].hex())
kb[co:co+len(helper)] = helper
kb[ho:ho+28] = hs

newk = gzip.compress(bytes(kb), 9, mtime=0) + dtb
hdr = bytearray(orig[:PAGE])
struct.pack_into('<I', hdr, 8, len(newk))
rd = orig[rstart:rstart+rsize]
tail_start = rstart + ((rsize + PAGE - 1) // PAGE) * PAGE
out = bytes(hdr) + newk + b'\0' * ((-len(newk)) % PAGE) + rd + b'\0' * ((-rsize) % PAGE) + orig[tail_start:]
if len(out) < 0x2000000:
    out += b'\0' * (0x2000000 - len(out))
open('boot_volt.bin', 'wb').write(out)
print('wrote boot_volt.bin', len(out), hashlib.sha256(out).hexdigest())
