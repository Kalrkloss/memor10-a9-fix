#!/usr/bin/env python3
"""Rebuild a Memor 10 (MT6763, A9 2.06.08.20201105) boot.img with the
battery capacity -> 100 kernel patch.

Usage: kernel_patch_build.py <orig_boot.bin> <out_boot.bin>

The boot kernel region is gzip(ARM64 Image) + raw DTB appended inside
kernel_size.  The gzip stream is decoded, the Image patched, re-gzipped,
and the DTB re-appended; kernel_size = len(new_gzip) + len(dtb).
(out: boot_kpat2.bin sha256 2bf18614b04d0efdab0806174616d3703dd5c8ea01073df41037d22c5cbe0430)
"""
import struct, zlib, gzip, sys, hashlib

PAGE = 2048
PATCH_VA = 0xffffff800895dd2c          # battery_get_property, CAPACITY (attr idx 42)
KERNEL_BASE = 0xffffff8008080000
PATCH = bytes.fromhex('890c8052690200b9e0031f2aa30000141f2003d51f2003d5')


def patch_kernel(k: bytes) -> bytes:
    off = PATCH_VA - KERNEL_BASE
    kb = bytearray(k)
    assert kb[off:off+24].hex() == '81a2019180058052b0bdee97896a40b9e803002a92000014', 'unexpected bytes at patch site'
    kb[off:off+24] = PATCH
    return bytes(kb)


def main(orig_path, out_path):
    orig = open(orig_path, 'rb').read()
    ks, = struct.unpack_from('<I', orig, 8)
    rs, = struct.unpack_from('<I', orig, 16)
    rstart = PAGE + ((ks + PAGE - 1) // PAGE) * PAGE

    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    k = d.decompress(orig[PAGE:PAGE+ks])
    dtb = d.unused_data
    assert dtb[:4] == b'\xd0\x0d\xfe\xed', 'no DTB found after gzip stream'

    patched = patch_kernel(k)
    newk = gzip.compress(patched, 9, mtime=0) + dtb

    hdr = bytearray(orig[:PAGE])
    struct.pack_into('<I', hdr, 8, len(newk))

    rd = orig[rstart:rstart+rs]
    # tail = whatever sits right after the padded ramdisk in the original (sig blob etc.)
    tail_start = rstart + ((rs + PAGE - 1) // PAGE) * PAGE
    out = bytes(hdr) + newk + b'\0' * ((-len(newk)) % PAGE) + rd + b'\0' * ((-rs) % PAGE) + orig[tail_start:]
    if len(out) < 0x2000000:
        out += b'\0' * (0x2000000 - len(out))
    open(out_path, 'wb').write(out)
    print('wrote', out_path, len(out), 'sha256', hashlib.sha256(out).hexdigest())


if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2])
