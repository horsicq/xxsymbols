# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
"""Small compressed sections covering both ELF classes and byte orders."""
from pathlib import Path
import struct
import sys
import zlib

PLAIN = b'abc\0'
ZLIB = zlib.compress(PLAIN)
ZSTD = bytes.fromhex('28b52ffd2004210000') + PLAIN


def elf(payload, name, flags, bits, endian):
    e = '<' if endian == 'le' else '>'
    names = b'\0.shstrtab\0' + name.encode() + b'\0'
    header_size, section_size = (64, 64) if bits == 64 else (52, 40)
    data_offset = header_size + len(names)
    shoff = (data_offset + len(payload) + 7) & ~7
    result = bytearray(shoff + 3 * section_size)
    result[header_size:header_size + len(names)] = names
    result[data_offset:data_offset + len(payload)] = payload
    ident = b'\x7fELF' + bytes([2 if bits == 64 else 1, 1 if endian == 'le' else 2, 1]) + bytes(9)
    if bits == 64:
        result[:header_size] = struct.pack(e + '16sHHIQQQIHHHHHH', ident, 1, 62, 1, 0, 0, shoff, 0, 64, 0, 0, 64, 3, 1)
        fmt = e + 'IIQQQQIIQQ'
    else:
        result[:header_size] = struct.pack(e + '16sHHIIIIIHHHHHH', ident, 1, 3, 1, 0, 0, shoff, 0, 52, 0, 0, 40, 3, 1)
        fmt = e + 'IIIIIIIIII'
    result[shoff + section_size:shoff + 2 * section_size] = struct.pack(fmt, 1, 3, 0, 0, header_size, len(names), 0, 0, 1, 0)
    result[shoff + 2 * section_size:] = struct.pack(fmt, 11, 1, flags, 0, data_offset, len(payload), 0, 0, 1, 0)
    return result


def main(out):
    out.mkdir(parents=True, exist_ok=True)
    for bits in (32, 64):
        for endian in ('le', 'be'):
            e = '<' if endian == 'le' else '>'
            for kind in ('gnu', 'zlib', 'zstd'):
                stream = ZSTD if kind == 'zstd' else ZLIB
                if kind == 'gnu':
                    prefix = b'ZLIB' + len(PLAIN).to_bytes(8, 'big')
                    name, flags = '.zdebug_str', 0
                else:
                    method = 2 if kind == 'zstd' else 1
                    prefix = struct.pack(e + ('IIQQ' if bits == 64 else 'III'), *([method, 0, len(PLAIN), 1] if bits == 64 else [method, len(PLAIN), 1]))
                    name, flags = '.debug_str', 0x800
                stem = f'{kind}{bits}{endian}'
                (out / (stem + '.elf')).write_bytes(elf(prefix + stream, name, flags, bits, endian))
                bad = bytearray(stream)
                # Valid framing, reserved block type inside the decoder.
                bad[6 if kind == 'zstd' else 2] = 0x07 if kind == 'zstd' else 0x06
                (out / (stem + '.bad.elf')).write_bytes(elf(prefix + bad, name, flags, bits, endian))
    # Mach-O and universal Mach-O reuse the GNU wrapper.
    payload = b'ZLIB' + len(PLAIN).to_bytes(8, 'big') + ZLIB
    offset = 32 + 72 + 80
    command = struct.pack('<II16sQQQQIIII', 0x19, 152, b'__DWARF', 0, len(payload), offset, len(payload), 7, 7, 1, 0)
    command += struct.pack('<16s16sQQIIIIIIII', b'__zdebug_str', b'__DWARF', 0, len(payload), offset, 0, 0, 0, 0, 0, 0, 0)
    thin = struct.pack('<IIIIIIII', 0xfeedfacf, 0x1000007, 3, 1, 1, len(command), 0, 0) + command + payload
    fat = struct.pack('>II', 0xcafebabe, 1) + struct.pack('>IIIII', 0x1000007, 3, 4096, len(thin), 12)
    (out / 'gnu.macho').write_bytes(thin)
    (out / 'gnu.fat').write_bytes(fat + bytes(4096 - len(fat)) + thin)
    print('ZSTAT_FIXTURES: ELF=12 corrupt=12 MachO=1 fat=1')


if __name__ == '__main__':
    main(Path(sys.argv[1]))
