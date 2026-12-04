# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
"""Small, reproducible ELF/DWARF byte fixtures for the second S review."""
from pathlib import Path
import struct
import sys
import zlib


def leb(value):
    result = bytearray()
    while True:
        byte = value & 127
        value >>= 7
        result.append(byte | (128 if value else 0))
        if not value:
            return bytes(result)


def abbrev(code, tag, children, attrs):
    return leb(code) + leb(tag) + bytes([children]) + b''.join(leb(a) + leb(f) for a, f in attrs) + b'\0\0'


def unit(body, version=4, kind=1, identity=0):
    header = struct.pack('<HIB', version, 0, 8) if version < 5 else struct.pack('<HBBI', version, kind, 8, 0)
    if kind in (4, 5):
        header += struct.pack('<Q', identity)
    return struct.pack('<I', len(header) + len(body)) + header + body


def elf(sections, machine=62, base=None, tls=False):
    # section = name, payload, type, flags, address, link, entry_size
    names = b'\0.shstrtab\0' + b''.join(s[0].encode() + b'\0' for s in sections)
    sections = [('.shstrtab', names, 3, 0, 0, 0, 0)] + sections
    phnum = (1 + int(tls)) if base is not None else 0
    result = bytearray(64 + phnum * 56)
    headers = [bytes(64)]
    for name, payload, kind, flags, address, link, stride in sections:
        result.extend(bytes((-len(result)) % 8))
        offset = len(result)
        result.extend(payload)
        headers.append(struct.pack('<IIQQQQIIQQ', names.index(name.encode() + b'\0'), kind, flags,
                                   address, offset, len(payload), link, 0, 1, stride))
    result.extend(bytes((-len(result)) % 8))
    shoff = len(result)
    result.extend(b''.join(headers))
    result[:64] = struct.pack('<16sHHIQQQIHHHHHH', b'\x7fELF\2\1\1', 2, machine, 1, 0,
                             64 if phnum else 0, shoff, 0, 64, 56 if phnum else 0, phnum, 64, len(headers), 1)
    if phnum:
        result[64:120] = struct.pack('<IIQQQQQQ', 1, 7, 0, base, base, len(result), 0x3000, 0x1000)
        if tls:
            result[120:176] = struct.pack('<IIQQQQQQ', 7, 4, 0, base + 0x2000, base + 0x2000, 16, 16, 8)
    return bytes(result)


def sec(name, data, kind=1, flags=0, address=0, link=0, stride=0):
    return name, data, kind, flags, address, link, stride


def forge_crc(data, target):
    """Append four bytes so that crc32(result) == target.

    CRC-32 of data + x is affine in the 32 bits of x: solve the GF(2) system."""
    base = zlib.crc32(data + bytes(4))
    columns = []
    for bit in range(32):
        probe = bytearray(4)
        probe[bit // 8] = 1 << (bit % 8)
        columns.append(zlib.crc32(data + bytes(probe)) ^ base)
    # Rows: (mask of x bits, value bit) for each of the 32 CRC output bits.
    rows = []
    for out_bit in range(32):
        mask = 0
        for bit in range(32):
            if columns[bit] >> out_bit & 1:
                mask |= 1 << bit
        rows.append([mask, (target ^ base) >> out_bit & 1])
    solution = 0
    pivots = []
    for bit in range(32):
        pivot = next((r for r in range(len(pivots), 32) if rows[r][0] >> bit & 1), None)
        if pivot is None:
            raise ValueError('CRC forge matrix is singular')
        rows[len(pivots)], rows[pivot] = rows[pivot], rows[len(pivots)]
        current = rows[len(pivots)]
        for r in range(32):
            if r != len(pivots) and rows[r][0] >> bit & 1:
                rows[r][0] ^= current[0]
                rows[r][1] ^= current[1]
        pivots.append(bit)
    for index, bit in enumerate(pivots):
        solution |= rows[index][1] << bit
    result = data + solution.to_bytes(4, 'little')
    assert zlib.crc32(result) == target
    return result


def debuglink(name, crc):
    payload = name.encode() + b'\0'
    payload += bytes((-len(payload)) % 4)
    return payload + struct.pack('<I', crc)


def generate_dwarf_companions(out, valid, split, sk_abbrev, identity):
    """Companion-search fixtures for "explicit fails, implicit continues".

    app.elf links app.debug; a corrupt app.debug (truncated ELF whose CRC is
    forged to match) sits beside it, the valid one only in valid/. lone.elf
    links lone.debug with nothing beside it; big/ holds an oversized
    candidate. plain.elf has no debuglink at all. The dwo_* images name split
    units: a corrupt one at the recorded path with a valid copy beside the
    image, a corrupt one only, and a missing one."""
    root = out / 'dwarf_companion'
    for folder in (root, root / 'valid', root / 'big', root / 'bad'):
        folder.mkdir(parents=True, exist_ok=True)
    crc = zlib.crc32(valid)
    corrupt = forge_crc(b'\x7fELF\2\1\1' + bytes(9), crc)
    text = [sec('.text', bytes(16), flags=6, address=0x1000)]
    (root / 'app.elf').write_bytes(elf(text + [sec('.gnu_debuglink', debuglink('app.debug', crc))]))
    (root / 'app.debug').write_bytes(corrupt)
    (root / 'valid' / 'app.debug').write_bytes(valid)
    (root / 'lone.elf').write_bytes(elf(text + [sec('.gnu_debuglink', debuglink('lone.debug', crc))]))
    (root / 'valid' / 'lone.debug').write_bytes(valid)
    (root / 'big' / 'lone.debug').write_bytes(b'\x7fELF' + bytes(8192))
    (root / 'corrupt.debug').write_bytes(corrupt)
    (root / 'plain.elf').write_bytes(elf(text))
    (root / 'notdwarf.txt').write_bytes(b'This is not a debug file.\n')
    (root / 'bad' / 'fallback.dwo').write_bytes(b'\x7fELF\2\1\1' + bytes(9))
    (root / 'fallback.dwo').write_bytes(split)
    (root / 'bad' / 'only.dwo').write_bytes(b'\x7fELF\2\1\1' + bytes(9))
    for name, dwo in (('dwo_fallback', root / 'bad' / 'fallback.dwo'), ('dwo_corrupt', root / 'bad' / 'only.dwo'),
                      ('dwo_missing', root / 'bad' / 'absent.dwo')):
        body = b'\1' + str(dwo).encode() + b'\0' + struct.pack('<Q', 0x1000) + str(root / 'bad').encode() + b'\0'
        (root / (name + '.elf')).write_bytes(elf([
            sec('.text', bytes(0x100), flags=6, address=0x1000),
            sec('.debug_info', unit(body, 5, 4, identity)), sec('.debug_abbrev', sk_abbrev)]))


def generate(out):
    out.mkdir(parents=True, exist_ok=True)
    identity = 0x123456789abcdef0
    sk_abbrev = abbrev(1, 0x4a, 0, [(0x76, 8), (0x11, 1), (0x1b, 8)]) + b'\0'
    split_abbrev = (abbrev(1, 0x11, 1, []) + abbrev(2, 0x2e, 1, [(3, 8), (0x55, 0x17)]) +
                    abbrev(3, 0x34, 0, [(3, 8), (2, 0x17)]) + b'\0')
    ranges = struct.pack('<IHBBI', 12, 5, 8, 0, 0) + b'\x04\x10\x20\0'
    locations = struct.pack('<IHBBI', 14, 5, 8, 0, 0) + b'\x04\x10\x20\x01\x50\0'
    split_body = b'\1\2split_fn\0' + struct.pack('<I', 12) + b'\3v\0' + struct.pack('<I', 12) + b'\0\0'
    split = elf([sec('.debug_info.dwo', unit(split_body, 5, 5, identity)), sec('.debug_abbrev.dwo', split_abbrev),
                 sec('.debug_rnglists.dwo', ranges), sec('.debug_loclists.dwo', locations)])
    (out / 'base.dwo').write_bytes(split)
    for name, base, dwo, directory in (
            ('split', None, str(out / 'base.dwo'), str(out)),
            ('split_based', 0x400000, str(out / 'base.dwo'), str(out)),
            ('remote_dwo', None, r'\\review.invalid\share\absent.dwo', str(out)),
            ('remote_compdir', None, 'absent.dwo', r'\\review.invalid\share')):
        body = b'\1' + dwo.encode() + b'\0' + struct.pack('<Q', (base or 0) + 0x1000) + directory.encode() + b'\0'
        (out / (name + '.elf')).write_bytes(elf([
            sec('.text', bytes(0x100), flags=6, address=(base or 0) + 0x1000),
            sec('.debug_info', unit(body, 5, 4, identity)), sec('.debug_abbrev', sk_abbrev)], base=base))
    nested_abbrev = (abbrev(1, 0x11, 1, []) + abbrev(2, 0x2e, 1, [(3, 8), (0x11, 1), (0x12, 6)]) +
                     abbrev(3, 5, 0, [(3, 8)]) + abbrev(4, 0x18, 0, []) + b'\0')
    body = (b'\1\2outer\0' + struct.pack('<QI', 0x1000, 0x80) + b'\3a\0\2inner\0' +
            struct.pack('<QI', 0x1040, 0x10) + b'\3b\0\4\0\0\0')
    nested_sections = [sec('.text', bytes(0x100), flags=6, address=0x1000),
                       sec('.debug_info', unit(body)), sec('.debug_abbrev', nested_abbrev)]
    (out / 'nested.elf').write_bytes(elf(nested_sections))
    # Add a symbol in a gap to make merge_symtab_gaps observable.
    strings = b'\0gap_fn\0'
    symbols = bytes(24) + struct.pack('<IBBHQQ', 1, 0x12, 0, 2, 0x1090, 8)
    (out / 'mixed.elf').write_bytes(elf(nested_sections + [sec('.strtab', strings, 3), sec('.symtab', symbols, 2, link=5, stride=24)]))
    expr_abbrev = (abbrev(1, 0x11, 1, [(0x73, 0x17)]) +
                   abbrev(2, 0x2e, 1, [(3, 8), (0x11, 1), (0x12, 6)]) +
                   abbrev(3, 0x34, 0, [(3, 8), (2, 0x18)]) + b'\0')
    for name, expression in (('bad_index', b'\xa1\x80'), ('good_index', b'\xa1\0')):
        body = b'\1' + struct.pack('<I', 8) + b'\2indexed\0' + struct.pack('<QI', 0x1000, 16) + b'\3v\0' + leb(len(expression)) + expression + b'\0\0'
        (out / (name + '.elf')).write_bytes(elf([
            sec('.text', bytes(16), flags=6, address=0x1000), sec('.debug_info', unit(body, 5)), sec('.debug_abbrev', expr_abbrev),
            sec('.debug_addr', struct.pack('<IHBBQ', 12, 5, 8, 0, 0x1000))]))
    for name, base, machine in (('thumb', 0x400000, 40), ('values', 0x400000, 62), ('values_zero', 0, 62)):
        strings = b'\0thumb_fn\0absolute_seven\0thread_local\0'
        symbols = (bytes(24) + struct.pack('<IBBHQQ', 1, 0x12, 0, 2, base + 0x1001, 4) +
                   struct.pack('<IBBHQQ', 10, 0x10, 0, 0xfff1, 7, 0) +
                   struct.pack('<IBBHQQ', 25, 0x16, 0, 3, 4, 4))
        (out / (name + '.elf')).write_bytes(elf([
            sec('.text', bytes(16), flags=6, address=base + 0x1000),
            sec('.tdata', bytes(16), flags=0x402, address=base + 0x2000),
            sec('.strtab', strings, 3), sec('.symtab', symbols, 2, link=4, stride=24)], machine=machine, base=base, tls=True))
    (out / 'bad_link.elf').write_bytes(elf([sec('.text', bytes(16), flags=6, address=0x1000), sec('.gnu_debuglink', b'x\0\0\0')]))
    (out / 'stripped.elf').write_bytes(elf([sec('.text', bytes(16), flags=6, address=0x1000)]))
    (out / 'corrupt.pdb').write_bytes(b'Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0' + bytes(64))
    (out / 'corrupt.elf').write_bytes(b'\x7fELF\2\1\1' + bytes(9))
    generate_dwarf_companions(out, elf(nested_sections), split, sk_abbrev, identity)
    print(f'Generated {len(list(out.iterdir()))} review fixtures in {out}')


if __name__ == '__main__':
    generate(Path(sys.argv[1]))
