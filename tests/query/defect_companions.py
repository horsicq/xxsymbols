# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
"""Deterministic companion edge cases, without compiler/tool dependencies."""
from pathlib import Path
import runpy
import struct
import sys
import zlib

helpers = runpy.run_path(str(Path(__file__).parent / 'lane_s/review_fixtures.py'))
elf, sec, unit, abbrev, debuglink = (helpers[k] for k in ('elf', 'sec', 'unit', 'abbrev', 'debuglink'))


def macho(sections, identity):
    commands_size = 24 + (72 + 80 * len(sections) if sections else 0)
    data_offset = 32 + commands_size
    commands = bytearray(struct.pack('<II', 0x1b, 24) + identity)
    payload = bytearray()
    if sections:
        commands.extend(struct.pack('<II16sQQQQIIII', 0x19, 72 + 80 * len(sections), b'__DWARF',
                                    0, 0x3000, data_offset, sum(len(p) for _, p in sections), 7, 7, len(sections), 0))
        for name, data in sections:
            commands.extend(struct.pack('<16s16sQQIIIIIIII', name.encode(), b'__DWARF', 0, len(data),
                                        data_offset + len(payload), 0, 0, 0, 0, 0, 0, 0))
            payload.extend(data)
    return struct.pack('<IIIIIIII', 0xfeedfacf, 0x1000007, 3, 1, 1 + bool(sections), len(commands), 0, 0) + commands + payload


def generate(out):
    out.mkdir(parents=True, exist_ok=True)
    ab = abbrev(1, 0x11, 1, []) + abbrev(2, 0x2e, 0, [(3, 8), (0x11, 1), (0x12, 6)]) + b'\0'
    info = unit(b'\1\2function\0' + struct.pack('<QI', 0x1000, 0x200) + b'\0')
    sections = [sec('.debug_info', info), sec('.debug_abbrev', ab)]
    (out / 'valid.debug').write_bytes(elf(sections))
    (out / 'plain.elf').write_bytes(elf([sec('.text', bytes(16), flags=6, address=0x1000)]))
    crc = zlib.crc32(elf(sections))
    (out / 'linked.elf').write_bytes(elf([sec('.gnu_debuglink', debuglink('valid.debug', crc))]))
    (out / 'unmatched.elf').write_bytes(elf([sec('.gnu_debuglink', debuglink('absent.debug', crc))]))
    (out / 'other.debug').write_bytes(elf(sections) + b'distinct CRC')
    (out / '.debug').mkdir(exist_ok=True)
    (out / 'dot.elf').write_bytes(elf([sec('.gnu_debuglink', debuglink('dot.debug', crc))]))
    (out / '.debug/dot.debug').write_bytes(elf(sections))
    identity = bytes(range(16))
    for name in ('app.macho', 'no-bundle.macho'):
        (out / name).write_bytes(macho([], identity))
    bundle = out / 'app.macho.dSYM/Contents/Resources/DWARF'
    bundle.mkdir(parents=True, exist_ok=True)
    (bundle / 'app.macho').write_bytes(macho([('__debug_info', info), ('__debug_abbrev', ab)], identity))
    (out / 'other.macho').write_bytes(macho([('__debug_info', info), ('__debug_abbrev', ab)], bytes(reversed(identity))))
    (out / 'bad.macho').write_bytes(macho([('__debug_info', bytes(16))], identity))
    (out / 'ordered.elf').write_bytes(elf([sec('.gnu_debuglink', debuglink('ordered.debug', crc))]))
    for name in ('big', 'bad', 'good'):
        (out / name).mkdir(exist_ok=True)
    (out / 'big/ordered.debug').write_bytes(b'\x7fELF' + bytes(8192))
    (out / 'bad/ordered.debug').write_bytes(b'\x7fELF\2\1\1' + bytes(9))
    (out / 'good/ordered.debug').write_bytes(elf(sections))
    (out / 'good/absent.debug').write_bytes(elf(sections))
    (out / 'corrupt.debug').write_bytes(b'\x7fELF\2\1\1' + bytes(9))
    (out / 'bad-info.debug').write_bytes(elf([sec('.debug_info', bytes(16))]))
    (out / 'zdebug.debug').write_bytes(elf([
        sec('.zdebug_info', b'ZLIB' + len(info).to_bytes(8, 'big') + zlib.compress(info)),
        sec('.zdebug_abbrev', b'ZLIB' + len(ab).to_bytes(8, 'big') + zlib.compress(ab))]))
    (out / 'compressed.debug').write_bytes(elf([
        sec('.debug_info', struct.pack('<IIQQ', 1, 0, len(info), 1) + zlib.compress(info), flags=0x800),
        sec('.debug_abbrev', ab)]))
    header = bytes([1, 1, 1, 251, 14, 13]) + bytes([0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1]) + b'\0foo.c\0\0\0\0\0'
    for name, program in [('lines', b'\0\x09\x02' + struct.pack('<Q', 0x1000) + b'\1\2\x10\0\1\1'), ('empty-lines', b'')]:
        body = struct.pack('<HI', 4, len(header)) + header + program
        line = struct.pack('<I', len(body)) + body
        (out / (name + '.debug')).write_bytes(elf([sec('.debug_line', line)]))
    (out / 'bad-lines.debug').write_bytes(elf([sec('.debug_line', b'\xff' * 16)]))
    for suffix, section in [('lines', '.debug_line'), ('zlines', '.zdebug_line')]:
        (out / ('review-5.1-' + suffix + '.debug')).write_bytes(elf([sec(section, b'\xff' * 16)]))
    for suffix, section in [('info', '__debug_info'), ('line', '__debug_line'),
                            ('zinfo', '__zdebug_info'), ('zline', '__zdebug_line')]:
        (out / ('review-5.1-macho-' + suffix + '.debug')).write_bytes(macho([(section, b'\xff' * 16)], identity))
    body = struct.pack('<HI', 4, len(header)) + header + b'\0\x09\x02' + struct.pack('<Q', 0x1000) + b'\1\2\x10\0\1\1'
    line = struct.pack('<I', len(body)) + body
    (out / 'valid-line.macho').write_bytes(macho([('__debug_line', line)], identity))
    types_ab = abbrev(1, 0x41, 1, []) + abbrev(2, 0x24, 0, [(3, 8), (0x3e, 0x0b), (0x0b, 0x0b)]) + b'\0'
    types = struct.pack('<HIBQI', 4, 0, 8, 0x12345678, 24) + b'\1\2int\0\5\4\0'
    (out / 'types.debug').write_bytes(elf([sec('.debug_types', struct.pack('<I', len(types)) + types), sec('.debug_abbrev', types_ab)]))
    sk_ab = abbrev(1, 0x4a, 0, [(0x76, 8), (0x11, 1), (0x1b, 8)]) + b'\0'
    body = b'\1missing.dwo\0' + struct.pack('<Q', 0x1000) + b'\0'
    (out / 'empty-compdir.elf').write_bytes(elf([sec('.debug_info', unit(body, 5, 4, 123)), sec('.debug_abbrev', sk_ab)]))
    split_ab = (abbrev(1, 0x11, 1, []) +
                abbrev(2, 0x24, 0, [(3, 8), (0x3e, 0x0b), (0x0b, 0x0b)]) +
                abbrev(3, 0x2e, 1, [(3, 8), (0x11, 1), (0x12, 6), (0x49, 0x13)]) +
                abbrev(4, 0x34, 0, [(3, 8), (0x49, 0x13), (2, 0x18)]) + b'\0')
    skeletons = []
    for i, name in enumerate(('first', 'second')):
        split_body = (b'\1\2integer\0\5' + bytes([4 + 4 * i]) + b'\3' + name.encode() + b'\0' +
                      struct.pack('<QII', 0x1000 + i * 0x100, 0x40, 21) +
                      b'\4local\0' + struct.pack('<I', 21) + b'\1\x50\0\0')
        (out / (name + '.dwo')).write_bytes(elf([
            sec('.debug_info.dwo', unit(split_body, 5, 5, 123 + i)), sec('.debug_abbrev.dwo', split_ab)]))
        skeleton_body = (b'\1' + str(out / (name + '.dwo')).encode() + b'\0' +
                         struct.pack('<Q', 0x1000 + i * 0x100) + str(out).encode() + b'\0')
        skeletons.append(unit(skeleton_body, 5, 4, 123 + i))
    (out / 'multi.elf').write_bytes(elf([sec('.debug_info', b''.join(skeletons)), sec('.debug_abbrev', sk_ab)]))
    for name, directory in [('dwo-ordered', ''), ('dwo-compdir', str(out / 'good'))]:
        body = b'\1ordered.dwo\0' + struct.pack('<Q', 0x1000) + directory.encode() + b'\0'
        (out / (name + '.elf')).write_bytes(elf([sec('.debug_info', unit(body, 5, 4, 123)), sec('.debug_abbrev', sk_ab)]))
    (out / 'big/ordered.dwo').write_bytes(b'\x7fELF' + bytes(8192))
    (out / 'bad/ordered.dwo').write_bytes(b'\x7fELF\2\1\1' + bytes(9))
    (out / 'good/ordered.dwo').write_bytes((out / 'first.dwo').read_bytes())
    portable = Path(r'F:\ownCloud_build\CPDBRipper\samples\portable_testwindow_interfaces.pdb')
    if portable.exists():
        pdb = portable.read_bytes()
        (out / 'valid.pdb').write_bytes(pdb)
        # Portable PDB content id is the first 20 bytes of the #Pdb stream.
        metadata = 16 + struct.unpack_from('<I', pdb, 12)[0]
        streams = struct.unpack_from('<H', pdb, metadata + 2)[0]
        at = metadata + 4
        for _ in range(streams):
            offset, length = struct.unpack_from('<II', pdb, at)
            end = pdb.index(0, at + 8)
            name = pdb[at + 8:end]
            at = (end + 4) & ~3
            if name == b'#Pdb':
                other = bytearray(pdb)
                other[offset] ^= 1
                (out / 'other.pdb').write_bytes(other)
        (out / 'image.pdb').write_bytes(b'BSJB' + bytes(17 * 1024 * 1024))
        (out / 'corrupt.pdb').write_bytes(b'BSJB' + bytes(32))
        (out / 'not-pdb.txt').write_text('plain text\n', encoding='utf-8')
    print('DEFECT_FIXTURES_OK')


if __name__ == '__main__':
    generate(Path(sys.argv[1]))
