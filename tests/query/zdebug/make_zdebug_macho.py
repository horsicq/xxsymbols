# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
"""Build Mach-O __zdebug_* fixtures from real clang Mach-O DWARF objects.

Inputs (thin, little-endian Mach-O objects of types.c from
F:\\ownCloud_build\\CDWARFRipper\\corpus\\src, "clang -target <t> -ffreestanding
-nostdlib -gdwarf-<v> <opt> -c types.c"):
  macho__x86_64-apple-macos11__dw5__O0.o   64-bit  (copied from CDWARFRipper corpus\\bin)
  macho__arm64-apple-macos11__dw4__O2.o    64-bit  (copied from CDWARFRipper corpus\\bin)
  macho__arm64-apple-macos11__dw5__O2.o    64-bit  (clang 22.1.8, this lane): has __debug_str_offs,
                                           __debug_line_str, __debug_loclists and __debug_rnglists,
                                           so its .z.o carries all four 16-byte-truncated aliases
  macho__i386-apple-macos10.13__dw5__O2.o  32-bit  (clang 22.1.8, this lane)

For each input <stem>.o this writes into <out>:
  <stem>.plain.o   unchanged copy
  <stem>.z.o       every __DWARF "__debug_*" section the DWARF reader maps is
                   compressed the way old Apple/LLVM toolchains wrote zlib-gnu
                   sections ("ZLIB" + big-endian uint64 decoded size + zlib
                   stream) and renamed "__zdebug_<suffix>" cut to the 16-byte
                   Mach-O section name ("__zdebug_str_off", "__zdebug_line_st",
                   "__zdebug_loclist", "__zdebug_rnglist"); the compressed
                   payloads are appended to the file, the section offset/size
                   and the segment file size are patched, and the original
                   bytes are zeroed. Relocations still address the decoded bytes.
  <stem>.<case>.o  hostile variants of <stem>.z.o (see CASES), each of which
                   must be rejected with XXSYM_E_BAD_FORMAT.
  <stem>.zdup.o    <stem>.z.o plus a second, undecodable "__zdebug_info" (an
                   unmapped __DWARF section such as __debug_names renamed): the
                   concatenating reader rejects it, keep-first mode ignores it.
And fat (universal) files of the 64-bit x86_64 DW5 O0 and arm64 DW4 O2 slices:
  fat.plain.o, fat.z.o (slice 0 = x86_64, slice 1 = arm64).
Not covered: big-endian Mach-O (no local toolchain emits a big-endian Mach-O
object; the reader's byte order handling is shared with the plain path).
"""
import struct
import sys
import zlib
from pathlib import Path

MAPPED = {'abbrev', 'info', 'types', 'str', 'str_offs', 'line', 'line_str', 'addr', 'loc', 'loclists',
          'ranges', 'rnglists', 'frame'}
CASES = ['ztrunc', 'zbadsize', 'zbadmagic', 'zeof', 'zhuge', 'zshort', 'zbadstream', 'zlinetrunc']
ALIASES = {'__zdebug_str_off', '__zdebug_line_st', '__zdebug_loclist', '__zdebug_rnglist'}
# Inputs that must produce these compressed sections (the test would otherwise not exercise them).
REQUIRED = {'macho__arm64-apple-macos11__dw5__O2': ALIASES,
            'macho__x86_64-apple-macos11__dw5__O0': {'__zdebug_str_off', '__zdebug_line_st'}}
FAT = ('macho__x86_64-apple-macos11__dw5__O0', 'macho__arm64-apple-macos11__dw4__O2')
LC_SEGMENT, LC_SEGMENT_64 = 0x1, 0x19


class Layout:
    """Field offsets of one thin little-endian Mach-O (32- or 64-bit)."""
    def __init__(self, data):
        magic = struct.unpack_from('<I', data, 0)[0]
        if magic == 0xfeedfacf:
            self.is64, self.header, self.segment_cmd, self.segment_header, self.section_size = True, 32, LC_SEGMENT_64, 72, 80
        elif magic == 0xfeedface:
            self.is64, self.header, self.segment_cmd, self.segment_header, self.section_size = False, 28, LC_SEGMENT, 56, 68
        else:
            raise SystemExit('expected a thin little-endian Mach-O')
        self.word = '<Q' if self.is64 else '<I'

    def nsects_at(self, segment):
        return segment + (64 if self.is64 else 48)

    def fileoff_at(self, segment):
        return segment + (40 if self.is64 else 32)

    def filesize_at(self, segment):
        return segment + (48 if self.is64 else 36)

    def size_at(self, section):
        return section + (40 if self.is64 else 36)

    def offset_at(self, section):
        return section + (48 if self.is64 else 40)


def sections(data, layout):
    ncmds = struct.unpack_from('<I', data, 16)[0]
    offset = layout.header
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from('<2I', data, offset)
        if cmd == layout.segment_cmd:
            nsects = struct.unpack_from('<I', data, layout.nsects_at(offset))[0]
            for index in range(nsects):
                yield offset + layout.segment_header + index * layout.section_size, offset
        offset += cmdsize


def name_of(data, at):
    return bytes(data[at:at + 16]).rstrip(b'\0').decode('ascii'), bytes(data[at + 16:at + 32]).rstrip(b'\0').decode('ascii')


def read_size(data, layout, at):
    return struct.unpack_from(layout.word, data, layout.size_at(at))[0]


def write_size(data, layout, at, value):
    struct.pack_into(layout.word, data, layout.size_at(at), value)


def append(data, payload):
    while len(data) % 4:
        data.append(0)
    offset = len(data)
    data += payload
    return offset


def compress(original):
    data = bytearray(original)
    layout = Layout(data)
    patched = {}
    segments = set()
    for at, segment in list(sections(data, layout)):
        name, segname = name_of(data, at)
        if segname != '__DWARF' or not name.startswith('__debug_') or name[8:] not in MAPPED:
            continue
        size = read_size(data, layout, at)
        offset = struct.unpack_from('<I', data, layout.offset_at(at))[0]
        if size == 0:
            continue
        raw = bytes(data[offset:offset + size])
        payload = b'ZLIB' + struct.pack('>Q', size) + zlib.compress(raw, 9)
        new_offset = append(data, payload)
        data[offset:offset + size] = bytes(size)
        new_name = ('__zdebug_' + name[8:])[:16].encode('ascii')
        data[at:at + 16] = new_name + bytes(16 - len(new_name))
        write_size(data, layout, at, len(payload))
        struct.pack_into('<I', data, layout.offset_at(at), new_offset)
        patched[new_name.decode('ascii')] = (at, new_offset, len(payload))
        segments.add(segment)
    fix_segments(data, layout, segments)
    return data, patched, layout


def fix_segments(data, layout, segments):
    # The object's single segment must still cover every section's file bytes.
    for segment in segments:
        fileoff = struct.unpack_from(layout.word, data, layout.fileoff_at(segment))[0]
        struct.pack_into(layout.word, data, layout.filesize_at(segment), len(data) - fileoff)


def variant(z, patched, layout, case):
    data = bytearray(z)
    at, offset, size = patched['__zdebug_info']
    if case == 'ztrunc':          # zlib stream cut in half, header still claims the full size
        write_size(data, layout, at, 12 + (size - 12) // 2)
    elif case == 'zbadsize':      # advertised size one byte larger than the stream decodes to
        decoded = struct.unpack_from('>Q', data, offset + 4)[0]
        struct.pack_into('>Q', data, offset + 4, decoded + 1)
    elif case == 'zbadmagic':
        data[offset:offset + 4] = b'ZLIX'
    elif case == 'zeof':          # file ends inside the __zdebug_info payload (later payloads are lost too)
        del data[offset + size // 2:]
    elif case == 'zhuge':         # advertised size above the reader's 512 MiB section limit
        struct.pack_into('>Q', data, offset + 4, 1 << 40)
    elif case == 'zshort':        # shorter than the 12-byte header
        write_size(data, layout, at, 8)
    elif case == 'zbadstream':    # invalid zlib header bytes
        data[offset + 12:offset + 14] = b'\xff\xff'
    elif case == 'zlinetrunc':    # only __zdebug_line is damaged: its stream cut in half
        line_at, _line_offset, line_size = patched['__zdebug_line']
        write_size(data, layout, line_at, 12 + (line_size - 12) // 2)
    return data


def duplicate_info(z, layout):
    """Rename the first unmapped __DWARF section (__debug_names/__apple_*) to a
    second "__zdebug_info" whose payload has a valid header but no zlib stream."""
    data = bytearray(z)
    for at, segment in sections(data, layout):
        name, segname = name_of(data, at)
        if segname == '__DWARF' and not name.startswith('__zdebug_') and (name.startswith('__apple_') or name == '__debug_names'):
            payload = b'ZLIB' + struct.pack('>Q', 64) + b'\xff' * 16
            new_offset = append(data, payload)
            data[at:at + 16] = b'__zdebug_info' + bytes(3)
            write_size(data, layout, at, len(payload))
            struct.pack_into('<I', data, layout.offset_at(at), new_offset)
            # The renamed section must come after the valid __zdebug_info.
            fix_segments(data, layout, {segment})
            return data
    raise SystemExit('no unmapped __DWARF section to turn into a duplicate __zdebug_info')


def fat(slices):
    """Universal file (big-endian fat header, 4 KiB aligned slices)."""
    header = struct.pack('>2I', 0xcafebabe, len(slices))
    entries = b''
    body = bytearray()
    offset = 4096
    for data in slices:
        cputype, cpusubtype = struct.unpack_from('<2I', data, 4)
        entries += struct.pack('>5I', cputype, cpusubtype, offset + len(body), len(data), 12)
        body += data
        while len(body) % 4096:
            body.append(0)
    out = bytearray(header + entries)
    out += bytes(offset - len(out))
    return bytes(out + body)


def main():
    if len(sys.argv) < 3:
        raise SystemExit('usage: make_zdebug_macho.py <out-dir> <input.o>...')
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    built = {}
    for source in map(Path, sys.argv[2:]):
        stem = source.stem
        original = source.read_bytes()
        z, patched, layout = compress(original)
        if '__zdebug_info' not in patched or '__zdebug_line' not in patched:
            raise SystemExit(f'{source}: no __debug_info/__debug_line to compress')
        missing = REQUIRED.get(stem, set()) - set(patched)
        if missing:
            raise SystemExit(f'{source}: expected compressed sections missing: {sorted(missing)}')
        (out / f'{stem}.plain.o').write_bytes(original)
        (out / f'{stem}.z.o').write_bytes(z)
        for case in CASES:
            (out / f'{stem}.{case}.o').write_bytes(variant(z, patched, layout, case))
        (out / f'{stem}.zdup.o').write_bytes(duplicate_info(z, layout))
        built[stem] = (original, bytes(z))
        print(stem, '64-bit' if layout.is64 else '32-bit', ' '.join(sorted(patched)))
    if all(stem in built for stem in FAT):
        (out / 'fat.plain.o').write_bytes(fat([built[stem][0] for stem in FAT]))
        (out / 'fat.z.o').write_bytes(fat([built[stem][1] for stem in FAT]))
        print('fat', ' + '.join(FAT))
    (out / 'zdebug.stamp').write_text('ok\n')


if __name__ == '__main__':
    main()
