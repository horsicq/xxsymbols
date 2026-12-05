# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
"""Synthesize big-endian (PowerPC) Mach-O executables with __zdebug_* sections.

No current toolchain emits big-endian Mach-O (LLVM dropped PowerPC Darwin; Zig
clang rejects powerpc-apple-* triples). The inputs are therefore real
big-endian DWARF from a linked 32-bit PowerPC ELF:

  zig clang -target powerpc-linux-gnu -O0 -g -gdwarf-<4|5> -ffreestanding -fno-pic
            -fdebug-compilation-dir=. -c ppc32be.c -o ppc<v>.o
  ld.lld -e start --no-dynamic-linker -static ppc<v>.o -o ppc32be_dw<v>.elf

(Zig 0.16.0 clang 21.1.0, LLVM 22.1.8 ld.lld). Linked DWARF needs no
relocations. This script copies .text/.data and every .debug_* section into
a thin big-endian Mach-O (MH_MAGIC 0xfeedface stored big-endian, CPU_TYPE_POWERPC,
MH_EXECUTE) at the same virtual addresses:

  <stem>.plain.o   __DWARF "__debug_*" sections (16-byte Mach-O names)
  <stem>.z.o       the same sections as zlib-gnu "__zdebug_*" ("ZLIB" + big-endian
                   u64 size + zlib), names cut to 16 bytes ("__zdebug_str_off",
                   "__zdebug_line_st")
  <stem>.<case>.o  damaged twins of .z.o (same cases as make_zdebug_macho.py),
                   each must fail with XXSYM_E_BAD_FORMAT
  <stem>.expect    the independent oracle, from the ELF symbol table and the
                   marked source lines (never from DWARF):
                     FUNC <name> <rva> <size> <line>
                     DATA <name> <rva>
                     STATIC <function> <variable> <rva>   (DW_OP_addr local)
                     LINE <file> <line> <function>         (a row inside it)
RVAs are relative to the __TEXT vmaddr (the module's preferred base).
"""
import struct
import sys
import zlib
from pathlib import Path

TEXT_BASE = 0x10010000
CPU_TYPE_POWERPC = 18
CASES = ['ztrunc', 'zbadsize', 'zbadmagic', 'zeof', 'zhuge', 'zshort', 'zbadstream', 'zlinetrunc']


def elf_sections(data):
    assert data[:4] == b'\x7fELF' and data[4] == 1 and data[5] == 2, 'expected ELF32 big-endian'
    shoff, = struct.unpack_from('>I', data, 32)
    shentsize, shnum, shstrndx = struct.unpack_from('>HHH', data, 46)
    headers = [struct.unpack_from('>10I', data, shoff + i * shentsize) for i in range(shnum)]
    names = headers[shstrndx]
    result = {}
    for h in headers:
        name_at = names[4] + h[0]
        name = data[name_at:data.index(b'\0', name_at)].decode()
        result[name] = dict(type=h[1], flags=h[2], addr=h[3], offset=h[4], size=h[5], link=h[6], entsize=h[9],
                            bytes=b'' if h[1] == 8 else data[h[4]:h[4] + h[5]])
    return result


def elf_symbols(data, sections):
    symtab = sections['.symtab']
    strtab = sections['.strtab']['bytes']
    result = {}
    for at in range(0, len(symtab['bytes']), 16):
        name, value, size, info, _other, shndx = struct.unpack_from('>IIIBBH', symtab['bytes'], at)
        if not name:
            continue
        text = strtab[name:strtab.index(b'\0', name)].decode()
        result[text] = (value, size, info & 15)
    return result


def macho(sections, compress, mutate=None):
    """One thin big-endian 32-bit Mach-O. Returns bytes."""
    text, data, bss = sections['.text'], sections['.data'], sections['.bss']
    dwarf = []
    for name in ('.debug_info', '.debug_abbrev', '.debug_line', '.debug_str', '.debug_str_offsets', '.debug_addr',
                 '.debug_line_str', '.debug_frame', '.debug_ranges', '.debug_rnglists', '.debug_loclists', '.debug_loc'):
        if name in sections and sections[name]['size']:
            raw = sections[name]['bytes']
            if compress:
                payload = b'ZLIB' + struct.pack('>Q', len(raw)) + zlib.compress(raw, 9)
                macho_name = ('__zdebug_' + name[7:])[:16]
            else:
                payload = raw
                macho_name = ('__debug_' + name[7:])[:16]
            dwarf.append([macho_name, payload])
    if mutate:
        mutate(dwarf)
    ncmds = 3
    sizeofcmds = (56 + 68) + (56 + 2 * 68) + (56 + len(dwarf) * 68)
    header = 28
    at = header + sizeofcmds
    at = (at + 15) & ~15
    text_off = at
    at += len(text['bytes'])
    at = (at + 15) & ~15
    data_off = at
    at += len(data['bytes'])
    offsets = []
    for _name, payload in dwarf:
        at = (at + 3) & ~3
        offsets.append(at)
        at += len(payload)
    total = at
    out = bytearray(total)
    struct.pack_into('>7I', out, 0, 0xfeedface, CPU_TYPE_POWERPC, 0, 2, ncmds, sizeofcmds, 0)
    cmd = header

    def segment(name, vmaddr, vmsize, fileoff, filesize, sects):
        nonlocal cmd
        struct.pack_into('>II16sIIIIIIII', out, cmd, 1, 56 + 68 * len(sects), name.encode(), vmaddr, vmsize, fileoff,
                         filesize, 7, 5, len(sects), 0)
        at = cmd + 56
        for sectname, addr, size, offset, flags in sects:
            struct.pack_into('>16s16sIIIIIIIII', out, at, sectname.encode(), name.encode(), addr, size, offset, 2, 0, 0,
                             flags, 0, 0)
            at += 68
        cmd = at

    text_end = text['addr'] + text['size']
    segment('__TEXT', TEXT_BASE, ((text_end - TEXT_BASE) + 0xfff) & ~0xfff, 0, text_off + len(text['bytes']),
            [('__text', text['addr'], text['size'], text_off, 0x80000400)])
    data_base = data['addr'] & ~0xfff
    data_end = max(data['addr'] + data['size'], bss['addr'] + bss['size'])
    segment('__DATA', data_base, ((data_end - data_base) + 0xfff) & ~0xfff, data_off, len(data['bytes']),
            [('__data', data['addr'], data['size'], data_off, 0), ('__bss', bss['addr'], bss['size'], 0, 1)])
    dwarf_base = ((data_end + 0xfff) & ~0xfff)
    dwarf_off = offsets[0] if offsets else total
    segment('__DWARF', dwarf_base, ((total - dwarf_off) + 0xfff) & ~0xfff, dwarf_off, total - dwarf_off,
            [(name, dwarf_base + offset - dwarf_off, len(payload), offset, 0) for (name, payload), offset in zip(dwarf, offsets)])
    assert cmd == header + sizeofcmds
    out[text_off:text_off + len(text['bytes'])] = text['bytes']
    out[data_off:data_off + len(data['bytes'])] = data['bytes']
    for (_name, payload), offset in zip(dwarf, offsets):
        out[offset:offset + len(payload)] = payload
    return bytes(out), dict(zip((n for n, _ in dwarf), zip(offsets, (len(p) for _, p in dwarf))))


def section_header_at(data, wanted):
    """File offset of the 68-byte section header named wanted."""
    ncmds, = struct.unpack_from('>I', data, 16)
    at = 28
    for _ in range(ncmds):
        cmd, size = struct.unpack_from('>II', data, at)
        nsects, = struct.unpack_from('>I', data, at + 48)
        for i in range(nsects):
            sect = at + 56 + i * 68
            if data[sect:sect + 16].rstrip(b'\0').decode() == wanted:
                return sect
        at += size
    raise SystemExit('no section ' + wanted)


def variant(z, layout, case):
    data = bytearray(z)
    info_header = section_header_at(data, '__zdebug_info')
    offset, size = layout['__zdebug_info']
    if case == 'ztrunc':
        struct.pack_into('>I', data, info_header + 36, 12 + (size - 12) // 2)
    elif case == 'zbadsize':
        decoded, = struct.unpack_from('>Q', data, offset + 4)
        struct.pack_into('>Q', data, offset + 4, decoded + 1)
    elif case == 'zbadmagic':
        data[offset:offset + 4] = b'ZLIX'
    elif case == 'zeof':
        del data[offset + size // 2:]
    elif case == 'zhuge':
        struct.pack_into('>Q', data, offset + 4, 1 << 40)
    elif case == 'zshort':
        struct.pack_into('>I', data, info_header + 36, 8)
    elif case == 'zbadstream':
        data[offset + 12:offset + 14] = b'\xff\xff'
    elif case == 'zlinetrunc':
        line_header = section_header_at(data, '__zdebug_line')
        _line_offset, line_size = layout['__zdebug_line']
        struct.pack_into('>I', data, line_header + 36, 12 + (line_size - 12) // 2)
    return bytes(data)


def source_line(source, marker):
    for number, text in enumerate(source.splitlines(), 1):
        if marker in text:
            return number
    raise SystemExit('marker not found: ' + marker)


def main():
    if len(sys.argv) < 4:
        raise SystemExit('usage: be_macho.py <out-dir> <source.c> <input.elf>...')
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    source = Path(sys.argv[2]).read_text()
    for path in map(Path, sys.argv[3:]):
        raw = path.read_bytes()
        sections = elf_sections(raw)
        symbols = elf_symbols(raw, sections)
        stem = 'macho_be_' + path.stem
        plain, _ = macho(sections, False)
        z, layout = macho(sections, True)
        assert '__zdebug_info' in layout and '__zdebug_line' in layout
        (out / f'{stem}.plain.o').write_bytes(plain)
        (out / f'{stem}.z.o').write_bytes(z)
        for case in CASES:
            (out / f'{stem}.{case}.o').write_bytes(variant(z, layout, case))
        lines = []
        for name, marker in (('add', 'int add('), ('start', 'int start(')):
            value, size, kind = symbols[name]
            assert kind == 2, name
            lines.append(f'FUNC {name} {value - TEXT_BASE:x} {size:x} {source_line(source, marker)}')
        value, _size, kind = symbols['g_value']
        assert kind == 1
        version, = struct.unpack_from('>H', sections['.debug_info']['bytes'], 4)
        if version < 5:
            # DWARF 5 globals use DW_OP_addrx; the provider lists only DW_OP_addr
            # globals as data symbols (pre-existing, byte-order independent).
            lines.append(f'DATA g_value {value - TEXT_BASE:x}')
        value, _size, _kind = symbols['add.counter']
        lines.append(f'STATIC add counter {value - TEXT_BASE:x}')
        lines.append(f'LINE ppc32be.c {source_line(source, "return c * g_value")} add')
        lines.append(f'LINE ppc32be.c {source_line(source, "return add(1, 2)")} start')
        (out / f'{stem}.expect').write_text('\n'.join(lines) + '\n')
        print(stem, ' '.join(sorted(layout)))
    (out / 'be_macho.stamp').write_text('ok\n')


if __name__ == '__main__':
    main()
