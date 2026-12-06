# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
"""Offline DWARF indexed-data regression. Oracle: an independent ELF table walk.

No DWARF reader, provider sizes, llvm-nm or llvm-readobj supplies expected data.
Clang and lld build two real C/C++ CUs at test time; llvm-dwp packages split CUs.
Hand-encoded fixtures cover GNU indexes and expressions that must be rejected.
"""
from pathlib import Path
import json
import os
import shutil
import struct
import subprocess
import sys

NO_WINDOW = getattr(subprocess, 'CREATE_NO_WINDOW', 0)


def run(args, cwd=None):
    p = subprocess.run([str(x) for x in args], capture_output=True, text=True, cwd=cwd,
                       creationflags=NO_WINDOW, timeout=600)
    assert p.returncode == 0, (args, p.returncode, p.stdout[-6000:], p.stderr[-6000:])
    return p.stdout


def elf_symbols(path):
    """Independent ELF32/64, either endian; defined STT_OBJECT symbols only."""
    data = Path(path).read_bytes()
    if data[:4] != b'\x7fELF':
        return None
    bits, order = data[4:6]
    e = '<' if order == 1 else '>'
    file_type, = struct.unpack_from(e + 'H', data, 16)
    if bits == 2:
        shoff, = struct.unpack_from(e + 'Q', data, 40)
        shentsize, shnum, _ = struct.unpack_from(e + 'HHH', data, 58)
        fmt = e + 'IIQQQQIIQQ'
    else:
        shoff, = struct.unpack_from(e + 'I', data, 32)
        shentsize, shnum, _ = struct.unpack_from(e + 'HHH', data, 46)
        fmt = e + 'IIIIIIIIII'
    headers = [struct.unpack_from(fmt, data, shoff + i * shentsize) for i in range(shnum)]
    result = {}
    for h in headers:
        if h[1] not in (2, 11):
            continue
        strings = headers[h[6]]
        for at in range(h[4], h[4] + h[5], h[9]):
            if bits == 2:
                name, info, _, section, address, size = struct.unpack_from(e + 'IBBHQQ', data, at)
            else:
                name, address, size, info, _, section = struct.unpack_from(e + 'IIIBBH', data, at)
            if info & 15 != 1 or section == 0:
                continue
            if file_type == 1 and section < len(headers):
                address += headers[section][3]
            start = strings[4] + name
            raw = data[start:data.index(b'\0', start)].decode('utf-8', 'replace')
            result[raw] = (address, size)
    return result


def rows(text):
    result = {'M': {}, 'S': {}}
    for line in text.splitlines():
        fields = line.split('\t')
        if fields[0] in result:
            kind, raw, name, addr, size = fields
            assert raw not in result[kind], ('duplicate', line)
            result[kind][raw] = (int(addr, 16), int(size), name)
    assert result['M'] == result['S'], result
    return result['M']


def build(folder, llvm, opt, split):
    folder.mkdir(parents=True, exist_ok=True)
    source = Path(__file__).resolve().parent
    for name in ('a.c', 'b.cpp'):
        shutil.copyfile(source / name, folder / name)
        run([llvm / 'clang.exe', '-target', 'x86_64-linux-gnu', '-gdwarf-5', f'-O{opt}',
             '-fPIC', '-fdebug-compilation-dir=.', *(['-gsplit-dwarf'] if split else []),
             *(['-fno-rtti'] if name.endswith('.cpp') else []),
             '-c', name, '-o', name[0] + '.o'], folder)
    run([llvm / 'ld.lld.exe', '-shared', 'a.o', 'b.o', '-o', 'fixture.so'], folder)
    if split:
        run([llvm / 'llvm-dwp.exe', 'a.dwo', 'b.dwo', '-o', 'fixture.so.dwp'], folder)
    return folder / 'fixture.so'


def u(value):
    out = bytearray()
    while True:
        byte = value & 127
        value >>= 7
        out.append(byte | (128 if value else 0))
        if not value:
            return bytes(out)


def ab(code, tag, children, attrs):
    return u(code) + u(tag) + bytes([children]) + b''.join(u(a) + u(f) for a, f in attrs) + b'\0\0'


def elf(sections):
    names = b'\0' + b''.join(n.encode() + b'\0' for n, _ in sections) + b'.shstrtab\0'
    data = bytearray(64)
    headers = []
    for name, payload in [('', b'')] + sections + [('.shstrtab', names)]:
        at = len(data)
        data.extend(payload)
        headers.append(struct.pack('<IIQQQQIIQQ', names.index(name.encode() + b'\0') if name else 0,
                                   0 if not name else 3 if name == '.shstrtab' else 1,
                                   6 if name == '.text' else 0, 0, at, len(payload), 0, 0, 1, 0))
    shoff = len(data)
    data.extend(b''.join(headers))
    data[:64] = b'\x7fELF' + bytes([2, 1, 1, 0]) + bytes(8) + struct.pack(
        '<HHIQQQIHHHHHH', 1, 62, 1, 0, 0, shoff, 0, 64, 0, 0, 64, len(headers), len(headers) - 1)
    return bytes(data)


def synthetic(folder, version=5, gnu=False, missing=False):
    folder.mkdir(parents=True, exist_ok=True)
    base = 24  # second address contribution, not section zero or first header
    abbrev = ab(1, 0x11, 1, [(0x13, 5), (0x2133 if gnu else 0x73, 0x17)])
    abbrev += ab(2, 0x24, 0, [(3, 8), (0x0b, 0x0b), (0x3e, 0x0b)])
    abbrev += ab(3, 0x34, 0, [(3, 8), (0x49, 0x13), (2, 0x18)]) + b'\0'
    head = struct.pack('<HIB', 4, 0, 8) if version == 4 else struct.pack('<HBBI', 5, 1, 8, 0)
    body = bytearray(head + b'\1' + struct.pack('<HI', 2, base))
    type_ref = 4 + len(body)
    body += b'\2int\0\4\5'
    expressions = {
        'direct': b'\3' + struct.pack('<Q', 0x110),
        'indexed': b'\xa1\0',
        'gnu_indexed': b'\xfb\1',
        'multibyte': b'\xa1' + u(130),
        'constant': b'\xa2\0',
        'gnu_constant': b'\xfc\0',
        'addr_tls': b'\3' + struct.pack('<Q', 0x110) + b'\x9b',
        'indexed_tls': b'\xa1\0\x9b',
        'const_tls': b'\xa2\0\x9b',
        'gnu_const_tls': b'\xfc\0\xe0',
        'stack_value': b'\xa1\0\x9f',
        'trailing_nop': b'\xa1\0\x96',
        'trailing_byte': b'\xa1\0\0',
        'deref': b'\xa1\0\6',
        'truncated': b'\xa1\x80',
        'overflow': b'\xa1' + b'\xff' * 10 + b'\x01',
        'out_of_range': b'\xa1' + u(0xffffffffffffffff),
        'off_end': b'\xa1' + u(131),
        'empty': b'',
    }
    for name, expr in expressions.items():
        body += b'\3' + name.encode() + b'\0' + struct.pack('<I', type_ref) + u(len(expr)) + expr
    body += b'\0'
    addr = struct.pack('<IHBBQ', 12, 5, 8, 0, 0xdead)
    addr += struct.pack('<IHBB', 4 + 131 * 8, 5, 8, 0)
    addr += b''.join(struct.pack('<Q', 0x120 if i == 0 else 0x130 if i == 1 else 0x140 if i == 130 else 0)
                     for i in range(131))
    sections = [('.text', bytes(0x200)), ('.debug_abbrev', abbrev),
                ('.debug_info', struct.pack('<I', len(body)) + body)]
    if not missing:
        sections.append(('.debug_addr', addr))
    path = folder / 'fixture.elf'
    path.write_bytes(elf(sections))
    return path, {name: (address, 0 if name == 'direct' else 4) for name, address in
                  [('direct', 0x110)] + ([] if missing else [('indexed', 0x120), ('gnu_indexed', 0x130), ('multibyte', 0x140)])}


def main(exe, work, llvm):
    work.mkdir(parents=True, exist_ok=True)
    log = []
    total = images = 0
    paths = []
    for opt in (0, 2):
        plain = build(work / f'O{opt}-plain', llvm, opt, False)
        loose = build(work / f'O{opt}-loose', llvm, opt, True)
        package = work / f'O{opt}-package'
        package.mkdir(exist_ok=True)
        for name in ('fixture.so', 'fixture.so.dwp'):
            shutil.copyfile(loose.parent / name, package / name)
        (loose.parent / 'fixture.so.dwp').unlink()
        reference = None
        for path in (plain, loose, package / 'fixture.so'):
            expected = elf_symbols(path)
            assert expected and len(expected) == 12, expected
            text = run([exe, 'check', path], path.parent)
            log.append(text)
            actual = rows(text)
            assert {k: v[:2] for k, v in actual.items()} == expected, (path, actual, expected)
            if reference is not None:
                assert actual == reference, (path, actual, reference)
            reference = actual
            names = {name: name for name in ('c_global', 'c_array', 'c_record', 'c_pointer', 'c_static')}
            names.update({'_ZN6sample5valueE': 'sample::value', '_ZN6sample6matrixE': 'sample::matrix',
                          '_ZN6sample5smallE': 'sample::small',
                          '_ZN6sample6Holder6memberE': 'sample::Holder::member',
                          '_ZN6sample6objectE': 'sample::object',
                          '_ZTVN6sample7VirtualE': 'vtable for sample::Virtual',
                          # Current demangler retains this internal-linkage name.
                          '_ZN6sampleL6hiddenE': '_ZN6sampleL6hiddenE'})
            assert {k: v[2] for k, v in actual.items()} == names, (path, actual, names)
            total += len(expected)
            images += 1
            paths.append(path)
    synthetic_symbols = synthetic_cases = 0
    for version, gnu, missing in ((5, False, False), (4, True, False), (5, False, True)):
        path, expected = synthetic(work / f'synthetic-{version}-{int(missing)}', version, gnu, missing)
        text = run([exe, 'check', path], path.parent)
        log.append(text)
        assert {k: v[:2] for k, v in rows(text).items()} == expected, (path, text, expected)
        synthetic_cases += 1
        synthetic_symbols += len(expected)
    if os.environ.get('XXSYMBOLS_ADDRX_OOM') == '1':
        for path in paths[:3]:
            text = run([exe, 'oom', path], path.parent)
            print(text, end='')
            log.append(text)
    summary = dict(real_images=images, real_symbols=total, module_space_symbol_checks=total * 2,
                   synthetic_cases=synthetic_cases, synthetic_symbols=synthetic_symbols,
                   rejected_expressions=19 * synthetic_cases - synthetic_symbols)
    (work / 'oracle.json').write_text(json.dumps(summary, indent=2) + '\n')
    (work / 'api.log').write_text(''.join(log))
    print('ADDRX_ORACLE: ' + ' '.join(f'{k}={v}' for k, v in summary.items()))


if __name__ == '__main__':
    main(Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]))
