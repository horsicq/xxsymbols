# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
"""Round-4 split-DWARF checks: compressed .dwp packages, diagnostics, loose
.dwo files with type units, and the companion probe cache.

usage: dwarf_r4_split.py <mode> <test_dwarf_r4.exe> <inline_instances.exe> <work dir> <llvm bin dir> <real dwp dir>
  mode: packages | loose | probe | probe-backslash | snapshot | unit
Oracles are independent of the provider: synthetic fixtures carry their own
expected inline instances (dwp_regressions.fixture), compressed packages must
answer exactly like their uncompressed twins, and compiled type-unit fixtures
are checked against the ELF symbol table and an equivalent single-unit build.
"""
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import dwp_regressions as R  # noqa: E402

SHF_COMPRESSED = 0x800


def run(args, cwd=None, check=True):
    p = subprocess.run([str(a) for a in args], capture_output=True, text=True, cwd=cwd,
                       creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    if check and p.returncode:
        raise AssertionError((args, p.stdout[-3000:], p.stderr[-3000:]))
    return p


def dump(exe, path, max_input=0, search='', debug_path='', cwd=None):
    text = run([exe, 'dump', path, max_input, search, debug_path], cwd=cwd).stdout
    lines = text.splitlines()
    status = int(lines[0].split('\t')[1])
    diagnostics = [l.split('\t', 2)[2] for l in lines if l.startswith('D\t')]
    answers = [l for l in lines if l.startswith(('S\t', 'L\t'))]
    return status, diagnostics, answers


def elf_read(data):
    """Sections (name, payload, flags) of a little-endian ELF64 file."""
    shoff, = struct.unpack_from('<Q', data, 40)
    shentsize, shnum, shstrndx = struct.unpack_from('<HHH', data, 58)
    headers = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * shentsize) for i in range(shnum)]
    names = headers[shstrndx]
    out = []
    for h in headers[1:]:
        at = names[4] + h[0]
        name = data[at:data.index(b'\0', at)].decode()
        if name == '.shstrtab':
            continue
        out.append((name, bytes(data[h[4]:h[4] + h[5]]), h[2]))
    return out


def elf_write(sections):
    """Like dwp_regressions.elf, with explicit section flags."""
    names = b'\0' + b''.join(n.encode() + b'\0' for n, _, _ in sections) + b'.shstrtab\0'
    rows = [('', b'', 0)] + list(sections) + [('.shstrtab', names, 0)]
    data = bytearray(64)
    headers = []
    for name, payload, flags in rows:
        at = len(data)
        data.extend(payload)
        headers.append(struct.pack('<IIQQQQIIQQ', names.index(name.encode() + b'\0') if name else 0,
                                   0 if not name else 3 if name == '.shstrtab' else 1, flags, 0, at, len(payload), 0, 0, 1, 0))
    while len(data) % 8:
        data.append(0)
    shoff = len(data)
    data.extend(b''.join(headers))
    data[:64] = b'\x7fELF' + bytes([2, 1, 1, 0]) + bytes(8) + struct.pack('<HHIQQQIHHHHHH', 1, 62, 1, 0, 0, shoff, 0, 64, 0, 0,
                                                                         64, len(rows), len(rows) - 1)
    return bytes(data)


def shf_zlib(payload):
    return struct.pack('<IIQQ', 1, 0, len(payload), 1) + zlib.compress(payload, 9)


def zstd_raw(payload):
    """A valid zstd frame made of raw (stored) blocks: single segment, 8-byte
    content size, no checksum. Python 3.13 has no zstd encoder."""
    out = bytearray(struct.pack('<IB', 0xFD2FB528, 0xE0) + struct.pack('<Q', len(payload)))
    at = 0
    while True:
        chunk = payload[at:at + 131072]
        at += len(chunk)
        last = at >= len(payload)
        header = (len(chunk) << 3) | (0 << 1) | int(last)
        out += struct.pack('<I', header)[:3] + chunk
        if last:
            return bytes(out)


def shf_zstd(payload):
    return struct.pack('<IIQQ', 2, 0, len(payload), 1) + zstd_raw(payload)


def gnu_zlib(payload):
    return b'ZLIB' + len(payload).to_bytes(8, 'big') + zlib.compress(payload, 9)


def recompress(package, mode, corrupt=False):
    out = []
    for name, payload, flags in elf_read(package):
        if name.startswith('.debug_'):
            if mode in ('shf', 'zstd'):
                payload, flags = (shf_zlib if mode == 'shf' else shf_zstd)(payload), flags | SHF_COMPRESSED
            else:
                payload, name = gnu_zlib(payload), '.z' + name[1:]
            if corrupt and name.endswith('info.dwo'):
                head = 24 if mode in ('shf', 'zstd') else 12
                payload = payload[:head] + b'\xff\xff' + payload[head + 2:]
        out.append((name, payload, flags))
    return elf_write(out)


def folder_copy(source, target, package=True):
    target.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source / 'fixture.so', target / 'fixture.so')
    if package:
        shutil.copyfile(source / 'fixture.so.dwp', target / 'fixture.so.dwp')
    return target / 'fixture.so'


def packages(exe, inline_exe, work, llvm, real):
    checks = instances = 0
    # 1. Synthetic v2/v5 packages: SHF_COMPRESSED (ELF compression header) and GNU .zdebug_*.dwo.
    for version in (4, 5):
        plain, expected = R.fixture(work / f'v{version}-plain', n=3, version=version)
        reference = dump(exe, plain)
        assert reference[0] == 0 and not reference[1] and len(reference[2]) >= 3, reference
        for mode in ('shf', 'zstd', 'gnu'):
            target = work / f'v{version}-{mode}'
            path = folder_copy(plain.parent, target)
            (target / 'fixture.so.dwp').write_bytes(recompress((plain.parent / 'fixture.so.dwp').read_bytes(), mode))
            instances += R.check(inline_exe, path, expected)
            result = dump(exe, path)
            assert result == reference, (mode, version, result[:2])
            checks += 2
    # 2. A real llvm-dwp package compressed by llvm-objcopy (zlib, and zstd when supported).
    real_so = real / 'fixture.so'
    reference = dump(exe, real_so)
    ref_instances = run([inline_exe, 'dump', 'dwarf', real_so]).stdout
    formats = []
    for fmt in ('zlib', 'zstd'):
        target = work / f'real-{fmt}'
        path = folder_copy(real, target, package=False)
        p = run([llvm / 'llvm-objcopy.exe', f'--compress-debug-sections={fmt}', real / 'fixture.so.dwp', target / 'fixture.so.dwp'],
                check=False)
        if p.returncode:
            # This LLVM build has no zlib/zstd: compress every .debug_* section of
            # the real llvm-dwp package with the same SHF_COMPRESSED layout here.
            print(f'real {fmt}: llvm-objcopy cannot compress ({p.stderr.strip()[:90]}); compressed by this script')
            (target / 'fixture.so.dwp').write_bytes(recompress((real / 'fixture.so.dwp').read_bytes(), 'shf' if fmt == 'zlib' else 'zstd'))
            fmt += '(script)'
        flags = [f for n, _, f in elf_read((target / 'fixture.so.dwp').read_bytes()) if n.startswith('.debug_')]
        assert flags and all(f & SHF_COMPRESSED for f in flags), flags
        assert dump(exe, path) == reference, fmt
        assert run([inline_exe, 'dump', 'dwarf', path]).stdout == ref_instances, fmt
        formats.append(fmt)
        checks += 3
    assert len(formats) == 2, formats
    # 3. Diagnostics: one message per skipped package; answers equal the skeleton-only module.
    plain, _ = R.fixture(work / 'diag-plain', n=2)
    skeleton = folder_copy(plain.parent, work / 'diag-skeleton', package=False)
    skeleton_answers = dump(exe, skeleton)[2]
    assert skeleton_answers != dump(exe, plain)[2]  # skeleton-only: no split functions
    cases = []
    corrupt = folder_copy(plain.parent, work / 'diag-corrupt')
    (corrupt.parent / 'fixture.so.dwp').write_bytes(recompress((plain.parent / 'fixture.so.dwp').read_bytes(), 'shf', True))
    cases.append((corrupt, 0, '', 'corrupt package'))
    truncated = folder_copy(plain.parent, work / 'diag-truncated')
    (truncated.parent / 'fixture.so.dwp').write_bytes((plain.parent / 'fixture.so.dwp').read_bytes()[:200])
    cases.append((truncated, 0, '', 'corrupt package'))
    # Decoded bytes are charged to the package budget: a 2 MiB string pool that
    # compresses to a few KiB exceeds a 1 MiB budget.
    pool, _ = R.fixture(work / 'diag-pool-plain', n=2, pool=2 * 1024 * 1024)
    large = folder_copy(pool.parent, work / 'diag-large')
    assert (large.parent / 'fixture.so.dwp').stat().st_size > large.stat().st_size
    cases.append((large, large.stat().st_size, '', 'larger than max_input_bytes'))
    bomb = folder_copy(pool.parent, work / 'diag-pool')
    (bomb.parent / 'fixture.so.dwp').write_bytes(recompress((pool.parent / 'fixture.so.dwp').read_bytes(), 'shf'))
    assert (bomb.parent / 'fixture.so.dwp').stat().st_size < 1024 * 1024
    cases.append((bomb, 1024 * 1024, '', 'package byte budget'))
    for path, limit, search, needle in cases:
        status, diagnostics, answers = dump(exe, path, limit, search)
        assert status == 0 and len(diagnostics) == 1 and needle in diagnostics[0], (path, diagnostics)
        assert str(path.parent / 'fixture.so.dwp') in diagnostics[0] or 'fixture.so.dwp' in diagnostics[0], diagnostics
        expected = skeleton_answers if path.parent.name not in ('diag-pool', 'diag-large') else dump(exe, folder_copy(pool.parent, work / 'diag-pool-skeleton', False))[2]
        assert answers == expected, (path, needle)
        checks += 2
    # The same corrupt package reached as <image>.dwp and as <search dir>/<name>.dwp
    # with a different spelling of the same directory gives one message.
    status, diagnostics, answers = dump(exe, corrupt, 0, corrupt.parent.as_posix())
    assert status == 0 and len(diagnostics) == 1 and answers == skeleton_answers, diagnostics
    checks += 1
    # Cumulative budget: <image>.dwp holds unit 0 only, the search-directory
    # package holds both; together they exceed max_input_bytes.
    one, _ = R.fixture(work / 'diag-budget-one', n=1, pool=65536)
    both, _ = R.fixture(work / 'diag-budget-both', n=2, pool=65536)
    budget = folder_copy(both.parent, work / 'diag-budget', package=False)
    shutil.copyfile(one.parent / 'fixture.so.dwp', budget.parent / 'fixture.so.dwp')
    search = work / 'diag-budget-search'
    search.mkdir(exist_ok=True)
    shutil.copyfile(both.parent / 'fixture.so.dwp', search / 'fixture.so.dwp')
    size_one = (budget.parent / 'fixture.so.dwp').stat().st_size
    size_both = (search / 'fixture.so.dwp').stat().st_size
    limit = max(size_one, size_both, budget.stat().st_size) + 16
    assert size_one + size_both > limit
    status, diagnostics, answers = dump(exe, budget, limit, search)
    assert status == 0 and len(diagnostics) == 1 and 'package byte budget' in diagnostics[0], diagnostics
    assert str(search) in diagnostics[0] or 'diag-budget-search' in diagnostics[0], diagnostics
    assert sum('\thost_0\t' in a for a in answers) == 1 and not any('\thost_1\t' in a for a in answers), answers
    status, diagnostics, answers_unlimited = dump(exe, budget, 0, search)
    assert status == 0 and not diagnostics and any('\thost_1\t' in a for a in answers_unlimited)
    checks += 3
    print(f'DWP_COMPRESSED: synthetic_versions=2 modes=SHF_COMPRESSED-zlib,SHF_COMPRESSED-zstd,zdebug real_formats={",".join(formats)} '
          f'independently_checked_instances={instances} diagnostics_cases={len(cases) + 1} checks={checks}')


def elf_functions(path):
    """STT_FUNC symbols (name -> (value, size)) of a little-endian ELF64 file."""
    data = path.read_bytes()
    shoff, = struct.unpack_from('<Q', data, 40)
    shentsize, shnum, _ = struct.unpack_from('<HHH', data, 58)
    headers = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * shentsize) for i in range(shnum)]
    out = {}
    for h in headers:
        if h[1] != 2:  # SHT_SYMTAB
            continue
        strtab = headers[h[6]]
        for at in range(h[4], h[4] + h[5], 24):
            name, info, _other, shndx, value, size = struct.unpack_from('<IBBHQQ', data, at)
            if info & 15 == 2 and size:
                start = strtab[4] + name
                out[data[start:data.index(b'\0', start)].decode()] = (value, size)
    return out


def loose(exe, inline_exe, work, llvm, real):
    del inline_exe, real
    source = Path(__file__).resolve().parent / 'type_units.cpp'
    clang = llvm / 'clang.exe'
    lld = llvm / 'ld.lld.exe'
    if not clang.exists() or not lld.exists():
        print('clang/ld.lld missing: skipped')
        return 77
    checks = 0
    for version in (4, 5):
        built = {}
        for label, extra in (('tu', ['-fdebug-types-section']), ('single', []), ('variant', ['-fdebug-types-section', '-DVARIANT=1'])):
            folder = work / f'loose-v{version}-{label}'
            folder.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, folder / 'type_units.cpp')
            run([clang, '-target', 'x86_64-linux-gnu', '-O0', '-g', f'-gdwarf-{version}', '-gsplit-dwarf', '-fPIC',
                 '-fdebug-compilation-dir=.', *extra, '-c', 'type_units.cpp', '-o', 'type_units.o'], cwd=folder)
            run([lld, '-shared', 'type_units.o', '-o', 'type_units.so'], cwd=folder)
            built[label] = folder
        sections = [n for n, _, _ in elf_read((built['tu'] / 'type_units.dwo').read_bytes())]
        assert ('.debug_types.dwo' in sections) == (version == 4), sections
        # Independent oracle: the ELF symbol table of the linked image.
        functions = elf_functions(built['tu'] / 'type_units.so')
        status, diagnostics, answers = dump(exe, built['tu'] / 'type_units.so', cwd=built['tu'])
        assert status == 0 and not diagnostics, (status, diagnostics)
        dwarf = {}
        for a in answers:
            c = a.split('\t')
            if c[0] == 'S' and int(c[1]) & 1:
                dwarf[c[2]] = (int(c[3], 16), int(c[4], 16))
        wanted = {'box_area', 'point_sum'}
        for name in wanted:
            mangled = next(k for k in functions if name in k)
            shown = next(k for k in dwarf if k.startswith(name + '('))
            assert dwarf[shown] == functions[mangled], (name, dwarf, functions)
        methods = [k for k in functions if k.startswith('_ZNK')]
        assert len(methods) == 2 and len(dwarf) == len(functions), (dwarf, functions)
        assert sorted(dwarf.values()) == sorted(functions.values()), (dwarf, functions)
        # The single-unit build (no type units) gives the same functions and lines.
        single = dump(exe, built['single'] / 'type_units.so', cwd=built['single'])
        assert single[0] == 0 and [a for a in single[2] if a.startswith('L\t')] == [a for a in answers if a.startswith('L\t')]
        single_functions = sorted(tuple(a.split('\t')[2:5]) for a in single[2] if a.startswith('S\t') and int(a.split('\t')[1]) & 1)
        assert single_functions == sorted(tuple(a.split('\t')[2:5]) for a in answers if a.startswith('S\t') and int(a.split('\t')[1]) & 1)
        # A multi-unit .dwo of another build (different DWO id): one message, skeleton-only answers.
        mismatch = work / f'loose-v{version}-mismatch'
        mismatch.mkdir(exist_ok=True)
        shutil.copyfile(built['tu'] / 'type_units.so', mismatch / 'type_units.so')
        shutil.copyfile(built['variant'] / 'type_units.dwo', mismatch / 'type_units.dwo')
        absent = work / f'loose-v{version}-absent'
        absent.mkdir(exist_ok=True)
        shutil.copyfile(built['tu'] / 'type_units.so', absent / 'type_units.so')
        status, diagnostics, mismatch_answers = dump(exe, mismatch / 'type_units.so', cwd=work)
        assert status == 0 and len(diagnostics) == 1 and 'units has 0 split compile units' in diagnostics[0], diagnostics
        assert mismatch_answers == dump(exe, absent / 'type_units.so', cwd=work)[2]
        assert not any(a.startswith('S\t') and int(a.split('\t')[1]) & 1 for a in mismatch_answers)
        checks += 7
        print(f'LOOSE_TYPE_UNITS: v{version} dwo_sections={len(sections)} functions={len(dwarf)} '
              f'elf_symtab_functions={len(functions)} lines={sum(a.startswith("L") for a in answers)} single_unit_equal=1 '
              f'mismatch_diagnostics=1')
    print(f'LOOSE_TYPE_UNITS: checks={checks}')
    return 0


def probe(exe, inline_exe, work, llvm, real, n=10000):
    del inline_exe, llvm, real
    path, _ = R.fixture(work / 'probe', n=n)
    wins = (0, n // 2, n - 1)
    # The loose twins of three units, renamed so the answers show which copy
    # won. Only those three files are written (not all n loose companions).
    wanted = {f'missing{i}.dwo' for i in wins}
    original = Path.write_bytes

    def selective(self, data):
        if self.suffix != '.dwo':
            return original(self, data)
        if self.name in wanted:
            return original(path.parent / self.name, bytes(data).replace(b'host_', b'loos_'))
        return len(data)
    Path.write_bytes = selective
    try:
        R.fixture(work / 'probe-loose', n=n, loose=True)
    finally:
        Path.write_bytes = original
    text = run([exe, 'probe', path, n, len(wins)], cwd=work).stdout
    print(text.strip())
    return 0


def probe_backslash(exe, inline_exe, work, llvm, real, n=2000):
    """Skeleton dwo names with a backslash ("sub\\misN.dwo"). Windows treats it
    as a separator, POSIX as a name character; the companions are placed
    accordingly and cache-on/off answers must be identical."""
    del inline_exe, llvm, real
    path, _ = R.fixture(work / 'probe', n=n)
    skeleton = path.read_bytes()
    assert skeleton.count(b'missing') == n
    path.write_bytes(skeleton.replace(b'missing', b'sub\\mis'))
    wins = (0, n // 2, n - 1)
    original = Path.write_bytes
    names = {f'missing{i}.dwo': i for i in wins}

    def selective(self, data):
        if self.suffix != '.dwo':
            return original(self, data)
        if self.name in names:
            i = names[self.name]
            target = work / 'sub' / f'mis{i}.dwo' if sys.platform == 'win32' else work / f'sub\\mis{i}.dwo'
            target.parent.mkdir(exist_ok=True)
            return original(target, bytes(data).replace(b'host_', b'loos_'))
        return len(data)
    Path.write_bytes = selective
    try:
        R.fixture(work / 'probe-loose', n=n, loose=True)
    finally:
        Path.write_bytes = original
    text = run([exe, 'probe', path, n, len(wins)], cwd=work).stdout
    print(text.strip().replace('PROBE_CACHE:', 'PROBE_CACHE_BACKSLASH:'))
    return 0


def snapshot(exe, inline_exe, work, llvm, real, n=20, k=15):
    """Companion published during an open (right after its directory listing)
    is missed by that open and found by a reopen."""
    del inline_exe, llvm, real
    path, _ = R.fixture(work / 'snapshot', n=n)
    staged = work / 'staged'
    staged.mkdir()
    original = Path.write_bytes

    def selective(self, data):
        if self.suffix != '.dwo':
            return original(self, data)
        if self.name == f'missing{k}.dwo':
            return original(staged / self.name, bytes(data).replace(b'host_', b'loos_'))
        return len(data)
    Path.write_bytes = selective
    try:
        R.fixture(work / 'snapshot-loose', n=n, loose=True)
    finally:
        Path.write_bytes = original
    text = run([exe, 'snapshot', path, staged / f'missing{k}.dwo', path.parent / f'missing{k}.dwo', k], cwd=work).stdout
    print(text.strip())
    return 0


def unit(exe, inline_exe, work, llvm, real):
    """Long-path listings: an absolute directory beyond MAX_PATH and a short
    relative directory below a long current directory."""
    del inline_exe, llvm, real

    def native(path):
        text = str(path.resolve())
        return '\\\\?\\' + text if sys.platform == 'win32' else text
    long_dir = work / 'L'
    for i in range(8):
        long_dir = long_dir / (f'{i}' * 40)
    import os
    os.makedirs(native(long_dir), exist_ok=True)
    with open(native(long_dir / 'present.dwo'), 'wb') as f:
        f.write(b'x')
    cwd = work / 'C'
    while len(str(cwd.resolve())) < 200:
        cwd = cwd / 'cccccccccccccccccccc'
    cwd.mkdir(parents=True)
    relative = Path('r') / ('r' * 60) / ('s' * 60)
    os.makedirs(native(cwd / relative), exist_ok=True)
    with open(native(cwd / relative / 'present.dwo'), 'wb') as f:
        f.write(b'x')
    assert len(str((cwd / relative).resolve())) > 260
    text = run([exe, 'unit', work.as_posix(), long_dir.resolve().as_posix(), str(cwd.resolve()), relative.as_posix()]).stdout
    print(text.strip())
    return 0


def main():
    mode, exe, inline_exe, work, llvm, real = sys.argv[1:7]
    work = Path(work) / ('dwarf-r4-' + mode)
    if work.exists():
        if sys.platform == 'win32':
            shutil.rmtree('\\\\?\\' + str(work.resolve()))
        else:
            shutil.rmtree(work)
    work.mkdir(parents=True)
    result = {'packages': packages, 'loose': loose, 'probe': probe, 'probe-backslash': probe_backslash, 'snapshot': snapshot,
              'unit': unit}[mode](Path(exe), Path(inline_exe), work, Path(llvm), Path(real))
    return result or 0


if __name__ == '__main__':
    raise SystemExit(main())
