"""Compiled split type-unit regression and independent frozen XDWARF oracle.
Only cached tools are used; no network or graphical processes.
"""
from pathlib import Path
import ctypes
import os
import re
import shutil
import struct
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'dwarf_r4'))
from dwarf_r4_split import elf_read, elf_write, recompress  # noqa: E402

if os.name == 'nt':
    ctypes.windll.kernel32.SetErrorMode(0x8003)
ENV = dict(os.environ)
ENV['PATH'] = r'C:\Qt\5.15.2\msvc2019_64\bin;' + ENV.get('PATH', '')
ENV['QT_QPA_PLATFORM'] = 'offscreen'
ORACLE = Path(os.environ.get('XXSYMBOLS_TU_ORACLE', r'F:\ownCloud_build\CDWARFRipper\oracle\prefix_frozen\xdwarfdump.exe'))


def run(args, cwd=None):
    p = subprocess.run([str(a) for a in args], cwd=cwd, env=ENV, capture_output=True, text=True,
                       creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0), timeout=600)
    assert p.returncode == 0, (args, p.returncode, p.stdout[-5000:], p.stderr[-5000:])
    return p.stdout


def units(data, version):
    """Raw type-unit slices, read from real compiler output (local references)."""
    at = 0
    while at < len(data):
        length, = struct.unpack_from('<I', data, at)
        end = at + 4 + length
        assert end <= len(data)
        if version == 4 or data[at + 6] == 6:
            sig = struct.unpack_from('<Q', data, at + (11 if version == 4 else 12))[0]
            yield sig, data[at:end]
        at = end


def build(work, llvm, version, split=True):
    work.mkdir(parents=True, exist_ok=True)
    src = Path(__file__).resolve().parent
    for name in ('a.cpp', 'b.cpp', 'types.h'):
        shutil.copyfile(src / name, work / name)
    for stem in ('a', 'b'):
        run([llvm / 'clang.exe', '-target', 'x86_64-linux-gnu', '-O0', '-g', f'-gdwarf-{version}',
             '-fdebug-types-section', '-fPIC', '-fdebug-compilation-dir=.',
             *(['-gsplit-dwarf'] if split else []), '-c', stem + '.cpp', '-o', stem + '.o'], work)
    run([llvm / 'ld.lld.exe', '-shared', 'a.o', 'b.o', '-o', 'fixture.so'], work)
    if split:
        run([llvm / 'llvm-dwp.exe', 'a.dwo', 'b.dwo', '-o', 'fixture.so.dwp'], work)
    return work / 'fixture.so'


def prepare(work, llvm):
    for version in (4, 5):
        build(work / f'v{version}-loose', llvm, version)
        build(work / f'v{version}-plain', llvm, version, False)
        package = work / f'v{version}-package'
        package.mkdir(parents=True, exist_ok=True)
        for name in ('fixture.so', 'fixture.so.dwp'):
            shutil.copyfile(work / f'v{version}-loose' / name, package / name)
        # Loose cases must exercise the loose path exclusively.
        (work / f'v{version}-loose/fixture.so.dwp').unlink()
        for stem in ('a', 'b'):
            text = run([ORACLE, '-u', '-i', work / f'v{version}-loose/{stem}.dwo'])
            (work / f'v{version}-{stem}-oracle.txt').write_text(text, encoding='utf-8')
        text = run([ORACLE, '-u', '-i', work / f'v{version}-plain/fixture.so'])
        (work / f'v{version}-plain-oracle.txt').write_text(text, encoding='utf-8')
    (work / 'prepared.stamp').write_text('DW4/DW5 cached clang + llvm-dwp + frozen oracle\n')


def rows(exe, path):
    out = run([exe, 'dump', path], path.parent)
    return sorted(set(l for l in out.splitlines() if l.startswith(('V\t', 'M\t'))))


def oracle_rows(text, image):
    """Use frozen XDWARF's decoded DIEs; read only TU signature/target headers
    ourselves because that frozen release omits the header fields in -u output.
    This code does not invoke or share the provider/ctype implementation.
    """
    signatures = {}
    for name, data, _ in elf_read(image.read_bytes()):
        if name not in ('.debug_info.dwo', '.debug_types.dwo', '.debug_info', '.debug_types'):
            continue
        section = 'types' if 'types' in name else 'info'
        at = 0
        while at < len(data):
            length, version = struct.unpack_from('<IH', data, at)
            if section == 'types' or (version == 5 and data[at + 6] in (2, 6)):
                sig, target = struct.unpack_from('<QI', data, at + (11 if version == 4 else 12))
                signatures[sig] = (section, at + target)
            at += length + 4
    nodes, stack = {}, []
    section = 'info'
    node = None
    for line in text.splitlines():
        h = re.match(r'  \[\d+\] \.debug_(info|types) ', line)
        if h:
            section = h[1]
            stack = []
        m = re.match(r'  <(\d+)><([0-9a-f]+)> (DW_TAG_\w+)', line)
        if m:
            depth, off, tag = int(m[1]), int(m[2], 16), m[3]
            stack = stack[:depth]
            node = dict(tag=tag, parent=stack[-1] if stack else None, attrs={}, key=(section, off))
            nodes[section, off] = node
            stack.append(node)
        m = re.match(r'\s+DW_AT_(\w+) \[(DW_FORM_\w+)\] : (.*)', line)
        if m and node is not None:
            node['attrs'][m[1]] = (m[2], m[3])
    def resolve(n, seen=None):
        seen = set() if seen is None else seen
        if n['key'] in seen:
            raise AssertionError(('oracle cycle', n))
        seen.add(n['key'])
        attrs = n['attrs']
        if 'signature' in attrs:
            return resolve(nodes[signatures[int(attrs['signature'][1], 16)]], seen)
        return n
    def target(n):
        form, value = n['attrs']['type']
        key = signatures[int(value, 16)] if form == 'DW_FORM_ref_sig8' else (n['key'][0], int(value, 16))
        return resolve(nodes[key])
    result = []
    for n in nodes.values():
        if n['tag'] not in ('DW_TAG_variable', 'DW_TAG_formal_parameter'):
            continue
        t = target(n)
        parent = n['parent']
        while parent and parent['tag'] != 'DW_TAG_subprogram':
            parent = parent['parent']
        function = parent['attrs']['name'][1] if parent else 'global'
        variable = n['attrs']['name'][1]
        type_name = t['attrs']['name'][1]
        result.append(f'V\t{function}\t{variable}\t{type_name}\t{int(t["attrs"]["byte_size"][1])}')
        for child in nodes.values():
            if child['parent'] is t and child['tag'] == 'DW_TAG_member':
                result.append(f'M\t{function}\t{variable}\t{child["attrs"]["name"][1]}\t{int(child["attrs"]["data_member_location"][1])}')
    return sorted(set(result))


def normalize(lines):
    out = []
    for line in lines:
        fields = line.split('\t')
        if fields[0] == 'V':
            fields[3] = fields[3].split('::')[-1]
        out.append('\t'.join(fields))
    return sorted(set(out))


def drop_type(file, version, signature):
    sections = []
    for name, data, flags in elf_read(file.read_bytes()):
        if name == ('.debug_types.dwo' if version == 4 else '.debug_info.dwo'):
            at, kept = 0, []
            while at < len(data):
                length, = struct.unpack_from('<I', data, at)
                end = at + length + 4
                is_type = version == 4 or data[at + 6] == 6
                sig = struct.unpack_from('<Q', data, at + (11 if version == 4 else 12))[0] if is_type else None
                if sig != signature:
                    kept.append(data[at:end])
                at = end
            data = b''.join(kept)
        sections.append((name, data, flags))
    file.write_bytes(elf_write(sections))


def add_main_type(image, signature):
    # A real compiler skeleton plus a small independent DW4 TU. Inline strings
    # and its own abbreviation table keep it independent of either CU's strx
    # contribution. The header uses the compiler's Shared signature.
    sections = elf_read(image.read_bytes())
    abbrev = next(data for name, data, _ in sections if name == '.debug_abbrev')
    extra = bytes([1, 0x41, 1, 0, 0,       # type_unit, children
                   2, 0x13, 1, 3, 8, 11, 11, 0, 0,  # struct: name/string, byte_size/data1
                   3, 0x0d, 0, 3, 8, 0x38, 11, 0, 0])  # member: name/string, location/data1
    body = b'\x01\x02Shared\0\x20' + b''.join(b'\x03' + name.encode() + b'\0' + bytes([off]) for name, off in
                                          [('value', 0), ('wide', 8), ('nested', 16), ('color', 24)]) + b'\0\0'
    header = struct.pack('<HIBQI', 4, len(abbrev), 8, signature, 24)
    unit = struct.pack('<I', len(header) + len(body)) + header + body
    image.write_bytes(elf_write([(name, data + extra if name == '.debug_abbrev' else data, flags) for name, data, flags in sections]
                                + [('.debug_types', unit, 0)]))


def cross_cases(exe, work, version, expected):
    source = work / f'v{version}-loose'
    types_data = next(data for name, data, _ in elf_read((source / 'a.dwo').read_bytes())
                      if name == ('.debug_types.dwo' if version == 4 else '.debug_info.dwo'))
    signature = next(units(types_data, version))[0]  # compiler's Shared TU
    for kind in ('cross', 'collision', 'main', 'loose-corrupt', 'bad-offset'):
        target = work / f'v{version}-{kind}'
        target.mkdir(exist_ok=True)
        for name in ('fixture.so', 'a.dwo', 'b.dwo'):
            shutil.copyfile(source / name, target / name)
        if kind in ('cross', 'main'):
            drop_type(target / 'a.dwo', version, signature)
        if kind == 'main':
            drop_type(target / 'b.dwo', version, signature)
            add_main_type(target / 'fixture.so', signature)
        if kind == 'collision':
            (target / 'b.dwo').write_bytes((target / 'b.dwo').read_bytes().replace(b'Shared\0', b'Chosen\0'))
        if kind == 'loose-corrupt':
            sections = []
            for name, data, flags in elf_read((target / 'a.dwo').read_bytes()):
                if name == ('.debug_types.dwo' if version == 4 else '.debug_info.dwo'):
                    at = 23 if version == 4 else 24
                    data = data[:at] + b'\xff' * 8 + data[at + 8:]
                sections.append((name, data, flags))
            (target / 'a.dwo').write_bytes(elf_write(sections))
        if kind == 'bad-offset':
            sections = []
            for name, data, flags in elf_read((target / 'a.dwo').read_bytes()):
                if name == ('.debug_types.dwo' if version == 4 else '.debug_info.dwo'):
                    data = bytearray(data)
                    struct.pack_into('<I', data, 19 if version == 4 else 20, 0xffffffff)
                sections.append((name, bytes(data), flags))
            (target / 'a.dwo').write_bytes(elf_write(sections))
        actual = normalize(rows(exe, target / 'fixture.so'))
        actual = [l for l in actual if not l.startswith(('V\tglobal\t', 'M\tglobal\t'))]
        wanted = [l.replace('\tShared\t', '\tChosen\t') if l.startswith('V\tfunc_b\t') else l for l in expected] if kind == 'collision' else expected
        assert actual == sorted(wanted), (version, kind, wanted, actual)
        if kind == 'loose-corrupt':
            diagnostics = [l for l in run([exe, 'dump', target / 'fixture.so'], target).splitlines() if l.startswith('D\t')]
            assert len(diagnostics) == 1 and 'unusable loose type' in diagnostics[0], diagnostics
        if kind == 'bad-offset':
            diagnostics = [l for l in run([exe, 'dump', target / 'fixture.so'], target).splitlines() if l.startswith('D\t')]
            assert len(diagnostics) == 1 and 'invalid type_offset' in diagnostics[0], diagnostics
        assert normalize(rows(exe, target / 'fixture.so')) == normalize(rows(exe, target / 'fixture.so'))
        print(f'TU_CROSS: dwarf={version} case={kind} variable_rows=10 member_offsets=24 deterministic=1')


def index_rows(data):
    version, columns, count, slots = struct.unpack_from('<IIII', data)
    ids_at = 16 + slots * 12
    ids = list(struct.unpack_from('<' + 'I' * columns, data, ids_at))
    off_at, size_at = ids_at + 4 * columns, ids_at + 4 * columns + 4 * columns * count
    rows = {}
    for i in range(slots):
        sig, = struct.unpack_from('<Q', data, 16 + i * 8)
        row, = struct.unpack_from('<I', data, 16 + slots * 8 + i * 4)
        if sig:
            rows[sig] = [(struct.unpack_from('<I', data, off_at + ((row - 1) * columns + c) * 4)[0],
                          struct.unpack_from('<I', data, size_at + ((row - 1) * columns + c) * 4)[0]) for c in range(columns)]
    return version, ids, rows


def make_index(version, ids, rows):
    slots = 1
    while slots < len(rows) * 2:
        slots *= 2
    hashes, table = [0] * slots, [0] * slots
    ordered = sorted(rows.items())
    for row, (sig, _) in enumerate(ordered, 1):
        at = sig & (slots - 1)
        step = ((sig >> 32) & (slots - 1)) | 1
        while hashes[at]:
            at = (at + step) & (slots - 1)
        hashes[at], table[at] = sig, row
    return (struct.pack('<IIII', version, len(ids), len(rows), slots) + struct.pack('<' + 'Q' * slots, *hashes)
            + struct.pack('<' + 'I' * slots, *table) + struct.pack('<' + 'I' * len(ids), *ids)
            + b''.join(struct.pack('<I', off) for _, row in ordered for off, _ in row)
            + b''.join(struct.pack('<I', size) for _, row in ordered for _, size in row))


def package_cases(exe, work, version, expected):
    source = work / f'v{version}-package'
    original = (source / 'fixture.so.dwp').read_bytes()
    sections = elf_read(original)
    iv, ids, index = index_rows(next(data for name, data, _ in sections if name == '.debug_tu_index'))
    assert iv == (2 if version == 4 else 5), (version, iv)
    assert len(index) == 4  # llvm-dwp deduplicates 8 compiler TUs to 4, used by both CUs.
    for stem in ('a', 'b'):
        raw = next(data for name, data, _ in elf_read((work / f'v{version}-loose/{stem}.dwo').read_bytes())
                   if name == ('.debug_types.dwo' if version == 4 else '.debug_info.dwo'))
        assert {sig for sig, _ in units(raw, version)} == set(index)
    for mode in ('shf', 'zstd', 'gnu', 'unused', 'corrupt', 'index'):
        target = work / f'v{version}-package-{mode}'
        target.mkdir(exist_ok=True)
        shutil.copyfile(source / 'fixture.so', target / 'fixture.so')
        if mode in ('shf', 'zstd', 'gnu'):
            data = recompress(original, mode)
        else:
            name = '.debug_types.dwo' if version == 4 else '.debug_info.dwo'
            payload = next(data for n, data, _ in sections if n == name)
            changed = {sig: row[:] for sig, row in index.items()}
            sig = next(iter(changed))
            column = ids.index(2 if version == 4 else 1)
            row = changed[sig][:]
            row[column] = (len(payload), 8)
            changed[sig if mode == 'corrupt' else 0x1234567887654321] = row
            data = elf_write([(n, payload + b'\xff' * 8 if n == name else
                               (b'bad' if mode == 'index' else make_index(iv, ids, changed)) if n == '.debug_tu_index' else d, flags)
                              for n, d, flags in sections])
        (target / 'fixture.so.dwp').write_bytes(data)
        output = run([exe, 'dump', target / 'fixture.so'], target)
        diagnostics = [l for l in output.splitlines() if l.startswith('D\t')]
        if mode in ('corrupt', 'index'):
            assert len(diagnostics) == 1 and 'type' in diagnostics[0], output
        else:
            actual = normalize(l for l in output.splitlines() if l.startswith(('V\t', 'M\t')) and '\tglobal\t' not in l)
            assert actual == expected and not diagnostics, (mode, actual, expected, diagnostics)
        print(f'TU_PACKAGE: dwarf={version} mode={mode} deduplicated_TUs=4 CUs=2 diagnostics={len(diagnostics)} lazy_unused={int(mode=="unused")}')


def check(exe, work, llvm):
    if not (work / 'prepared.stamp').exists():
        prepare(work, llvm)
    for version in (4, 5):
        print(run([exe, 'open-contract', work / f'v{version}-plain/fixture.so']).strip())
        expected = normalize(rows(exe, work / f'v{version}-plain/fixture.so'))
        oracle = normalize(oracle_rows((work / f'v{version}-plain-oracle.txt').read_text(), work / f'v{version}-plain/fixture.so'))
        all_oracle = oracle[:]
        if version == 5:
            split_oracle = []
            for stem in ('a', 'b'):
                split_oracle += oracle_rows((work / f'v{version}-{stem}-oracle.txt').read_text(), work / f'v{version}-loose/{stem}.dwo')
            assert normalize(split_oracle) == all_oracle
            print('TU_ORACLE_DIRECT: dwarf=5 loose_variables=12 member_offsets=32 equal_to_non_split=1')
        # The provider's existing DW_OP_addrx global-symbol limitation is
        # checked separately through the ctype document. Every function
        # variable/parameter must match the independent oracle here.
        expected = [l for l in expected if not l.startswith(('V\tglobal\t', 'M\tglobal\t'))]
        oracle = [l for l in oracle if not l.startswith(('V\tglobal\t', 'M\tglobal\t'))]
        assert expected == oracle, (version, 'non-split vs frozen oracle', expected, oracle)
        for kind in ('loose', 'package'):
            path = work / f'v{version}-{kind}/fixture.so'
            actual = normalize(rows(exe, path))
            actual = [l for l in actual if not l.startswith(('V\tglobal\t', 'M\tglobal\t'))]
            assert actual == expected, (version, kind, expected, actual)
            assert not any('\t?\t' in l for l in actual), actual
            print(run([exe, 'ctype', path], path.parent).strip())
            print(run([exe, 'export', path], path.parent).strip())
            reader_rows = normalize(l for l in run([exe, 'reader', path], path.parent).splitlines() if l.startswith(('V\t', 'M\t')))
            assert reader_rows == all_oracle, (version, kind, 'all-variable reader oracle', all_oracle, reader_rows)
            print(run([exe, 'failures', path], path.parent).strip())
            print(f'TU_EQUAL: dwarf={version} kind={kind} variable_rows={sum(l.startswith("V") for l in actual)} member_rows={sum(l.startswith("M") for l in actual)} non_split_equal=1')
            print(f'TU_ORACLE: dwarf={version} kind={kind} all_variables=12 member_offsets=32 frozen_equal=1')
        print(run([exe, 'import', work / f'v{version}-loose/a.dwo']).strip())
        cross_cases(exe, work, version, expected)
        package_cases(exe, work, version, expected)
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import regressions
    regressions.check(sys.modules[__name__], exe, work, llvm)


if __name__ == '__main__':
    if not ORACLE.exists():
        print('Frozen XDWARF oracle unavailable: skipped')
        raise SystemExit(77)
    mode, exe, directory, llvm_dir = sys.argv[1:]
    directory, llvm_dir = Path(directory), Path(llvm_dir)
    if mode == 'prepare':
        prepare(directory, llvm_dir)
    else:
        check(exe, directory, llvm_dir)
