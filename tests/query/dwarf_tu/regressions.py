"""Review regressions; fixture bytes are independent of the import implementation."""
from pathlib import Path
import os
import shutil
import struct
import subprocess


def export_bytes(api, exe, path, session=False, defaults=False):
    mode = ('session-' if session else '') + ('default-text' if defaults else 'text')
    result = subprocess.run([str(exe), mode, str(path)],
        cwd=path.parent, env=api.ENV, capture_output=True,
        creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0), timeout=600)
    assert result.returncode == 0, (path, result.returncode, result.stderr)
    return result.stdout


def native_fixture(api, image):
    sections = api.elf_read(image.read_bytes())
    abbrev = next(d for n, d, _ in sections if n == '.debug_abbrev')
    extra = bytes([1, 0x41, 1, 3, 8, 0x25, 8, 0x1b, 8, 0x13, 0x0b, 0, 0,
                   2, 0x13, 1, 3, 8, 11, 11, 0, 0,
                   3, 0x0d, 0, 3, 8, 0x38, 11, 0, 0, 0])
    native = next(d for n, d, _ in sections if n == '.debug_types')
    signature, = struct.unpack_from('<Q', native, 11)
    body = (b'\x01native-tu\0inline-producer\0inline-directory\0\x04\x02Shared\0\x20' +
            b''.join(b'\x03' + name.encode() + b'\0' + bytes([off]) for name, off in
                     [('value', 0), ('wide', 8), ('nested', 16), ('color', 24)]) + b'\0\0')
    target = 23 + body.index(b'\x02Shared')
    # The original synthetic table predates this fixture and lacks its table
    # terminator. Start an unambiguous new abbreviation table after a zero.
    header = struct.pack('<HIBQI', 4, len(abbrev) + 1, 8, signature, target)
    unit = struct.pack('<I', len(header) + len(body)) + header + body
    image.write_bytes(api.elf_write([(n, d + b'\0' + extra if n == '.debug_abbrev' else unit if n == '.debug_types' else d, f)
                                    for n, d, f in sections]))


def ordinary_unit(abbrev_offset, signature):
    abbrev = bytes([1, 0x11, 1, 3, 8, 0x13, 0x0b, 0, 0,
                   2, 0x34, 0, 3, 8, 0x49, 0x20, 0x3f, 0x19, 0x02, 0x18, 0, 0, 0])
    body = (b'\x01ordinary.cpp\0\x04\x02ordinary_only\0' + struct.pack('<Q', signature) +
            b'\x09\x03' + struct.pack('<Q', 0x4000) + b'\0')
    header = struct.pack('<HIB', 4, abbrev_offset, 8)
    return abbrev, struct.pack('<I', len(header) + len(body)) + header + body


def mixed_fixture(api, work, version):
    source = work / f'v{version}-package'
    target = work / f'v{version}-mixed'
    target.mkdir(exist_ok=True)
    sections = api.elf_read((source / 'fixture.so.dwp').read_bytes())
    iv, ids, rows = api.index_rows(next(d for n, d, _ in sections if n == '.debug_tu_index'))
    # A new TU has no direct or indirect reference from either split CU or
    # any original TU. This prevents a nested compiler TU from masking a
    # missing primary-reader import by pulling the signature into a part.
    signature = 0x445566778899aabb
    assert all(struct.pack('<Q', signature) not in d for _, d, _ in sections)
    payload_name = '.debug_types.dwo' if version == 4 else '.debug_info.dwo'
    payload = next(d for n, d, _ in sections if n == payload_name)
    old_abbrev = next(d for n, d, _ in sections if n == '.debug_abbrev.dwo')
    extra_abbrev = bytes([1, 0x41, 1, 0x13, 0x0b, 0, 0,
                          2, 0x13, 1, 3, 8, 11, 11, 0, 0,
                          3, 0x0d, 0, 3, 8, 0x38, 0x0b, 0, 0, 0])
    body = b'\x01\x04\x02PrimaryOnly\0\x10\x03value\0\0\0\0'
    header = (struct.pack('<HIBQI', 4, 0, 8, signature, 25) if version == 4 else
              struct.pack('<HBBIQI', 5, 6, 8, 0, signature, 26))
    unit = struct.pack('<I', len(header) + len(body)) + header + body
    row = next(iter(rows.values()))[:]
    row[ids.index(2 if version == 4 else 1)] = (len(payload), len(unit))
    row[ids.index(3)] = (len(old_abbrev), len(extra_abbrev))
    rows[signature] = row
    (target / 'fixture.so.dwp').write_bytes(api.elf_write([(n,
        d + unit if n == payload_name else d + extra_abbrev if n == '.debug_abbrev.dwo' else
        api.make_index(iv, ids, rows) if n == '.debug_tu_index' else d, f) for n, d, f in sections]))
    main = api.elf_read((source / 'fixture.so').read_bytes())
    abbrev = next(d for n, d, _ in main if n == '.debug_abbrev')
    extra, info = ordinary_unit(len(abbrev), signature)
    (target / 'fixture.so').write_bytes(api.elf_write([(n, d + extra if n == '.debug_abbrev' else
        d + info if n == '.debug_info' else d, f) for n, d, f in main]))
    return target / 'fixture.so'


def cycle_unit(version, signature, name, dependency, abbrev_offset):
    # Struct -> member -> pointer in this TU -> signature of the other TU.
    header_size = 23 if version == 4 else 24
    prefix = b'\x01\x04\x02' + name.encode() + b'\0\x08\x03peer\0'
    pointer_offset = header_size + len(prefix) + 4 + 2
    body = prefix + struct.pack('<I', pointer_offset) + b'\0\0\x04' + struct.pack('<Q', dependency) + b'\x08\0'
    if version == 4:
        header = struct.pack('<HIBQI', 4, abbrev_offset, 8, signature, header_size + 2)
    else:
        header = struct.pack('<HBBIQI', 5, 6, 8, abbrev_offset, signature, header_size + 2)
    return struct.pack('<I', len(header) + len(body)) + header + body


def cycle_fixture(api, work, version):
    source = work / f'v{version}-package'
    target = work / f'v{version}-cycle'
    target.mkdir(exist_ok=True)
    shutil.copyfile(source / 'fixture.so', target / 'fixture.so')
    sections = api.elf_read((source / 'fixture.so.dwp').read_bytes())
    iv, ids, rows = api.index_rows(next(d for n, d, _ in sections if n == '.debug_tu_index'))
    raw = next(d for n, d, _ in api.elf_read((work / f'v{version}-loose/a.dwo').read_bytes())
               if n == ('.debug_types.dwo' if version == 4 else '.debug_info.dwo'))
    sig_a = next(api.units(raw, version))[0]
    sig_b = 0xaabbccddee112233
    abbrev = next(d for n, d, _ in sections if n == '.debug_abbrev.dwo')
    extra = bytes([1, 0x41, 1, 0x13, 0x0b, 0, 0,
                   2, 0x13, 1, 3, 8, 11, 11, 0, 0,
                   3, 0x0d, 0, 3, 8, 0x49, 0x13, 0x38, 0x0b, 0, 0,
                   4, 0x0f, 0, 0x49, 0x20, 11, 11, 0, 0, 0])
    column = ids.index(2 if version == 4 else 1)
    payload_name = '.debug_types.dwo' if version == 4 else '.debug_info.dwo'
    payload = next(d for n, d, _ in sections if n == payload_name)
    additions = b''
    for sig, name, dep in ((sig_a, 'CycleA', sig_b), (sig_b, 'CycleB', sig_a)):
        unit = cycle_unit(version, sig, name, dep, 0)
        row = rows[sig_a][:]
        row[column] = (len(payload) + len(additions), len(unit))
        row[ids.index(3)] = (len(abbrev), len(extra))
        rows[sig] = row
        additions += bytes(unit)
    (target / 'fixture.so.dwp').write_bytes(api.elf_write([(n,
        d + additions if n == payload_name else d + extra if n == '.debug_abbrev.dwo' else
        api.make_index(iv, ids, rows) if n == '.debug_tu_index' else d, f) for n, d, f in sections]))
    return target / 'fixture.so'


def cu_only_fixtures(api, work, llvm):
    for version in (4, 5):
        target = work / f'v{version}-cu-only'
        target.mkdir(exist_ok=True)
        (target / 'cu.cpp').write_text('struct Plain { int x; }; Plain global; int f(Plain p) { return p.x; }\n')
        api.run([llvm / 'clang.exe', '-target', 'x86_64-linux-gnu', '-O0', '-g', f'-gdwarf-{version}',
                 '-gsplit-dwarf', '-fPIC', '-fdebug-compilation-dir=.', '-c', 'cu.cpp', '-o', 'cu.o'], target)
        api.run([llvm / 'ld.lld.exe', '-shared', 'cu.o', '-o', 'fixture.so'], target)
        original = (target / 'cu.dwo').read_bytes()
        for kind in ('valid', 'absent', 'corrupt', 'oversized'):
            case = work / f'v{version}-cu-only-{kind}'
            case.mkdir(exist_ok=True)
            shutil.copyfile(target / 'fixture.so', case / 'fixture.so')
            dwo = case / 'cu.dwo'
            if kind == 'absent':
                dwo.unlink(missing_ok=True)
            else:
                corrupt = api.elf_write([(n, b'\xff' * len(d) if n == '.debug_info.dwo' else d, f)
                                         for n, d, f in api.elf_read(original)])
                dwo.write_bytes(original if kind in ('valid', 'oversized') else corrupt)
                if kind == 'oversized':
                    with dwo.open('r+b') as handle:
                        handle.truncate(512 * 1024 * 1024 + 1)
            yield version, kind, case / 'fixture.so'


def check(api, exe, work, llvm):
    for version in (4, 5):
        native = work / f'v{version}-native'
        native.mkdir(exist_ok=True)
        source = work / f'v{version}-main'
        for name in ('fixture.so', 'a.dwo', 'b.dwo'):
            shutil.copyfile(source / name, native / name)
        image = native / 'fixture.so'
        native_fixture(api, image)
        print(api.run([exe, 'native', image, work / f'v{version}-loose/a.dwo'], native).strip())
        print(api.run([exe, 'document-failures', image], native).strip())
        print(api.run([exe, 'export', image], native).strip())
        for kind, path in [('native', image), ('collision', work / f'v{version}-collision/fixture.so'),
                           ('mixed', mixed_fixture(api, work, version)), ('cycle', cycle_fixture(api, work, version))]:
            raw = export_bytes(api, exe, path)
            assert raw == export_bytes(api, exe, path), (version, kind, 'export bytes differ')
            assert raw == export_bytes(api, exe, path, True)
            first = raw.decode()
            (work / f'v{version}-{kind}-export.txt').write_bytes(raw)
            if kind == 'collision':
                output = api.run([exe, 'reader', path], path.parent)
                assert '\tChosen\t' not in output and '\tShared\t32' in output
                assert 'Chosen arg' not in first and 'Shared arg' in first
                print(api.run([exe, 'ctype', path], path.parent).strip())
                print(api.run([exe, 'collision-ctype', path], path.parent).strip())
            elif kind == 'mixed':
                assert 'PrimaryOnly ordinary_only' in first, first
                assert '\tordinary_only\tPrimaryOnly\t16' in api.run([exe, 'dump', path], path.parent)
                counts = api.run([exe, 'counts', path], path.parent)
                assert 'CUs=5 ' in counts, counts
                print(api.run([exe, 'primary-ctype', path], path.parent).strip())
            elif kind == 'cycle':
                assert 'CycleA' in first and 'CycleB' in first, first
                output = api.run([exe, 'dump', path], path.parent)
                assert '\tCycleA\t8' in output, output
                print(api.run([exe, 'cycle-ctype', path], path.parent).strip())
            print(f'TU_REVIEW: dwarf={version} case={kind} file_and_session=OK export_deterministic_bytes=1')
    for version, kind, image in cu_only_fixtures(api, work, llvm):
        first = export_bytes(api, exe, image, defaults=True)
        assert first and export_bytes(api, exe, image, True, True) == first
        (image.parent / 'export.txt').write_bytes(first)
        print(api.run([exe, 'cu-failures', image], image.parent).strip())
        print(f'TU_CU_ONLY: dwarf={version} case={kind} file_and_session=OK export_bytes={len(first)}')
