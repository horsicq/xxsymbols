"""Round-4 MIPS oracle driver.

Expected values come from outside the library: fixture build parameters
(ABI), compiler-assigned parameter registers of real o32/n32/n64 objects,
llvm-objdump --dwarf=frames rows (FPR save slots), the FR=1 CFI assembly
source (edge cases), and the independent ELF/line decoder in mips_elf.py
(symbols, ISA-tagged line rows). o64/EABI fixtures only re-flag an o32 header
and are metadata-only (classification), not argument-allocation evidence.
Usage: mips2_oracle.py <test_mips2.exe> <llvm-objdump> <fixtures> [--pdb <x64 pdb>] [runtime dlls...]
"""
from pathlib import Path
import importlib.util
import json
import re
import shutil
import struct
import subprocess
import sys

spec = importlib.util.spec_from_file_location('mips_elf', Path(__file__).with_name('mips_elf.py'))
elf_module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(elf_module)
NO_WINDOW = getattr(subprocess, 'DETACHED_PROCESS', 0)
CC = dict(O32=11, N32=12, N64=13, O64=14, EABI=15)
FUNCTIONS = ('mips2_leaf', 'mips2_frame', 'mips2_fp')


def run(exe, args):
    result = subprocess.run([str(exe), *map(str, args)], capture_output=True, timeout=120, creationflags=NO_WINDOW)
    sys.stdout.write(result.stdout.decode(errors='replace'))
    if result.returncode:
        sys.stderr.write(result.stderr.decode(errors='replace'))
        raise SystemExit('MIPS2 oracle: %s failed (%d)' % (' '.join(map(str, args[:2])), result.returncode))
    return result.stdout.decode(errors='replace')


def symbols(elf):
    """Function symbols: values without the ISA bit; .symtab sizes."""
    found = {}
    for section in elf.sections:
        if section['type'] not in (2, 11):
            continue
        for sym in elf.symbols(section):
            if sym['name'] in FUNCTIONS and sym['info'] & 15 == 2 and sym['section']:
                value = sym['value'] & ~1
                if sym['name'] in found:
                    assert found[sym['name']][0] == value, sym
                else:
                    found[sym['name']] = (value, sym['size'], sym['value'] & 1)
    return found


def mutate_pdb(source, dest):
    """DBI machine 0x8664 -> 0x166 (R4000) in a copy of an x64 PDB."""
    raw = bytearray(source.read_bytes())
    block, _, _, size, _, blockmap = struct.unpack_from('<6I', raw, 32)
    blocks = struct.unpack_from('<' + 'I' * ((size + block - 1) // block), raw, blockmap * block)
    directory = b''.join(raw[b * block:(b + 1) * block] for b in blocks)[:size]
    streams = struct.unpack_from('<I', directory)[0]
    sizes = struct.unpack_from('<' + 'I' * streams, directory, 4)
    index = sum((s + block - 1) // block for s in sizes[:3] if s != 0xffffffff)
    first = struct.unpack_from('<I', directory, 4 + 4 * streams + 4 * index)[0]
    at = first * block + 58
    assert struct.unpack_from('<H', raw, at)[0] == 0x8664
    struct.pack_into('<H', raw, at, 0x166)
    dest.write_bytes(raw)


def main():
    exe, objdump, folder = map(Path, sys.argv[1:4])
    rest = sys.argv[4:]
    pdb = None
    if rest[:1] == ['--pdb']:
        pdb = Path(rest[1])
        rest = rest[2:]
    for source in map(Path, rest):
        target = exe.parent / source.name
        if source.resolve() != target.resolve() and (not target.exists() or source.read_bytes() != target.read_bytes()):
            shutil.copyfile(source, target)
    totals = dict(cc_files=0, cc_functions=0, cc_metadata_only=0, cc_split=0, compiler_params=0, fp64_files=0,
                  fp32_files=0, merged_pairs=0, isa_files=0, isa_tagged_lines=0, symbols=0, rows=0, tagged_returns=0,
                  unwind_steps=0, boundaries=0, fr1_cfi_files=0, fr1_cfi_functions=0, callsite_pairs=0,
                  callsite_values=0, pdb=0)
    for entry in json.loads((folder / 'compiled.json').read_text()):
        path = folder / entry['name']
        elf = elf_module.Elf(path)
        assert elf.big == entry['big'] and elf.u(18, 2) == 8
        base = entry['base']
        if entry.get('split'):
            kind = 'split'
        elif not entry['compiled']:
            kind = 'meta'
        elif base in ('mmle', 'm16le'):
            kind = 'args-int'
        else:
            kind = 'args'
        out = run(exe, ['cc', path, entry['machine'], entry['size'], int(entry['big']), CC[entry['cc']], kind])
        totals['cc_files'] += 1
        totals['cc_metadata_only'] += kind in ('meta', 'split')
        totals['cc_split'] += kind == 'split'
        totals['cc_functions'] += int(re.search(r'functions=(\d+)', out).group(1))
        totals['compiler_params'] += int(re.search(r'compiler_params=(\d+)', out).group(1))
        if base in ('o32le', 'o32be', 'fp64le', 'fp64be') and path.suffix == '.so':
            text = subprocess.run([str(objdump), '--dwarf=frames', str(path)], capture_output=True, check=True,
                                  timeout=60, creationflags=NO_WINDOW).stdout.decode(errors='replace')
            path.with_suffix('.so.frames.txt').write_text(text)
            rows = []
            for pc, reg, offset, rules in re.findall(r'^  0x([0-9a-f]+): CFA=reg(\d+)([+-]\d+)?([^\n]*)', text, re.M):
                mapping = {int(n): int(v or 0) for n, v in re.findall(r'reg(\d+)=\[CFA([+-]\d+)?\]', rules)}
                rows.append((int(pc, 16), int(reg), int(offset or 0), mapping))
            row = max((r for r in rows if 52 in r[3]), key=lambda r: r[0])
            assert all(n in row[3] for n in (52, 53, 54, 55, 31))
            fr1 = base.startswith('fp64')
            out = run(exe, ['fp64', path, int(entry['big']), int(fr1), '%x' % (row[0] - elf.base), row[1], row[2],
                            *['%d:%d' % (n, v) for n, v in sorted(row[3].items())]])
            totals['fp64_files' if fr1 else 'fp32_files'] += 1
            totals['merged_pairs'] += int(re.search(r'merged_pairs=(\d+)', out).group(1))
        if base in ('mmle', 'm16le'):
            found = symbols(elf)
            assert set(found) == {'mips2_leaf', 'mips2_frame'}, found
            raw_lines = elf.lines()
            tagged = sum(1 for a, b, _ in raw_lines if a & 1)
            lines = [(a & ~1, b & ~1, line) for a, b, line in raw_lines if line > 0 and (b & ~1) > (a & ~1)]
            assert lines
            if base == 'mmle' and path.suffix == '.so':
                # LLVM/lld microMIPS line programs carry the ISA bit.
                assert tagged == len(raw_lines), (tagged, len(raw_lines))
            symfile = path.with_suffix(path.suffix + '.symbols.txt')
            symfile.write_text(''.join('%s %x %x\n' % (n, v - elf.base, s) for n, (v, s, _) in sorted(found.items())))
            rowfile = path.with_suffix(path.suffix + '.rows.txt')
            rowfile.write_text(''.join('%x %x %d\n' % (a - elf.base, b - elf.base, line) for a, b, line in lines))
            out = run(exe, ['isa', path, symfile, rowfile, 'tagged' if tagged else 'even'])
            values = dict(re.findall(r'(\w+)=(\d+)', out))
            totals['isa_files'] += 1
            totals['isa_tagged_lines'] += tagged
            for key in ('symbols', 'rows', 'tagged_returns', 'unwind_steps', 'boundaries'):
                totals[key] += int(values[key])
    for item in json.loads((folder / 'extra.json').read_text()):
        if item['kind'] == 'fr1cfi':
            out = run(exe, ['fr1cfi', folder / item['name'], int(item['big'])])
            totals['fr1_cfi_files'] += 1
            totals['fr1_cfi_functions'] += int(re.search(r'functions=(\d+)', out).group(1))
        else:
            out = run(exe, ['callsite', folder / item['callee'], folder / item['caller'], int(item['callee_fr1']),
                            int(item['caller_fr1'])])
            totals['callsite_pairs'] += 1
            totals['callsite_values'] += int(re.search(r'reconstructed=(\d+)', out).group(1))
    if pdb:
        dest = folder / 'dbi-machine-mips.pdb'
        mutate_pdb(pdb, dest)
        out = run(exe, ['cc', dest, 5, 4, 0, CC['O32'], 'pdb'])
        totals['pdb'] = 1
        totals['cc_files'] += 1
        totals['cc_functions'] += int(re.search(r'functions=(\d+)', out).group(1))
    assert totals['fp64_files'] == 2 and totals['fp32_files'] == 2 and totals['isa_files'] == 4
    assert totals['isa_tagged_lines'] > 0 and totals['boundaries'] == 8
    assert totals['fr1_cfi_files'] == 2 and totals['fr1_cfi_functions'] == 12 and totals['callsite_pairs'] == 4
    assert totals['cc_split'] == 2
    print('MIPS2_ORACLE: ' + json.dumps(totals, sort_keys=True), flush=True)
    (folder / ('oracle-' + exe.stem + '.json')).write_text(json.dumps(totals, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
