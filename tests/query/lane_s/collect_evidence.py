# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
"""Keep raw records and tool versions for the documented discrepancy causes."""
import json
from pathlib import Path
import subprocess

from investigate import OLD, OUT

GNU = Path(r'C:\Qt\Tools\mingw1310_64\bin')
LLVM = Path(r'F:\dev\llvm\22.1.8\bin')
EVIDENCE = OUT / 'raw-records'


def run(name, args):
    result = subprocess.run([str(value) for value in args], input='', encoding='utf-8', errors='replace',
                            capture_output=True, timeout=900, creationflags=subprocess.CREATE_NO_WINDOW)
    (EVIDENCE / (name + '.txt')).write_text(result.stdout, encoding='utf-8')
    (EVIDENCE / (name + '-stderr.txt')).write_text(result.stderr, encoding='utf-8')
    return {'name': name, 'command': [str(value) for value in args], 'exit': result.returncode}


def main():
    EVIDENCE.mkdir(exist_ok=True)
    commands = []
    dwarf = {row['id']: row for row in json.loads((OLD / 'verified-oracles-dwarf.json').read_text())['rows']}
    pdb = {row['id']: row for row in json.loads((OLD / 'verified-oracles-pdb.json').read_text())['rows']}
    for ident in ('0044', '0064', '0080', '0082', '0095', '0098', '0109', '0148'):
        path = dwarf[ident]['path']
        commands.append(run('dwarf-' + ident + '-rawline', [GNU / 'readelf.exe', '--debug-dump=rawline', path]))
        commands.append(run('dwarf-' + ident + '-relocations', [GNU / 'readelf.exe', '-r', path]))
    for ident in ('0080', '0128', '0148', '0149', '0150'):
        path = dwarf[ident]['path']
        commands.append(run('dwarf-' + ident + '-info', [GNU / 'readelf.exe', '--debug-dump=info', path]))
    for ident in ('0129', '0150', '0314', 'fixture'):
        path = pdb[ident]['pdb']
        commands.append(run('pdb-' + ident + '-llvm-lines', [LLVM / 'llvm-pdbutil.exe', 'dump', '-l', '--symbols', path]))
    for tool in (GNU / 'addr2line.exe', GNU / 'readelf.exe', GNU / 'nm.exe', LLVM / 'llvm-symbolizer.exe', LLVM / 'llvm-pdbutil.exe'):
        commands.append(run(tool.stem + '-version', [tool, '--version']))
    (OUT / 'evidence-commands.json').write_text(json.dumps(commands, indent=2), encoding='utf-8')
    print('Saved', len(commands), 'independent raw-record/version dumps', flush=True)


if __name__ == '__main__':
    main()
