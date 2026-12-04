# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
"""Serial offline oracle replay for the corpus formats touched by review fixes."""
import collections
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import time

ROOT = Path(r'C:\xxfc_work\xxsymbols\r2s')
OUT = Path(r'F:\ownCloud_build\xxsymbols\agents\r2_s_fix2\out')
EVIDENCE = OUT / 'final-oracles'
EVIDENCE.mkdir(exist_ok=True)
for name in ('_NT_SYMBOL_PATH', '_NT_ALT_SYMBOL_PATH', '_NT_ALTSYMBOL_PATH', 'DEBUGINFOD_URLS'):
    os.environ[name] = ''
os.environ['TEMP'] = str(ROOT / 'build/tmp')
os.environ['TMP'] = os.environ['TEMP']
module = runpy.run_path(str(Path(__file__).with_name('compare_oracles.py')))
state = module['dwarf_one'].__globals__
state.update(OUT=OUT, EVIDENCE=EVIDENCE, QUERY=ROOT / 'build/xxsymbols_query_lane_s.exe',
             DBG=Path(r'F:\ownCloud_build\xxsymbols\agents\r2_s_fix\out\dbghelp_oracle.exe'))
entries = dict(module['corpus'](r'F:\ownCloud_build\CDWARFRipper\corpus\corpus.tsv'))
pdb_entries = dict(module['corpus'](r'F:\ownCloud_build\CPDBRipper\tools\corpus.tsv'))
ids = '0048 0049 0050 0051 0056 0057 0058 0059 0060 0061 0062 0063 0095 0109 0110 0111 0129 0130 0131 0132 0148'.split()
jobs = []
for ident in ids:
    jobs.append((module['dwarf_one'], (ident, entries[ident])))
    jobs.append((module['symtab_one'], (ident, entries[ident])))
for ident in '0129 0133 0138 0223 0315'.split():
    pdb = pdb_entries[ident]
    pe = next((pdb.with_suffix(extension) for extension in ('.exe', '.dll', '.sys') if pdb.with_suffix(extension).is_file()), None)
    if pe is None:
        raise RuntimeError(f'Missing selected PE for {ident}: {pdb}')
    jobs.append((module['pdb_one'], (ident, pe, pdb)))
jobs.append((module['pdb_one'], ('fixture', OUT / 'fixtures/fixture.exe', OUT / 'fixtures/fixture.pdb')))
rows = []
started = time.time()
for index, (function, args) in enumerate(jobs):
    row = function(*args)
    if row.get('kind') == 'symtab' and 'macho__' in str(args[1]):
        code, output, error = module['run']([Path(r'F:\dev\llvm\22.1.8\bin\llvm-nm.exe'), '-S', '--defined-only', '--format=posix', args[1]])
        (EVIDENCE / f'symtab-{row["id"]}-llvm-nm.txt').write_text(output, encoding='utf-8')
        provider = (EVIDENCE / f'symtab-{row["id"]}-provider.tsv').read_text(encoding='utf-8')
        symbols = {(line[4], int(line[1], 16)) for line in module['records'](provider, 'S')}
        expected = [module['nm_record'](line) for line in output.splitlines()]
        expected = [line for line in expected if line and line[1] in 'TtDdBbRrGgSsWwVvIi']
        row.update(llvm_nm_exit=code, llvm_nm_compared=len(expected),
                   llvm_nm_matched=sum((name, address) in symbols for name, kind, address in expected))
    if row.get('kind') == 'dwarf':
        provider = (EVIDENCE / f'dwarf-{row["id"]}-provider.tsv').read_text(encoding='utf-8')
        decoded = (EVIDENCE / f'dwarf-{row["id"]}-decodedline.txt').read_text(encoding='utf-8')
        meta = module['records'](provider, 'M')
        base = int(meta[0][1], 16) if meta else 0
        actual = {(int(line[1], 16) + base, int(line[3]), module['basename'](line[6]))
                  for line in module['records'](provider, 'L')}
        compared = matched = 0
        for line in decoded.splitlines():
            match = re.match(r'^\s*(.+?)\s+(\d+|-)\s+(0x[0-9a-fA-F]+|0)\b', line)
            if match and match[2] != '-':
                compared += 1
                matched += (int(match[3], 16), int(match[2]), module['basename'](match[1])) in actual
        row.update(decoded_rows_compared=compared, decoded_rows_match=matched)
    rows.append(row)
    (OUT / 'oracle-results.json').write_text(json.dumps({'seconds': time.time()-started, 'rows': rows}, indent=2), encoding='utf-8')
    print(f'{index+1}/{len(jobs)} {function.__name__} {args[0]} ' +
          json.dumps({key: value for key, value in row.items() if key.endswith('mismatch') or key.endswith('mismatched') or key == 'open'}), flush=True)
totals = collections.Counter()
for row in rows:
    for key, value in row.items():
        if isinstance(value, int):
            totals[row['kind'] + '.' + key] += value
summary = {'files': len(rows), 'seconds': time.time()-started, 'totals': dict(totals)}
(OUT / 'oracle-summary.json').write_text(json.dumps(summary, indent=2), encoding='utf-8')
print(json.dumps(summary, indent=2), flush=True)
