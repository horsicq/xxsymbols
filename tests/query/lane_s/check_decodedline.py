# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
"""Independent comparison of enumerated rows and GNU decodedline/range dumps."""
import collections
import json
from pathlib import Path
import re
import subprocess
OUT = Path('F:\\ownCloud_build\\xxsymbols\\agents\\r2_s_fix\\out')
GNU = Path('C:\\Qt\\Tools\\mingw1310_64\\bin')
EVIDENCE = OUT / 'final-oracles'

def basename(p):
    return p.replace('\\', '/').rsplit('/', 1)[-1].lower()

def recs(text, tag):
    return [l.split('\t') for l in text.splitlines() if l.startswith(tag + '\t')]

def run(args, data=''):
    p = subprocess.run([str(x) for x in args], input=data, text=True, encoding='utf-8', errors='replace', capture_output=True, timeout=240, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    return (p.returncode, p.stdout, p.stderr)

def main():
    source = json.loads((OUT / 'final-oracles-dwarf.json').read_text(encoding='utf-8'))
    rows = []
    totals = collections.Counter()
    for row in source['rows']:
        ident = row['id']
        provider = EVIDENCE / f'dwarf-{ident}-provider.tsv'
        decoded = EVIDENCE / f'dwarf-{ident}-decodedline.txt'
        item = {'id': ident, 'path': row['path']}
        if not provider.exists() or not decoded.exists():
            continue
        data = provider.read_text(encoding='utf-8')
        meta = recs(data, 'M')
        if not meta:
            continue
        base = int(meta[0][1], 16)
        actual = {(int(l[1], 16) + base, int(l[3]), basename(l[6])) for l in recs(data, 'L')}
        compared = matched = 0
        for line in decoded.read_text(encoding='utf-8').splitlines():
            m = re.match('^\\s*(.+?)\\s+(\\d+|-)\\s+(0x[0-9a-fA-F]+|0)\\b', line)
            if not m or m[2] == '-':
                continue
            compared += 1
            if (int(m[3], 16), int(m[2]), basename(m[1])) in actual:
                matched += 1
        item.update(decoded_rows_compared=compared, decoded_rows_match=matched, decoded_rows_mismatch=compared - matched)
        rc, text, error = run([GNU / 'readelf.exe', '--debug-dump=Ranges', row['path']])
        (EVIDENCE / f'dwarf-{ident}-ranges.txt').write_text(text, encoding='utf-8')
        item['range_dump_exit'] = rc
        ranges = set()
        for line in text.splitlines():
            m = re.match('^\\s*[0-9a-fA-F]{8,16}\\s+([0-9a-fA-F]{8,16})\\s+([0-9a-fA-F]{8,16})(?:\\s|$)', line)
            if m and int(m[2], 16) > int(m[1], 16):
                ranges.add((int(m[1], 16), int(m[2], 16)))
        item['gnu_range_entries'] = len(ranges)
        if ranges:
            symbols = [s for s in recs(data, 'S') if int(s[3]) & 1][:8]
            _, details, _ = run([OUT / 'query.exe', 'func', row['path'], '2'], ''.join((s[1] + '\n' for s in symbols)))
            (EVIDENCE / f'dwarf-{ident}-range-queries.tsv').write_text(details, encoding='utf-8')
            returned = {(int(r[2], 16) + base, int(r[3], 16) + base) for r in recs(details, 'R')}
            item['function_ranges_returned'] = len(returned)
            item['function_ranges_in_gnu_dump'] = len(returned & ranges)
        rows.append(item)
        for key, value in item.items():
            if isinstance(value, int):
                totals[key] += value
        (OUT / 'decodedline-comparison.json').write_text(json.dumps({'totals': dict(totals), 'rows': rows}, indent=2), encoding='utf-8')
    print(json.dumps({'files': len(rows), 'totals': dict(totals)}, indent=2))
if __name__ == '__main__':
    main()
