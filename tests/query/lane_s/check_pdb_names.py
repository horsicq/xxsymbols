# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
"""Compare literal PDB names against the saved independent DbgHelp results."""
import collections
import json
from pathlib import Path
OUT = Path('F:\\ownCloud_build\\xxsymbols\\agents\\r2_s_fix\\out')
EVIDENCE = OUT / 'verified-oracles'

def recs(path, tag):
    return [l.split('\t') for l in path.read_text(encoding='utf-8').splitlines() if l.startswith(tag + '\t')]

def main():
    source = json.loads((OUT / 'verified-oracles-pdb.json').read_text(encoding='utf-8'))
    if len(source['rows']) != 111:
        raise SystemExit('PDB comparison has not finished')
    totals = collections.Counter()
    rows = []
    for row in source['rows']:
        ident = row['id']
        provider = EVIDENCE / f'pdb-{ident}-provider.tsv'
        oracle = EVIDENCE / f'pdb-{ident}-dbghelp.tsv'
        if not provider.exists() or not oracle.exists():
            continue
        native = {(r[4], int(r[1], 16)) for r in recs(provider, 'S')}
        reference = {(r[5], int(r[1], 16)) for r in recs(oracle, 'S')}
        item = {'id': ident, 'enumerated_names_compared': len(reference), 'enumerated_names_match': len(native & reference), 'enumerated_names_mismatch': len(reference - native)}
        functions = EVIDENCE / f'pdb-{ident}-functions.tsv'
        locals_file = EVIDENCE / f'pdb-{ident}-locals.tsv'
        if functions.exists() and locals_file.exists():
            actual = {r[1]: r for r in recs(functions, 'Q')}
            compared = matched = 0
            for expected in recs(locals_file, 'Q'):
                got = actual.get(expected[1])
                if got and int(expected[2]) and (int(got[2]) in (0, 10)):
                    compared += 1
                    matched += got[3] == expected[3]
            item['sampled_names_compared'] = compared
            item['sampled_names_match'] = matched
            item['sampled_names_mismatch'] = compared - matched
        rows.append(item)
        for key, value in item.items():
            if isinstance(value, int):
                totals[key] += value
    result = {'files': len(rows), 'totals': dict(totals), 'rows': rows}
    (OUT / 'pdb-name-comparison.json').write_text(json.dumps(result, indent=2), encoding='utf-8')
    print(json.dumps({'files': len(rows), 'totals': dict(totals)}, indent=2))
if __name__ == '__main__':
    main()
