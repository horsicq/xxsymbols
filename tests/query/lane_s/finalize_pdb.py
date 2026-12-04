# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
"""Join fresh independent DbgHelp answers with the frozen final provider."""
import collections
import json

from investigate import OUT, basename, recs


def main():
    source = json.loads((OUT / 'final-oracles-pdb.json').read_text(encoding='utf-8'))
    replay = json.loads((OUT / 'final-provider-pdb.json').read_text(encoding='utf-8'))
    if len(source['rows']) != 111 or len(replay['rows']) != 111:
        raise RuntimeError('Both full runs must finish before finalization')
    totals = collections.Counter()
    details = []
    rows = []
    for row in source['rows']:
        ident = row['id']
        evidence = OUT / 'final-oracles'
        native = OUT / 'final-provider-v2'
        reference = recs((evidence / f'pdb-{ident}-queries.tsv').read_text(encoding='utf-8'), 'Q')
        actual = {q[1]: q for q in recs((native / f'pdb-{ident}-native-queries.tsv').read_text(encoding='utf-8'), 'Q')}
        if {q[1] for q in reference} != set(actual):
            raise RuntimeError(('sample cohort changed', ident))
        dump = (native / f'pdb-{ident}-provider.tsv').read_text(encoding='utf-8')
        symbols = recs(dump, 'S')
        lines = recs(dump, 'L')
        oracle = (evidence / f'pdb-{ident}-dbghelp.tsv').read_text(encoding='utf-8')
        counts = collections.Counter()
        differences = collections.defaultdict(list)
        for expected in reference:
            pc = int(expected[1], 16)
            got = actual[expected[1]]
            if int(expected[2]):
                counts['address_compared'] += 1
                good = int(got[2]) in (0, 10) and int(got[4], 16) == int(expected[4], 16)
                counts['address_match' if good else 'address_mismatch'] += 1
                if not good:
                    differences['address'].append({'pc': hex(pc), 'ours': got, 'oracle': expected})
            if int(expected[5]):
                counts['line_compared'] += 1
                good = int(got[5]) == 0 and int(got[7]) == int(expected[7]) and basename(got[6]) == basename(expected[6])
                counts['line_match' if good else 'line_mismatch'] += 1
                if not good:
                    differences['line'].append({'pc': hex(pc), 'ours': got, 'oracle': expected})
        native_lines = {(int(line[1], 16), int(line[3]), basename(line[6])) for line in lines}
        expected_lines = {(int(line[1], 16), int(line[2]), basename(line[3])) for line in recs(oracle, 'L')}
        counts['enumerated_lines_compared'] = len(expected_lines)
        counts['enumerated_lines_match'] = len(native_lines & expected_lines)
        counts['enumerated_lines_mismatch'] = len(expected_lines - native_lines)
        differences['enumerated_lines'] = sorted(expected_lines - native_lines)
        item = {'id': ident, 'path': row['path'], **dict(counts)}
        rows.append(item)
        details.append({'id': ident, 'path': row['path'], 'differences': dict(differences)})
        totals.update(counts)
    result = {'files': len(rows), 'totals': dict(totals), 'rows': rows}
    (OUT / 'final-pdb-comparison.json').write_text(json.dumps(result, indent=2), encoding='utf-8')
    (OUT / 'final-pdb-differences.json').write_text(json.dumps(details, indent=2), encoding='utf-8')
    print(dict(totals), flush=True)


if __name__ == '__main__':
    main()
