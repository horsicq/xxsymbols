# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
"""Replay every original PDB sample with the frozen final provider binary."""
import collections
import json
import os
from pathlib import Path
import subprocess

from investigate import OLD, OUT, basename, recs

EVIDENCE = OUT / 'final-oracles'
NATIVE = OUT / os.environ.get('XXSYM_PROVIDER_FOLDER', 'final-provider')
QUERY = OUT / os.environ.get('XXSYM_PROVIDER_BINARY', 'final-bin/query.exe')


def query(path, mode, addresses=()):
    result = subprocess.run([str(QUERY), mode, path, '1'], input=''.join(f'{pc:x}\n' for pc in addresses),
                            capture_output=True, encoding='utf-8', errors='replace', timeout=900,
                            creationflags=subprocess.CREATE_NO_WINDOW)
    if result.returncode:
        raise RuntimeError((path, result.returncode, result.stdout[:100], result.stderr[:100]))
    return result.stdout


def main():
    source = json.loads((OLD / 'verified-oracles-pdb.json').read_text(encoding='utf-8'))
    NATIVE.mkdir(exist_ok=True)
    completed = []
    totals = collections.Counter()
    mismatches = []
    for row in source['rows']:
        ident = row['id']
        expected = recs((OLD / 'verified-oracles' / f'pdb-{ident}-queries.tsv').read_text(encoding='utf-8'), 'Q')
        addresses = [int(q[1], 16) for q in expected]
        output = query(row['path'], 'dump', addresses)
        output_lines = output.splitlines()
        dump = '\n'.join(line for line in output_lines if not line.startswith('Q\t')) + '\n'
        (NATIVE / f'pdb-{ident}-provider.tsv').write_text(dump, encoding='utf-8')
        answers = '\n'.join(line for line in output_lines if line.startswith(('M\t', 'Q\t'))) + '\n'
        (NATIVE / f'pdb-{ident}-native-queries.tsv').write_text(answers, encoding='utf-8')
        actual = {int(q[1], 16): q for q in recs(answers, 'Q')}
        symbols = recs(dump, 'S')
        lines = recs(dump, 'L')
        oracle = (OLD / 'verified-oracles' / f'pdb-{ident}-dbghelp.tsv').read_text(encoding='utf-8')
        counts = collections.Counter()
        differences = collections.defaultdict(list)
        for ref in expected:
            pc = int(ref[1], 16)
            got = actual.get(pc)
            if got is None:
                raise RuntimeError(('missing final query', ident, pc))
            if int(ref[2]):
                counts['address_compared'] += 1
                good = int(got[2]) in (0, 10) and int(got[4], 16) == int(ref[4], 16)
                counts['address_match' if good else 'address_mismatch'] += 1
                if not good:
                    differences['address'].append({'pc': hex(pc), 'ours': got, 'oracle': ref})
            if int(ref[5]):
                counts['line_compared'] += 1
                good = int(got[5]) == 0 and int(got[7]) == int(ref[7]) and basename(got[6]) == basename(ref[6])
                counts['line_match' if good else 'line_mismatch'] += 1
                if not good:
                    differences['line'].append({'pc': hex(pc), 'ours': got, 'oracle': ref})
            else:
                counts['oracle_line_unknown'] += 1
        native_lines = {(int(line[1], 16), int(line[3]), basename(line[6])) for line in lines}
        oracle_lines = {(int(line[1], 16), int(line[2]), basename(line[3])) for line in recs(oracle, 'L')}
        counts['enumerated_lines_compared'] = len(oracle_lines)
        counts['enumerated_lines_match'] = len(native_lines & oracle_lines)
        differences['enumerated_lines'] = sorted(oracle_lines - native_lines)
        counts['provider_symbols'] = len(symbols)
        counts['provider_lines'] = len(lines)
        row.update(counts)
        completed.append(row)
        for key in ('address_mismatch', 'line_mismatch'):
            row[key] = counts[key]
        mismatches.append({'id': ident, 'path': row['path'], 'differences': dict(differences)})
        totals.update(counts)
        print(ident, {key: counts[key] for key in ('address_mismatch', 'line_mismatch')}, flush=True)
        (OUT / 'final-pdb-replay.json').write_text(json.dumps({'totals': dict(totals), 'rows': completed}, indent=2), encoding='utf-8')
        (OUT / 'final-pdb-differences.json').write_text(json.dumps(mismatches, indent=2), encoding='utf-8')
    (OUT / 'final-provider-pdb.json').write_text(json.dumps(source, indent=2), encoding='utf-8')
    print(dict(totals), flush=True)


if __name__ == '__main__':
    main()
