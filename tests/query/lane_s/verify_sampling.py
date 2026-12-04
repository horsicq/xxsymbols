# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
"""Verify the final address cohort against every original provider sample."""
import collections
import json
import subprocess

from investigate import OLD, OUT, recs
from compare_oracles import a2l_groups


def addresses(dump):
    result = set()
    for symbol in recs(dump, 'S'):
        if int(symbol[3]) & 1:
            start = int(symbol[1], 16)
            size = int(symbol[2])
            result.add(start)
            if size > 1:
                result.update((start + size // 2, start + size - 1))
    for line in recs(dump, 'L'):
        if int(line[2], 16) > int(line[1], 16):
            result.add(int(line[1], 16))
    return result


def main():
    path = OUT / 'final-oracles-dwarf.json'
    source = json.loads(path.read_text(encoding='utf-8'))
    if len(source['rows']) != 156:
        raise RuntimeError('DWARF rerun must finish')
    evidence = OUT / 'final-oracles'
    repaired = []
    for row in source['rows']:
        ident = row['id']
        old_dump = (OLD / 'verified-oracles' / f'dwarf-{ident}-provider.tsv').read_text(encoding='utf-8')
        wanted = addresses(old_dump)
        actual_path = evidence / f'dwarf-{ident}-queries.tsv'
        got = {int(q[1], 16) for q in recs(actual_path.read_text(encoding='utf-8'), 'Q')}
        if got != wanted:
            oracle_path = evidence / f'dwarf-{ident}-addr2line.txt'
            if got or a2l_groups(oracle_path.read_text(encoding='utf-8')):
                raise RuntimeError(('sample cohort changed', ident, len(got), len(wanted)))
            sample = sorted(wanted)
            result = subprocess.run([str(OUT / 'final-bin/query.exe'), 'query', row['path'], '2'],
                                    input=''.join(f'{pc:x}\n' for pc in sample), encoding='utf-8', errors='replace',
                                    capture_output=True, timeout=600, creationflags=subprocess.CREATE_NO_WINDOW)
            if result.returncode:
                raise RuntimeError((ident, result.returncode))
            actual_path.write_text(result.stdout, encoding='utf-8')
            base = int(recs(old_dump, 'M')[0][1], 16)
            oracle = subprocess.run([r'C:\Qt\Tools\mingw1310_64\bin\addr2line.exe', '-a', '-f', '-i', '-C', '-e', row['path']],
                                    input=''.join(f'{pc + base:x}\n' for pc in sample), encoding='utf-8', errors='replace',
                                    capture_output=True, timeout=600, creationflags=subprocess.CREATE_NO_WINDOW)
            if a2l_groups(oracle.stdout):
                raise RuntimeError(('GNU gained support; compare new reference', ident))
            oracle_path.write_text(oracle.stdout, encoding='utf-8')
            row['addr2line_exit'] = oracle.returncode
            row['addr2line_error'] = oracle.stderr[-500:]
            row['missing_query'] = len(sample)
            repaired.append({'id': ident, 'addresses': len(sample), 'reason': 'GNU cannot decode this container'})
        row['unique_addresses'] = len(wanted)
    totals = collections.Counter()
    for row in source['rows']:
        for key, value in row.items():
            if isinstance(value, int):
                totals['dwarf.' + key] += value
    path.write_text(json.dumps(source, indent=2), encoding='utf-8')
    (OUT / 'final-oracles-dwarf-summary.json').write_text(json.dumps({'files': 156, 'totals': dict(totals)}, indent=2), encoding='utf-8')
    (OUT / 'sampling-verification.json').write_text(json.dumps({'addresses': totals['dwarf.unique_addresses'],
        'unsupported_samples_replayed': repaired, 'cohort': 'every original function start/middle/end and nonempty row start'}, indent=2), encoding='utf-8')
    print(totals['dwarf.unique_addresses'], 'original addresses verified;', sum(row['addresses'] for row in repaired), 'unsupported addresses explicitly replayed', flush=True)


if __name__ == '__main__':
    main()
