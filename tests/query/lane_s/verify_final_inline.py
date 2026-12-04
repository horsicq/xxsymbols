# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
"""Replay every GNU inline-stack probe using the final executable."""
import collections
import json
import subprocess

from investigate import OUT, basename, recs
from compare_oracles import a2l_groups
from verify_final_binary import normalized_paths


def main():
    rows = json.loads((OUT / 'final-oracles-dwarf.json').read_text())['rows']
    totals = collections.Counter()
    files = 0
    for row in rows:
        ident = row['id']
        evidence = OUT / 'final-oracles'
        dump = (evidence / f'dwarf-{ident}-provider.tsv').read_text(encoding='utf-8')
        base = int(recs(dump, 'M')[0][1], 16)
        expected = a2l_groups((evidence / f'dwarf-{ident}-addr2line.txt').read_text(encoding='utf-8'))
        addresses = sorted(pc - base for pc, frames in expected.items() if len(frames) > 1)[:32]
        if not addresses:
            continue
        path = evidence / f'dwarf-{ident}-inline.tsv'
        previous = path.read_text(encoding='utf-8')
        result = subprocess.run([str(OUT / 'final-bin-v3/query.exe'), 'inline', row['path'], '2'],
                                input=''.join(f'{pc:x}\n' for pc in addresses), capture_output=True,
                                encoding='utf-8', errors='replace', timeout=600,
                                creationflags=subprocess.CREATE_NO_WINDOW)
        if result.returncode or normalized_paths(result.stdout) != normalized_paths(previous):
            raise RuntimeError(('Final inline answers changed', ident, result.returncode))
        path.write_text(result.stdout, encoding='utf-8')
        actual = collections.defaultdict(list)
        for frame in recs(result.stdout, 'I'):
            actual[int(frame[1], 16)].append(frame)
        for pc in addresses:
            wanted = expected[pc + base]
            got = actual[pc]
            good = len(got) == len(wanted) and all(int(native[4]) == reference[2] and
                (basename(native[3]) == basename(reference[1]) or (not reference[2] and reference[1] in ('', '??')))
                for native, reference in zip(got, wanted))
            totals['compared'] += 1
            totals['matched' if good else 'mismatched'] += 1
        files += 1
    if dict(totals) != {'compared': 387, 'matched': 276, 'mismatched': 111}:
        raise RuntimeError(('Final inline comparison totals changed', totals))
    data = {'files': files, 'totals': dict(totals), 'final_binary': str(OUT / 'final-bin-v3/query.exe')}
    (OUT / 'final-inline-verification.json').write_text(json.dumps(data, indent=2), encoding='utf-8')
    print(data, flush=True)


if __name__ == '__main__':
    main()
