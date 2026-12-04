# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
"""Persist independent LLVM answers for every original DWARF discrepancy."""
import collections
import json
from pathlib import Path
import subprocess

from investigate import OUT, OLD, EVIDENCE, basename, recs

LLVM = Path(r'F:\dev\llvm\22.1.8\bin\llvm-symbolizer.exe')


def symbolize(path, addresses):
    result = subprocess.run([str(LLVM), '--no-debuginfod', '--output-style=JSON',
                             '--obj=' + str(path)],
                            input=''.join(f'0x{pc:x}\n' for pc in addresses),
                            text=True, encoding='utf-8', errors='replace', capture_output=True,
                            timeout=600, creationflags=subprocess.CREATE_NO_WINDOW)
    if result.returncode:
        raise RuntimeError(result.stderr)
    answers = [json.loads(line) for line in result.stdout.splitlines() if line.startswith('{')]
    if len(answers) != len(addresses):
        raise RuntimeError(('bad LLVM output', path, result.stdout[:200]))
    return answers, result.stderr


def main():
    (OUT / 'secondary').mkdir(exist_ok=True)
    data = json.loads((OUT / 'diagnosis-dwarf.json').read_text())
    totals = collections.Counter()
    findings = []
    for row in data:
        ident = row['id']
        dump = (EVIDENCE / f'dwarf-{ident}-provider.tsv').read_text(encoding='utf-8')
        base = int(recs(dump, 'M')[0][1], 16)
        pcs = sorted({int(d['pc'], 16) for diffs in row['differences'].values() for d in diffs})
        answers, errors = symbolize(row['path'], [pc + base for pc in pcs])
        (OUT / 'secondary' / f'dwarf-{ident}-llvm.json').write_text(
            json.dumps({'tool': str(LLVM), 'answers': answers, 'stderr': errors}, indent=2), encoding='utf-8')
        by_pc = dict(zip(pcs, answers))
        counts = collections.Counter()
        examples = collections.defaultdict(list)
        for kind, differences in row['differences'].items():
            for diff in differences:
                symbols = by_pc[int(diff['pc'], 16)]['Symbol']
                if kind == 'line':
                    ours = diff['ours']
                    good = int(ours[0]) == 0 and int(ours[2]) == symbols[0]['Line'] and basename(ours[1]) == basename(symbols[0]['FileName'])
                elif kind == 'name':
                    # Preserve raw answers. Name normalization is classified separately.
                    good = diff['oracle'][-1][0] != symbols[-1]['FunctionName']
                else:
                    ours = diff['ours']
                    good = len(ours) == len(symbols) and all(int(a[4]) == b['Line'] and
                        (basename(a[3]) == basename(b['FileName']) or not b['Line']) for a, b in zip(ours, symbols))
                key = kind + ('.ours_agrees' if good else '.other')
                counts[key] += 1
                if len(examples[key]) < 3:
                    examples[key].append({**diff, 'llvm': symbols})
        findings.append({'id': ident, 'path': row['path'], 'counts': dict(counts), 'examples': dict(examples)})
        totals.update(counts)
        print(ident, dict(counts), flush=True)
    (OUT / 'secondary-summary.json').write_text(json.dumps({'totals': dict(totals), 'rows': findings}, indent=2), encoding='utf-8')


if __name__ == '__main__':
    main()
