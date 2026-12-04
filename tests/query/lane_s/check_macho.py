# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
"""Independent LLVM nm check for containers unsupported by GNU nm."""
import json
from pathlib import Path
import subprocess

from investigate import OUT, recs


def main():
    rows = json.loads((OUT / 'final-oracles-symtab.json').read_text())['rows']
    results = []
    for row in rows:
        if not row.get('nm_exit'):
            continue
        ident = row['id']
        native = (OUT / 'final-oracles' / f'symtab-{ident}-provider.tsv').read_text(encoding='utf-8')
        meta = recs(native, 'M')[0]
        base = int(meta[1], 16)
        actual = {(s[4], int(s[1], 16) + base) for s in recs(native, 'S')}
        result = subprocess.run([r'F:\dev\llvm\22.1.8\bin\llvm-nm.exe', '--defined-only', '--format=posix', row['path']],
                                input='', capture_output=True, encoding='utf-8', errors='replace', timeout=60,
                                creationflags=subprocess.CREATE_NO_WINDOW)
        expected = set()
        for line in result.stdout.splitlines():
            fields = line.split()
            if len(fields) >= 3:
                expected.add((fields[0], int(fields[2], 16)))
        if result.returncode:
            raise RuntimeError(result.stderr)
        (OUT / 'final-oracles' / f'macho-{ident}-llvm-nm.txt').write_text(result.stdout, encoding='utf-8')
        results.append({'id': ident, 'path': row['path'], 'compared': len(expected), 'matched': len(expected & actual), 'mismatched': len(expected - actual)})
    totals = {key: sum(row[key] for row in results) for key in ('compared', 'matched', 'mismatched')}
    (OUT / 'macho-comparison.json').write_text(json.dumps({'totals': totals, 'rows': results}, indent=2), encoding='utf-8')
    print(totals, flush=True)


if __name__ == '__main__':
    main()
