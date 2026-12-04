# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
"""Verify all DWARF and symtab answers after the label-only lookup fix."""
import json
import subprocess

from investigate import OLD, OUT, recs, basename


def normalized_paths(text):
    output = []
    for line in text.splitlines():
        fields = line.split('\t')
        if fields[0] == 'Q':
            fields[6] = basename(fields[6])
        elif fields[0] == 'I':
            fields[3] = basename(fields[3])
            fields[5] = basename(fields[5])
        elif fields[0] == 'L':
            fields[6] = basename(fields[6])
        output.append(fields)
    return output


def main():
    results = []
    total_addresses = 0
    for kind, source in (('dwarf', 2), ('symtab', 3)):
        restored_paths = []
        rows = json.loads((OUT / f'final-oracles-{kind}.json').read_text())['rows']
        for row in rows:
            ident = row['id']
            suffix = 'queries' if source == 2 else 'provider'
            path = OUT / 'final-oracles' / f'{kind}-{ident}-{suffix}.tsv'
            expected = path.read_text(encoding='utf-8')
            addresses = [q[1] for q in recs(expected, 'Q')] if source == 2 else []
            mode = 'query' if source == 2 else 'dump'
            result = subprocess.run([str(OUT / 'final-bin-v3/query.exe'), mode, row['path'], str(source)],
                                    input=''.join(address + '\n' for address in addresses), encoding='utf-8', errors='replace',
                                    capture_output=True, timeout=600, creationflags=subprocess.CREATE_NO_WINDOW)
            split_context = source == 2 and ident in ('0109', '0111')
            if split_context and not result.returncode and normalized_paths(result.stdout) == normalized_paths(expected):
                if result.stdout != expected:
                    restored_paths.append(ident)
                path.write_text(result.stdout, encoding='utf-8')
                dumped = subprocess.run([str(OUT / 'final-bin-v3/query.exe'), 'dump', row['path'], '2'], input='',
                    capture_output=True, encoding='utf-8', errors='replace', timeout=600, creationflags=subprocess.CREATE_NO_WINDOW)
                if dumped.returncode:
                    raise RuntimeError(('split dump failed', ident))
                (OUT / 'final-oracles' / f'dwarf-{ident}-provider.tsv').write_text(dumped.stdout, encoding='utf-8')
                expected = result.stdout
            if result.returncode or result.stdout != expected:
                raise RuntimeError(('final provider answers changed', kind, ident, result.returncode))
            total_addresses += len(addresses)
        results.append({'kind': kind, 'files': len(rows), 'byte_identical_outputs': len(rows) - len(restored_paths),
                        'restored_full_source_paths': restored_paths})
        print(kind, len(rows), 'files verified; restored full paths:', restored_paths, flush=True)
    pdb_rows = json.loads((OUT / 'final-provider-pdb.json').read_text())['rows']
    if len(pdb_rows) != 111:
        raise RuntimeError('PDB final replay must complete first')
    pdb_addresses = 0
    for row in pdb_rows:
        ident = row['id']
        native = OUT / 'final-provider-v2'
        expected_dump = (native / f'pdb-{ident}-provider.tsv').read_text(encoding='utf-8')
        expected_queries = (native / f'pdb-{ident}-native-queries.tsv').read_text(encoding='utf-8')
        addresses = [q[1] for q in recs(expected_queries, 'Q')]
        result = subprocess.run([str(OUT / 'final-bin-v3/query.exe'), 'dump', row['path'], '1'],
                                input=''.join(pc + '\n' for pc in addresses), capture_output=True,
                                encoding='utf-8', errors='replace', timeout=1200, creationflags=subprocess.CREATE_NO_WINDOW)
        output = result.stdout.splitlines()
        actual_dump = '\n'.join(line for line in output if not line.startswith('Q\t')) + '\n'
        actual_queries = '\n'.join(line for line in output if line.startswith(('M\t', 'Q\t'))) + '\n'
        if result.returncode or actual_dump != expected_dump or actual_queries != expected_queries:
            raise RuntimeError(('final PDB provider changed', ident, result.returncode))
        pdb_addresses += len(addresses)
        print('PDB final binary verified:', ident, flush=True)
    results.append({'kind': 'pdb', 'files': 111, 'byte_identical_outputs': 111, 'addresses': pdb_addresses})
    (OUT / 'final-binary-verification.json').write_text(json.dumps({'addresses': total_addresses, 'results': results}, indent=2), encoding='utf-8')


if __name__ == '__main__':
    main()
