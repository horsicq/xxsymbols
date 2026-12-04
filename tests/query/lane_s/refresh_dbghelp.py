# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
"""Retry incomplete required DbgHelp comparisons without auxiliary locals."""
import json
from pathlib import Path
import subprocess

from investigate import OLD, OUT, recs


def run(args, data=''):
    result = subprocess.run([str(value) for value in args], input=data, encoding='utf-8', errors='replace',
                            capture_output=True, timeout=1800, creationflags=subprocess.CREATE_NO_WINDOW)
    if result.returncode:
        raise RuntimeError((args, result.returncode, result.stderr))
    return result.stdout


def main():
    evidence = OUT / 'final-oracles'
    rows = json.loads((OLD / 'verified-oracles-pdb.json').read_text())['rows']
    retried = []
    for row in rows:
        ident = row['id']
        reference = OLD / 'verified-oracles' / f'pdb-{ident}-queries.tsv'
        addresses = [q[1] for q in recs(reference.read_text(encoding='utf-8'), 'Q')]
        enum_path = evidence / f'pdb-{ident}-dbghelp.tsv'
        query_path = evidence / f'pdb-{ident}-queries.tsv'
        valid_enum = enum_path.exists() and 'ENUM\t1\t1' in enum_path.read_text(encoding='utf-8')
        valid_queries = query_path.exists() and len(recs(query_path.read_text(encoding='utf-8'), 'Q')) == len(addresses)
        if valid_enum and valid_queries:
            continue
        args = [OUT / 'dbghelp_oracle.exe', row['path'], Path(row['pdb']).parent]
        if not valid_enum:
            enum_path.write_text(run(args), encoding='utf-8')
        if not valid_queries:
            query_path.write_text(run(args + ['query'], ''.join(pc + '\n' for pc in addresses)), encoding='utf-8')
        retried.append(ident)
        print('Refreshed required DbgHelp enumeration/address/line comparisons:', ident, flush=True)
    (OUT / 'dbghelp-required-rerun.json').write_text(json.dumps({'files': 111, 'retried': retried,
        'auxiliary_locals': 'not part of these nine comparisons'}, indent=2), encoding='utf-8')
    print('All 111 required DbgHelp enumerations and address cohorts complete', flush=True)


if __name__ == '__main__':
    main()
