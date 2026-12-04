"""Copyright (c) 2026 hors<horsicq@gmail.com>; SPDX-License-Identifier: MIT.
Run oracle.ps1 first, then compare every record of every method with SRM.
"""
import collections
import os
import pathlib
import subprocess
import sys
import uuid


def public_expected(lines):
    records = [line.split('\t') for line in lines]
    documents = {r[1]: r[2] for r in records if r[0] == 'D'}
    file_counts = collections.Counter(documents.values())
    lengths = {r[1]: r[2] for r in records if r[0] == 'L'}
    methods = collections.defaultdict(list)
    result = []
    source_link = ''
    link_guid = uuid.UUID('cc110556-a091-4d38-9fec-25ab9a351a6a').bytes_le.hex()
    for r in records:
        if r[0] in ('D', 'V', 'K', 'Q', 'I', 'J', 'H', 'L', 'S', 'W'):
            result.append('\t'.join(r))
        elif r[0] == 'M':
            result.append('\t'.join([r[0], r[1], r[3], r[4]]))
        elif r[0] == 'P':
            methods[r[1]].append(r)
        elif r[0] == 'C' and r[4] == link_guid:
            source_link = r[5]
    result.append('SL\t' + source_link)
    for method, points in methods.items():
        for i, p in enumerate(points):
            end = points[i + 1][2] if i + 1 < len(points) else lengths.get(method, str(0xffffffff))
            row = [documents[p[3]], p[4], method, p[2], end, p[4], p[5], p[6], p[7], p[8]]
            result.append('\t'.join(['P'] + row))
            if p[8] == '0':
                result.extend(['\t'.join(['R'] + row)] * file_counts[documents[p[3]]])
    return result

exe = pathlib.Path(sys.argv[1])
output = pathlib.Path(os.environ.get('XXSYM_LANE_N_ORACLE_OUT', sys.argv[2]))
totals = collections.Counter()
public_totals = collections.Counter()
rows = []
for path in (output / 'oracle-inputs.txt').read_text(encoding='utf-8-sig').splitlines():
    stem = pathlib.Path(path).name
    oracle = (output / (stem + '.oracle.tsv')).read_text(encoding='utf-8').splitlines()
    run = subprocess.run([str(exe), '--dump', path], capture_output=True, text=True, timeout=120)
    if run.returncode:
        raise SystemExit(run.stderr)
    actual = run.stdout.splitlines()
    (output / (stem + '.actual.tsv')).write_text(run.stdout, encoding='utf-8')
    expected_count, actual_count = collections.Counter(oracle), collections.Counter(actual)
    if expected_count != actual_count:
        missing, extra = expected_count - actual_count, actual_count - expected_count
        for label, values in [('MISSING', missing), ('EXTRA', extra)]:
            for value, count in list(values.items())[:12]:
                print(label, count, value[:500])
        raise SystemExit('ORACLE_MISMATCH: ' + stem)
    counts = collections.Counter(line.split('\t', 1)[0] for line in oracle)
    totals.update(counts)
    rows.append((stem, dict(counts)))
    print('ORACLE_OK:', stem, dict(counts))
    public_run = subprocess.run([str(exe), '--dump-public', path], capture_output=True, text=True, timeout=120)
    if public_run.returncode:
        raise SystemExit(public_run.stderr)
    expected_public = public_expected(oracle)
    debug_methods = {r.split('\t')[1] for r in oracle if r.startswith('M\t')}
    # MethodDef slots without MDI rows have no corresponding SRM M record.
    # Their presence/empty information is checked by the lane's fixture test.
    actual_public = [r for r in public_run.stdout.splitlines()
                     if not r.startswith('M\t') or r.split('\t')[1] in debug_methods]
    expected_counter = collections.Counter(expected_public)
    actual_counter = collections.Counter(actual_public)
    if expected_counter != actual_counter:
        for label, values in [('PUBLIC_MISSING', expected_counter - actual_counter),
                              ('PUBLIC_EXTRA', actual_counter - expected_counter)]:
            for value, count in list(values.items())[:12]:
                print(label, count, value[:500])
        raise SystemExit('PUBLIC_ORACLE_MISMATCH: ' + stem)
    public_counts = collections.Counter(r.split('\t', 1)[0] for r in expected_public)
    public_totals.update(public_counts)
    (output / (stem + '.public.tsv')).write_text(public_run.stdout, encoding='utf-8')
    print('PUBLIC_ORACLE_OK:', stem, dict(public_counts))
print('ORACLE_TOTAL_OK:', dict(totals))
print('PUBLIC_ORACLE_TOTAL_OK:', dict(public_totals))
(output / 'oracle-summary.txt').write_text('\n'.join(f'{name}: {counts}' for name, counts in rows) + '\nTOTAL: ' + str(dict(totals)) + '\n', encoding='utf-8')
(output / 'public-oracle-summary.txt').write_text(str(dict(public_totals)) + '\n', encoding='utf-8')
