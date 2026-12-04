# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
"""Validate remaining PDB differences against actual native candidates."""
import collections
import json

from investigate import OLD, OUT, basename, recs
from classify_results import Audit


def load(path):
    return json.loads(path.read_text(encoding='utf-8'))


def rank(kind):
    if kind & 1:
        return 0
    if kind & 2:
        return 1
    if kind & 12:
        return 2
    if kind & 128:
        return 4
    return 3


def main():
    before = Audit()
    after = Audit()
    original = {row['id']: row for row in load(OUT / 'diagnosis-pdb.json')}
    final = load(OUT / 'final-pdb-differences.json')
    for row in final:
        ident = row['id']
        path = row['path']
        dump = (OUT / 'final-provider-v2' / f'pdb-{ident}-provider.tsv').read_text(encoding='utf-8')
        by_address = collections.defaultdict(list)
        for symbol in recs(dump, 'S'):
            by_address[int(symbol[1], 16)].append(symbol)
        lines_by_location = collections.defaultdict(list)
        for line in recs(dump, 'L'):
            lines_by_location[(basename(line[6]), int(line[3]))].append((int(line[1], 16), int(line[2], 16)))
        new_queries = {q[1]: q for q in recs((OUT / 'final-provider-v2' / f'pdb-{ident}-native-queries.tsv').read_text(encoding='utf-8'), 'Q')}
        for difference in original[ident]['differences'].get('address', []):
            pc = int(difference['pc'], 16)
            got = new_queries[f'{pc:x}']
            if ident in ('0223', '0237', '0241', '0243'):
                category = 'missing_legacy_segment_mapping'
            elif ident == '0315' and int(got[2]) in (0, 10) and int(got[4], 16) == int(difference['oracle'][2], 16):
                category = 'missing_mips_procedures'
            else:
                category = 'api_symbol_precedence'
            before.add('pdb_address', category, ident, path, difference)
        for difference in row['differences'].get('address', []):
            pc = int(difference['pc'], 16)
            got = difference['ours']
            ref = difference['oracle']
            chosen = pc - int(got[4], 16)
            reference = pc - int(ref[4], 16)
            candidates = [s for s in by_address[chosen] if s[4] == got[3]]
            alternatives = by_address[reference]
            valid = False
            if int(got[2]) in (0, 10) and candidates and alternatives:
                for candidate in candidates:
                    for alternative in alternatives:
                        if rank(int(candidate[3])) < rank(int(alternative[3])):
                            valid = True
                        elif int(candidate[3]) & 1 and int(alternative[3]) & 1 and int(candidate[2]) <= int(alternative[2]):
                            valid = True
            category = 'api_symbol_precedence' if valid else 'unclassified'
            if not valid:
                after.unclassified.append({'comparison': 'pdb_address', 'id': ident, **difference,
                                           'candidates': candidates, 'alternatives': alternatives})
            after.add('pdb_address', category, ident, path, {**difference, 'chosen_records': candidates[:3], 'oracle_records': alternatives[:3]})
        for difference in original[ident]['differences'].get('line', []):
            category = 'missing_c11_lines' if ident in ('0223', '0237', '0241', '0243') else 'folded_or_duplicate_line_records'
            before.add('pdb_line', category, ident, path, difference)
        for difference in row['differences'].get('line', []):
            pc = int(difference['pc'], 16)
            got = difference['ours']
            ref = difference['oracle']
            ours = lines_by_location[(basename(got[6]), int(got[7]))]
            oracle = lines_by_location[(basename(ref[6]), int(ref[7]))]
            ours_live = [value for value in ours if value[0] <= pc < value[1]]
            oracle_live = [value for value in oracle if value[0] <= pc < value[1]]
            valid = bool(ours_live and oracle_live)
            category = 'folded_or_duplicate_line_records' if valid else 'unclassified'
            if not valid:
                after.unclassified.append({'comparison': 'pdb_line', 'id': ident, **difference, 'ours_live': ours_live, 'oracle_live': oracle_live})
            after.add('pdb_line', category, ident, path, {**difference, 'ours_raw_ranges': ours_live[:3], 'oracle_raw_ranges': oracle_live[:3]})
        for difference in original[ident]['differences'].get('enumerated_lines', []):
            before.add('pdb_enum_lines', 'missing_c11_lines', ident, path, {'oracle': difference, 'ours': 'missing'})
        for difference in row['differences'].get('enumerated_lines', []):
            after.unclassified.append(('pdb_enum_lines', ident, difference))
    for phase, audit in (('before', before), ('after', after)):
        names = load(OUT / f'{phase}-raw-name-audit.json')
        for row in names['rows']:
            for key, count in row['counts'].items():
                if key == 'literal':
                    continue
                if key.startswith('unclassified'):
                    category = 'missing_mips_procedures' if row['id'] == '0315' else 'missing_legacy_segment_mapping'
                    if phase == 'after':
                        audit.unclassified.append(('pdb_names', row['id'], key, count))
                else:
                    category = key
                audit.categories['pdb_names'][category] += count
                for example in row['examples'].get(key, []):
                    if len(audit.examples['pdb_names'][category]) < 12:
                        audit.examples['pdb_names'][category].append({'id': row['id'], 'file': row['path'], 'detail': example})
        audit.save(phase + '-pdb-classification.json')
        print(phase, {key: dict(value) for key, value in audit.categories.items()}, 'unclassified', len(audit.unclassified), flush=True)


if __name__ == '__main__':
    main()
