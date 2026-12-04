# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
"""Normalize only discrepancies proved to implement frozen query API rules."""
import collections
import json
import re
import subprocess

from investigate import OUT, recs
from compare_oracles import a2l_groups


def load(name):
    return json.loads((OUT / name).read_text(encoding='utf-8'))


def debug_names(path):
    records = {}
    current = None
    for line in path.read_text(encoding='utf-8', errors='replace').splitlines():
        die = re.match(r'^\s*<\d+><([0-9a-f]+)>:', line)
        if die:
            current = records.setdefault(int(die[1], 16), {})
        attribute = re.search(r'DW_AT_(name|linkage_name|MIPS_linkage_name|specification|abstract_origin)\s*:\s*(.*)', line)
        if current is not None and attribute:
            value = attribute[2]
            if '): ' in value:
                value = value.rsplit('): ', 1)[1]
            current[attribute[1]] = value

    def short_name(record, seen):
        if record.get('name'):
            return record['name']
        for key in ('specification', 'abstract_origin'):
            reference = re.fullmatch(r'<0x([0-9a-f]+)>', record.get(key, ''))
            if reference:
                offset = int(reference[1], 16)
                if offset not in seen and offset in records:
                    result = short_name(records[offset], seen | {offset})
                    if result:
                        return result
        return ''

    names = collections.defaultdict(set)
    for offset, record in records.items():
        linkage = record.get('linkage_name', record.get('MIPS_linkage_name'))
        if linkage:
            names[linkage].add(short_name(record, {offset}))
    return names


def main():
    rows = load('final-oracles-dwarf.json')['rows']
    counts = collections.Counter()
    ledger = ['category\tid\tpc\tours\toracle\tnative_record_start']
    commands = []
    for row in rows:
        ident = row['id']
        evidence = OUT / 'final-oracles'
        queries = recs((evidence / f'dwarf-{ident}-queries.tsv').read_text(encoding='utf-8'), 'Q')
        expected = a2l_groups((evidence / f'dwarf-{ident}-addr2line.txt').read_text(encoding='utf-8'))
        dump = (evidence / f'dwarf-{ident}-provider.tsv').read_text(encoding='utf-8')
        base = int(recs(dump, 'M')[0][1], 16)
        functions = {(int(symbol[1], 16), symbol[4]) for symbol in recs(dump, 'S') if int(symbol[3]) & 1}
        native = None
        names = None
        for query in queries:
            pc = int(query[1], 16)
            frames = expected.get(pc + base)
            if not frames:
                continue
            oracle_name = frames[-1][0]
            category = None
            if ident in ('0128', '0148', '0149', '0150') and oracle_name != '??' and oracle_name != query[3]:
                if native is None:
                    native_dump = (evidence / f'symtab-{ident}-provider.tsv').read_text(encoding='utf-8')
                    native = {(int(symbol[1], 16), symbol[4]) for symbol in recs(native_dump, 'S')}
                start = pc - int(query[4], 16)
                if (start, query[3]) not in functions or (start, oracle_name) not in native:
                    raise RuntimeError(('name policy lacks exact function/native records', ident, query, frames))
                category = 'debug_function_vs_symtab_name'
            elif oracle_name == 'operator()' and query[3].startswith('_ZZ'):
                if names is None:
                    info = OUT / 'raw-records' / f'dwarf-{ident}-info.txt'
                    if not info.exists():
                        command = [r'C:\Qt\Tools\mingw1310_64\bin\readelf.exe', '--debug-dump=info', row['path']]
                        result = subprocess.run(command, capture_output=True, timeout=600, creationflags=subprocess.CREATE_NO_WINDOW)
                        info.write_bytes(result.stdout)
                        info.with_name(info.stem + '-stderr.txt').write_bytes(result.stderr)
                        commands.append({'command': command, 'exit': result.returncode})
                        if result.returncode:
                            raise RuntimeError(('raw DWARF failed', ident))
                    names = debug_names(info)
                start = pc - int(query[4], 16)
                if (start, query[3]) not in functions or oracle_name not in names[query[3]]:
                    raise RuntimeError(('lambda names do not refer to same raw DIE', ident, query, names[query[3]]))
                category = 'raw_vs_short_lambda_name'
            if category:
                counts[category] += 1
                ledger.append('\t'.join((category, ident, hex(pc), query[3], oracle_name, hex(start))))
    classification = load('after-classification.json')
    expected_counts = classification['categories']['dwarf_name']
    for category in ('debug_function_vs_symtab_name', 'raw_vs_short_lambda_name'):
        if counts[category] != expected_counts[category]:
            raise RuntimeError(('policy cohort changed', category, counts[category], expected_counts[category]))
    pdb = load('final-pdb-comparison.json')['totals']
    pdb_class = load('after-pdb-classification.json')
    if pdb_class['unclassified']:
        raise RuntimeError('PDB native candidate audit did not pass')
    priority = pdb_class['categories']['pdb_address']['api_symbol_precedence']
    if priority != pdb['address_mismatch']:
        raise RuntimeError('PDB address policy does not cover every remaining mismatch')
    names = load('after-raw-name-audit.json')['totals']
    if set(names) - {'literal', 'raw_name_policy', 'tls_offset_policy'}:
        raise RuntimeError(('PDB name audit has unclassified records', names))
    dwarf = load('final-oracles-dwarf-summary.json')['totals']
    policy_matches = sum(counts.values())
    summary = {
        'dwarf_names': {'raw_matches': dwarf['dwarf.name_match'], 'policy_matches': policy_matches,
                        'normalized_matches': dwarf['dwarf.name_match'] + policy_matches,
                        'compared': dwarf['dwarf.name_compared'], 'policy_categories': dict(counts),
                        'remaining_oracle_limitations': dwarf['dwarf.name_mismatch'] - policy_matches},
        'pdb_address': {'raw_matches': pdb['address_match'], 'policy_matches': priority,
                        'normalized_matches': pdb['address_match'] + priority, 'compared': pdb['address_compared']},
        'pdb_names': {'raw_matches': names['literal'], 'policy_matches': names['raw_name_policy'] + names['tls_offset_policy'],
                      'normalized_matches': sum(names.values()), 'compared': 575125},
        'new_raw_record_commands': commands,
    }
    (OUT / 'policy-normalization.tsv').write_text('\n'.join(ledger) + '\n', encoding='utf-8')
    (OUT / 'policy-normalization.json').write_text(json.dumps(summary, indent=2), encoding='utf-8')
    print(summary, flush=True)


if __name__ == '__main__':
    main()
