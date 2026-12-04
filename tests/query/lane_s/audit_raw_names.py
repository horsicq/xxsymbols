# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
"""Normalize DbgHelp display names by paired independent raw enumeration."""
import collections
import json
import sys

from investigate import OLD, OUT, recs
from classify_pdb_names import undecorate


def compare(row, evidence):
    ident = row['id']
    provider_path = evidence / f'pdb-{ident}-provider.tsv'
    final_provider = OUT / 'final-provider-v2' / f'pdb-{ident}-provider.tsv'
    if evidence == OUT / 'final-oracles' and final_provider.exists():
        provider_path = final_provider
    oracle_path = evidence / f'pdb-{ident}-dbghelp.tsv'
    raw_path = OUT / 'paired-names' / f'pdb-{ident}.tsv'
    if not provider_path.exists() or not oracle_path.exists() or not raw_path.exists():
        return None
    native = recs(provider_path.read_text(encoding='utf-8'), 'S')
    reference = recs(oracle_path.read_text(encoding='utf-8'), 'S')
    paired_text = raw_path.read_text(encoding='utf-8')
    paired_reference = recs(paired_text, 'S')
    raw = recs(paired_text, 'U')
    if paired_reference != reference:
        raise RuntimeError(('paired enumeration changed', ident))
    if len(raw) != len(reference):
        raise RuntimeError(('enumeration count changed', ident, len(raw), len(reference)))
    by_address = collections.defaultdict(set)
    tls = set()
    tls_records = collections.defaultdict(list)
    normalized = collections.defaultdict(set)
    for symbol in native:
        by_address[int(symbol[1], 16)].add(symbol[4])
        normalized[int(symbol[1], 16)].add(undecorate(symbol[4]))
        if int(symbol[3]) & 8:
            tls.add(symbol[4])
            tls_records[symbol[4]].append(symbol)
    compared = set()
    counts = collections.Counter()
    examples = collections.defaultdict(list)
    missing = []
    for ref, exact in zip(reference, raw):
        if exact[2] != '1':
            raise RuntimeError(('SymFromIndex failed', ident, ref, exact))
        pc = int(ref[1], 16)
        display_name = ref[5]
        raw_name = exact[3]
        if (pc, display_name) in compared:
            continue
        compared.add((pc, display_name))
        if display_name in by_address[pc]:
            key = 'literal'
        elif raw_name in by_address[pc]:
            key = 'raw_name_policy'
        elif display_name in normalized[pc]:
            key = 'raw_name_policy'
        elif int(ref[4]) & 0x4000 and raw_name in tls:
            key = 'tls_offset_policy'
        else:
            key = 'unclassified_tag_' + ref[3]
            missing.append({'pc': hex(pc), 'raw': raw_name, 'oracle': ref})
        counts[key] += 1
        if key != 'literal' and len(examples[key]) < 3:
            examples[key].append({'pc': hex(pc), 'ours': sorted(by_address[pc])[:8],
                                  'oracle': display_name, 'raw_record_name': raw_name,
                                  'flags': ref[4], 'tag': ref[3], 'ours_tls_records': tls_records.get(raw_name, [])})
    return {'id': ident, 'path': row['path'], 'counts': dict(counts), 'examples': dict(examples), 'missing': missing}


def main():
    phase = sys.argv[1]
    evidence = OLD / 'verified-oracles' if phase == 'before' else OUT / 'final-oracles'
    rows = json.loads((OLD / 'verified-oracles-pdb.json').read_text())['rows']
    results = []
    totals = collections.Counter()
    for row in rows:
        result = compare(row, evidence)
        if result is None:
            continue
        results.append(result)
        totals.update(result['counts'])
        print(result['id'], result['counts'], flush=True)
    (OUT / f'{phase}-raw-name-audit.json').write_text(
        json.dumps({'totals': dict(totals), 'rows': results}, indent=2), encoding='utf-8')
    print(dict(totals), flush=True)


if __name__ == '__main__':
    main()
