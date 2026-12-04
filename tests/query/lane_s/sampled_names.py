# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
"""Recheck the original 702 address-name probes with explicit alias policy."""
import collections
import json

from investigate import OLD, OUT, recs
from classify_pdb_names import undecorate


def main():
    source = json.loads((OLD / 'verified-oracles-pdb.json').read_text())['rows']
    counts = collections.Counter()
    examples = collections.defaultdict(list)
    for row in source:
        ident = row['id']
        expected = recs((OLD / 'verified-oracles' / f'pdb-{ident}-locals.tsv').read_text(encoding='utf-8'), 'Q')
        actual = {q[1]: q for q in recs((OUT / 'final-provider-v2' / f'pdb-{ident}-native-queries.tsv').read_text(encoding='utf-8'), 'Q')}
        aliases = collections.defaultdict(set)
        for symbol in recs((OUT / 'final-provider-v2' / f'pdb-{ident}-provider.tsv').read_text(encoding='utf-8'), 'S'):
            aliases[int(symbol[1], 16)].add(symbol[4])
            aliases[int(symbol[1], 16)].add(undecorate(symbol[4]))
        for reference in expected:
            got = actual.get(reference[1])
            if not got or not int(reference[2]) or int(got[2]) not in (0, 10):
                continue
            counts['compared'] += 1
            if got[3] == reference[3]:
                key = 'literal'
            elif reference[3] in aliases[int(reference[1], 16) - int(got[4], 16)]:
                key = 'raw_name_or_folded_alias_policy'
            else:
                key = 'unclassified'
            counts[key] += 1
            if key != 'literal' and len(examples[key]) < 3:
                examples[key].append({'id': ident, 'path': row['path'], 'ours': got, 'oracle': reference})
    (OUT / 'sampled-name-comparison.json').write_text(json.dumps({'totals': dict(counts), 'examples': dict(examples)}, indent=2), encoding='utf-8')
    print(dict(counts), flush=True)


if __name__ == '__main__':
    main()
