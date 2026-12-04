# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
"""Compare raw and explicitly undecorated names, preserving every exception."""
import collections
import ctypes
import functools
import json
from pathlib import Path
import sys

from investigate import OLD, OUT, recs

DBGHELP = ctypes.WinDLL('dbghelp.dll')
UNDNAME = DBGHELP.UnDecorateSymbolName
UNDNAME.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint32, ctypes.c_uint32]
UNDNAME.restype = ctypes.c_uint32


@functools.lru_cache(maxsize=300000)
def undecorate(name):
    buffer = ctypes.create_string_buffer(32768)
    # SYMOPT_UNDNAME enumeration uses name-only undecoration.
    if UNDNAME(name.encode('utf-8'), buffer, len(buffer), 0x1000):
        return buffer.value.decode('utf-8', errors='replace')
    return name


def compare(provider, oracle):
    by_address = collections.defaultdict(set)
    normalized = collections.defaultdict(set)
    for symbol in recs(provider, 'S'):
        pc = int(symbol[1], 16)
        name = symbol[4]
        by_address[pc].add(name)
        normalized[pc].add(undecorate(name))
        if name.startswith('_'):
            normalized[pc].add(name[1:])
    references = {(int(s[1], 16), s[5]): s for s in recs(oracle, 'S')}
    counts = collections.Counter()
    examples = collections.defaultdict(list)
    for (pc, name), record in references.items():
        if name in by_address[pc]:
            key = 'literal'
        elif name in normalized[pc]:
            key = 'decoration'
        else:
            key = 'unclassified_tag_' + record[3]
        counts[key] += 1
        if key != 'literal' and len(examples[key]) < 3:
            examples[key].append({'pc': hex(pc), 'ours': sorted(by_address[pc])[:8], 'oracle': record,
                                  'normalized': sorted(normalized[pc])[:8]})
    return counts, examples


def main():
    phase = sys.argv[1]
    evidence = OLD / 'verified-oracles' if phase == 'before' else OUT / 'final-oracles'
    source = OLD / 'verified-oracles-pdb.json'
    totals = collections.Counter()
    rows = []
    for row in json.loads(source.read_text())['rows']:
        ident = row['id']
        provider_path = evidence / f'pdb-{ident}-provider.tsv'
        oracle_path = evidence / f'pdb-{ident}-dbghelp.tsv'
        if not provider_path.exists() or not oracle_path.exists():
            continue
        counts, examples = compare(provider_path.read_text(encoding='utf-8'), oracle_path.read_text(encoding='utf-8'))
        totals.update(counts)
        rows.append({'id': ident, 'path': row['path'], 'counts': dict(counts), 'examples': dict(examples)})
        print(ident, dict(counts), flush=True)
    result = {'totals': dict(totals), 'rows': rows}
    (OUT / f'{phase}-pdb-names.json').write_text(json.dumps(result, indent=2), encoding='utf-8')
    print(dict(totals), flush=True)


if __name__ == '__main__':
    main()
