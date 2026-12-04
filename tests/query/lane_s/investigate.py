# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
"""Offline diagnosis of the previous lane-S comparison, without hiding rows."""
import collections
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(r'C:\xxfc_work\xxsymbols\r2s')
OLD = Path(r'F:\ownCloud_build\xxsymbols\agents\r2_s\out')
OUT = Path(r'F:\ownCloud_build\xxsymbols\agents\r2_s_fix\out')
EVIDENCE = OLD / 'verified-oracles'
QUERY = ROOT / 'build/xxsymbols_query_lane_s.exe'


def run(args, data=''):
    result = subprocess.run([str(x) for x in args], input=data, encoding='utf-8',
                            errors='replace', capture_output=True, timeout=600,
                            creationflags=subprocess.CREATE_NO_WINDOW)
    if result.returncode:
        raise RuntimeError((args, result.returncode, result.stderr[:1000]))
    return result.stdout


def recs(text, tag):
    return [line.split('\t') for line in text.splitlines() if line.startswith(tag + '\t')]


def basename(text):
    return text.replace('\\', '/').rsplit('/', 1)[-1].lower()


def entries(kind):
    return json.loads((OLD / f'verified-oracles-{kind}.json').read_text())['rows']


def dwarf():
    sys.path.insert(0, str(Path(__file__).parent))
    from compare_oracles import a2l_groups
    found = []
    for row in entries('dwarf'):
        if not any(row.get(k, 0) for k in ('line_mismatch', 'name_mismatch', 'inline_stack_mismatch')):
            continue
        ident = row['id']
        dump = (EVIDENCE / f'dwarf-{ident}-provider.tsv').read_text(encoding='utf-8')
        base = int(recs(dump, 'M')[0][1], 16)
        oracle = a2l_groups((EVIDENCE / f'dwarf-{ident}-addr2line.txt').read_text(encoding='utf-8'))
        addresses = [a - base for a in oracle]
        answers = run([QUERY, 'query', row['path'], 2], ''.join(f'{a:x}\n' for a in addresses))
        actual = {int(q[1], 16): q for q in recs(answers, 'Q')}
        names = sorted({q[3] for q in actual.values()})
        demangled = run([r'C:\Qt\Tools\mingw1310_64\bin\c++filt.exe'], '\n'.join(names) + '\n')
        name_map = dict(zip(names, demangled.splitlines()))
        groups = collections.defaultdict(list)
        for pc, q in actual.items():
            frames = oracle[pc + base]
            name, file, line = frames[0]
            if line and (int(q[5]) != 0 or int(q[7]) != line or basename(q[6]) != basename(file)):
                groups['line'].append({'pc': hex(pc), 'ours': q[5:9], 'oracle': frames})
            outer = frames[-1][0]
            got_name = name_map.get(q[3], q[3])
            if outer != '??' and got_name != outer and got_name.removeprefix('_') != outer:
                groups['name'].append({'pc': hex(pc), 'ours': q[2:5], 'oracle': frames})
        saved = EVIDENCE / f'dwarf-{ident}-inline.tsv'
        if saved.exists():
            inlines = collections.defaultdict(list)
            for f in recs(saved.read_text(encoding='utf-8'), 'I'):
                inlines[int(f[1], 16)].append(f)
            for pc, got in inlines.items():
                wanted = oracle[pc + base]
                if len(got) != len(wanted) or any(int(g[4]) != w[2] or
                        (basename(g[3]) != basename(w[1]) and (w[2] or w[1] not in ('', '??')))
                        for g, w in zip(got, wanted)):
                    groups['inline'].append({'pc': hex(pc), 'ours': got, 'oracle': wanted})
        result = {'id': ident, 'path': row['path'], 'differences': dict(groups)}
        found.append(result)
        print(ident, Path(row['path']).name, {k: len(v) for k, v in groups.items()}, flush=True)
    (OUT / 'diagnosis-dwarf.json').write_text(json.dumps(found, indent=2), encoding='utf-8')


def pdb():
    found = []
    for row in entries('pdb'):
        ident = row['id']
        item = {'id': ident, 'path': row['path'], 'differences': {}}
        dump = (EVIDENCE / f'pdb-{ident}-provider.tsv').read_text(encoding='utf-8')
        oracle = (EVIDENCE / f'pdb-{ident}-dbghelp.tsv').read_text(encoding='utf-8')
        got_lines = {(int(l[1], 16), int(l[3]), basename(l[6])) for l in recs(dump, 'L')}
        wanted_lines = {(int(l[1], 16), int(l[2]), basename(l[3])) for l in recs(oracle, 'L')}
        missing_lines = sorted(wanted_lines - got_lines)
        if missing_lines:
            item['differences']['enumerated_lines'] = missing_lines
        got_names = {(int(s[1], 16), s[4]) for s in recs(dump, 'S')}
        wanted_names = {(int(s[1], 16), s[5]) for s in recs(oracle, 'S')}
        missing_names = sorted(wanted_names - got_names)
        if missing_names:
            item['differences']['names_count'] = len(missing_names)
            item['differences']['names'] = missing_names[:10]
        if row.get('address_mismatch') or row.get('line_mismatch'):
            expected = recs((EVIDENCE / f'pdb-{ident}-queries.tsv').read_text(encoding='utf-8'), 'Q')
            # Compare only the addresses whose displacement/line can disagree;
            # the full rerun will independently regenerate every sampled row.
            addresses = [int(q[1], 16) for q in expected]
            answers = run([QUERY, 'query', row['path'], 1], ''.join(f'{a:x}\n' for a in addresses))
            actual = {int(q[1], 16): q for q in recs(answers, 'Q')}
            address_diffs = []
            line_diffs = []
            for q in expected:
                pc = int(q[1], 16)
                got = actual.get(pc)
                if got is None:
                    raise RuntimeError(('missing query', ident, pc))
                if int(q[2]) and (int(got[2]) not in (0, 10) or int(got[4], 16) != int(q[4], 16)):
                    address_diffs.append({'pc': hex(pc), 'ours': got[2:], 'oracle': q[2:]})
                if int(q[5]) and (int(got[5]) != 0 or int(got[7]) != int(q[7]) or basename(got[6]) != basename(q[6])):
                    line_diffs.append({'pc': hex(pc), 'ours': got[2:], 'oracle': q[2:]})
            item['differences']['address'] = address_diffs
            item['differences']['line'] = line_diffs
        found.append(item)
        print(ident, {k: len(v) if isinstance(v, list) else v for k, v in item['differences'].items()}, flush=True)
        (OUT / 'diagnosis-pdb.json').write_text(json.dumps(found, indent=2), encoding='utf-8')


if __name__ == '__main__':
    OUT.mkdir(parents=True, exist_ok=True)
    {'dwarf': dwarf, 'pdb': pdb}[sys.argv[1]]()
