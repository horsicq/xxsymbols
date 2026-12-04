# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
"""Offline corpus comparisons; all generated evidence stays in the lane out."""
import argparse
import collections
import json
import os
from pathlib import Path
import re
import subprocess
import time
ROOT = Path('C:\\xxfc_work\\xxsymbols\\r2s')
OUT = Path('F:\\ownCloud_build\\xxsymbols\\agents\\r2_s_fix\\out')
GNU = Path('C:\\Qt\\Tools\\mingw1310_64\\bin')
QUERY = Path(os.environ.get('XXSYM_QUERY_TOOL', str(OUT / 'query.exe')))
DBG = OUT / 'dbghelp_oracle.exe'
RUN_TAG = os.environ.get('XXSYM_ORACLE_RUN', 'final')
EVIDENCE = OUT / f'{RUN_TAG}-oracles'
OLD = Path('F:\\ownCloud_build\\xxsymbols\\agents\\r2_s\\out')

def run(args, data='', timeout=240):
    result = subprocess.run([str(x) for x in args], input=data, encoding='utf-8', errors='replace', capture_output=True, timeout=timeout, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    return (result.returncode, result.stdout, result.stderr)

def records(text, tag):
    return [line.split('\t') for line in text.splitlines() if line.startswith(tag + '\t')]

def nm_record(line):
    match = re.fullmatch('(.*) ([A-Za-z?]) ([0-9a-fA-F]+)(?: ([0-9a-fA-F]*))?\\s*', line)
    if not match:
        return None
    return (match[1], match[2], int(match[3], 16))

def corpus(path):
    return [(line.split('\t', 1)[0], Path(line.split('\t', 1)[1])) for line in Path(path).read_text(encoding='utf-8-sig').splitlines() if '\t' in line]

def basename(path):
    return path.replace('\\', '/').rsplit('/', 1)[-1].lower()

def line_number(text):
    match = re.match('^(.*):(\\d+|\\?)(?:\\s.*)?$', text)
    return (match.group(1), 0 if match.group(2) == '?' else int(match.group(2))) if match else ('', 0)

def a2l_groups(text):
    result = {}
    current = None
    pairs = []
    for line in text.splitlines():
        if re.fullmatch('0x[0-9a-fA-F]+', line):
            if current is not None:
                result[current] = [(pairs[i], *line_number(pairs[i + 1])) for i in range(0, len(pairs) - 1, 2)]
            current = int(line, 16)
            pairs = []
        else:
            pairs.append(line)
    if current is not None:
        result[current] = [(pairs[i], *line_number(pairs[i + 1])) for i in range(0, len(pairs) - 1, 2)]
    return result

def query(path, source, mode='dump', addresses=()):
    return run([QUERY, mode, path, source], ''.join((f'{a:x}\n' for a in addresses)))

def dwarf_one(ident, path):
    row = {'id': ident, 'path': str(path), 'kind': 'dwarf'}
    code, dump, error = query(path, 2)
    (EVIDENCE / f'dwarf-{ident}-provider.tsv').write_text(dump, encoding='utf-8')
    row['open'] = code
    row['error'] = error[-1000:]
    meta = records(dump, 'M')
    if not meta:
        row['provider_error'] = dump[:1000]
        return row
    base = int(meta[0][1], 16)
    syms = records(dump, 'S')
    lines = records(dump, 'L')
    functions = [s for s in syms if int(s[3]) & 1]
    addresses = set()
    function_samples = 0
    line_samples = 0
    for s in functions:
        a = int(s[1], 16)
        size = int(s[2])
        addresses.add(a)
        function_samples += 1
        if size > 1:
            addresses.add(a + size // 2)
            addresses.add(a + size - 1)
            function_samples += 2
    for line in lines:
        a, b = (int(line[1], 16), int(line[2], 16))
        if b > a:
            addresses.add(a)
            line_samples += 1
    row.update(functions=len(functions), line_rows=len(lines), function_samples=function_samples, line_samples=line_samples, unique_addresses=len(addresses))
    frozen = OLD / 'verified-oracles' / f'dwarf-{ident}-addr2line.txt'
    if frozen.exists():
        addresses = sorted((a - base for a in a2l_groups(frozen.read_text(encoding='utf-8'))))
    else:
        addresses = sorted(addresses)
    _, answers, err = query(path, 2, 'query', addresses)
    (EVIDENCE / f'dwarf-{ident}-queries.tsv').write_text(answers, encoding='utf-8')
    provider = {int(x[1], 16): x for x in records(answers, 'Q')}
    acode, oracle, aerror = run([GNU / 'addr2line.exe', '-a', '-f', '-i', '-C', '-e', path], ''.join((f'{a + base:x}\n' for a in addresses)), timeout=600)
    (EVIDENCE / f'dwarf-{ident}-addr2line.txt').write_text(oracle, encoding='utf-8')
    row['addr2line_exit'] = acode
    row['addr2line_error'] = aerror[-500:]
    expected = a2l_groups(oracle)
    names = sorted({x[3] for x in provider.values() if len(x) > 3})
    _, demangled, _ = run([GNU / 'c++filt.exe'], '\n'.join(names) + '\n')
    name_map = dict(zip(names, demangled.splitlines()))
    counts = collections.Counter()
    mismatches = []
    inline_addresses = []
    for a in addresses:
        frames = expected.get(a + base, [])
        actual = provider.get(a)
        if not actual or not frames:
            counts['missing_query'] += 1
            continue
        name, file, line = frames[0]
        if line:
            counts['line_compared'] += 1
            ok = int(actual[5]) == 0 and int(actual[7]) == line and (basename(actual[6]) == basename(file))
            counts['line_match' if ok else 'line_mismatch'] += 1
            if not ok and len(mismatches) < 20:
                mismatches.append({'pc': hex(a), 'expected': [file, line], 'actual': actual[5:9]})
        else:
            counts['oracle_line_unknown'] += 1
        outer_name = frames[-1][0]
        if outer_name != '??':
            counts['name_compared'] += 1
            actual_name = name_map.get(actual[3], actual[3])
            ok = actual_name == outer_name or actual_name.removeprefix('_') == outer_name
            counts['name_match' if ok else 'name_mismatch'] += 1
        if len(frames) > 1 and len(inline_addresses) < 32:
            inline_addresses.append(a)
    if inline_addresses:
        _, inline_text, inline_error = query(path, 2, 'inline', inline_addresses)
        (EVIDENCE / f'dwarf-{ident}-inline.tsv').write_text(inline_text, encoding='utf-8')
        actual_frames = collections.defaultdict(list)
        for f in records(inline_text, 'I'):
            actual_frames[int(f[1], 16)].append(f)
        for a in inline_addresses:
            wanted = expected[a + base]
            got = actual_frames[a]
            counts['inline_stacks_compared'] += 1
            ok = len(wanted) == len(got) and all((int(g[4]) == w[2] and (basename(g[3]) == basename(w[1]) or (not w[2] and w[1] in ('', '??'))) for g, w in zip(got, wanted)))
            counts['inline_stack_match' if ok else 'inline_stack_mismatch'] += 1
            counts['inline_frames_compared'] += len(wanted)
    for tool, option, key in [('objdump.exe', '--dwarf=decodedline', 'decodedline'), ('readelf.exe', '--debug-dump=info', 'debug_info')]:
        rc, text, error = run([GNU / tool, option, path], timeout=600)
        (EVIDENCE / f'dwarf-{ident}-{key}.txt').write_text(text, encoding='utf-8')
        row[key + '_exit'] = rc
        row[key + '_bytes'] = len(text)
    row.update(counts)
    row['mismatch_examples'] = mismatches
    _, details, detail_error = query(path, 2, 'func', [int(s[1], 16) for s in functions[:8]])
    (EVIDENCE / f'dwarf-{ident}-functions.tsv').write_text(details, encoding='utf-8')
    row['functions_requested'] = len(records(details, 'F'))
    row['variables_returned'] = len(records(details, 'V'))
    row['types_found'] = sum((int(v[6]) == 0 for v in records(details, 'V')))
    return row

def symtab_one(ident, path):
    row = {'id': ident, 'path': str(path), 'kind': 'symtab'}
    code, dump, error = query(path, 3)
    row['open'] = code
    syms = records(dump, 'S')
    meta = records(dump, 'M')
    base = int(meta[0][1], 16) if meta else 0
    actual = {(s[4], int(s[1], 16) + base) for s in syms}
    rc, text, error = run([GNU / 'nm.exe', '-S', '--defined-only', '--format=posix', path])
    (EVIDENCE / f'symtab-{ident}-nm.txt').write_text(text, encoding='utf-8')
    row['nm_exit'] = rc
    compared = matched = 0
    missing = []
    for line in text.splitlines():
        parsed = nm_record(line)
        if not parsed or parsed[1] not in 'TtDdBbRrGgSsWwVvIi':
            continue
        name, kind, address = parsed
        compared += 1
        if (name, address) in actual:
            matched += 1
        elif len(missing) < 10:
            missing.append([name, kind, hex(address)])
    (EVIDENCE / f'symtab-{ident}-provider.tsv').write_text(dump, encoding='utf-8')
    row.update(symbols=len(syms), compared=compared, matched=matched, mismatched=compared - matched, missing_examples=missing)
    rc, text, error = run([GNU / 'objdump.exe', '-t', path])
    (EVIDENCE / f'symtab-{ident}-objdump.txt').write_text(text, encoding='utf-8')
    row['objdump_exit'] = rc
    row['objdump_bytes'] = len(text)
    return row

def pdb_pairs():
    entries = corpus('F:\\ownCloud_build\\CPDBRipper\\tools\\corpus.tsv')
    pairs = []
    seen = set()
    missing = 0
    for ident, pdb in entries:
        found = []
        for extension in ('.exe', '.dll', '.sys', '.ocx', '.cpl'):
            pe = pdb.with_suffix(extension)
            if pe.is_file():
                found.append(pe)
        if not found:
            missing += 1
        for pe in found:
            key = (str(pe).lower(), str(pdb).lower())
            if key not in seen:
                seen.add(key)
                pairs.append((ident, pe, pdb))
    for directory in sorted({p.parent for _, p in entries if str(p).lower().startswith('f:\\tests\\compilers\\')}):
        local = {p.name.lower(): p for p in directory.iterdir() if p.is_file()}
        for name, pe in local.items():
            if pe.suffix.lower() not in ('.exe', '.dll', '.sys', '.ocx', '.cpl'):
                continue
            pdb = local.get(pe.stem.lower() + '.pdb')
            if pdb and (str(pe).lower(), str(pdb).lower()) not in seen:
                seen.add((str(pe).lower(), str(pdb).lower()))
                pairs.append(('extra-' + str(len(pairs)), pe, pdb))
    pairs.append(('fixture', OUT / 'fixture.exe', OUT / 'fixture.pdb'))
    return (pairs, missing)

def pdb_one(ident, pe, pdb):
    row = {'id': ident, 'path': str(pe), 'pdb': str(pdb), 'kind': 'pdb'}
    code, oracle, error = run([DBG, pe, pdb.parent])
    (EVIDENCE / f'pdb-{ident}-dbghelp.tsv').write_text(oracle, encoding='utf-8')
    row['dbghelp_exit'] = code
    row['dbghelp_module'] = records(oracle, 'M')
    code, dump, error = query(pe, 1)
    (EVIDENCE / f'pdb-{ident}-provider.tsv').write_text(dump, encoding='utf-8')
    row['open'] = code
    syms = records(dump, 'S')
    lines = records(dump, 'L')
    osymbols = records(oracle, 'S')
    olines = records(oracle, 'L')
    row.update(provider_symbols=len(syms), provider_lines=len(lines), dbghelp_symbols=len(osymbols), dbghelp_lines=len(olines))
    if not records(dump, 'M') or not records(oracle, 'M'):
        row['errors'] = [dump[:1000], oracle[:1000]]
        return row
    addresses = set()
    for sym in syms:
        if int(sym[3]) & 1:
            a = int(sym[1], 16)
            size = int(sym[2])
            addresses.add(a)
            if size > 1:
                addresses.update((a + size // 2, a + size - 1))
    addresses.update((int(line[1], 16) for line in lines if int(line[2], 16) > int(line[1], 16)))
    addresses.update((int(sym[1], 16) for sym in osymbols if int(sym[3]) == 5))
    frozen = OLD / 'verified-oracles' / f'pdb-{ident}-queries.tsv'
    if frozen.exists():
        addresses = sorted((int(q[1], 16) for q in records(frozen.read_text(encoding='utf-8'), 'Q')))
    else:
        addresses = sorted(addresses)
    _, answers, _ = query(pe, 1, 'query', addresses)
    (EVIDENCE / f'pdb-{ident}-native-queries.tsv').write_text(answers, encoding='utf-8')
    actual = {int(q[1], 16): q for q in records(answers, 'Q')}
    _, expected, _ = run([DBG, pe, pdb.parent, 'query'], ''.join((f'{a:x}\n' for a in addresses)), timeout=600)
    (EVIDENCE / f'pdb-{ident}-queries.tsv').write_text(expected, encoding='utf-8')
    counts = collections.Counter()
    examples = []
    for q in records(expected, 'Q'):
        a = int(q[1], 16)
        got = actual.get(a)
        if not got:
            counts['missing_query'] += 1
            continue
        if int(q[5]):
            counts['line_compared'] += 1
            ok = int(got[5]) == 0 and int(got[7]) == int(q[7]) and (basename(got[6]) == basename(q[6]))
            counts['line_match' if ok else 'line_mismatch'] += 1
            if not ok and len(examples) < 10:
                examples.append({'pc': hex(a), 'expected': q[5:], 'actual': got[5:]})
        else:
            counts['oracle_line_unknown'] += 1
        if int(q[2]):
            counts['address_compared'] += 1
            ok = int(got[2]) in (0, 10) and int(got[4], 16) == int(q[4], 16)
            counts['address_match' if ok else 'address_mismatch'] += 1
    wanted_lines = {(int(l[1], 16), int(l[2]), basename(l[3])) for l in olines}
    got_lines = {(int(l[1], 16), int(l[3]), basename(l[6])) for l in lines}
    counts['enumerated_lines_compared'] = len(wanted_lines)
    counts['enumerated_lines_match'] = len(wanted_lines & got_lines)
    sample = [int(s[1], 16) for s in syms if int(s[3]) & 1][:8]
    _, details, _ = query(pe, 1, 'func', sample)
    _, local_oracle, _ = run([DBG, pe, pdb.parent, 'locals'], ''.join((f'{a:x}\n' for a in sample)))
    (EVIDENCE / f'pdb-{ident}-functions.tsv').write_text(details, encoding='utf-8')
    (EVIDENCE / f'pdb-{ident}-locals.tsv').write_text(local_oracle, encoding='utf-8')
    actual_vars = {(v[3], int(v[7])) for v in records(details, 'V') if int(v[6]) == 0}
    oracle_vars = {(v[2], int(v[6])) for v in records(local_oracle, 'V')}
    counts['locals_compared'] = len(oracle_vars)
    counts['locals_match'] = len(oracle_vars & actual_vars)
    totals = records(local_oracle, 'TOTAL')
    counts['symgettypeinfo_success'] = int(totals[-1][4]) if totals else 0
    row.update(counts)
    row['query_addresses'] = len(addresses)
    row['mismatch_examples'] = examples
    return row

def main():
    global RUN_TAG, EVIDENCE
    parser = argparse.ArgumentParser()
    parser.add_argument('mode', choices=['dwarf', 'symtab', 'pdb', 'all'])
    parser.add_argument('--limit', type=int, default=0)
    parser.add_argument('--run-tag', default=RUN_TAG)
    args = parser.parse_args()
    RUN_TAG = args.run_tag
    EVIDENCE = OUT / f'{RUN_TAG}-oracles'
    EVIDENCE.mkdir(exist_ok=True, parents=True)
    rows = []
    start = time.time()
    jobs = []
    if args.mode in ('dwarf', 'symtab', 'all'):
        entries = corpus('F:\\ownCloud_build\\CDWARFRipper\\corpus\\corpus.tsv')
        if args.limit:
            entries = entries[:args.limit]
        for ident, path in entries:
            if args.mode in ('dwarf', 'all'):
                jobs.append((dwarf_one, (ident, path)))
            if args.mode in ('symtab', 'all'):
                jobs.append((symtab_one, (ident, path)))
    missing = 0
    if args.mode in ('pdb', 'all'):
        pairs, missing = pdb_pairs()
        if args.limit:
            pairs = pairs[:args.limit]
        jobs.extend(((pdb_one, pair) for pair in pairs))
    for index, (fn, job) in enumerate(jobs):
        try:
            row = fn(*job)
        except Exception as error:
            row = {'id': job[0], 'path': str(job[1]), 'kind': fn.__name__, 'exception': repr(error)}
        rows.append(row)
        print(f'{index + 1}/{len(jobs)} {fn.__name__} {job[0]} ' + json.dumps({k: v for k, v in row.items() if k.endswith('mismatch') or k in ('exception', 'open', 'unique_addresses')}), flush=True)
        (OUT / f'{RUN_TAG}-oracles-{args.mode}.json').write_text(json.dumps({'seconds': time.time() - start, 'missing_pe_entries': missing, 'rows': rows}, indent=2), encoding='utf-8')
    totals = collections.Counter()
    for row in rows:
        for key, value in row.items():
            if isinstance(value, int):
                totals[row['kind'] + '.' + key] += value
    summary = {'files': len(rows), 'seconds': time.time() - start, 'missing_pe_entries': missing, 'totals': dict(totals)}
    (OUT / f'{RUN_TAG}-oracles-{args.mode}-summary.json').write_text(json.dumps(summary, indent=2), encoding='utf-8')
    print(json.dumps(summary, indent=2), flush=True)
if __name__ == '__main__':
    main()
