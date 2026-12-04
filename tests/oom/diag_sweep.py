# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
"""Diagnostic check for the PDB debug writers (xxsym_pdb_debug_write modes 1..11).

Runs pdb_oom_review (review.c) once per allocation index N; when the injected
allocation failure makes the writer fail (exit 1), the last MESSAGE must be
"Out of memory" - never the generic "Write error or extraction failure" (the
output device is a local file, so no run here can fail on I/O).
With --console (the wrapped pdbripperc) the same is checked for the -j type
export, --toolchain -j and --breakpad on the last "Error:" line: "Out of
memory" passes; the four front-end diagnostics in FRONT (input open, type load,
output file open, before any writer runs) are counted as 'front' and not
judged; the generic text / "Cannot write file", no error line at all, and any
other message (e.g. "Serialization failed", an unexpected "Cancelled") fail.
Prints one CASE/CONSOLE line per case and a JSON summary; exit 1 when a
failed run reports a writer message other than "Out of memory"."""
import argparse, json, os, re, subprocess
from pathlib import Path

p = argparse.ArgumentParser()
p.add_argument('--exe', required=True)
p.add_argument('--work', type=Path, required=True)
p.add_argument('--data-dir', type=Path, required=True, help='CPDBRipper tests/data (dbg_x64.pdb)')
p.add_argument('--modes', default='1,2,3,4,5,6,7,8,9,10,11')
p.add_argument('--max-n', type=int, default=0, help='dense prefix (0 = every allocation)')
p.add_argument('--samples', type=int, default=0, help='extra evenly spaced indices after the dense prefix')
p.add_argument('--runtime', action='store_true', help='also fail xx_rt_* allocations (OOM_RT=1)')
p.add_argument('--report-only', action='store_true', help='always exit 0 (for before/after counting)')
p.add_argument('--console', help='wrapped pdbripperc (tests/oom/console.c) for the -j export / console writer cases')
p.add_argument('--console-cases', default='json-export,json-toolchain,breakpad')
args = p.parse_args()
args.work.mkdir(parents=True, exist_ok=True)
tmp = args.work / 'tmp'
tmp.mkdir(exist_ok=True)
env = dict(os.environ, TEMP=str(tmp), TMP=str(tmp), _NT_SYMBOL_PATH='', _NT_ALT_SYMBOL_PATH='')
for k in ['OOM_N', 'OOM_SIZE', 'OOM_TRACE', 'OOM_RT']:
    env.pop(k, None)
if args.runtime:
    env['OOM_RT'] = '1'
GENERIC = 'Write error or extraction failure'
OOM = 'Out of memory'
pattern = re.compile(r'REVIEW_RESULT mode=(\d+) nth=(\d+) allocations=(\d+) injected=(\d+) ok=(\d+) invalid=(\d+) leaked=(-?\d+)')
fixture = args.data_dir / 'dbg_x64.pdb'
output = args.work / 'output.txt'
records = []


def run(mode, js, n):
    cp = subprocess.run([args.exe, str(fixture), str(mode), str(n), str(output), str(js)], env=env,
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, creationflags=0x08000000, timeout=120)
    err = cp.stderr.decode('utf-8', 'replace')
    m = pattern.search(err)
    messages = re.findall(r'^MESSAGE (.*?)\r?$', err, re.M)
    return cp.returncode, m, messages, err


for mode in map(int, args.modes.split(',')):
    for js in ([0, 1] if mode in [1, 2, 3, 5, 6, 7, 10, 11] else [0]):
        rc, m, messages, err = run(mode, js, 0)
        if rc != 0 or not m:
            records.append(dict(mode=mode, json=js, n=0, rc=rc, cls='baseline-failed'))
            (args.work / f'baseline-{mode}-{js}.txt').write_text(err, encoding='utf-8')
            print(f'CASE {mode} json={js} baseline failed rc={rc}', flush=True)
            continue
        total = int(m[3])
        dense = min(total, args.max_n) if args.max_n else total
        tail = range(dense + 1, total + 1, max(1, total // args.samples)) if args.samples else []
        indices = sorted(set(range(1, dense + 1)) | set(tail))
        counts = dict(generic=0, oom=0, other=0, silent=0, ok=0, invalid=0)
        for n in indices:
            rc, m, messages, err = run(mode, js, n)
            injected = int(m[4]) if m else 0
            last = messages[-1] if messages else ''
            if not m or rc not in [0, 1]:
                cls = 'invalid'
            elif rc == 0:
                cls = 'ok'
            elif injected == 0:
                cls = 'invalid'
            elif last == GENERIC:
                cls = 'generic'
            elif last == OOM:
                cls = 'oom'
            elif not messages:
                cls = 'silent'
            else:
                cls = 'other'
            counts[cls] += 1
            records.append(dict(mode=mode, json=js, n=n, rc=rc, cls=cls, message=last))
            if cls in ['generic', 'other', 'silent', 'invalid']:
                (args.work / f'{cls}-{mode}-{js}-{n}.txt').write_text(err, encoding='utf-8')
        print(f'CASE {mode} json={js} count={total} tested={len(indices)} ' +
              ' '.join(f'{k}={v}' for k, v in counts.items()), flush=True)


# Optional: the wrapped pdbripperc (console.c) for the JSON type export (-j),
# whose writer error used to read "Cannot write file: <path>".
CONSOLE_CASES = {'json-export': ['-j'], 'json-toolchain': ['-j', '--toolchain'], 'breakpad': ['--breakpad']}
# Front-end diagnostics printed before any writer runs: input open / type load
# and the output file open (xx_io_file_open does not say why it failed). Only
# these exact prefixes are 'front'; anything else is judged.
FRONT = ('Cannot open file', 'Cannot load types', 'Cannot create file', 'Cannot save file')


def console_class(text):
    errors = re.findall(r'^Error: (.*?)\r?$', text, re.M)
    if not errors:
        return 'silent'
    last = errors[-1]
    if last.startswith(OOM):
        return 'oom'
    if last == GENERIC or last.startswith('Cannot write file'):
        return 'generic'
    if last.startswith(FRONT):
        return 'front'
    return 'other'  # "Serialization failed", an unexpected "Cancelled", anything unknown


if args.console:
    console_out = args.work / 'console-output.txt'
    for case in args.console_cases.split(','):
        def console(n):
            trial = dict(env)
            if n:
                trial['OOM_N'] = str(n)
            console_out.unlink(missing_ok=True)
            cp = subprocess.run([args.console, *CONSOLE_CASES[case], '-o', str(console_out), str(fixture)], env=trial,
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                creationflags=0x08000000, timeout=180)
            text = cp.stderr.decode('utf-8', 'replace') + cp.stdout.decode('utf-8', 'replace')
            m = re.search(r'OOM_RESULT allocations=(\d+) injected=(\d+) status=(\d+)', text)
            return cp.returncode, m, text
        rc, m, text = console(0)
        if rc != 0 or not m:
            records.append(dict(mode=case, json=1, n=0, rc=rc, cls='baseline-failed'))
            (args.work / f'baseline-{case}.txt').write_text(text, encoding='utf-8')
            print(f'CONSOLE {case} baseline failed rc={rc}', flush=True)
            continue
        total = int(m[1])
        dense = min(total, args.max_n) if args.max_n else total
        tail = range(dense + 1, total + 1, max(1, total // args.samples)) if args.samples else []
        indices = sorted(set(range(1, dense + 1)) | set(tail))
        counts = dict(generic=0, oom=0, other=0, silent=0, ok=0, invalid=0)
        for n in indices:
            rc, m, text = console(n)
            injected = int(m[2]) if m else 0
            if not m or rc not in [0, 1]:
                cls = 'invalid'
            elif rc == 0:
                cls = 'ok'
            elif injected == 0:
                cls = 'invalid'
            else:
                cls = console_class(text)
            counts[cls] = counts.get(cls, 0) + 1
            records.append(dict(mode=case, json=1, n=n, rc=rc, cls=cls))
            if cls in ['generic', 'other', 'silent', 'front', 'invalid']:
                (args.work / f'{cls}-{case}-{n}.txt').write_text(text, encoding='utf-8')
        print(f'CONSOLE {case} count={total} tested={len(indices)} ' + ' '.join(f'{k}={v}' for k, v in counts.items()), flush=True)

(args.work / 'runs.json').write_text(json.dumps(records, indent=1))
summary = dict(runs=len(records),
               failed_runs=sum(r['rc'] == 1 for r in records),
               generic=sum(r['cls'] == 'generic' for r in records),
               other=sum(r['cls'] == 'other' for r in records),
               silent=sum(r['cls'] == 'silent' for r in records),
               front=sum(r['cls'] == 'front' for r in records),
               known=sum(r['cls'] == 'known' for r in records),
               invalid=sum(r['cls'] in ['invalid', 'baseline-failed'] for r in records))
(args.work / 'summary.json').write_text(json.dumps(summary, indent=2))
print(json.dumps(summary))
bad = summary['generic'] + summary['other'] + summary['silent'] + summary['known'] + summary['invalid']
raise SystemExit(0 if args.report_only else bool(bad))
