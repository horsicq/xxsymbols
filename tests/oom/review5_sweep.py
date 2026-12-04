# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
"""Other debug writers: runtime OOM must leave explicitly unfinished output.

Reuses review4.c and round 4's other_modes_scan.py sampling and completion
criteria. JSON is complete if it parses; text is complete if its bytes end
with the successful output's final line, including its line terminator.
Completion violations are counted separately from invalid harness/API runs.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument('--out', type=Path, required=True)
parser.add_argument('--exe', required=True)
parser.add_argument('--data-dir', type=Path, required=True, help='CPDBRipper tests/data (dbg_x64.pdb)')
parser.add_argument('--dense', type=int, default=400)
parser.add_argument('--samples', type=int, default=40)
parser.add_argument('--compare', type=Path)
parser.add_argument('--measure', action='store_true')
args = parser.parse_args()
exe = args.exe
fixture = str(args.data_dir / 'dbg_x64.pdb')
args.out.mkdir(parents=True, exist_ok=True)
tmp = args.out / 'tmp'
tmp.mkdir(exist_ok=True)
env = dict(os.environ, TEMP=str(tmp), TMP=str(tmp),
           OOM_RT='1', _NT_SYMBOL_PATH='', _NT_ALT_SYMBOL_PATH='')
for key in ('OOM_N', 'OOM_SIZE', 'OOM_TRACE', 'R4_STRDUP_FAIL'):
    env.pop(key, None)
output = args.out / 'output.txt'
pattern = re.compile(r'REVIEW_RESULT mode=(\d+) nth=(\d+) allocations=(\d+) '
                     r'injected=(\d+) ok=(\d+) invalid=(\d+) leaked=(-?\d+)')
records = []
cases = {}


def run(mode, js, nth):
    output.unlink(missing_ok=True)
    try:
        cp = subprocess.run([exe, fixture, str(mode), str(nth), str(output), str(js)],
                            env=env, capture_output=True, creationflags=0x08000000,
                            timeout=120)
        error = cp.stderr.decode('utf-8', 'replace')
        rc = cp.returncode
    except subprocess.TimeoutExpired as exc:
        error = 'TIMEOUT\n' + (exc.stderr or b'').decode('utf-8', 'replace')
        rc = -1
    data = output.read_bytes() if output.exists() else b''
    return rc, data, error, pattern.search(error)


def complete_looking(js, data, last):
    if not data:
        return False
    if not js:
        return data.endswith(last)
    try:
        json.loads(data.decode('utf-8'))
        return True
    except (ValueError, UnicodeError):
        return False


for mode in (2, 3, 5, 6, 7, 8, 9, 10, 11):
    for js in ((0, 1) if mode in (2, 3, 5, 6, 7, 10, 11) else (0,)):
        key = f'{mode}-{js}'
        rc, baseline, error, match = run(mode, js, 0)
        reasons = []
        if rc != 0 or not match or not baseline:
            reasons.append('normal run failed or empty')
        if match and (int(match[4]) or int(match[6]) or int(match[7])):
            reasons.append('invalid normal result')
        if args.compare and baseline != (args.compare / f'baseline-{key}.out').read_bytes():
            reasons.append('successful output changed from pre-fix build')
        (args.out / f'baseline-{key}.out').write_bytes(baseline)
        records.append(dict(mode=mode, json=js, n=0, rc=rc, reasons=reasons))
        if reasons:
            (args.out / f'failure-{key}-0.txt').write_text(error + '\n' + '\n'.join(reasons))
        total = int(match[3]) if match else 0
        indices = sorted(set(range(1, min(total, args.dense) + 1)) |
                         set(range(args.dense + 1, total + 1,
                                   max(1, total // args.samples))))
        # Include the last allocation in addition to round 4's exact sample.
        if total and total not in indices:
            indices.append(total)
        last = baseline.splitlines(True)[-1] if baseline else b''
        flagged = []
        for nth in indices:
            rc, data, error, match = run(mode, js, nth)
            reasons = []
            if rc not in (0, 1):
                reasons.append('exit code')
            if not match:
                reasons.append('missing result')
            else:
                if int(match[1]) != mode or int(match[2]) != nth:
                    reasons.append('wrong result identity')
                if int(match[4]) != 1:
                    reasons.append('missing injection')
                if int(match[5]) != int(rc == 0) or int(match[6]) or int(match[7]):
                    reasons.append('invalid result or leak')
                if rc == 0:
                    reasons.append('success after injected failure')
            if rc == 0 and data != baseline:
                reasons.append('successful output differs')
            complete = rc == 1 and complete_looking(js, data, last)
            if complete:
                flagged.append(nth)
            records.append(dict(mode=mode, json=js, n=nth, rc=rc, reasons=reasons,
                                complete_looking=complete, bytes=len(data)))
            if reasons or (complete and (len(flagged) == 1 or nth == indices[-1])):
                (args.out / f'failure-{key}-{nth}.txt').write_text(error + '\n' + '\n'.join(reasons))
                (args.out / f'failure-{key}-{nth}.out').write_bytes(data)
        local = [r for r in records if r['mode'] == mode and r['json'] == js]
        cases[key] = dict(allocations=total, tested=len(indices),
                          complete_looking_failures=len(flagged), first=flagged[:10],
                          invalid=sum(bool(r['reasons']) for r in local),
                          abnormal=sum(r['rc'] not in (0, 1, 2) for r in local),
                          baseline_sha256=hashlib.sha256(baseline).hexdigest())
        print(f"MODE {mode} json={js} allocations={total} tested={len(indices)} "
              f"complete_looking_failures={len(flagged)} invalid={cases[key]['invalid']} "
              f"abnormal={cases[key]['abnormal']}", flush=True)

output.unlink(missing_ok=True)
summary = dict(runs=len(records),
               complete_looking_failures=sum(c['complete_looking_failures'] for c in cases.values()),
               invalid=sum(bool(r['reasons']) for r in records),
               abnormal=sum(r['rc'] not in (0, 1, 2) for r in records))
(args.out / 'runs.json').write_text(json.dumps(records, indent=1))
(args.out / 'cases.json').write_text(json.dumps(cases, indent=2))
(args.out / 'summary.json').write_text(json.dumps(summary, indent=2))
print(json.dumps(summary), flush=True)
raise SystemExit(bool(summary['invalid'] or summary['abnormal'] or
                      (summary['complete_looking_failures'] and not args.measure)))
