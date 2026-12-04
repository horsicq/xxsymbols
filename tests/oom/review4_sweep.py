# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
"""Round-4 targeted sweep (pdb_oom_review4.exe, fixture dbg_x64.pdb).

  toolchain text / JSON (mode 1): every runtime allocation index fails once; a failed run must not hold
      a complete-looking document (JSON that parses with a "summary" array / the "# Toolchain Summary" section).
  breakpad public names (mode 4): every xx_arena_strdup call of the writer fails once (R4_STRDUP_FAIL=k);
      a failed run must not hold as many lines as the successful output.
  breakpad (mode 4, breakpadrt): every runtime allocation index fails once; a failed run must not end with the
      final line of the successful output (the writer must not reach its normal final flush).
  table export (mode 112): every runtime allocation index fails once; success after an injected failure is invalid.
Every run: exit code 0/1, no leak report from the harness, successful output byte-identical to the normal run.
"""
import argparse, json, os, re, subprocess
from pathlib import Path
p = argparse.ArgumentParser()
p.add_argument('--out', type=Path, required=True)
p.add_argument('--exe', required=True)
p.add_argument('--data-dir', type=Path, required=True, help='CPDBRipper tests/data (dbg_x64.pdb)')
p.add_argument('--cases', default='toolchain0,toolchain1,breakpad,breakpadrt,tables')
a = p.parse_args()
exe = a.exe
fixture = str(a.data_dir/'dbg_x64.pdb')
a.out.mkdir(parents=True, exist_ok=True)
tmp = a.out/'tmp'
tmp.mkdir(exist_ok=True)
base_env = dict(os.environ, TEMP=str(tmp), TMP=str(tmp), OOM_RT='1', _NT_SYMBOL_PATH='', _NT_ALT_SYMBOL_PATH='')
for k in ['OOM_N', 'OOM_SIZE', 'OOM_TRACE', 'R4_STRDUP_FAIL']:
    base_env.pop(k, None)
output = a.out/'output.txt'
pattern = re.compile(r'REVIEW_RESULT mode=(\d+) nth=(\d+) allocations=(\d+) injected=(\d+) ok=(\d+) invalid=(\d+) leaked=(-?\d+)')
strdup_pattern = re.compile(r'R4_STRDUP calls=(\d+) fail_at=(\d+) failed=(\d+)')

def complete_looking(case, data, baseline):
    if case == 'toolchain1':
        try:
            doc = json.loads(data.decode('utf-8'))
        except Exception:
            return False
        return isinstance(doc, dict) and 'summary' in doc
    if case == 'toolchain0':
        return b'# Toolchain Summary' in data
    if case == 'breakpad':
        return len(data) > 0 and data.count(b'\n') == baseline.count(b'\n')
    if case == 'breakpadrt':
        return len(data) > 0 and data.endswith(baseline.splitlines(True)[-1])
    return False

def run(case, n):
    env = dict(base_env)
    if case == 'breakpad':
        mode, js, nth = 4, 0, 0
        if n:
            env['R4_STRDUP_FAIL'] = str(n)
    elif case == 'breakpadrt':
        mode, js, nth = 4, 0, n
    elif case == 'tables':
        mode, js, nth = 112, 0, n
    else:
        mode, js, nth = 1, int(case[-1]), n
    if output.exists():
        output.unlink()
    cp = subprocess.run([exe, fixture, str(mode), str(nth), str(output), str(js)], env=env, capture_output=True, creationflags=0x08000000, timeout=120)
    err = cp.stderr.decode('utf-8', 'replace')
    data = output.read_bytes() if output.exists() else b''
    return cp.returncode, err, data, pattern.search(err), strdup_pattern.search(err)

records = []
for case in a.cases.split(','):
    rc, err, baseline, m, s = run(case, 0)
    if rc != 0 or m is None:
        records.append(dict(case=case, n=0, rc=rc, valid=False, reason='normal run failed'))
        (a.out/f'failure-{case}-0.txt').write_text(err, encoding='utf-8')
        print('CASE', case, 'normal run failed rc', rc, flush=True)
        continue
    total = int(s[1]) if case == 'breakpad' else int(m[3])
    records.append(dict(case=case, n=0, rc=rc, valid=True, bytes=len(baseline)))
    for n in range(1, total + 1):
        rc, err, data, m, s = run(case, n)
        reasons = []
        if m is None:
            reasons.append('no result line')
        if rc not in (0, 1):
            reasons.append('exit code')
        if m is not None and int(m[7]) != 0:
            reasons.append('leak')
        injected = int(s[3]) if case == 'breakpad' and s else (int(m[4]) if m else 0)
        if injected == 0:
            reasons.append('no injection')
        if rc == 0 and data != baseline and case != 'tables':
            reasons.append('success output differs')
        if rc == 0 and injected:
            reasons.append('success after injected failure')
        if rc == 1 and complete_looking(case, data, baseline):
            reasons.append('failed run holds a complete-looking document')
        records.append(dict(case=case, n=n, rc=rc, valid=not reasons, reasons=reasons, bytes=len(data)))
        if reasons:
            (a.out/f'failure-{case}-{n}.txt').write_text(err + '\n' + ', '.join(reasons) + '\n', encoding='utf-8')
            (a.out/f'failure-{case}-{n}.out').write_bytes(data)
    bad = [r for r in records if r['case'] == case and not r['valid']]
    print('CASE', case, 'count', total, 'invalid', len(bad), 'indices', [r['n'] for r in bad][:40], flush=True)
if output.exists():
    output.unlink()
(a.out/'runs.json').write_text(json.dumps(records, indent=1))
summary = dict(runs=len(records), invalid=sum(not r['valid'] for r in records), abnormal=sum(r['rc'] not in (0, 1, 2) for r in records))
(a.out/'summary.json').write_text(json.dumps(summary, indent=2))
print(json.dumps(summary))
raise SystemExit(bool(summary['invalid']))
