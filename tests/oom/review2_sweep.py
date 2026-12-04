# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
import argparse, json, os, re, subprocess
from pathlib import Path
p = argparse.ArgumentParser()
p.add_argument('--out', type=Path, required=True)
p.add_argument('--cases', default='1,2,3,4,5,6,7,8,10')
p.add_argument('--exe', required=True)
p.add_argument('--data-dir', type=Path, required=True, help='CPDBRipper tests/data (dbg_x64.pdb)')
a = p.parse_args()
a.out.mkdir(parents=True, exist_ok=True)
tmp = a.out / 'tmp'
tmp.mkdir(exist_ok=True)
env = dict(os.environ, TEMP=str(tmp), TMP=str(tmp), OOM_RT='1', _NT_SYMBOL_PATH='', _NT_ALT_SYMBOL_PATH='')
for k in ['OOM_N', 'OOM_SIZE', 'OOM_TRACE']: env.pop(k, None)
records = []
for mode in map(int, a.cases.split(',')):
    total = 0
    n = 0
    while n <= total:
        cp = subprocess.run([a.exe, str(a.data_dir/'dbg_x64.pdb'), str(mode), str(n)], env=env, capture_output=True, creationflags=0x08000000, timeout=60)
        err = cp.stderr.decode('utf-8', 'replace')
        m = re.search(r'ROUND2 mode=(\d+) nth=(\d+) allocations=(\d+) injected=(\d+) ok=(\d+) invalid=(\d+) leaked=(-?\d+)', err)
        valid = cp.returncode in (0, 1) and m is not None and (n != 0 or cp.returncode == 0) and (n == 0 or int(m[4]) > 0)
        records.append(dict(mode=mode, n=n, rc=cp.returncode, valid=valid, stats=m.groups() if m else None))
        if not valid: (a.out/f'failure-{mode}-{n}.txt').write_text(err, encoding='utf-8')
        if n == 0: total = int(m[3]) if m else 0
        n += 1
    print('CASE', mode, 'allocations', total, 'invalid', sum(not r['valid'] for r in records if r['mode']==mode), flush=True)
(a.out/'runs.json').write_text(json.dumps(records, indent=2))
s = dict(runs=len(records), invalid=sum(not r['valid'] for r in records), abnormal=sum(r['rc'] not in (0,1,2) for r in records))
(a.out/'summary.json').write_text(json.dumps(s, indent=2))
print(s)
raise SystemExit(bool(s['invalid']))
