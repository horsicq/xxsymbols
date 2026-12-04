# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
"""Sequential API-level fail-every-allocation tests and byte comparisons."""
import argparse,hashlib,json,os,re,subprocess,tempfile
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('--work',type=Path,required=True);p.add_argument('--cases',default='1,2,3,4,5,6,7,8,9,10,11,20,21,22,23,24,25,26,27,28,29,100,201,202,207,210,300,301');p.add_argument('--samples',type=int,default=0);p.add_argument('--runtime',action='store_true');p.add_argument('--max-n',type=int,default=0);p.add_argument('--exe',required=True)
p.add_argument('--data-dir',type=Path,required=True,help='CPDBRipper tests/data (dbg_x64.pdb)');args=p.parse_args()
fixtures=Path(__file__).resolve().parent/'fixtures'; args.work.mkdir(parents=True,exist_ok=True)
tmp=args.work/'tmp'; tmp.mkdir(exist_ok=True)
env=dict(os.environ,TEMP=str(tmp),TMP=str(tmp),_NT_SYMBOL_PATH='',_NT_ALT_SYMBOL_PATH='')
for k in ['OOM_N','OOM_SIZE','OOM_TRACE','OOM_RT']:env.pop(k,None)
if args.runtime:env['OOM_RT']='1'
records=[]
file_work=Path(tempfile.mkdtemp(prefix='file-outputs-',dir=args.work))
for mode in map(int,args.cases.split(',')):
 fixture=fixtures/'anonymous.pdb' if mode in [104,105,106] else fixtures/'empty.pdb' if mode in [102,103] else args.data_dir/'dbg_x64.pdb'
 for js in ([0,1] if mode in [1,2,3,5,6,7,10,11] else [0]):
  baseline=None; total=0; indices=[0]; position=0
  while position < len(indices):
   n=indices[position]; position+=1
   if mode in [105,106,107]:
    trial=file_work/f'{mode}-{js}-{n}';trial.mkdir(exist_ok=True)
    output=trial/'output.json' if mode==105 else trial
   else:
    output=args.work/'output.txt'
   cp=subprocess.run([args.exe,str(fixture),str(mode),str(n),str(output),str(js)],env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,creationflags=0x08000000,timeout=60)
   err=cp.stderr.decode('utf-8','replace');m=re.search(r'REVIEW_RESULT mode=(\d+) nth=(\d+) allocations=(\d+) injected=(\d+) ok=(\d+) invalid=(\d+) leaked=(-?\d+)',err)
   if mode in [105,106,107]:
    h=hashlib.sha256()
    for f in sorted(trial.rglob('*')):
     if f.is_file():h.update(f.relative_to(trial).as_posix().encode()+b'\0'+f.read_bytes())
    digest=h.hexdigest()
   else:
    digest=hashlib.sha256(output.read_bytes()).hexdigest() if output.exists() else None
   bad=m is None or cp.returncode not in [0,1] or (n==0 and cp.returncode!=(1 if 201<=mode<=211 else 0)) or (n>0 and cp.returncode==0 and digest!=baseline) or (n>0 and m and int(m[4])==0)
   record=dict(mode=mode,json=js,n=n,output=str(output),rc=cp.returncode,sha256=digest,valid=not bad,stats=m.groups() if m else None)
   records.append(record)
   if bad: (args.work/f'failure-{mode}-{js}-{n}.txt').write_text(err,encoding='utf-8')
   if n==0:
    baseline=digest;total=int(m[3]) if m else 0
    dense=min(total,args.max_n) if args.max_n else total
    tail=range(dense+1,total+1,max(1,total//args.samples)) if args.samples else []
    indices=sorted(set(range(dense+1))|set(tail)|({total} if args.samples else set()))
  print(f'CASE {mode} json={js} count={total} tested={len(indices)-1} bad={sum(not r["valid"] for r in records if r["mode"]==mode and r["json"]==js)}',flush=True)
(args.work/'runs.json').write_text(json.dumps(records,indent=2))
summary=dict(runs=len(records),invalid=sum(not r['valid'] for r in records),abnormal=sum(r['rc'] not in [0,1,2] for r in records))
(args.work/'summary.json').write_text(json.dumps(summary,indent=2)); print(json.dumps(summary))
raise SystemExit(bool(summary['invalid']))
