"""Real Clang objects/shared libraries against LLVM CFI and a separate line VM."""
from pathlib import Path
import importlib.util
import json
import re
import shutil
import subprocess
import sys

spec=importlib.util.spec_from_file_location('mips_elf',Path(__file__).with_name('mips_elf.py'))
elf_module=importlib.util.module_from_spec(spec);spec.loader.exec_module(elf_module)
NO_WINDOW=getattr(subprocess,'DETACHED_PROCESS',0)

def main():
    exe,objdump,folder=map(Path,sys.argv[1:4])
    for source in map(Path,sys.argv[4:]):
        target=exe.parent/source.name
        if source.resolve()!=target.resolve() and (not target.exists() or source.read_bytes()!=target.read_bytes()):shutil.copyfile(source,target)
    totals=dict(files=0,functions=0,boundaries=0,steps=0,cells=0,register_locations=0,FP_locations=0,call_lines=0,actual_returns=0)
    for entry in json.loads((folder/'compiled.json').read_text()):
        triple=entry['target'];machine=6 if triple.startswith('mips64') else 5
        size=4 if machine==5 or triple.endswith('n32') else 8
        big='el' not in triple.split('-')[0]
        for kind in ['object','shared']:
            path=folder/entry[kind];elf=elf_module.Elf(path)
            assert elf.width==size and elf.big==big and elf.u(18,2)==8
            assert machine==6 if elf.wide or elf.flags&0x20 else machine==5
            r6=entry.get('unwind_only',False);functions=elf.functions(r6)
            oracle_path=path
            if kind=='object' and triple.endswith('n32'):
                # LLVM 22's ELF32 MIPS frame dumper omits RELA addends. Apply
                # scalar frame relocations independently, then hide that RELA
                # section in the oracle copy. The library reads the original.
                raw=bytearray(elf.raw)
                frame=next(s for s in elf.sections if s['name']=='.debug_frame')
                raw[frame['offset']:frame['offset']+frame['size']]=elf.relocated('.debug_frame')
                for section in elf.sections:
                    if section['type'] in (4,9) and section['info']==frame['index']:
                        at=elf.u(32,4)+section['index']*elf.u(46,2)+20
                        raw[at:at+4]=bytes(4)
                oracle_path=path.with_suffix('.oracle.o');oracle_path.write_bytes(raw)
            result=subprocess.run([str(objdump),'--dwarf=frames',str(oracle_path)],capture_output=True,check=True,timeout=60,creationflags=NO_WINDOW)
            text=result.stdout.decode(errors='replace')
            path.with_suffix(path.suffix+'.frames.txt').write_text(text)
            assert 'Return address column: 31' in text
            if not r6:assert 'reg64=same' in text and 'reg65=same' in text
            rows=[]
            for pc,reg,offset,rules in re.findall(r'^  0x([0-9a-f]+): CFA=reg(\d+)([+-]\d+)?([^\n]*)',text,re.M):
                mapping={int(n):'s' if value=='same' else (value[4:-1] or '0') for n,value in re.findall(r'reg(\d+)=(same|\[CFA(?:[+-]\d+)?\])',rules)}
                assert all(n<66 for n in mapping)
                rows.append((int(pc,16),int(reg),int(offset or 0),mapping))
            expected=[]
            for begin,end in functions:
                assert begin%4==0 and end%4==0
                for pc in range(begin,end,4):
                    row=max((r for r in rows if begin<=r[0]<=pc),key=lambda r:r[0])
                    expected.append(f'{pc-elf.base:x} {row[1]} {row[2]} '+' '.join(f'{r}:{v}' for r,v in sorted(row[3].items())))
                    totals['boundaries']+=1;totals['steps']+=2;totals['cells']+=len(row[3])
            for call,ra in elf.calls(functions):
                begin,end=next((a,b) for a,b in functions if a<=call<b)
                row=max((r for r in rows if begin<=r[0]<ra),key=lambda r:r[0])
                expected.append(f'{ra-1-elf.base:x} {row[1]} {row[2]} '+' '.join(f'{r}:{v}' for r,v in sorted(row[3].items()))+f' ret:{ra-elf.base:x}')
                totals['actual_returns']+=1;totals['steps']+=2;totals['cells']+=len(row[3])
            trace=path.with_suffix(path.suffix+'.trace.txt');trace.write_text('\n'.join(expected)+'\n')
            lines=elf.lines();calls=[]
            for pc,ra in elf.calls(functions):
                matches=[row for row in lines if row[0]<=pc<row[1] and row[2]>0]
                if matches:calls.append(f'{pc-elf.base:x} {ra-elf.base:x} {matches[-1][2]}')
            if not r6:assert calls
            callfile=path.with_suffix(path.suffix+'.calls.txt');callfile.write_text('\n'.join(calls)+'\n')
            result=subprocess.run([str(exe),str(path),str(trace),str(machine),str(size),str(int(big)),*(['unwind'] if r6 else ['compiled',str(callfile)])],
                                  capture_output=True,timeout=60,creationflags=NO_WINDOW)
            output=result.stdout.decode(errors='replace');sys.stdout.write(output)
            if result.returncode:
                sys.stderr.write(result.stderr.decode(errors='replace'));return result.returncode
            regs,fp,callcount=(0,0,0) if r6 else map(int,re.search(r'registers=(\d+) FP=(\d+) call_lines=(\d+)',output).groups())
            if r6:print(f'MIPS_R6_CALLS: file={path.name} compact_returns={len(elf.calls(functions))} entry=1 saved_ra=1')
            totals['files']+=1;totals['functions']+=len(functions);totals['register_locations']+=regs;totals['FP_locations']+=fp;totals['call_lines']+=callcount
    print('MIPS_COMPILED_ORACLE: '+json.dumps(totals,sort_keys=True),flush=True)
    (folder/('oracle-'+exe.stem+'.json')).write_text(json.dumps(totals,indent=2))
    return 0

if __name__=='__main__':raise SystemExit(main())
