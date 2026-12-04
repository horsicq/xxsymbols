"""Expand llvm-objdump's decoded CFI rows to every MIPS instruction boundary.

Expected rows come exclusively from the external decoder. The C executable
compares metadata and recovery against this file, never against its own rules.
"""
from pathlib import Path
import json
import re
import shutil
import struct
import subprocess
import sys

NO_WINDOW = getattr(subprocess, 'DETACHED_PROCESS', 0)

def call_instruction(path,item):
    raw=path.read_bytes()
    wide=raw[4]==2
    order='>' if raw[5]==2 else '<'
    shoff=struct.unpack_from(order+('Q' if wide else 'I'),raw,40 if wide else 32)[0]
    stride,count=struct.unpack_from(order+'HH',raw,58 if wide else 46)
    for i in range(count):
        at=shoff+i*stride
        flags=struct.unpack_from(order+('Q' if wide else 'I'),raw,at+8)[0]
        if not flags & 4:
            continue
        address,offset=struct.unpack_from(order+('QQ' if wide else 'II'),raw,at+(16 if wide else 12))
        call=item['call']
        word,slot=struct.unpack_from(order+'II',raw,offset+call-address)
        assert word>>26==3 and slot==0
        assert ((call+4)&0xf0000000)|((word&0x3ffffff)<<2)==0x1040
        assert item['return_address']==call+8
        return
    raise AssertionError('missing instruction section')

def main():
    exe, objdump, fixtures = map(Path,sys.argv[1:4])
    # Keep incremental builds from testing an older copy beside the executable.
    for source in map(Path,sys.argv[4:]):
        target=exe.parent/source.name
        if source.resolve()!=target.resolve() and (not target.exists() or source.read_bytes()!=target.read_bytes()):
            shutil.copyfile(source,target)
    total = states = cells = boundaries = returns = 0
    for item in json.loads((fixtures/'model.json').read_text()):
        path = fixtures/item['name']
        call_instruction(path,item)
        oracle_path=path
        raw=path.read_bytes()
        order='big' if raw[5]==2 else 'little'
        if int.from_bytes(raw[18:20],order)==10 and int.from_bytes(raw[16:18],order)==1:
            # LLVM's legacy EM_MIPS_RS3_LE relocation resolver is absent.
            # Decode identical DWARF/relocations under its EM_MIPS resolver;
            # the library under test still opens the original machine-10 file.
            normalized=bytearray(raw)
            normalized[18:20]=(8).to_bytes(2,order)
            oracle_path=path.with_suffix('.llvm.elf')
            oracle_path.write_bytes(normalized)
        result = subprocess.run([str(objdump),'--dwarf=frames',str(oracle_path)],capture_output=True,check=True,timeout=60,creationflags=NO_WINDOW)
        text = result.stdout.decode(errors='replace')
        path.with_suffix('.frames.txt').write_text(text)
        assert 'Return address column: 31' in text and 'reg64=same' in text and 'reg65=same' in text
        assert 'PC' not in text
        rows = []
        for pc, register, offset, rules in re.findall(r'^  0x([0-9a-f]+): CFA=reg(\d+)([+-]\d+)?([^\n]*)',text,re.M):
            mapping = {}
            for number, value in re.findall(r'reg(\d+)=(same|\[CFA[+-]\d+\])',rules):
                mapping[int(number)] = 's' if value=='same' else value[4:-1]
            rows.append((int(pc,16),int(register),int(offset or 0),mapping))
        expected = []
        for begin,end in item['functions']:
            for pc in range(begin,end,2 if begin==0x1050 else 4):
                row = max((r for r in rows if begin<=r[0]<=pc),key=lambda r:r[0])
                expected.append(f'{pc:x} {row[1]} {row[2]} '+ ' '.join(f'{r}:{v}' for r,v in sorted(row[3].items())))
                boundaries += 1
                states += 2
                cells += len(row[3])
        ra=item['return_address']
        row=max((r for r in rows if item['functions'][0][0]<=r[0]<ra),key=lambda r:r[0])
        expected.append(f'{ra-1:x} {row[1]} {row[2]} '+' '.join(f'{r}:{v}' for r,v in sorted(row[3].items()))+f' ret:{ra:x}')
        states+=2;returns+=1;cells+=len(row[3])
        row=max((r for r in rows if 0x1050<=r[0]<0x1056),key=lambda r:r[0])
        expected.append(f'1054 {row[1]} {row[2]} '+' '.join(f'{r}:{v}' for r,v in sorted(row[3].items()))+' ret:1057')
        states+=2;returns+=1;cells+=len(row[3])
        trace = path.with_suffix('.trace.txt')
        trace.write_text('\n'.join(expected)+'\n')
        result = subprocess.run([str(exe),str(path),str(trace),str(item['machine']),str(item['address_size']),str(int(item['big_endian']))],
                                capture_output=True,timeout=60,creationflags=NO_WINDOW)
        sys.stdout.write(result.stdout.decode(errors='replace'))
        if result.returncode:
            sys.stderr.write(result.stderr.decode(errors='replace'))
            return result.returncode
        total += 1
    print(f'MIPS_MODEL_ORACLE: fixtures={total} instruction_boundaries={boundaries} actual_returns={returns} unwind_steps={states} rule_cells={cells} variables={total*13} byte_orders=2')
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
