# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
"""Packed CR=2 corpus, body fallback and Flag=2 evidence from offline LLVM."""
from pathlib import Path
import re
import struct

def generate(out, llvm, run):
    corpus=Path(__file__).parent.parent/'lane_u/sim_arm64.s'
    source=out/'packed-pac.s'
    # Keep sim_pac at the corpus RVA 0x105c. An extra body instruction forces
    # the metadata path, beyond the instruction-decoded partial prologue.
    source.write_bytes(corpus.read_bytes()+b'''
    .globl packed_body
    .seh_proc packed_body
packed_body:
    pacibsp
    .seh_pac_sign_lr
    stp x29, x30, [sp, #-16]!
    .seh_save_fplr_x 16
    mov x29, sp
    .seh_set_fp
    .seh_endprologue
    add x0, x0, #1
    add x0, x0, #1
    .seh_startepilogue
    ldp x29, x30, [sp], #16
    .seh_save_fplr_x 16
    autibsp
    .seh_pac_sign_lr
    .seh_endepilogue
    ret
    .seh_endproc
''')
    obj,image=out/'packed-pac.obj',out/'packed-pac.exe'
    run([llvm/'clang.exe','--target=aarch64-pc-windows-msvc','-c',source,'-o',obj],out/'packed-pac-compile.log')
    symbols=run([llvm/'llvm-nm.exe',obj],out/'packed-pac-symbols.log')
    run([llvm/'lld-link.exe','/entry:sim_full','/subsystem:console','/nodefaultlib','/machine:arm64',
         '/out:'+str(image),obj],out/'packed-pac-link.log')
    raw=bytearray(image.read_bytes())
    nt=struct.unpack_from('<I',raw,60)[0]
    base=struct.unpack_from('<Q',raw,nt+48)[0]
    start=struct.unpack_from('<I',raw,nt+40)[0]
    sites={name:start+int(re.search(r'^([0-9a-fA-F]+) T '+name+'$',symbols,re.M)[1],16)
           for name in ('sim_pac','packed_body')}
    assert sites['sim_pac']==0x105c,sites
    text=run([llvm/'llvm-readobj.exe','--unwind',image],out/'packed-pac-unwind.log')
    records=text.split('RuntimeFunction {')[1:]
    for name,length in [('sim_pac',28),('packed_body',32)]:
        record=next(s for s in records if re.search(r'Function: 0x0*'+f'{base+sites[name]:X}'+r'\b',s,re.I))
        assert all(w in record for w in ('CR: 2','Fragment: No','FrameSize: 16',f'FunctionLength: {length}','pacibsp')),record
    assembly=run([llvm/'llvm-objdump.exe','-d','--no-show-raw-insn',image],out/'packed-pac-instructions.log')
    ops={int(a,16):op for a,op in re.findall(r'^\s*([0-9a-f]+):\s+(\w+)',assembly,re.M)}
    for name,middle in [('sim_pac',['nop']),('packed_body',['add','add'])]:
        expected=['pacibsp','stp','mov']+middle+['ldp','autibsp','ret']
        assert [ops[base+sites[name]+i*4] for i in range(len(expected))]==expected
    # A packed fragment starts in the established frame, without a prologue.
    # Retain exactly the original body/epilogue bytes at their original RVAs.
    section_count=struct.unpack_from('<H',raw,nt+6)[0]
    optional_size=struct.unpack_from('<H',raw,nt+20)[0]
    pdata_rva,pdata_size=struct.unpack_from('<II',raw,nt+24+112+3*8)
    def offset(rva):
        for i in range(section_count):
            at=nt+24+optional_size+40*i
            _,va,size,pos=struct.unpack_from('<IIII',raw,at+8)
            if va<=rva<va+size:
                return pos+rva-va
        raise ValueError(rva)
    pdata=offset(pdata_rva)
    for at in range(pdata,pdata+pdata_size,8):
        begin,word=struct.unpack_from('<II',raw,at)
        if begin==sites['sim_pac']:
            assert word&3==1 and (word>>21)&3==2
            struct.pack_into('<II',raw,at,begin+12,(word&~0x1fff)|2|(4<<2))
            break
    else:
        raise ValueError('missing packed corpus record')
    fragment=out/'packed-fragment.exe'
    fragment.write_bytes(raw)
    text=run([llvm/'llvm-readobj.exe','--unwind',fragment],out/'packed-fragment-unwind.log')
    assert 'Fragment: Yes' in text and 'CR: 2' in text
    print('PACKED_FIXTURES: sim_pac RVA=0x105c CR=2 Flag=1 boundaries=7; body boundaries=8; Flag=2 boundaries=4; LLVM checked')
    return {'PACKED_PAC':sites['sim_pac'],'PACKED_BODY':sites['packed_body'],'PACKED_FRAGMENT':sites['sim_pac']+12}
