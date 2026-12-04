# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
"""Offline compiler fixtures and independent frame/disassembly evidence."""
from pathlib import Path
import importlib.util
import json
import os
import re
import struct
import subprocess
import sys

def run(args, log):
    p = subprocess.run([str(x) for x in args], capture_output=True,
                       creationflags=subprocess.CREATE_NO_WINDOW)
    log.write_bytes(p.stdout + p.stderr)
    if p.returncode:
        raise RuntimeError(f'{args[0]} exited {p.returncode}: {p.stderr.decode(errors="replace")}')
    return p.stdout.decode(errors='replace').replace('\r\n','\n')

def elf(path, frame):
    names = b'\0.text\0.eh_frame\0.shstrtab\0'
    data = bytearray(0x4000)
    data[:16] = b'\x7fELF\x02\x01\x01' + bytes(9)
    struct.pack_into('<HHIQQQIHHHHHH', data, 16, 2, 183, 1, 0x1000, 64, 0x400, 0, 64, 56, 1, 64, 4, 3)
    struct.pack_into('<IIQQQQQQ', data, 64, 1, 5, 0, 0, 0, len(data), len(data), 0x1000)
    data[0x1000:0x1040] = b'\x1f\x20\x03\xd5' * 16
    data[0x2000:0x2000+len(frame)] = frame
    struct.pack_into('<Q',data,0x3000,0x3333)
    struct.pack_into('<Q',data,0x3010,0x4444)
    data[0x300:0x300+len(names)] = names
    for i, (name, kind, flags, addr, off, size) in enumerate([
        (0,0,0,0,0,0),(1,1,6,0x1000,0x1000,0x40),
        (7,1,2,0x2000,0x2000,len(frame)),(17,3,0,0,0x300,len(names))]):
        struct.pack_into('<IIQQQQIIQQ', data, 0x400+64*i, name,kind,flags,addr,off,size,0,0,8,0)
    path.write_bytes(data)

def indirect(path, personality, lsda, undefined=False):
    # zPLR: absolute pointer slots at 0x3000 and 0x3010; no dereference.
    aug = bytes([0x80 if personality else 0]) + struct.pack('<Q', 0x3000) + bytes([0x80 if lsda else 0, 0])
    cie = struct.pack('<I',0)+b'\x01zPLR\0\x01\x78\x1e'+bytes([len(aug)])+aug+b'\x0c\x1f\x00'
    cie += b'\x07\x1e' if undefined else b'\x08\x1e'
    cie = struct.pack('<I',len(cie))+cie
    fde = struct.pack('<IQQB',len(cie)+4,0x1000,0x40,8)+struct.pack('<Q',0x3010)
    elf(path, cie+struct.pack('<I',len(fde))+fde+bytes(4))

def remembered(path):
    cie = struct.pack('<I',0)+b'\x01zRB\0\x01\x78\x1e\x01\x00\x0c\x1f\x00\x08\x1e'
    cie = struct.pack('<I',len(cie))+cie
    fde = struct.pack('<IQQB',len(cie)+4,0x1000,0x20,0)+b'\x2d\x44\x0a\x2d\x44\x0b\x44\x2d'
    elf(path,cie+struct.pack('<I',len(fde))+fde+bytes(4))

def base(path):
    raw=path.read_bytes()
    phoff=struct.unpack_from('<Q',raw,32)[0]
    size,count=struct.unpack_from('<HH',raw,54)
    return min((struct.unpack_from('<Q',raw,phoff+i*size+16)[0] for i in range(count)
                if struct.unpack_from('<I',raw,phoff+i*size)[0]==1),default=0)

def trace_rows(entry, pe, key, caller, load_base=0):
    caller+=load_base
    entry+=load_base
    signed_pc=0xab4d000000000000 | caller
    rows=[]
    for offset in range(0,28 if pe else 32,4):
        saved=8<=offset<=(16 if pe else 20)
        signed=4<=offset<=(20 if pe else 24)
        lr=signed_pc if signed else caller
        if not pe and 16<=offset<=20: lr=entry+16
        rows.append(dict(pc=entry+offset,sp=0x8000 if saved else 0x8010,
                         fp=0x8000 if saved and offset>=12 else 0x8010,lr=lr,
                         memory={'0x8000':0x8010,'0x8008':signed_pc},load_base=load_base,
                         signed_ra=signed,key=key,modifier=0x8010,caller_pc=caller,caller_sp=0x8010))
    return rows

def main():
    LLVM, GNU = Path(sys.argv[2]), Path(sys.argv[3])
    out = Path(sys.argv[1]); out.mkdir(parents=True, exist_ok=True)
    src = out / 'pac.c'
    src.write_bytes(b'__attribute__((noinline)) int pac_callee(int x) { __asm__ volatile("" : "+r"(x)); return x + 1; }\r\n'
                    b'__attribute__((noinline)) int pac_target(int x) { return pac_callee(x) + 1; }\r\n'
                    b'int pac_caller(int x) { return pac_target(x) + 1; }\r\n')
    spec = importlib.util.spec_from_file_location('packed_pac_fixture', Path(__file__).with_name('packed_pac_fixture.py'))
    packed = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(packed)
    manifest = packed.generate(out, LLVM, run)
    traces={}
    for key, option in [('a','pac-ret'),('b','pac-ret+b-key')]:
        obj, image = out/f'pac-{key}.o', out/f'pac-{key}.elf'
        run([LLVM/'clang.exe','--target=aarch64-linux-gnu','-O1','-fno-omit-frame-pointer',
             '-mbranch-protection='+option,'-c',src,'-o',obj],out/f'pac-{key}-compile.log')
        run([LLVM/'ld.lld.exe','-m','aarch64elf','--image-base=0','-Ttext=0x1000','-e','pac_target',obj,'-o',image],out/f'pac-{key}-link.log')
        symbols = run([LLVM/'llvm-nm.exe',image],out/f'pac-{key}-symbols.log')
        manifest['PAC_'+key.upper()] = int(re.search(r'^([0-9a-fA-F]+) T pac_target$',symbols,re.M)[1],16)-base(image)
        run([GNU,'--debug-dump=frames',image],out/f'pac-{key}-frames.log')
        assembly=run([LLVM/'llvm-objdump.exe','-d','--no-show-raw-insn',image],out/f'pac-{key}-instructions.log')
        start=manifest['PAC_'+key.upper()]+base(image)
        instructions=[(int(a,16)-start,op) for a,op in re.findall(r'^\s*([0-9a-f]+):\s+(\w+)',assembly,re.M)
                      if start<=int(a,16)<start+32]
        expected=['paciasp' if key=='a' else 'pacibsp','stp','mov','bl','add','ldp',
                  'autiasp' if key=='a' else 'autibsp','ret']
        assert instructions==list(zip(range(0,32,4),expected)),instructions
        caller_start=int(re.search(r'^([0-9a-fA-F]+) T pac_caller$',symbols,re.M)[1],16)
        caller_instructions=[(int(a,16)-caller_start,op) for a,op in re.findall(r'^\s*([0-9a-f]+):\s+(\w+)',assembly,re.M)
                             if caller_start<=int(a,16)<caller_start+32]
        assert caller_instructions==list(zip(range(0,32,4),expected)),caller_instructions
        branch=re.search(r'^\s*0*'+f'{caller_start+12:x}'+r':\s+bl\s+0x([0-9a-f]+)',assembly,re.M)
        assert branch and int(branch[1],16)==start,'ELF caller branch destination'
        manifest['PAC_'+key.upper()+'_RETURN']=caller_start+16-base(image)
        for load_base in (0,0x500000):
            traces['pac-'+key+('-space' if load_base else '')]=trace_rows(
                manifest['PAC_'+key.upper()],False,key,manifest['PAC_'+key.upper()+'_RETURN'],load_base)
    cpp = out/'exceptions.cpp'
    cpp.write_bytes(b'extern void may_throw(); extern void handle();\r\n'
                    b'extern "C" int exception_target() { try { may_throw(); return 1; } catch (...) { handle(); return 2; } }\r\n')
    obj, image = out/'exceptions.o', out/'exceptions.so'
    run([LLVM/'clang++.exe','--target=x86_64-linux-gnu','-O1','-fPIC','-fexceptions','-c',cpp,'-o',obj],out/'exceptions-compile.log')
    run([LLVM/'ld.lld.exe','-shared',obj,'-o',image],out/'exceptions-link.log')
    symbols = run([LLVM/'llvm-nm.exe',image],out/'exceptions-symbols.log')
    manifest['EXCEPTION_ELF'] = int(re.search(r'^([0-9a-fA-F]+) T exception_target$',symbols,re.M)[1],16)-base(image)
    manifest['EXCEPTION_SLOT'] = int(re.search(r'^([0-9a-fA-F]+) \w DW.ref.__gxx_personality_v0$',symbols,re.M)[1],16)-base(image)
    frames = run([GNU,'--debug-dump=frames',image],out/'exceptions-frames.log')
    assert 'zPLR' in frames and re.search(r'Augmentation data:\s+9b',frames)
    assert 'DW.ref.__gxx_personality_v0' in symbols
    win = out/'exceptions-win.cpp'
    win.write_bytes(b'__declspec(dllexport) int exception_target() { try { throw 7; } catch (int x) { return x; } }\r\n')
    image = out/'exceptions-win.dll'
    run(['cl.exe','/nologo','/EHsc','/LD','/O1','/MD',win,'/Fo'+str(out/'exceptions-win.obj'),
         '/Fe'+str(image),'/link','/IMPLIB:'+str(out/'exceptions-win.lib')],out/'exceptions-win-compile.log')
    exports = run(['dumpbin.exe','/exports',image],out/'exceptions-win-exports.log')
    manifest['EXCEPTION_PE'] = int(re.search(r'\s+\d+\s+[0-9A-F]+\s+([0-9A-F]+)\s+\?exception_target',exports)[1],16)
    run(['dumpbin.exe','/unwindinfo',image],out/'exceptions-win-unwind.log')
    arm = out/'pac-pe.s'
    arm.write_bytes(('''// Copyright (c) 2026 hors<horsicq@gmail.com>
// SPDX-License-Identifier: MIT
    .text
    .globl pac_pe
    .seh_proc pac_pe
pac_pe:
    pacibsp
    .seh_pac_sign_lr
    stp x29, x30, [sp, #-16]!
    .seh_save_fplr_x 16
    mov x29, sp
    .seh_set_fp
    nop
    .seh_nop
    .seh_endprologue
    .seh_startepilogue
    ldp x29, x30, [sp], #16
    .seh_save_fplr_x 16
    autibsp
    .seh_pac_sign_lr
    .seh_endepilogue
    ret
    .seh_endproc

    .globl pac_caller
    .seh_proc pac_caller
pac_caller:
    stp x29, x30, [sp, #-16]!
    .seh_save_fplr_x 16
    mov x29, sp
    .seh_set_fp
    .seh_endprologue
    bl pac_pe
    .globl pac_return
pac_return:
    .seh_startepilogue
    ldp x29, x30, [sp], #16
    .seh_save_fplr_x 16
    .seh_endepilogue
    ret
    .seh_endproc
''').replace('\n','\r\n').encode())
    obj, image = out/'pac-pe.obj', out/'pac-pe.exe'
    run([LLVM/'clang.exe','--target=aarch64-pc-windows-msvc','-c',arm,'-o',obj],out/'pac-pe-compile.log')
    symbols=run([LLVM/'llvm-nm.exe',obj],out/'pac-pe-symbols.log')
    return_offset=int(re.search(r'^([0-9a-fA-F]+) T pac_return$',symbols,re.M)[1],16)
    entry_offset=int(re.search(r'^([0-9a-fA-F]+) T pac_pe$',symbols,re.M)[1],16)
    run([LLVM/'lld-link.exe','/entry:pac_pe','/subsystem:console','/nodefaultlib','/machine:arm64',
         '/out:'+str(image),obj],out/'pac-pe-link.log')
    raw = image.read_bytes(); nt = struct.unpack_from('<I',raw,60)[0]
    manifest['PAC_PE'] = struct.unpack_from('<I',raw,nt+40)[0]
    manifest['PAC_PE_RETURN']=manifest['PAC_PE']+return_offset-entry_offset
    for load_base in (0,0x500000):
        traces['pac-pe'+('-space' if load_base else '')]=trace_rows(
            manifest['PAC_PE'],True,'b',manifest['PAC_PE_RETURN'],load_base)
    text = run([LLVM/'llvm-readobj.exe','--unwind',image],out/'pac-pe-unwind.log')
    assert '0xfc' in text.lower()
    assembly=run([LLVM/'llvm-objdump.exe','-d','--no-show-raw-insn',image],out/'pac-pe-instructions.log')
    image_base=struct.unpack_from('<Q',raw,nt+48)[0]
    operations={int(a,16):op for a,op in re.findall(r'^\s*([0-9a-f]+):\s+(\w+)',assembly,re.M)}
    assert operations[image_base+manifest['PAC_PE_RETURN']-4]=='bl'
    branch=re.search(r'^\s*0*'+f'{image_base+manifest["PAC_PE_RETURN"]-4:x}'+r':\s+bl\s+0x([0-9a-f]+)',assembly,re.M)
    assert branch and int(branch[1],16)==image_base+manifest['PAC_PE'],'PE caller branch destination'
    for p in (False,True):
        for l in (False,True):
            indirect(out/f'indirect-{int(p)}{int(l)}.elf',p,l)
    indirect(out/'undefined.elf',False,False,True)
    remembered(out/'remembered.elf')
    (out/'addresses.h').write_bytes(('/* Generated offline fixture addresses. */\r\n'+''.join(
        f'#define {k} UINT64_C(0x{v:x})\r\n' for k,v in manifest.items())).encode())
    (out/'manifest.json').write_text(json.dumps(manifest,indent=2))
    (out/'recorded-traces.json').write_text(json.dumps(traces,indent=2))
    print('FIXTURES: compiled ARM64 ELF keys A/B, Clang ELF C++ DW.ref, MSVC PE C++ /EHsc; 4 indirect byte fixtures')

if __name__ == '__main__':
    main()
