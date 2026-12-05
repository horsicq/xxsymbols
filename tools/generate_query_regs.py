# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
"""Generate immutable CodeView maps from the table actually used by xxfclib.

No downloads. Run with Python -I; --check verifies checked-in generated files.
DWARF numbers follow the i386/AMD64 psABIs and Arm AADWARF register assignments.
"""
import pathlib
import re
import sys

root = pathlib.Path(__file__).resolve().parents[1]
source = root.parent / 'xxfclib/src/formats/executable/microsoft_pdb/xx_microsoft_pdb_syms.c'
text = source.read_text(encoding='utf-8')
tables = {}
for name in ('x86', 'arm', 'arm64', 'mips'):
    body = re.search(r'syms_regs_' + name + r'\[\d+\]\s*=\s*\{(.*?)\n\};', text, re.S).group(1)
    tables[name] = [(int(i), n) for i, n in re.findall(r'\{(\d+),\s*"([^"]+)"\}', body)]

regs = {'NONE': 0, 'PSEUDO_CFA': 1, 'PSEUDO_FRAME_BASE': 2}
names = {}
widths = {'NONE':0,'PSEUDO_CFA':64,'PSEUDO_FRAME_BASE':64}
def canonical(family, name, width, offset=0):
    key = family + '_' + name
    if key not in regs:
        regs[key] = len(regs)
        names[key] = name
    widths[key] = max(widths.get(key,0), offset+width)
    return key, offset, width

def cv(family, original, machine):
    n = original.removeprefix('AMD64_').removeprefix('ARM64_')
    if n in ('NONE', 'NOREG'):
        return 'NONE', 0, 0
    if family == 'MIPS':
        gpr = ('ZERO','AT','V0','V1','A0','A1','A2','A3','T0','T1','T2','T3','T4','T5','T6','T7',
               'S0','S1','S2','S3','S4','S5','S6','S7','T8','T9','KT0','KT1','GP','SP','S8','RA')
        w = 32 if machine == 'MIPS32' else 64
        if n.startswith('Int') and n[3:] in gpr: return canonical(family, 'R%d' % gpr.index(n[3:]), w)
        if n in ('IntLO', 'IntHI'): return canonical(family, n[3:], w)
        m = re.fullmatch(r'FltF(\d+)', n)
        if m: return canonical(family, 'F' + m[1], w)
        return canonical(family, {'FltFsr':'FCSR', 'Fir':'FIR', 'Psr':'PSR'}[n], 32)
    if family == 'X86':
        for idx, full in enumerate(('RAX','RCX','RDX','RBX','RSP','RBP','RSI','RDI')):
            low = ('AL','CL','DL','BL','SPL','BPL','SIL','DIL')[idx]
            high = ('AH','CH','DH','BH',None,None,None,None)[idx]
            word = ('AX','CX','DX','BX','SP','BP','SI','DI')[idx]
            if n in (full, 'E'+word, word, low, high):
                width = 64 if n == full else 32 if n == 'E'+word else 16 if n == word else 8
                return canonical(family, full, width, 8 if n == high else 0)
        m = re.fullmatch(r'R(\d+)(B|W|D)?', n)
        if m:
            return canonical(family, 'R'+m[1], {None:64,'B':8,'W':16,'D':32}[m[2]])
        if n in ('IP','EIP','RIP'):
            return canonical(family, 'RIP', {'IP':16,'EIP':32,'RIP':64}[n])
        if n in ('FLAGS','EFLAGS','RFLAGS'):
            return canonical(family, 'RFLAGS', 16 if n == 'FLAGS' else 32 if n == 'EFLAGS' else 64)
        # Legacy XMM00..XMM73 are four 32-bit lanes, not XMM register 73.
        m = re.fullmatch(r'XMM([0-7])([0-3])', n)
        if m:
            return canonical(family, 'ZMM'+m[1], 32, int(m[2])*32)
        m = re.fullmatch(r'(XMM|YMM|ZMM)(\d+)([LH])?', n)
        if m:
            w = {'XMM':128,'YMM':256,'ZMM':512}[m[1]]
            return canonical(family, 'ZMM'+m[2], w//2 if m[3] else w, w//2 if m[3]=='H' else 0)
        m = re.fullmatch(r'YMM(\d+)(I|F|D)(\d+)', n)
        if m:
            w={'I':64,'F':32,'D':64}[m[2]]
            return canonical(family, 'ZMM'+m[1], w, int(m[3])*w)
        m = re.fullmatch(r'EMM([0-7])([LH])', n)
        if m:
            return canonical(family, 'ZMM'+m[1], 64, 64 if m[2]=='H' else 0)
        m = re.fullmatch(r'MM([0-7])([01])', n)
        if m:
            return canonical(family, 'MM'+m[1], 32, int(m[2])*32)
        if n == 'VFRAME':
            return 'PSEUDO_FRAME_BASE', 0, 32 if machine=='X86' else 64
        width = 80 if re.fullmatch(r'ST\d',n) else 64 if n=='EDXEAX' or re.fullmatch(r'(MM|K)\d',n) else 16 if n in ('ES','CS','SS','DS','FS','GS','CTRL','STAT','TAG','FPIP','FPDO','FPCS','FPDS','GDTL','IDTL','LDTR','TR') else 32 if n in ('MXCSR','FPEIP','FPEDO') else 64 if machine=='X64' else 32
        return canonical(family,n,width)
    if family == 'ARM32':
        n={'SP':'R13','LR':'R14','PC':'R15'}.get(n,n)
        m=re.fullmatch(r'FS(\d+)',n)
        if m:
            i=int(m[1]); return canonical(family,'Q'+str(i//4),32,(i%4)*32)
        m=re.fullmatch(r'ND(\d+)',n)
        if m:
            i=int(m[1]); return canonical(family,'Q'+str(i//2),64,(i%2)*64)
        m=re.fullmatch(r'NQ(\d+)',n)
        if m: return canonical(family,'Q'+m[1],128)
        return canonical(family,n,64 if n.startswith('WR') or n=='ACC0' else 32)
    n={'FP':'X29','LR':'X30','NZCV':'PSTATE','ZR':'XZR'}.get(n,n)
    if n=='WZR': return canonical(family,'XZR',32)
    m=re.fullmatch(r'W(\d+)',n)
    if m: return canonical(family,'X'+m[1],32)
    m=re.fullmatch(r'([BHSDQ])(\d+)',n)
    if m: return canonical(family,'V'+m[2],{'B':8,'H':16,'S':32,'D':64,'Q':128}[m[1]])
    return canonical(family,n,32 if n in ('FPSR','FPCR','PSTATE') else 64)

rows=[]
for machine, family, table in [('X86','X86','x86'),('X64','X86','x86'),('ARM32','ARM32','arm'),('ARM64','ARM64','arm64')]:
    for i,n in tables[table]: rows.append((machine,i,n,cv(family,n,machine)))
dwarf=[]
def dw(machine,number,name,width,offset=0):
    family='X86' if machine in ('X86','X64') else 'MIPS' if machine.startswith('MIPS') else machine
    dwarf.append((machine,number,name,canonical(family,name,width,offset)))
for i,n in enumerate(('RAX','RCX','RDX','RBX','RSP','RBP','RSI','RDI','RIP','RFLAGS')): dw('X86',i,n,32)
dw('X86',10,'TRAPNO',32)
for i,n in enumerate(('RAX','RDX','RCX','RBX','RSI','RDI','RBP','RSP')+tuple('R'+str(j) for j in range(8,16))+('RIP',)): dw('X64',i,n,64)
for machine in ('X86','X64'):
    for i in range(8):
        dw(machine,(11 if machine=='X86' else 33)+i,'ST'+str(i),80)
        dw(machine,(29 if machine=='X86' else 41)+i,'MM'+str(i),64)
    for i in range(8 if machine=='X86' else 32):
        dw(machine,(21+i if machine=='X86' else 17+i if i<16 else 67+i-16),'ZMM'+str(i),128)
    for i,n in enumerate(('ES','CS','SS','DS','FS','GS')): dw(machine,(40 if machine=='X86' else 50)+i,n,16)
    for number,n,width in ([(37,'CTRL',16),(38,'STAT',16),(39,'MXCSR',32),(48,'TR',16),(49,'LDTR',16)] if machine=='X86' else [(49,'RFLAGS',64),(58,'FSBASE',64),(59,'GSBASE',64),(62,'TR',16),(63,'LDTR',16),(64,'MXCSR',32),(65,'CTRL',16),(66,'STAT',16)]): dw(machine,number,n,width)
for i in range(8): dw('X64',118+i,'K'+str(i),64)
for i in range(16): dw('ARM32',i,'R'+str(i),32)
for i in range(32): dw('ARM32',64+i,'Q'+str(i//4),32,(i%4)*32)
for i in range(32): dw('ARM32',256+i,'Q'+str(i//2),64,(i%2)*64)
# AADWARF32 does not assign CPSR/FPSCR these numbers: 128+ are SPSRs.
for i,n in enumerate(('SPSR','SPSR_FIQ','SPSR_IRQ','SPSR_ABT','SPSR_UND','SPSR_SVC')): dw('ARM32',128+i,n,32)
for i in range(8):
    dw('ARM32',96+i,'F'+str(i),96)
    dw('ARM32',104+i,'WCGR'+str(i),32)
for i in range(16): dw('ARM32',112+i,'WR'+str(i),64)
for i in range(31): dw('ARM64',i,'X'+str(i),64)
dw('ARM64',31,'SP',64)
# AADWARF64 register 32 is reserved; 33 is ELR_mode, not NZCV/PSTATE.
canonical('ARM64','PC',64)
dw('ARM64',33,'ELR_MODE',64)
dw('ARM64',34,'RA_SIGN_STATE',64)
for i in range(32): dw('ARM64',64+i,'V'+str(i),128)

# Append after every existing canonical ID (ARM64_RA_SIGN_STATE = 312).
for machine in ('MIPS32','MIPS64'):
    for i,n in tables['mips']: rows.append((machine,i,n,cv('MIPS',n,machine)))
canonical('MIPS','PC',64)
for machine in ('MIPS32','MIPS64'):
    w = 32 if machine == 'MIPS32' else 64
    for i in range(32): dw(machine,i,'R'+str(i),w)
    for i in range(32): dw(machine,32+i,'F'+str(i),w)
    dw(machine,64,'HI',w)
    dw(machine,65,'LO',w)

# Round 4: appended after MIPS_PC (382). DSP accumulators ac1-ac3 use the
# LLVM MipsRegisterInfo.td / GCC mips_dwarf_regno numbers 176-181 (hi first,
# as HI=64/LO=65). DSPControl, the FP condition codes and MSA have no DWARF
# numbers of their own: LLVM gives MSA W0-W31 DWARF 32-63, which stay F0-F31,
# so W registers (128-bit, aliasing the FPRs) are canonical IDs only.
for machine in ('MIPS32','MIPS64'):
    w = 32 if machine == 'MIPS32' else 64
    for k in (1,2,3):
        dw(machine,174+2*k,'HI%d'%k,w)
        dw(machine,175+2*k,'LO%d'%k,w)
for i in range(8): canonical('MIPS','FCC%d'%i,1)
for i in range(32): canonical('MIPS','W%d'%i,128)
for n in ('MSAIR','MSACSR','MSAACCESS','MSASAVE','MSAMODIFY','MSAREQUEST','MSAMAP','MSAUNMAP'): canonical('MIPS',n,32)

license='/* Copyright (c) 2026 hors<horsicq@gmail.com>\n * SPDX-License-Identifier: MIT */\n'
header=license+'''/* Generated by tools/generate_query_regs.py. Do not edit the tables. */
#ifndef XXSYM_REGS_H
#define XXSYM_REGS_H
#include "xxsymbols/xxsym_defs.h"
#ifdef __cplusplus
extern "C" {
#endif
typedef enum xxsym_machine { XXSYM_MACHINE_UNKNOWN, XXSYM_MACHINE_X86,
    XXSYM_MACHINE_X64, XXSYM_MACHINE_ARM32, XXSYM_MACHINE_ARM64,
    XXSYM_MACHINE_MIPS32 = 5, XXSYM_MACHINE_MIPS64 = 6 } xxsym_machine;
/* Canonical register plus bit slice; no implicit zero/sign extension.
 * SIMD aliases share the largest register. Opaque platform-only registers
 * remain distinct IDs rather than pretending to have a DWARF equivalent. */
typedef enum xxsym_reg {
'''
header+=''.join('    XXSYM_REG_%s = %d,\n'%(n,i) for n,i in regs.items())
header+='''} xxsym_reg;
typedef struct xxsym_reg_desc { xxsym_reg reg; uint16_t bit_offset, bit_width; } xxsym_reg_desc;
typedef struct xxsym_reg_mapping { uint32_t number; const char *name; xxsym_reg_desc descriptor; } xxsym_reg_mapping;
/* All names and table entries are immutable borrowed process-lifetime data.
 * Inverse mapping requires an exact slice; absent equivalents => NOT_FOUND.
 * When aliases coincide the lowest table number wins. There is no CV RIP.
 * Register mapping is reentrant and thread safe, with no mutable state. */
XXSYM_API xxsym_status xxsym_reg_from_codeview(xxsym_machine, uint32_t, xxsym_reg_desc *);
XXSYM_API xxsym_status xxsym_reg_to_codeview(xxsym_machine, xxsym_reg_desc, uint32_t *);
XXSYM_API xxsym_status xxsym_reg_from_dwarf(xxsym_machine, uint32_t, xxsym_reg_desc *);
XXSYM_API xxsym_status xxsym_reg_to_dwarf(xxsym_machine, xxsym_reg_desc, uint32_t *);
XXSYM_API xxsym_status xxsym_reg_name(xxsym_machine, xxsym_reg_desc, const char **);
XXSYM_API xxsym_status xxsym_reg_table_count(xxsym_machine, bool, size_t *);
XXSYM_API xxsym_status xxsym_reg_table_entry(xxsym_machine, bool, size_t, xxsym_reg_mapping *);
#ifdef __cplusplus
}
#endif
#endif
'''
data=license+'/* Generated from xx_microsoft_pdb_syms.c, not the separate decoder table. */\n'
for table,items in [('cv',rows),('dw',dwarf)]:
    for machine in ('X86','X64','ARM32','ARM64','MIPS32','MIPS64'):
        data+='static const xxsym_reg_mapping %s_%s[] = {\n'%(table,machine)
        for m,num,n,(key,off,width) in sorted(items,key=lambda row:row[1]):
            if m==machine: data+='    {%du, "%s", {XXSYM_REG_%s, %du, %du}},\n'%(num,n,key,off,width)
        data+='};\n'
data+='static const struct { const char *name; uint16_t bits; unsigned machines; } reg_names[] = {\n'
for key in regs:
    mask=6 if key.startswith('X86_') else 8 if key.startswith('ARM32_') else 16 if key.startswith('ARM64_') else 96 if key.startswith('MIPS_') else 126
    data+='    {"%s", %du, %du},\n'%(names.get(key,key),widths[key],mask)
data+='};\n'
outputs={root/'include/xxsymbols/xxsym_regs.h':header,root/'src/query/xxsym_regs_data.h':data}
for path,content in outputs.items():
    if '--check' in sys.argv:
        if path.read_text(encoding='utf-8')!=content: raise SystemExit('out of date: '+str(path))
    else:
        path.parent.mkdir(parents=True,exist_ok=True)
        if not path.exists() or path.read_text(encoding='utf-8')!=content:
            newline = '\r\n' if path.exists() and b'\r\n' in path.read_bytes() else '\n'
            path.write_bytes(content.replace('\n',newline).encode('utf-8'))
print('register tables: %d CodeView rows, %d DWARF rows; %d canonical IDs'%(len(rows),len(dwarf),len(regs)))
