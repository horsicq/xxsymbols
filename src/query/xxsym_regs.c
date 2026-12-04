/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "xxsymbols/xxsym_regs.h"
#include "xxsym_regs_data.h"
#define COUNT(a) (sizeof(a)/sizeof((a)[0]))
static xxsym_status table(xxsym_machine m, bool dwarf, const xxsym_reg_mapping **p, size_t *n)
{
#define SELECT(machine) case XXSYM_MACHINE_##machine: *p=dwarf?dw_##machine:cv_##machine; *n=dwarf?COUNT(dw_##machine):COUNT(cv_##machine); return XXSYM_OK
    switch(m) { SELECT(X86); SELECT(X64); SELECT(ARM32); SELECT(ARM64); SELECT(MIPS32); SELECT(MIPS64); default: return XXSYM_E_UNSUPPORTED; }
#undef SELECT
}
xxsym_status xxsym_reg_table_count(xxsym_machine m, bool d, size_t *out)
{
    const xxsym_reg_mapping *p;
    if(!out) return XXSYM_E_INVALID_ARGUMENT;
    *out=0; return table(m,d,&p,out);
}
xxsym_status xxsym_reg_table_entry(xxsym_machine m, bool d, size_t i, xxsym_reg_mapping *out)
{
    const xxsym_reg_mapping *p; size_t n; xxsym_status s;
    if(!out) return XXSYM_E_INVALID_ARGUMENT;
    s=table(m,d,&p,&n); if(s!=XXSYM_OK) return s;
    if(i>=n) return XXSYM_E_NOT_FOUND;
    *out=p[i]; return XXSYM_OK;
}
static bool equal(xxsym_reg_desc a, xxsym_reg_desc b)
{ return a.reg==b.reg && a.bit_offset==b.bit_offset && a.bit_width==b.bit_width; }
static xxsym_status from(xxsym_machine m, bool d, uint32_t num, xxsym_reg_desc *out)
{
    const xxsym_reg_mapping *p; size_t n,lo=0; xxsym_status s;
    if(!out) return XXSYM_E_INVALID_ARGUMENT;
    s=table(m,d,&p,&n); if(s!=XXSYM_OK) return s;
    while(lo<n) { size_t mid=lo+(n-lo)/2; if(p[mid].number<num) lo=mid+1; else n=mid; }
    { size_t count; (void)table(m,d,&p,&count); if(lo<count && p[lo].number==num) { *out=p[lo].descriptor; return XXSYM_OK; } }
    return XXSYM_E_NOT_FOUND;
}
static xxsym_status to(xxsym_machine m, bool d, xxsym_reg_desc reg, uint32_t *out)
{
    const xxsym_reg_mapping *p; size_t n,i; xxsym_status s;
    if(!out) return XXSYM_E_INVALID_ARGUMENT;
    s=table(m,d,&p,&n); if(s!=XXSYM_OK) return s;
    for(i=0;i<n;++i) if(equal(reg,p[i].descriptor)) { *out=p[i].number; return XXSYM_OK; }
    return XXSYM_E_NOT_FOUND;
}
xxsym_status xxsym_reg_from_codeview(xxsym_machine m,uint32_t n,xxsym_reg_desc *o) { return from(m,false,n,o); }
xxsym_status xxsym_reg_from_dwarf(xxsym_machine m,uint32_t n,xxsym_reg_desc *o) { return from(m,true,n,o); }
xxsym_status xxsym_reg_to_codeview(xxsym_machine m,xxsym_reg_desc r,uint32_t *o) { return to(m,false,r,o); }
xxsym_status xxsym_reg_to_dwarf(xxsym_machine m,xxsym_reg_desc r,uint32_t *o) { return to(m,true,r,o); }
xxsym_status xxsym_reg_name(xxsym_machine m,xxsym_reg_desc r,const char **out)
{
    const xxsym_reg_mapping *p; size_t n,i; xxsym_status s; unsigned pass;
    if(!out) return XXSYM_E_INVALID_ARGUMENT;
    for(pass=0;pass<2;++pass) {
        s=table(m,pass!=0,&p,&n); if(s!=XXSYM_OK) return s;
        for(i=0;i<n;++i) if(equal(r,p[i].descriptor)) { *out=p[i].name; return XXSYM_OK; }
    }
    if((unsigned)r.reg<COUNT(reg_names) && (reg_names[r.reg].machines&(1u<<(unsigned)m)) &&
       r.bit_width && (unsigned)r.bit_offset+r.bit_width<=reg_names[r.reg].bits) {
        *out=reg_names[r.reg].name; return XXSYM_OK;
    }
    return XXSYM_E_NOT_FOUND;
}
