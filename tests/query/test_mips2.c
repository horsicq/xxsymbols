/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
/* Round-4 MIPS checks driven by mips2_oracle.py: calling conventions and
 * their register sets, o32 FR=1 FPR recovery, and the MIPS16e/microMIPS ISA
 * bit in symbols, line tables, return-address lookups and unwinding. */
#include "xxsymbols/xxsym_adapters.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr,"MIPS2 FAIL %d: %s\n",__LINE__,#x); return 1; } } while (0)
#define REGS 437

typedef struct state {
    uint64_t regs[REGS];
    unsigned widths[REGS];
    bool written[REGS];
    uint8_t memory[512];
    uint64_t memory_base;
    bool big;
} state;

static void put(uint8_t *p, size_t n, bool big, uint64_t v)
{
    size_t i;
    for (i=0;i<n;++i) p[i]=(uint8_t)(v>>(8*(big?n-i-1:i)));
}
static uint64_t get(const uint8_t *p, size_t n, bool big)
{
    size_t i;
    uint64_t v=0;
    for (i=0;i<n;++i) v|=(uint64_t)p[i]<<(8*(big?n-i-1:i));
    return v;
}
static xxsym_status read_reg(void *user, xxsym_reg_desc reg, void *bytes, size_t size)
{
    state *s=user;
    if ((unsigned)reg.reg>=REGS || reg.bit_offset || size>8 || size*8!=reg.bit_width) return XXSYM_E_UNAVAILABLE;
    put(bytes,size,s->big,s->regs[reg.reg]);
    return XXSYM_OK;
}
static xxsym_status write_reg(void *user, xxsym_reg_desc reg, const void *bytes, size_t size)
{
    state *s=user;
    if ((unsigned)reg.reg>=REGS || reg.bit_offset || size>8 || size*8!=reg.bit_width) return XXSYM_E_UNAVAILABLE;
    s->regs[reg.reg]=get(bytes,size,s->big);
    s->widths[reg.reg]=reg.bit_width;
    s->written[reg.reg]=true;
    return XXSYM_OK;
}
static xxsym_status read_mem(void *user, uint64_t address, void *bytes, size_t size)
{
    state *s=user;
    if (address<s->memory_base || address-s->memory_base>sizeof(s->memory) ||
        size>sizeof(s->memory)-(size_t)(address-s->memory_base)) return XXSYM_E_UNAVAILABLE;
    memcpy(bytes,s->memory+(size_t)(address-s->memory_base),size);
    return XXSYM_OK;
}

static xxsym_status open_module(const char *path, unsigned source, xxsym_module **out)
{
    xxsym_module_options options;
    xxsym_status st=xxsym_module_default_options(&options);
    if (st!=XXSYM_OK) return st;
    options.source_mask=XXSYM_SOURCE_BIT(source);
    if (source==XXSYM_SOURCE_DWARF || source==XXSYM_SOURCE_SYMTAB) options.source_mask|=XXSYM_SOURCE_BIT(XXSYM_SOURCE_UNWIND);
    options.enable_symtab_fallback=source==XXSYM_SOURCE_SYMTAB;
    return xxsym_module_open_file(path,&options,out);
}

/* psABI tables (o32/o64 four GPR args, f12/f14; n32/n64 eight GPR args,
 * f12-f19; EABI eight GPR args and eight FP args, even f12-f18 with 32-bit
 * FPRs; returns v0/v1 and f0/f2). These restate the specification; the
 * compiler-derived checks are param_regs() on real o32/n32/n64 fixtures. */
static int cc_sets(xxsym_machine machine, xxsym_calling_convention cc)
{
    unsigned set,width=machine==XXSYM_MACHINE_MIPS32?32u:64u;
    bool four=cc==XXSYM_CC_MIPS_O32 || cc==XXSYM_CC_MIPS_O64;
    for (set=0;set<4;++set) {
        xxsym_reg_desc regs[8];
        uint32_t numbers[8];
        size_t count=99,i,n=0;
        if (set==XXSYM_CC_REGS_INT_ARGS) for (i=0;i<(four?4u:8u);++i) numbers[n++]=(uint32_t)(4+i);
        else if (set==XXSYM_CC_REGS_INT_RETURN) { numbers[n++]=2; numbers[n++]=3; }
        else if (set==XXSYM_CC_REGS_FP_ARGS) {
            if (four) { numbers[n++]=44; numbers[n++]=46; }
            else if (cc==XXSYM_CC_MIPS_EABI && width==32) for (i=0;i<4;++i) numbers[n++]=(uint32_t)(44+2*i);
            else for (i=0;i<8;++i) numbers[n++]=(uint32_t)(44+i);
        } else { numbers[n++]=32; numbers[n++]=34; }
        CHECK(xxsym_adapter_cc_registers(machine,cc,set,NULL,0,&count)==XXSYM_OK && count==n);
        CHECK(xxsym_adapter_cc_registers(machine,cc,set,regs,n-1,&count)==XXSYM_E_LIMIT && count==n);
        CHECK(xxsym_adapter_cc_registers(machine,cc,set,regs,8,&count)==XXSYM_OK && count==n);
        for (i=0;i<n;++i) {
            uint32_t number;
            CHECK(regs[i].bit_offset==0 && regs[i].bit_width==width);
            CHECK(xxsym_reg_to_dwarf(machine,regs[i],&number)==XXSYM_OK && number==numbers[i]);
        }
    }
    {
        size_t count;
        xxsym_reg_desc r[8];
        CHECK(xxsym_adapter_cc_registers(machine,cc,4,r,8,&count)==XXSYM_E_INVALID_ARGUMENT);
        CHECK(xxsym_adapter_cc_registers(machine,cc,0,NULL,8,&count)==XXSYM_E_INVALID_ARGUMENT);
        CHECK(xxsym_adapter_cc_registers(machine,XXSYM_CC_SYSV_AMD64,0,r,8,&count)==XXSYM_E_UNSUPPORTED);
        CHECK(xxsym_adapter_cc_registers(XXSYM_MACHINE_X64,cc,0,r,8,&count)==XXSYM_E_INVALID_ARGUMENT);
        if (cc==XXSYM_CC_MIPS_O32) CHECK(xxsym_adapter_cc_registers(XXSYM_MACHINE_MIPS64,cc,0,r,8,&count)==XXSYM_E_INVALID_ARGUMENT);
        if (cc==XXSYM_CC_MIPS_N64) CHECK(xxsym_adapter_cc_registers(XXSYM_MACHINE_MIPS32,cc,0,r,8,&count)==XXSYM_E_INVALID_ARGUMENT);
    }
    return 0;
}

typedef struct cc_walk {
    xxsym_module *module;
    xxsym_calling_convention expected;
    size_t functions;
    size_t variables;
    int failed;
} cc_walk;
static xxsym_status cc_symbol(void *user, const xxsym_symbol_info *symbol)
{
    cc_walk *w=user;
    xxsym_func_info f;
    if (xxsym_module_get_func_by_id(w->module,symbol->id,&f)!=XXSYM_OK) return XXSYM_OK;
    if (f.calling_convention!=w->expected) {
        fprintf(stderr,"MIPS2 cc %s: %u expected %u\n",symbol->name?symbol->name:"",(unsigned)f.calling_convention,(unsigned)w->expected);
        w->failed=1;
        return XXSYM_E_END;
    }
    ++w->functions;
    w->variables+=f.variable_count;
    return XXSYM_OK;
}

/* Compiler-derived argument registers: the entry locations of the leading
 * parameters of a compiled function must be the convention's set, in order. */
static int param_regs(xxsym_module *m, xxsym_machine machine, xxsym_calling_convention cc, const char *name,
                      uint32_t set, size_t *checked)
{
    xxsym_symbol_info symbol;
    xxsym_func_info f;
    xxsym_reg_desc regs[8];
    size_t count,i,found=0;
    CHECK(xxsym_module_resolve_name(m,name,0,&symbol)==XXSYM_OK);
    CHECK(xxsym_module_get_func_by_id(m,symbol.id,&f)==XXSYM_OK);
    CHECK(xxsym_adapter_cc_registers(machine,cc,set,regs,8,&count)==XXSYM_OK);
    for (i=0;i<f.variable_count;++i) {
        const xxsym_variable *v=&f.variables[i];
        size_t j;
        if (v->kind!=XXSYM_VAR_PARAM || v->parameter_index>=count) continue;
        for (j=0;j<v->locations.count;++j) {
            const xxsym_loc_range *r=&v->locations.items[j];
            const xxsym_location *l=&r->location;
            uint32_t number;
            xxsym_reg_desc d;
            if (r->has_range && (f.entry_rva<r->range.start_rva || f.entry_rva>=r->range.end_rva)) continue;
            if (l->kind!=XXSYM_LOC_DWARF_EXPR) continue;
            if (l->byte_count==1 && l->bytes[0]>=0x50 && l->bytes[0]<=0x6f) number=l->bytes[0]-0x50u;
            else if (l->byte_count==2 && l->bytes[0]==0x90 && l->bytes[1]<0x80) number=l->bytes[1];
            else continue;
            CHECK(xxsym_reg_from_dwarf(machine,number,&d)==XXSYM_OK);
            if (d.reg!=regs[v->parameter_index].reg)
                fprintf(stderr,"MIPS2 %s param %u in DWARF %u\n",name,v->parameter_index,number);
            CHECK(d.reg==regs[v->parameter_index].reg);
            ++found;
            break;
        }
    }
    CHECK(found==count);
    *checked+=found;
    return 0;
}
static int mode_cc(int argc, char **argv)
{
    xxsym_machine machine;
    unsigned size,big,i;
    xxsym_calling_convention cc;
    size_t total=0,params=0,variables=0;
    bool pdb,args,split;
    CHECK(argc==8);
    machine=(xxsym_machine)strtoul(argv[3],NULL,10);
    size=(unsigned)strtoul(argv[4],NULL,10);
    big=(unsigned)strtoul(argv[5],NULL,10);
    cc=(xxsym_calling_convention)strtoul(argv[6],NULL,10);
    pdb=!strcmp(argv[7],"pdb");
    args=!strcmp(argv[7],"args") || !strcmp(argv[7],"args-int");
    split=!strcmp(argv[7],"split");
    for (i=0;i<3;++i) {
        static const unsigned sources[]={XXSYM_SOURCE_DWARF,XXSYM_SOURCE_SYMTAB,XXSYM_SOURCE_PDB};
        xxsym_module *module=NULL;
        xxsym_module_info info;
        xxsym_query_filter filter={0};
        cc_walk walk={0};
        if (pdb!=(sources[i]==XXSYM_SOURCE_PDB)) continue;
        CHECK(open_module(argv[2],sources[i],&module)==XXSYM_OK);
        CHECK(xxsym_module_get_info(module,&info)==XXSYM_OK);
        CHECK(info.machine==machine && info.address_size==size && info.big_endian==(big!=0));
        filter.struct_size=sizeof(filter);
        filter.kind_mask=XXSYM_SYM_FUNCTION;
        walk.module=module;walk.expected=cc;
        CHECK(xxsym_module_enum_symbols(module,&filter,cc_symbol,&walk)==XXSYM_OK && !walk.failed);
        CHECK(walk.functions>=(pdb?1u:2u));
        total+=walk.functions;
        if (sources[i]==XXSYM_SOURCE_DWARF) {
            variables+=walk.variables;
            if (args) {
                CHECK(param_regs(module,machine,cc,"mips2_iargs",XXSYM_CC_REGS_INT_ARGS,&params)==0);
                if (!strcmp(argv[7],"args")) CHECK(param_regs(module,machine,cc,"mips2_fargs",XXSYM_CC_REGS_FP_ARGS,&params)==0);
            }
        }
        CHECK(xxsym_module_release(module)==XXSYM_OK);
    }
    /* Split units carry the variables; the convention came from the skeleton. */
    if (split) CHECK(variables>0);
    CHECK(cc_sets(machine,cc)==0);
    printf("MIPS2_CC_OK: file=%s cc=%u kind=%s functions=%zu compiler_params=%zu\n",argv[2],(unsigned)cc,argv[7],total,params);
    return 0;
}

/* fp64 <file> <big> <fr1> <pc> <cfa_reg> <cfa_offset> <dwarf:offset>... */
static int mode_fp64(int argc, char **argv)
{
    xxsym_module *module=NULL;
    xxsym_unwind_info info;
    xxsym_unwind_context context={0};
    xxsym_unwind_result result;
    state in={0},out={0};
    int64_t offsets[64];
    bool has[64]={0};
    uint64_t pc,cfa=0x8000,words[64]={0};
    uint32_t cfa_number;
    int64_t cfa_offset;
    bool big,fr1;
    xxsym_reg_desc cfa_reg;
    size_t i,merged=0,fpr_rules=0;
    int a;
    CHECK(argc>=8);
    big=atoi(argv[3])!=0;fr1=atoi(argv[4])!=0;
    pc=strtoull(argv[5],NULL,16);
    cfa_number=(uint32_t)strtoul(argv[6],NULL,10);
    cfa_offset=strtoll(argv[7],NULL,10);
    CHECK(open_module(argv[2],XXSYM_SOURCE_DWARF,&module)==XXSYM_OK);
    CHECK(xxsym_reg_from_dwarf(XXSYM_MACHINE_MIPS32,cfa_number,&cfa_reg)==XXSYM_OK);
    in.big=out.big=big;
    in.memory_base=cfa-256;
    for (i=0;i<REGS;++i) in.regs[i]=0x4000+i*16;
    in.regs[cfa_reg.reg]=cfa-(uint64_t)cfa_offset;
    in.regs[XXSYM_REG_MIPS_R29]=cfa-(uint64_t)cfa_offset;
    for (i=0;i<16;++i) in.regs[XXSYM_REG_MIPS_F0+i*2]|=UINT64_C(0xabcd000000000000);
    for (a=8;a<argc;++a) {
        unsigned number=(unsigned)strtoul(argv[a],NULL,10);
        char *colon=strchr(argv[a],':');
        CHECK(colon && number<64);
        offsets[number]=strtoll(colon+1,NULL,10);
        CHECK(offsets[number]>=-256 && offsets[number]<=248);
        has[number]=true;
        words[number]=number==31?0x5000:UINT64_C(0x70000000)+number*0x111;
        put(in.memory+256+offsets[number],4,big,words[number]);
    }
    CHECK(xxsym_module_get_unwind_info(module,pc,&info)==XXSYM_OK);
    CHECK(info.machine==XXSYM_MACHINE_MIPS32);
    for (i=0;i<info.rule_count;++i) {
        const xxsym_unwind_rule *r=&info.rules[i];
        unsigned n;
        if (r->target.reg<XXSYM_REG_MIPS_F0 || r->target.reg>XXSYM_REG_MIPS_F31) continue;
        n=32u+(unsigned)(r->target.reg-XXSYM_REG_MIPS_F0);
        ++fpr_rules;
        CHECK(r->kind==XXSYM_RULE_CFA_OFFSET && has[n]);
        if (fr1) {
            /* Even register with its odd high half: one 64-bit slot. */
            CHECK(r->target.bit_width==64 && !(n&1) && has[n+1]);
            CHECK(r->offset==(offsets[n]<offsets[n+1]?offsets[n]:offsets[n+1]));
            ++merged;
        } else CHECK(r->target.bit_width==32 && r->offset==offsets[n]);
    }
    CHECK(fpr_rules>0);
    context.struct_size=sizeof(context);
    context.input.machine=context.output.machine=XXSYM_MACHINE_MIPS32;
    context.input.read=read_reg;context.input.user=&in;
    context.output.write=write_reg;context.output.user=&out;
    context.read_memory=read_mem;context.memory_user=&in;
    context.pc=pc;
    CHECK(xxsym_unwind_step(module,&context,&result)==XXSYM_OK);
    CHECK(result.cfa==cfa && result.caller_pc==0x5000);
    for (i=32;i<64;++i) {
        xxsym_reg r=(xxsym_reg)(XXSYM_REG_MIPS_F0+i-32);
        if (!has[i]) continue;
        if (fr1) {
            if (i&1) continue;
            CHECK(out.written[r] && out.widths[r]==64);
            CHECK(out.regs[r]==((words[i+1]<<32)|words[i]));
        } else CHECK(out.written[r] && out.widths[r]==32 && out.regs[r]==words[i]);
    }
    /* Preserved callee-saved FPRs without rules: FR=1 even f20-f30 at 64
     * bits only; FR=0 every f20-f31 at 32 bits. */
    for (i=20;i<32;++i) {
        xxsym_reg r=(xxsym_reg)(XXSYM_REG_MIPS_F0+i);
        if (has[32+i] || (fr1 && (i&1) && has[31+i])) continue;
        if (fr1 && (i&1)) CHECK(!out.written[r]);
        else CHECK(out.written[r] && out.widths[r]==(fr1?64u:32u) &&
                   out.regs[r]==(fr1?in.regs[r]:(in.regs[r]&UINT32_MAX)));
    }
    if (fr1) {
        /* DWARF location DW_OP_regx 52 of a double in FR=1 is the whole f20. */
        xxsym_symbol_info symbol;
        xxsym_func_info function;
        xxsym_eval_context eval={0};
        size_t found=0;
        CHECK(xxsym_module_resolve_name(module,"mips2_fp",0,&symbol)==XXSYM_OK);
        CHECK(xxsym_module_get_func_by_id(module,symbol.id,&function)==XXSYM_OK);
        CHECK(function.calling_convention==XXSYM_CC_MIPS_O32);
        eval.struct_size=sizeof(eval);eval.read_register=read_reg;eval.user=&in;
        for (i=0;i<function.variable_count;++i) {
            const xxsym_variable *v=&function.variables[i];
            size_t j;
            if (!v->name || (strcmp(v->name,"keep") && strcmp(v->name,"keep2"))) continue;
            for (j=0;j<v->locations.count;++j) {
                const xxsym_loc_range *range=&v->locations.items[j];
                xxsym_eval_result value={0};
                xxsym_reg expected=!strcmp(v->name,"keep")?XXSYM_REG_MIPS_F20:XXSYM_REG_MIPS_F22;
                if (range->location.kind!=XXSYM_LOC_DWARF_EXPR || range->location.byte_count!=2 ||
                    range->location.bytes[0]!=0x90) continue;
                CHECK(range->location.bytes[1]==(expected==XXSYM_REG_MIPS_F20?52:54));
                eval.pc_rva=range->has_range?range->range.start_rva:function.entry_rva;
                CHECK(xxsym_eval_location(module,&v->locations,&eval,&value)==XXSYM_OK);
                CHECK(value.kind==XXSYM_EVAL_REGISTER && value.reg.reg==expected && value.reg.bit_width==64);
                CHECK(value.byte_count==8 && get(value.bytes,8,big)==in.regs[expected]);
                xxsym_free(value.bytes);
                ++found;
            }
        }
        CHECK(found>=2);
    }
    CHECK(xxsym_module_release(module)==XXSYM_OK);
    printf("MIPS2_FP64_OK: file=%s fr1=%d big=%d fpr_rules=%zu merged_pairs=%zu\n",argv[2],(int)fr1,(int)big,fpr_rules,merged);
    return 0;
}

static xxsym_status synthetic_module(xxsym_machine machine, xxsym_module **out)
{
    xxsym_module_info info={0};
    info.struct_size=sizeof(info);
    info.machine=machine;
    info.address_size=machine==XXSYM_MACHINE_X64?8:4;
    info.image_size=0x1000;
    return xxsym_module_create(&info,out);
}

/* A tagged return address end|1 at the exact end of a MIPS mapping, with a
 * non-MIPS or MIPS mapping starting right there, must resolve in the MIPS
 * mapping like the module query (normalized containment). A tagged odd
 * address whose normalized lookup is not in a MIPS mapping keeps the generic
 * -1 rule (non-MIPS mapping before a MIPS one). Space unwind wrappers use the
 * same selection. */
static int boundaries(xxsym_module *mips, const char *rows_path, size_t *count)
{
    FILE *file=fopen(rows_path,"r");
    char text[256];
    unsigned long long start=0,end=0;
    unsigned line=0;
    unsigned pass;
    CHECK(file);
    while (fgets(text,sizeof(text),file)) {
        unsigned long long a,b; unsigned l;
        CHECK(sscanf(text,"%llx %llx %u",&a,&b,&l)==3);
        if (b>end) { start=a; end=b; line=l; }
    }
    fclose(file);
    CHECK(end>start && !(end&1));
    for (pass=0;pass<2;++pass) {
        const uint64_t base=0x400000;
        xxsym_space *space=NULL;
        xxsym_module *other=NULL;
        xxsym_mapping_id id;
        xxsym_line_info l,m;
        xxsym_symbol_info s;
        xxsym_func_info f;
        state in={0},a={0},b={0};
        xxsym_unwind_context c={0};
        xxsym_unwind_result ra,rb;
        xxsym_status sa,sb;
        size_t i;
        CHECK(synthetic_module(pass?XXSYM_MACHINE_MIPS32:XXSYM_MACHINE_X64,&other)==XXSYM_OK);
        CHECK(xxsym_space_create(&space)==XXSYM_OK);
        CHECK(xxsym_space_add_module(space,mips,base,end,"mips",&id)==XXSYM_OK);
        CHECK(xxsym_space_add_module(space,other,base+end,0x1000,pass?"mips-next":"x64-next",&id)==XXSYM_OK);
        CHECK(xxsym_module_addr_to_line_ex(mips,end|1,XXSYM_PC_RETURN_ADDRESS,&m)==XXSYM_OK && m.line==line);
        CHECK(xxsym_space_addr_to_line_ex(space,base+(end|1),XXSYM_PC_RETURN_ADDRESS,&l)==XXSYM_OK);
        CHECK(l.line==line && l.range.start_rva==start && l.start_va==base+start);
        CHECK(xxsym_space_resolve_address_ex(space,base+(end|1),XXSYM_PC_RETURN_ADDRESS,NULL,&s)==XXSYM_OK && s.module==mips);
        {
            xxsym_space_func_info sf;
            if (xxsym_module_get_func_at(mips,end-1,&f)==XXSYM_OK)
                CHECK(xxsym_space_get_func_at_ex(space,base+(end|1),XXSYM_PC_RETURN_ADDRESS,&sf)==XXSYM_OK &&
                      sf.function.symbol.id==f.symbol.id);
        }
        in.memory_base=0x7f00;
        memset(in.memory,0x5a,sizeof(in.memory));
        for (i=0;i<REGS;++i) in.regs[i]=0x7f80+(i%8)*4;
        in.regs[XXSYM_REG_MIPS_R31]=0x1235;
        c.struct_size=sizeof(c);
        c.input.read=read_reg;c.input.user=&in;
        c.read_memory=read_mem;c.memory_user=&in;
        c.output.write=write_reg;c.output.user=&a;
        c.pc=base+(end|1);c.pc_is_return_address=true;
        sa=xxsym_space_unwind_step(space,&c,&ra);
        c.output.user=&b;c.load_base=base;
        sb=xxsym_unwind_step(mips,&c,&rb);
        CHECK(sa==sb && (sa!=XXSYM_OK || (ra.caller_pc==rb.caller_pc && ra.cfa==rb.cfa)));
        {
            xxsym_unwind_context_ex cx;
            xxsym_unwind_result_ex rx;
            memset(&cx,0,sizeof(cx));memset(&rx,0,sizeof(rx));
            cx.struct_size=sizeof(cx);cx.context=c;cx.context.load_base=0;
            rx.struct_size=sizeof(rx);
            CHECK(xxsym_space_unwind_step_ex(space,&cx,&rx)==sb);
            if (sb==XXSYM_OK) CHECK(rx.result.caller_pc==rb.caller_pc && rx.result.cfa==rb.cfa);
        }
        CHECK(xxsym_space_release(space)==XXSYM_OK);
        /* Non-MIPS mapping before the MIPS one: an odd address one past its end
         * keeps the generic rule and selects the MIPS mapping at its start. */
        CHECK(xxsym_space_create(&space)==XXSYM_OK);
        CHECK(xxsym_space_add_module(space,other,base-0x1000,0x1000,"before",&id)==XXSYM_OK);
        CHECK(xxsym_space_add_module(space,mips,base,end,"mips",&id)==XXSYM_OK);
        if (pass==0) {
            xxsym_status st=xxsym_space_addr_to_line_ex(space,base+1,XXSYM_PC_RETURN_ADDRESS,&l);
            xxsym_status sm=xxsym_module_addr_to_line(mips,0,&m);
            CHECK(st==sm && (st!=XXSYM_OK || l.line==m.line));
        } else {
            /* MIPS before MIPS: base+1 normalizes into the previous mapping. */
            CHECK(xxsym_space_addr_to_line_ex(space,base+1,XXSYM_PC_RETURN_ADDRESS,&l)!=XXSYM_OK ||
                  l.range.start_rva!=0 || l.start_va<base);
        }
        CHECK(xxsym_space_release(space)==XXSYM_OK);
        CHECK(xxsym_module_release(other)==XXSYM_OK);
        ++*count;
    }
    return 0;
}

/* isa <file> <symbols: name start size> <rows: start end line> <tagged:0|1> */
static int mode_isa(int argc, char **argv)
{
    xxsym_module *symtab=NULL,*dwarf=NULL;
    xxsym_space *space=NULL;
    xxsym_mapping_id id;
    xxsym_module_info info;
    FILE *file;
    char text[512];
    size_t symbols=0,rows=0,returns=0,steps=0,bounds=0;
    const uint64_t base=0x400000;
    CHECK(argc==6);
    CHECK(open_module(argv[2],XXSYM_SOURCE_SYMTAB,&symtab)==XXSYM_OK);
    CHECK(open_module(argv[2],XXSYM_SOURCE_DWARF,&dwarf)==XXSYM_OK);
    CHECK(xxsym_module_get_info(dwarf,&info)==XXSYM_OK && info.machine==XXSYM_MACHINE_MIPS32);
    CHECK(xxsym_space_create(&space)==XXSYM_OK);
    /* Objects may report a small image size; map a fixed window. */
    CHECK(xxsym_space_add_module(space,dwarf,base,info.image_size>0x10000?info.image_size:0x10000,"isa",&id)==XXSYM_OK);
    file=fopen(argv[3],"r");CHECK(file);
    while (fgets(text,sizeof(text),file)) {
        char name[128];
        unsigned long long start,size;
        unsigned pass;
        CHECK(sscanf(text,"%127s %llx %llx",name,&start,&size)==3 && !(start&1));
        for (pass=0;pass<2;++pass) {
            xxsym_module *m=pass?dwarf:symtab;
            xxsym_symbol_info s,t;
            CHECK(xxsym_module_resolve_name(m,name,0,&s)==XXSYM_OK);
            CHECK(s.rva==start && s.size==size);
            CHECK(xxsym_module_resolve_address(m,start|1,NULL,&t)==XXSYM_OK && t.rva==start && !strcmp(t.name,name));
            CHECK(xxsym_module_resolve_address(m,start+size-1,NULL,&t)==XXSYM_OK && t.rva==start);
        }
        ++symbols;
    }
    fclose(file);
    file=fopen(argv[4],"r");CHECK(file);
    while (fgets(text,sizeof(text),file)) {
        unsigned long long start,end;
        unsigned line;
        xxsym_line_info l;
        CHECK(sscanf(text,"%llx %llx %u",&start,&end,&line)==3 && !(start&1) && !(end&1) && end>start);
        CHECK(xxsym_module_addr_to_line(dwarf,start,&l)==XXSYM_OK && l.line==line && l.range.start_rva==start && l.range.end_rva==end);
        CHECK(xxsym_module_addr_to_line(dwarf,start|1,&l)==XXSYM_OK && l.line==line);
        /* A tagged return address end|1 belongs to the instruction before
         * end (call or delay slot), never to the row starting at end. */
        CHECK(xxsym_module_addr_to_line_ex(dwarf,end|1,XXSYM_PC_RETURN_ADDRESS,&l)==XXSYM_OK && l.line==line &&
              l.range.start_rva==start);
        CHECK(xxsym_space_addr_to_line_ex(space,base+(end|1),XXSYM_PC_RETURN_ADDRESS,&l)==XXSYM_OK && l.line==line &&
              l.range.start_rva==start);
        {
            xxsym_func_info f,g;
            if (xxsym_module_get_func_at(dwarf,end-1,&f)==XXSYM_OK) {
                CHECK(xxsym_module_get_func_at_ex(dwarf,end|1,XXSYM_PC_RETURN_ADDRESS,&g)==XXSYM_OK && g.symbol.id==f.symbol.id);
            }
        }
        /* Untagged even return addresses keep the documented one-byte rule. */
        CHECK(xxsym_module_addr_to_line_ex(dwarf,end,XXSYM_PC_RETURN_ADDRESS,&l)==XXSYM_OK && l.range.start_rva==start);
        ++returns;
        {
            /* Unwinding from the tagged return address equals unwinding from
             * the instruction before it. */
            state in={0},a={0},b={0};
            xxsym_unwind_context c={0};
            xxsym_unwind_result ra,rb;
            xxsym_status sa,sb;
            size_t i;
            in.memory_base=0x7f00;
            memset(in.memory,0x5a,sizeof(in.memory)); /* nonzero saved RA/FP slots */
            for (i=0;i<REGS;++i) in.regs[i]=0x7f80+(i%8)*4;
            in.regs[XXSYM_REG_MIPS_R31]=0x1235;
            c.struct_size=sizeof(c);
            c.input.machine=c.output.machine=XXSYM_MACHINE_MIPS32;
            c.input.read=read_reg;c.input.user=&in;
            c.read_memory=read_mem;c.memory_user=&in;
            c.output.write=write_reg;c.output.user=&a;
            c.pc=end|1;c.pc_is_return_address=true;
            sa=xxsym_unwind_step(dwarf,&c,&ra);
            c.output.user=&b;c.pc=end-2;c.pc_is_return_address=false;
            sb=xxsym_unwind_step(dwarf,&c,&rb);
            CHECK(sa==sb);
            if (sa==XXSYM_OK) {
                CHECK(ra.caller_pc==rb.caller_pc && ra.caller_sp==rb.caller_sp && ra.cfa==rb.cfa);
                ++steps;
            }
        }
        ++rows;
    }
    fclose(file);
    CHECK(symbols>=2 && rows>0 && steps>0);
    CHECK(boundaries(dwarf,argv[4],&bounds)==0);
    CHECK(xxsym_space_release(space)==XXSYM_OK);
    CHECK(xxsym_module_release(symtab)==XXSYM_OK);
    CHECK(xxsym_module_release(dwarf)==XXSYM_OK);
    printf("MIPS2_ISA_OK: file=%s tagged_input=%s symbols=%zu rows=%zu tagged_returns=%zu unwind_steps=%zu boundaries=%zu\n",
           argv[2],argv[5],symbols,rows,returns,steps,bounds);
    return 0;
}

/* Slice-aware register file for the FR=1 CFI edge cases. */
typedef struct slices {
    uint64_t regs[REGS];
    struct { xxsym_reg_desc reg; uint64_t value; } writes[160];
    size_t count;
    uint8_t memory[512];
    uint64_t memory_base;
    bool big;
} slices;
static xxsym_status slice_read(void *user, xxsym_reg_desc reg, void *bytes, size_t size)
{
    slices *s=user;
    uint64_t v;
    if ((unsigned)reg.reg>=REGS || size>8 || size*8!=reg.bit_width || reg.bit_offset+reg.bit_width>64) return XXSYM_E_UNAVAILABLE;
    v=s->regs[reg.reg]>>reg.bit_offset;
    put(bytes,size,s->big,v);
    return XXSYM_OK;
}
static xxsym_status slice_write(void *user, xxsym_reg_desc reg, const void *bytes, size_t size)
{
    slices *s=user;
    if (s->count>=160 || size>8) return XXSYM_E_LIMIT;
    s->writes[s->count].reg=reg;
    s->writes[s->count].value=get(bytes,size,s->big);
    ++s->count;
    return XXSYM_OK;
}
static xxsym_status slice_mem(void *user, uint64_t address, void *bytes, size_t size)
{
    slices *s=user;
    if (address<s->memory_base || address-s->memory_base>sizeof(s->memory) ||
        size>sizeof(s->memory)-(size_t)(address-s->memory_base)) return XXSYM_E_UNAVAILABLE;
    memcpy(bytes,s->memory+(size_t)(address-s->memory_base),size);
    return XXSYM_OK;
}
static int written(const slices *s, xxsym_reg reg, unsigned offset, unsigned width, uint64_t *value)
{
    size_t i;
    int n=0;
    for (i=0;i<s->count;++i)
        if (s->writes[i].reg.reg==reg && s->writes[i].reg.bit_offset==offset && s->writes[i].reg.bit_width==width) {
            *value=s->writes[i].value; ++n;
        }
    return n;
}
static int any_written(const slices *s, xxsym_reg reg)
{
    size_t i;
    int n=0;
    for (i=0;i<s->count;++i) if (s->writes[i].reg.reg==reg) ++n;
    return n;
}

/* fr1cfi <file> <big>: functions of mips2_fr1_cfi.S. Expected rules come from
 * the assembler source: only the complete adjacent half pair in this byte
 * order proves a 64-bit f20; lone, undefined, reversed or distant halves stay
 * 32-bit slices of f20 (low = DWARF 52, high = DWARF 53). */
static int mode_fr1cfi(int argc, char **argv)
{
    static const char *const names[]={"fr1_complete","fr1_low_only","fr1_high_only","fr1_undefined","fr1_wrong_order","fr1_apart"};
    xxsym_module *module=NULL;
    bool big;
    int lo,hi;
    size_t k,checked=0;
    CHECK(argc==4);
    big=atoi(argv[3])!=0;
    lo=big?-4:-8; hi=big?-8:-4;
    CHECK(open_module(argv[2],XXSYM_SOURCE_SYMTAB,&module)==XXSYM_OK);
    for (k=0;k<6;++k) {
        /* expected low/high offsets (0 = none), undefined high, merged */
        static const int lo_off[2][6]={{-8,-8,0,-8,-4,-8},{-4,-8,0,-8,-8,-8}};
        static const int hi_off[2][6]={{-4,0,-4,0,-8,-16},{-8,0,-4,0,-4,-16}};
        int el=lo_off[big][k],eh=hi_off[big][k];
        bool merged=k==0, undefined_high=k==3;
        xxsym_symbol_info symbol;
        xxsym_unwind_info info;
        xxsym_unwind_context c={0};
        xxsym_unwind_result result;
        slices s={0};
        size_t i,fpr=0;
        uint64_t v,cfa=0x8000;
        (void)lo;(void)hi;
        CHECK(xxsym_module_resolve_name(module,names[k],0,&symbol)==XXSYM_OK);
        CHECK(xxsym_module_get_unwind_info(module,symbol.rva,&info)==XXSYM_OK);
        for (i=0;i<info.rule_count;++i) {
            const xxsym_unwind_rule *r=&info.rules[i];
            if (r->target.reg<XXSYM_REG_MIPS_F0 || r->target.reg>XXSYM_REG_MIPS_F31) continue;
            ++fpr;
            CHECK(r->target.reg==XXSYM_REG_MIPS_F20);
            if (merged) CHECK(r->target.bit_offset==0 && r->target.bit_width==64 && r->kind==XXSYM_RULE_CFA_OFFSET &&
                              r->offset==(el<eh?el:eh));
            else if (r->target.bit_offset==0) CHECK(r->target.bit_width==32 && r->kind==XXSYM_RULE_CFA_OFFSET && r->offset==el);
            else if (undefined_high) CHECK(r->target.bit_offset==32 && r->target.bit_width==32 && r->kind==XXSYM_RULE_UNDEFINED);
            else CHECK(r->target.bit_offset==32 && r->target.bit_width==32 && r->kind==XXSYM_RULE_CFA_OFFSET && r->offset==eh);
        }
        CHECK(fpr==(size_t)(merged?1:(el?1:0)+(eh||undefined_high?1:0)));
        s.big=big;
        s.memory_base=cfa-256;
        for (i=0;i<REGS;++i) s.regs[i]=UINT64_C(0x1111000000000000)|(0x4000+i*16);
        s.regs[XXSYM_REG_MIPS_R29]=cfa-16;
        s.regs[XXSYM_REG_MIPS_R31]=0x5000;
        for (i=0;i<64;++i) put(s.memory+i*4,4,big,UINT64_C(0x70000000)+i);
        c.struct_size=sizeof(c);
        c.input.machine=c.output.machine=XXSYM_MACHINE_MIPS32;
        c.input.read=slice_read;c.input.user=&s;
        c.output.write=slice_write;c.output.user=&s;
        c.read_memory=slice_mem;c.memory_user=&s;
        c.pc=symbol.rva;
        CHECK(xxsym_unwind_step(module,&c,&result)==XXSYM_OK && result.cfa==cfa && result.caller_pc==0x5000);
#define WORD(off) get(s.memory+256+(off),4,big)
        if (merged) {
            CHECK(written(&s,XXSYM_REG_MIPS_F20,0,64,&v)==1 && v==((WORD(eh)<<32)|WORD(el)));
            CHECK(any_written(&s,XXSYM_REG_MIPS_F20)==1);
        } else if (undefined_high) {
            CHECK(any_written(&s,XXSYM_REG_MIPS_F20)==0);
        } else {
            CHECK(!written(&s,XXSYM_REG_MIPS_F20,0,64,&v));
            if (el) CHECK(written(&s,XXSYM_REG_MIPS_F20,0,32,&v)==1 && v==WORD(el));
            if (eh) CHECK(written(&s,XXSYM_REG_MIPS_F20,32,32,&v)==1 && v==WORD(eh));
            CHECK(any_written(&s,XXSYM_REG_MIPS_F20)==(el?1:0)+(eh?1:0));
        }
#undef WORD
        CHECK(!any_written(&s,XXSYM_REG_MIPS_F21));
        CHECK(written(&s,XXSYM_REG_MIPS_F22,0,64,&v)==1 && v==s.regs[XXSYM_REG_MIPS_F22]);
        ++checked;
    }
    CHECK(xxsym_module_release(module)==XXSYM_OK);
    printf("MIPS2_FR1_CFI_OK: file=%s big=%d functions=%zu\n",argv[2],(int)big,checked);
    return 0;
}

/* Caller registers for call-site values: an FR=1 caller only provides whole
 * 64-bit FPRs, an FR=0 caller only 32-bit ones (a strict debugger). */
typedef struct strict_regs { bool fr1; uint64_t f20; } strict_regs;
static xxsym_status strict_read(void *user, xxsym_reg_desc reg, void *bytes, size_t size)
{
    strict_regs *s=user;
    uint64_t v;
    if (reg.bit_offset || size*8!=reg.bit_width || size>8) return XXSYM_E_UNAVAILABLE;
    if (reg.reg>=XXSYM_REG_MIPS_F0 && reg.reg<=XXSYM_REG_MIPS_F31) {
        if (reg.bit_width!=(s->fr1?64u:32u)) return XXSYM_E_UNAVAILABLE;
        v=reg.reg==XXSYM_REG_MIPS_F20?s->f20:0;
    } else if (reg.reg>=XXSYM_REG_MIPS_R0 && reg.reg<=XXSYM_REG_MIPS_R31 && reg.bit_width==32) v=0x7f00;
    else return XXSYM_E_UNAVAILABLE;
    put(bytes,size,false,v);
    return XXSYM_OK;
}

/* callsite <callee.so> <caller.so> <callee_fr1> <caller_fr1>: the callee's
 * DW_OP_GNU_entry_value(f12) is reconstructed from the caller's call-site
 * value (DW_OP_bregx 52 0, the caller's f20) with the caller's FP mode. */
static int mode_callsite(int argc, char **argv)
{
    xxsym_module *callee=NULL,*caller=NULL;
    xxsym_symbol_info symbol;
    xxsym_func_info f,g;
    strict_regs regs;
    size_t i,j,ok=0,tried=0;
    bool caller_fr1;
    CHECK(argc==6);
    caller_fr1=atoi(argv[5])!=0;
    regs.fr1=caller_fr1;
    regs.f20=caller_fr1?UINT64_C(0x1122334455667788):UINT64_C(0x55667788);
    CHECK(open_module(argv[2],XXSYM_SOURCE_DWARF,&callee)==XXSYM_OK);
    CHECK(open_module(argv[3],XXSYM_SOURCE_DWARF,&caller)==XXSYM_OK);
    CHECK(xxsym_module_resolve_name(callee,"cs_callee",0,&symbol)==XXSYM_OK);
    CHECK(xxsym_module_get_func_by_id(callee,symbol.id,&f)==XXSYM_OK);
    CHECK(xxsym_module_resolve_name(caller,"cs_caller",0,&symbol)==XXSYM_OK);
    CHECK(xxsym_module_get_func_by_id(caller,symbol.id,&g)==XXSYM_OK && g.range_count==1);
    for (i=0;i<f.variable_count;++i) {
        const xxsym_variable *v=&f.variables[i];
        if (!v->name || strcmp(v->name,"a")) continue;
        for (j=0;j<v->locations.count;++j) {
            const xxsym_loc_range *r=&v->locations.items[j];
            uint64_t ret;
            if (r->location.kind!=XXSYM_LOC_DWARF_EXPR || !r->location.byte_count ||
                (r->location.bytes[0]!=0xf3 && r->location.bytes[0]!=0xa3) || !r->has_range) continue;
            for (ret=g.ranges[0].start_rva+4;ret<=g.ranges[0].end_rva;ret+=4) {
                xxsym_eval_context e={0};
                xxsym_eval_result out={0};
                xxsym_status st;
                e.struct_size=sizeof(e);
                e.pc_rva=r->range.start_rva;
                e.read_register=strict_read;e.user=&regs;
                e.has_caller=true;e.caller_module=caller;e.caller_pc_rva=ret;
                e.read_caller_register=strict_read;e.caller_user=&regs;
                st=xxsym_eval_location(callee,&v->locations,&e,&out);
                ++tried;
                if (st==XXSYM_OK) {
                    CHECK(out.byte_count>=4 && (get(out.bytes,4,false)&UINT32_MAX)==UINT32_C(0x55667788));
                    ++ok;
                }
                xxsym_free(out.bytes);
            }
        }
    }
    CHECK(ok>0);
    CHECK(xxsym_module_release(callee)==XXSYM_OK);
    CHECK(xxsym_module_release(caller)==XXSYM_OK);
    printf("MIPS2_CALLSITE_OK: callee_fr1=%s caller_fr1=%d reconstructed=%zu tried=%zu\n",argv[4],(int)caller_fr1,ok,tried);
    return 0;
}

int main(int argc, char **argv)
{
    CHECK(argc>=3);
    if (!strcmp(argv[1],"cc")) return mode_cc(argc,argv);
    if (!strcmp(argv[1],"fp64")) return mode_fp64(argc,argv);
    if (!strcmp(argv[1],"isa")) return mode_isa(argc,argv);
    if (!strcmp(argv[1],"fr1cfi")) return mode_fr1cfi(argc,argv);
    if (!strcmp(argv[1],"callsite")) return mode_callsite(argc,argv);
    CHECK(false);
}
