/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "xxsymbols/xxsym_adapters.h"
#include "xxfclib/formats/executable/dwarf/xx_query_cfi.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr,"MIPS FAIL %d: %s\n",__LINE__,#x); return 1; } } while (0)
typedef struct mips_state {
    uint64_t regs[383];
    bool written[383];
    uint8_t memory[512];
    bool big;
    uint64_t memory_base;
} mips_state;

static void put(uint8_t *p, size_t n, bool big, uint64_t value)
{
    size_t i;
    for (i=0;i<n;++i) p[i]=(uint8_t)(value >> (8*(big?n-i-1:i)));
}
static uint64_t get(const uint8_t *p, size_t n, bool big)
{
    size_t i;
    uint64_t value=0;
    for (i=0;i<n;++i) value |= (uint64_t)p[i] << (8*(big?n-i-1:i));
    return value;
}
static xxsym_status read_reg(void *user, xxsym_reg_desc reg, void *bytes, size_t size)
{
    mips_state *s=user;
    if ((unsigned)reg.reg>=383 || reg.bit_offset || size>8 || size*8!=reg.bit_width) return XXSYM_E_UNAVAILABLE;
    put(bytes,size,s->big,s->regs[reg.reg]);
    return XXSYM_OK;
}
static xxsym_status write_reg(void *user, xxsym_reg_desc reg, const void *bytes, size_t size)
{
    mips_state *s=user;
    if ((unsigned)reg.reg>=383 || reg.bit_offset || size>8 || size*8!=reg.bit_width) return XXSYM_E_UNAVAILABLE;
    s->regs[reg.reg]=get(bytes,size,s->big);
    s->written[reg.reg]=true;
    return XXSYM_OK;
}
static xxsym_status read_mem(void *user, uint64_t address, void *bytes, size_t size)
{
    mips_state *s=user;
    uint64_t base=s->memory_base?s->memory_base:0x7f00;
    if (address<base || address-base>sizeof(s->memory) || size>sizeof(s->memory)-(size_t)(address-base))
        return XXSYM_E_UNAVAILABLE;
    memcpy(bytes,s->memory+(size_t)(address-base),size);
    return XXSYM_OK;
}

/* o32 for MIPS32; n64/n32 by address size (these fixtures have no o64/EABI). */
static xxsym_calling_convention expected_cc(const xxsym_module_info *info)
{
    return info->machine==XXSYM_MACHINE_MIPS32?XXSYM_CC_MIPS_O32:
           info->address_size==8?XXSYM_CC_MIPS_N64:XXSYM_CC_MIPS_N32;
}

static int partial_cfa(void)
{
    unsigned mode;
    for (mode=0;mode<6;++mode) {
        uint8_t bytes[64]={0};
        size_t at=4,cie_end;
        xx_qcfi_section section={0};
        xx_qcfi_index index;
        xx_qcfi_row row;
        xx_qcfi_budget budget={100,16,NULL,NULL};
        put(bytes+at,4,false,UINT32_MAX);at+=4;
        bytes[at++]=1;bytes[at++]=0;bytes[at++]=1;bytes[at++]=0x7c;bytes[at++]=31;
        if (mode<3) {
            bytes[at++]=(uint8_t)(mode==0?13:mode==1?14:0x13);
            bytes[at++]=(uint8_t)(mode==0?29:mode==1?16:0x7c);
        }
        cie_end=at;put(bytes,4,false,at-4);
        at+=4;put(bytes+at,4,false,0);at+=4;
        put(bytes+at,4,false,0x1000);at+=4;put(bytes+at,4,false,8);at+=4;
        if (mode>=3) { bytes[at++]=(uint8_t)(mode==3?13:mode==4?14:0x13);bytes[at++]=0; }
        put(bytes+cie_end,4,false,at-cie_end-4);
        section.bytes=bytes;section.size=at;section.address_size=4;
        CHECK(xx_qcfi_open(&section,8,&index)==XX_QCFI_OK);
        CHECK(xx_qcfi_row_at(&index,0,0x1000,&budget,&row)==(mode<3?XX_QCFI_OK:XX_QCFI_BAD));
        if (mode<3) CHECK(row.has_cfa && row.cfa_register==(mode==0?29u:0u) && row.cfa_offset==(mode==0?0:16));
        xx_qcfi_close(&index);
    }
    printf("MIPS_PARTIAL_CFA: CIE_register_offset_offset_sf=3 accepted FDE_without_rule=3 rejected\n");
    return 0;
}

static int variables(xxsym_module *module, xxsym_machine machine)
{
    xxsym_func_info function;
    xxsym_function_view *view=NULL;
    xxsym_line_info call, slot, returned;
    xxsym_name_hint hint={0};
    xxsym_name_scheme scheme;
    char *demangled=NULL;
    xxsym_eval_context eval={0};
    xxsym_module_info module_info;
    mips_state values={0};
    size_t i;
    unsigned seen=0;
    CHECK(xxsym_module_get_func_at(module,0x1014,&function)==XXSYM_OK);
    CHECK(xxsym_module_get_info(module,&module_info)==XXSYM_OK);
    CHECK(function.calling_convention==expected_cc(&module_info) && function.variable_count==13);
    values.big=module_info.big_endian;
    for (i=0;i<383;++i) values.regs[i]=(machine==XXSYM_MACHINE_MIPS64?UINT64_C(0x1234567800000000):0) | (0x1000+i);
    eval.struct_size=sizeof(eval);
    eval.pc_rva=0x1014;
    eval.read_register=read_reg;
    eval.user=&values;
    CHECK(xxsym_function_view_open(module,0x1014,0,&view)==XXSYM_OK);
    for (i=0;i<function.variable_count;++i) {
        const xxsym_variable *v=&function.variables[i];
        const xxsym_location *loc;
        xxsym_eval_result evaluated={0};
        xxsym_reg_desc descriptor;
        uint32_t number;
        CHECK(v->locations.count==1);
        loc=&v->locations.items[0].location;
        CHECK(loc->kind==XXSYM_LOC_DWARF_EXPR);
        CHECK(xxsym_eval_location(module,&v->locations,&eval,&evaluated)==XXSYM_OK);
        CHECK(evaluated.kind==XXSYM_EVAL_REGISTER);
        descriptor=evaluated.reg;
        CHECK(descriptor.bit_width==(machine==XXSYM_MACHINE_MIPS32?32:64));
        CHECK(get(evaluated.bytes,evaluated.byte_count,values.big)==values.regs[descriptor.reg]);
        CHECK(xxsym_reg_to_dwarf(machine,descriptor,&number)==XXSYM_OK);
        xxsym_free(evaluated.bytes);
        if (v->name && !strncmp(v->name,"arg",3)) {
            uint32_t index;
            unsigned arg=(unsigned)(v->name[3]-'0');
            CHECK(arg<8 && number==4+arg);
            CHECK(xxsym_adapter_source_register(machine,descriptor,&index)==XXSYM_OK && index==4+arg);
            seen |= 1u<<arg;
        } else if (v->name && !strcmp(v->name,"ret0")) CHECK(number==2);
        else if (v->name && !strcmp(v->name,"ret1")) CHECK(number==3);
        else if (v->name && !strcmp(v->name,"fp")) CHECK(number==56);
        else if (v->name && !strcmp(v->name,"hi")) CHECK(number==64);
        else if (v->name && !strcmp(v->name,"lo")) CHECK(number==65);
        else CHECK(false);
    }
    CHECK(seen==255);
    CHECK(xxsym_function_view_close(view)==XXSYM_OK);
    CHECK(xxsym_module_addr_to_line(module,0x1020-8,&call)==XXSYM_OK && call.line==26);
    CHECK(xxsym_module_addr_to_line(module,0x1020-4,&slot)==XXSYM_OK && slot.line==27);
    CHECK(xxsym_module_addr_to_line(module,0x1020,&returned)==XXSYM_OK && returned.line==28);
    hint.machine=machine;
    CHECK(xxsym_demangle_name_ex("_Z9mips_leafi",&hint,&demangled,&scheme)==XXSYM_OK);
    CHECK(scheme==XXSYM_NAME_ITANIUM && strstr(demangled,"mips_leaf"));
    xxsym_free(demangled);
    return 0;
}

static int traces(xxsym_module *module, const char *path, xxsym_machine machine, bool big, bool fr1, size_t *states)
{
    FILE *file=fopen(path,"r");
    char line[8192];
    xxsym_module_info module_info;
    CHECK(file);
    CHECK(xxsym_module_get_info(module,&module_info)==XXSYM_OK);
    while (fgets(line,sizeof(line),file)) {
        char *token;
        uint64_t pc,return_pc=0;
        uint64_t cfa=machine==XXSYM_MACHINE_MIPS64 && module_info.address_size==4?UINT64_C(0x80008000):0x8000;
        uint64_t caller=machine==XXSYM_MACHINE_MIPS64 && module_info.address_size==4?UINT64_C(0x80005000):0x5000;
        uint64_t upper=machine==XXSYM_MACHINE_MIPS64 && module_info.address_size==4?UINT64_C(0xffffffff00000000):0;
        uint32_t cfa_number;
        int64_t cfa_offset;
        xxsym_unwind_info info;
        xxsym_unwind_result result;
        xxsym_unwind_context context={0};
        mips_state in={0}, out={0};
        uint64_t expected[383];
        bool explicit_rule[383]={0};
        xxsym_reg_desc cfa_reg;
        size_t i, mode, rule_count=0;
        int64_t offsets[383]={0};
        bool same[383]={0};
        unsigned bits=machine==XXSYM_MACHINE_MIPS32?32:64;
        token=strtok(line," \t\r\n"); CHECK(token); pc=strtoull(token,NULL,16);
        token=strtok(NULL," \t\r\n"); CHECK(token); cfa_number=(uint32_t)strtoul(token,NULL,10);
        token=strtok(NULL," \t\r\n"); CHECK(token); cfa_offset=strtoll(token,NULL,10);
        CHECK(xxsym_reg_from_dwarf(machine,cfa_number,&cfa_reg)==XXSYM_OK);
        in.big=out.big=big;
        for (i=0;i<383;++i) in.regs[i]=expected[i]=
            (machine==XXSYM_MACHINE_MIPS64?UINT64_C(0x1234567800000000):0) | (0x4000+i*16);
        in.regs[XXSYM_REG_MIPS_R29]=(cfa-(uint64_t)cfa_offset)|upper;
        in.regs[cfa_reg.reg]=(cfa-(uint64_t)cfa_offset)|upper;
        in.memory_base=cfa-256;
        in.regs[XXSYM_REG_MIPS_R31]=caller|upper;
        memcpy(expected,in.regs,sizeof(expected));
        while ((token=strtok(NULL," \t\r\n"))!=NULL) {
            char *colon=strchr(token,':');
            if (!strncmp(token,"ret:",4)) { return_pc=strtoull(token+4,NULL,16); continue; }
            uint32_t number;
            int64_t offset;
            xxsym_reg_desc d;
            CHECK(colon); *colon=0;
            number=(uint32_t)strtoul(token,NULL,10);
            CHECK(xxsym_reg_from_dwarf(machine,number,&d)==XXSYM_OK);
            explicit_rule[d.reg]=true;
            ++rule_count;
            if (colon[1]=='s') { same[d.reg]=true; continue; }
            offset=strtoll(colon+1,NULL,10);
            offsets[d.reg]=offset;
            CHECK(offset>=-256 && offset<=248);
            expected[d.reg]=d.reg==XXSYM_REG_MIPS_R31?(caller|upper):
                (machine==XXSYM_MACHINE_MIPS64?UINT64_C(0x8765432100000000):0) | (0x7000+number*16);
            if (d.reg==XXSYM_REG_MIPS_R31) in.regs[d.reg]=0xdead;
            put(in.memory+256+(ptrdiff_t)offset,bits/8,big,expected[d.reg]);
        }
        /* Some compiler FPR rules describe overlapping slots. Derive each
         * expected value from the final independent memory image. */
        for (i=0;i<383;++i) if (explicit_rule[i] && !same[i])
            expected[i]=get(in.memory+256+(ptrdiff_t)offsets[i],bits/8,big);
        expected[XXSYM_REG_MIPS_R31]=caller;
        {
            xxsym_status status=xxsym_module_get_unwind_info(module,pc,&info);
            if (status!=XXSYM_OK) fprintf(stderr,"MIPS CFI pc=%llx status=%u\n",(unsigned long long)pc,(unsigned)status);
            CHECK(status==XXSYM_OK);
        }
        CHECK(info.kind==XXSYM_UNWIND_DWARF_CFI && info.machine==machine);
        CHECK(info.cfa_register.reg==cfa_reg.reg && info.cfa_register.bit_width==bits && info.cfa_offset==cfa_offset);
        CHECK(info.return_register.reg==XXSYM_REG_MIPS_R31 && info.return_register.bit_width==bits);
        CHECK(info.rule_count==rule_count);
        for (i=0;i<info.rule_count;++i) {
            const xxsym_unwind_rule *r=&info.rules[i];
            CHECK((unsigned)r->target.reg<383 && explicit_rule[r->target.reg]);
            if (r->kind==XXSYM_RULE_CFA_OFFSET) {
                CHECK(!same[r->target.reg] && r->offset==offsets[r->target.reg]);
                CHECK(expected[r->target.reg]==(r->target.reg==XXSYM_REG_MIPS_R31?caller:get(in.memory+256+(ptrdiff_t)r->offset,bits/8,big)));
            } else CHECK(r->kind==XXSYM_RULE_SAME && same[r->target.reg]);
        }
        context.struct_size=sizeof(context);
        context.input.machine=context.output.machine=machine;
        context.input.read=read_reg; context.input.user=&in;
        context.output.write=write_reg; context.output.user=&out;
        context.read_memory=read_mem; context.memory_user=&in;
        /* The oracle supplies real return addresses separately. Generic
         * byte containment also tests each instruction row. */
        for (mode=0;mode<2;++mode) {
            memset(out.written,0,sizeof(out.written));
            context.pc=mode?(return_pc?return_pc:pc+2):pc;
            context.pc_is_return_address=mode!=0;
            {
                xxsym_status status=xxsym_unwind_step(module,&context,&result);
                if (status!=XXSYM_OK) fprintf(stderr,"MIPS step lookup=%llx input=%llx return=%zu status=%u\n",
                    (unsigned long long)pc,(unsigned long long)context.pc,mode,(unsigned)status);
                CHECK(status==XXSYM_OK);
            }
            CHECK(result.cfa==cfa && result.caller_sp==cfa && result.caller_pc==caller);
            CHECK(out.written[XXSYM_REG_MIPS_R29] && out.regs[XXSYM_REG_MIPS_R29]==cfa);
            CHECK(out.written[XXSYM_REG_MIPS_PC] && out.regs[XXSYM_REG_MIPS_PC]==caller);
            CHECK(out.written[XXSYM_REG_MIPS_R31] && out.regs[XXSYM_REG_MIPS_R31]==caller);
            for (i=0;i<383;++i) if (explicit_rule[i]) CHECK(out.written[i] && out.regs[i]==expected[i]);
            for (i=16;i<=23;++i) CHECK(out.written[XXSYM_REG_MIPS_R0+i] && out.regs[XXSYM_REG_MIPS_R0+i]==expected[XXSYM_REG_MIPS_R0+i]);
            CHECK(out.written[XXSYM_REG_MIPS_R30] && out.regs[XXSYM_REG_MIPS_R30]==expected[XXSYM_REG_MIPS_R30]);
            if (machine==XXSYM_MACHINE_MIPS64) CHECK(out.written[XXSYM_REG_MIPS_R28] && out.regs[XXSYM_REG_MIPS_R28]==expected[XXSYM_REG_MIPS_R28]);
            else if (!explicit_rule[XXSYM_REG_MIPS_R28]) CHECK(!out.written[XXSYM_REG_MIPS_R28]);
            /* o32 FR=1 (MIPS32r6 objects carry .MIPS.abiflags FP64) preserves
             * only the even 64-bit f20-f30. */
            for (i=machine==XXSYM_MACHINE_MIPS64 && module_info.address_size==8?24u:20u;i<32;
                 i+=(machine==XXSYM_MACHINE_MIPS64 && module_info.address_size==4) || fr1?2u:1u)
                CHECK(out.written[XXSYM_REG_MIPS_F0+i] && out.regs[XXSYM_REG_MIPS_F0+i]==expected[XXSYM_REG_MIPS_F0+i]);
            if (fr1) for (i=21;i<32;i+=2) CHECK(explicit_rule[XXSYM_REG_MIPS_F0+i] || !out.written[XXSYM_REG_MIPS_F0+i]);
            ++*states;
        }
    }
    CHECK(!ferror(file));
    fclose(file);
    return 0;
}

static int compiled_variables(xxsym_module *module, xxsym_machine machine, const char *trace_path, const char *calls_path)
{
    FILE *file=fopen(trace_path,"r");
    char text[8192];
    xxsym_symbol_id seen[8];
    size_t functions=0,registers=0,floating=0,i,j;
    mips_state values={0};
    xxsym_module_info info;
    xxsym_eval_context context={0};
    CHECK(file && xxsym_module_get_info(module,&info)==XXSYM_OK);
    values.big=info.big_endian;
    for (i=0;i<383;++i) values.regs[i]=(machine==XXSYM_MACHINE_MIPS64?UINT64_C(0x1234567800000000):0)|(0x1000+i);
    values.regs[XXSYM_REG_MIPS_R0]=0;
    context.struct_size=sizeof(context);context.read_register=read_reg;context.user=&values;
    while (fgets(text,sizeof(text),file)) {
        uint64_t pc=strtoull(text,NULL,16);
        xxsym_func_info function;
        CHECK(xxsym_module_get_func_at(module,pc,&function)==XXSYM_OK);
        for (i=0;i<functions && seen[i]!=function.symbol.id;++i) {}
        if (i<functions) continue;
        CHECK(functions<8 && function.calling_convention==expected_cc(&info));
        seen[functions++]=function.symbol.id;
        for (i=0;i<function.variable_count;++i) {
            const xxsym_variable *v=&function.variables[i];
            for (j=0;j<v->locations.count;++j) {
                const xxsym_loc_range *range=&v->locations.items[j];
                const xxsym_location *loc=&range->location;
                uint32_t number,index;
                xxsym_eval_result result={0};
                xxsym_reg_desc expected;
                if (loc->kind!=XXSYM_LOC_DWARF_EXPR || !loc->byte_count) continue;
                if (loc->byte_count==1 && loc->bytes[0]>=0x50 && loc->bytes[0]<=0x6f) number=loc->bytes[0]-0x50u;
                else if (loc->byte_count==2 && loc->bytes[0]==0x90 && loc->bytes[1]<66) number=loc->bytes[1];
                else continue;
                context.pc_rva=range->has_range?range->range.start_rva:function.entry_rva;
                CHECK(xxsym_eval_location(module,&v->locations,&context,&result)==XXSYM_OK);
                CHECK(result.kind==XXSYM_EVAL_REGISTER);
                CHECK(xxsym_reg_from_dwarf(machine,number,&expected)==XXSYM_OK);
                CHECK(result.reg.reg==expected.reg && result.reg.bit_width==expected.bit_width);
                CHECK(get(result.bytes,result.byte_count,values.big)==values.regs[expected.reg]);
                if (number<32) CHECK(xxsym_adapter_source_register(machine,result.reg,&index)==XXSYM_OK && index==number);
                ++registers;
                if (number>=32 && number<64) ++floating;
                xxsym_free(result.bytes);
            }
        }
    }
    fclose(file);
    CHECK(functions==2 && registers>0 && floating>0);
    file=fopen(calls_path,"r");CHECK(file);
    i=0;
    while (fgets(text,sizeof(text),file)) {
        char *token=strtok(text," \t\r\n");
        uint64_t call,ra;
        uint32_t line;
        xxsym_line_info at_call,at_return;
        CHECK(token);call=strtoull(token,NULL,16);
        token=strtok(NULL," \t\r\n");CHECK(token);ra=strtoull(token,NULL,16);
        token=strtok(NULL," \t\r\n");CHECK(token);line=(uint32_t)strtoul(token,NULL,10);
        CHECK(ra==call+8);
        CHECK(xxsym_module_addr_to_line(module,call,&at_call)==XXSYM_OK && at_call.line==line);
        CHECK(xxsym_module_addr_to_line(module,ra-8,&at_return)==XXSYM_OK && at_return.line==line);
        CHECK(at_return.file && strstr(at_return.file,"mips_fixture.c"));
        ++i;
    }
    fclose(file);CHECK(i>0);
    printf("MIPS_COMPILED_VARIABLES: functions=%zu registers=%zu FP=%zu call_lines=%zu\n",functions,registers,floating,i);
    return 0;
}

int main(int argc, char **argv)
{
    xxsym_module *module=NULL;
    xxsym_module_options options;
    xxsym_module_info info;
    xxsym_machine machine;
    unsigned size, big, source;
    size_t states=0;
    CHECK(argc==6 || (argc==8 && !strcmp(argv[6],"compiled")) || (argc==7 && !strcmp(argv[6],"unwind")));
    CHECK(partial_cfa()==0);
    machine=(xxsym_machine)strtoul(argv[3],NULL,10);
    size=(unsigned)strtoul(argv[4],NULL,10);
    big=(unsigned)strtoul(argv[5],NULL,10);
    for (source=2;source<=5;++source) {
        xxsym_status status;
        if (source==4 || (argc==7 && source==2)) continue;
        CHECK(xxsym_module_default_options(&options)==XXSYM_OK);
        options.source_mask=XXSYM_SOURCE_BIT(source);
        options.enable_symtab_fallback=source==XXSYM_SOURCE_SYMTAB;
        status=xxsym_module_open_file(argv[1],&options,&module);
        if (status!=XXSYM_OK) fprintf(stderr,"MIPS open source=%u file=%s status=%u\n",source,argv[1],(unsigned)status);
        CHECK(status==XXSYM_OK);
        CHECK(xxsym_module_get_info(module,&info)==XXSYM_OK);
        CHECK(info.machine==machine && info.address_size==size && info.big_endian==(big!=0));
        if (source==2) {
            if (argc==8) CHECK(compiled_variables(module,machine,argv[2],argv[7])==0);
            else CHECK(variables(module,machine)==0);
        }
        /* The unwind-only fixtures are Release 6 objects; MIPS32r6 is FR=1. */
        if (source==5) CHECK(traces(module,argv[2],machine,big!=0,argc==7 && machine==XXSYM_MACHINE_MIPS32,&states)==0);
        CHECK(xxsym_module_release(module)==XXSYM_OK);
    }
    printf("MIPS_%s_OK: machine=%u address_size=%u big_endian=%u states=%zu\n",argc==8?"COMPILED":"MODEL",(unsigned)machine,size,big,states);
    return 0;
}
