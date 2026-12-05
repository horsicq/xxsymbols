/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "xxsymbols/xxsym_regs.h"
#include "xxsymbols/xxsym_query.h"
#include "xxfclib/formats/executable/microsoft_pdb/xx_microsoft_pdb_debug.h"
#include <stdio.h>
#include <string.h>
#define CHECK(x) do { if(!(x)) { fprintf(stderr,"line %d: %s\n",__LINE__,#x); return 1; } } while(0)
_Static_assert(XXSYM_QUERY_ABI_VERSION == 3 && XXSYM_REG_ARM64_RA_SIGN_STATE == 312 && XXSYM_REG_MIPS_R0 == 313, "register ABI");
_Static_assert(XXSYM_MACHINE_MIPS32 == 5 && XXSYM_MACHINE_MIPS64 == 6, "machine ABI");
/* Round 4 MIPS appendix after MIPS_PC (382): DSP accumulators, FP condition
 * codes, MSA vectors and MSA control registers. */
_Static_assert(XXSYM_REG_MIPS_PC == 382 && XXSYM_REG_MIPS_HI1 == 383 && XXSYM_REG_MIPS_LO1 == 384 &&
               XXSYM_REG_MIPS_HI2 == 385 && XXSYM_REG_MIPS_LO2 == 386 && XXSYM_REG_MIPS_HI3 == 387 &&
               XXSYM_REG_MIPS_LO3 == 388 && XXSYM_REG_MIPS_FCC0 == 389 && XXSYM_REG_MIPS_FCC7 == 396 &&
               XXSYM_REG_MIPS_W0 == 397 && XXSYM_REG_MIPS_W31 == 428 && XXSYM_REG_MIPS_MSAIR == 429 &&
               XXSYM_REG_MIPS_MSACSR == 430 && XXSYM_REG_MIPS_MSAUNMAP == 436, "MIPS round-4 register ABI");
_Static_assert(XXSYM_CC_AAPCS64 == 10 && XXSYM_CC_MIPS_O32 == 11 && XXSYM_CC_MIPS_N32 == 12 &&
               XXSYM_CC_MIPS_N64 == 13 && XXSYM_CC_MIPS_O64 == 14 && XXSYM_CC_MIPS_EABI == 15, "MIPS CC ABI");
static int mips_round4(void)
{
    static const char *const msa[]={"MSAIR","MSACSR","MSAACCESS","MSASAVE","MSAMODIFY","MSAREQUEST","MSAMAP","MSAUNMAP"};
    unsigned m,k;
    for (m=0;m<2;++m) {
        xxsym_machine machine=m?XXSYM_MACHINE_MIPS64:XXSYM_MACHINE_MIPS32;
        unsigned width=m?64u:32u;
        xxsym_reg_desc d; uint32_t number; const char *name; size_t count,i,dwarf=0;
        for (k=0;k<6;++k) {
            xxsym_reg expected=(xxsym_reg)(XXSYM_REG_MIPS_HI1+k);
            char text[8];
            CHECK(xxsym_reg_from_dwarf(machine,176+k,&d)==XXSYM_OK && d.reg==expected && !d.bit_offset && d.bit_width==width);
            CHECK(xxsym_reg_to_dwarf(machine,d,&number)==XXSYM_OK && number==176+k);
            CHECK(xxsym_reg_to_codeview(machine,d,&number)==XXSYM_E_NOT_FOUND);
            snprintf(text,sizeof(text),"%s%u",k%2?"LO":"HI",k/2+1);
            CHECK(xxsym_reg_name(machine,d,&name)==XXSYM_OK && !strcmp(name,text));
        }
        CHECK(xxsym_reg_from_dwarf(machine,175,&d)==XXSYM_E_NOT_FOUND);
        CHECK(xxsym_reg_from_dwarf(machine,182,&d)==XXSYM_E_NOT_FOUND);
        /* MSA W registers alias the FPRs: DWARF 32-63 stay F0-F31 with the
         * unchanged machine width; W has no DWARF/CodeView number. */
        for (k=0;k<32;++k) {
            char text[8];
            CHECK(xxsym_reg_from_dwarf(machine,32+k,&d)==XXSYM_OK && d.reg==(xxsym_reg)(XXSYM_REG_MIPS_F0+k) && d.bit_width==width);
            d.reg=(xxsym_reg)(XXSYM_REG_MIPS_W0+k); d.bit_offset=0; d.bit_width=128;
            CHECK(xxsym_reg_to_dwarf(machine,d,&number)==XXSYM_E_NOT_FOUND);
            CHECK(xxsym_reg_to_codeview(machine,d,&number)==XXSYM_E_NOT_FOUND);
            snprintf(text,sizeof(text),"W%u",k);
            CHECK(xxsym_reg_name(machine,d,&name)==XXSYM_OK && !strcmp(name,text));
            d.bit_width=129; CHECK(xxsym_reg_name(machine,d,&name)==XXSYM_E_NOT_FOUND);
            d.reg=(xxsym_reg)(XXSYM_REG_MIPS_F0+k); d.bit_width=64;
            CHECK(xxsym_reg_name(machine,d,&name)==XXSYM_OK);
            d.bit_width=128; CHECK(xxsym_reg_name(machine,d,&name)==XXSYM_E_NOT_FOUND);
        }
        for (k=0;k<8;++k) {
            char text[8];
            d.reg=(xxsym_reg)(XXSYM_REG_MIPS_FCC0+k); d.bit_offset=0; d.bit_width=1;
            snprintf(text,sizeof(text),"FCC%u",k);
            CHECK(xxsym_reg_name(machine,d,&name)==XXSYM_OK && !strcmp(name,text));
            CHECK(xxsym_reg_to_dwarf(machine,d,&number)==XXSYM_E_NOT_FOUND);
            d.bit_width=2; CHECK(xxsym_reg_name(machine,d,&name)==XXSYM_E_NOT_FOUND);
            d.reg=(xxsym_reg)(XXSYM_REG_MIPS_MSAIR+k); d.bit_width=32;
            CHECK(xxsym_reg_name(machine,d,&name)==XXSYM_OK && !strcmp(name,msa[k]));
            CHECK(xxsym_reg_to_dwarf(machine,d,&number)==XXSYM_E_NOT_FOUND);
            CHECK(xxsym_reg_name(XXSYM_MACHINE_ARM64,d,&name)==XXSYM_E_NOT_FOUND);
        }
        CHECK(xxsym_reg_table_count(machine,true,&count)==XXSYM_OK && count==72);
        for (i=0;i<count;++i) {
            xxsym_reg_mapping row;
            CHECK(xxsym_reg_table_entry(machine,true,i,&row)==XXSYM_OK);
            if (row.number>=176) ++dwarf;
        }
        CHECK(dwarf==6);
    }
    printf("MIPS_ROUND4_REGISTERS: accumulators=6 fcc=8 msa_w=32 msa_control=8 dwarf_rows=72 per machine\n");
    return 0;
}
static bool same(xxsym_reg_desc a,xxsym_reg_desc b) { return a.reg==b.reg && a.bit_offset==b.bit_offset && a.bit_width==b.bit_width; }
int main(void)
{
    static const xxsym_machine machines[]={XXSYM_MACHINE_X86,XXSYM_MACHINE_X64,XXSYM_MACHINE_ARM32,XXSYM_MACHINE_ARM64,XXSYM_MACHINE_MIPS32,XXSYM_MACHINE_MIPS64};
    static const uint16_t cpus[]={3,0xd0,0xf4,0xf6,0x10,0x13};
    size_t i,j,total=0; unsigned pass; xxsym_reg_desc a,b; uint32_t number, j_number;
    xxsym_module_info module_info = {0};
    xxsym_module *module = NULL;
    xxsym_il_metadata metadata;
    module_info.struct_size = sizeof(module_info);
    CHECK(xxsym_module_create(&module_info, &module) == XXSYM_OK);
    CHECK(xxsym_module_il_get_metadata(module, &metadata) == XXSYM_E_NOT_IMPLEMENTED);
    CHECK(xxsym_module_il_line_to_ranges(module, "file.cs", 1, NULL, NULL) == XXSYM_E_INVALID_ARGUMENT);
    {
        /* ABI 3 entry points: also references every new export of the shared library. */
        xxsym_inline_frame_ex frame = {0};
        xxsym_inline_stack_ex stack = {0};
        xxsym_inline_step_out step = {0};
        xxsym_func_info function;
        xxsym_location location = {0};
        xxsym_location_ex extended = {0};
        xxsym_eval_context context = {0};
        xxsym_eval_result result;
        stack.struct_size = sizeof(stack);
        stack.frame_struct_size = sizeof(frame);
        step.struct_size = sizeof(step);
        frame.struct_size = sizeof(frame);
        location.struct_size = sizeof(location);
        extended.struct_size = sizeof(extended);
        extended.location = location;
        context.struct_size = sizeof(context);
        context.address_size = 8;
        CHECK(xxsym_module_get_inline_frames(module, 0, 0, NULL) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(xxsym_module_get_inline_frames(module, 0, 0, &stack) == XXSYM_E_NOT_IMPLEMENTED && stack.count == 0);
        CHECK(xxsym_module_inline_step_out(module, 0, 0, &step) == XXSYM_E_NOT_IMPLEMENTED);
        CHECK(xxsym_module_get_inline_by_id(module, XXSYM_MAKE_ID(XXSYM_SOURCE_DWARF, 1), &frame) == XXSYM_E_NOT_IMPLEMENTED);
        CHECK(xxsym_module_get_frame_func(module, XXSYM_MAKE_ID(XXSYM_SOURCE_PDB, 1), &function) == XXSYM_E_NOT_IMPLEMENTED);
        CHECK(xxsym_space_get_inline_frames(NULL, 0, 0, NULL, &stack) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(xxsym_space_inline_step_out(NULL, 0, 0, NULL, &step) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(xxsym_module_get_location_ex(module, &location, &extended) == XXSYM_OK && !extended.provider_context &&
              extended.struct_size == sizeof(extended));
        CHECK(xxsym_eval_location_ex(module, &extended, &context, &result) == XXSYM_E_UNAVAILABLE);
        context.struct_size = (uint32_t)offsetof(xxsym_eval_context, read_entry_register);
        CHECK(xxsym_eval_location_ex(module, &extended, &context, &result) == XXSYM_E_UNAVAILABLE);
        context.struct_size = (uint32_t)offsetof(xxsym_eval_context, context_flags);
        CHECK(xxsym_eval_location_ex(module, &extended, &context, &result) == XXSYM_E_UNAVAILABLE);
        context.struct_size = sizeof(context) - 1;
        CHECK(xxsym_eval_location_ex(module, &extended, &context, &result) == XXSYM_E_INVALID_ARGUMENT);
        extended.struct_size = (uint32_t)offsetof(xxsym_location_ex, unit_offset) - 1;
        CHECK(xxsym_module_get_location_ex(module, &location, &extended) == XXSYM_E_INVALID_ARGUMENT);
    }
    CHECK(xxsym_module_release(module) == XXSYM_OK);
    for(i=0;i<sizeof(machines)/sizeof(machines[0]);++i) {
        /* Exhaust the entire 16-bit CodeView namespace, including absent IDs.
         * This catches both missing generated entries and invented values. */
        for(number=0;number<=65535u;++number) {
            const char *oracle=xx_ms_pdb_register_to_string(cpus[i],(uint16_t)number);
            xxsym_status s=xxsym_reg_from_codeview(machines[i],number,&a);
            if(strcmp(oracle,"Unknown")==0) CHECK(s==XXSYM_E_NOT_FOUND);
            else { CHECK(s==XXSYM_OK); ++total; }
        }
        for(pass=0;pass<2;++pass) {
            size_t count;
            CHECK(xxsym_reg_table_count(machines[i],pass!=0,&count)==XXSYM_OK);
            for(j=0;j<count;++j) {
                xxsym_reg_mapping entry;
                CHECK(xxsym_reg_table_entry(machines[i],pass!=0,j,&entry)==XXSYM_OK);
                if(!pass) CHECK(strcmp(entry.name,xx_ms_pdb_register_to_string(cpus[i],(uint16_t)entry.number))==0);
                CHECK((pass?xxsym_reg_from_dwarf(machines[i],entry.number,&a):xxsym_reg_from_codeview(machines[i],entry.number,&a))==XXSYM_OK);
                CHECK(same(a,entry.descriptor));
                CHECK((pass?xxsym_reg_to_dwarf(machines[i],a,&number):xxsym_reg_to_codeview(machines[i],a,&number))==XXSYM_OK);
                CHECK((pass?xxsym_reg_from_dwarf(machines[i],number,&b):xxsym_reg_from_codeview(machines[i],number,&b))==XXSYM_OK);
                CHECK(same(a,b));
            }
        }
    }
    CHECK(xxsym_reg_from_dwarf(XXSYM_MACHINE_X64,7,&a)==XXSYM_OK);
    CHECK(xxsym_reg_to_codeview(XXSYM_MACHINE_X64,a,&number)==XXSYM_OK && number==335);
    CHECK(xxsym_reg_from_dwarf(XXSYM_MACHINE_X64,6,&a)==XXSYM_OK);
    CHECK(xxsym_reg_to_codeview(XXSYM_MACHINE_X64,a,&number)==XXSYM_OK && number==334);
    CHECK(xxsym_reg_from_dwarf(XXSYM_MACHINE_X64,1,&a)==XXSYM_OK);
    CHECK(xxsym_reg_to_codeview(XXSYM_MACHINE_X64,a,&number)==XXSYM_OK && number==331);
    CHECK(xxsym_reg_from_dwarf(XXSYM_MACHINE_X64,2,&a)==XXSYM_OK);
    CHECK(xxsym_reg_to_codeview(XXSYM_MACHINE_X64,a,&number)==XXSYM_OK && number==330);
    CHECK(xxsym_reg_from_dwarf(XXSYM_MACHINE_X64,16,&a)==XXSYM_OK);
    CHECK(xxsym_reg_to_codeview(XXSYM_MACHINE_X64,a,&number)==XXSYM_E_NOT_FOUND);
    CHECK(xxsym_reg_from_codeview(XXSYM_MACHINE_X64,5,&a)==XXSYM_OK && a.bit_offset==8 && a.bit_width==8);
    CHECK(xxsym_reg_from_codeview(XXSYM_MACHINE_X64,212,&a)==XXSYM_OK && a.bit_width==64);
    CHECK(xxsym_reg_from_codeview(XXSYM_MACHINE_X64,111,&a)==XXSYM_OK && a.bit_width==16);
    CHECK(xxsym_reg_from_dwarf(XXSYM_MACHINE_ARM64,29,&a)==XXSYM_OK);
    CHECK(xxsym_reg_to_codeview(XXSYM_MACHINE_ARM64,a,&number)==XXSYM_OK && number==79);
    CHECK(xxsym_reg_from_codeview(XXSYM_MACHINE_ARM64,10,&a)==XXSYM_OK && a.bit_width==32);
    CHECK(xxsym_reg_from_codeview(XXSYM_MACHINE_ARM64,50,&b)==XXSYM_OK && a.reg==b.reg && b.bit_width==64);
    CHECK(xxsym_reg_from_dwarf(XXSYM_MACHINE_ARM32,13,&a)==XXSYM_OK);
    CHECK(xxsym_reg_to_codeview(XXSYM_MACHINE_ARM32,a,&number)==XXSYM_OK && number==23);
    { const char *name; a.reg=XXSYM_REG_ARM64_PC; a.bit_offset=0; a.bit_width=64;
      CHECK(xxsym_reg_name(XXSYM_MACHINE_ARM64,a,&name)==XXSYM_OK && strcmp(name,"PC")==0);
      CHECK(xxsym_reg_from_dwarf(XXSYM_MACHINE_ARM64,32,&b)==XXSYM_E_NOT_FOUND);
      a.bit_offset=64; CHECK(xxsym_reg_name(XXSYM_MACHINE_ARM64,a,&name)==XXSYM_E_NOT_FOUND); }
    for (i=4;i<6;++i) {
        for (number=0;number<66;++number) {
            xxsym_reg expected = number<32 ? (xxsym_reg)(XXSYM_REG_MIPS_R0+number) :
                                 number<64 ? (xxsym_reg)(XXSYM_REG_MIPS_F0+number-32) :
                                 number==64 ? XXSYM_REG_MIPS_HI : XXSYM_REG_MIPS_LO;
            CHECK(xxsym_reg_from_dwarf(machines[i],number,&a)==XXSYM_OK && a.reg==expected && a.bit_width==(i==4?32:64));
            CHECK(xxsym_reg_to_dwarf(machines[i],a,&j_number)==XXSYM_OK && j_number==number);
        }
        CHECK(xxsym_reg_from_dwarf(machines[i],66,&a)==XXSYM_E_NOT_FOUND);
        a.reg=XXSYM_REG_MIPS_PC; a.bit_offset=0; a.bit_width=i==4?32:64;
        CHECK(xxsym_reg_to_dwarf(machines[i],a,&number)==XXSYM_E_NOT_FOUND);
        CHECK(xxsym_reg_to_codeview(machines[i],a,&number)==XXSYM_E_NOT_FOUND);
        { const char *name;
          CHECK(xxsym_reg_name(machines[i],a,&name)==XXSYM_OK && strcmp(name,"PC")==0);
          CHECK(xxsym_reg_from_dwarf(machines[i],29,&a)==XXSYM_OK);
          CHECK(xxsym_reg_name(machines[i],a,&name)==XXSYM_OK && strcmp(name,"IntSP")==0);
          CHECK(xxsym_reg_from_dwarf(machines[i],31,&a)==XXSYM_OK);
          CHECK(xxsym_reg_name(machines[i],a,&name)==XXSYM_OK && strcmp(name,"IntRA")==0);
          CHECK(xxsym_reg_from_dwarf(machines[i],64,&a)==XXSYM_OK);
          CHECK(xxsym_reg_name(machines[i],a,&name)==XXSYM_OK && strcmp(name,"IntHI")==0);
          CHECK(xxsym_reg_from_dwarf(machines[i],65,&a)==XXSYM_OK);
          CHECK(xxsym_reg_name(machines[i],a,&name)==XXSYM_OK && strcmp(name,"IntLO")==0); }
        for (j=16;j<=24;++j) CHECK(strcmp(xx_ms_pdb_register_to_string((uint16_t)j,39),"IntSP")==0);
        { static const uint16_t pe[]={0x160,0x162,0x166,0x168,0x169,0x266,0x366,0x466};
          for (j=0;j<sizeof(pe)/sizeof(pe[0]);++j)
              CHECK(strcmp(xx_ms_pdb_register_to_string(pe[j],39),"IntSP")==0); }
    }
    CHECK(mips_round4()==0);
    printf("REGISTERS_OK: %zu CodeView entries; all 393216 IDs checked against xxfclib; DWARF roundtrips passed\n",total);
    return 0;
}
