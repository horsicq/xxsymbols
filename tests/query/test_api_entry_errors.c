/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
/* Inject lookup/register failures into the actual entry-value fallback. */
#define xxsym_eval_frame_base review_eval_frame_base
#define xxsym_eval_parameter_base review_eval_parameter_base
#define xxsym_eval_variable review_eval_variable
#define xxsym_eval_location review_eval_location
#define xxsym_module_get_location_ex review_get_location_ex
#define xxsym_eval_location_ex review_eval_location_ex
#define xxsym_module_get_func_at review_get_func_at
#define xxsym_query_native_state review_native_state
#define xxsym_dw_call_site_value review_call_site_value
#define XXFC_STATIC
#include <stdio.h>
#include "../../src/query/dwarf/xxsym_location.c"
static xxsym_status injected;
static bool fail_lookup;
static unsigned checks;
#define CHECK(x) do { ++checks; if (!(x)) { fprintf(stderr, "line %d: %s\n", __LINE__, #x); return 1; } } while (0)
void *review_native_state(const xxsym_module *m, xxsym_source source)
{ (void)source; return (void *)m; }
xxsym_status review_call_site_value(void *state, uint64_t pc, uint32_t reg, const char *name,
                                    xxsym_location *out, const void **context)
{
    static const uint8_t expression[] = {0x91,0}; /* DW_OP_fbreg(0) */
    (void)state; (void)pc; (void)reg; (void)name;
    memset(out,0,sizeof(*out)); out->struct_size=sizeof(*out);
    out->kind=XXSYM_LOC_DWARF_EXPR; out->bytes=expression; out->byte_count=sizeof(expression);
    *context=NULL; return XXSYM_OK;
}
xxsym_status review_get_func_at(xxsym_module *m, uint64_t pc, xxsym_func_info *out)
{
    static xxsym_loc_range base;
    (void)m; (void)pc;
    if (fail_lookup) return injected;
    memset(out,0,sizeof(*out)); memset(&base,0,sizeof(base));
    base.location.struct_size=sizeof(base.location); base.location.kind=XXSYM_LOC_REGISTER;
    base.location.reg.reg=XXSYM_REG_X86_RBP; base.location.reg.bit_width=64;
    out->frame_base.items=&base; out->frame_base.count=1;
    return XXSYM_OK;
}
static xxsym_status read_register(void *user, xxsym_reg_desc reg, void *bytes, size_t count)
{ (void)user; (void)reg; (void)bytes; (void)count; return injected; }
int main(void)
{
    static const xxsym_status errors[]={XXSYM_E_CANCELLED,XXSYM_E_LIMIT,XXSYM_E_OUT_OF_MEMORY};
    xxsym_eval_context c={0}; ev_state state={0}; xxsym_module_info info={0};
    xxsym_module *m=NULL; uint64_t value; size_t i; unsigned stage;
    info.struct_size=sizeof(info); info.image_size=0x1000;
    CHECK(xxsym_module_create(&info,&m)==XXSYM_OK);
    c.struct_size=sizeof(c); c.has_caller=true; c.caller_pc_rva=0x201;
    c.read_caller_register=read_register; c.address_size=8;
    state.c=&c; state.module=m; state.width=8; state.stack=64; state.limit=10000; state.bytes=1024;
    for (stage=0; stage<2; ++stage)
        for (i=0;i<sizeof(errors)/sizeof(errors[0]);++i)
        {
            state.ops=0; injected=errors[i]; fail_lookup=stage==0;
            CHECK(ev_call_site(&state,0,&value)==injected);
        }
    CHECK(xxsym_module_release(m)==XXSYM_OK);
    printf("ENTRY_HARD_ERRORS: %u checks, lookup=3 frame_base=3 propagated\n",checks);
    return 0;
}
