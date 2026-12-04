/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "xxsymbols/xxsym_adapters.h"
#include "addresses.h"
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "FAIL %d: %s\n", __LINE__, #x); return 1; } } while (0)
typedef struct trace {
    uint64_t sp, fp, lr, stack[2], pc;
    size_t writes, calls;
    uint64_t signed_pc, modifier, caller;
    uint32_t key;
    xxsym_status error;
} trace;

static xxsym_status read_reg(void *user, xxsym_reg_desc reg, void *bytes, size_t size)
{
    trace *s = (trace *)user;
    uint64_t value;
    if (reg.reg == XXSYM_REG_ARM64_SP) value = s->sp;
    else if (reg.reg == XXSYM_REG_ARM64_X29) value = s->fp;
    else if (reg.reg == XXSYM_REG_ARM64_X30) value = s->lr;
    else return XXSYM_E_UNAVAILABLE;
    if (size != 8 || reg.bit_offset) return XXSYM_E_INVALID_ARGUMENT;
    memcpy(bytes, &value, size);
    return XXSYM_OK;
}
static xxsym_status write_reg(void *user, xxsym_reg_desc reg, const void *bytes, size_t size)
{
    trace *s = (trace *)user;
    uint64_t value = 0;
    if (size > sizeof(value)) return XXSYM_E_INVALID_ARGUMENT;
    memcpy(&value, bytes, size);
    if (reg.reg == XXSYM_REG_ARM64_SP) s->sp = value;
    if (reg.reg == XXSYM_REG_ARM64_X29) s->fp = value;
    if (reg.reg == XXSYM_REG_ARM64_X30) s->lr = value;
    if (reg.reg == XXSYM_REG_ARM64_PC) s->pc = value;
    ++s->writes;
    return XXSYM_OK;
}
static xxsym_status read_memory(void *user, uint64_t address, void *bytes, size_t size)
{
    trace *s = (trace *)user;
    if (address < 0x8000 || address - 0x8000 > sizeof(s->stack) || size > sizeof(s->stack) - (size_t)(address - 0x8000))
        return XXSYM_E_UNAVAILABLE;
    memcpy(bytes, (const uint8_t *)s->stack + (size_t)(address - 0x8000), size);
    return XXSYM_OK;
}
static xxsym_status authenticate(void *user, xxsym_machine machine, uint64_t pc, uint64_t modifier,
                                 uint32_t flags, uint64_t *caller)
{
    trace *s = (trace *)user;
    ++s->calls;
    if (machine != XXSYM_MACHINE_ARM64 || pc != s->signed_pc || modifier != s->modifier || flags != s->key)
        return XXSYM_E_BAD_FORMAT;
    if (s->error != XXSYM_OK) return s->error;
    *caller = s->caller;
    return XXSYM_OK;
}
static void context(xxsym_unwind_context_ex *c, trace *in, trace *out, uint64_t pc)
{
    memset(c, 0, sizeof(*c));
    c->struct_size = sizeof(*c);
    c->context.struct_size = sizeof(c->context);
    c->context.pc = pc;
    c->context.input.machine = XXSYM_MACHINE_ARM64;
    c->context.input.read = read_reg;
    c->context.input.user = in;
    c->context.output.machine = XXSYM_MACHINE_ARM64;
    c->context.output.write = write_reg;
    c->context.output.user = out;
    c->context.read_memory = read_memory;
    c->context.memory_user = in;
    c->authenticate_return_address = authenticate;
    c->authenticate_user = in;
}
static int open_fixture(const char *dir, const char *name, xxsym_module **module)
{
    char path[2048];
    xxsym_module_options options;
    CHECK(snprintf(path, sizeof(path), "%s/%s", dir, name) > 0);
    CHECK(xxsym_module_default_options(&options) == XXSYM_OK);
    options.source_mask = XXSYM_SOURCE_BIT(XXSYM_SOURCE_UNWIND);
    CHECK(xxsym_module_open_file(path, &options, module) == XXSYM_OK);
    return 0;
}
static void state(trace *in, unsigned offset, bool pe)
{
    bool saved = offset >= 8 && offset <= (pe ? 16u : 20u);
    bool signed_ra = offset >= 4 && offset <= (pe ? 20u : 24u);
    memset(in, 0, sizeof(*in));
    in->caller = 0x2220;
    in->signed_pc = UINT64_C(0xab4d000000000000) | in->caller;
    in->modifier = 0x8010;
    in->sp = saved ? 0x8000 : 0x8010;
    in->fp = saved && offset >= 12 ? 0x8000 : 0x8010;
    in->lr = signed_ra ? in->signed_pc : in->caller;
    if (!pe && offset >= 16 && offset <= 20) in->lr = 0xdead;
    in->stack[0] = 0x8010;
    in->stack[1] = in->signed_pc;
}
static int pac_trace(const char *dir, const char *name, uint64_t entry, uint64_t return_rva, uint32_t key, bool pe,
                     size_t *states, size_t *callbacks, size_t *stripped)
{
    xxsym_module *module = NULL;
    xxsym_space *space = NULL;
    xxsym_adapter *adapter = NULL;
    unsigned offset, mode;
    CHECK(open_fixture(dir, name, &module) == 0);
    {
        xxsym_unwind_info_ex info = {0}; info.struct_size = sizeof(info);
        CHECK(xxsym_module_get_unwind_info_ex(module,entry,&info) == XXSYM_OK);
        CHECK(!info.info.has_personality && !info.info.has_lsda && !info.personality_indirect && !info.lsda_indirect);
    }
    CHECK(xxsym_space_create(&space) == XXSYM_OK);
    CHECK(xxsym_space_add_module(space, module, 0x500000, 0x10000, "pac", NULL) == XXSYM_OK);
    CHECK(xxsym_adapter_create(8, 4096, &adapter) == XXSYM_OK);
    CHECK(xxsym_adapter_map(adapter, module, 0x500000, 0x10000, "pac-adapter", NULL) == XXSYM_OK);
    for (offset = 0; offset <= (pe ? 24u : 28u); offset += 4)
    {
        for (mode = 0; mode < 4; ++mode)
        {
            trace in, out = {0};
            xxsym_unwind_context_ex c;
            xxsym_unwind_result_ex result = {0};
            bool signed_ra = offset >= 4 && offset <= (pe ? 20u : 24u);
            state(&in, offset, pe); in.key = key;
            in.caller = return_rva + (mode >= 2 ? 0x500000u : 0u);
            in.signed_pc = UINT64_C(0xab4d000000000000) | in.caller;
            in.stack[1] = in.signed_pc;
            in.lr = signed_ra ? in.signed_pc : in.caller;
            if (!pe && offset >= 16 && offset <= 20) in.lr = entry + 16 + (mode >= 2 ? 0x500000u : 0u);
            context(&c, &in, &out, entry + offset);
            result.struct_size = sizeof(result);
            if (mode == 1) c.authenticate_return_address = NULL;
            if (mode >= 2) c.context.pc += 0x500000;
            CHECK((mode == 3 ? xxsym_adapter_unwind_step_ex(adapter, &c, &result) :
                   mode == 2 ? xxsym_space_unwind_step_ex(space, &c, &result) :
                   xxsym_unwind_step_ex(module, &c, &result)) == XXSYM_OK);
            CHECK(result.struct_size == sizeof(result));
            CHECK(result.result.caller_pc == in.caller && result.result.caller_sp == 0x8010);
            CHECK(out.pc == in.caller && out.sp == 0x8010 && out.fp == 0x8010 && out.lr == in.caller);
            CHECK(result.flags == (signed_ra ? (mode == 1 ? XXSYM_UNWIND_RA_STRIPPED : XXSYM_UNWIND_RA_AUTHENTICATED) : 0u));
            CHECK(in.calls == (signed_ra && mode != 1 ? 1u : 0u));
            *callbacks += in.calls; *stripped += result.flags == XXSYM_UNWIND_RA_STRIPPED; ++*states;
        }
    }
    {
        trace in, out = {0};
        xxsym_unwind_context_ex c;
        xxsym_unwind_result_ex result = {0};
        static const xxsym_status errors[] = {XXSYM_E_IO, XXSYM_E_UNAVAILABLE, XXSYM_E_CANCELLED};
        size_t i;
        state(&in, 12, pe); in.key = key;
        context(&c, &in, &out, entry + 12);
        for (i = 0; i < sizeof(errors)/sizeof(errors[0]); ++i)
        {
            result.struct_size = sizeof(result); in.error = errors[i];
            CHECK(xxsym_unwind_step_ex(module, &c, &result) == errors[i]);
            CHECK(out.writes == 0 && result.flags == 0);
        }
    }
    CHECK(xxsym_adapter_destroy(adapter) == XXSYM_OK);
    CHECK(xxsym_space_release(space) == XXSYM_OK);
    CHECK(xxsym_module_release(module) == XXSYM_OK);
    return 0;
}
static int strip_widths(const char *dir)
{
    xxsym_module *module = NULL;
    const uint32_t bits[] = {0, 1, 48, 52, 56, 48, 48};
    const uint64_t values[] = {UINT64_C(0xabc0800000002220), UINT64_C(0xffffffffffffffff),
        UINT64_C(0xabc0800000002220), UINT64_C(0xabf8000000002220), UINT64_C(0xab80000000002220),
        UINT64_C(0xab40800000002220), UINT64_C(0xabc0000000002220)};
    const uint64_t expected[] = {UINT64_C(0xffff800000002220), UINT64_MAX, UINT64_C(0xffff800000002220),
        UINT64_C(0xfff8000000002220), UINT64_C(0xff80000000002220),
        UINT64_C(0x0000800000002220), UINT64_C(0xffff000000002220)};
    size_t i;
    CHECK(open_fixture(dir, "pac-a.elf", &module) == 0);
    for (i = 0; i < sizeof(bits)/sizeof(bits[0]); ++i)
    {
        trace in, out = {0};
        xxsym_unwind_context_ex c;
        xxsym_unwind_result_ex result = {0};
        state(&in, 12, false); in.stack[1] = values[i];
        context(&c, &in, &out, PAC_A + 12);
        c.authenticate_return_address = NULL; c.pac_va_bits = bits[i];
        result.struct_size = sizeof(result);
        CHECK(xxsym_unwind_step_ex(module, &c, &result) == XXSYM_OK);
        CHECK(result.result.caller_pc == expected[i] && out.lr == expected[i]);
        CHECK(result.flags == XXSYM_UNWIND_RA_STRIPPED);
    }
    CHECK(xxsym_module_release(module) == XXSYM_OK);
    puts("PAC_STRIP: 7 cases (default/1/48/52/56); TBI removal and independent bit-55 selector passed");
    return 0;
}
static int indirect_info(const char *dir, size_t *queries)
{
    unsigned p, l;
    for (p = 0; p < 2; ++p) for (l = 0; l < 2; ++l)
    {
        char name[64];
        xxsym_module *module = NULL;
        xxsym_unwind_info_ex info = {0};
        xxsym_unwind_info old;
        xxsym_space *space = NULL;
        CHECK(snprintf(name, sizeof(name), "indirect-%u%u.elf", p, l) > 0);
        CHECK(open_fixture(dir, name, &module) == 0);
        info.struct_size = sizeof(info);
        CHECK(xxsym_module_get_unwind_info_ex(module, 0x1000, &info) == XXSYM_OK);
        CHECK(info.info.has_personality && info.info.has_lsda);
        CHECK(info.personality_indirect == (p != 0) && info.lsda_indirect == (l != 0));
        CHECK(info.info.personality_rva == 0x3000 && info.info.lsda_rva == 0x3010);
        CHECK(xxsym_module_get_unwind_info(module, 0x1000, &old) == XXSYM_OK);
        CHECK(old.personality_rva == info.info.personality_rva && old.lsda_rva == info.info.lsda_rva);
        CHECK(xxsym_space_create(&space) == XXSYM_OK);
        CHECK(xxsym_space_add_module(space, module, 0x500000, 0x10000, "indirect", NULL) == XXSYM_OK);
        CHECK(xxsym_space_get_unwind_info_ex(space, 0x501000, &info) == XXSYM_OK);
        CHECK(info.personality_indirect == (p != 0) && info.lsda_indirect == (l != 0));
        CHECK(xxsym_space_release(space) == XXSYM_OK);
        CHECK(xxsym_module_release(module) == XXSYM_OK); *queries += 2;
    }
    {
        const char *names[] = {"exceptions.so", "exceptions-win.dll", "pac-pe.exe"};
        const uint64_t addresses[] = {EXCEPTION_ELF, EXCEPTION_PE, PAC_PE};
        unsigned i;
        for (i = 0; i < 3; ++i)
        {
            xxsym_module *module = NULL;
            xxsym_unwind_info_ex info = {0};
            CHECK(open_fixture(dir, names[i], &module) == 0); info.struct_size = sizeof(info);
            CHECK(xxsym_module_get_unwind_info_ex(module, addresses[i], &info) == XXSYM_OK);
            CHECK(info.personality_indirect == (i == 0) && !info.lsda_indirect);
            if (i == 0) CHECK(info.info.has_personality && info.info.has_lsda && info.info.personality_rva == EXCEPTION_SLOT);
            if (i == 1) CHECK(info.info.kind == XXSYM_UNWIND_PE_X64 && info.info.has_handler);
            if (i == 2) CHECK(info.info.kind == XXSYM_UNWIND_PE_ARM64);
            CHECK(xxsym_module_release(module) == XXSYM_OK); ++*queries;
        }
    }
    return 0;
}
static int sizes(const char *dir, size_t *checks)
{
    xxsym_module *module = NULL;
    size_t cap, i;
    trace in, output = {0};
    xxsym_unwind_context_ex c;
    union { xxsym_unwind_result_ex result; uint8_t bytes[sizeof(xxsym_unwind_result_ex)+16]; } r;
    union { xxsym_unwind_info_ex info; uint8_t bytes[sizeof(xxsym_unwind_info_ex)+16]; } u;
    CHECK(open_fixture(dir, "pac-a.elf", &module) == 0);
    state(&in, 12, false); context(&c, &in, &output, PAC_A+12);
    c.authenticate_return_address = NULL;
    for (cap = 0; cap <= sizeof(r.bytes); ++cap)
    {
        memset(&r, 0xa5, sizeof(r)); r.result.struct_size = (uint32_t)cap;
        CHECK(xxsym_unwind_step_ex(module, &c, &r.result) ==
              (cap < XXSYM_UNWIND_RESULT_EX_SIZE_V3 ? XXSYM_E_INVALID_ARGUMENT : XXSYM_OK));
        for (i = cap < XXSYM_UNWIND_RESULT_EX_SIZE_V3 ? sizeof(uint32_t) :
             cap; i < sizeof(r.bytes); ++i) CHECK(r.bytes[i] == 0xa5);
        if (cap >= XXSYM_UNWIND_RESULT_EX_SIZE_V3)
            for (i = sizeof(r.result); i < cap; ++i) CHECK(r.bytes[i] == 0);
        CHECK(r.result.struct_size == (cap < XXSYM_UNWIND_RESULT_EX_SIZE_V3 ? cap :
              (cap < sizeof(r.result) ? cap : sizeof(r.result)))); ++*checks;
    }
    for (cap = 0; cap <= sizeof(u.bytes); ++cap)
    {
        memset(&u, 0xa5, sizeof(u)); u.info.struct_size = (uint32_t)cap;
        CHECK(xxsym_module_get_unwind_info_ex(module, PAC_A, &u.info) ==
              (cap < XXSYM_UNWIND_INFO_EX_SIZE_V3 ? XXSYM_E_INVALID_ARGUMENT : XXSYM_OK));
        for (i = cap < XXSYM_UNWIND_INFO_EX_SIZE_V3 ? sizeof(uint32_t) :
             cap; i < sizeof(u.bytes); ++i) CHECK(u.bytes[i] == 0xa5);
        if (cap >= XXSYM_UNWIND_INFO_EX_SIZE_V3)
            for (i = sizeof(u.info); i < cap; ++i) CHECK(u.bytes[i] == 0);
        CHECK(u.info.struct_size == (cap < XXSYM_UNWIND_INFO_EX_SIZE_V3 ? cap :
              (cap < sizeof(u.info) ? cap : sizeof(u.info)))); ++*checks;
    }
    for (cap = 0; cap <= sizeof(c)+8; ++cap)
    {
        xxsym_status status;
        c.struct_size = (uint32_t)cap; r.result.struct_size = sizeof(r.result);
        status = xxsym_unwind_step_ex(module, &c, &r.result);
        CHECK(status == (cap < XXSYM_UNWIND_CONTEXT_EX_SIZE_V3 ?
                         XXSYM_E_INVALID_ARGUMENT : XXSYM_OK)); ++*checks;
    }
    c.struct_size = sizeof(c); c.pac_va_bits = 57; output.writes = 0;
    CHECK(xxsym_unwind_step_ex(module, &c, &r.result) == XXSYM_E_INVALID_ARGUMENT && output.writes == 0);
    c.pac_va_bits = 0; c.struct_size = XXSYM_UNWIND_CONTEXT_EX_SIZE_V3;
    c.authenticate_return_address = NULL; c.authenticate_user = NULL;
    CHECK(xxsym_unwind_step_ex(module, &c, &r.result) == XXSYM_OK && r.result.flags == XXSYM_UNWIND_RA_STRIPPED);
    CHECK(xxsym_unwind_step(module, &c.context, &r.result.result) == XXSYM_E_UNSUPPORTED);
    CHECK(xxsym_module_get_unwind_info_ex(module, PAC_A, NULL) == XXSYM_E_INVALID_ARGUMENT);
    CHECK(xxsym_unwind_step_ex(module, NULL, &r.result) == XXSYM_E_INVALID_ARGUMENT);
    CHECK(xxsym_module_release(module) == XXSYM_OK);
    return 0;
}
static int undefined_ra(const char *dir)
{
    xxsym_module *module = NULL;
    trace in, out = {0};
    xxsym_unwind_context_ex c;
    xxsym_unwind_result_ex result = {0};
    CHECK(open_fixture(dir, "undefined.elf", &module) == 0);
    state(&in, 0, false); context(&c, &in, &out, 0x1000);
    result.struct_size = sizeof(result);
    CHECK(xxsym_unwind_step_ex(module, &c, &result) == XXSYM_E_END);
    CHECK(out.writes == 0 && in.calls == 0);
    CHECK(xxsym_module_release(module) == XXSYM_OK);
    puts("UNDEFINED_RA: explicit undefined returns END without callback or writes");
    return 0;
}
static int remembered_state(const char *dir)
{
    xxsym_module *module = NULL;
    unsigned i;
    CHECK(open_fixture(dir,"remembered.elf",&module) == 0);
    for (i=0;i<4;++i)
    {
        trace in, out = {0};
        xxsym_unwind_context_ex c;
        xxsym_unwind_result_ex result = {0};
        state(&in,0,false); in.key=XXSYM_UNWIND_AUTH_KEY_B;
        in.lr = i % 2 == 0 ? in.signed_pc : in.caller;
        context(&c,&in,&out,0x1000+i*4); result.struct_size=sizeof(result);
        CHECK(xxsym_unwind_step_ex(module,&c,&result) == XXSYM_OK);
        CHECK(result.result.caller_pc == in.caller && in.calls == (i%2 == 0 ? 1u : 0u));
    }
    CHECK(xxsym_module_release(module) == XXSYM_OK);
    puts("CFI_RA_STATE: 4 negate/remember/restore rows passed with key B");
    return 0;
}
#include "packed_pac_cases.inc"
int main(int argc, char **argv)
{
    size_t states = 0, callbacks = 0, stripped = 0, queries = 0, negotiation = 0;
    if (argc == 3 && !strcmp(argv[2], "--packed-legacy")) return packed_legacy(argv[1], true);
    CHECK(argc == 2);
    CHECK(pac_trace(argv[1], "pac-a.elf", PAC_A, PAC_A_RETURN, 0, false, &states, &callbacks, &stripped) == 0);
    CHECK(pac_trace(argv[1], "pac-b.elf", PAC_B, PAC_B_RETURN, XXSYM_UNWIND_AUTH_KEY_B, false, &states, &callbacks, &stripped) == 0);
    CHECK(pac_trace(argv[1], "pac-pe.exe", PAC_PE, PAC_PE_RETURN, XXSYM_UNWIND_AUTH_KEY_B, true, &states, &callbacks, &stripped) == 0);
    CHECK(packed_pac(argv[1]) == 0);
    CHECK(strip_widths(argv[1]) == 0);
    CHECK(indirect_info(argv[1], &queries) == 0);
    CHECK(sizes(argv[1], &negotiation) == 0);
    CHECK(undefined_ra(argv[1]) == 0);
    CHECK(remembered_state(argv[1]) == 0);
    printf("PAC_TRACE: states=%zu; authenticated=%zu; stripped=%zu; mismatches=0; callback failures=9\n", states,callbacks,stripped);
    printf("INDIRECT_INFO: queries=%zu; mismatches=0; Clang DW.ref + MSVC /EHsc + ARM64 PE\n",queries);
    printf("UNWIND_NEGOTIATION: capacities=%zu; canary failures=0; legacy step passed\n",negotiation);
    return 0;
}
