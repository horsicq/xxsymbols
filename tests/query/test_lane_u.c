/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "../../src/unwind/xxsym_unwind_internal.h"
#include "xxfclib/io/xx_io.h"
#include "xxfclib/memory/xx_memory.h"
#include "xxfclib/formats/executable/elf/xx_elf.h"
#include "xxfclib/formats/executable/dwarf/xx_dwarf.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#define CHECK(x)                                                                                                       \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(x))                                                                                                      \
        {                                                                                                              \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #x);                                               \
            return 1;                                                                                                  \
        }                                                                                                              \
    } while (0)

typedef struct ut_state
{
    uint8_t regs[313][64];
    uint8_t memory[4096];
    bool present[313];
    uint64_t base;
    size_t writes;
    size_t reads;
    bool fail_memory;
    bool fail_write;
} ut_state;

static xxsym_status ut_read(void *p, xxsym_reg_desc r, void *b, size_t n)
{
    ut_state *s = (ut_state *)p;
    if ((unsigned)r.reg >= 313 || !s->present[r.reg])
    {
        return XXSYM_E_UNAVAILABLE;
    }
    if (r.bit_offset / 8u + n > 64)
    {
        return XXSYM_E_BAD_FORMAT;
    }
    memcpy(b, s->regs[r.reg] + r.bit_offset / 8u, n);
    return XXSYM_OK;
}

static xxsym_status ut_write(void *p, xxsym_reg_desc r, const void *b, size_t n)
{
    ut_state *s = (ut_state *)p;
    if (s->fail_write)
    {
        return XXSYM_E_IO;
    }
    if ((unsigned)r.reg >= 313 || r.bit_offset / 8u + n > 64)
    {
        return XXSYM_E_BAD_FORMAT;
    }
    memcpy(s->regs[r.reg] + r.bit_offset / 8u, b, n);
    s->present[r.reg] = true;
    ++s->writes;
    return XXSYM_OK;
}

static xxsym_status ut_memory(void *p, uint64_t a, void *b, size_t n)
{
    ut_state *s = (ut_state *)p;
    ++s->reads;
    if (s->fail_memory)
    {
        return XXSYM_E_IO;
    }
    if (a < s->base || a - s->base > sizeof(s->memory) || n > sizeof(s->memory) - (size_t)(a - s->base))
    {
        return XXSYM_E_UNAVAILABLE;
    }
    memcpy(b, s->memory + (size_t)(a - s->base), n);
    return XXSYM_OK;
}

static void ut_set(ut_state *s, xxsym_reg r, uint64_t v)
{
    xu_put(s->regs[r], 8, false, v);
    s->present[r] = true;
}

static void ut_context(xxsym_unwind_context *c, ut_state *in, ut_state *out, xxsym_machine m)
{
    memset(c, 0, sizeof(*c));
    c->struct_size = sizeof(*c);
    c->input.machine = m;
    c->output.machine = m;
    c->input.read = ut_read;
    c->input.user = in;
    c->output.write = ut_write;
    c->output.user = out;
    c->read_memory = ut_memory;
    c->memory_user = in;
    c->pc = 0x1020;
}

static void ut_put32(uint8_t *p, uint32_t v)
{
    xu_put(p, 4, false, v);
}

static void ut_pe(uint8_t *p, uint16_t machine)
{
    unsigned i;
    static const char *const names[] = {".text", ".pdata", ".xdata"};
    memset(p, 0, 2048);
    p[0] = 'M';
    p[1] = 'Z';
    ut_put32(p + 60, 0x80);
    memcpy(p + 0x80, "PE\0\0", 4);
    xu_put(p + 0x84, 2, false, machine);
    xu_put(p + 0x86, 2, false, 3);
    xu_put(p + 0x94, 2, false, 0xf0);
    xu_put(p + 0x98, 2, false, 0x20b);
    xu_put(p + 0xb0, 8, false, 0x140000000);
    ut_put32(p + 0xd0, 0x4000);
    ut_put32(p + 0xd4, 0x200);
    ut_put32(p + 0x104, 16);
    ut_put32(p + 0x120, 0x2000);
    ut_put32(p + 0x124, machine == 0xaa64 ? 8 : 12);
    for (i = 0; i < 3; ++i)
    {
        size_t x = 0x188 + i * 40;
        memcpy(p + x, names[i], strlen(names[i]));
        ut_put32(p + x + 8, 0x200);
        ut_put32(p + x + 12, (i + 1) * 0x1000);
        ut_put32(p + x + 16, 0x200);
        ut_put32(p + x + 20, (i + 1) * 0x200);
    }
    ut_put32(p + 0x1ac, 0x60000020);
    memset(p + 0x200, 0x90, 0x200);
    ut_put32(p + 0x400, 0x1000);
    if (machine == 0x8664)
    {
        ut_put32(p + 0x404, 0x1080);
        ut_put32(p + 0x408, 0x3000);
        p[0x600] = 1;
        p[0x601] = 4;
        p[0x602] = 2;
        p[0x604] = 4;
        p[0x605] = 0x32;
        p[0x606] = 1;
        p[0x607] = 0x50;
    }
}

static int ut_cfi(void)
{
    uint8_t b[128] = {0};
    xx_qcfi_section s;
    xx_qcfi_index idx;
    xx_qcfi_row row;
    xx_qcfi_budget budget;
    size_t fi;
    unsigned n = 0;
    xx_qcfi_status st;
    /* DWARF4 CIE: CFA=rsp+8, RA=[CFA-8]. FDE pushes rbp, then
     * switches CFA to rbp. Locations are hand-derived at 1000/1001/1004. */
    ut_put32(b, 20);
    ut_put32(b + 4, UINT32_MAX);
    b[8] = 4;
    b[9] = 0;
    b[10] = 8;
    b[11] = 0;
    b[12] = 1;
    b[13] = 0x78;
    b[14] = 16;
    b[15] = 12;
    b[16] = 7;
    b[17] = 8;
    b[18] = 0x90;
    b[19] = 1;
    ut_put32(b + 24, 36);
    ut_put32(b + 28, 0);
    xu_put(b + 32, 8, false, 0x1000);
    xu_put(b + 40, 8, false, 0x20);
    b[48] = 0x41;
    b[49] = 14;
    b[50] = 16;
    b[51] = 0x86;
    b[52] = 2;
    b[53] = 0x43;
    b[54] = 13;
    b[55] = 6;
    memset(&s, 0, sizeof(s));
    s.bytes = b;
    s.size = 64;
    s.address_size = 8;
    CHECK(xx_qcfi_open(&s, 32, &idx) == XX_QCFI_OK);
    CHECK(idx.cie_count == 1 && idx.fde_count == 1);
    CHECK(xx_qcfi_find(&idx, 0x1004, &fi) == XX_QCFI_OK);
    budget.operations = 100;
    budget.stack = 16;
    budget.cancel = NULL;
    budget.user = NULL;
    CHECK(xx_qcfi_row_at(&idx, fi, 0x1000, &budget, &row) == XX_QCFI_OK && row.cfa_register == 7 &&
          row.cfa_offset == 8 && row.end == 0x1001);
    CHECK(xx_qcfi_row_at(&idx, fi, 0x1001, &budget, &row) == XX_QCFI_OK && row.cfa_offset == 16 &&
          row.rules[6].offset == -16 && row.end == 0x1004);
    CHECK(xx_qcfi_row_at(&idx, fi, 0x1004, &budget, &row) == XX_QCFI_OK && row.cfa_register == 6 && row.end == 0x1020);
    budget.operations = 1;
    CHECK(xx_qcfi_row_at(&idx, fi, 0x1004, &budget, &row) == XX_QCFI_LIMIT);
    xx_qcfi_close(&idx);
    for (n = 1; n < 64; ++n)
    {
        s.size = n;
        st = xx_qcfi_open(&s, 32, &idx);
        if (st == XX_QCFI_OK)
        {
            xx_qcfi_close(&idx);
        }
        else
        {
            CHECK(st == XX_QCFI_BAD);
        }
    }
    s.size = 64;
    ut_put32(b + 28, 0xffffff00);
    CHECK(xx_qcfi_open(&s, 32, &idx) == XX_QCFI_BAD);
    puts("CFI_SYNTHETIC_OK: 3 hand-derived rows; 63 truncations; invalid CIE; operation limit");
    return 0;
}

static void ut_close_fake(void *p)
{
    (void)p;
}

static xxsym_status ut_fake(void *p, uint64_t pc, xxsym_unwind_info *out)
{
    (void)pc;
    *out = *(const xxsym_unwind_info *)p;
    return XXSYM_OK;
}

static int ut_execution(void)
{
    ut_state in = {0};
    ut_state output = {0};
    xxsym_unwind_context c;
    xxsym_unwind_result result;
    xxsym_module *m = NULL;
    xxsym_module_info mi = {0};
    xxsym_backend b = {0};
    xxsym_backend_vtable v = {0};
    xxsym_unwind_info u = {0};
    xxsym_unwind_rule rules[3];
    uint8_t cfa_expr[] = {0x77, 0x10};
    uint8_t ra_expr[] = {0x9c, 0x11, 0x78, 0x22};
    mi.struct_size = sizeof(mi);
    mi.machine = XXSYM_MACHINE_X64;
    mi.address_size = 8;
    CHECK(xxsym_module_create(&mi, &m) == XXSYM_OK);
    v.struct_size = sizeof(v);
    v.abi_version = XXSYM_QUERY_ABI_VERSION;
    v.source = XXSYM_SOURCE_UNWIND;
    v.close = ut_close_fake;
    v.unwind_info = ut_fake;
    b.vtable = &v;
    b.state = &u;
    CHECK(xxsym_query_attach_backend(m, &b) == XXSYM_OK);
    in.base = 0x8000;
    ut_set(&in, XXSYM_REG_X86_RSP, 0x8000);
    ut_set(&in, XXSYM_REG_X86_RBX, 0x1234);
    xu_put(in.memory + 8, 8, false, 0x2020);
    xu_put(in.memory, 8, false, 0xabcdef);
    memset(rules, 0, sizeof(rules));
    rules[0].target = xu_pc(XXSYM_MACHINE_X64);
    rules[0].kind = XXSYM_RULE_CFA_OFFSET;
    rules[0].offset = -8;
    rules[1].target = xu_reg(XXSYM_REG_X86_RBP, 64);
    rules[1].kind = XXSYM_RULE_CFA_OFFSET;
    rules[1].offset = -16;
    u.struct_size = sizeof(u);
    u.kind = XXSYM_UNWIND_DWARF_CFI;
    u.machine = XXSYM_MACHINE_X64;
    u.cfa_register = xu_sp(mi.machine);
    u.cfa_offset = 16;
    u.return_register = rules[0].target;
    u.rules = rules;
    u.rule_count = 2;
    ut_context(&c, &in, &output, mi.machine);
    CHECK(xxsym_unwind_step(m, &c, &result) == XXSYM_OK && result.caller_pc == 0x2020 && result.cfa == 0x8010);
    CHECK(xu_uint(output.regs[XXSYM_REG_X86_RBP], 8, false) == 0xabcdef &&
          xu_uint(output.regs[XXSYM_REG_X86_RBX], 8, false) == 0x1234);
    rules[2].target = xu_reg(XXSYM_REG_X86_RBX, 64);
    rules[2].kind = XXSYM_RULE_UNDEFINED;
    u.rule_count = 3;
    memset(&output, 0, sizeof(output));
    CHECK(xxsym_unwind_step(m, &c, &result) == XXSYM_OK && !output.present[XXSYM_REG_X86_RBX]);
    u.rule_count = 2;
    output.writes = 0;
    in.fail_memory = true;
    CHECK(xxsym_unwind_step(m, &c, &result) == XXSYM_E_IO && output.writes == 0);
    in.fail_memory = false;
    c.max_memory_reads = 1;
    CHECK(xxsym_unwind_step(m, &c, &result) == XXSYM_E_LIMIT && output.writes == 0);
    c.max_memory_reads = 0;
    u.cfa_expression = cfa_expr;
    u.cfa_expression_size = sizeof(cfa_expr);
    rules[0].kind = XXSYM_RULE_EXPRESSION;
    rules[0].expression = ra_expr;
    rules[0].expression_size = sizeof(ra_expr);
    CHECK(xxsym_unwind_step(m, &c, &result) == XXSYM_OK && result.cfa == 0x8010 && result.caller_pc == 0x2020);
    u.signal_frame = true;
    CHECK(xxsym_unwind_step(m, &c, &result) == XXSYM_OK && result.signal_frame);
    output.fail_write = true;
    CHECK(xxsym_unwind_step(m, &c, &result) == XXSYM_E_IO && result.registers_written == 0);
    output.fail_write = false;
    xu_put(in.memory + 8, 8, false, 0);
    CHECK(xxsym_unwind_step(m, &c, &result) == XXSYM_E_END);
    CHECK(xxsym_module_release(m) == XXSYM_OK);
    puts("CFI_EXECUTION_OK: caller PC/SP/CFA/RBP/RBX; expressions; signal; callback failures; budgets; end");
    return 0;
}

static int ut_pe_execution(void)
{
    uint8_t image[2048];
    ut_state in = {0};
    ut_state output = {0};
    xxsym_module *m;
    xxsym_module_options o;
    xxsym_unwind_context c;
    xxsym_unwind_result r;
    xx_qpe_image pe;
    xx_qpe_function fn;
    xx_qpe_unwind *uw = (xx_qpe_unwind *)malloc(sizeof(*uw));
    CHECK(uw != NULL);
    ut_pe(image, 0x8664);
    CHECK(xx_qpe_open(image, sizeof(image), &pe) == XX_QCFI_OK);
    CHECK(xx_qpe_find(&pe, 0x1020, &fn) == XX_QCFI_OK && xx_qpe_decode(&pe, &fn, uw) == XX_QCFI_OK && uw->count == 2);
    CHECK(xxsym_module_default_options(&o) == XXSYM_OK);
    o.source_mask = XXSYM_SOURCE_BIT(XXSYM_SOURCE_UNWIND);
    CHECK(xxsym_module_open_memory("test.exe", image, sizeof(image), &o, &m) == XXSYM_OK);
    in.base = 0x8000;
    ut_set(&in, XXSYM_REG_X86_RSP, 0x8000);
    xu_put(in.memory + 32, 8, false, 0x7777);
    xu_put(in.memory + 40, 8, false, 0x2222);
    ut_context(&c, &in, &output, XXSYM_MACHINE_X64);
    c.load_base = 0x140000000;
    c.pc += c.load_base;
    CHECK(xxsym_unwind_step(m, &c, &r) == XXSYM_OK && r.caller_pc == 0x2222 && r.caller_sp == 0x8030);
    CHECK(xu_uint(output.regs[XXSYM_REG_X86_RBP], 8, false) == 0x7777);
    {
        xxsym_space *space = NULL;
        xxsym_unwind_info info;
        CHECK(xxsym_space_create(&space) == XXSYM_OK &&
              xxsym_space_add_module(space, m, 0x500000, 0x4000, "pe", NULL) == XXSYM_OK);
        CHECK(xxsym_space_get_unwind_info(space, 0x501020, &info) == XXSYM_OK && info.range.start_rva == 0x1000);
        c.pc = 0x501020;
        CHECK(xxsym_space_unwind_step(space, &c, &r) == XXSYM_OK && r.caller_pc == 0x2222 && r.caller_sp == 0x8030);
        CHECK(xxsym_space_release(space) == XXSYM_OK);
    }
    c.pc = c.load_base + 0x1000;
    xu_put(in.memory, 8, false, 0x3333);
    CHECK(xxsym_unwind_step(m, &c, &r) == XXSYM_OK && r.caller_pc == 0x3333 && r.caller_sp == 0x8008);
    c.pc = c.load_base + 0x1100;
    CHECK(xxsym_unwind_step(m, &c, &r) == XXSYM_OK && r.caller_pc == 0x3333 && r.caller_sp == 0x8008);
    CHECK(xxsym_module_release(m) == XXSYM_OK);
    /* Chained record points back to itself. */
    image[0x600] = 0x21;
    ut_put32(image + 0x608, 0x1000);
    ut_put32(image + 0x60c, 0x1080);
    ut_put32(image + 0x610, 0x3000);
    CHECK(xx_qpe_decode(&pe, &fn, uw) == XX_QCFI_BAD);
    free(uw);
    puts("PE_SYNTHETIC_OK: x64 body/prologue; saved RBP; cyclic chain rejection");
    return 0;
}

#include "lane_u/oracle_dump.c"
#include "lane_u/snapshot_check.c"
#include "lane_u/advanced_tests.c"
#include "lane_u/review_tests.c"
#include "lane_u/instruction_sim.c"
#include "lane_u/provider_tests.c"

int main(int argc, char **argv)
{
    if (argc == 3 && !strcmp(argv[1], "--eh-provider"))
    {
        return ut_eh_provider(argv[2]);
    }
    if (argc == 2 && !strcmp(argv[1], "--review"))
    {
        return ut_review();
    }
    if (argc == 4 && !strcmp(argv[1], "--simulate"))
    {
        return ut_simulate(argv[2], argv[3]);
    }
    if (argc == 3 && !strcmp(argv[1], "--cfi"))
    {
        return ut_dump_cfi(argv[2]);
    }
    if (argc == 3 && !strcmp(argv[1], "--pe"))
    {
        return ut_dump_pe(argv[2]);
    }
    if (argc == 4 && !strcmp(argv[1], "--snapshot"))
    {
        return ut_snapshot(argv[2], argv[3]);
    }
    if (argc == 3 && !strcmp(argv[1], "--elf-snapshot"))
    {
        return ut_elf_snapshot(argv[2]);
    }
    CHECK(ut_cfi() == 0);
    CHECK(ut_execution() == 0);
    CHECK(ut_pe_execution() == 0);
    CHECK(ut_advanced() == 0);
    CHECK(ut_arm_states() == 0);
    CHECK(ut_x86_programs() == 0);
    CHECK(ut_cfi_opcodes() == 0);
    CHECK(ut_fpo_code() == 0);
    CHECK(ut_review() == 0);
    puts("LANE_U_SYNTHETIC_OK");
    return 0;
}
