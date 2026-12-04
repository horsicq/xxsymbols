/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
static int ut_elf_snapshot(const char *path)
{
    ut_state in = {0};
    ut_state output = {0};
    xxsym_module *m = NULL;
    xxsym_module_options o;
    xxsym_unwind_context c;
    xxsym_unwind_result r;
    unsigned i;
    static const unsigned pcs[] = {0, 1, 4};
    xxsym_unwind_info info;
    CHECK(xxsym_module_default_options(&o) == XXSYM_OK);
    o.source_mask = XXSYM_SOURCE_BIT(XXSYM_SOURCE_UNWIND);
    o.has_load_base = true;
    o.load_base = 0x500000;
    CHECK(xxsym_module_open_file(path, &o, &m) == XXSYM_OK);
    in.base = 0x8000;
    xu_put(in.memory, 8, false, 0x7777);
    xu_put(in.memory + 8, 8, false, 0x2222);
    for (i = 0; i < 3; ++i)
    {
        ut_set(&in, XXSYM_REG_X86_RSP, i ? 0x8000 : 0x8008);
        ut_set(&in, XXSYM_REG_X86_RBP, i == 2 ? 0x8000 : 0x7777);
        ut_context(&c, &in, &output, XXSYM_MACHINE_X64);
        c.load_base = 0x500000;
        c.pc = c.load_base + pcs[i];
        CHECK(xxsym_module_get_unwind_info(m, pcs[i], &info) == XXSYM_OK);
        CHECK(info.cfa_offset == (i ? 16 : 8));
        CHECK(xxsym_unwind_step(m, &c, &r) == XXSYM_OK && r.caller_pc == 0x2222 && r.caller_sp == 0x8010 &&
              r.cfa == 0x8010);
        CHECK(xu_uint(output.regs[XXSYM_REG_X86_RBP], 8, false) == 0x7777);
    }
    CHECK(xxsym_module_release(m) == XXSYM_OK);
    puts("ELF_SNAPSHOT_OK: compiled ELF object; 3 hand-derived PC/SP/CFA/RBP states");
    return 0;
}

static int ut_header(void)
{
    uint8_t bytes[64] = {1, 0x1b, 3, 0x3b};
    xx_qcfi_section s;
    uint64_t frame;
    uint64_t fde;
    memset(&s, 0, sizeof(s));
    s.bytes = bytes;
    s.size = 28;
    s.address = 0x2000;
    s.data_base = 0x2000;
    s.address_size = 8;
    ut_put32(bytes + 4, 0x100);
    ut_put32(bytes + 8, 2);
    ut_put32(bytes + 12, (uint32_t)-0x1000);
    ut_put32(bytes + 16, 0x180);
    ut_put32(bytes + 20, (uint32_t)-0x800);
    ut_put32(bytes + 24, 0x200);
    CHECK(xx_qcfi_hdr_find(&s, 0x1000, &frame, &fde) == XX_QCFI_OK && frame == 0x2104 && fde == 0x2180);
    CHECK(xx_qcfi_hdr_find(&s, 0x1804, &frame, &fde) == XX_QCFI_OK && fde == 0x2200);
    CHECK(xx_qcfi_hdr_find(&s, 0xfff, &frame, &fde) == XX_QCFI_END);
    s.size = 27;
    CHECK(xx_qcfi_hdr_find(&s, 0x1804, &frame, &fde) == XX_QCFI_BAD);
    return 0;
}

static int ut_arm(void)
{
    uint8_t image[2048];
    ut_state in = {0};
    ut_state output = {0};
    xxsym_module *m;
    xxsym_module_options o;
    xxsym_unwind_context c;
    xxsym_unwind_result r;
    unsigned mode;
    CHECK(xxsym_module_default_options(&o) == XXSYM_OK);
    o.source_mask = XXSYM_SOURCE_BIT(XXSYM_SOURCE_UNWIND);
    for (mode = 0; mode < 2; ++mode)
    {
        ut_pe(image, 0xaa64);
        if (mode == 0)
        {
            ut_put32(image + 0x404, 1u | (32u / 4u) << 2 | 1u << 21 | 1u << 23);
        }
        else
        {
            ut_put32(image + 0x404, 0x3000);
            ut_put32(image + 0x600, 32u / 4u | 1u << 27);
            image[0x604] = 0x83;
            image[0x605] = 0xe4;
            image[0x606] = image[0x607] = 0xe3;
        }
        CHECK(xxsym_module_open_memory("arm.exe", image, sizeof(image), &o, &m) == XXSYM_OK);
        memset(&in, 0, sizeof(in));
        memset(&output, 0, sizeof(output));
        in.base = 0x8000;
        ut_set(&in, XXSYM_REG_ARM64_SP, 0x8000);
        ut_set(&in, XXSYM_REG_ARM64_X30, 0x4444);
        ut_set(&in, XXSYM_REG_ARM64_X29, 0x8888);
        xu_put(in.memory, 8, false, mode ? 0x9999 : 0x2222);
        xu_put(in.memory + 8, 8, false, 0x2222);
        ut_context(&c, &in, &output, XXSYM_MACHINE_ARM64);
        c.load_base = 0x140000000;
        c.pc = c.load_base + 0x1010;
        CHECK(xxsym_unwind_step(m, &c, &r) == XXSYM_OK && r.caller_pc == 0x2222 &&
              r.caller_sp == (mode ? 0x8020u : 0x8010u));
        if (mode)
        {
            CHECK(xu_uint(output.regs[XXSYM_REG_ARM64_X29], 8, false) == 0x9999);
        }
        CHECK(xxsym_module_release(m) == XXSYM_OK);
    }
    return 0;
}

static int ut_x64_codes(void)
{
    static const unsigned opcodes[] = {0, 1, 1, 2, 3, 4, 5, 8, 9, 10, 10};
    uint8_t image[2048];
    ut_state in = {0};
    ut_state output = {0};
    xxsym_module *m;
    xxsym_module_options o;
    xxsym_unwind_context c;
    xxsym_unwind_result r;
    size_t i;
    CHECK(xxsym_module_default_options(&o) == XXSYM_OK);
    o.source_mask = XXSYM_SOURCE_BIT(XXSYM_SOURCE_UNWIND);
    for (i = 0; i < sizeof(opcodes) / sizeof(opcodes[0]); ++i)
    {
        unsigned op = opcodes[i];
        unsigned info = 0;
        unsigned slots = 1;
        uint64_t caller_sp = 0x8008;
        uint64_t ra_at = 0x8000;
        xxsym_reg_desc xmm;
        ut_pe(image, 0x8664);
        memset(image + 0x600, 0, 64);
        image[0x600] = 1;
        image[0x601] = 4;
        image[0x604] = 4;
        if (op == 0)
        {
            info = 3;
            caller_sp = 0x8010;
            ra_at = 0x8008;
        }
        if (op == 1)
        {
            info = i == 2 ? 1 : 0;
            slots = info ? 3 : 2;
            ut_put32(image + 0x606, info ? 32 : 4);
            caller_sp = 0x8028;
            ra_at = 0x8020;
        }
        if (op == 2)
        {
            info = 3;
            caller_sp = 0x8028;
            ra_at = 0x8020;
        }
        if (op == 3)
        {
            image[0x603] = 0x25;
            caller_sp = 0x8068;
            ra_at = 0x8060;
        }
        if (op == 4 || op == 5)
        {
            info = 3;
            slots = op == 4 ? 2 : 3;
            ut_put32(image + 0x606, op == 4 ? 8 : 64);
        }
        if (op == 8 || op == 9)
        {
            info = 6;
            slots = op == 8 ? 2 : 3;
            ut_put32(image + 0x606, op == 8 ? 4 : 64);
        }
        if (op == 10)
        {
            info = i == 10 ? 1 : 0;
            caller_sp = 0x8800;
            ra_at = info ? 0x8008 : 0x8000;
        }
        image[0x602] = (uint8_t)slots;
        image[0x605] = (uint8_t)(op | (info << 4));
        CHECK(xxsym_module_open_memory("codes.exe", image, sizeof(image), &o, &m) == XXSYM_OK);
        memset(&in, 0, sizeof(in));
        memset(&output, 0, sizeof(output));
        in.base = 0x8000;
        ut_set(&in, XXSYM_REG_X86_RSP, 0x8000);
        ut_set(&in, XXSYM_REG_X86_RBP, 0x8080);
        memset(in.memory + 64, 0xab, 16);
        xu_put(in.memory, 8, false, 0xabcdef);
        xu_put(in.memory + (size_t)(ra_at - in.base), 8, false, 0x2222);
        if (op == 10)
        {
            xu_put(in.memory + (info ? 32 : 24), 8, false, caller_sp);
        }
        ut_context(&c, &in, &output, XXSYM_MACHINE_X64);
        c.load_base = 0x140000000;
        c.pc += c.load_base;
        CHECK(xxsym_unwind_step(m, &c, &r) == XXSYM_OK && r.caller_pc == 0x2222 && r.caller_sp == caller_sp);
        if (op == 4 || op == 5)
        {
            CHECK(xu_uint(output.regs[XXSYM_REG_X86_RBX], 8, false) == UINT64_C(0xabababababababab));
        }
        if (op == 8 || op == 9)
        {
            CHECK(xxsym_reg_from_dwarf(XXSYM_MACHINE_X64, 23, &xmm) == XXSYM_OK);
            CHECK(!memcmp(output.regs[xmm.reg], in.memory + 64, 16));
        }
        CHECK(xxsym_module_release(m) == XXSYM_OK);
    }
    /* A version-2 epilogue descriptor plus actual ADD/POP/RET instructions. */
    ut_pe(image, 0x8664);
    image[0x600] = 2;
    image[0x602] = 3;
    image[0x604] = 6;
    image[0x605] = 0x16;
    image[0x606] = 4;
    image[0x607] = 0x32;
    image[0x608] = 1;
    image[0x609] = 0x50;
    memcpy(image + 0x260, "\x48\x83\xc4\x20\x5d\xc3", 6);
    CHECK(xxsym_module_open_memory("epilog.exe", image, sizeof(image), &o, &m) == XXSYM_OK);
    memset(&in, 0, sizeof(in));
    memset(&output, 0, sizeof(output));
    in.base = 0x8000;
    ut_set(&in, XXSYM_REG_X86_RSP, 0x8000);
    xu_put(in.memory + 32, 8, false, 0x7777);
    xu_put(in.memory + 40, 8, false, 0x2222);
    ut_context(&c, &in, &output, XXSYM_MACHINE_X64);
    c.load_base = 0x140000000;
    c.pc = c.load_base + 0x1060;
    CHECK(xxsym_unwind_step(m, &c, &r) == XXSYM_OK && r.caller_pc == 0x2222 && r.caller_sp == 0x8030);
    CHECK(xxsym_module_release(m) == XXSYM_OK);
    return 0;
}

static int ut_advanced(void)
{
    CHECK(ut_header() == 0);
    CHECK(ut_arm() == 0);
    CHECK(ut_x64_codes() == 0);
    puts("ADVANCED_OK: EH header binary search; ARM64 packed/full; 11 x64 opcode forms; v2 epilogue");
    return 0;
}

static int ut_arm_states(void)
{
    static const uint32_t instructions[] = {0xa9bf53f3, 0xa9bf7bfd, 0x910003fd, 0xd503201f,
                                            0xd503201f, 0xa8c17bfd, 0xa8c153f3, 0xd65f03c0};
    static const unsigned offsets[] = {0, 4, 8, 12, 20, 24, 28};
    static const unsigned stack_offsets[] = {64, 48, 32, 32, 32, 48, 64};
    uint8_t image[2048];
    ut_state in = {0};
    ut_state output = {0};
    xxsym_module *m;
    xxsym_module_options o;
    xxsym_unwind_context c;
    xxsym_unwind_result r;
    unsigned i;
    unsigned mode;
    CHECK(xxsym_module_default_options(&o) == XXSYM_OK);
    o.source_mask = XXSYM_SOURCE_BIT(XXSYM_SOURCE_UNWIND);
    ut_pe(image, 0xaa64);
    ut_put32(image + 0x404, 1u | 8u << 2 | 2u << 16 | 3u << 21 | 2u << 23);
    for (i = 0; i < 8; ++i)
    {
        ut_put32(image + 0x200 + i * 4, instructions[i]);
    }
    CHECK(xxsym_module_open_memory("arm-states.exe", image, sizeof(image), &o, &m) == XXSYM_OK);
    in.base = 0x8000;
    xu_put(in.memory + 32, 8, false, 0x7777);
    xu_put(in.memory + 40, 8, false, 0x3333);
    xu_put(in.memory + 48, 8, false, 0x1111);
    xu_put(in.memory + 56, 8, false, 0x2222);
    for (i = 0; i < 7; ++i)
    {
        memset(&output, 0, sizeof(output));
        ut_set(&in, XXSYM_REG_ARM64_SP, in.base + stack_offsets[i]);
        ut_set(&in, XXSYM_REG_ARM64_X30, 0x3333);
        ut_set(&in, XXSYM_REG_ARM64_X29, i == 3 || i == 4 ? 0x8020 : 0x7777);
        ut_set(&in, XXSYM_REG_ARM64_X19, 0x1111);
        ut_set(&in, XXSYM_REG_ARM64_X20, 0x2222);
        ut_context(&c, &in, &output, XXSYM_MACHINE_ARM64);
        c.load_base = 0x140000000;
        c.pc = c.load_base + 0x1000 + offsets[i];
        CHECK(xxsym_unwind_step(m, &c, &r) == XXSYM_OK && r.caller_pc == 0x3333 && r.caller_sp == 0x8040);
        CHECK(xu_uint(output.regs[XXSYM_REG_ARM64_X29], 8, false) == 0x7777 &&
              xu_uint(output.regs[XXSYM_REG_ARM64_X19], 8, false) == 0x1111);
    }
    CHECK(xxsym_module_release(m) == XXSYM_OK);
    for (mode = 0; mode < 3; ++mode)
    {
        ut_pe(image, 0xaa64);
        ut_put32(image + 0x404, 0x3000);
        ut_put32(image + 0x600, 8u | 1u << 27);
        image[0x604] = (uint8_t)(mode == 0 ? 0xe6 : mode == 1 ? 0xe9 : 0xea);
        image[0x605] = (uint8_t)(mode == 0 ? 0x24 : 0xe4);
        image[0x606] = 0xe4;
        image[0x607] = 0xe3;
        CHECK(xxsym_module_open_memory("arm-full.exe", image, sizeof(image), &o, &m) == XXSYM_OK);
        memset(&in, 0, sizeof(in));
        memset(&output, 0, sizeof(output));
        in.base = 0x8000;
        ut_set(&in, XXSYM_REG_ARM64_SP, 0x8000);
        ut_set(&in, XXSYM_REG_ARM64_X30, 0x3333);
        if (mode == 0)
        {
            for (i = 0; i < 4; ++i)
            {
                xu_put(in.memory + i * 8, 8, false, 0x100 + i);
            }
        }
        else if (mode == 1)
        {
            xu_put(in.memory, 8, false, 0x8800);
            xu_put(in.memory + 8, 8, false, 0x3333);
        }
        else
        {
            xu_put(in.memory + 256, 8, false, 0x8800);
            xu_put(in.memory + 264, 8, false, 0x3333);
            xu_put(in.memory + 8 + 19 * 8, 8, false, 0x5555);
            xu_put(in.memory + 4, 4, false, 0x1234);
            xu_put(in.memory + 784, 4, false, 0x5678);
        }
        ut_context(&c, &in, &output, XXSYM_MACHINE_ARM64);
        c.load_base = 0x140000000;
        c.pc = c.load_base + 0x1010;
        CHECK(xxsym_unwind_step(m, &c, &r) == XXSYM_OK && r.caller_pc == 0x3333 &&
              r.caller_sp == (mode ? 0x8800u : 0x8020u));
        if (!mode)
        {
            CHECK(xu_uint(output.regs[XXSYM_REG_ARM64_X21], 8, false) == 0x102);
        }
        else
        {
            CHECK(r.signal_frame);
        }
        if (mode == 2)
        {
            CHECK(xu_uint(output.regs[XXSYM_REG_ARM64_X19], 8, false) == 0x5555 &&
                  xu_uint(output.regs[XXSYM_REG_ARM64_PSTATE], 4, false) == 0x1234 &&
                  xu_uint(output.regs[XXSYM_REG_ARM64_FPCR], 4, false) == 0x5678);
        }
        CHECK(xxsym_module_release(m) == XXSYM_OK);
    }
    puts("ARM64_STATES_OK: 7 packed prologue/body/epilogue states; save_next; machine frame; CONTEXT");
    return 0;
}

static int ut_x86_programs(void)
{
    ut_state in = {0};
    ut_state output = {0};
    xxsym_module *m;
    xxsym_module_info mi = {0};
    xxsym_backend b = {0};
    xxsym_backend_vtable v = {0};
    xxsym_unwind_info u = {0};
    xxsym_unwind_context c;
    xxsym_unwind_result r;
    mi.struct_size = sizeof(mi);
    mi.machine = XXSYM_MACHINE_X86;
    mi.address_size = 4;
    CHECK(xxsym_module_create(&mi, &m) == XXSYM_OK);
    v.struct_size = sizeof(v);
    v.abi_version = XXSYM_QUERY_ABI_VERSION;
    v.source = XXSYM_SOURCE_UNWIND;
    v.close = ut_close_fake;
    v.unwind_info = ut_fake;
    b.vtable = &v;
    b.state = &u;
    CHECK(xxsym_query_attach_backend(m, &b) == XXSYM_OK);
    u.struct_size = sizeof(u);
    u.kind = XXSYM_UNWIND_PDB_FPO;
    u.locals_size = u.frame_size = 16;
    in.base = 0x8000;
    ut_set(&in, XXSYM_REG_X86_RSP, 0x8000);
    ut_set(&in, XXSYM_REG_X86_RBP, 0x8020);
    xu_put(in.memory + 16, 4, false, 0x3333);
    ut_context(&c, &in, &output, mi.machine);
    CHECK(xxsym_unwind_step(m, &c, &r) == XXSYM_OK && r.caller_pc == 0x3333 && r.caller_sp == 0x8014);
    u.frame_type = 3;
    xu_put(in.memory + 32, 4, false, 0x7777);
    xu_put(in.memory + 36, 4, false, 0x3333);
    CHECK(xxsym_unwind_step(m, &c, &r) == XXSYM_OK && r.caller_sp == 0x8028 &&
          xu_uint(output.regs[XXSYM_REG_X86_RBP], 4, false) == 0x7777);
    u.kind = XXSYM_UNWIND_PDB_FRAMEDATA;
    u.frame_program = "$T0 .raFrame = $eip $T0 ^ = $esp $T0 4 + = $20 123 7 + =";
    CHECK(xxsym_unwind_step(m, &c, &r) == XXSYM_OK && r.caller_pc == 0x3333 && r.caller_sp == 0x8014 &&
          xu_uint(output.regs[XXSYM_REG_X86_RBX], 4, false) == 130);
    in.base = 0x10000;
    ut_set(&in, XXSYM_REG_X86_RSP, 0x10000);
    xu_put(in.memory + 16, 4, false, 0x10100);
    in.memory[0xfb] = 0xe8;
    u.frame_program = "$T0 .raSearch = $eip $T0 ^ = $esp $T0 4 + =";
    CHECK(xxsym_unwind_step(m, &c, &r) == XXSYM_OK && r.caller_pc == 0x10100 && r.caller_sp == 0x10014);
    u.frame_program = "$T0 1 0 / =";
    output.writes = 0;
    CHECK(xxsym_unwind_step(m, &c, &r) == XXSYM_E_BAD_FORMAT && !output.writes);
    CHECK(xxsym_module_release(m) == XXSYM_OK);
    puts("X86_PROGRAMS_OK: legacy FPO/EBP; RPN raFrame; CodeView registers; invalid arithmetic");
    return 0;
}

static int ut_cfi_opcodes(void)
{
    static const uint8_t program[] = {
        0x41, 5,    3,  2,    20, 12,   3, 16, 6,  1, 0x9c, 22, 13, 1,    0x37, 9,  14, 15,   8,    15, 7,
        2,    14,   32, 0x2e, 32, 2,    1, 10, 15, 2, 0x77, 32, 3,  1,    0,    11, 18, 6,    0x7c, 17, 3,
        0x7e, 21,   12, 0x7d, 19, 0x7b, 4, 1,  0,  0, 0,    13, 7,  14,   8,    6,  3,  0xcc, 0x2f, 3,  2,
        0x2d, 0x1d, 1,  0,    0,  0,    0, 0,  0,  0, 0x2d, 1,  6,  0x10, 0,    0,  0,  0,    0,    0,  0};
    uint8_t bytes[256] = {0};
    xx_qcfi_section section = {0};
    xx_qcfi_index index;
    xx_qcfi_budget budget;
    xx_qcfi_row row;
    unsigned i;
    ut_put32(bytes, 20);
    ut_put32(bytes + 4, UINT32_MAX);
    bytes[8] = 4;
    bytes[10] = 8;
    bytes[12] = 1;
    bytes[13] = 0x78;
    bytes[14] = 16;
    bytes[15] = 12;
    bytes[16] = 7;
    bytes[17] = 8;
    bytes[18] = 0x90;
    bytes[19] = 1;
    ut_put32(bytes + 24, (uint32_t)(20 + sizeof(program)));
    xu_put(bytes + 32, 8, false, 0x1000);
    xu_put(bytes + 40, 8, false, 16);
    memcpy(bytes + 48, program, sizeof(program));
    section.bytes = bytes;
    section.size = 48 + sizeof(program);
    section.address_size = 8;
    CHECK(xx_qcfi_open(&section, 100, &index) == XX_QCFI_OK);
    for (i = 1; i <= 6; ++i)
    {
        budget.operations = 1000;
        budget.stack = 16;
        budget.cancel = NULL;
        budget.user = NULL;
        CHECK(xx_qcfi_row_at(&index, 0, 0x1000 + i, &budget, &row) == XX_QCFI_OK);
        CHECK(row.args_size == 32);
        if (i == 1)
        {
            CHECK(row.cfa_offset == 32 && row.rules[3].offset == -16 && row.rules[12].offset == -24);
            CHECK(row.rules[6].kind == XX_QCFI_EXPRESSION && row.rules[13].kind == XX_QCFI_VALUE_EXPRESSION);
            CHECK(row.rules[14].reg == 15 && row.rules[15].kind == XX_QCFI_SAME &&
                  row.rules[2].kind == XX_QCFI_UNDEFINED);
        }
        if (i == 2)
        {
            CHECK(row.cfa_expression && row.cfa_expression_size == 2);
        }
        if (i == 3)
        {
            CHECK(!row.cfa_expression && row.cfa_register == 6 && row.cfa_offset == 40 && row.rules[3].offset == 16 &&
                  row.rules[12].offset == 24);
        }
        if (i >= 4)
        {
            CHECK(row.cfa_register == 7 && row.cfa_offset == 8 && row.rules[3].offset == 16 &&
                  !row.rules[12].explicit_rule && row.ra_signed == (i == 4));
        }
    }
    xx_qcfi_close(&index);
    memset(bytes, 0, sizeof(bytes));
    ut_put32(bytes, 28);
    bytes[8] = 1;
    memcpy(bytes + 9, "zPLRS", 6);
    bytes[15] = 1;
    bytes[16] = 0x78;
    bytes[17] = 16;
    bytes[18] = 7;
    bytes[19] = 0x1b;
    ut_put32(bytes + 20, 0x40);
    bytes[24] = bytes[25] = 0x1b;
    bytes[26] = 12;
    bytes[27] = 7;
    bytes[28] = 8;
    bytes[29] = 0x90;
    bytes[30] = 1;
    ut_put32(bytes + 32, 20);
    ut_put32(bytes + 36, 36);
    ut_put32(bytes + 40, 0x100);
    ut_put32(bytes + 44, 16);
    bytes[48] = 4;
    ut_put32(bytes + 49, 0x200);
    section.size = 56;
    section.address = 0x1000;
    section.eh_frame = true;
    CHECK(xx_qcfi_open(&section, 100, &index) == XX_QCFI_OK);
    CHECK(index.cies[0].signal_frame && index.cies[0].has_personality && index.cies[0].personality == 0x1054);
    CHECK(index.fdes[0].begin == 0x1128 && index.fdes[0].end == 0x1138 && index.fdes[0].has_lsda &&
          index.fdes[0].lsda == 0x1231);
    xx_qcfi_close(&index);
    ut_put32(bytes + 20, 0);
    ut_put32(bytes + 49, 0);
    CHECK(xx_qcfi_open(&section, 100, &index) == XX_QCFI_OK);
    CHECK(!index.cies[0].has_personality && !index.fdes[0].has_lsda);
    xx_qcfi_close(&index);
    puts("CFI_OPCODES_OK: all standard DW_CFA opcodes; GNU/MIPS/AArch64 extensions; zPLRS and null pointers");
    return 0;
}

static int ut_fpo_code(void)
{
    uint8_t bytes[2048];
    xx_qpe_image image;
    xu_record record = {0};
    ut_state in = {0};
    ut_state output = {0};
    xxsym_module *m;
    xxsym_module_info mi = {0};
    xxsym_backend b = {0};
    xxsym_backend_vtable v = {0};
    xxsym_unwind_info u = {0};
    xxsym_unwind_context c;
    xxsym_unwind_result r;
    ut_pe(bytes, 0x14c);
    memcpy(bytes + 0x200, "\x55\x8b\xec\x83\xec\x10\x53\x56\x57", 9);
    memcpy(bytes + 0x260, "\x5f\x5e\x5b\x8b\xe5\x5d\xc3", 7);
    CHECK(xx_qpe_open(bytes, sizeof(bytes), &image) == XX_QCFI_OK);
    mi.struct_size = sizeof(mi);
    mi.machine = XXSYM_MACHINE_X86;
    mi.address_size = 4;
    CHECK(xxsym_module_create(&mi, &m) == XXSYM_OK);
    v.struct_size = sizeof(v);
    v.abi_version = XXSYM_QUERY_ABI_VERSION;
    v.source = XXSYM_SOURCE_UNWIND;
    v.close = ut_close_fake;
    v.unwind_info = ut_fake;
    b.vtable = &v;
    b.state = &u;
    CHECK(xxsym_query_attach_backend(m, &b) == XXSYM_OK);
    u.struct_size = sizeof(u);
    u.kind = XXSYM_UNWIND_PDB_FPO;
    u.prologue_size = 9;
    u.range.start_rva = 0x1000;
    u.range.end_rva = 0x1080;
    u.provider_data = &record;
    record.info = u;
    record.magic = XU_MAGIC;
    record.image = &image;
    in.base = 0x8000;
    xu_put(in.memory, 4, false, 0x1111);
    xu_put(in.memory + 4, 4, false, 0x2222);
    xu_put(in.memory + 8, 4, false, 0x4444);
    xu_put(in.memory + 28, 4, false, 0x7777);
    xu_put(in.memory + 32, 4, false, 0x3333);
    ut_set(&in, XXSYM_REG_X86_RSP, 0x8000);
    ut_set(&in, XXSYM_REG_X86_RBP, 0x801c);
    ut_context(&c, &in, &output, mi.machine);
    CHECK(xxsym_unwind_step(m, &c, &r) == XXSYM_OK && r.caller_pc == 0x3333 && r.caller_sp == 0x8024);
    CHECK(xu_uint(output.regs[XXSYM_REG_X86_RDI], 4, false) == 0x1111 &&
          xu_uint(output.regs[XXSYM_REG_X86_RBX], 4, false) == 0x4444 &&
          xu_uint(output.regs[XXSYM_REG_X86_RBP], 4, false) == 0x7777);
    c.pc = 0x1060;
    CHECK(xxsym_unwind_step(m, &c, &r) == XXSYM_OK && r.caller_sp == 0x8024 && r.caller_pc == 0x3333);
    c.pc = 0x1001;
    ut_set(&in, XXSYM_REG_X86_RSP, 0x801c);
    ut_set(&in, XXSYM_REG_X86_RBP, 0x7777);
    CHECK(xxsym_unwind_step(m, &c, &r) == XXSYM_OK && r.caller_sp == 0x8024 &&
          xu_uint(output.regs[XXSYM_REG_X86_RBP], 4, false) == 0x7777);
    CHECK(xxsym_module_release(m) == XXSYM_OK);
    puts("FPO_CODE_OK: saved EBX/ESI/EDI/EBP; partial prologue; epilogue");
    return 0;
}
