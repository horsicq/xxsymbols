/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
/* Independent regression probes for the review. Included by test_lane_u.c. */
static int ut_review_lookup(void)
{
    uint8_t bytes[2048];
    xx_qpe_image image;
    xx_qpe_function function;

    ut_pe(bytes, 0x8664);
    ut_put32(bytes + 0x124, 36);
    ut_put32(bytes + 0x40c, 0x1040);
    ut_put32(bytes + 0x410, 0x1030); /* Corrupt unrelated middle entry. */
    ut_put32(bytes + 0x414, 0x3000);
    ut_put32(bytes + 0x418, 0x1080);
    ut_put32(bytes + 0x41c, 0x10c0);
    ut_put32(bytes + 0x420, 0x3000);
    CHECK(xx_qpe_open(bytes, sizeof(bytes), &image) == XX_QCFI_OK);
    CHECK(xx_qpe_find(&image, 0x1008, &function) == XX_QCFI_OK);
    CHECK(xx_qpe_find(&image, 0x1088, &function) == XX_QCFI_OK);
    CHECK(xx_qpe_find(&image, 0x1048, &function) == XX_QCFI_BAD);
    memset(bytes + 0x40c, 0, 12);
    CHECK(xx_qpe_find(&image, 0x1088, &function) == XX_QCFI_OK);
    puts("REVIEW_05_OK: corrupt unrelated record and interior zero do not poison lookup");
    return 0;
}

static int ut_review_expression(void)
{
    static const uint8_t implicit_value[] = {0x9e, 2, 0x34, 0x12};
    static const uint8_t bit_piece[] = {0x30, 0x9d, 8, 0};
    ut_state input = {0};
    ut_state output = {0};
    xxsym_unwind_context context;
    xu_exec execution = {0};
    uint64_t value = 0;
    bool is_value = false;

    ut_context(&context, &input, &output, XXSYM_MACHINE_X64);
    execution.ctx = &context;
    execution.width = 8;
    execution.stack_limit = 64;
    execution.operations = 100;
    CHECK(xu_expression(&execution, implicit_value, sizeof(implicit_value), false, &value, &is_value) == XXSYM_OK);
    CHECK(value == 0x1234 && is_value);
    CHECK(xu_expression(&execution, bit_piece, sizeof(bit_piece), false, &value, &is_value) == XXSYM_E_UNSUPPORTED);
    puts("REVIEW_11_OK: DW_OP_implicit_value=0x9e; DW_OP_bit_piece=0x9d is unsupported");
    return 0;
}

static int ut_review_x86(void)
{
    static const uint8_t rejected[][3] = {{0x55, 0xc3, 0x90}, {0x8b, 0xec, 0xc3}, {0x89, 0xe5, 0xc3}};
    uint8_t bytes[2048];
    xx_qpe_image image;
    xu_record record = {0};
    ut_state input = {0};
    ut_state output = {0};
    xxsym_unwind_context context;
    xu_exec execution = {0};
    uint64_t pc = 0;
    uint64_t sp = 0;
    size_t i;

    ut_pe(bytes, 0x14c);
    CHECK(xx_qpe_open(bytes, sizeof(bytes), &image) == XX_QCFI_OK);
    record.image = &image;
    record.info.range.start_rva = 0x1000;
    record.info.range.end_rva = 0x1003;
    ut_context(&context, &input, &output, XXSYM_MACHINE_X86);
    execution.ctx = &context;
    execution.operations = 100;
    for (i = 0; i < sizeof(rejected) / sizeof(rejected[0]); ++i)
    {
        memcpy(bytes + 0x200, rejected[i], 3);
        CHECK(xu_x86_epilogue(&execution, &record, 0x1000, &pc, &sp) == XXSYM_E_NOT_FOUND);
    }
    puts("REVIEW_15_OK: push ebp and both mov ebp,esp encodings rejected");
    return 0;
}

static int ut_review_rva(void)
{
    uint8_t bytes[2048];
    uint8_t *frame = bytes + 0x600;
    xxsym_module_options options;
    xxsym_module *module;
    xxsym_unwind_info info;
    unsigned mode;
    CHECK(xxsym_module_default_options(&options) == XXSYM_OK);
    options.source_mask = XXSYM_SOURCE_BIT(XXSYM_SOURCE_UNWIND);
    for (mode = 0; mode < 3; ++mode)
    {
        ut_pe(bytes, 0x8664);
        memset(bytes + 0x1d8, 0, 8);
        memcpy(bytes + 0x1d8, "/4", 2);
        ut_put32(bytes + 0x1e0, 72);
        ut_put32(bytes + 0x8c, 0x780);
        ut_put32(bytes + 0x780, 14);
        memcpy(bytes + 0x784, ".eh_frame", 10);
        memset(frame, 0, 72);
        ut_put32(frame, 32);
        frame[8] = 1;
        memcpy(frame + 9, "zPLR", 5);
        frame[14] = 1;
        frame[15] = 0x78;
        frame[16] = 16;
        frame[17] = 11;
        xu_put(frame + 19, 8, false, mode == 1 ? 0x1000 : UINT64_C(0x140001100));
        memcpy(frame + 29, "\x0c\x07\x08\x90\x01", 5);
        ut_put32(frame + 36, 32);
        ut_put32(frame + 40, 40);
        xu_put(frame + 44, 8, false, UINT64_C(0x140001000));
        xu_put(frame + 52, 8, false, 16);
        frame[60] = 8;
        xu_put(frame + 61, 8, false, mode == 2 ? 0x2000 : UINT64_C(0x140001200));
        CHECK(xxsym_module_open_memory("pointer.exe", bytes, sizeof(bytes), &options, &module) == XXSYM_OK);
        if (mode == 0)
        {
            CHECK(xxsym_module_get_unwind_info(module, 0x1008, &info) == XXSYM_OK);
            CHECK(info.has_personality && info.has_lsda && info.personality_rva == 0x1100 && info.lsda_rva == 0x1200);
        }
        else
        {
            CHECK(xxsym_module_get_unwind_info(module, 0x1008, &info) == XXSYM_E_BAD_FORMAT);
        }
        CHECK(xxsym_module_release(module) == XXSYM_OK);
    }
    puts("REVIEW_13_OK: personality and LSDA below preferred base rejected; valid RVAs checked");
    return 0;
}

static int ut_review_packed_guard(void)
{
    uint8_t bytes[2048];
    xx_qpe_image image;
    xx_qpe_function function;
    xx_qpe_unwind *unwind = (xx_qpe_unwind *)malloc(sizeof(*unwind));
    xu_record record = {0};
    ut_state input = {0};
    ut_state output = {0};
    xxsym_unwind_context context;
    xu_exec execution = {0};
    uint64_t pc = 0;
    uint64_t sp = 0;
    CHECK(unwind != NULL);
    ut_pe(bytes, 0xaa64);
    ut_put32(bytes + 0x404, 1u | 8u << 2 | 2u << 16 | 1u << 21 | 2u << 23);
    CHECK(xx_qpe_open(bytes, sizeof(bytes), &image) == XX_QCFI_OK);
    CHECK(xx_qpe_find(&image, 0x1004, &function) == XX_QCFI_OK);
    CHECK(xx_qpe_decode(&image, &function, unwind) == XX_QCFI_OK);
    ut_put32(bytes + 0x198, 0); /* Code missing in a partial image. */
    record.image = &image;
    record.pe = unwind;
    input.base = 0x8000;
    ut_set(&input, XXSYM_REG_ARM64_SP, 0x8000);
    ut_set(&input, XXSYM_REG_ARM64_X30, 0x1234);
    ut_context(&context, &input, &output, XXSYM_MACHINE_ARM64);
    execution.ctx = &context;
    execution.machine = XXSYM_MACHINE_ARM64;
    execution.width = 8;
    execution.operations = 1000;
    execution.memory_reads = 100;
    CHECK(xu_execute_pe(&execution, &record, 0x1004, &pc, &sp) == XXSYM_E_UNAVAILABLE);
    free(unwind);
    puts("REVIEW_06_OK: incomplete CR=1 prologue with unavailable code is not treated as a full frame");
    return 0;
}

static int ut_review_x64_epilogues(void)
{
    uint8_t bytes[2048];
    ut_state input = {0};
    ut_state output = {0};
    xxsym_module_options options;
    xxsym_module *module;
    xxsym_unwind_context context;
    xxsym_unwind_result result;
    unsigned mode;
    CHECK(xxsym_module_default_options(&options) == XXSYM_OK);
    options.source_mask = XXSYM_SOURCE_BIT(XXSYM_SOURCE_UNWIND);
    for (mode = 0; mode < 2; ++mode)
    {
        ut_pe(bytes, 0x8664);
        if (mode == 0)
        {
            /* This indexed dispatch occurs with the function frame live. */
            memcpy(bytes + 0x220, "\xff\x24\xc5\x00\x20\x00\x40", 7);
        }
        else
        {
            memcpy(bytes + 0x220, "\xf2\xc3", 2);
        }
        CHECK(xxsym_module_open_memory("epilogues.exe", bytes, sizeof(bytes), &options, &module) == XXSYM_OK);
        input.base = 0x8000;
        xu_put(input.memory + 32, 8, false, 0x7777);
        xu_put(input.memory + 40, 8, false, 0x2222);
        ut_set(&input, XXSYM_REG_X86_RSP, mode ? 0x8028 : 0x8000);
        ut_set(&input, XXSYM_REG_X86_RBP, mode ? 0x7777 : 0xaaaa);
        ut_context(&context, &input, &output, XXSYM_MACHINE_X64);
        context.load_base = UINT64_C(0x140000000);
        context.pc = context.load_base + 0x1020;
        CHECK(xxsym_unwind_step(module, &context, &result) == XXSYM_OK);
        CHECK(result.caller_pc == 0x2222 && result.caller_sp == 0x8030);
        CHECK(xu_uint(output.regs[XXSYM_REG_X86_RBP], 8, false) == 0x7777);
        CHECK(xxsym_module_release(module) == XXSYM_OK);
    }
    puts("X64_EPILOGUE_REGRESSION_OK: indexed dispatch uses metadata; F2 RET uses live SP");
    return 0;
}

static int ut_review(void)
{
    int result = 0;
    result |= ut_review_lookup();
    result |= ut_review_expression();
    result |= ut_review_x86();
    result |= ut_review_rva();
    result |= ut_review_packed_guard();
    result |= ut_review_x64_epilogues();
    return result;
}
