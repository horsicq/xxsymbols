/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "snapshot.h"

typedef struct us_memory
{
    const uint8_t *bytes;
    size_t size;
    uint64_t base;
} us_memory;

static xxsym_status us_read_memory(void *p, uint64_t address, void *buffer, size_t size)
{
    us_memory *m = (us_memory *)p;
    if (address < m->base || address - m->base > m->size || size > m->size - (size_t)(address - m->base))
    {
        return XXSYM_E_UNAVAILABLE;
    }
    memcpy(buffer, m->bytes + (size_t)(address - m->base), size);
    return XXSYM_OK;
}

static int ut_snapshot(const char *image, const char *snapshot)
{
    static const xxsym_reg gprs[] = {XXSYM_REG_X86_RAX, XXSYM_REG_X86_RCX, XXSYM_REG_X86_RDX, XXSYM_REG_X86_RBX,
                                     XXSYM_REG_X86_RSP, XXSYM_REG_X86_RBP, XXSYM_REG_X86_RSI, XXSYM_REG_X86_RDI,
                                     XXSYM_REG_X86_R8,  XXSYM_REG_X86_R9,  XXSYM_REG_X86_R10, XXSYM_REG_X86_R11,
                                     XXSYM_REG_X86_R12, XXSYM_REG_X86_R13, XXSYM_REG_X86_R14, XXSYM_REG_X86_R15};
    static const unsigned nonvol[] = {3, 5, 6, 7, 12, 13, 14, 15};
    us_header *h = (us_header *)malloc(sizeof(*h));
    us_memory memory;
    FILE *f = fopen(snapshot, "rb");
    uint8_t *bytes;
    xxsym_module *m = NULL;
    xxsym_module_options o;
    xxsym_unwind_context c;
    xxsym_unwind_result result;
    xxsym_status status;
    ut_state in = {0};
    ut_state output = {0};
    unsigned i;
    unsigned j;
    unsigned regs = 0;
    unsigned walk = 0;
    xxsym_machine machine;
    CHECK(f && h);
    CHECK(fread(h, sizeof(*h), 1, f) == 1 && h->magic == 0x55534e31 && h->count > 0 && h->count < 64 &&
          h->stack_size <= 1024 * 1024);
    bytes = (uint8_t *)malloc(h->stack_size);
    CHECK(bytes && fread(bytes, h->stack_size, 1, f) == 1);
    fclose(f);
    memory.bytes = bytes;
    memory.size = h->stack_size;
    memory.base = h->stack_base;
    machine = h->machine == 0x8664 ? XXSYM_MACHINE_X64 : XXSYM_MACHINE_X86;
    CHECK(xxsym_module_default_options(&o) == XXSYM_OK);
    o.source_mask = XXSYM_SOURCE_BIT(XXSYM_SOURCE_UNWIND);
    o.has_load_base = true;
    o.load_base = h->image_base;
    status = xxsym_module_open_file(image, &o, &m);
    if (status != XXSYM_OK)
    {
        fprintf(stderr, "snapshot module open: %d\n", (int)status);
        return 1;
    }
    for (i = 0; i < 16; ++i)
    {
        ut_set(&in, gprs[i], h->frames[0].gpr[i]);
    }
    ut_set(&in, XXSYM_REG_X86_RIP, h->frames[0].pc);
    if (machine == XXSYM_MACHINE_X64)
    {
        for (i = 0; i < 16; ++i)
        {
            xxsym_reg_desc d;
            CHECK(xxsym_reg_from_dwarf(machine, 17 + i, &d) == XXSYM_OK);
            memcpy(in.regs[d.reg], h->frames[0].xmm[i], 16);
            in.present[d.reg] = true;
        }
    }
    ut_context(&c, &in, &output, machine);
    c.load_base = h->image_base;
    c.pc = h->frames[0].pc;
    c.read_memory = us_read_memory;
    c.memory_user = &memory;
    for (i = 0; i < h->count; ++i)
    {
        xxsym_unwind_info info;
        uint64_t expected_pc = h->frames[i + 1].pc;
        uint64_t expected_sp = h->frames[i + 1].sp;
        status = xxsym_unwind_step(m, &c, &result);
        if (status != XXSYM_OK)
        {
            fprintf(stderr, "SNAPSHOT_FAIL frame=%u rva=%" PRIx64 " status=%d\n", i, c.pc - c.load_base, (int)status);
            if (xxsym_module_get_unwind_info(m, c.pc - c.load_base, &info) == XXSYM_OK)
            {
                fprintf(stderr, "kind=%d frame=%" PRIu64 " program=%s\n", (int)info.kind, info.frame_size,
                        info.frame_program ? info.frame_program : "");
            }
            return 1;
        }
        if (result.caller_pc != expected_pc || result.caller_sp != expected_sp)
        {
            fprintf(stderr, "SNAPSHOT_FAIL frame=%u pc=%" PRIx64 "/%" PRIx64 " sp=%" PRIx64 "/%" PRIx64 "\n", i,
                    result.caller_pc, expected_pc, result.caller_sp, expected_sp);
            return 1;
        }
        for (j = 0; j < (machine == XXSYM_MACHINE_X64 ? 8u : 4u); ++j)
        {
            unsigned reg = nonvol[j];
            uint64_t actual = xu_uint(output.regs[gprs[reg]], machine == XXSYM_MACHINE_X64 ? 8 : 4, false);
            if (actual != h->frames[i + 1].gpr[reg])
            {
                fprintf(stderr, "SNAPSHOT_REG_FAIL frame=%u reg=%u actual=%" PRIx64 " expected=%" PRIx64 "\n", i, reg,
                        actual, h->frames[i + 1].gpr[reg]);
                if (xxsym_module_get_unwind_info(m, c.pc - c.load_base, &info) == XXSYM_OK)
                {
                    fprintf(stderr, "kind=%d frame=%" PRIu64 " program=%s\n", (int)info.kind, info.frame_size,
                            info.frame_program ? info.frame_program : "");
                }
                return 1;
            }
            ++regs;
        }
        if (machine == XXSYM_MACHINE_X64)
        {
            for (j = 6; j < 16; ++j)
            {
                xxsym_reg_desc d;
                CHECK(xxsym_reg_from_dwarf(machine, 17 + j, &d) == XXSYM_OK);
                if (memcmp(output.regs[d.reg], h->frames[i + 1].xmm[j], 16))
                {
                    fprintf(stderr, "SNAPSHOT_XMM_FAIL frame=%u xmm=%u\n", i, j);
                    return 1;
                }
                ++regs;
            }
        }
        for (j = 0; j < h->walk_count; ++j)
        {
            if (h->walk_pc[j] == expected_pc && h->walk_sp[j] == expected_sp)
            {
                ++walk;
                break;
            }
        }
        in = output;
        memset(&output, 0, sizeof(output));
        c.pc = result.caller_pc;
        c.pc_is_return_address = true;
    }
    CHECK(walk == h->count);
    printf("SNAPSHOT_OK: %s frames=%u return_addresses=%u callee_saved_registers=%u StackWalk64=%u\n", image, h->count,
           h->count, regs, walk);
    xxsym_module_release(m);
    free(bytes);
    free(h);
    return 0;
}
