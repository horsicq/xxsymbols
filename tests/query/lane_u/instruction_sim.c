/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
/* Test-only forward ISA model. It never uses unwind operands to construct
 * registers or stack contents. LLVM supplies instruction lengths; instruction
 * operands below are decoded directly from the executable bytes. */
#define IS_STACK_SIZE (2u * 1024u * 1024u)
#define IS_STACK_BASE UINT64_C(0x10000000)
#define IS_ENTRY_SP (IS_STACK_BASE + IS_STACK_SIZE - 256)
#define IS_RETURN UINT64_C(0x12345678)
#if defined(_WIN64) && defined(_MSC_VER)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

typedef struct is_state
{
    uint8_t regs[313][16];
    uint8_t memory[IS_STACK_SIZE];
    bool saved[313];
    bool frame[313];
    bool signed_lr;
    bool probe;
} is_state;

typedef struct is_instruction
{
    uint32_t rva;
    unsigned length;
} is_instruction;

typedef struct is_counts
{
    size_t functions;
    size_t skipped;
    size_t prologue;
    size_t body;
    size_t epilogue;
    size_t mismatches;
    size_t unsupported;
    size_t registers;
    size_t oracle_agree;
    size_t oracle_disagree;
    size_t oracle_fault;
    uint8_t *native_image;
} is_counts;

static xxsym_status is_read(void *user, xxsym_reg_desc reg, void *bytes, size_t size)
{
    is_state *state = (is_state *)user;
    if ((unsigned)reg.reg >= 313 || reg.bit_offset / 8 + size > 16)
    {
        return XXSYM_E_UNAVAILABLE;
    }
    memcpy(bytes, state->regs[reg.reg] + reg.bit_offset / 8, size);
    return XXSYM_OK;
}

static xxsym_status is_write(void *user, xxsym_reg_desc reg, const void *bytes, size_t size)
{
    is_state *state = (is_state *)user;
    if ((unsigned)reg.reg >= 313 || reg.bit_offset / 8 + size > 16)
    {
        return XXSYM_E_UNAVAILABLE;
    }
    memcpy(state->regs[reg.reg] + reg.bit_offset / 8, bytes, size);
    return XXSYM_OK;
}

static xxsym_status is_memory(void *user, uint64_t address, void *bytes, size_t size)
{
    is_state *state = (is_state *)user;
    if (address < IS_STACK_BASE || address - IS_STACK_BASE > IS_STACK_SIZE ||
        size > IS_STACK_SIZE - (size_t)(address - IS_STACK_BASE))
    {
        return XXSYM_E_UNAVAILABLE;
    }
    memcpy(bytes, state->memory + (size_t)(address - IS_STACK_BASE), size);
    return XXSYM_OK;
}

static uint64_t is_get(const is_state *state, xxsym_reg reg)
{
    return xu_uint(state->regs[reg], 8, false);
}

static void is_set(is_state *state, xxsym_reg reg, uint64_t value)
{
    xu_put(state->regs[reg], 8, false, value);
}

static uint64_t is_token(unsigned reg)
{
    return UINT64_C(0x50000000) + (uint64_t)reg * 0x1010;
}

static void is_init(is_state *state, bool arm)
{
    unsigned i;
    memset(state, 0, sizeof(*state));
    memset(state->memory, 0xcc, sizeof(state->memory));
    for (i = 0; i < 313; ++i)
    {
        is_set(state, (xxsym_reg)i, is_token(i));
        xu_put(state->regs[i] + 8, 8, false, ~is_token(i));
    }
    is_set(state, arm ? XXSYM_REG_ARM64_SP : XXSYM_REG_X86_RSP, IS_ENTRY_SP);
    is_set(state, XXSYM_REG_ARM64_X30, IS_RETURN);
    xu_put(state->memory + (size_t)(IS_ENTRY_SP - IS_STACK_BASE), 8, false, IS_RETURN);
}

static bool is_transfer(is_state *state, xxsym_reg reg, uint64_t address, unsigned width, bool load)
{
    if (state->probe)
    {
        return true;
    }
    if (address < IS_STACK_BASE || address - IS_STACK_BASE > IS_STACK_SIZE ||
        width > IS_STACK_SIZE - (size_t)(address - IS_STACK_BASE))
    {
        return false;
    }
    if (load)
    {
        memcpy(state->regs[reg], state->memory + (size_t)(address - IS_STACK_BASE), width);
    }
    else
    {
        memcpy(state->memory + (size_t)(address - IS_STACK_BASE), state->regs[reg], width);
        state->saved[reg] = true;
    }
    return true;
}

static int64_t is_sign(uint32_t value, unsigned bits)
{
    return (int64_t)(value ^ (1u << (bits - 1))) - (int64_t)(1u << (bits - 1));
}

/* Return 0 for outside the supported prologue/epilogue ISA, 1 for an
 * instruction, 2 for a return or tail branch. */
static int is_arm(is_state *state, uint32_t word, bool epilogue)
{
    unsigned rt = word & 31;
    unsigned rn = (word >> 5) & 31;
    unsigned rt2 = (word >> 10) & 31;
    uint64_t sp = is_get(state, XXSYM_REG_ARM64_SP);
    if (word == 0xd65f03c0 || (epilogue && ((word & 0xfc000000) == 0x14000000 || (word & 0xfffffc1f) == 0xd61f0000)))
    {
        return epilogue ? 2 : 0;
    }
    if (word == 0xd503201f)
    {
        return 1;
    }
    if (word == 0xd503237f || word == 0xd50323ff)
    {
        state->signed_lr = !state->signed_lr;
        return 1;
    }
    if ((word & 0x9f000000) == 0x91000000 && rn == 31 && (rt == 31 || rt == 29))
    {
        uint64_t amount = (uint64_t)((word >> 10) & 4095) << ((word & 0x400000) ? 12 : 0);
        bool subtract = (word & 0x40000000) != 0;
        if (epilogue && subtract)
        {
            return 0;
        }
        is_set(state, rt == 31 ? XXSYM_REG_ARM64_SP : XXSYM_REG_ARM64_X29, subtract ? sp - amount : sp + amount);
        if (rt == 29)
        {
            state->frame[XXSYM_REG_ARM64_X29] = true;
        }
        return 1;
    }
    if (epilogue && ((word & 0xff8003ff) == 0x910003bf || (word & 0xff8003ff) == 0xd10003bf))
    {
        uint64_t amount = (uint64_t)((word >> 10) & 4095) << ((word & 0x400000) ? 12 : 0);
        uint64_t fp = is_get(state, XXSYM_REG_ARM64_X29);
        is_set(state, XXSYM_REG_ARM64_SP, (word & 0x40000000) ? fp - amount : fp + amount);
        return 1;
    }
    if ((word & 0x3a000000) == 0x28000000 && rn == 31)
    {
        unsigned mode = (word >> 23) & 3;
        unsigned opc = word >> 30;
        bool fp = (word & 0x04000000) != 0;
        bool load = (word & 0x00400000) != 0;
        unsigned width = fp ? (4u << opc) : ((word & 0x80000000) ? 8u : 4u);
        int64_t displacement = is_sign((word >> 15) & 127, 7) * width;
        uint64_t address = sp;
        xxsym_reg reg = (xxsym_reg)((fp ? XXSYM_REG_ARM64_V0 : XXSYM_REG_ARM64_X0) + rt);
        xxsym_reg reg2 = (xxsym_reg)((fp ? XXSYM_REG_ARM64_V0 : XXSYM_REG_ARM64_X0) + rt2);
        if (load != epilogue || !mode || width > 16)
        {
            return 0;
        }
        if (mode != 1)
        {
            address = (uint64_t)((int64_t)sp + displacement);
        }
        if (!is_transfer(state, reg, address, width, load) || !is_transfer(state, reg2, address + width, width, load))
        {
            return 0;
        }
        if (mode != 2)
        {
            is_set(state, XXSYM_REG_ARM64_SP, (uint64_t)((int64_t)sp + displacement));
        }
        return 1;
    }
    if ((word & 0x3b000000) == 0x39000000 || (word & 0x3b200000) == 0x38000000)
    {
        bool load = (word & 0x00400000) != 0;
        bool fp = (word & 0x04000000) != 0;
        unsigned width = 1u << (word >> 30);
        unsigned mode = (word >> 10) & 3;
        int64_t displacement;
        uint64_t address;
        xxsym_reg reg = (xxsym_reg)((fp ? XXSYM_REG_ARM64_V0 : XXSYM_REG_ARM64_X0) + rt);
        if (rn != 31 || load != epilogue)
        {
            return 0;
        }
        if (fp && (word & 0x00800000))
        {
            width = 16;
        }
        if (word & 0x01000000)
        {
            displacement = (int64_t)((word >> 10) & 4095) * width;
            mode = 0;
        }
        else
        {
            displacement = is_sign((word >> 12) & 511, 9);
        }
        address = mode == 1 ? sp : (uint64_t)((int64_t)sp + displacement);
        if (!is_transfer(state, reg, address, width, load))
        {
            return 0;
        }
        if (mode == 1 || mode == 3)
        {
            is_set(state, XXSYM_REG_ARM64_SP, (uint64_t)((int64_t)sp + displacement));
        }
        return 1;
    }
    return 0;
}

static xxsym_reg is_gpr(unsigned number)
{
    static const xxsym_reg regs[] = {XXSYM_REG_X86_RAX, XXSYM_REG_X86_RCX, XXSYM_REG_X86_RDX, XXSYM_REG_X86_RBX,
                                     XXSYM_REG_X86_RSP, XXSYM_REG_X86_RBP, XXSYM_REG_X86_RSI, XXSYM_REG_X86_RDI,
                                     XXSYM_REG_X86_R8,  XXSYM_REG_X86_R9,  XXSYM_REG_X86_R10, XXSYM_REG_X86_R11,
                                     XXSYM_REG_X86_R12, XXSYM_REG_X86_R13, XXSYM_REG_X86_R14, XXSYM_REG_X86_R15};
    return regs[number & 15];
}

static xxsym_reg is_xmm(unsigned number)
{
    xxsym_reg_desc descriptor;
    if (xxsym_reg_from_dwarf(XXSYM_MACHINE_X64, 17 + number, &descriptor) != XXSYM_OK)
    {
        return XXSYM_REG_NONE;
    }
    return descriptor.reg;
}

static int is_x64(is_state *state, const uint8_t *bytes, unsigned length, bool epilogue)
{
    unsigned at = 0;
    unsigned rex = 0;
    unsigned prefix = 0;
    unsigned op;
    uint64_t sp = is_get(state, XXSYM_REG_X86_RSP);
    if (!length || length > 15)
    {
        return 0;
    }
    while (at < length && (bytes[at] == 0x66 || bytes[at] == 0xf2 || bytes[at] == 0xf3))
    {
        prefix = bytes[at++];
    }
    if (at < length && bytes[at] >= 0x40 && bytes[at] <= 0x4f)
    {
        rex = bytes[at++];
    }
    if (at >= length)
    {
        return 0;
    }
    op = bytes[at++];
    if (epilogue && (op == 0xc3 || op == 0xc2 || op == 0xe9 || op == 0xeb ||
                     (op == 0xff && at < length && (bytes[at] & 0x38) == 0x20)))
    {
        return 2;
    }
    if (op == 0x90)
    {
        return 1;
    }
    if (epilogue && op == 0x0f && at + 1 < length && bytes[at] >= 0x90 && bytes[at] <= 0x9f &&
        (bytes[at + 1] & 0xc7) == 0xc0)
    {
        return 1; /* SETcc to AL changes only a volatile return value. */
    }
    if (epilogue && op == 0x0f && at + 1 < length && bytes[at] >= 0x40 && bytes[at] <= 0x4f &&
        (bytes[at + 1] & 0xc0) == 0xc0)
    {
        unsigned destination = ((bytes[at + 1] >> 3) & 7) + ((rex & 4) ? 8 : 0);
        if (destination <= 2 || (destination >= 8 && destination <= 11))
        {
            return 1; /* Conditional move of a volatile return value. */
        }
    }
    if (epilogue && (op == 0x0b || op == 0x33) && at < length && (bytes[at] & 0xf8) == 0xc0 && !(rex & 4))
    {
        return 1; /* Volatile return-value calculation interleaved with restores. */
    }
    /* Register comparisons only change flags. They may separate a volatile
     * stack alias (LEA R11, [RSP+...]) from the subsequent teardown. */
    if (epilogue && (op == 0x39 || op == 0x3b || op == 0x85) && at < length && (bytes[at] & 0xc0) == 0xc0)
    {
        return 1;
    }
    if ((!epilogue && op >= 0x50 && op <= 0x57) || (epilogue && op >= 0x58 && op <= 0x5f))
    {
        xxsym_reg reg = is_gpr((op & 7) + ((rex & 1) ? 8 : 0));
        uint64_t address = epilogue ? sp : sp - 8;
        if (!is_transfer(state, reg, address, 8, epilogue))
        {
            return 0;
        }
        is_set(state, XXSYM_REG_X86_RSP, epilogue ? sp + 8 : sp - 8);
        return 1;
    }
    if ((op == 0x81 || op == 0x83) && at < length && (rex & 8))
    {
        unsigned modrm = bytes[at++];
        int64_t amount = op == 0x83 ? (int8_t)bytes[at] : (int32_t)xu_uint(bytes + at, 4, false);
        if (modrm == 0xec && !epilogue)
        {
            is_set(state, XXSYM_REG_X86_RSP, (uint64_t)((int64_t)sp - amount));
            return 1;
        }
        if (modrm == 0xc4 && epilogue)
        {
            is_set(state, XXSYM_REG_X86_RSP, (uint64_t)((int64_t)sp + amount));
            return 1;
        }
        return 0;
    }
    if (!epilogue && op >= 0xb8 && op <= 0xbf && (op != 0xbc || (rex & 1)))
    {
        is_set(state, is_gpr(op - 0xb8 + ((rex & 1) ? 8 : 0)), xu_uint(bytes + at, length - at, false));
        return 1;
    }
    if (op == 0x89 || op == 0x8b || op == 0x8d || op == 0x0f)
    {
        bool simd = op == 0x0f;
        unsigned sub = simd && at < length ? bytes[at++] : 0;
        unsigned modrm;
        unsigned mod;
        unsigned rn;
        unsigned rm;
        xxsym_reg reg;
        xxsym_reg base;
        uint64_t address;
        int64_t displacement = 0;
        bool load = op == 0x8b || (simd && (sub == 0x10 || sub == 0x28 || sub == 0x6f));
        unsigned width = simd ? 16 : ((rex & 8) ? 8u : 4u);
        if (at >= length ||
            (simd && sub != 0x10 && sub != 0x11 && sub != 0x28 && sub != 0x29 && sub != 0x6f && sub != 0x7f))
        {
            return 0;
        }
        (void)prefix;
        modrm = bytes[at++];
        mod = modrm >> 6;
        rn = ((modrm >> 3) & 7) + ((rex & 4) ? 8 : 0);
        rm = (modrm & 7) + ((rex & 1) ? 8 : 0);
        reg = simd ? is_xmm(rn) : is_gpr(rn);
        base = is_gpr(rm);
        if (mod == 3)
        {
            xxsym_reg destination = load ? reg : base;
            xxsym_reg source = load ? base : reg;
            if (simd || op == 0x8d)
            {
                return 0;
            }
            if (epilogue && destination != XXSYM_REG_X86_RSP && destination != XXSYM_REG_X86_RAX &&
                destination != XXSYM_REG_X86_RCX && destination != XXSYM_REG_X86_RDX &&
                destination != XXSYM_REG_X86_R8 && destination != XXSYM_REG_X86_R9 &&
                destination != XXSYM_REG_X86_R10 && destination != XXSYM_REG_X86_R11)
            {
                return 0;
            }
            memcpy(state->regs[destination], state->regs[source], width);
            if (source == XXSYM_REG_X86_RSP)
            {
                state->frame[destination] = true;
            }
            return 1;
        }
        if ((rm & 7) == 4)
        {
            unsigned sib;
            if (at >= length)
            {
                return 0;
            }
            sib = bytes[at++];
            if ((sib & 0x38) != 0x20 || (rex & 2))
            {
                return 0;
            }
            rm = (sib & 7) + ((rex & 1) ? 8 : 0);
            base = is_gpr(rm);
        }
        if (!mod && (rm & 7) == 5)
        {
            return 0;
        }
        if (mod == 1)
        {
            displacement = (int8_t)bytes[at];
        }
        if (mod == 2)
        {
            displacement = (int32_t)xu_uint(bytes + at, 4, false);
        }
        address = (uint64_t)((int64_t)is_get(state, base) + displacement);
        if (op == 0x8d)
        {
            is_set(state, reg, address);
            if (base == XXSYM_REG_X86_RSP)
            {
                state->frame[reg] = true;
            }
            return 1;
        }
        if (epilogue && !load)
        {
            /* Ignore body stores interleaved with teardown. The model tracks
             * the ABI-preserved save area, not heap objects or body locals. */
            return 1;
        }
        else if (load != epilogue)
        {
            return 0;
        }
        return is_transfer(state, reg, address, width, load) ? 1 : 0;
    }
    return 0;
}

static int is_execute(is_state *state, const xx_qpe_image *image, const is_instruction *instruction, bool epilogue)
{
    const uint8_t *bytes = xx_qpe_rva(image, instruction->rva, instruction->length);
    if (!bytes)
    {
        return 0;
    }
    if (image->machine == 0xaa64)
    {
        return instruction->length == 4 ? is_arm(state, (uint32_t)xu_uint(bytes, 4, false), epilogue) : 0;
    }
    return is_x64(state, bytes, instruction->length, epilogue);
}

#if defined(_WIN64) && defined(_MSC_VER)
static uint64_t is_native_address(const is_state *state, uint64_t address, bool to_native)
{
    uint64_t native = (uint64_t)(uintptr_t)state->memory;
    uint64_t from = to_native ? IS_STACK_BASE : native;
    uint64_t to = to_native ? native : IS_STACK_BASE;
    return address >= from && address - from < IS_STACK_SIZE ? address - from + to : address;
}
#endif

/* Ask Windows only on mismatches. This distinguishes bad input metadata from
 * disagreement with the platform executor without executing corpus code. */
static int is_native_compare(const xx_qpe_function *function, const is_state *state, const is_state *output,
                             uint32_t pc, const xxsym_unwind_result *result, is_counts *counts)
{
#if defined(_WIN64) && defined(_MSC_VER)
    static const size_t offsets[] = {
        offsetof(CONTEXT, Rax), offsetof(CONTEXT, Rcx), offsetof(CONTEXT, Rdx), offsetof(CONTEXT, Rbx),
        offsetof(CONTEXT, Rsp), offsetof(CONTEXT, Rbp), offsetof(CONTEXT, Rsi), offsetof(CONTEXT, Rdi),
        offsetof(CONTEXT, R8),  offsetof(CONTEXT, R9),  offsetof(CONTEXT, R10), offsetof(CONTEXT, R11),
        offsetof(CONTEXT, R12), offsetof(CONTEXT, R13), offsetof(CONTEXT, R14), offsetof(CONTEXT, R15)};
    CONTEXT context = {0};
    RUNTIME_FUNCTION native_function;
    PVOID handler_data = NULL;
    DWORD64 establisher = 0;
    unsigned i;
    bool same = true;
    if (!counts->native_image)
    {
        return -1;
    }
    context.ContextFlags = CONTEXT_FULL;
    for (i = 0; i < 16; ++i)
    {
        uint64_t value = is_native_address(state, is_get(state, is_gpr(i)), true);
        memcpy((uint8_t *)&context + offsets[i], &value, 8);
        memcpy((uint8_t *)&context.Xmm0 + i * 16, state->regs[is_xmm(i)], 16);
    }
    context.Rip = (DWORD64)(uintptr_t)counts->native_image + pc;
    native_function.BeginAddress = function->begin;
    native_function.EndAddress = function->end;
    native_function.UnwindData = function->unwind;
    __try
    {
        (void)RtlVirtualUnwind(UNW_FLAG_NHANDLER, (DWORD64)(uintptr_t)counts->native_image, context.Rip,
                               &native_function, &context, &handler_data, &establisher, NULL);
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        if (counts->oracle_fault < 8)
        {
            printf("NATIVE_FAULT fn=%x pc=%x input_sp=%" PRIx64 "\n", function->begin, pc,
                   is_get(state, XXSYM_REG_X86_RSP));
        }
        return -1;
    }
    if (context.Rip != result->caller_pc || is_native_address(state, context.Rsp, false) != result->caller_sp)
    {
        same = false;
    }
    for (i = 0; i < 16; ++i)
    {
        uint64_t value;
        if (i != 3 && i != 5 && i != 6 && i != 7 && i < 12)
        {
            continue;
        }
        memcpy(&value, (const uint8_t *)&context + offsets[i], 8);
        if (is_native_address(state, value, false) != is_get(output, is_gpr(i)))
        {
            same = false;
        }
    }
    for (i = 6; i < 16; ++i)
    {
        if (memcmp((const uint8_t *)&context.Xmm0 + i * 16, output->regs[is_xmm(i)], 16))
        {
            same = false;
        }
    }
    if (!same && counts->oracle_disagree < 30)
    {
        printf("NATIVE_DIFF fn=%x pc=%x native_pc=%" PRIx64 " native_sp=%" PRIx64 "\n", function->begin, pc,
               (uint64_t)context.Rip, is_native_address(state, context.Rsp, false));
    }
    return same ? 1 : 0;
#else
    (void)function;
    (void)state;
    (void)output;
    (void)pc;
    (void)result;
    (void)counts;
    return -1;
#endif
}

static bool is_check(xxsym_module *module, const xx_qpe_image *image, const xx_qpe_function *function,
                     const is_state *state, is_state *output, uint32_t pc, unsigned phase, is_counts *counts)
{
    xxsym_unwind_context context = {0};
    xxsym_unwind_result result;
    xxsym_status status;
    bool arm = image->machine == 0xaa64;
    bool match = true;
    unsigned i;
    unsigned bad_reg = 0;
    context.struct_size = sizeof(context);
    context.pc = image->image_base + pc;
    context.load_base = image->image_base;
    context.input.read = is_read;
    context.input.user = (void *)state;
    context.output.write = is_write;
    context.output.user = output;
    context.read_memory = is_memory;
    context.memory_user = (void *)state;
    memset(output->regs, 0, sizeof(output->regs));
    status = xxsym_unwind_step(module, &context, &result);
    if (status == XXSYM_E_UNSUPPORTED && state->signed_lr)
    {
        ++counts->unsupported;
        return true;
    }
    if (phase == 0)
    {
        ++counts->prologue;
    }
    else if (phase == 1)
    {
        ++counts->body;
    }
    else
    {
        ++counts->epilogue;
    }
    if (status != XXSYM_OK || result.caller_pc != IS_RETURN || result.caller_sp != IS_ENTRY_SP + (arm ? 0u : 8u))
    {
        match = false;
    }
    if (status == XXSYM_OK)
    {
        for (i = 0; i < (arm ? 20u : 18u); ++i)
        {
            static const unsigned nonvolatile[] = {3, 5, 6, 7, 12, 13, 14, 15};
            xxsym_reg reg = arm ? (xxsym_reg)(i < 12 ? XXSYM_REG_ARM64_X19 + i : XXSYM_REG_ARM64_V8 + i - 12)
                                : (i < 8 ? is_gpr(nonvolatile[i]) : is_xmm(i - 2));
            uint64_t wanted = reg == XXSYM_REG_ARM64_X30 ? IS_RETURN : is_token((unsigned)reg);
            ++counts->registers;
            if (is_get(output, reg) != wanted ||
                (!arm && i >= 8 && xu_uint(output->regs[reg] + 8, 8, false) != ~wanted))
            {
                match = false;
                bad_reg = (unsigned)reg;
            }
        }
    }
    if (!match)
    {
        if (!arm)
        {
            int oracle = is_native_compare(function, state, output, pc, &result, counts);
            if (oracle == 1)
            {
                ++counts->oracle_agree;
            }
            else if (oracle == 0)
            {
                ++counts->oracle_disagree;
            }
            else
            {
                ++counts->oracle_fault;
            }
        }
        if (counts->mismatches < 30)
        {
            printf("MISMATCH fn=%x pc=%x phase=%u status=%d sp=%" PRIx64 " pc_out=%" PRIx64 " reg=%u\n",
                   function->begin, pc, phase, (int)status, result.caller_sp, result.caller_pc, bad_reg);
        }
        ++counts->mismatches;
    }
    return match;
}

static size_t is_lower(const is_instruction *instructions, size_t count, uint32_t pc)
{
    size_t lo = 0;
    size_t hi = count;
    while (lo < hi)
    {
        size_t mid = lo + (hi - lo) / 2;
        if (instructions[mid].rva < pc)
        {
            lo = mid + 1;
        }
        else
        {
            hi = mid;
        }
    }
    return lo;
}

static int ut_simulate(const char *path, const char *instruction_path)
{
    FILE *stream;
    xx_io_device *device;
    int64_t size;
    uint8_t *bytes;
    xx_qpe_image image;
    is_instruction *instructions;
    size_t count = 0;
    size_t capacity = 4000000;
    size_t index;
    is_state *state = (is_state *)malloc(sizeof(*state));
    is_state *body = (is_state *)malloc(sizeof(*body));
    is_state *output = (is_state *)malloc(sizeof(*output));
    is_state *scratch = (is_state *)malloc(sizeof(*scratch));
    xu_record *record = (xu_record *)calloc(1, sizeof(*record));
    xxsym_module *module;
    xxsym_module_info meta = {0};
    xxsym_backend backend = {0};
    xxsym_backend_vtable vtable = {0};
    is_counts counts = {0};
    bool arm;

    CHECK(state && body && output && scratch && record);
    device = xx_io_file_open(path, "rb");
    CHECK(device != NULL);
    size = xx_io_get_size(device);
    CHECK(size > 0 && size < 512 * 1024 * 1024);
    bytes = (uint8_t *)malloc((size_t)size);
    CHECK(bytes != NULL && xx_io_read_at(device, 0, bytes, (size_t)size));
    xx_io_close(device);
    CHECK(xx_qpe_open(bytes, (size_t)size, &image) == XX_QCFI_OK);
    arm = image.machine == 0xaa64;
    CHECK(arm || image.machine == 0x8664);
    if (!arm)
    {
        counts.native_image = (uint8_t *)calloc(image.image_size, 1);
        CHECK(counts.native_image != NULL && image.headers_size <= image.size &&
              image.headers_size <= image.image_size);
        memcpy(counts.native_image, image.bytes, image.headers_size);
        for (index = 0; index < image.count; ++index)
        {
            xx_qpe_section section;
            CHECK(xx_qpe_section_at(&image, index, &section) == XX_QCFI_OK);
            CHECK(section.rva <= image.image_size && section.size <= image.image_size - section.rva);
            memcpy(counts.native_image + section.rva, section.bytes, section.size);
        }
    }
    instructions = (is_instruction *)calloc(capacity, sizeof(*instructions));
    CHECK(instructions != NULL);
    stream = fopen(instruction_path, "r");
    CHECK(stream != NULL);
    while (count < capacity && fscanf(stream, "%x %u", &instructions[count].rva, &instructions[count].length) == 2)
    {
        ++count;
    }
    CHECK(feof(stream) && count < capacity);
    fclose(stream);
    meta.struct_size = sizeof(meta);
    meta.machine = arm ? XXSYM_MACHINE_ARM64 : XXSYM_MACHINE_X64;
    meta.address_size = 8;
    CHECK(xxsym_module_create(&meta, &module) == XXSYM_OK);
    vtable.struct_size = sizeof(vtable);
    vtable.abi_version = XXSYM_QUERY_ABI_VERSION;
    vtable.source = XXSYM_SOURCE_UNWIND;
    vtable.close = ut_close_fake;
    vtable.unwind_info = ut_fake;
    backend.vtable = &vtable;
    backend.state = &record->info;
    CHECK(xxsym_query_attach_backend(module, &backend) == XXSYM_OK);
    record->magic = XU_MAGIC;
    record->image = &image;
    record->pe = (xx_qpe_unwind *)malloc(sizeof(*record->pe));
    CHECK(record->pe != NULL);
    record->info.struct_size = sizeof(record->info);
    record->info.kind = arm ? XXSYM_UNWIND_PE_ARM64 : XXSYM_UNWIND_PE_X64;
    record->info.provider_data = record;
    for (index = 0; index < image.pdata_size / (arm ? 8u : 12u); ++index)
    {
        xx_qpe_function function;
        size_t first;
        size_t last;
        size_t prologue_end;
        size_t setup_end;
        size_t i;
        size_t j;
        size_t planned = 0;
        bool supported = true;
        uint8_t *phases;
        if (xx_qpe_function_at(&image, index, &function) != XX_QCFI_OK ||
            xx_qpe_decode(&image, &function, record->pe) != XX_QCFI_OK)
        {
            ++counts.skipped;
            continue;
        }
        first = is_lower(instructions, count, function.begin);
        last = is_lower(instructions, count, function.end);
        if (first == last || instructions[first].rva != function.begin || record->pe->chained ||
            (arm && record->pe->packed && (record->pe->packed_word & 3) == 2))
        {
            ++counts.skipped;
            printf("SKIP fn=%x reason=fragment_or_missing_code\n", function.begin);
            continue;
        }
        if (arm && !record->pe->packed)
        {
            size_t at = 0;
            while (at < record->pe->arm_code_size)
            {
                xx_qpe_arm_code code;
                if (xx_qpe_arm_decode(record->pe->arm_codes + at, record->pe->arm_code_size - at, &code) != XX_QCFI_OK)
                {
                    supported = false;
                    break;
                }
                if (code.terminal)
                {
                    if (code.op == 0xe5)
                    {
                        supported = false;
                    }
                    break;
                }
                ++planned;
                at += code.size;
            }
        }
        is_init(state, arm);
        prologue_end = first;
        while (supported && prologue_end < last)
        {
            if (!arm && instructions[prologue_end].rva - function.begin >= record->pe->prologue_size)
            {
                break;
            }
            if (arm && !record->pe->packed && prologue_end - first == planned)
            {
                break;
            }
            if (is_execute(state, &image, &instructions[prologue_end], false) != 1)
            {
                if (!arm || !record->pe->packed)
                {
                    supported = false;
                }
                break;
            }
            ++prologue_end;
        }
        if (!supported || prologue_end == last)
        {
            ++counts.skipped;
            printf("SKIP fn=%x reason=prologue_instruction pc=%x\n", function.begin,
                   instructions[prologue_end < last ? prologue_end : first].rva);
            continue;
        }
        memcpy(body, state, sizeof(*body));
        setup_end = prologue_end;
        while (arm && setup_end < last)
        {
            const uint8_t *setup = xx_qpe_rva(&image, instructions[setup_end].rva, 4);
            uint32_t word = setup ? (uint32_t)xu_uint(setup, 4, false) : 0;
            if ((word & 0xff8003ff) != 0xd10003ff)
            {
                break;
            }
            CHECK(is_arm(body, word, false) == 1);
            ++setup_end;
        }
        /* LLVM/MSVC may establish x29 in the described prologue, then probe
         * and allocate a large local area in the body. Decode that real
         * instruction triple rather than deriving SP from unwind metadata. */
        if (arm && setup_end + 2 < last)
        {
            const uint8_t *setup = xx_qpe_rva(&image, instructions[setup_end].rva, 16);
            if (setup)
            {
                uint32_t mov = (uint32_t)xu_uint(setup, 4, false);
                uint32_t call = (uint32_t)xu_uint(setup + 4, 4, false);
                uint32_t sub = (uint32_t)xu_uint(setup + 8, 4, false);
                uint64_t allocation = (uint64_t)((mov >> 5) & 65535) << (((mov >> 21) & 3) * 16);
                size_t extra = 0;
                if ((call & 0xff80001f) == 0xf280000f)
                {
                    allocation |= (uint64_t)((call >> 5) & 65535) << (((call >> 21) & 3) * 16);
                    call = sub;
                    sub = (uint32_t)xu_uint(setup + 12, 4, false);
                    extra = 1;
                }
                if ((mov & 0xff80001f) == 0xd280000f && (call & 0xfc000000) == 0x94000000 && sub == 0xcb2f73ff)
                {
                    is_set(body, XXSYM_REG_ARM64_X15, allocation);
                    is_set(body, XXSYM_REG_ARM64_SP, is_get(body, XXSYM_REG_ARM64_SP) - allocation * 16);
                    setup_end += 3 + extra;
                }
            }
        }
        /* Any value is legal in a saved nonvolatile during the body. Poison
         * those registers so stale input values cannot conceal bad restores.
         * Keep established frame pointers live. */
        for (i = 0; i < 313; ++i)
        {
            if (body->saved[i] && !body->frame[i])
            {
                memset(body->regs[i], 0xa5, sizeof(body->regs[i]));
            }
        }
        phases = (uint8_t *)calloc(last - first, 1);
        CHECK(phases != NULL);
        record->info.range.start_rva = function.begin;
        record->info.range.end_rva = function.end;
        ++counts.functions;
        is_init(state, arm);
        for (i = first; i < prologue_end; ++i)
        {
            (void)is_check(module, &image, &function, state, output, instructions[i].rva, 0, &counts);
            CHECK(is_execute(state, &image, &instructions[i], false) == 1);
        }
        for (i = prologue_end; i < setup_end; ++i)
        {
            (void)is_check(module, &image, &function, state, output, instructions[i].rva, 1, &counts);
            phases[i - first] = 1;
            (void)is_execute(state, &image, &instructions[i], false);
        }
        /* Find teardown sequences from real returns/tail branches. Extend
         * backwards only over loads/pops/SP updates, then simulate forwards. */
        for (i = prologue_end; i < last; ++i)
        {
            memcpy(scratch->regs, body->regs, sizeof(body->regs));
            scratch->probe = true;
            if (is_execute(scratch, &image, &instructions[i], true) != 2)
            {
                continue;
            }
            j = i;
            while (j > prologue_end)
            {
                memcpy(scratch->regs, body->regs, sizeof(body->regs));
                scratch->probe = true;
                if (is_execute(scratch, &image, &instructions[j - 1], true) != 1)
                {
                    break;
                }
                --j;
            }
            /* An interior branch is not necessarily a tail call. Require the
             * forward sequence to reach the original stack and register state. */
            while (j <= i)
            {
                memcpy(scratch, body, sizeof(*scratch));
                supported = true;
                for (size_t k = j; k < i; ++k)
                {
                    if (is_execute(scratch, &image, &instructions[k], true) != 1)
                    {
                        supported = false;
                        break;
                    }
                }
                if (supported && is_get(scratch, arm ? XXSYM_REG_ARM64_SP : XXSYM_REG_X86_RSP) == IS_ENTRY_SP)
                {
                    break;
                }
                ++j;
            }
            if (j > i)
            {
                supported = true;
                continue;
            }
            memcpy(state, body, sizeof(*state));
            if (!arm)
            {
                /* Saved registers may already hold their entry values when
                 * a restricted ABI epilogue begins. Use that legal body
                 * state; separate body checks poison every saved register. */
                for (size_t k = 0; k < 313; ++k)
                {
                    if (state->saved[k] && !state->frame[k])
                    {
                        is_set(state, (xxsym_reg)k, is_token((unsigned)k));
                        xu_put(state->regs[k] + 8, 8, false, ~is_token((unsigned)k));
                    }
                }
            }
            for (; j <= i; ++j)
            {
                if (!phases[j - first])
                {
                    (void)is_check(module, &image, &function, state, output, instructions[j].rva, 2, &counts);
                    phases[j - first] = 1;
                }
                (void)is_execute(state, &image, &instructions[j], true);
            }
        }
        memcpy(state, body, sizeof(*state));
        for (i = prologue_end; i < last; ++i)
        {
            if (!phases[i - first])
            {
                (void)is_check(module, &image, &function, state, output, instructions[i].rva, 1, &counts);
                if (!arm)
                {
                    const uint8_t *code = xx_qpe_rva(&image, instructions[i].rva, instructions[i].length);
                    if (code && instructions[i].length >= 4 && code[0] == 0x48 &&
                        (code[1] == 0x83 || code[1] == 0x81) && (code[2] == 0xec || code[2] == 0xc4))
                    {
                        (void)is_x64(state, code, instructions[i].length, code[2] == 0xc4);
                    }
                }
            }
            else
            {
                memcpy(state->regs, body->regs, sizeof(body->regs));
            }
        }
        free(phases);
    }
    printf("SIMULATION machine=%s functions=%zu skipped=%zu prologue=%zu body=%zu epilogue=%zu mismatches=%zu "
           "unsupported=%zu registers=%zu oracle_agree=%zu oracle_disagree=%zu oracle_fault=%zu\n",
           arm ? "arm64" : "x64", counts.functions, counts.skipped, counts.prologue, counts.body, counts.epilogue,
           counts.mismatches, counts.unsupported, counts.registers, counts.oracle_agree, counts.oracle_disagree,
           counts.oracle_fault);
    CHECK(xxsym_module_release(module) == XXSYM_OK);
    free(record->pe);
    free(record);
    free(instructions);
    free(bytes);
    free(state);
    free(body);
    free(output);
    free(scratch);
    free(counts.native_image);
    return counts.mismatches ? 1 : 0;
}
