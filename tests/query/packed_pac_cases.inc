/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
typedef struct packed_case {
    const char *name;
    uint64_t entry;
    unsigned first, last;
    bool body;
} packed_case;
static const packed_case packed_cases[] = {
    {"packed-pac.exe", PACKED_PAC, 0, 24, false},
    {"packed-pac.exe", PACKED_BODY, 0, 28, true},
    {"packed-fragment.exe", PACKED_FRAGMENT, 12, 24, false}
};
static void packed_state(trace *in, unsigned offset, bool body)
{
    bool saved = offset >= 8 && offset <= (body ? 20u : 16u);
    bool signed_ra = offset >= 4 && offset <= (body ? 24u : 20u);
    state(in, offset, true);
    in->sp = saved ? 0x8000 : 0x8010;
    in->fp = saved && offset >= 12 ? 0x8000 : 0x8010;
    in->lr = signed_ra ? in->signed_pc : in->caller;
    in->key = XXSYM_UNWIND_AUTH_KEY_B;
}
static int packed_legacy(const char *dir, bool dump)
{
    size_t i, count = 0;
    for (i = 0; i < sizeof(packed_cases)/sizeof(packed_cases[0]); ++i)
    {
        const packed_case *p = &packed_cases[i];
        xxsym_module *module = NULL;
        unsigned offset;
        CHECK(open_fixture(dir, p->name, &module) == 0);
        for (offset = p->first; offset <= p->last; offset += 4)
        {
            trace in, out = {0};
            xxsym_unwind_context_ex c;
            xxsym_unwind_result result = {0};
            xxsym_status status;
            packed_state(&in, offset, p->body);
            context(&c, &in, &out, p->entry + offset - p->first);
            result.struct_size = sizeof(result);
            status = xxsym_unwind_step(module, &c.context, &result);
            if (dump)
            {
                printf("LEGACY_PACKED case=%zu offset=%u status=%d pc=%" PRIx64 " sp=%" PRIx64 " writes=%zu\n",
                       i, offset, (int)status, result.caller_pc, result.caller_sp, out.writes);
            }
            CHECK(status == (offset == 0 || offset == p->last ? XXSYM_OK : XXSYM_E_UNSUPPORTED));
            CHECK(in.calls == 0);
            ++count;
        }
        CHECK(xxsym_module_release(module) == XXSYM_OK);
    }
    if (!dump) printf("PACKED_LEGACY: boundaries=%zu unchanged status/outputs; callback calls=0\n", count);
    return 0;
}
static int packed_pac(const char *dir)
{
    size_t i, states = 0, callbacks = 0, stripped = 0;
    for (i = 0; i < sizeof(packed_cases)/sizeof(packed_cases[0]); ++i)
    {
        const packed_case *p = &packed_cases[i];
        xxsym_module *module = NULL;
        xxsym_space *space = NULL;
        unsigned offset, mode;
        CHECK(open_fixture(dir, p->name, &module) == 0);
        CHECK(xxsym_space_create(&space) == XXSYM_OK);
        CHECK(xxsym_space_add_module(space, module, 0x500000, 0x10000, "packed", NULL) == XXSYM_OK);
        for (offset = p->first; offset <= p->last; offset += 4)
        {
            for (mode = 0; mode < 4; ++mode)
            {
                trace in, out = {0};
                xxsym_unwind_context_ex c;
                xxsym_unwind_result_ex result = {0};
                bool signed_ra = offset >= 4 && offset <= (p->body ? 24u : 20u);
                packed_state(&in, offset, p->body);
                if (mode >= 2) in.caller += 0x500000;
                if (mode == 3) in.caller |= UINT64_C(0x0008000000000000);
                in.signed_pc = (mode == 3 ? UINT64_C(0xab40000000000000) : UINT64_C(0xab4d000000000000)) | in.caller;
                in.stack[1] = in.signed_pc;
                in.lr = signed_ra ? in.signed_pc : in.caller;
                context(&c, &in, &out, p->entry + offset - p->first + (mode >= 2 ? 0x500000u : 0u));
                if (mode & 1) c.authenticate_return_address = NULL;
                if (mode == 3) c.pac_va_bits = 52;
                result.struct_size = sizeof(result);
                CHECK((mode >= 2 ? xxsym_space_unwind_step_ex(space, &c, &result) :
                       xxsym_unwind_step_ex(module, &c, &result)) == XXSYM_OK);
                CHECK(result.result.caller_pc == in.caller && result.result.caller_sp == 0x8010);
                CHECK(out.pc == in.caller && out.lr == in.caller && out.sp == 0x8010 && out.fp == 0x8010);
                CHECK(result.flags == (signed_ra ? (mode & 1 ? XXSYM_UNWIND_RA_STRIPPED : XXSYM_UNWIND_RA_AUTHENTICATED) : 0u));
                CHECK(in.calls == (signed_ra && !(mode & 1) ? 1u : 0u));
                callbacks += in.calls;
                stripped += result.flags == XXSYM_UNWIND_RA_STRIPPED;
                ++states;
            }
        }
        {
            trace in, out = {0};
            xxsym_unwind_context_ex c;
            xxsym_unwind_result_ex result = {0};
            packed_state(&in, 16, p->body);
            context(&c, &in, &out, p->entry + 16 - p->first);
            in.error = XXSYM_E_IO;
            result.struct_size = sizeof(result);
            CHECK(xxsym_unwind_step_ex(module, &c, &result) == XXSYM_E_IO);
            CHECK(out.writes == 0 && result.flags == 0 && in.calls == 1);
        }
        CHECK(xxsym_space_release(space) == XXSYM_OK);
        CHECK(xxsym_module_release(module) == XXSYM_OK);
    }
    CHECK(packed_legacy(dir, false) == 0);
    printf("PACKED_PAC: boundaries=19 states=%zu authenticated=%zu stripped=%zu mismatches=0; Flag=1/2, default/52 VA bits, callback failures=3\n",
           states, callbacks, stripped);
    return 0;
}
