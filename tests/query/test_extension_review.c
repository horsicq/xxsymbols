/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "../../src/query/xxsym_query_backend.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
/* Exercise the exact production PDB builder with controlled decoded records.
 * Rename its two external entry points; every static helper stays unchanged. */
#define xxsym_pdb_query_open review_pdb_open
#define xxsym_s_pdb_frame_location review_pdb_frame_location
#include "../../src/query/pdb/xxsym_pdb_query.c"
#undef xxsym_pdb_query_open
#undef xxsym_s_pdb_frame_location

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", test, __LINE__, #x); return 1; } } while (0)
static const char *test;
static void close_noop(void *p) { (void)p; }
static xxsym_status sym(void *p, uint64_t pc, const xxsym_query_filter *f, xxsym_symbol_info *out)
{
    (void)p; (void)f;
    if (pc < 16 || pc >= 32) return XXSYM_E_NOT_FOUND;
    memset(out, 0, sizeof(*out));
    out->kind = XXSYM_SYM_PUBLIC;
    out->id = XXSYM_MAKE_ID(XXSYM_SOURCE_PDB, 1);
    out->rva = 16; out->size = 16; out->name = "target";
    return XXSYM_OK;
}
static xxsym_status name(void *p, const char *n, uint32_t f, xxsym_symbol_info *out)
{ (void)n; (void)f; return sym(p, 16, NULL, out); }
static xxsym_status line(void *p, uint64_t pc, xxsym_line_info *out)
{
    (void)p; (void)pc;
    memset(out, 0, sizeof(*out));
    out->struct_size = sizeof(*out); out->file = "test.c"; out->line = 7;
    out->range.start_rva = 16; out->range.end_rva = 32;
    return XXSYM_OK;
}
static xxsym_status symbols(void *p, const xxsym_query_filter *f, xxsym_symbol_fn cb, void *u)
{ xxsym_symbol_info s; (void)f; sym(p, 16, NULL, &s); return cb(u, &s); }
static xxsym_status aliases(void *p, uint64_t pc, xxsym_symbol_fn cb, void *u)
{ (void)pc; return symbols(p, NULL, cb, u); }
static xxsym_status lines(void *p, const xxsym_query_filter *f, xxsym_line_fn cb, void *u)
{ xxsym_line_info l; (void)f; line(p, 16, &l); return cb(u, &l); }
static xxsym_status reverse(void *p, const char *file, uint32_t n, uint32_t f, xxsym_line_fn cb, void *u)
{ (void)file; (void)n; (void)f; return lines(p, NULL, cb, u); }
static xxsym_status got_symbol(void *u, const xxsym_space_symbol_info *s)
{
    if (s->struct_size != sizeof(*s)) return XXSYM_E_BAD_FORMAT;
    if (s->symbol.va != 0x10010 || strcmp(s->symbol.module_name, "mapped")) return XXSYM_E_BAD_FORMAT;
    ++*(unsigned *)u; return XXSYM_OK;
}
static xxsym_status got_line(void *u, const xxsym_space_line_info *l)
{
    if (l->struct_size != sizeof(*l)) return XXSYM_E_BAD_FORMAT;
    if (l->line.start_va != 0x10010 || l->line.end_va != 0x10020) return XXSYM_E_BAD_FORMAT;
    ++*(unsigned *)u; return XXSYM_OK;
}
static int mapping(void)
{
    xxsym_module_info info = {0}; xxsym_module *m; xxsym_space *s;
    xxsym_mapping_id id; xxsym_backend_vtable v = {0}; xxsym_backend b = {0};
    xxsym_symbol_info out; xxsym_line_info l; xxsym_space_line_info next;
    xxsym_query_filter f = {0}; unsigned count = 0;
    bool missing = !strncmp(test, "capability", 10);
    info.struct_size = sizeof(info); info.load_base = UINT64_MAX;
    info.image_size = !strcmp(test, "extent-override") ? 1 : 0;
    if (info.image_size) info.load_base = 0;
    CHECK(xxsym_module_create(&info, &m) == XXSYM_OK);
    v.struct_size = sizeof(v); v.abi_version = XXSYM_QUERY_ABI_VERSION; v.source = XXSYM_SOURCE_PDB; v.close = close_noop;
    if (!missing) { v.resolve_address = sym; v.resolve_name = name; v.enum_symbols = symbols;
        v.enum_aliases = aliases; v.addr_to_line = line; v.enum_lines = lines;
        v.line_to_addrs = reverse; v.next_step_line = line; }
    b.vtable = &v; CHECK(xxsym_query_attach_backend(m, &b) == XXSYM_OK);
    CHECK(xxsym_space_create(&s) == XXSYM_OK);
    CHECK(xxsym_space_add_module(s, m, 0x10000, 256, "mapped", &id) == XXSYM_OK);
    if (!strcmp(test, "base-symbols")) CHECK(xxsym_space_enum_symbols(s, id, NULL, got_symbol, &count) == XXSYM_OK && count == 1);
    else if (!strcmp(test, "base-lines")) CHECK(xxsym_space_enum_lines(s, id, NULL, got_line, &count) == XXSYM_OK && count == 1);
    else if (!strcmp(test, "base-reverse")) CHECK(xxsym_space_line_to_addrs(s, id, "test.c", 7, 0, got_line, &count) == XXSYM_OK && count == 1);
    else if (!strcmp(test, "base-alias")) CHECK(xxsym_space_enum_aliases(s, 0x10010, got_symbol, &count) == XXSYM_OK && count == 1);
    else if (!strcmp(test, "base-name")) CHECK(xxsym_space_resolve_name(s, "mapped", "target", 0, &out) == XXSYM_OK && out.va == 0x10010);
    else if (!strcmp(test, "base-line")) CHECK(xxsym_space_addr_to_line(s, 0x10010, &l) == XXSYM_OK && l.start_va == 0x10010);
    else if (!strcmp(test, "base-next")) CHECK(xxsym_space_next_step_line(s, 0x10010, &next) == XXSYM_OK && next.line.start_va == 0x10010 && next.struct_size == sizeof(next));
    else if (missing)
    {
        f.struct_size = sizeof(f); f.has_range = true; f.range.start_rva = 0x20000; f.range.end_rva = 0x20100;
        if (strstr(test, "empty")) f.range.end_rva = f.range.start_rva;
        if (strstr(test, "lines")) CHECK(xxsym_space_enum_lines(s, id, &f, got_line, &count) == XXSYM_E_NOT_IMPLEMENTED);
        else CHECK(xxsym_space_enum_symbols(s, id, &f, got_symbol, &count) == XXSYM_E_NOT_IMPLEMENTED);
        CHECK(count == 0);
    }
    else CHECK(xxsym_space_resolve_address(s, 0x10010, NULL, &out) == XXSYM_OK && out.va == 0x10010);
    CHECK(xxsym_space_release(s) == XXSYM_OK); CHECK(xxsym_module_release(m) == XXSYM_OK);
    return 0;
}
static xxsym_status inline_result(void *p, uint64_t pc, xxsym_inline_stack *out)
{
    static const xxsym_inline_frame frame = {.function_name = "target", .line = {.struct_size = sizeof(xxsym_line_info), .range = {16,32}}};
    (void)p; (void)pc; memset(out, 0, sizeof(*out));
    out->frames = &frame; out->count = 1;
    if (strstr(test, "empty")) out->count = 0;
    if (strstr(test, "bad")) out->frames = NULL;
    if (strstr(test, "limit")) out->count = 1000001;
    return XXSYM_OK;
}
static int inline_test(void)
{
    xxsym_module_info info = {0}; xxsym_module *m; xxsym_space *s; xxsym_mapping_id id;
    xxsym_backend_vtable v = {0}; xxsym_backend b = {0}; xxsym_space_inline_stack out;
    xxsym_status status; unsigned char zero[sizeof(out)] = {0};
    info.struct_size = sizeof(info); info.image_size = 256;
    CHECK(xxsym_module_create(&info, &m) == XXSYM_OK);
    v.struct_size = sizeof(v); v.abi_version = XXSYM_QUERY_ABI_VERSION; v.source = XXSYM_SOURCE_PDB; v.close = close_noop; v.inline_stack = inline_result;
    b.vtable = &v; CHECK(xxsym_query_attach_backend(m, &b) == XXSYM_OK);
    CHECK(xxsym_space_create(&s) == XXSYM_OK); CHECK(xxsym_space_add_module(s, m, 0x10000, 256, "mapped", &id) == XXSYM_OK);
    memset(&out, 0xa5, sizeof(out)); status = xxsym_space_get_inline_stack(s, 0x10010, &out);
    if (strstr(test, "bad") || strstr(test, "limit"))
    { CHECK(status == (strstr(test, "bad") ? XXSYM_E_BAD_FORMAT : XXSYM_E_LIMIT)); CHECK(!memcmp(&out, zero, sizeof(out))); }
    else
    {
        CHECK(status == XXSYM_OK);
        CHECK(out.struct_size == sizeof(out));
        if (strstr(test, "empty")) CHECK(out.count == 0 && out.frames == NULL);
        else { CHECK(out.count == 1 && out.frames[0].line.start_va == 0x10010);
            CHECK(out.frames[0].call_line.struct_size == 0 && out.frames[0].call_line.start_va == 0); }
        xxsym_free(out.frames);
    }
    CHECK(xxsym_space_release(s) == XXSYM_OK); CHECK(xxsym_module_release(m) == XXSYM_OK); return 0;
}
static xxsym_status unwind(void *p, uint64_t pc, xxsym_unwind_info *out)
{
    static const uint8_t bytes[] = {0x0c,0x12,0x34,0x56,0x78};
    (void)p; (void)pc; memset(out, 0, sizeof(*out));
    if (strstr(test, "missing")) return XXSYM_E_NOT_FOUND;
    if (strstr(test, "unimplemented")) return XXSYM_E_NOT_IMPLEMENTED;
    out->kind = XXSYM_UNWIND_DWARF_CFI; out->cfa_expression = bytes; out->cfa_expression_size = sizeof(bytes); return XXSYM_OK;
}
static xxsym_status reg(void *u, xxsym_reg_desc r, void *out, size_t n)
{
    uint64_t value = r.reg == XXSYM_REG_X86_RSP ? 0x8000 : 0x9000;
    size_t i; (void)u; for (i = 0; i < n; ++i) ((uint8_t *)out)[i] = (uint8_t)(value >> (i * 8)); return XXSYM_OK;
}
static int evaluation(void)
{
    xxsym_module_info info = {0}; xxsym_module *m; xxsym_backend_vtable v = {0}; xxsym_backend b = {0};
    xxsym_func_info f = {0}; xxsym_variable variable = {0}; xxsym_loc_range frame = {0}, loc = {0};
    xxsym_eval_context c = {0}; xxsym_eval_result out; uint64_t value; xxsym_status status;
    static const uint8_t cfa[] = {0x9c}, expression[] = {0x30,0x13,0x91,0x00};
    bool budget = strstr(test, "budget") != NULL;
    info.struct_size = sizeof(info); info.address_size = budget ? 8 : 4; info.big_endian = !budget;
    CHECK(xxsym_module_create(&info, &m) == XXSYM_OK);
    v.struct_size = sizeof(v); v.abi_version = XXSYM_QUERY_ABI_VERSION; v.source = XXSYM_SOURCE_UNWIND; v.close = close_noop; v.unwind_info = unwind;
    b.vtable = &v; CHECK(xxsym_query_attach_backend(m, &b) == XXSYM_OK);
    c.struct_size = sizeof(c); c.read_register = reg;
    frame.location.struct_size = sizeof(frame.location); frame.location.kind = XXSYM_LOC_DWARF_EXPR;
    frame.location.bytes = cfa; frame.location.byte_count = sizeof(cfa); f.frame_base.items = &frame; f.frame_base.count = 1;
    if (budget)
    {
        frame.location.kind = XXSYM_LOC_REGISTER; frame.location.reg.reg = XXSYM_REG_X86_RBP; frame.location.reg.bit_width = 64;
        loc.location.struct_size = sizeof(loc.location); loc.location.kind = XXSYM_LOC_DWARF_EXPR;
        loc.location.bytes = expression; loc.location.byte_count = sizeof(expression);
        variable.locations.items = &loc; variable.locations.count = 1; variable.kind = XXSYM_VAR_LOCAL;
        c.max_operations = 8;
        status = xxsym_eval_variable(m, &f, &variable, &c, &out);
        xxsym_free(out.bytes); CHECK(status == XXSYM_E_LIMIT);
        c.max_operations = 32;
        CHECK(xxsym_eval_variable(m, &f, &variable, &c, &out) == XXSYM_OK && out.address == 0x9000);
        xxsym_free(out.bytes);
    }
    else
    {
        status = xxsym_eval_frame_base(m, &f, &c, &value);
        if (!strcmp(test, "cfa-endian")) CHECK(status == XXSYM_OK && value == 0x12345678);
        else CHECK(status == XXSYM_E_UNAVAILABLE);
    }
    CHECK(xxsym_module_release(m) == XXSYM_OK); return 0;
}
static int pe_extent(const char *path)
{
    FILE *file = fopen(path, "rb"); uint8_t dos[64], optional[88]; uint32_t offset, size;
    xxsym_module *m; xxsym_module_info info; xxsym_module_options o;
    CHECK(file && fread(dos, 1, sizeof(dos), file) == sizeof(dos));
    offset = (uint32_t)xx_query_read_uint(dos + 60, 4, false);
    CHECK(!fseek(file, (long)offset, SEEK_SET) && fread(optional, 1, sizeof(optional), file) == sizeof(optional)); fclose(file);
    size = (uint32_t)xx_query_read_uint(optional + 24 + 56, 4, false);
    xxsym_module_default_options(&o); CHECK(xxsym_module_open_file(path, &o, &m) == XXSYM_OK);
    CHECK(xxsym_module_get_info(m, &info) == XXSYM_OK);
    printf("PE_EXTENT: inferred=0x%llx SizeOfImage=0x%x\n", (unsigned long long)info.image_size, size);
    CHECK(size && info.image_size <= size); CHECK(xxsym_module_release(m) == XXSYM_OK); return 0;
}
static int pdb_test(const char *path)
{
    xxsym_backend_input in = {0}; xxsym_module_options o; xxsym_backend b; pdb_state *s;
    xxsym_s_record *record; xx_ms_pdb_proc_detail *p; pdb_module *pm;
    xxsym_symbol_info symbol; xxsym_loc_range location; xxsym_func_info f = {0};
    xx_ms_pdb_local locals[4] = {0}, *saved; size_t saved_count, saved_raw, i;
    xxsym_status status;
    xxsym_module_default_options(&o); in.kind = XXSYM_INPUT_FILE; in.path = path; in.name = path;
    CHECK(review_pdb_open(&in, &o, &b) == XXSYM_OK); s = b.state;
    CHECK(xxsym_s_resolve_name(s, "eval_outer", 0, &symbol) == XXSYM_OK);
    record = &s->s.records[XXSYM_ID_LOCAL(symbol.id) - 1];
    pm = &s->modules[record->native_id >> 32]; p = &pm->procs.procs[record->native_id & UINT32_MAX];
    if (!strcmp(test, "pdb-direct"))
    {
        CHECK(xxsym_s_func_id(s, symbol.id, &f) == XXSYM_OK);
        CHECK(f.frame_base.count && f.frame_base.items[0].location.kind == XXSYM_LOC_REGISTER);
        CHECK(f.parameter_base.count && f.parameter_base.items[0].location.kind == XXSYM_LOC_REGISTER);
    }
    else if (!strcmp(test, "pdb-legacy"))
    {
        p->has_frame = false; locals[0].location = XX_MS_PDB_LOC_BPREL;
        saved = p->locals; saved_count = p->local_count; p->locals = locals; p->local_count = 1;
        s->s.info.machine = XXSYM_MACHINE_X86;
        status = review_pdb_frame_location(s, symbol.id, true, &location);
        p->locals = saved; p->local_count = saved_count;
        CHECK(status == XXSYM_OK && location.location.reg.reg == XXSYM_REG_X86_RBP && location.location.reg.bit_width == 32);
    }
    else
    {
        xx_ms_pdb_cvtype type;
        CHECK(xx_ms_pdb_load_types(s->pdb)); type = xx_ms_pdb_get_type_by_index(s->pdb, p->type_index);
        CHECK(type.is_valid && type.count == 3);
        for (i = 0; i < 3; ++i) { locals[i].name = i == 0 ? "a" : i == 1 ? "b" : "capture";
            locals[i].location = XX_MS_PDB_LOC_LOCAL; locals[i].is_param = true; locals[i].type_index = 0x74; }
        locals[3].name = "local"; locals[3].location = XX_MS_PDB_LOC_BPREL; locals[3].type_index = 0x74;
        /* The decoder itself infers this flag using legacy-only counting.
         * The query provider must recompute legacy kinds after S_LOCALs. */
        locals[3].is_param = true;
        if (!strcmp(test, "pdb-type"))
        {
            uint32_t index, end = xx_ms_pdb_get_type_index_end(s->pdb);
            for (index = xx_ms_pdb_get_type_index_begin(s->pdb); index < end; ++index)
            {
                type = xx_ms_pdb_get_type_by_index(s->pdb, index);
                if (type.is_valid && type.count && type.kind != XX_MS_PDB_LF_PROCEDURE && type.kind != XX_MS_PDB_LF_MFUNCTION) break;
            }
            CHECK(index < end); p->type_index = index;
            locals[0] = locals[3]; locals[0].is_param = false;
        }
        saved = p->locals; saved_count = p->local_count; saved_raw = pm->raw_size;
        p->locals = locals; p->local_count = !strcmp(test, "pdb-type") ? 1 : 4; pm->raw_size = 0;
        status = pdb_function(&s->s, record);
        p->locals = saved; p->local_count = saved_count; pm->raw_size = saved_raw;
        CHECK(status == XXSYM_OK && record->function.variable_count == (!strcmp(test, "pdb-type") ? 1u : 4u));
        CHECK(record->function.variables[!strcmp(test, "pdb-type") ? 0 : 3].kind == XXSYM_VAR_LOCAL);
    }
    b.vtable->close(b.state); return 0;
}
int main(int argc, char **argv)
{
    int result;
    if (argc < 2) return 2; test = argv[1];
    if (!strncmp(test, "inline-", 7)) result = inline_test();
    else if (!strncmp(test, "cfa-", 4) || !strcmp(test, "budget")) result = evaluation();
    else if (!strcmp(test, "pe-extent")) result = argc == 3 ? pe_extent(argv[2]) : 2;
    else if (!strncmp(test, "pdb-", 4)) result = argc == 3 ? pdb_test(argv[2]) : 2;
    else result = mapping();
    if (!result) printf("REVIEW_OK: %s\n", test);
    return result;
}
