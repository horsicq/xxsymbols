/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 *
 * CPDBRipper debug outputs: toolchain report, line tables, addr2line,
 * Breakpad symbols, linker map, source inventory, prototypes / IDA /
 * Ghidra scripts, inline trees, full dump, embedded source and raw stream extraction.
 */
#include "xxsymbols/xxsym_pdb_debug.h"
#include "xxsym_pdb_int.h"

#include <ctype.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "xxfclib/formats/executable/microsoft_pdb/xx_microsoft_pdb.h"
#include "xxfclib/formats/executable/microsoft_pdb/xx_microsoft_pdb_def.h"
#include "xxfclib/formats/executable/microsoft_pdb/xx_microsoft_pdb_debug.h"
#include "xxfclib/buf/xx_buf.h"
#include "xxfclib/buf/xx_buf_text.h"
#include "xxfclib/fs/xx_fs.h"
#include "xxfclib/io/xx_io.h"
#include "xxfclib/json/xx_json_writer.h"
#include "xxfclib/memory/xx_arena.h"
#include "xxfclib/memory/xx_memory.h"

/* ---- Generic Helpers ---------------------------------------------------- */

static xx_json_writer *dbg_json_writer_create(xxsym_pdb_context *context, xx_io_device *device)
{
    xx_json_writer *writer = xx_json_writer_create(device, 2);
    if (!writer && device && context) {
        context->failed = true;
    }
    return writer;
}

/* Destroy a debug writer's JSON writer, remembering whether it failed: its
 * sticky flag covers allocation and write failures alike, and
 * xxsym_pdb_debug_write tells them apart through its output proxy. */
static void dbg_json_writer_destroy(xxsym_pdb_context *context, xx_json_writer *writer)
{
    if (writer && context && xx_json_writer_failed(writer)) {
        context->debug_json_failed = true;
    }
    xx_json_writer_destroy(writer);
}

static void dbg_buf_free(xxsym_pdb_context *context, xx_buf_t *buf)
{
    if (context && buf->failed) {
        context->failed = true;
    }
    xx_buf_free(buf);
}

static void dbg_arena_free(xxsym_pdb_context *context, xx_arena_t *arena)
{
    if (arena->failed) {
        context->failed = true;
    }
    xx_arena_free(arena);
}

static bool dbg_write_buf(xx_io_device *device, xx_buf_t *buf)
{
    size_t done = 0;
    if (buf->failed) {
        return false;
    }
    while (done < buf->size) {
        ssize_t written = xx_io_write(device, buf->data + done, buf->size - done);
        if (written <= 0) {
            return false;
        }
        done += (size_t)written;
    }
    xx_buf_clear(buf);
    return true;
}

static bool dbg_buf_check_flush(xx_io_device *device, xx_buf_t *buf)
{
    if (buf->failed) {
        return false;
    }
    if (buf->size >= (1u << 20)) {
        return dbg_write_buf(device, buf);
    }
    return true;
}

static int dbg_strcasecmp(const char *s1, const char *s2)
{
    if (!s1) s1 = "";
    if (!s2) s2 = "";
    while (*s1 && *s2) {
        int c1 = tolower((unsigned char)*s1);
        int c2 = tolower((unsigned char)*s2);
        if (c1 != c2) {
            return c1 - c2;
        }
        s1++;
        s2++;
    }
    return tolower((unsigned char)*s1) - tolower((unsigned char)*s2);
}

static void dbg_escape_python(xx_buf_t *out, const char *str)
{
    if (!str) return;
    while (*str) {
        unsigned char c = (unsigned char)*str;
        if (c == '\\') {
            xx_buf_append_str(out, "\\\\");
        } else if (c == '"') {
            xx_buf_append_str(out, "\\\"");
        } else if (c == '\n') {
            xx_buf_append_str(out, "\\n");
        } else if (c == '\r') {
            xx_buf_append_str(out, "\\r");
        } else if (c == '\t') {
            xx_buf_append_str(out, "\\t");
        } else if (c < 0x20 || c == 0x7F) {
            char hex[8];
            snprintf(hex, sizeof(hex), "\\x%02x", c);
            xx_buf_append_str(out, hex);
        } else {
            xx_buf_append_char(out, (char)c);
        }
        str++;
    }
}

static void dbg_format_hex_bytes(xx_buf_t *out, const uint8_t *bytes, size_t size)
{
    static const char hex_digits[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < size; i++) {
        xx_buf_append_char(out, hex_digits[(bytes[i] >> 4) & 0x0F]);
        xx_buf_append_char(out, hex_digits[bytes[i] & 0x0F]);
    }
}

void xxsym_pdb_debug_default_options(xxsym_pdb_debug_options *options)
{
    if (!options) return;
    memset(options, 0, sizeof(*options));
    options->json = false;
    options->rvas = NULL;
    options->rva_count = 0;
    options->dump_sections = 0;
    options->code_id = NULL;
    options->code_file = NULL;
    options->fix_types = false;
    options->limit = 0;
}

/* ---- Mode 1: Toolchain -------------------------------------------------- */

typedef struct dbg_toolchain_group {
    uint32_t language;
    char version[64];
    uint32_t flags;
    size_t count;
} dbg_toolchain_group;

static bool dbg_write_toolchain(xxsym_pdb_context *context, const xxsym_pdb_debug_options *options, xx_io_device *device)
{
    xx_ms_pdb_module_list modules = {0};
    dbg_toolchain_group *groups = NULL;
    size_t group_count = 0;
    size_t group_capacity = 0;
    xx_buf_t buf;
    xx_json_writer *json = NULL;
    bool ok = true;
    size_t i, j;
    int64_t emitted = 0;

    xx_buf_init(&buf);

    if (!xx_ms_pdb_get_modules(context->pdb, &modules)) {
        dbg_buf_free(context, &buf);
        return false;
    }

    if (options->json) {
        json = dbg_json_writer_create(context, device);
        if (!json) {
            xx_ms_pdb_module_list_free(&modules);
            dbg_buf_free(context, &buf);
            return false;
        }
        xx_json_writer_begin_object(json, NULL);
        xx_json_writer_begin_array(json, "modules");
    } else {
        xx_buf_append_str(&buf, "# Modules Toolchain\n\n");
    }

    for (i = 0; i < modules.count; i++) {
        xx_ms_pdb_compile_info info = {0};
        const xx_ms_pdb_module *mod = &modules.items[i];
        char fe_str[64], be_str[64], flags_hex[32];
        const char *lang_str;
        const char *cpu_str;

        if (xxsym_int_pdb_poll_cancel(context)) {
            ok = false;
            break;
        }

        if (options->limit > 0 && emitted >= options->limit) {
            break;
        }

        if (!xx_ms_pdb_get_module_compile_info(context->pdb, mod->index, &info)) {
            /* The reader has freed and cleared info; an allocation failure is recorded in the reader */
            if (xx_ms_pdb_oom(context->pdb)) {
                context->failed = true;
            }
            ok = false;
            break;
        }

        lang_str = xx_ms_pdb_language_to_string(info.language);
        cpu_str = xx_ms_pdb_cpu_to_string(info.machine);
        snprintf(fe_str, sizeof(fe_str), "%u.%u.%u.%u", info.fe_major, info.fe_minor, info.fe_build, info.fe_qfe);
        snprintf(be_str, sizeof(be_str), "%u.%u.%u.%u", info.be_major, info.be_minor, info.be_build, info.be_qfe);
        snprintf(flags_hex, sizeof(flags_hex), "0x%08X", (unsigned)info.flags);

        /* Summary grouping */
        {
            const char *ver = (info.version && info.version[0]) ? info.version : fe_str;
            bool found = false;
            for (j = 0; j < group_count; j++) {
                if (groups[j].language == info.language && groups[j].flags == info.flags && strcmp(groups[j].version, ver) == 0) {
                    groups[j].count++;
                    found = true;
                    break;
                }
            }
            if (!found) {
                if (group_count == group_capacity) {
                    size_t new_cap = group_capacity ? group_capacity * 2 : 16;
                    dbg_toolchain_group *grown = (dbg_toolchain_group *)xx_mem_realloc_array(groups, new_cap, sizeof(dbg_toolchain_group));
                    if (!grown) {
                        context->failed = true;
                        ok = false;
                    }
                    if (grown) {
                        groups = grown;
                        group_capacity = new_cap;
                    }
                }
                if (group_count < group_capacity) {
                    groups[group_count].language = info.language;
                    groups[group_count].flags = info.flags;
                    groups[group_count].count = 1;
                    snprintf(groups[group_count].version, sizeof(groups[group_count].version), "%s", ver);
                    group_count++;
                }
            }
        }

        if (options->json) {
            xx_json_writer_begin_object(json, NULL);
            xx_json_writer_int(json, "module_index", mod->index);
            xx_json_writer_string(json, "module_name", mod->module_name ? mod->module_name : "");
            xx_json_writer_string(json, "object_name", (info.object_name && info.object_name[0]) ? info.object_name : (mod->object_name ? mod->object_name : ""));
            xx_json_writer_string(json, "language", lang_str);
            xx_json_writer_string(json, "fe_version", fe_str);
            xx_json_writer_string(json, "be_version", be_str);
            xx_json_writer_string(json, "machine", cpu_str);
            xx_json_writer_string(json, "flags", flags_hex);

            xx_json_writer_begin_object(json, "decoded_flags");
            xx_json_writer_bool(json, "ec", info.ec);
            xx_json_writer_bool(json, "no_dbg_info", info.no_dbg_info);
            xx_json_writer_bool(json, "ltcg", info.ltcg);
            xx_json_writer_bool(json, "no_data_align", info.no_data_align);
            xx_json_writer_bool(json, "managed_present", info.managed_present);
            xx_json_writer_bool(json, "security_checks", info.security_checks);
            xx_json_writer_bool(json, "hot_patch", info.hot_patch);
            xx_json_writer_bool(json, "cvtcil", info.cvtcil);
            xx_json_writer_bool(json, "msil_module", info.msil_module);
            xx_json_writer_bool(json, "sdl", info.sdl);
            xx_json_writer_bool(json, "pgo", info.pgo);
            xx_json_writer_bool(json, "exp_module", info.exp_module);
            xx_json_writer_end_object(json);

            xx_json_writer_string(json, "version", info.version ? info.version : "");
            xx_json_writer_string(json, "extra_strings", info.extra_strings ? info.extra_strings : "");
            xx_json_writer_string(json, "build_cwd", info.build_cwd ? info.build_cwd : "");
            xx_json_writer_string(json, "build_tool", info.build_tool ? info.build_tool : "");
            xx_json_writer_string(json, "build_source", info.build_source ? info.build_source : "");
            xx_json_writer_string(json, "build_pdb", info.build_pdb ? info.build_pdb : "");
            xx_json_writer_string(json, "build_command_line", info.build_command_line ? info.build_command_line : "");

            xx_json_writer_begin_array(json, "env");
            for (j = 0; j < info.env_count; j++) {
                xx_json_writer_begin_object(json, NULL);
                xx_json_writer_string(json, "key", info.env[j].key ? info.env[j].key : "");
                xx_json_writer_string(json, "value", info.env[j].value ? info.env[j].value : "");
                xx_json_writer_end_object(json);
            }
            xx_json_writer_end_array(json);

            xx_json_writer_end_object(json);
        } else {
            xx_buf_append_str(&buf, "Module: [");
            xx_buf_append_u64(&buf, (uint64_t)mod->index);
            xx_buf_append_str(&buf, "] ");
            xx_buf_append_str(&buf, mod->module_name ? mod->module_name : "");
            xx_buf_append_char(&buf, '\n');

            xx_buf_append_str(&buf, "  Object:       ");
            xx_buf_append_str(&buf, (info.object_name && info.object_name[0]) ? info.object_name : (mod->object_name ? mod->object_name : ""));
            xx_buf_append_char(&buf, '\n');

            xx_buf_append_str(&buf, "  Language:     ");
            xx_buf_append_str(&buf, lang_str);
            xx_buf_append_char(&buf, '\n');

            xx_buf_append_str(&buf, "  FE Version:   ");
            xx_buf_append_str(&buf, fe_str);
            xx_buf_append_char(&buf, '\n');

            xx_buf_append_str(&buf, "  BE Version:   ");
            xx_buf_append_str(&buf, be_str);
            xx_buf_append_char(&buf, '\n');

            xx_buf_append_str(&buf, "  Machine:      ");
            xx_buf_append_str(&buf, cpu_str);
            xx_buf_append_char(&buf, '\n');

            xx_buf_append_str(&buf, "  Flags:        ");
            xx_buf_append_str(&buf, flags_hex);
            if (info.flags) {
                xx_buf_append_str(&buf, " (");
                if (info.ltcg) xx_buf_append_str(&buf, " LTCG");
                if (info.security_checks) xx_buf_append_str(&buf, " SecurityChecks");
                if (info.sdl) xx_buf_append_str(&buf, " SDL");
                if (info.pgo) xx_buf_append_str(&buf, " PGO");
                if (info.hot_patch) xx_buf_append_str(&buf, " HotPatch");
                xx_buf_append_str(&buf, " )");
            }
            xx_buf_append_char(&buf, '\n');

            if (info.version && info.version[0]) {
                xx_buf_append_str(&buf, "  Version:      ");
                xx_buf_append_str(&buf, info.version);
                xx_buf_append_char(&buf, '\n');
            }
            if (info.build_cwd && info.build_cwd[0]) {
                xx_buf_append_str(&buf, "  CWD:          ");
                xx_buf_append_str(&buf, info.build_cwd);
                xx_buf_append_char(&buf, '\n');
            }
            if (info.build_tool && info.build_tool[0]) {
                xx_buf_append_str(&buf, "  Tool:         ");
                xx_buf_append_str(&buf, info.build_tool);
                xx_buf_append_char(&buf, '\n');
            }
            if (info.build_source && info.build_source[0]) {
                xx_buf_append_str(&buf, "  Source:       ");
                xx_buf_append_str(&buf, info.build_source);
                xx_buf_append_char(&buf, '\n');
            }
            if (info.build_pdb && info.build_pdb[0]) {
                xx_buf_append_str(&buf, "  PDB:          ");
                xx_buf_append_str(&buf, info.build_pdb);
                xx_buf_append_char(&buf, '\n');
            }
            if (info.build_command_line && info.build_command_line[0]) {
                xx_buf_append_str(&buf, "  CommandLine:  ");
                xx_buf_append_str(&buf, info.build_command_line);
                xx_buf_append_char(&buf, '\n');
            }
            if (info.env_count > 0) {
                xx_buf_append_str(&buf, "  Environment:\n");
                for (j = 0; j < info.env_count; j++) {
                    xx_buf_append_str(&buf, "    ");
                    xx_buf_append_str(&buf, info.env[j].key ? info.env[j].key : "");
                    xx_buf_append_str(&buf, " = ");
                    xx_buf_append_str(&buf, info.env[j].value ? info.env[j].value : "");
                    xx_buf_append_char(&buf, '\n');
                }
            }
            xx_buf_append_char(&buf, '\n');

            if (!dbg_buf_check_flush(device, &buf)) {
                ok = false;
                xx_ms_pdb_compile_info_free(&info);
                break;
            }
        }

        emitted++;
        xx_ms_pdb_compile_info_free(&info);
    }

    /* Incomplete data must not get the normal summary and closing structure */
    if (ok && xxsym_int_pdb_oom(context)) {
        ok = false;
    }

    if (ok) {
        if (options->json) {
            xx_json_writer_end_array(json); /* end modules */
            xx_json_writer_begin_array(json, "summary");
            for (j = 0; j < group_count; j++) {
                char flags_hex[32];
                snprintf(flags_hex, sizeof(flags_hex), "0x%08X", (unsigned)groups[j].flags);

                xx_json_writer_begin_object(json, NULL);
                xx_json_writer_uint(json, "module_count", groups[j].count);
                xx_json_writer_string(json, "language", xx_ms_pdb_language_to_string(groups[j].language));
                xx_json_writer_string(json, "compiler_version", groups[j].version);
                xx_json_writer_string(json, "flags", flags_hex);
                xx_json_writer_end_object(json);
            }
            xx_json_writer_end_array(json);  /* end summary */
            xx_json_writer_end_object(json); /* end root */

            ok = xx_json_writer_finish(json);

        } else {
            xx_buf_append_str(&buf, "# Toolchain Summary\n\n");
            xx_buf_append_str(&buf, "Count\tLanguage\tVersion\tFlags\n");
            for (j = 0; j < group_count; j++) {
                char flags_hex[32];
                snprintf(flags_hex, sizeof(flags_hex), "0x%08X", (unsigned)groups[j].flags);

                xx_buf_append_u64(&buf, groups[j].count);
                xx_buf_append_char(&buf, '\t');
                xx_buf_append_str(&buf, xx_ms_pdb_language_to_string(groups[j].language));
                xx_buf_append_char(&buf, '\t');
                xx_buf_append_str(&buf, groups[j].version);
                xx_buf_append_char(&buf, '\t');
                xx_buf_append_str(&buf, flags_hex);
                xx_buf_append_char(&buf, '\n');
            }
            if (ok) {
                ok = dbg_write_buf(device, &buf);
            }
        }
    }

    if (groups) {
        xx_mem_free(groups);
    }
    xx_ms_pdb_module_list_free(&modules);
    if (json) dbg_json_writer_destroy(context, json);
    dbg_buf_free(context, &buf);
    return ok;
}

/* ---- Mode 2: Lines ------------------------------------------------------ */

static bool dbg_write_lines(xxsym_pdb_context *context, const xxsym_pdb_debug_options *options, xx_io_device *device)
{
    xx_ms_pdb_names *names = xx_ms_pdb_names_open(context->pdb);
    xx_ms_pdb_addr_map *map = xx_ms_pdb_addr_map_open(context->pdb);
    xx_ms_pdb_module_list modules = {0};
    xx_buf_t buf;
    xx_json_writer *json = NULL;
    bool ok = true;
    size_t i, j;
    int64_t emitted = 0;

    xx_buf_init(&buf);

    if (!xx_ms_pdb_get_modules(context->pdb, &modules) || xxsym_int_pdb_oom(context)) {
        xx_ms_pdb_module_list_free(&modules);
        if (map) xx_ms_pdb_addr_map_close(map);
        if (names) xx_ms_pdb_names_close(names);
        dbg_buf_free(context, &buf);
        return false;
    }

    if (options->json) {
        json = dbg_json_writer_create(context, device);
        if (!json) {
            xx_ms_pdb_module_list_free(&modules);
            if (map) xx_ms_pdb_addr_map_close(map);
            if (names) xx_ms_pdb_names_close(names);
            dbg_buf_free(context, &buf);
            return false;
        }
        xx_json_writer_begin_object(json, NULL);
        xx_json_writer_begin_array(json, "lines");
    } else {
        xx_buf_append_str(&buf, "# Lines\n\n");
        xx_buf_append_str(&buf, "RVA\tLength\tFile\tLine\tModule\n");
    }

    for (i = 0; i < modules.count && ok; i++) {
        xx_ms_pdb_module_lines mod_lines = {0};
        const xx_ms_pdb_module *mod = &modules.items[i];

        if (xxsym_int_pdb_poll_cancel(context)) {
            ok = false;
            break;
        }

        if (options->limit > 0 && emitted >= options->limit) {
            break;
        }

        if (!xx_ms_pdb_get_module_lines(context->pdb, mod->index, names, map, &mod_lines)) {
            if (xxsym_int_pdb_oom(context)) {
                ok = false;
                break;
            }
            continue;
        }
        if (xxsym_int_pdb_oom(context)) {
            xx_ms_pdb_module_lines_free(&mod_lines);
            ok = false;
            break;
        }

        for (j = 0; j < mod_lines.line_count; j++) {
            const xx_ms_pdb_line *ln = &mod_lines.lines[j];
            const char *file_name = "";
            char rva_str[32];
            char len_str[32];
            char line_str[32];

            if (options->limit > 0 && emitted >= options->limit) {
                break;
            }

            if (ln->file >= 0 && (size_t)ln->file < mod_lines.file_count) {
                file_name = mod_lines.files[ln->file].name ? mod_lines.files[ln->file].name : "";
            }

            if (ln->rva != XX_MS_PDB_NO_RVA) {
                snprintf(rva_str, sizeof(rva_str), "0x%08llX", (unsigned long long)ln->rva);
            } else {
                snprintf(rva_str, sizeof(rva_str), "%04x:%08x", (unsigned)ln->segment, (unsigned)ln->offset);
            }
            snprintf(len_str, sizeof(len_str), "0x%x", (unsigned)ln->length);

            if (ln->line_end > ln->line) {
                if (ln->column != 0) {
                    snprintf(line_str, sizeof(line_str), "%u-%u:%u", ln->line, ln->line_end, ln->column);
                } else {
                    snprintf(line_str, sizeof(line_str), "%u-%u", ln->line, ln->line_end);
                }
            } else {
                if (ln->column != 0) {
                    snprintf(line_str, sizeof(line_str), "%u:%u", ln->line, ln->column);
                } else {
                    snprintf(line_str, sizeof(line_str), "%u", ln->line);
                }
            }

            if (options->json) {
                xx_json_writer_begin_object(json, NULL);
                xx_json_writer_string(json, "rva", rva_str);
                xx_json_writer_uint(json, "length", ln->length);
                xx_json_writer_string(json, "file", file_name);
                xx_json_writer_uint(json, "line", ln->line);
                xx_json_writer_uint(json, "line_end", ln->line_end);
                xx_json_writer_uint(json, "column", ln->column);
                xx_json_writer_uint(json, "column_end", ln->column_end);
                xx_json_writer_bool(json, "is_statement", ln->is_statement);
                xx_json_writer_string(json, "module", mod->module_name ? mod->module_name : "");
                xx_json_writer_end_object(json);
            } else {
                xx_buf_append_str(&buf, rva_str);
                xx_buf_append_char(&buf, '\t');
                xx_buf_append_str(&buf, len_str);
                xx_buf_append_char(&buf, '\t');
                xx_buf_append_str(&buf, file_name);
                xx_buf_append_char(&buf, '\t');
                xx_buf_append_str(&buf, line_str);
                xx_buf_append_char(&buf, '\t');
                xx_buf_append_str(&buf, mod->module_name ? mod->module_name : "");
                xx_buf_append_char(&buf, '\n');

                if (!dbg_buf_check_flush(device, &buf)) {
                    ok = false;
                    break;
                }
            }

            emitted++;
        }

        xx_ms_pdb_module_lines_free(&mod_lines);
    }

    if (ok && xxsym_int_pdb_oom(context)) {
        ok = false;
    }

    if (ok) {
        if (options->json) {
            xx_json_writer_end_array(json);
            xx_json_writer_end_object(json);
            ok = xx_json_writer_finish(json);

        } else {
            ok = dbg_write_buf(device, &buf);
        }
    }

    xx_ms_pdb_module_list_free(&modules);
    if (map) xx_ms_pdb_addr_map_close(map);
    if (names) xx_ms_pdb_names_close(names);
    if (json) dbg_json_writer_destroy(context, json);
    dbg_buf_free(context, &buf);
    return ok;
}

/* ---- Mode 3: ADDR2LINE -------------------------------------------------- */

typedef struct dbg_a2l_proc {
    uint64_t rva;
    uint32_t code_size;
    const char *name;
    const char *module_name;
    int32_t module_index;
    xx_ms_pdb_inline_site *inlines;
    size_t inline_count;
} dbg_a2l_proc;

typedef struct dbg_a2l_line {
    uint64_t rva;
    uint32_t length;
    uint32_t line;
    uint32_t line_end;
    const char *file_name;
    const char *module_name;
} dbg_a2l_line;

typedef struct dbg_a2l_pub {
    uint64_t rva;
    const char *name;
} dbg_a2l_pub;

/* One frame of an address, innermost first (llvm-symbolizer order). */
typedef struct dbg_a2l_frame {
    const char *name;
    const char *file_name; /* "" = unknown */
    uint32_t line;         /* 0 = unknown */
    bool inlined;          /* an inline site (not the procedure itself) */
} dbg_a2l_frame;

#define DBG_A2L_MAX_FRAMES 64

static int dbg_cmp_a2l_proc(const void *a, const void *b)
{
    const dbg_a2l_proc *p1 = (const dbg_a2l_proc *)a;
    const dbg_a2l_proc *p2 = (const dbg_a2l_proc *)b;
    if (p1->rva < p2->rva) return -1;
    if (p1->rva > p2->rva) return 1;
    return 0;
}

static int dbg_cmp_a2l_line(const void *a, const void *b)
{
    const dbg_a2l_line *l1 = (const dbg_a2l_line *)a;
    const dbg_a2l_line *l2 = (const dbg_a2l_line *)b;
    if (l1->rva < l2->rva) return -1;
    if (l1->rva > l2->rva) return 1;
    return 0;
}

static int dbg_cmp_a2l_pub(const void *a, const void *b)
{
    const dbg_a2l_pub *p1 = (const dbg_a2l_pub *)a;
    const dbg_a2l_pub *p2 = (const dbg_a2l_pub *)b;
    if (p1->rva < p2->rva) return -1;
    if (p1->rva > p2->rva) return 1;
    return 0;
}

/* File and line of an inline site at one of its code ranges: the inlinee's
 * start line (DEBUG_S_INLINEELINES) + the range's line offset, the range's
 * file (ChangeFile) or else the inlinee's own file. */
static void dbg_a2l_site_location(const xx_ms_pdb_module_lines *ml, const xx_ms_pdb_inline_site *site, const xx_ms_pdb_inline_range *ir, dbg_a2l_frame *fr)
{
    size_t k;
    fr->file_name = "";
    fr->line = 0;
    if (!ml) return;
    for (k = 0; k < ml->inlinee_count; k++) {
        const xx_ms_pdb_inlinee_line *il = &ml->inlinees[k];
        if (il->inlinee != site->inlinee) continue;
        if (ir) {
            fr->line = (uint32_t)((int64_t)il->line + ir->line_offset);
            if (ir->file_id != UINT32_MAX) {
                size_t f;
                for (f = 0; f < ml->file_count; f++) {
                    if (ml->files[f].checksum_offset == ir->file_id) {
                        fr->file_name = ml->files[f].name ? ml->files[f].name : "";
                        break;
                    }
                }
            }
        } else {
            fr->line = il->line;
        }
        if (!fr->file_name[0] && il->file >= 0 && (size_t)il->file < ml->file_count) {
            fr->file_name = ml->files[il->file].name ? ml->files[il->file].name : "";
        }
        return;
    }
}

/* The range of a site that contains rva, else the last one starting before
 * it (the call-site line of a parent whose own ranges skip the child's
 * code), else its first range; NULL when it has none. */
static const xx_ms_pdb_inline_range *dbg_a2l_site_range(const xx_ms_pdb_inline_site *site, uint64_t rva, bool *contains)
{
    const xx_ms_pdb_inline_range *best = NULL;
    size_t r;
    *contains = false;
    for (r = 0; r < site->range_count; r++) {
        const xx_ms_pdb_inline_range *ir = &site->ranges[r];
        if (ir->rva == XX_MS_PDB_NO_RVA) continue;
        if (ir->rva <= rva && rva < ir->rva + ir->length) {
            *contains = true;
            return ir;
        }
        if (ir->rva <= rva && (!best || ir->rva > best->rva)) {
            best = ir;
        }
    }
    if (!best && site->range_count > 0) {
        best = &site->ranges[0];
    }
    return best;
}

static bool dbg_write_addr2line(xxsym_pdb_context *context, const xxsym_pdb_debug_options *options, xx_io_device *device)
{
    xx_ms_pdb_names *names = xx_ms_pdb_names_open(context->pdb);
    xx_ms_pdb_addr_map *map = xx_ms_pdb_addr_map_open(context->pdb);
    xx_ms_pdb_module_list modules = {0};
    xx_ms_pdb_symbol_list publics = {0};
    xx_arena_t arena;
    dbg_a2l_proc *all_procs = NULL;
    size_t proc_count = 0, proc_capacity = 0;
    dbg_a2l_line *all_lines = NULL;
    size_t line_count = 0, line_capacity = 0;
    dbg_a2l_pub *all_pubs = NULL;
    size_t pub_count = 0;
    xx_buf_t buf;
    xx_json_writer *json = NULL;
    xx_ms_pdb_section_header_list sections = {0};
    bool have_sections = false;
    bool ok = true;
    size_t m, i;

    xx_arena_init(&arena);
    xx_buf_init(&buf);

    if (!xx_ms_pdb_get_modules(context->pdb, &modules)) {
        if (map) xx_ms_pdb_addr_map_close(map);
        if (names) xx_ms_pdb_names_close(names);
        dbg_buf_free(context, &buf);
        dbg_arena_free(context, &arena);
        return false;
    }
    have_sections = xx_ms_pdb_get_section_headers(context->pdb, &sections) && sections.count > 0;

    if (ok && xxsym_int_pdb_oom(context)) {
        ok = false;
    }

    /* Collect procs and lines from all modules */
    for (m = 0; m < modules.count && ok; m++) {
        const xx_ms_pdb_module *mod = &modules.items[m];
        xx_ms_pdb_module_procs procs = {0};
        xx_ms_pdb_module_lines lines = {0};

        if (xxsym_int_pdb_poll_cancel(context)) {
            ok = false;
            break;
        }

        if (xx_ms_pdb_get_module_procs(context->pdb, mod->index, map, &procs) && !xxsym_int_pdb_oom(context)) {
            for (i = 0; i < procs.proc_count; i++) {
                const xx_ms_pdb_proc_detail *pd = &procs.procs[i];
                if (pd->rva != XX_MS_PDB_NO_RVA && pd->code_size > 0) {
                    if (proc_count == proc_capacity) {
                        size_t new_cap = proc_capacity ? proc_capacity * 2 : 256;
                        dbg_a2l_proc *grown = (dbg_a2l_proc *)xx_arena_alloc_array(&arena, new_cap, sizeof(dbg_a2l_proc));
                        if (!grown) {
                            ok = false;
                            break;
                        }
                        if (grown && proc_count) {
                            memcpy(grown, all_procs, proc_count * sizeof(dbg_a2l_proc));
                        }
                        all_procs = grown;
                        proc_capacity = new_cap;
                    }
                    if (all_procs && proc_count < proc_capacity) {
                        dbg_a2l_proc *ap = &all_procs[proc_count++];
                        ap->rva = pd->rva;
                        ap->code_size = pd->code_size;
                        ap->name = xx_arena_strdup(&arena, pd->name ? pd->name : "");
                        ap->module_name = xx_arena_strdup(&arena, mod->module_name ? mod->module_name : "");
                        ap->module_index = mod->index;
                        ap->inline_count = pd->inline_count;
                        if (pd->inline_count > 0) {
                            size_t k;
                            ap->inlines = (xx_ms_pdb_inline_site *)xx_arena_alloc_array(&arena, pd->inline_count, sizeof(xx_ms_pdb_inline_site));
                            if (!ap->inlines) {
                                ok = false;
                                break;
                            }
                            for (k = 0; k < pd->inline_count; k++) {
                                ap->inlines[k].inlinee = pd->inlines[k].inlinee;
                                ap->inlines[k].name = xx_arena_strdup(&arena, pd->inlines[k].name ? pd->inlines[k].name : "");
                                ap->inlines[k].parent = pd->inlines[k].parent;
                                ap->inlines[k].depth = pd->inlines[k].depth;
                                ap->inlines[k].range_count = pd->inlines[k].range_count;
                                if (pd->inlines[k].range_count > 0) {
                                    ap->inlines[k].ranges =
                                        (xx_ms_pdb_inline_range *)xx_arena_alloc_array(&arena, pd->inlines[k].range_count, sizeof(xx_ms_pdb_inline_range));
                                    if (!ap->inlines[k].ranges) {
                                        ok = false;
                                        break;
                                    }
                                    memcpy(ap->inlines[k].ranges, pd->inlines[k].ranges, pd->inlines[k].range_count * sizeof(xx_ms_pdb_inline_range));
                                } else {
                                    ap->inlines[k].ranges = NULL;
                                }
                            }
                        } else {
                            ap->inlines = NULL;
                        }
                    }
                }
            }
        }
        xx_ms_pdb_module_procs_free(&procs);
        if (arena.failed) {
            context->failed = true;
        }
        if (!ok || xxsym_int_pdb_oom(context)) {
            ok = false;
            break;
        }

        if (xx_ms_pdb_get_module_lines(context->pdb, mod->index, names, map, &lines) && !xxsym_int_pdb_oom(context)) {
            for (i = 0; i < lines.line_count; i++) {
                const xx_ms_pdb_line *ln = &lines.lines[i];
                if (ln->rva != XX_MS_PDB_NO_RVA && ln->length > 0) {
                    const char *fn = "";
                    if (ln->file >= 0 && (size_t)ln->file < lines.file_count) {
                        fn = lines.files[ln->file].name ? lines.files[ln->file].name : "";
                    }
                    if (line_count == line_capacity) {
                        size_t new_cap = line_capacity ? line_capacity * 2 : 1024;
                        dbg_a2l_line *grown = (dbg_a2l_line *)xx_arena_alloc_array(&arena, new_cap, sizeof(dbg_a2l_line));
                        if (!grown) {
                            ok = false;
                            break;
                        }
                        if (grown && line_count) {
                            memcpy(grown, all_lines, line_count * sizeof(dbg_a2l_line));
                        }
                        all_lines = grown;
                        line_capacity = new_cap;
                    }
                    if (all_lines && line_count < line_capacity) {
                        dbg_a2l_line *al = &all_lines[line_count++];
                        al->rva = ln->rva;
                        al->length = ln->length;
                        al->line = ln->line;
                        al->line_end = ln->line_end;
                        al->file_name = xx_arena_strdup(&arena, fn);
                        al->module_name = xx_arena_strdup(&arena, mod->module_name ? mod->module_name : "");
                    }
                }
            }
        }
        xx_ms_pdb_module_lines_free(&lines);
        if (arena.failed) {
            context->failed = true;
        }
        if (!ok || xxsym_int_pdb_oom(context)) {
            ok = false;
            break;
        }
    }

    /* Collect publics */
    if (ok && xx_ms_pdb_get_public_symbols(context->pdb, -1, &publics) && !xxsym_int_pdb_oom(context)) {
        if (publics.count > 0) {
            all_pubs = (dbg_a2l_pub *)xx_arena_alloc_array(&arena, publics.count, sizeof(dbg_a2l_pub));
            if (!all_pubs) ok = false;
            for (i = 0; ok && i < publics.count; i++) {
                if (publics.items[i].address != (uint64_t)-1) {
                    all_pubs[pub_count].rva = publics.items[i].address;
                    all_pubs[pub_count].name = xx_arena_strdup(&arena, publics.items[i].name ? publics.items[i].name : "");
                    pub_count++;
                }
            }
        }
    }
    xx_ms_pdb_symbol_list_free(&publics);
    if (arena.failed) {
        context->failed = true;
    }

    if (ok && xxsym_int_pdb_oom(context)) {
        ok = false;
    }

    if (ok && all_procs && proc_count > 1) {
        qsort(all_procs, proc_count, sizeof(dbg_a2l_proc), dbg_cmp_a2l_proc);
    }
    if (ok && all_lines && line_count > 1) {
        qsort(all_lines, line_count, sizeof(dbg_a2l_line), dbg_cmp_a2l_line);
    }
    if (ok && all_pubs && pub_count > 1) {
        qsort(all_pubs, pub_count, sizeof(dbg_a2l_pub), dbg_cmp_a2l_pub);
    }

    if (ok) {
        if (options->json) {
            json = dbg_json_writer_create(context, device);
            if (!json) ok = false;
            else {
                xx_json_writer_begin_object(json, NULL);
                xx_json_writer_begin_array(json, "rvas");
            }
        } else {
            xx_buf_append_str(&buf, "# ADDR2LINE\n\n");
        }
    }

    /* Process target RVAs */
    if (ok && options->rvas && options->rva_count > 0) {
        size_t r;
        for (r = 0; r < options->rva_count; r++) {
            uint64_t target_rva = options->rvas[r];
            const dbg_a2l_proc *matched_proc = NULL;
            const dbg_a2l_line *matched_line = NULL;
            const dbg_a2l_pub *nearest_pub = NULL;
            char rva_str[32];
            snprintf(rva_str, sizeof(rva_str), "0x%08llX", (unsigned long long)target_rva);

            if (xxsym_int_pdb_poll_cancel(context)) {
                ok = false;
                break;
            }

            /* Inside a section of the image? (unknown = yes when the PDB has
             * no section headers) */
            bool in_image = !have_sections;
            dbg_a2l_frame frames[DBG_A2L_MAX_FRAMES];
            size_t frame_count = 0;
            xx_ms_pdb_module_lines m_lines = {0};
            bool has_m_lines = false;

            for (i = 0; have_sections && i < sections.count; i++) {
                const xx_ms_pdb_section_header *sh = &sections.items[i];
                uint32_t vsize = sh->virtual_size > sh->size_of_raw_data ? sh->virtual_size : sh->size_of_raw_data;
                if (target_rva >= sh->virtual_address && target_rva < (uint64_t)sh->virtual_address + vsize) {
                    in_image = true;
                    break;
                }
            }

            /* The procedure containing target_rva: the last one starting at
             * or before it that also covers it (procs are sorted by rva) */
            if (in_image && all_procs && proc_count > 0) {
                size_t lo = 0, hi = proc_count;
                while (lo < hi) {
                    size_t mid = lo + (hi - lo) / 2;
                    if (all_procs[mid].rva <= target_rva) lo = mid + 1;
                    else hi = mid;
                }
                for (i = lo; i > 0; i--) {
                    const dbg_a2l_proc *cp = &all_procs[i - 1];
                    if (target_rva < cp->rva + cp->code_size) {
                        matched_proc = cp;
                        break;
                    }
                    if (lo - i >= 64) break; /* nested procs are rare; bound the walk */
                }
            }

            /* The line entry containing target_rva (the proc's own line
             * table gives the outermost frame's line: the call site of an
             * inlined function) */
            if (in_image && all_lines && line_count > 0) {
                size_t lo = 0, hi = line_count;
                while (lo < hi) {
                    size_t mid = lo + (hi - lo) / 2;
                    if (all_lines[mid].rva <= target_rva) lo = mid + 1;
                    else hi = mid;
                }
                for (i = lo; i > 0; i--) {
                    const dbg_a2l_line *cl = &all_lines[i - 1];
                    if (target_rva < cl->rva + cl->length) {
                        matched_line = cl;
                        break;
                    }
                    if (lo - i >= 16) break;
                }
            }

            /* Nearest public only when no procedure contains the address */
            if (in_image && !matched_proc && all_pubs && pub_count > 0) {
                size_t lo = 0, hi = pub_count;
                while (lo < hi) {
                    size_t mid = lo + (hi - lo) / 2;
                    if (all_pubs[mid].rva <= target_rva) lo = mid + 1;
                    else hi = mid;
                }
                if (lo > 0) {
                    nearest_pub = &all_pubs[lo - 1];
                }
            }

            /* Frames, innermost first: the deepest inline site whose code
             * range holds the address, then its parents, then the proc. */
            if (matched_proc && matched_proc->inlines && matched_proc->inline_count > 0) {
                int32_t deepest = -1;
                bool contains = false;
                for (i = 0; i < matched_proc->inline_count; i++) {
                    const xx_ms_pdb_inline_site *site = &matched_proc->inlines[i];
                    const xx_ms_pdb_inline_range *ir = dbg_a2l_site_range(site, target_rva, &contains);
                    if (ir && contains && (deepest < 0 || site->depth > matched_proc->inlines[deepest].depth)) {
                        deepest = (int32_t)i;
                    }
                }
                if (deepest >= 0) {
                    int32_t cur = deepest;
                    size_t guard = 0;
                    has_m_lines = xx_ms_pdb_get_module_lines(context->pdb, matched_proc->module_index, names, map, &m_lines);
                    if (xxsym_int_pdb_oom(context)) {
                        xx_ms_pdb_module_lines_free(&m_lines);
                        ok = false;
                        break;
                    }
                    while (cur >= 0 && (size_t)cur < matched_proc->inline_count && frame_count < DBG_A2L_MAX_FRAMES - 1 && guard++ < matched_proc->inline_count) {
                        const xx_ms_pdb_inline_site *site = &matched_proc->inlines[cur];
                        const xx_ms_pdb_inline_range *ir = dbg_a2l_site_range(site, target_rva, &contains);
                        dbg_a2l_frame *fr = &frames[frame_count++];
                        fr->name = (site->name && site->name[0]) ? site->name : "??";
                        fr->inlined = true;
                        dbg_a2l_site_location(has_m_lines ? &m_lines : NULL, site, ir, fr);
                        if (site->parent >= cur) break; /* parents come first in the stream */
                        cur = site->parent;
                    }
                }
            }
            if (matched_proc) {
                dbg_a2l_frame *fr = &frames[frame_count++];
                fr->name = (matched_proc->name && matched_proc->name[0]) ? matched_proc->name : "??";
                fr->inlined = false;
                fr->file_name = (matched_line && matched_line->file_name) ? matched_line->file_name : "";
                fr->line = matched_line ? matched_line->line : 0;
            }

            if (options->json) {
                char off_str[32];
                xx_json_writer_begin_object(json, NULL);
                xx_json_writer_string(json, "rva", rva_str);
                xx_json_writer_string(json, "module", matched_proc ? matched_proc->module_name : "");
                xx_json_writer_string(json, "function", matched_proc ? matched_proc->name : "");
                if (matched_proc) {
                    snprintf(off_str, sizeof(off_str), "0x%llX", (unsigned long long)(target_rva - matched_proc->rva));
                    xx_json_writer_string(json, "offset", off_str);
                } else {
                    xx_json_writer_string(json, "offset", "0x0");
                }
                xx_json_writer_bool(json, "in_image", in_image);
                xx_json_writer_string(json, "file", frame_count ? frames[0].file_name : (matched_line ? matched_line->file_name : ""));
                xx_json_writer_uint(json, "line", frame_count ? frames[0].line : (matched_line ? matched_line->line : 0));

                /* innermost first, as llvm-symbolizer */
                xx_json_writer_begin_array(json, "frames");
                for (i = 0; i < frame_count; i++) {
                    xx_json_writer_begin_object(json, NULL);
                    xx_json_writer_string(json, "function", frames[i].name);
                    xx_json_writer_string(json, "file", frames[i].file_name);
                    xx_json_writer_uint(json, "line", frames[i].line);
                    xx_json_writer_bool(json, "inlined", frames[i].inlined);
                    xx_json_writer_end_object(json);
                }
                xx_json_writer_end_array(json);

                if (nearest_pub) {
                    char pub_rva_str[32], pub_off_str[32];
                    snprintf(pub_rva_str, sizeof(pub_rva_str), "0x%08llX", (unsigned long long)nearest_pub->rva);
                    snprintf(pub_off_str, sizeof(pub_off_str), "0x%llX", (unsigned long long)(target_rva - nearest_pub->rva));

                    xx_json_writer_begin_object(json, "public");
                    xx_json_writer_string(json, "name", nearest_pub->name);
                    xx_json_writer_string(json, "rva", pub_rva_str);
                    xx_json_writer_string(json, "offset", pub_off_str);
                    xx_json_writer_end_object(json);
                } else {
                    xx_json_writer_null(json, "public");
                }

                xx_json_writer_end_object(json);
            } else {
                xx_buf_append_str(&buf, rva_str);
                xx_buf_append_str(&buf, ": ");
                if (matched_proc) {
                    xx_buf_append_str(&buf, matched_proc->module_name);
                    xx_buf_append_char(&buf, '!');
                    xx_buf_append_str(&buf, matched_proc->name);
                    xx_buf_append_str(&buf, "+0x");
                    xx_buf_append_hex(&buf, target_rva - matched_proc->rva, false);
                } else {
                    xx_buf_append_str(&buf, "<unknown>");
                }
                xx_buf_append_char(&buf, '\n');

                /* llvm-symbolizer --pretty-print style: innermost frame
                 * first, each caller of an inlined frame "(inlined by)" */
                for (i = 0; i < frame_count; i++) {
                    xx_buf_append_str(&buf, i ? "     (inlined by) " : "    ");
                    xx_buf_append_str(&buf, frames[i].name);
                    xx_buf_append_str(&buf, " at ");
                    xx_buf_append_str(&buf, frames[i].file_name[0] ? frames[i].file_name : "??");
                    xx_buf_append_char(&buf, ':');
                    xx_buf_append_u64(&buf, frames[i].line);
                    xx_buf_append_char(&buf, '\n');
                }
                if (frame_count == 0 && matched_line) {
                    xx_buf_append_str(&buf, "    at ");
                    xx_buf_append_str(&buf, matched_line->file_name);
                    xx_buf_append_char(&buf, ':');
                    xx_buf_append_u64(&buf, matched_line->line);
                    xx_buf_append_char(&buf, '\n');
                }

                if (nearest_pub) {
                    xx_buf_append_str(&buf, "    nearest public: ");
                    xx_buf_append_str(&buf, nearest_pub->name);
                    xx_buf_append_str(&buf, "+0x");
                    xx_buf_append_hex(&buf, target_rva - nearest_pub->rva, false);
                    xx_buf_append_str(&buf, " (0x");
                    xx_buf_append_hex(&buf, nearest_pub->rva, true);
                    xx_buf_append_str(&buf, ")\n");
                }
                xx_buf_append_char(&buf, '\n');

                if (!dbg_buf_check_flush(device, &buf)) {
                    ok = false;
                }
            }
            if (has_m_lines) {
                xx_ms_pdb_module_lines_free(&m_lines); /* frame file names point into it */
            }
            if (!ok) {
                break;
            }
        }
    }

    if (ok && xxsym_int_pdb_oom(context)) {
        ok = false;
    }

    if (ok) {
        if (options->json) {
            xx_json_writer_end_array(json);
            xx_json_writer_end_object(json);
            ok = xx_json_writer_finish(json);
            dbg_json_writer_destroy(context, json);
            json = NULL;
        } else {
            ok = dbg_write_buf(device, &buf);
        }
    }
    if (json) {
        dbg_json_writer_destroy(context, json);
    }

    xx_ms_pdb_section_header_list_free(&sections);
    xx_ms_pdb_module_list_free(&modules);
    if (map) xx_ms_pdb_addr_map_close(map);
    if (names) xx_ms_pdb_names_close(names);
    dbg_buf_free(context, &buf);
    dbg_arena_free(context, &arena);
    return ok;
}

/* ---- Mode 4: Breakpad --------------------------------------------------- */

typedef struct dbg_bp_file {
    const char *name;
    size_t id;
} dbg_bp_file;

typedef struct dbg_bp_line {
    uint64_t rva;
    uint32_t size;
    uint32_t line;
    size_t file_id;
} dbg_bp_line;

typedef struct dbg_bp_func {
    uint64_t rva;
    uint32_t size;
    uint32_t param_size;
    const char *name;
    dbg_bp_line *lines;
    size_t line_count;
    bool multi;
    size_t order; /* collection order: last sort key (qsort is not stable) */
} dbg_bp_func;

typedef struct dbg_bp_pub {
    uint64_t rva;
    uint32_t param_size;
    const char *name;
    bool multi;
    size_t order;
} dbg_bp_pub;

/* A module line entry by address, for the per-FUNC range lookups. */
typedef struct dbg_bp_line_ref {
    uint64_t rva;
    size_t index; /* into xx_ms_pdb_module_lines.lines */
} dbg_bp_line_ref;

typedef struct dbg_bp_stack {
    uint64_t rva; /* image rva (after OMAP) */
    bool is_fpo;  /* FPO_DATA, else FRAMEDATA */
    size_t index; /* into frame_info.fpo / frame_info.frames */
} dbg_bp_stack;

static int dbg_cmp_bp_func_rva(const void *a, const void *b)
{
    const dbg_bp_func *f1 = *(const dbg_bp_func *const *)a;
    const dbg_bp_func *f2 = *(const dbg_bp_func *const *)b;
    if (f1->rva != f2->rva) return (f1->rva < f2->rva) ? -1 : 1;
    if (f1->size != f2->size) return (f1->size > f2->size) ? -1 : 1; /* the largest first */
    if (f1->order != f2->order) return (f1->order < f2->order) ? -1 : 1;
    return 0;
}

static int dbg_cmp_bp_pub_rva(const void *a, const void *b)
{
    const dbg_bp_pub *p1 = (const dbg_bp_pub *)a;
    const dbg_bp_pub *p2 = (const dbg_bp_pub *)b;
    if (p1->rva != p2->rva) return (p1->rva < p2->rva) ? -1 : 1;
    if (p1->order != p2->order) return (p1->order < p2->order) ? -1 : 1;
    return 0;
}

static int dbg_cmp_bp_stack(const void *a, const void *b)
{
    const dbg_bp_stack *s1 = (const dbg_bp_stack *)a;
    const dbg_bp_stack *s2 = (const dbg_bp_stack *)b;
    if (s1->rva != s2->rva) return (s1->rva < s2->rva) ? -1 : 1;
    if (s1->is_fpo != s2->is_fpo) return s1->is_fpo ? 1 : -1;
    if (s1->index != s2->index) return (s1->index < s2->index) ? -1 : 1;
    return 0;
}

static int dbg_cmp_bp_line_ref(const void *a, const void *b)
{
    const dbg_bp_line_ref *r1 = (const dbg_bp_line_ref *)a;
    const dbg_bp_line_ref *r2 = (const dbg_bp_line_ref *)b;
    if (r1->rva != r2->rva) return (r1->rva < r2->rva) ? -1 : 1;
    if (r1->index != r2->index) return (r1->index < r2->index) ? -1 : 1;
    return 0;
}

/* The file name part of a path ('/', '\\' and a drive colon end a directory). */
static const char *dbg_base_name(const char *path)
{
    const char *base = path ? path : "";
    const char *p;
    for (p = base; *p; p++) {
        if (*p == '/' || *p == '\\' || *p == ':') {
            base = p + 1;
        }
    }
    return base;
}

/* Appends a symbol name for a one-line text record: never empty, CR / LF
 * replaced by spaces so a record stays one line. */
static void dbg_append_one_line_name(xx_buf_t *buf, const char *name)
{
    const char *p;
    if (!name || !name[0]) {
        xx_buf_append_str(buf, "<name omitted>");
        return;
    }
    for (p = name; *p; p++) {
        xx_buf_append_char(buf, (*p == '\n' || *p == '\r') ? ' ' : *p);
    }
}

/* First index in sorted stack records with rva >= key. */
static size_t dbg_bp_stack_lower(const dbg_bp_stack *recs, size_t count, uint64_t key)
{
    size_t lo = 0, hi = count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (recs[mid].rva < key) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}

static size_t dbg_bp_get_or_add_file(xx_arena_t *arena, dbg_bp_file **files, size_t *count, size_t *capacity, const char *name)
{
    size_t i;
    for (i = 0; i < *count; i++) {
        if (dbg_strcasecmp((*files)[i].name, name) == 0) {
            return (*files)[i].id;
        }
    }
    if (*count == *capacity) {
        size_t new_cap = *capacity ? *capacity * 2 : 128;
        dbg_bp_file *grown = (dbg_bp_file *)xx_arena_alloc_array(arena, new_cap, sizeof(dbg_bp_file));
        if (!grown) return 0;
        if (grown && *count) {
            memcpy(grown, *files, *count * sizeof(dbg_bp_file));
        }
        *files = grown;
        *capacity = new_cap;
    }
    if (*files && *count < *capacity) {
        size_t id = *count;
        (*files)[id].name = xx_arena_strdup(arena, name ? name : "");
        if (!(*files)[id].name) return 0;
        (*files)[id].id = id;
        (*count)++;
        return id;
    }
    return 0;
}

static bool dbg_write_breakpad(xxsym_pdb_context *context, const xxsym_pdb_debug_options *options, xx_io_device *device)
{
    xx_ms_pdb_names *names = xx_ms_pdb_names_open(context->pdb);
    xx_ms_pdb_addr_map *map = xx_ms_pdb_addr_map_open(context->pdb);
    xx_ms_pdb_dbi_info dbi = xx_ms_pdb_get_dbi_info(context->pdb);
    xx_ms_pdb_info p_info = xx_ms_pdb_get_pdb_info(context->pdb);
    xx_ms_pdb_module_list modules = {0};
    xx_ms_pdb_symbol_list publics = {0};
    xx_ms_pdb_frame_info frame_info = {0};
    xx_arena_t arena;
    xx_buf_t buf;
    dbg_bp_file *files = NULL;
    size_t file_count = 0, file_capacity = 0;
    dbg_bp_func **funcs = NULL;
    size_t func_count = 0, func_capacity = 0;
    dbg_bp_pub *raw_pubs = NULL;
    size_t pub_count = 0, pub_capacity = 0;
    dbg_bp_stack *stack_records = NULL;
    size_t stack_count = 0;
    xx_ms_pdb_section_header_list sections = {0};
    bool have_sections = false;
    size_t order = 0;
    const char *arch_str = "x86_64";
    char guid_age[64];
    bool ok = true;
    size_t m, i, j;

    xx_arena_init(&arena);
    xx_buf_init(&buf);

    if (dbi.is_valid) {
        if (dbi.machine == 0x8664) arch_str = "x86_64";
        else if (dbi.machine == 0x014C) arch_str = "x86";
        else if (dbi.machine == 0xAA64) arch_str = "arm64";
        else if (dbi.machine == 0x01C0 || dbi.machine == 0x01C2 || dbi.machine == 0x01C4) arch_str = "arm";
        else if (dbi.machine == 0x0200) arch_str = "ia64";
        else if (dbi.machine == 0x0166) arch_str = "mips";
        else if (dbi.machine == 0x01F0 || dbi.machine == 0x01F1) arch_str = "ppc";
    }
    have_sections = xx_ms_pdb_get_section_headers(context->pdb, &sections) && sections.count > 0;

    /* Format GUID + AGE in uppercase hex, without dashes or braces */
    {
        size_t k = 0;
        const char *g = p_info.guid ? p_info.guid : "";
        while (*g && k < 32) {
            if (isxdigit((unsigned char)*g)) {
                guid_age[k++] = (char)toupper((unsigned char)*g);
            }
            g++;
        }
        guid_age[k] = 0;
        snprintf(guid_age + k, sizeof(guid_age) - k, "%X", p_info.age);
    }

    /* MODULE windows <arch> <GUIDAGE> <pdb file name>: the debug file is the
     * PDB being read (its base name, as dump_syms writes it). */
    xx_buf_append_str(&buf, "MODULE windows ");
    xx_buf_append_str(&buf, arch_str);
    xx_buf_append_char(&buf, ' ');
    xx_buf_append_str(&buf, guid_age);
    xx_buf_append_char(&buf, ' ');
    {
        const char *pdb_name = dbg_base_name(context->path);
        xx_buf_append_str(&buf, pdb_name[0] ? pdb_name : "unknown.pdb");
    }
    xx_buf_append_char(&buf, '\n');

    /* INFO CODE_ID */
    if (options->code_id && options->code_id[0]) {
        xx_buf_append_str(&buf, "INFO CODE_ID ");
        xx_buf_append_str(&buf, options->code_id);
        if (options->code_file && options->code_file[0]) {
            xx_buf_append_char(&buf, ' ');
            xx_buf_append_str(&buf, options->code_file);
        }
        xx_buf_append_char(&buf, '\n');
    }

    /* Frame info -> STACK WIN records, sorted by image rva; they also give
     * the FUNC parameter sizes. */
    xx_ms_pdb_get_frame_info(context->pdb, names, &frame_info);
    {
        size_t total_stack = frame_info.frame_count + frame_info.fpo_count;
        if (total_stack > 0) {
            stack_records = (dbg_bp_stack *)xx_arena_alloc_array(&arena, total_stack, sizeof(dbg_bp_stack));
            if (!stack_records) {
                ok = false;
            }
        }
        for (i = 0; ok && i < frame_info.frame_count; i++) {
            uint64_t rva = map ? xx_ms_pdb_addr_map_omap(map, frame_info.frames[i].rva_start) : frame_info.frames[i].rva_start;
            if (rva == XX_MS_PDB_NO_RVA) continue;
            stack_records[stack_count].rva = rva;
            stack_records[stack_count].is_fpo = false;
            stack_records[stack_count].index = i;
            stack_count++;
        }
        for (i = 0; ok && i < frame_info.fpo_count; i++) {
            uint64_t rva = map ? xx_ms_pdb_addr_map_omap(map, frame_info.fpo[i].rva_start) : frame_info.fpo[i].rva_start;
            if (rva == XX_MS_PDB_NO_RVA) continue;
            stack_records[stack_count].rva = rva;
            stack_records[stack_count].is_fpo = true;
            stack_records[stack_count].index = i;
            stack_count++;
        }
        if (stack_count > 1) {
            qsort(stack_records, stack_count, sizeof(dbg_bp_stack), dbg_cmp_bp_stack);
        }
    }

    /* Collect procs, lines, files */
    if (ok && xx_ms_pdb_get_modules(context->pdb, &modules)) {
        for (m = 0; m < modules.count && ok; m++) {
            const xx_ms_pdb_module *mod = &modules.items[m];
            xx_ms_pdb_module_procs procs = {0};
            xx_ms_pdb_module_lines lines = {0};
            dbg_bp_line_ref *refs = NULL;
            size_t ref_count = 0;
            size_t *file_map = NULL;

            if (xxsym_int_pdb_poll_cancel(context)) {
                ok = false;
                break;
            }

            xx_ms_pdb_get_module_lines(context->pdb, mod->index, names, map, &lines);

            /* The module's real line entries sorted by address (hidden lines
             * 0xFEEFEE / 0xF00F00, entries without an rva and empty ones
             * left out); file index -> FILE id resolved once per module. */
            if (lines.line_count > 0) {
                refs = (dbg_bp_line_ref *)xx_mem_alloc(lines.line_count * sizeof(dbg_bp_line_ref));
                if (!refs) {
                    context->failed = true;
                    ok = false;
                }
                for (j = 0; ok && j < lines.line_count; j++) {
                    const xx_ms_pdb_line *ln = &lines.lines[j];
                    if (ln->line == 0xFEEFEE || ln->line == 0xF00F00 || ln->rva == XX_MS_PDB_NO_RVA || ln->length == 0) {
                        continue;
                    }
                    refs[ref_count].rva = ln->rva;
                    refs[ref_count].index = j;
                    ref_count++;
                }
                if (ref_count > 1) {
                    qsort(refs, ref_count, sizeof(dbg_bp_line_ref), dbg_cmp_bp_line_ref);
                }
            }
            if (ok && lines.file_count > 0) {
                file_map = (size_t *)xx_mem_alloc(lines.file_count * sizeof(size_t));
                if (!file_map) {
                    context->failed = true;
                    ok = false;
                } else {
                    for (j = 0; j < lines.file_count; j++) {
                        file_map[j] = (size_t)-1;
                    }
                }
            }

            if (ok && xx_ms_pdb_get_module_procs(context->pdb, mod->index, map, &procs)) {
                for (i = 0; i < procs.proc_count && ok; i++) {
                    const xx_ms_pdb_proc_detail *pd = &procs.procs[i];
                    dbg_bp_func *f;
                    uint64_t end;
                    size_t lo, hi, k, n;

                    if (pd->rva == XX_MS_PDB_NO_RVA || pd->code_size == 0) {
                        continue;
                    }
                    f = (dbg_bp_func *)xx_arena_alloc(&arena, sizeof(dbg_bp_func));
                    if (!f) {
                        ok = false;
                        break;
                    }
                    end = pd->rva + pd->code_size;
                    f->rva = pd->rva;
                    f->size = pd->code_size;
                    f->param_size = 0;
                    f->name = xx_arena_strdup(&arena, pd->name ? pd->name : "");
                    f->multi = false;
                    f->line_count = 0;
                    f->lines = NULL;
                    f->order = order++;

                    /* Parameter size: frame data at the FUNC start, else FPO */
                    k = dbg_bp_stack_lower(stack_records, stack_count, pd->rva);
                    {
                        bool found = false;
                        size_t s;
                        for (s = k; s < stack_count && stack_records[s].rva == pd->rva; s++) {
                            if (!stack_records[s].is_fpo) {
                                f->param_size = frame_info.frames[stack_records[s].index].params_size;
                                found = true;
                                break;
                            }
                        }
                        if (!found && k < stack_count && stack_records[k].rva == pd->rva && stack_records[k].is_fpo) {
                            f->param_size = (uint32_t)frame_info.fpo[stack_records[k].index].params_dwords * 4u;
                        }
                    }

                    /* Line records inside [rva, rva + size), one per address,
                     * each cut at the FUNC end. */
                    lo = 0;
                    hi = ref_count;
                    while (lo < hi) {
                        size_t mid = lo + (hi - lo) / 2;
                        if (refs[mid].rva < pd->rva) lo = mid + 1;
                        else hi = mid;
                    }
                    for (n = 0, k = lo; k < ref_count && refs[k].rva < end; k++) {
                        n++;
                    }
                    if (n > 0) {
                        f->lines = (dbg_bp_line *)xx_arena_alloc_array(&arena, n, sizeof(dbg_bp_line));
                        if (!f->lines) {
                            ok = false;
                            break;
                        }
                        for (k = lo; k < lo + n; k++) {
                            const xx_ms_pdb_line *ln = &lines.lines[refs[k].index];
                            dbg_bp_line *out_ln;
                            uint64_t len = ln->length;
                            size_t fid;
                            if (f->line_count > 0 && f->lines[f->line_count - 1].rva == ln->rva) {
                                continue; /* same address twice: keep the first */
                            }
                            if (ln->rva + len > end) {
                                len = end - ln->rva;
                            }
                            if (ln->file >= 0 && (size_t)ln->file < lines.file_count && file_map) {
                                if (file_map[ln->file] == (size_t)-1) {
                                    const char *fname = lines.files[ln->file].name;
                                    file_map[ln->file] = dbg_bp_get_or_add_file(&arena, &files, &file_count, &file_capacity, (fname && fname[0]) ? fname : "<unknown>");
                                }
                                fid = file_map[ln->file];
                            } else {
                                fid = dbg_bp_get_or_add_file(&arena, &files, &file_count, &file_capacity, "<unknown>");
                            }
                            out_ln = &f->lines[f->line_count++];
                            out_ln->rva = ln->rva;
                            out_ln->size = (uint32_t)len;
                            out_ln->line = ln->line;
                            out_ln->file_id = fid;
                        }
                    }

                    if (func_count == func_capacity) {
                        size_t new_cap = func_capacity ? func_capacity * 2 : 256;
                        dbg_bp_func **grown = (dbg_bp_func **)xx_mem_realloc(funcs, new_cap * sizeof(dbg_bp_func *));
                        if (!grown) {
                            context->failed = true;
                            ok = false;
                            break;
                        }
                        funcs = grown;
                        func_capacity = new_cap;
                    }
                    funcs[func_count++] = f;
                }
                xx_ms_pdb_module_procs_free(&procs);
            }

            if (refs) xx_mem_free(refs);
            if (file_map) xx_mem_free(file_map);
            xx_ms_pdb_module_lines_free(&lines);
        }
        xx_ms_pdb_module_list_free(&modules);
    }
    if (!xx_arena_ok(&arena)) {
        ok = false; /* a FILE name or FUNC name allocation failed */
    }
    /* A module whose lines or procedures failed to load would be missing: write nothing more */
    if (ok && xxsym_int_pdb_oom(context)) {
        ok = false;
    }

    /* Output FILE records (only files some line record uses) */
    for (i = 0; ok && i < file_count; i++) {
        xx_buf_append_str(&buf, "FILE ");
        xx_buf_append_u64(&buf, files[i].id);
        xx_buf_append_char(&buf, ' ');
        dbg_append_one_line_name(&buf, files[i].name);
        xx_buf_append_char(&buf, '\n');
    }
    if (ok && !dbg_buf_check_flush(device, &buf)) {
        ok = false;
    }

    /* Sort funcs; several at one address are written once, marked m */
    if (ok && funcs && func_count > 1) {
        qsort(funcs, func_count, sizeof(dbg_bp_func *), dbg_cmp_bp_func_rva);
        for (i = 0; i < func_count; i++) {
            if ((i > 0 && funcs[i - 1]->rva == funcs[i]->rva) || (i + 1 < func_count && funcs[i + 1]->rva == funcs[i]->rva)) {
                funcs[i]->multi = true;
            }
        }
    }

    /* Collect code publics not inside a FUNC */
    if (ok && xx_ms_pdb_get_public_symbols(context->pdb, -1, &publics)) {
        for (i = 0; i < publics.count && ok; i++) {
            const xx_ms_pdb_symbol *pub = &publics.items[i];
            if (pub->address != (uint64_t)-1) {
                bool covered = false;
                bool in_code = !have_sections;
                size_t lo = 0, hi = func_count, s;
                /* dump_syms leaves out a public where a FUNC starts */
                while (lo < hi) {
                    size_t mid = lo + (hi - lo) / 2;
                    if (funcs[mid]->rva < pub->address) lo = mid + 1;
                    else hi = mid;
                }
                covered = (lo < func_count && funcs[lo]->rva == pub->address);
                for (s = 0; have_sections && s < sections.count; s++) {
                    const xx_ms_pdb_section_header *sh = &sections.items[s];
                    uint32_t vsize = sh->virtual_size ? sh->virtual_size : sh->size_of_raw_data;
                    if (pub->address >= sh->virtual_address && pub->address < (uint64_t)sh->virtual_address + vsize) {
                        in_code = (sh->characteristics & 0x20000020u) != 0; /* MEM_EXECUTE | CNT_CODE */
                        break;
                    }
                }
                if (!covered && in_code) {
                    if (pub_count == pub_capacity) {
                        size_t new_cap = pub_capacity ? pub_capacity * 2 : 256;
                        dbg_bp_pub *grown = (dbg_bp_pub *)xx_mem_realloc(raw_pubs, new_cap * sizeof(dbg_bp_pub));
                        if (!grown) {
                            context->failed = true;
                            ok = false;
                            break;
                        }
                        raw_pubs = grown;
                        pub_capacity = new_cap;
                    }
                    {
                        dbg_bp_pub *bp_pub = &raw_pubs[pub_count++];
                        bp_pub->rva = pub->address;
                        bp_pub->param_size = 0;
                        bp_pub->name = xx_arena_strdup(&arena, pub->name ? pub->name : "");
                        bp_pub->multi = false;
                        bp_pub->order = order++;
                        if (!bp_pub->name) {
                            context->failed = true;
                            ok = false;
                        }
                    }
                }
            }
        }
        xx_ms_pdb_symbol_list_free(&publics);

        if (ok && raw_pubs && pub_count > 1) {
            qsort(raw_pubs, pub_count, sizeof(dbg_bp_pub), dbg_cmp_bp_pub_rva);
            for (i = 0; i < pub_count; i++) {
                if ((i > 0 && raw_pubs[i - 1].rva == raw_pubs[i].rva) || (i + 1 < pub_count && raw_pubs[i + 1].rva == raw_pubs[i].rva)) {
                    raw_pubs[i].multi = true;
                }
            }
        }
    }
    /* Publics that failed to load or copy would be missing */
    if (ok && xxsym_int_pdb_oom(context)) {
        ok = false;
    }

    /* FUNC and PUBLIC records merged by address (FUNCs first at one address;
     * only the first record of an address is written: FUNC m / PUBLIC m). */
    if (ok) {
        size_t fi = 0, pi = 0;
        uint64_t last_func_rva = XX_MS_PDB_NO_RVA;
        uint64_t last_pub_rva = XX_MS_PDB_NO_RVA;
        while (ok && (fi < func_count || pi < pub_count)) {
            bool take_func = (fi < func_count) && (pi >= pub_count || funcs[fi]->rva <= raw_pubs[pi].rva);
            if (take_func) {
                const dbg_bp_func *f = funcs[fi++];
                if (f->rva == last_func_rva) {
                    continue; /* another symbol at the same address, already marked m */
                }
                last_func_rva = f->rva;
                xx_buf_appendf(&buf, "FUNC %s%llx %x %x ", f->multi ? "m " : "", (unsigned long long)f->rva, (unsigned)f->size, (unsigned)f->param_size);
                dbg_append_one_line_name(&buf, f->name);
                xx_buf_append_char(&buf, '\n');
                for (j = 0; j < f->line_count; j++) {
                    xx_buf_appendf(&buf, "%llx %x %u %llu\n", (unsigned long long)f->lines[j].rva, (unsigned)f->lines[j].size, (unsigned)f->lines[j].line,
                                   (unsigned long long)f->lines[j].file_id);
                }
            } else {
                const dbg_bp_pub *p = &raw_pubs[pi++];
                if (p->rva == last_pub_rva) {
                    continue;
                }
                last_pub_rva = p->rva;
                xx_buf_appendf(&buf, "PUBLIC %s%llx %x ", p->multi ? "m " : "", (unsigned long long)p->rva, (unsigned)p->param_size);
                dbg_append_one_line_name(&buf, p->name);
                xx_buf_append_char(&buf, '\n');
            }
            if (!dbg_buf_check_flush(device, &buf)) {
                ok = false;
            }
        }
    }

    /* STACK WIN records (x86 frame data / FPO), Breakpad field order:
     * type rva code_size prologue_size epilogue_size parameter_size
     * saved_register_size local_size max_stack_size has_program_string
     * program_string_OR_allocates_base_pointer. */
    for (i = 0; ok && i < stack_count; i++) {
        const dbg_bp_stack *sr = &stack_records[i];
        if (!sr->is_fpo) {
            const xx_ms_pdb_frame_data *fd = &frame_info.frames[sr->index];
            bool has_prog = (fd->program && fd->program[0]) ? true : false;
            xx_buf_appendf(&buf, "STACK WIN 4 %llx %x %x 0 %x %x %x %x %d ", (unsigned long long)sr->rva, (unsigned)fd->code_size, (unsigned)fd->prolog_size,
                           (unsigned)fd->params_size, (unsigned)fd->saved_regs_size, (unsigned)fd->locals_size, (unsigned)fd->max_stack_size, has_prog ? 1 : 0);
            if (has_prog) {
                dbg_append_one_line_name(&buf, fd->program);
            } else {
                xx_buf_append_char(&buf, '0');
            }
            xx_buf_append_char(&buf, '\n');
        } else {
            const xx_ms_pdb_fpo *fp = &frame_info.fpo[sr->index];
            xx_buf_appendf(&buf, "STACK WIN %x %llx %x %x 0 %x %x %x 0 0 %u\n", (unsigned)fp->frame_type, (unsigned long long)sr->rva, (unsigned)fp->proc_size,
                           (unsigned)fp->prolog_size, (unsigned)fp->params_dwords * 4u, (unsigned)fp->saved_regs * 4u, (unsigned)fp->locals_dwords * 4u,
                           fp->use_bp ? 1u : 0u);
        }
        if (!dbg_buf_check_flush(device, &buf)) {
            ok = false;
        }
    }

    if (ok) {
        ok = dbg_write_buf(device, &buf);
    }

    if (funcs) xx_mem_free(funcs);
    if (raw_pubs) xx_mem_free(raw_pubs);
    xx_ms_pdb_section_header_list_free(&sections);
    xx_ms_pdb_frame_info_free(&frame_info);
    if (map) xx_ms_pdb_addr_map_close(map);
    if (names) xx_ms_pdb_names_close(names);
    dbg_buf_free(context, &buf);
    dbg_arena_free(context, &arena);
    return ok;
}

/* ---- Mode 5: Map -------------------------------------------------------- */

typedef struct dbg_map_contrib {
    uint16_t section;
    uint32_t offset;
    uint64_t rva;
    uint32_t size;
    uint32_t characteristics;
    const char *module;
    const char *object;
} dbg_map_contrib;

typedef struct dbg_map_public {
    uint64_t rva;
    uint16_t section;
    uint32_t offset;
    const char *name;
    const char *module;
} dbg_map_public;

static int dbg_cmp_map_contrib(const void *a, const void *b)
{
    const dbg_map_contrib *c1 = (const dbg_map_contrib *)a;
    const dbg_map_contrib *c2 = (const dbg_map_contrib *)b;
    if (c1->section != c2->section) return (c1->section < c2->section) ? -1 : 1;
    if (c1->offset != c2->offset) return (c1->offset < c2->offset) ? -1 : 1;
    return 0;
}

static int dbg_cmp_map_public(const void *a, const void *b)
{
    const dbg_map_public *p1 = (const dbg_map_public *)a;
    const dbg_map_public *p2 = (const dbg_map_public *)b;
    if (p1->rva < p2->rva) return -1;
    if (p1->rva > p2->rva) return 1;
    return 0;
}

static bool dbg_write_map(xxsym_pdb_context *context, const xxsym_pdb_debug_options *options, xx_io_device *device)
{
    xx_ms_pdb_addr_map *map = xx_ms_pdb_addr_map_open(context->pdb);
    xx_ms_pdb_section_header_list sec_headers = {0};
    xx_ms_pdb_section_contrib_list contribs = {0};
    xx_ms_pdb_symbol_list publics = {0};
    xx_ms_pdb_module_list modules = {0};
    xx_arena_t arena;
    xx_buf_t buf;
    xx_json_writer *json = NULL;
    dbg_map_contrib *map_contribs = NULL;
    size_t map_contrib_count = 0;
    dbg_map_public *map_pubs = NULL;
    size_t map_pub_count = 0;
    bool ok = true;
    size_t i;

    xx_arena_init(&arena);
    xx_buf_init(&buf);

    xx_ms_pdb_get_section_headers(context->pdb, &sec_headers);
    if (xxsym_int_pdb_oom(context)) {
        ok = false;
        goto done;
    }
    xx_ms_pdb_get_section_contribs(context->pdb, -1, &contribs);
    if (xxsym_int_pdb_oom(context)) {
        ok = false;
        goto done;
    }
    xx_ms_pdb_get_public_symbols(context->pdb, -1, &publics);
    if (xxsym_int_pdb_oom(context)) {
        ok = false;
        goto done;
    }
    xx_ms_pdb_get_modules(context->pdb, &modules);
    if (xxsym_int_pdb_oom(context)) {
        ok = false;
        goto done;
    }

    if (contribs.count > 0) {
        map_contribs = (dbg_map_contrib *)xx_arena_alloc_array(&arena, contribs.count, sizeof(dbg_map_contrib));
        if (!map_contribs) ok = false;
        for (i = 0; ok && i < contribs.count; i++) {
            const xx_ms_pdb_section_contrib *sc = &contribs.items[i];
            const char *mod_name = "";
            const char *obj_name = "";
            uint64_t rva = map ? xx_ms_pdb_addr_map_rva(map, sc->section, (uint32_t)sc->offset) : XX_MS_PDB_NO_RVA;

            if (sc->module_index < modules.count) {
                mod_name = modules.items[sc->module_index].module_name ? modules.items[sc->module_index].module_name : "";
                obj_name = modules.items[sc->module_index].object_name ? modules.items[sc->module_index].object_name : "";
            }

            map_contribs[map_contrib_count].section = sc->section;
            map_contribs[map_contrib_count].offset = (uint32_t)sc->offset;
            map_contribs[map_contrib_count].rva = rva;
            map_contribs[map_contrib_count].size = (uint32_t)sc->size;
            map_contribs[map_contrib_count].characteristics = sc->characteristics;
            map_contribs[map_contrib_count].module = xx_arena_strdup(&arena, mod_name);
            map_contribs[map_contrib_count].object = xx_arena_strdup(&arena, obj_name);
            map_contrib_count++;
        }
        qsort(map_contribs, map_contrib_count, sizeof(dbg_map_contrib), dbg_cmp_map_contrib);
    }

    if (publics.count > 0) {
        map_pubs = (dbg_map_public *)xx_arena_alloc_array(&arena, publics.count, sizeof(dbg_map_public));
        if (!map_pubs) ok = false;
        for (i = 0; ok && i < publics.count; i++) {
            const xx_ms_pdb_symbol *pub = &publics.items[i];
            const char *mod_name = "";
            if (pub->module_index >= 0 && (size_t)pub->module_index < modules.count) {
                mod_name = modules.items[pub->module_index].module_name ? modules.items[pub->module_index].module_name : "";
            }
            map_pubs[map_pub_count].rva = pub->address;
            map_pubs[map_pub_count].section = pub->segment;
            map_pubs[map_pub_count].offset = pub->offset;
            map_pubs[map_pub_count].name = xx_arena_strdup(&arena, pub->name ? pub->name : "");
            map_pubs[map_pub_count].module = xx_arena_strdup(&arena, mod_name);
            map_pub_count++;
        }
        qsort(map_pubs, map_pub_count, sizeof(dbg_map_public), dbg_cmp_map_public);
    }

    if (arena.failed) {
        context->failed = true;
        ok = false;
        goto done;
    }

    if (options->json) {
        json = dbg_json_writer_create(context, device);
        if (!json) ok = false;
        else {
            xx_json_writer_begin_object(json, NULL);

            /* Sections */
            xx_json_writer_begin_array(json, "sections");
            for (i = 0; i < sec_headers.count; i++) {
                char va_str[32], vs_str[32], raw_str[32], ch_str[32];
                snprintf(va_str, sizeof(va_str), "0x%08X", sec_headers.items[i].virtual_address);
                snprintf(vs_str, sizeof(vs_str), "0x%08X", sec_headers.items[i].virtual_size);
                snprintf(raw_str, sizeof(raw_str), "0x%08X", sec_headers.items[i].size_of_raw_data);
                snprintf(ch_str, sizeof(ch_str), "0x%08X", sec_headers.items[i].characteristics);

                xx_json_writer_begin_object(json, NULL);
                xx_json_writer_uint(json, "index", i + 1);
                xx_json_writer_string(json, "name", sec_headers.items[i].name ? sec_headers.items[i].name : "");
                xx_json_writer_string(json, "virtual_address", va_str);
                xx_json_writer_string(json, "virtual_size", vs_str);
                xx_json_writer_string(json, "raw_data_size", raw_str);
                xx_json_writer_string(json, "characteristics", ch_str);
                xx_json_writer_end_object(json);
            }
            xx_json_writer_end_array(json);

            /* Contributions */
            xx_json_writer_begin_array(json, "contributions");
            for (i = 0; i < map_contrib_count; i++) {
                char off_str[32], rva_str[32], sz_str[32], ch_str[32];
                snprintf(off_str, sizeof(off_str), "0x%08X", map_contribs[i].offset);
                if (map_contribs[i].rva != XX_MS_PDB_NO_RVA) {
                    snprintf(rva_str, sizeof(rva_str), "0x%08llX", (unsigned long long)map_contribs[i].rva);
                } else {
                    snprintf(rva_str, sizeof(rva_str), "none");
                }
                snprintf(sz_str, sizeof(sz_str), "0x%08X", map_contribs[i].size);
                snprintf(ch_str, sizeof(ch_str), "0x%08X", map_contribs[i].characteristics);

                xx_json_writer_begin_object(json, NULL);
                xx_json_writer_uint(json, "section", map_contribs[i].section);
                xx_json_writer_string(json, "offset", off_str);
                xx_json_writer_string(json, "rva", rva_str);
                xx_json_writer_string(json, "size", sz_str);
                xx_json_writer_string(json, "characteristics", ch_str);
                xx_json_writer_string(json, "module", map_contribs[i].module);
                xx_json_writer_string(json, "object", map_contribs[i].object);
                xx_json_writer_end_object(json);
            }
            xx_json_writer_end_array(json);

            /* Publics */
            xx_json_writer_begin_array(json, "publics");
            for (i = 0; i < map_pub_count; i++) {
                char rva_str[32];
                if (map_pubs[i].rva != (uint64_t)-1) {
                    snprintf(rva_str, sizeof(rva_str), "0x%08llX", (unsigned long long)map_pubs[i].rva);
                } else {
                    snprintf(rva_str, sizeof(rva_str), "none");
                }

                xx_json_writer_begin_object(json, NULL);
                xx_json_writer_string(json, "rva", rva_str);
                xx_json_writer_uint(json, "section", map_pubs[i].section);
                xx_json_writer_uint(json, "offset", map_pubs[i].offset);
                xx_json_writer_string(json, "name", map_pubs[i].name);
                xx_json_writer_string(json, "module", map_pubs[i].module);
                xx_json_writer_end_object(json);
            }
            xx_json_writer_end_array(json);

            xx_json_writer_end_object(json);
            ok = xx_json_writer_finish(json);
            dbg_json_writer_destroy(context, json);
        }
    } else {
        /* Text representation */
        xx_buf_append_str(&buf, "# Section Headers\n\n");
        xx_buf_append_str(&buf, "Index\tName\tVirtualAddress\tVirtualSize\tRawDataSize\tCharacteristics\n");
        for (i = 0; i < sec_headers.count && ok; i++) {
            char line_buf[256];
            snprintf(line_buf, sizeof(line_buf), "%u\t%s\t0x%08X\t0x%08X\t0x%08X\t0x%08X\n", (unsigned)(i + 1),
                     sec_headers.items[i].name ? sec_headers.items[i].name : "", sec_headers.items[i].virtual_address, sec_headers.items[i].virtual_size,
                     sec_headers.items[i].size_of_raw_data, sec_headers.items[i].characteristics);
            xx_buf_append_str(&buf, line_buf);
            if (!dbg_buf_check_flush(device, &buf)) ok = false;
        }

        if (ok) {
            xx_buf_append_str(&buf, "\n# Section Contributions\n\n");
            xx_buf_append_str(&buf, "Section\tOffset\tRVA\tSize\tCharacteristics\tModule\tObject\n");
            for (i = 0; i < map_contrib_count && ok; i++) {
                char line_buf[512];
                char rva_str[32];
                if (map_contribs[i].rva != XX_MS_PDB_NO_RVA) {
                    snprintf(rva_str, sizeof(rva_str), "0x%08llX", (unsigned long long)map_contribs[i].rva);
                } else {
                    snprintf(rva_str, sizeof(rva_str), "none");
                }
                snprintf(line_buf, sizeof(line_buf), "%u\t0x%08X\t%s\t0x%08X\t0x%08X\t%s\t%s\n", map_contribs[i].section, map_contribs[i].offset, rva_str,
                         map_contribs[i].size, map_contribs[i].characteristics, map_contribs[i].module, map_contribs[i].object);
                xx_buf_append_str(&buf, line_buf);
                if (!dbg_buf_check_flush(device, &buf)) ok = false;
            }
        }

        if (ok) {
            xx_buf_append_str(&buf, "\n# Publics by Address\n\n");
            xx_buf_append_str(&buf, "RVA\tName\tSection:Offset\tModule\n");
            for (i = 0; i < map_pub_count && ok; i++) {
                char line_buf[512];
                char rva_str[32];
                if (map_pubs[i].rva != (uint64_t)-1) {
                    snprintf(rva_str, sizeof(rva_str), "0x%08llX", (unsigned long long)map_pubs[i].rva);
                } else {
                    snprintf(rva_str, sizeof(rva_str), "none");
                }
                snprintf(line_buf, sizeof(line_buf), "%s\t%s\t%04X:%08X\t%s\n", rva_str, map_pubs[i].name, map_pubs[i].section, map_pubs[i].offset, map_pubs[i].module);
                xx_buf_append_str(&buf, line_buf);
                if (!dbg_buf_check_flush(device, &buf)) ok = false;
            }
        }

        if (ok) {
            ok = dbg_write_buf(device, &buf);
        }
    }

done:
    xx_ms_pdb_section_header_list_free(&sec_headers);
    xx_ms_pdb_section_contrib_list_free(&contribs);
    xx_ms_pdb_symbol_list_free(&publics);
    xx_ms_pdb_module_list_free(&modules);
    if (map) xx_ms_pdb_addr_map_close(map);
    dbg_buf_free(context, &buf);
    dbg_arena_free(context, &arena);
    return ok;
}

/* ---- Mode 6: Sources ---------------------------------------------------- */

typedef struct dbg_src_entry {
    const char *name;
    uint8_t checksum_kind;
    uint8_t checksum_size;
    uint8_t checksum[64];
    const char **modules;
    size_t module_count;
    size_t module_capacity;
    const char *srcsrv_target;
    const char *srcsrv_command;
    char *sourcelink_url;
    const char *embedded_stream;
    int64_t embedded_size;
} dbg_src_entry;

static int dbg_cmp_src_entry(const void *a, const void *b)
{
    const dbg_src_entry *s1 = (const dbg_src_entry *)a;
    const dbg_src_entry *s2 = (const dbg_src_entry *)b;
    return dbg_strcasecmp(s1->name, s2->name);
}

static bool dbg_write_sources(xxsym_pdb_context *context, const xxsym_pdb_debug_options *options, xx_io_device *device)
{
    xx_ms_pdb_names *names = xx_ms_pdb_names_open(context->pdb);
    xx_ms_pdb_module_list modules = {0};
    xx_ms_pdb_srcsrv srcsrv = {0};
    xx_ms_pdb_sourcelink sl = {0};
    xx_ms_pdb_embedded_source_list emb_list = {0};
    uint8_t *srcsrv_data = NULL;
    size_t srcsrv_size = 0;
    bool has_srcsrv = false;
    bool has_sl = false;
    bool has_emb = false;
    xx_arena_t arena;
    xx_buf_t buf;
    xx_json_writer *json = NULL;
    dbg_src_entry *entries = NULL;
    size_t entry_count = 0, entry_capacity = 0;
    bool ok = true;
    size_t m, i, j;

    xx_arena_init(&arena);
    xx_buf_init(&buf);

    if (xx_ms_pdb_read_named_stream(context->pdb, "srcsrv", &srcsrv_data, &srcsrv_size)) {
        if (xx_ms_pdb_parse_srcsrv((const char *)srcsrv_data, srcsrv_size, &srcsrv)) {
            has_srcsrv = true;
        } else if (srcsrv_size) {
            context->failed = true;
            ok = false;
        }
    }
    if (!ok || xxsym_int_pdb_oom(context)) {
        ok = false;
        goto done;
    }
    has_sl = xx_ms_pdb_get_sourcelink(context->pdb, &sl);
    if (xxsym_int_pdb_oom(context)) {
        ok = false;
        goto done;
    }
    has_emb = xx_ms_pdb_get_embedded_sources(context->pdb, names, &emb_list);
    if (!ok || xxsym_int_pdb_oom(context)) {
        ok = false;
        goto done;
    }

    if (xx_ms_pdb_get_modules(context->pdb, &modules) && !xxsym_int_pdb_oom(context)) {
        for (m = 0; m < modules.count && ok; m++) {
            const xx_ms_pdb_module *mod = &modules.items[m];
            xx_ms_pdb_module_lines lines = {0};

            if (xxsym_int_pdb_poll_cancel(context)) {
                ok = false;
                break;
            }

            if (xx_ms_pdb_get_module_lines(context->pdb, mod->index, names, NULL, &lines) && !xxsym_int_pdb_oom(context)) {
                for (i = 0; i < lines.file_count; i++) {
                    const xx_ms_pdb_source_file *sf = &lines.files[i];
                    dbg_src_entry *ent = NULL;

                    if (!sf->name || !sf->name[0]) continue;

                    /* Find existing entry */
                    for (j = 0; j < entry_count; j++) {
                        if (dbg_strcasecmp(entries[j].name, sf->name) == 0) {
                            ent = &entries[j];
                            break;
                        }
                    }

                    if (!ent) {
                        if (entry_count == entry_capacity) {
                            size_t new_cap = entry_capacity ? entry_capacity * 2 : 128;
                            dbg_src_entry *grown = (dbg_src_entry *)xx_arena_alloc_array(&arena, new_cap, sizeof(dbg_src_entry));
                            if (!grown) {
                                ok = false;
                                break;
                            }
                            if (grown && entry_count) {
                                memcpy(grown, entries, entry_count * sizeof(dbg_src_entry));
                            }
                            entries = grown;
                            entry_capacity = new_cap;
                        }
                        if (entries && entry_count < entry_capacity) {
                            ent = &entries[entry_count++];
                            memset(ent, 0, sizeof(*ent));
                            ent->name = xx_arena_strdup(&arena, sf->name);
                            if (!ent->name) {
                                ok = false;
                                break;
                            }
                            ent->checksum_kind = sf->checksum_kind;
                            ent->checksum_size = sf->checksum_size;
                            memcpy(ent->checksum, sf->checksum, sf->checksum_size);
                        }
                    }

                    if (ent) {
                        /* Add module if not present */
                        const char *mod_name = mod->module_name ? mod->module_name : "";
                        bool has_mod = false;
                        for (j = 0; j < ent->module_count; j++) {
                            if (strcmp(ent->modules[j], mod_name) == 0) {
                                has_mod = true;
                                break;
                            }
                        }
                        if (!has_mod) {
                            if (ent->module_count == ent->module_capacity) {
                                size_t new_cap = ent->module_capacity ? ent->module_capacity * 2 : 4;
                                const char **grown = (const char **)xx_arena_alloc_array(&arena, new_cap, sizeof(const char *));
                                if (!grown) {
                                    ok = false;
                                    break;
                                }
                                if (grown && ent->module_count) {
                                    memcpy(grown, ent->modules, ent->module_count * sizeof(const char *));
                                }
                                ent->modules = grown;
                                ent->module_capacity = new_cap;
                            }
                            if (ent->modules && ent->module_count < ent->module_capacity) {
                                ent->modules[ent->module_count] = xx_arena_strdup(&arena, mod_name);
                                if (!ent->modules[ent->module_count]) {
                                    ok = false;
                                    break;
                                }
                                ent->module_count++;
                            }
                        }
                    }
                }
            }
            xx_ms_pdb_module_lines_free(&lines);
            if (xxsym_int_pdb_oom(context)) {
                ok = false;
            }
        }
    }
    if (!ok || xxsym_int_pdb_oom(context)) {
        ok = false;
        goto done;
    }

    /* Populate srcsrv, sourcelink, and embedded match for each source */
    for (i = 0; i < entry_count; i++) {
        dbg_src_entry *ent = &entries[i];

        if (has_srcsrv && srcsrv.files) {
            for (j = 0; j < srcsrv.file_count; j++) {
                if (srcsrv.files[j].path && dbg_strcasecmp(srcsrv.files[j].path, ent->name) == 0) {
                    ent->srcsrv_target = srcsrv.files[j].target;
                    ent->srcsrv_command = srcsrv.files[j].command;
                    break;
                }
            }
        }

        if (has_sl) {
            ent->sourcelink_url = xx_ms_pdb_sourcelink_map_checked(context->pdb, &sl, ent->name);
            if (xxsym_int_pdb_oom(context)) {
                ok = false;
                goto done;
            }
        }

        if (has_emb && emb_list.items) {
            for (j = 0; j < emb_list.count; j++) {
                const xx_ms_pdb_embedded_source *es = &emb_list.items[j];
                if ((es->file_name && dbg_strcasecmp(es->file_name, ent->name) == 0) || (es->virtual_name && dbg_strcasecmp(es->virtual_name, ent->name) == 0)) {
                    ent->embedded_stream = es->stream_name;
                    ent->embedded_size = es->stream_size;
                    break;
                }
            }
        }
    }

    if (arena.failed) {
        context->failed = true;
    }
    if (xxsym_int_pdb_oom(context)) {
        ok = false;
        goto done;
    }

    if (entries && entry_count > 1) {
        qsort(entries, entry_count, sizeof(dbg_src_entry), dbg_cmp_src_entry);
    }

    if (ok) {
        if (options->json) {
            json = dbg_json_writer_create(context, device);
            if (!json) ok = false;
            else {
                xx_json_writer_begin_object(json, NULL);

                /* Files */
                xx_json_writer_begin_array(json, "files");
                for (i = 0; i < entry_count; i++) {
                    const dbg_src_entry *ent = &entries[i];
                    xx_buf_t hex_buf;
                    xx_buf_init(&hex_buf);
                    dbg_format_hex_bytes(&hex_buf, ent->checksum, ent->checksum_size);

                    xx_json_writer_begin_object(json, NULL);
                    xx_json_writer_string(json, "name", ent->name);
                    xx_json_writer_string(json, "checksum_kind", xx_ms_pdb_checksum_kind_to_string(ent->checksum_kind));
                    xx_json_writer_string(json, "checksum", xx_buf_cstr(&hex_buf));

                    xx_json_writer_begin_array(json, "modules");
                    for (j = 0; j < ent->module_count; j++) {
                        xx_json_writer_string(json, NULL, ent->modules[j]);
                    }
                    xx_json_writer_end_array(json);

                    xx_json_writer_string(json, "sourcelink", ent->sourcelink_url ? ent->sourcelink_url : "");
                    xx_json_writer_string(json, "srcsrv_target", ent->srcsrv_target ? ent->srcsrv_target : "");
                    xx_json_writer_string(json, "srcsrv_command", ent->srcsrv_command ? ent->srcsrv_command : "");
                    xx_json_writer_string(json, "embedded", ent->embedded_stream ? ent->embedded_stream : "");

                    xx_json_writer_end_object(json);
                    dbg_buf_free(context, &hex_buf);
                    if (xxsym_int_pdb_oom(context)) {
                        ok = false;
                        break;
                    }
                }
                if (!ok) {
                    dbg_json_writer_destroy(context, json);
                    goto done;
                }
                xx_json_writer_end_array(json);

                /* srcsrv */
                xx_json_writer_begin_object(json, "srcsrv");
                xx_json_writer_begin_array(json, "ini");
                if (has_srcsrv && srcsrv.ini) {
                    for (i = 0; i < srcsrv.ini_count; i++) {
                        xx_json_writer_begin_object(json, NULL);
                        xx_json_writer_string(json, "key", srcsrv.ini[i].key ? srcsrv.ini[i].key : "");
                        xx_json_writer_string(json, "value", srcsrv.ini[i].value ? srcsrv.ini[i].value : "");
                        xx_json_writer_end_object(json);
                    }
                }
                xx_json_writer_end_array(json);

                xx_json_writer_begin_array(json, "variables");
                if (has_srcsrv && srcsrv.variables) {
                    for (i = 0; i < srcsrv.variable_count; i++) {
                        xx_json_writer_begin_object(json, NULL);
                        xx_json_writer_string(json, "key", srcsrv.variables[i].key ? srcsrv.variables[i].key : "");
                        xx_json_writer_string(json, "value", srcsrv.variables[i].value ? srcsrv.variables[i].value : "");
                        xx_json_writer_end_object(json);
                    }
                }
                xx_json_writer_end_array(json);
                xx_json_writer_end_object(json);

                /* sourcelink */
                xx_json_writer_begin_array(json, "sourcelink");
                if (has_sl && sl.documents) {
                    for (i = 0; i < sl.document_count; i++) {
                        xx_json_writer_begin_object(json, NULL);
                        xx_json_writer_string(json, "pattern", sl.documents[i].key ? sl.documents[i].key : "");
                        xx_json_writer_string(json, "url", sl.documents[i].value ? sl.documents[i].value : "");
                        xx_json_writer_end_object(json);
                    }
                }
                xx_json_writer_end_array(json);

                /* embedded */
                xx_json_writer_begin_array(json, "embedded");
                if (has_emb && emb_list.items) {
                    for (i = 0; i < emb_list.count; i++) {
                        char crc_str[32];
                        snprintf(crc_str, sizeof(crc_str), "0x%08X", emb_list.items[i].crc);
                        xx_json_writer_begin_object(json, NULL);
                        xx_json_writer_string(json, "file_name", emb_list.items[i].file_name ? emb_list.items[i].file_name : "");
                        xx_json_writer_string(json, "virtual_name", emb_list.items[i].virtual_name ? emb_list.items[i].virtual_name : "");
                        xx_json_writer_string(json, "stream_name", emb_list.items[i].stream_name ? emb_list.items[i].stream_name : "");
                        xx_json_writer_int(json, "stream_size", emb_list.items[i].stream_size);
                        xx_json_writer_string(json, "crc", crc_str);
                        xx_json_writer_uint(json, "compression", emb_list.items[i].compression);
                        xx_json_writer_end_object(json);
                    }
                }
                xx_json_writer_end_array(json);

                xx_json_writer_end_object(json);
                ok = xx_json_writer_finish(json);
                dbg_json_writer_destroy(context, json);
            }
        } else {
            xx_buf_append_str(&buf, "# Source Files\n\n");
            for (i = 0; i < entry_count && ok; i++) {
                const dbg_src_entry *ent = &entries[i];
                xx_buf_t hex_buf;
                xx_buf_init(&hex_buf);
                dbg_format_hex_bytes(&hex_buf, ent->checksum, ent->checksum_size);

                xx_buf_append_str(&buf, "File: ");
                xx_buf_append_str(&buf, ent->name);
                xx_buf_append_char(&buf, '\n');

                xx_buf_append_str(&buf, "  Checksum:     ");
                xx_buf_append_str(&buf, xx_ms_pdb_checksum_kind_to_string(ent->checksum_kind));
                xx_buf_append_char(&buf, ' ');
                xx_buf_append_str(&buf, xx_buf_cstr(&hex_buf));
                xx_buf_append_char(&buf, '\n');

                if (ent->module_count > 0) {
                    xx_buf_append_str(&buf, "  Modules:      ");
                    for (j = 0; j < ent->module_count; j++) {
                        if (j) xx_buf_append_str(&buf, ", ");
                        xx_buf_append_str(&buf, ent->modules[j]);
                    }
                    xx_buf_append_char(&buf, '\n');
                }

                if (ent->sourcelink_url && ent->sourcelink_url[0]) {
                    xx_buf_append_str(&buf, "  SourceLink:   ");
                    xx_buf_append_str(&buf, ent->sourcelink_url);
                    xx_buf_append_char(&buf, '\n');
                }
                if (ent->srcsrv_target && ent->srcsrv_target[0]) {
                    xx_buf_append_str(&buf, "  SrcSrv Target: ");
                    xx_buf_append_str(&buf, ent->srcsrv_target);
                    xx_buf_append_char(&buf, '\n');
                }
                if (ent->srcsrv_command && ent->srcsrv_command[0]) {
                    xx_buf_append_str(&buf, "  SrcSrv Cmd:    ");
                    xx_buf_append_str(&buf, ent->srcsrv_command);
                    xx_buf_append_char(&buf, '\n');
                }
                if (ent->embedded_stream && ent->embedded_stream[0]) {
                    xx_buf_append_str(&buf, "  Embedded:     ");
                    xx_buf_append_str(&buf, ent->embedded_stream);
                    xx_buf_append_str(&buf, " (size ");
                    xx_buf_append_i64(&buf, ent->embedded_size);
                    xx_buf_append_str(&buf, ")\n");
                }
                xx_buf_append_char(&buf, '\n');
                dbg_buf_free(context, &hex_buf);

                if (xxsym_int_pdb_oom(context) || !dbg_buf_check_flush(device, &buf)) {
                    ok = false;
                }
            }

            if (ok && has_srcsrv) {
                xx_buf_append_str(&buf, "# Source Server (srcsrv)\n\n");
                if (srcsrv.ini_count > 0) {
                    xx_buf_append_str(&buf, "[ini]\n");
                    for (i = 0; i < srcsrv.ini_count; i++) {
                        xx_buf_append_str(&buf, "  ");
                        xx_buf_append_str(&buf, srcsrv.ini[i].key ? srcsrv.ini[i].key : "");
                        xx_buf_append_str(&buf, " = ");
                        xx_buf_append_str(&buf, srcsrv.ini[i].value ? srcsrv.ini[i].value : "");
                        xx_buf_append_char(&buf, '\n');
                    }
                }
                if (srcsrv.variable_count > 0) {
                    xx_buf_append_str(&buf, "[variables]\n");
                    for (i = 0; i < srcsrv.variable_count; i++) {
                        xx_buf_append_str(&buf, "  ");
                        xx_buf_append_str(&buf, srcsrv.variables[i].key ? srcsrv.variables[i].key : "");
                        xx_buf_append_str(&buf, " = ");
                        xx_buf_append_str(&buf, srcsrv.variables[i].value ? srcsrv.variables[i].value : "");
                        xx_buf_append_char(&buf, '\n');
                    }
                }
                xx_buf_append_char(&buf, '\n');
            }

            if (ok && has_sl && sl.document_count > 0) {
                xx_buf_append_str(&buf, "# SourceLink\n\n");
                for (i = 0; i < sl.document_count; i++) {
                    xx_buf_append_str(&buf, "  ");
                    xx_buf_append_str(&buf, sl.documents[i].key ? sl.documents[i].key : "");
                    xx_buf_append_str(&buf, " -> ");
                    xx_buf_append_str(&buf, sl.documents[i].value ? sl.documents[i].value : "");
                    xx_buf_append_char(&buf, '\n');
                }
                xx_buf_append_char(&buf, '\n');
            }

            if (ok && has_emb && emb_list.count > 0) {
                xx_buf_append_str(&buf, "# Embedded Sources\n\n");
                for (i = 0; i < emb_list.count; i++) {
                    char crc_str[32];
                    snprintf(crc_str, sizeof(crc_str), "0x%08X", emb_list.items[i].crc);
                    xx_buf_append_str(&buf, "  ");
                    xx_buf_append_str(&buf, emb_list.items[i].virtual_name ? emb_list.items[i].virtual_name : "");
                    xx_buf_append_str(&buf, " (");
                    xx_buf_append_str(&buf, emb_list.items[i].file_name ? emb_list.items[i].file_name : "");
                    xx_buf_append_str(&buf, "): ");
                    xx_buf_append_str(&buf, emb_list.items[i].stream_name ? emb_list.items[i].stream_name : "");
                    xx_buf_append_str(&buf, " (size ");
                    xx_buf_append_i64(&buf, emb_list.items[i].stream_size);
                    xx_buf_append_str(&buf, ", crc ");
                    xx_buf_append_str(&buf, crc_str);
                    xx_buf_append_str(&buf, ")\n");
                }
            }

            if (ok && xxsym_int_pdb_oom(context)) {
                ok = false;
            }
            if (ok) {
                ok = dbg_write_buf(device, &buf);
            }
        }
    }

done:
    xx_ms_pdb_module_list_free(&modules);
    for (i = 0; i < entry_count; i++) {
        if (entries[i].sourcelink_url) {
            xx_mem_free(entries[i].sourcelink_url);
        }
    }

    xx_ms_pdb_srcsrv_free(&srcsrv);
    if (srcsrv_data) xx_mem_free(srcsrv_data);
    xx_ms_pdb_sourcelink_free(&sl);
    xx_ms_pdb_embedded_source_list_free(&emb_list);
    if (names) xx_ms_pdb_names_close(names);
    dbg_buf_free(context, &buf);
    dbg_arena_free(context, &arena);
    return ok;
}

/* ---- Mode 7: Prototypes ------------------------------------------------- */

static void dbg_build_prototype(xxsym_pdb_context *context, const xx_ms_pdb_proc_detail *proc, bool fix_types, xx_buf_t *proto_out)
{
    xx_ms_pdb_cvtype cv_type = {0};
    uint32_t type_idx = proc->type_index;
    const char *calling_conv = "";
    xx_buf_t ret_buf;
    xx_buf_t name_buf;
    xx_ms_pdb_u32_list arg_list = {0};
    size_t i;

    xx_buf_init(&ret_buf);
    xx_buf_init(&name_buf);

    if (type_idx == 0 && proc->id_index != 0) {
        xx_ms_pdb_id_record id_rec = {0};
        if (xx_ms_pdb_get_id_by_index(context->pdb, proc->id_index, &id_rec) && id_rec.is_valid) {
            type_idx = id_rec.type_index;
        }
    }

    if (type_idx != 0) {
        cv_type = xx_ms_pdb_get_type_by_index(context->pdb, type_idx);
    }

    /* Full function name (Class::Method if member function) */
    if (cv_type.is_valid && cv_type.kind == XX_MS_PDB_LF_MFUNCTION && cv_type.class_type_index != 0) {
        xx_ms_pdb_cvtype cls = xx_ms_pdb_get_type_by_index(context->pdb, cv_type.class_type_index);
        if (cls.is_valid && cls.name && cls.name[0]) {
            if (strstr(proc->name ? proc->name : "", "::") == NULL) {
                xx_buf_append_str(&name_buf, cls.name);
                xx_buf_append_str(&name_buf, "::");
            }
        }
    } else if (proc->id_index != 0) {
        xx_ms_pdb_id_record id_rec = {0};
        if (xx_ms_pdb_get_id_by_index(context->pdb, proc->id_index, &id_rec) && id_rec.is_valid) {
            if (id_rec.kind == XX_MS_PDB_LF_MFUNC_ID && id_rec.parent_type_index != 0) {
                xx_ms_pdb_cvtype cls = xx_ms_pdb_get_type_by_index(context->pdb, id_rec.parent_type_index);
                if (cls.is_valid && cls.name && cls.name[0]) {
                    if (strstr(proc->name ? proc->name : "", "::") == NULL) {
                        xx_buf_append_str(&name_buf, cls.name);
                        xx_buf_append_str(&name_buf, "::");
                    }
                }
            }
        }
    }
    xx_buf_append_str(&name_buf, proc->name ? proc->name : "");

    if (cv_type.is_valid && (cv_type.kind == XX_MS_PDB_LF_PROCEDURE || cv_type.kind == XX_MS_PDB_LF_MFUNCTION)) {
        calling_conv = xxsym_int_pdb_calling_convention_name(cv_type.calling_convention);

        /* Return type */
        if (cv_type.element_type_index != 0) {
            xxsym_int_pdb_type_index_to_string(context, cv_type.element_type_index, "", fix_types, &ret_buf);
            xxsym_int_pdb_type_tidy(&ret_buf);
        } else {
            xx_buf_append_str(&ret_buf, "void");
        }

        /* Collect parameter names from proc->locals. The arg list of an
         * LF_MFUNCTION excludes the implicit this, but the locals carry it
         * (S_LOCAL "this" with fIsParam, or the first of the parmcount + 1
         * register-relative params): skip it. Only scope-0 params count, and
         * a name seen twice (S_LOCAL then its S_REGREL32 home-space copy) is
         * the same parameter. */
        const char *param_names[128];
        size_t param_cnt = 0;
        bool skip_this = (cv_type.kind == XX_MS_PDB_LF_MFUNCTION && cv_type.this_type_index != 0);
        bool has_this_local = false;
        if (skip_this) {
            for (i = 0; i < proc->local_count; i++) {
                if (proc->locals[i].is_param && proc->locals[i].depth == 0 && proc->locals[i].name && strcmp(proc->locals[i].name, "this") == 0) {
                    has_this_local = true;
                    break;
                }
            }
        }
        for (i = 0; i < proc->local_count && param_cnt < 128; i++) {
            const char *pn;
            size_t k;
            bool dup = false;
            if (!proc->locals[i].is_param || proc->locals[i].depth != 0) {
                continue;
            }
            pn = proc->locals[i].name ? proc->locals[i].name : "";
            if (skip_this) {
                if (has_this_local) {
                    if (strcmp(pn, "this") == 0) {
                        continue; /* every copy of this */
                    }
                } else {
                    skip_this = false; /* no named this: the first param local is it */
                    continue;
                }
            }
            if (pn[0]) {
                for (k = 0; k < param_cnt; k++) {
                    if (strcmp(param_names[k], pn) == 0) {
                        dup = true;
                        break;
                    }
                }
            }
            if (!dup) {
                param_names[param_cnt++] = pn;
            }
        }

        /* Assemble: <ret> <conv> <name>(<args>) */
        xx_buf_append_str(proto_out, xx_buf_cstr(&ret_buf));
        if (calling_conv && calling_conv[0]) {
            xx_buf_append_char(proto_out, ' ');
            xx_buf_append_str(proto_out, calling_conv);
        }
        xx_buf_append_char(proto_out, ' ');
        xx_buf_append_str(proto_out, xx_buf_cstr(&name_buf));
        xx_buf_append_char(proto_out, '(');

        if (xx_ms_pdb_get_arg_list(context->pdb, cv_type.arg_list_index, &arg_list) && arg_list.count > 0) {
            for (i = 0; i < arg_list.count; i++) {
                char def_arg_name[32];
                const char *p_name = NULL;
                xx_buf_t arg_decl;
                xx_buf_init(&arg_decl);

                if (i) xx_buf_append_str(proto_out, ", ");

                if (i < param_cnt && param_names[i] && param_names[i][0]) {
                    p_name = param_names[i];
                } else {
                    snprintf(def_arg_name, sizeof(def_arg_name), "arg%u", (unsigned)(i + 1));
                    p_name = def_arg_name;
                }

                xxsym_int_pdb_type_index_to_string(context, arg_list.items[i], p_name, fix_types, &arg_decl);
                xxsym_int_pdb_type_tidy(&arg_decl);

                xx_buf_append_str(proto_out, xx_buf_cstr(&arg_decl));
                dbg_buf_free(context, &arg_decl);
            }
            xx_ms_pdb_u32_list_free(&arg_list);
        } else {
            xx_buf_append_str(proto_out, "void");
        }
        xx_buf_append_char(proto_out, ')');
    } else {
        xx_buf_append_str(proto_out, "void ");
        xx_buf_append_str(proto_out, xx_buf_cstr(&name_buf));
        xx_buf_append_str(proto_out, "()");
    }

    dbg_buf_free(context, &ret_buf);
    dbg_buf_free(context, &name_buf);
}

static const char *dbg_location_name(uint8_t loc)
{
    switch (loc) {
        case XX_MS_PDB_LOC_REGREL: return "REGREL";
        case XX_MS_PDB_LOC_BPREL: return "BPREL";
        case XX_MS_PDB_LOC_REGISTER: return "REGISTER";
        case XX_MS_PDB_LOC_LOCAL: return "LOCAL";
        case XX_MS_PDB_LOC_STATIC: return "STATIC";
        case XX_MS_PDB_LOC_CONSTANT: return "CONSTANT";
        default: break;
    }
    return "UNKNOWN";
}

static const char *dbg_defrange_name(uint16_t kind)
{
    switch (kind) {
        case 0x113F: return "DEFRANGE";
        case 0x1140: return "DEFRANGE_SUBFIELD";
        case 0x1141: return "DEFRANGE_REGISTER";
        case 0x1142: return "DEFRANGE_FRAMEPOINTER_REL";
        case 0x1143: return "DEFRANGE_SUBFIELD_REGISTER";
        case 0x1144: return "DEFRANGE_FRAMEPOINTER_REL_FULL_SCOPE";
        case 0x1145: return "DEFRANGE_REGISTER_REL";
        default: break;
    }
    return "DEFRANGE_UNKNOWN";
}

static void dbg_append_signed_hex(xx_buf_t *buf, int32_t value)
{
    if (value >= 0) {
        xx_buf_append_str(buf, "+0x");
        xx_buf_append_hex(buf, (uint64_t)value, false);
    } else {
        xx_buf_append_str(buf, "-0x");
        xx_buf_append_hex(buf, (uint64_t)(-(int64_t)value), false);
    }
}

/* One S_DEFRANGE_* of an S_LOCAL, as llvm-pdbutil shows it: the register,
 * the frame-relative offset or [reg+off], then the live range and gap count. */
static void dbg_append_def_range(xx_buf_t *buf, uint16_t machine, const xx_ms_pdb_def_range *r)
{
    char tmp[64];
    xx_buf_append_str(buf, dbg_defrange_name(r->kind));
    switch (r->kind) {
        case 0x1141: /* REGISTER */
        case 0x1143: /* SUBFIELD_REGISTER */
            xx_buf_append_char(buf, ' ');
            xx_buf_append_str(buf, xx_ms_pdb_register_to_string(machine, r->reg));
            if (r->kind == 0x1143) {
                xx_buf_append_str(buf, " offset_in_parent ");
                dbg_append_signed_hex(buf, r->offset);
            }
            break;
        case 0x1142: /* FRAMEPOINTER_REL */
        case 0x1144: /* FRAMEPOINTER_REL_FULL_SCOPE */
            xx_buf_append_str(buf, " frame");
            dbg_append_signed_hex(buf, r->offset);
            break;
        case 0x1145: /* REGISTER_REL */
            xx_buf_append_str(buf, " [");
            xx_buf_append_str(buf, xx_ms_pdb_register_to_string(machine, r->reg));
            dbg_append_signed_hex(buf, r->offset);
            xx_buf_append_char(buf, ']');
            break;
        default: break;
    }
    if (r->kind == 0x1144 || r->rva_start == XX_MS_PDB_NO_RVA) {
        if (r->kind == 0x1144) {
            xx_buf_append_str(buf, " full scope");
        } else {
            snprintf(tmp, sizeof(tmp), " range <no rva>, length 0x%X", (unsigned)r->length);
            xx_buf_append_str(buf, tmp);
        }
    } else {
        snprintf(tmp, sizeof(tmp), " range 0x%08llX, length 0x%X", (unsigned long long)r->rva_start, (unsigned)r->length);
        xx_buf_append_str(buf, tmp);
    }
    if (r->gap_count > 0) {
        snprintf(tmp, sizeof(tmp), " (gaps %llu)", (unsigned long long)r->gap_count);
        xx_buf_append_str(buf, tmp);
    }
}

/* true when locals[j] is a parameter whose name an earlier parameter of the
 * same scope already has (the S_REGREL32 home-space copy of an S_LOCAL param). */
static bool dbg_param_is_home_copy(const xx_ms_pdb_proc_detail *pd, size_t j)
{
    const xx_ms_pdb_local *l = &pd->locals[j];
    size_t k;
    if (!l->name || !l->name[0] || (l->location != XX_MS_PDB_LOC_REGREL && l->location != XX_MS_PDB_LOC_BPREL)) {
        return false;
    }
    for (k = 0; k < j; k++) {
        if (pd->locals[k].is_param && pd->locals[k].depth == l->depth && pd->locals[k].name && strcmp(pd->locals[k].name, l->name) == 0) {
            return true;
        }
    }
    return false;
}

static bool dbg_write_prototypes(xxsym_pdb_context *context, const xxsym_pdb_debug_options *options, xx_io_device *device)
{
    xx_ms_pdb_addr_map *map = xx_ms_pdb_addr_map_open(context->pdb);
    xx_ms_pdb_dbi_info dbi = xx_ms_pdb_get_dbi_info(context->pdb);
    xx_ms_pdb_module_list modules = {0};
    xx_buf_t buf;
    xx_json_writer *json = NULL;
    bool ok = true;
    size_t m, i, j;
    int64_t emitted = 0;

    xx_buf_init(&buf);

    if (!xx_ms_pdb_get_modules(context->pdb, &modules) || xxsym_int_pdb_oom(context)) {
        xx_ms_pdb_module_list_free(&modules);
        if (map) xx_ms_pdb_addr_map_close(map);
        dbg_buf_free(context, &buf);
        return false;
    }

    if (options->json) {
        json = dbg_json_writer_create(context, device);
        if (!json) {
            xx_ms_pdb_module_list_free(&modules);
            if (map) xx_ms_pdb_addr_map_close(map);
            dbg_buf_free(context, &buf);
            return false;
        }
        xx_json_writer_begin_object(json, NULL);
        xx_json_writer_begin_array(json, "procedures");
    } else {
        xx_buf_append_str(&buf, "# Procedures\n\n");
    }

    for (m = 0; m < modules.count && ok; m++) {
        const xx_ms_pdb_module *mod = &modules.items[m];
        xx_ms_pdb_module_procs procs = {0};

        if (xxsym_int_pdb_poll_cancel(context)) {
            ok = false;
            break;
        }

        if (options->limit > 0 && emitted >= options->limit) {
            break;
        }

        if (xx_ms_pdb_get_module_procs(context->pdb, mod->index, map, &procs) && !xxsym_int_pdb_oom(context)) {
            for (i = 0; i < procs.proc_count && ok; i++) {
                const xx_ms_pdb_proc_detail *pd = &procs.procs[i];
                xx_buf_t proto_buf;
                char rva_str[32];
                char sz_str[32];

                if (options->limit > 0 && emitted >= options->limit) {
                    break;
                }

                if (pd->rva != XX_MS_PDB_NO_RVA) {
                    snprintf(rva_str, sizeof(rva_str), "0x%08llX", (unsigned long long)pd->rva);
                } else {
                    snprintf(rva_str, sizeof(rva_str), "%04x:%08x", (unsigned)pd->segment, (unsigned)pd->offset);
                }
                snprintf(sz_str, sizeof(sz_str), "0x%X", pd->code_size);

                xx_buf_init(&proto_buf);
                dbg_build_prototype(context, pd, options->fix_types, &proto_buf);
                if (proto_buf.failed || xxsym_int_pdb_oom(context)) {
                    dbg_buf_free(context, &proto_buf);
                    ok = false;
                    break;
                }

                if (options->json) {
                    xx_json_writer_begin_object(json, NULL);
                    xx_json_writer_string(json, "rva", rva_str);
                    xx_json_writer_string(json, "size", sz_str);
                    xx_json_writer_string(json, "name", pd->name ? pd->name : "");
                    xx_json_writer_string(json, "module", mod->module_name ? mod->module_name : "");
                    xx_json_writer_string(json, "prototype", xx_buf_cstr(&proto_buf));

                    xx_json_writer_begin_object(json, "frame");
                    xx_json_writer_bool(json, "has_frame", pd->has_frame);
                    xx_json_writer_uint(json, "frame_size", pd->frame_size);
                    xx_json_writer_uint(json, "padding", pd->frame_padding);
                    xx_json_writer_uint(json, "saved_regs_size", pd->saved_regs_size);
                    xx_json_writer_string(json, "local_base_reg", xx_ms_pdb_register_to_string(dbi.machine, pd->frame_local_base_reg));
                    xx_json_writer_string(json, "param_base_reg", xx_ms_pdb_register_to_string(dbi.machine, pd->frame_param_base_reg));
                    xx_json_writer_end_object(json);

                    xx_json_writer_begin_array(json, "locals");
                    for (j = 0; j < pd->local_count; j++) {
                        xx_buf_t loc_type_buf;
                        xx_buf_init(&loc_type_buf);
                        if (pd->locals[j].type_index != 0) {
                            xxsym_int_pdb_type_index_to_string(context, pd->locals[j].type_index, "", options->fix_types, &loc_type_buf);
                            xxsym_int_pdb_type_tidy(&loc_type_buf);
                        }

                        xx_json_writer_begin_object(json, NULL);
                        xx_json_writer_string(json, "name", pd->locals[j].name ? pd->locals[j].name : "");
                        xx_json_writer_string(json, "type", xx_buf_cstr(&loc_type_buf));
                        xx_json_writer_uint(json, "type_index", pd->locals[j].type_index);
                        xx_json_writer_string(json, "location", dbg_location_name(pd->locals[j].location));
                        xx_json_writer_int(json, "offset", pd->locals[j].offset);
                        xx_json_writer_string(json, "reg", xx_ms_pdb_register_to_string(dbi.machine, pd->locals[j].reg));
                        xx_json_writer_bool(json, "is_param", pd->locals[j].is_param);
                        xx_json_writer_bool(json, "home", dbg_param_is_home_copy(pd, j));
                        if (pd->locals[j].location == XX_MS_PDB_LOC_LOCAL) {
                            size_t r;
                            xx_json_writer_begin_array(json, "ranges");
                            for (r = 0; r < pd->locals[j].range_count; r++) {
                                xx_buf_t rb;
                                xx_buf_init(&rb);
                                dbg_append_def_range(&rb, dbi.machine, &pd->locals[j].ranges[r]);
                                xx_json_writer_string(json, NULL, xx_buf_cstr(&rb));
                                dbg_buf_free(context, &rb);
                            }
                            xx_json_writer_end_array(json);
                        }
                        xx_json_writer_end_object(json);

                        dbg_buf_free(context, &loc_type_buf);
                    }
                    xx_json_writer_end_array(json);

                    xx_json_writer_begin_array(json, "inlines");
                    for (j = 0; j < pd->inline_count; j++) {
                        char inlinee_hex[32];
                        snprintf(inlinee_hex, sizeof(inlinee_hex), "0x%X", pd->inlines[j].inlinee);
                        xx_json_writer_begin_object(json, NULL);
                        xx_json_writer_string(json, "name", pd->inlines[j].name ? pd->inlines[j].name : "");
                        xx_json_writer_string(json, "inlinee", inlinee_hex);
                        xx_json_writer_int(json, "depth", pd->inlines[j].depth);
                        xx_json_writer_end_object(json);
                    }
                    xx_json_writer_end_array(json);

                    xx_json_writer_end_object(json);
                } else {
                    xx_buf_append_str(&buf, "Procedure: ");
                    xx_buf_append_str(&buf, rva_str);
                    xx_buf_append_str(&buf, " (size ");
                    xx_buf_append_str(&buf, sz_str);
                    xx_buf_append_str(&buf, ", module ");
                    xx_buf_append_str(&buf, mod->module_name ? mod->module_name : "");
                    xx_buf_append_str(&buf, ")\n");

                    xx_buf_append_str(&buf, "  Prototype:    ");
                    xx_buf_append_str(&buf, xx_buf_cstr(&proto_buf));
                    xx_buf_append_char(&buf, '\n');

                    if (pd->has_frame) {
                        xx_buf_append_str(&buf, "  Frame:        size 0x");
                        xx_buf_append_hex(&buf, pd->frame_size, false);
                        xx_buf_append_str(&buf, ", padding 0x");
                        xx_buf_append_hex(&buf, pd->frame_padding, false);
                        xx_buf_append_str(&buf, ", saved_regs 0x");
                        xx_buf_append_hex(&buf, pd->saved_regs_size, false);
                        xx_buf_append_str(&buf, ", local_base ");
                        xx_buf_append_str(&buf, xx_ms_pdb_register_to_string(dbi.machine, pd->frame_local_base_reg));
                        xx_buf_append_str(&buf, ", param_base ");
                        xx_buf_append_str(&buf, xx_ms_pdb_register_to_string(dbi.machine, pd->frame_param_base_reg));
                        xx_buf_append_char(&buf, '\n');
                    }

                    if (pd->local_count > 0) {
                        xx_buf_append_str(&buf, "  Locals (");
                        xx_buf_append_u64(&buf, pd->local_count);
                        xx_buf_append_str(&buf, "):\n");
                        for (j = 0; j < pd->local_count; j++) {
                            const xx_ms_pdb_local *lc = &pd->locals[j];
                            bool home = dbg_param_is_home_copy(pd, j);
                            size_t r;
                            xx_buf_append_str(&buf, "    ");
                            if (lc->is_param || home) xx_buf_append_str(&buf, "[param] ");
                            xx_buf_append_str(&buf, lc->name ? lc->name : "<unnamed>");
                            xx_buf_append_str(&buf, ": ");
                            xx_buf_append_str(&buf, dbg_location_name(lc->location));
                            if (lc->location == XX_MS_PDB_LOC_REGREL) {
                                xx_buf_append_str(&buf, " [");
                                xx_buf_append_str(&buf, xx_ms_pdb_register_to_string(dbi.machine, lc->reg));
                                dbg_append_signed_hex(&buf, lc->offset);
                                xx_buf_append_char(&buf, ']');
                            } else if (lc->location == XX_MS_PDB_LOC_BPREL) {
                                xx_buf_append_str(&buf, " [frame");
                                dbg_append_signed_hex(&buf, lc->offset);
                                xx_buf_append_char(&buf, ']');
                            } else if (lc->location == XX_MS_PDB_LOC_REGISTER) {
                                xx_buf_append_char(&buf, ' ');
                                xx_buf_append_str(&buf, xx_ms_pdb_register_to_string(dbi.machine, lc->reg));
                            } else if (lc->location == XX_MS_PDB_LOC_STATIC && lc->rva != XX_MS_PDB_NO_RVA) {
                                char st[32];
                                snprintf(st, sizeof(st), " 0x%08llX", (unsigned long long)lc->rva);
                                xx_buf_append_str(&buf, st);
                            } else if (lc->location == XX_MS_PDB_LOC_CONSTANT) {
                                xx_buf_append_str(&buf, " = ");
                                xx_buf_append_i64(&buf, lc->value);
                            } else if (lc->location == XX_MS_PDB_LOC_LOCAL && lc->range_count == 0) {
                                xx_buf_append_str(&buf, " (no def ranges)");
                            }
                            if (home) xx_buf_append_str(&buf, " (home)");
                            xx_buf_append_char(&buf, '\n');
                            if (lc->location == XX_MS_PDB_LOC_LOCAL) {
                                for (r = 0; r < lc->range_count; r++) {
                                    xx_buf_append_str(&buf, "      ");
                                    dbg_append_def_range(&buf, dbi.machine, &lc->ranges[r]);
                                    xx_buf_append_char(&buf, '\n');
                                }
                            }
                        }
                    }

                    if (pd->inline_count > 0) {
                        xx_buf_append_str(&buf, "  Inlines (");
                        xx_buf_append_u64(&buf, pd->inline_count);
                        xx_buf_append_str(&buf, "):\n");
                        for (j = 0; j < pd->inline_count; j++) {
                            xx_buf_append_str(&buf, "    [depth ");
                            xx_buf_append_i64(&buf, pd->inlines[j].depth);
                            xx_buf_append_str(&buf, "] ");
                            xx_buf_append_str(&buf, pd->inlines[j].name ? pd->inlines[j].name : "");
                            xx_buf_append_str(&buf, " (inlinee 0x");
                            xx_buf_append_hex(&buf, pd->inlines[j].inlinee, false);
                            xx_buf_append_str(&buf, ")\n");
                        }
                    }
                    xx_buf_append_char(&buf, '\n');

                    if (xxsym_int_pdb_oom(context) || !dbg_buf_check_flush(device, &buf)) {
                        ok = false;
                    }
                }

                emitted++;
                dbg_buf_free(context, &proto_buf);
            }
        }
        xx_ms_pdb_module_procs_free(&procs);
        if (xxsym_int_pdb_oom(context)) {
            ok = false;
        }
    }

    if (ok && xxsym_int_pdb_oom(context)) {
        ok = false;
    }

    if (ok) {
        if (options->json) {
            xx_json_writer_end_array(json);
            xx_json_writer_end_object(json);
            ok = xx_json_writer_finish(json);

        } else {
            ok = dbg_write_buf(device, &buf);
        }
    }

    xx_ms_pdb_module_list_free(&modules);
    if (map) xx_ms_pdb_addr_map_close(map);
    if (json) dbg_json_writer_destroy(context, json);
    dbg_buf_free(context, &buf);
    return ok;
}

/* ---- Mode 8: IDA Script ------------------------------------------------- */

static bool dbg_write_ida(xxsym_pdb_context *context, const xxsym_pdb_debug_options *options, xx_io_device *device)
{
    xx_ms_pdb_names *names = xx_ms_pdb_names_open(context->pdb);
    xx_ms_pdb_addr_map *map = xx_ms_pdb_addr_map_open(context->pdb);
    xx_ms_pdb_module_list modules = {0};
    xx_ms_pdb_symbol_list publics = {0};
    xx_buf_t buf;
    bool ok = true;
    size_t m, i;
    int64_t emitted = 0;

    xx_buf_init(&buf);

    xx_buf_append_str(&buf, "# -*- coding: utf-8 -*-\n");
    xx_buf_append_str(&buf, "# Generated by CPDBRipper IDAPython export\n\n");
    xx_buf_append_str(&buf, "import idaapi\n");
    xx_buf_append_str(&buf, "import idc\n");
    xx_buf_append_str(&buf, "import ida_name\n");
    xx_buf_append_str(&buf, "import ida_funcs\n");
    xx_buf_append_str(&buf, "import ida_typeinf\n\n");
    xx_buf_append_str(&buf, "base = idaapi.get_imagebase()\n\n");
    xx_buf_append_str(&buf, "def set_name(ea, name):\n");
    xx_buf_append_str(&buf, "    ida_name.set_name(ea, name, ida_name.SN_NOWARN | ida_name.SN_NOCHECK)\n\n");

    if (xx_ms_pdb_get_modules(context->pdb, &modules) && !xxsym_int_pdb_oom(context)) {
        xx_buf_append_str(&buf, "# Functions\n");
        for (m = 0; m < modules.count && ok; m++) {
            const xx_ms_pdb_module *mod = &modules.items[m];
            xx_ms_pdb_module_procs procs = {0};
            xx_ms_pdb_module_lines lines = {0};

            if (xxsym_int_pdb_poll_cancel(context)) {
                ok = false;
                break;
            }

            if (options->limit > 0 && emitted >= options->limit) {
                break;
            }

            xx_ms_pdb_get_module_lines(context->pdb, mod->index, names, map, &lines);
            if (xxsym_int_pdb_oom(context)) {
                xx_ms_pdb_module_lines_free(&lines);
                ok = false;
                break;
            }

            if (xx_ms_pdb_get_module_procs(context->pdb, mod->index, map, &procs) && !xxsym_int_pdb_oom(context)) {
                for (i = 0; i < procs.proc_count && ok; i++) {
                    const xx_ms_pdb_proc_detail *pd = &procs.procs[i];
                    xx_buf_t proto_buf;
                    xx_buf_t esc_name;
                    xx_buf_t esc_proto;
                    const char *src_file = "";
                    uint32_t src_line = 0;
                    size_t ln_idx;

                    if (pd->rva == XX_MS_PDB_NO_RVA || pd->code_size == 0) {
                        continue;
                    }

                    if (options->limit > 0 && emitted >= options->limit) {
                        break;
                    }

                    /* Match first line */
                    for (ln_idx = 0; ln_idx < lines.line_count; ln_idx++) {
                        if (lines.lines[ln_idx].rva == pd->rva) {
                            if (lines.lines[ln_idx].file >= 0 && (size_t)lines.lines[ln_idx].file < lines.file_count) {
                                src_file = lines.files[lines.lines[ln_idx].file].name ? lines.files[lines.lines[ln_idx].file].name : "";
                            }
                            src_line = lines.lines[ln_idx].line;
                            break;
                        }
                    }

                    xx_buf_init(&proto_buf);
                    xx_buf_init(&esc_name);
                    xx_buf_init(&esc_proto);

                    dbg_build_prototype(context, pd, options->fix_types, &proto_buf);
                    if (proto_buf.failed || xxsym_int_pdb_oom(context)) {
                        dbg_buf_free(context, &proto_buf);
                        dbg_buf_free(context, &esc_name);
                        dbg_buf_free(context, &esc_proto);
                        ok = false;
                        break;
                    }
                    dbg_escape_python(&esc_name, pd->name ? pd->name : "");
                    dbg_escape_python(&esc_proto, xx_buf_cstr(&proto_buf));
                    if (esc_name.failed || esc_proto.failed) {
                        dbg_buf_free(context, &proto_buf);
                        dbg_buf_free(context, &esc_name);
                        dbg_buf_free(context, &esc_proto);
                        ok = false;
                        break;
                    }

                    xx_buf_append_str(&buf, "ea = base + 0x");
                    xx_buf_append_hex(&buf, pd->rva, false);
                    xx_buf_append_char(&buf, '\n');

                    xx_buf_append_str(&buf, "ida_funcs.add_func(ea, ea + 0x");
                    xx_buf_append_hex(&buf, pd->code_size, false);
                    xx_buf_append_str(&buf, ")\n");

                    xx_buf_append_str(&buf, "set_name(ea, \"");
                    xx_buf_append_str(&buf, xx_buf_cstr(&esc_name));
                    xx_buf_append_str(&buf, "\")\n");

                    if (proto_buf.size > 0) {
                        xx_buf_append_str(&buf, "idc.SetType(ea, \"");
                        xx_buf_append_str(&buf, xx_buf_cstr(&esc_proto));
                        xx_buf_append_str(&buf, ";\")\n");
                    }

                    if (src_file && src_file[0]) {
                        xx_buf_t esc_src;
                        xx_buf_init(&esc_src);
                        dbg_escape_python(&esc_src, src_file);
                        xx_buf_append_str(&buf, "idc.set_func_cmt(ea, \"");
                        xx_buf_append_str(&buf, xx_buf_cstr(&esc_src));
                        xx_buf_append_char(&buf, ':');
                        xx_buf_append_u64(&buf, src_line);
                        xx_buf_append_str(&buf, "\", False)\n");
                        dbg_buf_free(context, &esc_src);
                    }

                    if (xxsym_int_pdb_oom(context) || !dbg_buf_check_flush(device, &buf)) {
                        ok = false;
                    }

                    emitted++;
                    dbg_buf_free(context, &proto_buf);
                    dbg_buf_free(context, &esc_name);
                    dbg_buf_free(context, &esc_proto);
                }
            }
            xx_ms_pdb_module_procs_free(&procs);
            if (xxsym_int_pdb_oom(context)) {
                ok = false;
            }
            xx_ms_pdb_module_lines_free(&lines);
        }
    }
    xx_ms_pdb_module_list_free(&modules);

    if (ok && xxsym_int_pdb_oom(context)) {
        ok = false;
    }

    /* Publics */
    if (ok && xx_ms_pdb_get_public_symbols(context->pdb, -1, &publics) && !xxsym_int_pdb_oom(context)) {
        xx_buf_append_str(&buf, "\n# Publics\n");
        for (i = 0; i < publics.count && ok; i++) {
            const xx_ms_pdb_symbol *pub = &publics.items[i];
            xx_buf_t esc_pub;

            if (pub->address == (uint64_t)-1) continue;

            xx_buf_init(&esc_pub);
            dbg_escape_python(&esc_pub, pub->name ? pub->name : "");

            xx_buf_append_str(&buf, "set_name(base + 0x");
            xx_buf_append_hex(&buf, pub->address, false);
            xx_buf_append_str(&buf, ", \"");
            xx_buf_append_str(&buf, xx_buf_cstr(&esc_pub));
            xx_buf_append_str(&buf, "\")\n");

            dbg_buf_free(context, &esc_pub);

            if (xxsym_int_pdb_oom(context) || !dbg_buf_check_flush(device, &buf)) {
                ok = false;
            }
        }
    }
    xx_ms_pdb_symbol_list_free(&publics);

    if (ok && xxsym_int_pdb_oom(context)) {
        ok = false;
    }

    if (ok) {
        ok = dbg_write_buf(device, &buf);
    }

    if (map) xx_ms_pdb_addr_map_close(map);
    if (names) xx_ms_pdb_names_close(names);
    dbg_buf_free(context, &buf);
    return ok;
}

/* ---- Mode 9: Ghidra Script ---------------------------------------------- */

static bool dbg_write_ghidra(xxsym_pdb_context *context, const xxsym_pdb_debug_options *options, xx_io_device *device)
{
    xx_ms_pdb_names *names = xx_ms_pdb_names_open(context->pdb);
    xx_ms_pdb_addr_map *map = xx_ms_pdb_addr_map_open(context->pdb);
    xx_ms_pdb_module_list modules = {0};
    xx_ms_pdb_symbol_list publics = {0};
    xx_buf_t buf;
    bool ok = true;
    size_t m, i;
    int64_t emitted = 0;

    xx_buf_init(&buf);

    xx_buf_append_str(&buf, "# -*- coding: utf-8 -*-\n");
    xx_buf_append_str(&buf, "# Generated by CPDBRipper Ghidra export\n\n");
    xx_buf_append_str(&buf, "from ghidra.program.model.symbol import SourceType\n\n");
    xx_buf_append_str(&buf, "base = currentProgram.getImageBase()\n");
    xx_buf_append_str(&buf, "st = currentProgram.getSymbolTable()\n");
    xx_buf_append_str(&buf, "listing = currentProgram.getListing()\n\n");
    xx_buf_append_str(&buf, "def addr(rva):\n");
    xx_buf_append_str(&buf, "    return base.add(rva)\n\n");

    if (xx_ms_pdb_get_modules(context->pdb, &modules) && !xxsym_int_pdb_oom(context)) {
        xx_buf_append_str(&buf, "# Functions\n");
        for (m = 0; m < modules.count && ok; m++) {
            const xx_ms_pdb_module *mod = &modules.items[m];
            xx_ms_pdb_module_procs procs = {0};
            xx_ms_pdb_module_lines lines = {0};

            if (xxsym_int_pdb_poll_cancel(context)) {
                ok = false;
                break;
            }

            if (options->limit > 0 && emitted >= options->limit) {
                break;
            }

            xx_ms_pdb_get_module_lines(context->pdb, mod->index, names, map, &lines);
            if (xxsym_int_pdb_oom(context)) {
                xx_ms_pdb_module_lines_free(&lines);
                ok = false;
                break;
            }

            if (xx_ms_pdb_get_module_procs(context->pdb, mod->index, map, &procs) && !xxsym_int_pdb_oom(context)) {
                for (i = 0; i < procs.proc_count && ok; i++) {
                    const xx_ms_pdb_proc_detail *pd = &procs.procs[i];
                    xx_buf_t proto_buf;
                    xx_buf_t esc_name;
                    xx_buf_t esc_proto;
                    const char *src_file = "";
                    uint32_t src_line = 0;
                    size_t ln_idx;

                    if (pd->rva == XX_MS_PDB_NO_RVA || pd->code_size == 0) {
                        continue;
                    }

                    if (options->limit > 0 && emitted >= options->limit) {
                        break;
                    }

                    /* Match first line */
                    for (ln_idx = 0; ln_idx < lines.line_count; ln_idx++) {
                        if (lines.lines[ln_idx].rva == pd->rva) {
                            if (lines.lines[ln_idx].file >= 0 && (size_t)lines.lines[ln_idx].file < lines.file_count) {
                                src_file = lines.files[lines.lines[ln_idx].file].name ? lines.files[lines.lines[ln_idx].file].name : "";
                            }
                            src_line = lines.lines[ln_idx].line;
                            break;
                        }
                    }

                    xx_buf_init(&proto_buf);
                    xx_buf_init(&esc_name);
                    xx_buf_init(&esc_proto);

                    dbg_build_prototype(context, pd, options->fix_types, &proto_buf);
                    if (proto_buf.failed || xxsym_int_pdb_oom(context)) {
                        dbg_buf_free(context, &proto_buf);
                        dbg_buf_free(context, &esc_name);
                        dbg_buf_free(context, &esc_proto);
                        ok = false;
                        break;
                    }
                    dbg_escape_python(&esc_name, pd->name ? pd->name : "");
                    dbg_escape_python(&esc_proto, xx_buf_cstr(&proto_buf));
                    if (esc_name.failed || esc_proto.failed) {
                        dbg_buf_free(context, &proto_buf);
                        dbg_buf_free(context, &esc_name);
                        dbg_buf_free(context, &esc_proto);
                        ok = false;
                        break;
                    }

                    xx_buf_append_str(&buf, "ea = addr(0x");
                    xx_buf_append_hex(&buf, pd->rva, false);
                    xx_buf_append_str(&buf, ")\n");

                    xx_buf_append_str(&buf, "f = createFunction(ea, None)\n");
                    xx_buf_append_str(&buf, "if f is not None:\n");
                    xx_buf_append_str(&buf, "    f.setName(\"");
                    xx_buf_append_str(&buf, xx_buf_cstr(&esc_name));
                    xx_buf_append_str(&buf, "\", SourceType.IMPORTED)\n");

                    if (proto_buf.size > 0 || (src_file && src_file[0])) {
                        xx_buf_append_str(&buf, "setPlateComment(ea, \"");
                        if (proto_buf.size > 0) {
                            xx_buf_append_str(&buf, xx_buf_cstr(&esc_proto));
                        }
                        if (src_file && src_file[0]) {
                            xx_buf_t esc_src;
                            xx_buf_init(&esc_src);
                            dbg_escape_python(&esc_src, src_file);
                            xx_buf_append_str(&buf, "\\n");
                            xx_buf_append_str(&buf, xx_buf_cstr(&esc_src));
                            xx_buf_append_char(&buf, ':');
                            xx_buf_append_u64(&buf, src_line);
                            dbg_buf_free(context, &esc_src);
                        }
                        xx_buf_append_str(&buf, "\")\n");
                    }

                    if (xxsym_int_pdb_oom(context) || !dbg_buf_check_flush(device, &buf)) {
                        ok = false;
                    }

                    emitted++;
                    dbg_buf_free(context, &proto_buf);
                    dbg_buf_free(context, &esc_name);
                    dbg_buf_free(context, &esc_proto);
                }
            }
            xx_ms_pdb_module_procs_free(&procs);
            if (xxsym_int_pdb_oom(context)) {
                ok = false;
            }
            xx_ms_pdb_module_lines_free(&lines);
        }
    }
    xx_ms_pdb_module_list_free(&modules);

    if (ok && xxsym_int_pdb_oom(context)) {
        ok = false;
    }

    /* Publics */
    if (ok && xx_ms_pdb_get_public_symbols(context->pdb, -1, &publics) && !xxsym_int_pdb_oom(context)) {
        xx_buf_append_str(&buf, "\n# Publics / Labels\n");
        for (i = 0; i < publics.count && ok; i++) {
            const xx_ms_pdb_symbol *pub = &publics.items[i];
            xx_buf_t esc_pub;

            if (pub->address == (uint64_t)-1) continue;

            xx_buf_init(&esc_pub);
            dbg_escape_python(&esc_pub, pub->name ? pub->name : "");

            xx_buf_append_str(&buf, "st.createLabel(addr(0x");
            xx_buf_append_hex(&buf, pub->address, false);
            xx_buf_append_str(&buf, "), \"");
            xx_buf_append_str(&buf, xx_buf_cstr(&esc_pub));
            xx_buf_append_str(&buf, "\", SourceType.IMPORTED)\n");

            dbg_buf_free(context, &esc_pub);

            if (xxsym_int_pdb_oom(context) || !dbg_buf_check_flush(device, &buf)) {
                ok = false;
            }
        }
    }
    xx_ms_pdb_symbol_list_free(&publics);

    if (ok && xxsym_int_pdb_oom(context)) {
        ok = false;
    }

    if (ok) {
        ok = dbg_write_buf(device, &buf);
    }

    if (map) xx_ms_pdb_addr_map_close(map);
    if (names) xx_ms_pdb_names_close(names);
    dbg_buf_free(context, &buf);
    return ok;
}

/* ---- Mode 10: Inlines --------------------------------------------------- */

static bool dbg_write_inlines(xxsym_pdb_context *context, const xxsym_pdb_debug_options *options, xx_io_device *device)
{
    xx_ms_pdb_names *names = xx_ms_pdb_names_open(context->pdb);
    xx_ms_pdb_addr_map *map = xx_ms_pdb_addr_map_open(context->pdb);
    xx_ms_pdb_module_list modules = {0};
    xx_buf_t buf;
    xx_json_writer *json = NULL;
    bool ok = true;
    size_t m, i, j, rng;
    int64_t emitted = 0;

    xx_buf_init(&buf);

    if (!xx_ms_pdb_get_modules(context->pdb, &modules) || xxsym_int_pdb_oom(context)) {
        xx_ms_pdb_module_list_free(&modules);
        if (map) xx_ms_pdb_addr_map_close(map);
        if (names) xx_ms_pdb_names_close(names);
        dbg_buf_free(context, &buf);
        return false;
    }

    if (options->json) {
        json = dbg_json_writer_create(context, device);
        if (!json) {
            xx_ms_pdb_module_list_free(&modules);
            if (map) xx_ms_pdb_addr_map_close(map);
            if (names) xx_ms_pdb_names_close(names);
            dbg_buf_free(context, &buf);
            return false;
        }
        xx_json_writer_begin_object(json, NULL);
        xx_json_writer_begin_array(json, "procedures");
    } else {
        xx_buf_append_str(&buf, "# Inline Trees\n\n");
    }

    for (m = 0; m < modules.count && ok; m++) {
        const xx_ms_pdb_module *mod = &modules.items[m];
        xx_ms_pdb_module_procs procs = {0};
        xx_ms_pdb_module_lines lines = {0};
        bool has_lines = false;

        if (xxsym_int_pdb_poll_cancel(context)) {
            ok = false;
            break;
        }

        if (options->limit > 0 && emitted >= options->limit) {
            break;
        }

        has_lines = xx_ms_pdb_get_module_lines(context->pdb, mod->index, names, map, &lines);
        if (xxsym_int_pdb_oom(context)) {
            xx_ms_pdb_module_lines_free(&lines);
            ok = false;
            break;
        }

        if (xx_ms_pdb_get_module_procs(context->pdb, mod->index, map, &procs) && !xxsym_int_pdb_oom(context)) {
            for (i = 0; i < procs.proc_count && ok; i++) {
                const xx_ms_pdb_proc_detail *pd = &procs.procs[i];
                char rva_str[32];
                char sz_str[32];

                if (pd->inline_count == 0) continue;

                if (options->limit > 0 && emitted >= options->limit) {
                    break;
                }

                if (pd->rva != XX_MS_PDB_NO_RVA) {
                    snprintf(rva_str, sizeof(rva_str), "0x%08llX", (unsigned long long)pd->rva);
                } else {
                    snprintf(rva_str, sizeof(rva_str), "%04x:%08x", (unsigned)pd->segment, (unsigned)pd->offset);
                }
                snprintf(sz_str, sizeof(sz_str), "0x%X", pd->code_size);

                if (options->json) {
                    xx_json_writer_begin_object(json, NULL);
                    xx_json_writer_string(json, "rva", rva_str);
                    xx_json_writer_string(json, "name", pd->name ? pd->name : "");
                    xx_json_writer_string(json, "code_size", sz_str);
                    xx_json_writer_string(json, "module", mod->module_name ? mod->module_name : "");

                    xx_json_writer_begin_array(json, "inlines");
                    for (j = 0; j < pd->inline_count; j++) {
                        const xx_ms_pdb_inline_site *site = &pd->inlines[j];
                        char inl_str[32];
                        snprintf(inl_str, sizeof(inl_str), "0x%X", site->inlinee);

                        xx_json_writer_begin_object(json, NULL);
                        xx_json_writer_string(json, "name", site->name ? site->name : "");
                        xx_json_writer_string(json, "inlinee", inl_str);
                        xx_json_writer_int(json, "parent", site->parent);
                        xx_json_writer_int(json, "depth", site->depth);

                        xx_json_writer_begin_array(json, "ranges");
                        for (rng = 0; rng < site->range_count; rng++) {
                            const xx_ms_pdb_inline_range *ir = &site->ranges[rng];
                            char rng_rva_str[32], rng_len_str[32], rng_off_str[32];
                            const char *f_name = "";
                            uint32_t call_line = 0;

                            if (ir->rva != XX_MS_PDB_NO_RVA) {
                                snprintf(rng_rva_str, sizeof(rng_rva_str), "0x%08llX", (unsigned long long)ir->rva);
                            } else {
                                snprintf(rng_rva_str, sizeof(rng_rva_str), "none");
                            }
                            snprintf(rng_len_str, sizeof(rng_len_str), "0x%X", ir->length);
                            snprintf(rng_off_str, sizeof(rng_off_str), "0x%X", ir->code_offset);

                            if (has_lines) {
                                size_t inl_idx;
                                for (inl_idx = 0; inl_idx < lines.inlinee_count; inl_idx++) {
                                    if (lines.inlinees[inl_idx].inlinee == site->inlinee) {
                                        call_line = lines.inlinees[inl_idx].line + (uint32_t)ir->line_offset;
                                        if (ir->file_id != UINT32_MAX) {
                                            size_t fi;
                                            for (fi = 0; fi < lines.file_count; fi++) {
                                                if (lines.files[fi].checksum_offset == ir->file_id) {
                                                    f_name = lines.files[fi].name ? lines.files[fi].name : "";
                                                    break;
                                                }
                                            }
                                        }
                                        if (!f_name[0] && lines.inlinees[inl_idx].file >= 0 && (size_t)lines.inlinees[inl_idx].file < lines.file_count) {
                                            f_name = lines.files[lines.inlinees[inl_idx].file].name ? lines.files[lines.inlinees[inl_idx].file].name : "";
                                        }
                                        break;
                                    }
                                }
                            }

                            xx_json_writer_begin_object(json, NULL);
                            xx_json_writer_string(json, "rva", rng_rva_str);
                            xx_json_writer_string(json, "length", rng_len_str);
                            xx_json_writer_string(json, "code_offset", rng_off_str);
                            xx_json_writer_uint(json, "call_line", call_line);
                            xx_json_writer_string(json, "file", f_name);
                            xx_json_writer_end_object(json);
                        }
                        xx_json_writer_end_array(json);

                        xx_json_writer_end_object(json);
                    }
                    xx_json_writer_end_array(json);

                    xx_json_writer_end_object(json);
                } else {
                    xx_buf_append_str(&buf, "Procedure: ");
                    xx_buf_append_str(&buf, rva_str);
                    xx_buf_append_char(&buf, ' ');
                    xx_buf_append_str(&buf, pd->name ? pd->name : "");
                    xx_buf_append_str(&buf, " (size ");
                    xx_buf_append_str(&buf, sz_str);
                    xx_buf_append_str(&buf, ", module ");
                    xx_buf_append_str(&buf, mod->module_name ? mod->module_name : "");
                    xx_buf_append_str(&buf, ")\n");

                    for (j = 0; j < pd->inline_count; j++) {
                        const xx_ms_pdb_inline_site *site = &pd->inlines[j];
                        xx_buf_append_fill(&buf, ' ', (size_t)(site->depth + 1) * 2);
                        xx_buf_append_str(&buf, "[depth ");
                        xx_buf_append_i64(&buf, site->depth);
                        xx_buf_append_str(&buf, "] ");
                        xx_buf_append_str(&buf, site->name ? site->name : "");
                        xx_buf_append_str(&buf, " (inlinee 0x");
                        xx_buf_append_hex(&buf, site->inlinee, false);
                        xx_buf_append_str(&buf, ", parent ");
                        xx_buf_append_i64(&buf, site->parent);
                        xx_buf_append_str(&buf, ")\n");

                        for (rng = 0; rng < site->range_count; rng++) {
                            const xx_ms_pdb_inline_range *ir = &site->ranges[rng];
                            char rng_rva_str[32], rng_len_str[32];
                            const char *f_name = "";
                            uint32_t call_line = 0;

                            if (ir->rva != XX_MS_PDB_NO_RVA) {
                                snprintf(rng_rva_str, sizeof(rng_rva_str), "0x%08llX", (unsigned long long)ir->rva);
                            } else {
                                snprintf(rng_rva_str, sizeof(rng_rva_str), "none");
                            }
                            snprintf(rng_len_str, sizeof(rng_len_str), "0x%X", ir->length);

                            if (has_lines) {
                                size_t inl_idx;
                                for (inl_idx = 0; inl_idx < lines.inlinee_count; inl_idx++) {
                                    if (lines.inlinees[inl_idx].inlinee == site->inlinee) {
                                        call_line = lines.inlinees[inl_idx].line + (uint32_t)ir->line_offset;
                                        if (ir->file_id != UINT32_MAX) {
                                            size_t fi;
                                            for (fi = 0; fi < lines.file_count; fi++) {
                                                if (lines.files[fi].checksum_offset == ir->file_id) {
                                                    f_name = lines.files[fi].name ? lines.files[fi].name : "";
                                                    break;
                                                }
                                            }
                                        }
                                        if (!f_name[0] && lines.inlinees[inl_idx].file >= 0 && (size_t)lines.inlinees[inl_idx].file < lines.file_count) {
                                            f_name = lines.files[lines.inlinees[inl_idx].file].name ? lines.files[lines.inlinees[inl_idx].file].name : "";
                                        }
                                        break;
                                    }
                                }
                            }

                            xx_buf_append_fill(&buf, ' ', (size_t)(site->depth + 2) * 2);
                            xx_buf_append_str(&buf, "range: ");
                            xx_buf_append_str(&buf, rng_rva_str);
                            xx_buf_append_str(&buf, ", length ");
                            xx_buf_append_str(&buf, rng_len_str);
                            if (call_line != 0) {
                                xx_buf_append_str(&buf, ", line ");
                                xx_buf_append_u64(&buf, call_line);
                            }
                            if (f_name && f_name[0]) {
                                xx_buf_append_str(&buf, ", file ");
                                xx_buf_append_str(&buf, f_name);
                            }
                            xx_buf_append_char(&buf, '\n');
                        }
                    }
                    xx_buf_append_char(&buf, '\n');

                    if (!dbg_buf_check_flush(device, &buf)) {
                        ok = false;
                    }
                }

                emitted++;
            }
        }
        xx_ms_pdb_module_procs_free(&procs);
        if (xxsym_int_pdb_oom(context)) {
            ok = false;
        }

        if (has_lines) {
            xx_ms_pdb_module_lines_free(&lines);
        }
    }

    if (ok && xxsym_int_pdb_oom(context)) {
        ok = false;
    }

    if (ok) {
        if (options->json) {
            xx_json_writer_end_array(json);
            xx_json_writer_end_object(json);
            ok = xx_json_writer_finish(json);

        } else {
            ok = dbg_write_buf(device, &buf);
        }
    }

    xx_ms_pdb_module_list_free(&modules);
    if (map) xx_ms_pdb_addr_map_close(map);
    if (names) xx_ms_pdb_names_close(names);
    if (json) dbg_json_writer_destroy(context, json);
    dbg_buf_free(context, &buf);
    return ok;
}

/* ---- Mode 11: Dump ------------------------------------------------------ */

#define DBG_DUMP_MAX_JSON_LEVEL 200

typedef struct dbg_dump_frame {
    int depth;
    bool in_fields;
    bool in_children;
} dbg_dump_frame;

typedef struct dbg_dump_state {
    xxsym_pdb_context *context;
    xx_io_device *device;
    bool json;
    xx_buf_t buf;
    xx_json_writer *w;
    dbg_dump_frame stack[DBG_DUMP_MAX_JSON_LEVEL];
    int top;
    int skip_depth; /* BEGINs nested too deep for JSON, skipped with their content */
    bool ok;
} dbg_dump_state;

static bool dbg_dump_cb(void *user, const xx_ms_pdb_dump_event *event)
{
    dbg_dump_state *s = (dbg_dump_state *)user;

    if (s->context && xxsym_int_pdb_poll_cancel(s->context)) {
        s->ok = false;
        return false;
    }

    if (s->json) {
        /* JSON: the document root {"items": [...]} is opened by dbg_write_dump.
         * Each object is {"name", "offset", "stream", "fields": [{"key": value}, ...],
         * "children": [...]}: fields are single-key objects so repeated names
         * (bitmap words, list entries) are all kept. Objects nested deeper than
         * DBG_DUMP_MAX_JSON_LEVEL are skipped with their content. */
        if (event->event == XX_MS_PDB_EV_BEGIN) {
            if (s->skip_depth > 0 || s->top + 1 >= DBG_DUMP_MAX_JSON_LEVEL) {
                s->skip_depth++;
                return true;
            }
            if (s->top >= 0) {
                dbg_dump_frame *cur = &s->stack[s->top];
                if (cur->in_fields) {
                    xx_json_writer_end_array(s->w);
                    cur->in_fields = false;
                }
                if (!cur->in_children) {
                    xx_json_writer_begin_array(s->w, "children");
                    cur->in_children = true;
                }
            }
            s->top++;
            s->stack[s->top].depth = event->depth;
            s->stack[s->top].in_fields = false;
            s->stack[s->top].in_children = false;
            xx_json_writer_begin_object(s->w, NULL);
            xx_json_writer_string(s->w, "name", event->name ? event->name : "");
            if (event->offset >= 0) {
                xx_json_writer_int(s->w, "offset", event->offset);
            }
            if (event->stream >= 0) {
                xx_json_writer_int(s->w, "stream", event->stream);
            }
        } else if (event->event == XX_MS_PDB_EV_FIELD) {
            const char *k = event->name ? event->name : "";
            dbg_dump_frame *cur = NULL;

            if (s->skip_depth > 0 || s->top < 0) {
                return true;
            }
            cur = &s->stack[s->top];
            if (cur->in_children) {
                /* a field after children: close them, fields continue in a second array */
                xx_json_writer_end_array(s->w);
                cur->in_children = false;
                xx_json_writer_begin_array(s->w, "more_fields");
                cur->in_fields = true;
            } else if (!cur->in_fields) {
                xx_json_writer_begin_array(s->w, "fields");
                cur->in_fields = true;
            }
            xx_json_writer_begin_object(s->w, NULL);
            switch (event->value_kind) {
                case XX_MS_PDB_FV_UINT: xx_json_writer_uint(s->w, k, event->u); break;
                case XX_MS_PDB_FV_INT: xx_json_writer_int(s->w, k, event->i); break;
                case XX_MS_PDB_FV_HEX: {
                    char h_str[32];
                    snprintf(h_str, sizeof(h_str), "0x%llX", (unsigned long long)event->u);
                    xx_json_writer_string(s->w, k, h_str);
                    break;
                }
                case XX_MS_PDB_FV_STRING:
                case XX_MS_PDB_FV_GUID: xx_json_writer_string(s->w, k, event->s ? event->s : ""); break;
                case XX_MS_PDB_FV_BOOL: xx_json_writer_bool(s->w, k, event->u != 0); break;
                case XX_MS_PDB_FV_FLOAT: xx_json_writer_double(s->w, k, event->d); break;
                case XX_MS_PDB_FV_TYPE:
                case XX_MS_PDB_FV_ID: {
                    char t_str[32];
                    snprintf(t_str, sizeof(t_str), "0x%X", (unsigned)event->u);
                    xx_json_writer_begin_object(s->w, k);
                    xx_json_writer_string(s->w, "index", t_str);
                    xx_json_writer_string(s->w, "name", event->s ? event->s : "");
                    xx_json_writer_end_object(s->w);
                    break;
                }
                case XX_MS_PDB_FV_ENUM:
                case XX_MS_PDB_FV_FLAGS:
                    xx_json_writer_begin_object(s->w, k);
                    xx_json_writer_uint(s->w, "value", event->u);
                    xx_json_writer_string(s->w, "name", event->s ? event->s : "");
                    xx_json_writer_end_object(s->w);
                    break;
                case XX_MS_PDB_FV_BYTES: {
                    xx_buf_t hb;
                    xx_buf_init(&hb);
                    dbg_format_hex_bytes(&hb, event->bytes, event->size < 4096 ? event->size : 4096);
                    if (hb.failed) {
                        s->ok = false;
                        dbg_buf_free(s->context, &hb);
                        return false;
                    }
                    xx_json_writer_string(s->w, k, xx_buf_cstr(&hb));
                    dbg_buf_free(s->context, &hb);
                    break;
                }
                default: xx_json_writer_null(s->w, k); break;
            }
            xx_json_writer_end_object(s->w);
        } else if (event->event == XX_MS_PDB_EV_END) {
            if (s->skip_depth > 0) {
                s->skip_depth--;
                return true;
            }
            if (s->top >= 0) {
                dbg_dump_frame *cur = &s->stack[s->top];
                if (cur->in_fields || cur->in_children) {
                    xx_json_writer_end_array(s->w);
                }
                xx_json_writer_end_object(s->w);
                s->top--;
            }
        }
    } else {
        /* Text indented 2 spaces per depth */
        int indent = event->depth * 2;
        if (indent < 0) indent = 0;

        if (event->event == XX_MS_PDB_EV_BEGIN) {
            xx_buf_append_fill(&s->buf, ' ', (size_t)indent);
            xx_buf_append_char(&s->buf, '[');
            xx_buf_append_str(&s->buf, event->name ? event->name : "");
            if (event->offset >= 0) {
                xx_buf_append_str(&s->buf, " @ 0x");
                xx_buf_append_hex(&s->buf, (uint64_t)event->offset, false);
            }
            if (event->stream >= 0) {
                xx_buf_append_str(&s->buf, ", stream ");
                xx_buf_append_i64(&s->buf, event->stream);
            }
            xx_buf_append_str(&s->buf, "]\n");
        } else if (event->event == XX_MS_PDB_EV_FIELD) {
            xx_buf_append_fill(&s->buf, ' ', (size_t)indent);
            xx_buf_append_str(&s->buf, event->name ? event->name : "");
            xx_buf_append_str(&s->buf, " = ");

            switch (event->value_kind) {
                case XX_MS_PDB_FV_UINT: xx_buf_append_u64(&s->buf, event->u); break;
                case XX_MS_PDB_FV_INT: xx_buf_append_i64(&s->buf, event->i); break;
                case XX_MS_PDB_FV_HEX:
                    xx_buf_append_str(&s->buf, "0x");
                    xx_buf_append_hex(&s->buf, event->u, false);
                    break;
                case XX_MS_PDB_FV_STRING:
                    xx_buf_append_char(&s->buf, '"');
                    xx_buf_append_str(&s->buf, event->s ? event->s : "");
                    xx_buf_append_char(&s->buf, '"');
                    break;
                case XX_MS_PDB_FV_GUID: xx_buf_append_str(&s->buf, event->s ? event->s : ""); break;
                case XX_MS_PDB_FV_BOOL: xx_buf_append_str(&s->buf, event->u ? "true" : "false"); break;
                case XX_MS_PDB_FV_FLOAT: {
                    char flt[64];
                    snprintf(flt, sizeof(flt), "%.17g", event->d);
                    xx_buf_append_str(&s->buf, flt);
                    break;
                }
                case XX_MS_PDB_FV_TYPE:
                case XX_MS_PDB_FV_ID:
                    xx_buf_append_str(&s->buf, "0x");
                    xx_buf_append_hex(&s->buf, event->u, false);
                    if (event->s && event->s[0]) {
                        xx_buf_append_str(&s->buf, " (");
                        xx_buf_append_str(&s->buf, event->s);
                        xx_buf_append_char(&s->buf, ')');
                    }
                    break;
                case XX_MS_PDB_FV_ENUM:
                case XX_MS_PDB_FV_FLAGS:
                    if (event->s && event->s[0]) {
                        xx_buf_append_str(&s->buf, event->s);
                        xx_buf_append_str(&s->buf, " (0x");
                        xx_buf_append_hex(&s->buf, event->u, false);
                        xx_buf_append_char(&s->buf, ')');
                    } else {
                        xx_buf_append_str(&s->buf, "0x");
                        xx_buf_append_hex(&s->buf, event->u, false);
                    }
                    break;
                case XX_MS_PDB_FV_BYTES:
                    dbg_format_hex_bytes(&s->buf, event->bytes, event->size < 4096 ? event->size : 4096);
                    if (event->size > 4096) {
                        xx_buf_append_str(&s->buf, "...");
                    }
                    break;
                default: xx_buf_append_str(&s->buf, "(none)"); break;
            }
            xx_buf_append_char(&s->buf, '\n');
        } else if (event->event == XX_MS_PDB_EV_END) {
            xx_buf_append_fill(&s->buf, ' ', (size_t)indent);
            xx_buf_append_str(&s->buf, "[/");
            xx_buf_append_str(&s->buf, event->name ? event->name : "");
            xx_buf_append_str(&s->buf, "]\n");
        }

        if (!dbg_buf_check_flush(s->device, &s->buf)) {
            s->ok = false;
            return false;
        }
    }

    return true;
}

/* context + its PDB, or (context NULL) a portable PDB read from portable */
static bool dbg_write_dump_any(xxsym_pdb_context *context, xx_io_device *portable, const xxsym_pdb_debug_options *options, xx_io_device *device)
{
    xx_ms_pdb_names *names = context ? xx_ms_pdb_names_open(context->pdb) : NULL;
    uint32_t what = options->dump_sections ? options->dump_sections : XX_MS_PDB_DUMP_ALL;
    dbg_dump_state state;
    bool dump_res;

    memset(&state, 0, sizeof(state));
    state.context = context;
    state.device = device;
    state.json = options->json;
    state.top = -1;
    state.ok = true;
    xx_buf_init(&state.buf);

    if (options->json) {
        state.w = dbg_json_writer_create(context, device);
        if (!state.w) {
            if (names) xx_ms_pdb_names_close(names);
            dbg_buf_free(context, &state.buf);
            return false;
        }
        xx_json_writer_begin_object(state.w, NULL);
        xx_json_writer_string(state.w, "format", "cpdbripper-pdb-dump");
        xx_json_writer_int(state.w, "format_version", 1);
        xx_json_writer_begin_array(state.w, "items");
    }

    dump_res = context ? xx_ms_pdb_dump(context->pdb, what, names, dbg_dump_cb, &state) : xx_ms_pdb_portable_dump(portable, dbg_dump_cb, &state);

    if (state.ok && dump_res) {
        if (options->json) {
            /* close what a cut dump left open, then the root */
            while (state.top >= 0) {
                if (state.stack[state.top].in_fields || state.stack[state.top].in_children) {
                    xx_json_writer_end_array(state.w);
                }
                xx_json_writer_end_object(state.w);
                state.top--;
            }
            xx_json_writer_end_array(state.w);
            xx_json_writer_end_object(state.w);
            state.ok = xx_json_writer_finish(state.w);
            dbg_json_writer_destroy(state.context, state.w);
        } else {
            state.ok = dbg_write_buf(device, &state.buf);
        }
    } else {
        if (options->json && state.w) {
            dbg_json_writer_destroy(state.context, state.w);
        }
        state.ok = false;
    }

    if (names) xx_ms_pdb_names_close(names);
    dbg_buf_free(context, &state.buf);
    return state.ok;
}

static bool dbg_src_rel_path(const char *path, char *out, size_t out_size);

static bool dbg_write_dump(xxsym_pdb_context *context, const xxsym_pdb_debug_options *options, xx_io_device *device)
{
    return dbg_write_dump_any(context, NULL, options, device);
}

bool xxsym_pdb_portable_debug_write(const char *path, xxsym_pdb_debug_mode mode, const xxsym_pdb_debug_options *options, xx_io_device *device)
{
    xxsym_pdb_debug_options def_opts;
    xx_io_device *input;
    bool res;

    if (!path || !device || (mode != XXSYM_PDB_DEBUG_DUMP)) {
        return false;
    }
    if (!options) {
        xxsym_pdb_debug_default_options(&def_opts);
        options = &def_opts;
    }
    input = xx_io_file_open(path, "rb");
    if (!input) {
        return false;
    }
    res = dbg_write_dump_any(NULL, input, options, device);
    xx_io_close(input);
    return res;
}

typedef struct dbg_portable_extract {
    const char *dir;
    int64_t written;
} dbg_portable_extract;

static bool dbg_portable_source_cb(void *user, const char *name, const uint8_t *data, size_t size)
{
    dbg_portable_extract *x = (dbg_portable_extract *)user;
    char rel_path[1024];
    char dest_path[1200];
    xx_io_device *out_file;
    int dn;

    if (!dbg_src_rel_path(name, rel_path, sizeof(rel_path))) {
        return true; /* empty, "..", or too long: never written */
    }
    dn = snprintf(dest_path, sizeof(dest_path), "%s/%s", x->dir, rel_path);
    if (dn < 0 || (size_t)dn >= sizeof(dest_path)) {
        return true;
    }
    xx_io_create_dirs_a(dest_path, false);
    out_file = xx_io_file_open(dest_path, "wb");
    if (out_file) {
        if ((size == 0) || (xx_io_write(out_file, data, size) == (ssize_t)size)) {
            x->written++;
        }
        xx_io_close(out_file);
    }
    return true;
}

int64_t xxsym_pdb_portable_extract_sources(const char *path, const char *dir)
{
    dbg_portable_extract x;
    xx_io_device *input;
    bool ok;

    if (!path || !dir) {
        return -1;
    }
    input = xx_io_file_open(path, "rb");
    if (!input) {
        return -1;
    }
    x.dir = dir;
    x.written = 0;
    ok = xx_ms_pdb_portable_embedded_sources(input, dbg_portable_source_cb, &x);
    xx_io_close(input);
    return ok ? x.written : -1;
}

/* ---- Dispatcher --------------------------------------------------------- */

bool xxsym_pdb_debug_write(xxsym_pdb_context *context, xxsym_pdb_debug_mode mode, const xxsym_pdb_debug_options *options, xx_io_device *target)
{
    xxsym_pdb_debug_options def_opts;
    xxsym_int_pdb_out out;
    xx_io_device *device;
    bool res = false;

    if (!context || !context->pdb || !target) {
        return false;
    }

    xxsym_pdb_reset_cancel(context);

    if (!options) {
        xxsym_pdb_debug_default_options(&def_opts);
        options = &def_opts;
    }

    /* The writers see the proxy: a JSON writer failure without a refused
     * write is an allocation failure (reported as "Out of memory"). */
    xxsym_int_pdb_out_init(&out, target);
    device = &out.device;
    context->debug_json_failed = false;

    switch (mode) {
        case XXSYM_PDB_DEBUG_TOOLCHAIN: res = dbg_write_toolchain(context, options, device); break;
        case XXSYM_PDB_DEBUG_LINES: res = dbg_write_lines(context, options, device); break;
        case XXSYM_PDB_DEBUG_ADDR2LINE: res = dbg_write_addr2line(context, options, device); break;
        case XXSYM_PDB_DEBUG_BREAKPAD: res = dbg_write_breakpad(context, options, device); break;
        case XXSYM_PDB_DEBUG_MAP: res = dbg_write_map(context, options, device); break;
        case XXSYM_PDB_DEBUG_SOURCES: res = dbg_write_sources(context, options, device); break;
        case XXSYM_PDB_DEBUG_PROTOTYPES: res = dbg_write_prototypes(context, options, device); break;
        case XXSYM_PDB_DEBUG_IDA: res = dbg_write_ida(context, options, device); break;
        case XXSYM_PDB_DEBUG_GHIDRA: res = dbg_write_ghidra(context, options, device); break;
        case XXSYM_PDB_DEBUG_INLINES: res = dbg_write_inlines(context, options, device); break;
        case XXSYM_PDB_DEBUG_DUMP: res = dbg_write_dump(context, options, device); break;
        default: xxsym_int_pdb_error(context, "Unknown debug mode"); return false;
    }

    if (xxsym_int_pdb_oom(context)) {
        res = false;
    }

    if (!res && context->debug_json_failed && !out.write_failed && !xxsym_pdb_is_cancelled(context)) {
        context->failed = true;
    }
    context->debug_json_failed = false;

    if (!res) {
        if (xxsym_pdb_is_cancelled(context)) {
            xxsym_int_pdb_error(context, "Cancelled");
        } else if (context->failed) {
            xxsym_int_pdb_error(context, "Out of memory");
        } else {
            xxsym_int_pdb_error(context, "Write error or extraction failure");
        }
    }

    return res;
}

/* ---- Extraction --------------------------------------------------------- */

/* A character Windows does not allow in a file name. */
static bool dbg_bad_name_char(unsigned char c)
{
    return c < 0x20 || c == '<' || c == '>' || c == ':' || c == '"' || c == '/' || c == '\\' || c == '|' || c == '?' || c == '*' || c == 0x7F;
}

/* Path of an embedded source below the extraction directory: the full path
 * as stored, '\\' -> '/', a drive "F:" becomes the directory "F" (the colon is
 * dropped: "F:\\ownCloud_build\\x.cpp" -> "F/ownCloud_build/x.cpp"), leading
 * slashes (UNC / rooted) dropped, empty and "." components dropped, other
 * characters not valid in Windows names -> '_', trailing dots / spaces of a
 * component -> '_'. false (nothing to write) for an empty path, a ".."
 * component or a result that does not fit. */
static bool dbg_src_rel_path(const char *path, char *out, size_t out_size)
{
    size_t o = 0;
    const char *p = path;
    if (!path || !path[0] || out_size < 2) {
        return false;
    }
    out[0] = 0;
    if (isalpha((unsigned char)p[0]) && p[1] == ':') {
        out[o++] = p[0];
        out[o] = 0;
        p += 2;
    }
    while (*p) {
        const char *start;
        size_t len, k;
        while (*p == '/' || *p == '\\') p++;
        if (!*p) break;
        start = p;
        while (*p && *p != '/' && *p != '\\') p++;
        len = (size_t)(p - start);
        if (len == 1 && start[0] == '.') continue;
        if (len == 2 && start[0] == '.' && start[1] == '.') return false;
        if (o + (o ? 1 : 0) + len + 1 > out_size) return false;
        if (o) out[o++] = '/';
        for (k = 0; k < len; k++) {
            unsigned char c = (unsigned char)start[k];
            out[o++] = dbg_bad_name_char(c) ? '_' : (char)c;
        }
        if (out[o - 1] == '.' || out[o - 1] == ' ') {
            out[o - 1] = '_';
        }
        out[o] = 0;
    }
    return o > 0;
}

/* Stream role names for --extract-streams. */
static const char *const dbg_dbg_stream_roles[11] = {
    "dbg_fpo",           "dbg_exception", "dbg_fixup", "dbg_omap_to_src", "dbg_omap_from_src",       "dbg_section_headers",
    "dbg_token_rid_map", "dbg_xdata",     "dbg_pdata", "dbg_frame_data",  "dbg_section_headers_orig"};

/* roles[index] = prefix + name, sanitized for a Windows file name (at most
 * 100 characters), unless that stream already has a role. */
static void dbg_set_stream_role(xx_arena_t *arena, const char **roles, int32_t count, int32_t index, const char *prefix, const char *name)
{
    char tmp[112];
    size_t k = 0;
    const char *parts[2];
    size_t part;
    if (index < 0 || index >= count || roles[index] || index == 0xFFFF) {
        return;
    }
    parts[0] = prefix ? prefix : "";
    parts[1] = name ? name : "";
    while (*parts[1] == '/' || *parts[1] == '\\') parts[1]++; /* "/names" -> "names" */
    for (part = 0; part < 2; part++) {
        const char *s = parts[part];
        for (; *s && k < 100; s++) {
            unsigned char c = (unsigned char)*s;
            tmp[k++] = (dbg_bad_name_char(c) || c == '$' || c == ' ') ? '_' : (char)c;
        }
    }
    while (k > 0 && (tmp[k - 1] == '.' || tmp[k - 1] == ' ')) {
        tmp[--k] = 0;
    }
    if (k == 0) {
        return;
    }
    tmp[k] = 0;
    roles[index] = xx_arena_strdup(arena, tmp);
}

int64_t xxsym_pdb_extract_sources(xxsym_pdb_context *context, const char *dir)
{
    xx_ms_pdb_names *names;
    xx_ms_pdb_embedded_source_list list = {0};
    int64_t written_count = 0;
    bool io_failed = false;
    size_t i;

    if (!context || !context->pdb || !dir) {
        return -1;
    }

    xxsym_pdb_reset_cancel(context);

    names = xx_ms_pdb_names_open(context->pdb);
    if (!xx_ms_pdb_get_embedded_sources(context->pdb, names, &list)) {
        if (names) xx_ms_pdb_names_close(names);
        if (xxsym_int_pdb_oom(context)) xxsym_int_pdb_error(context, "Out of memory");
        return -1;
    }

    for (i = 0; i < list.count; i++) {
        const xx_ms_pdb_embedded_source *item = &list.items[i];
        char rel_path[1024];
        char dest_path[1200];
        xx_io_device *out_file = NULL;
        int dn;

        /* The original-case file name; the virtual name (lower case in the
         * stream name) only when it is empty; the stream name last. */
        if (!dbg_src_rel_path(item->file_name, rel_path, sizeof(rel_path)) && !dbg_src_rel_path(item->virtual_name, rel_path, sizeof(rel_path)) &&
            !dbg_src_rel_path(item->stream_name, rel_path, sizeof(rel_path))) {
            continue; /* empty, "..", or too long: never written */
        }

        dn = snprintf(dest_path, sizeof(dest_path), "%s/%s", dir, rel_path);
        if (dn < 0 || (size_t)dn >= sizeof(dest_path)) {
            continue;
        }

        /* Create parent directories */
        xx_io_create_dirs_a(dest_path, false);

        out_file = xx_io_file_open(dest_path, "wb");
        if (out_file) {
            bool write_ok = false;
            if (item->stream_index >= 0 && item->stream_size > 0) {
                int64_t offset = 0;
                uint8_t chunk_buf[65536];
                write_ok = true;
                while (offset < item->stream_size) {
                    int64_t to_read = item->stream_size - offset;
                    int64_t n_read;
                    if (to_read > (int64_t)sizeof(chunk_buf)) to_read = (int64_t)sizeof(chunk_buf);
                    n_read = xx_ms_pdb_read_stream(context->pdb, item->stream_index, offset, chunk_buf, to_read);
                    if (n_read <= 0) {
                        write_ok = false;
                        break;
                    }
                    if (xx_io_write(out_file, chunk_buf, (size_t)n_read) != (ssize_t)n_read) {
                        write_ok = false;
                        break;
                    }
                    offset += n_read;
                }
            } else if (item->stream_name && item->stream_name[0]) {
                uint8_t *stream_bytes = NULL;
                size_t stream_len = 0;
                if (xx_ms_pdb_read_named_stream(context->pdb, item->stream_name, &stream_bytes, &stream_len)) {
                    if (stream_len > 0) {
                        if (xx_io_write(out_file, stream_bytes, stream_len) == (ssize_t)stream_len) {
                            write_ok = true;
                        }
                    } else {
                        write_ok = true;
                    }
                    xx_mem_free(stream_bytes);
                }
            }

            xx_io_close(out_file);
            if (write_ok) {
                written_count++;
            } else {
                io_failed = true;
            }
        } else {
            io_failed = true;
        }
        if (io_failed) break;
    }

    xx_ms_pdb_embedded_source_list_free(&list);
    if (names) xx_ms_pdb_names_close(names);

    if (xxsym_int_pdb_oom(context)) {
        xxsym_int_pdb_error(context, "Out of memory");
        return -1;
    }

    if (io_failed) {
        xxsym_int_pdb_error(context, "Cannot write extracted file");
        return -1;
    }

    return written_count;
}

int64_t xxsym_pdb_extract_streams(xxsym_pdb_context *context, const char *dir)
{
    int32_t count;
    xx_arena_t role_arena;
    const char **roles = NULL;
    int64_t written_count = 0;
    bool io_failed = false;
    int32_t i;

    if (!context || !context->pdb || !dir) {
        return -1;
    }

    xxsym_pdb_reset_cancel(context);

    count = xx_ms_pdb_get_number_of_streams(context->pdb);
    if (xxsym_int_pdb_oom(context)) {
        xxsym_int_pdb_error(context, "Out of memory");
        return -1;
    }
    if (count <= 0) {
        return 0;
    }

    xx_io_create_dirs_a(dir, true);

    /* Role of every stream: fixed streams, the DBI's global / public /
     * symbol record streams and optional debug streams, TPI / IPI hash
     * streams, named streams by name, module streams by module. */
    xx_arena_init(&role_arena);
    roles = (const char **)xx_mem_calloc((size_t)count, sizeof(const char *));
    if (!roles) context->failed = true;
    if (roles) {
        xx_ms_pdb_dbi_info dbi = xx_ms_pdb_get_dbi_info(context->pdb);
        xx_ms_pdb_tpi_info tpi = xx_ms_pdb_get_tpi_info(context->pdb);
        xx_ms_pdb_tpi_info ipi = xx_ms_pdb_get_ipi_info(context->pdb);
        xx_ms_pdb_stream_list named = {0};
        xx_ms_pdb_module_list modules = {0};
        size_t k;

        dbg_set_stream_role(&role_arena, roles, count, 0, "", "old_directory");
        dbg_set_stream_role(&role_arena, roles, count, 1, "", "PDB_info");
        dbg_set_stream_role(&role_arena, roles, count, 2, "", "TPI");
        dbg_set_stream_role(&role_arena, roles, count, 3, "", "DBI");
        dbg_set_stream_role(&role_arena, roles, count, 4, "", "IPI");
        if (dbi.is_valid) {
            dbg_set_stream_role(&role_arena, roles, count, dbi.global_stream_index, "", "globals");
            dbg_set_stream_role(&role_arena, roles, count, dbi.public_stream_index, "", "publics");
            dbg_set_stream_role(&role_arena, roles, count, dbi.sym_record_stream, "", "symbol_records");
            for (k = 0; dbi.dbg_streams && k < dbi.dbg_stream_count; k++) {
                char other[32];
                if (k < 11) {
                    dbg_set_stream_role(&role_arena, roles, count, dbi.dbg_streams[k], "", dbg_dbg_stream_roles[k]);
                } else {
                    snprintf(other, sizeof(other), "dbg_%u", (unsigned)k);
                    dbg_set_stream_role(&role_arena, roles, count, dbi.dbg_streams[k], "", other);
                }
            }
        }
        if (tpi.is_valid) {
            dbg_set_stream_role(&role_arena, roles, count, tpi.hash_stream_index, "", "TPI_hash");
            dbg_set_stream_role(&role_arena, roles, count, tpi.hash_aux_stream_index, "", "TPI_hash_aux");
        }
        if (ipi.is_valid) {
            dbg_set_stream_role(&role_arena, roles, count, ipi.hash_stream_index, "", "IPI_hash");
            dbg_set_stream_role(&role_arena, roles, count, ipi.hash_aux_stream_index, "", "IPI_hash_aux");
        }
        if (xx_ms_pdb_get_named_streams(context->pdb, &named)) {
            for (k = 0; k < named.count; k++) {
                dbg_set_stream_role(&role_arena, roles, count, named.items[k].index, "", named.items[k].name);
            }
            xx_ms_pdb_stream_list_free(&named);
        }
        if (xx_ms_pdb_get_modules(context->pdb, &modules)) {
            for (k = 0; k < modules.count; k++) {
                const char *mn = modules.items[k].module_name;
                dbg_set_stream_role(&role_arena, roles, count, modules.items[k].stream_index, "module_", dbg_base_name(mn && mn[0] ? mn : modules.items[k].object_name));
            }
            xx_ms_pdb_module_list_free(&modules);
        }
    }

    if (role_arena.failed) context->failed = true;
    for (i = 0; !xxsym_int_pdb_oom(context) && i < count; i++) {
        int64_t size = xx_ms_pdb_get_stream_size(context->pdb, i);
        const char *name = (roles && roles[i]) ? roles[i] : "stream";
        char dest_path[1200];
        xx_io_device *out_file = NULL;
        int dn;

        if (size < 0) {
            continue;
        }

        dn = snprintf(dest_path, sizeof(dest_path), "%s/%04d_%s", dir, i, name);
        if (dn < 0 || (size_t)dn >= sizeof(dest_path)) {
            continue;
        }

        out_file = xx_io_file_open(dest_path, "wb");
        if (out_file) {
            bool write_ok = true;
            int64_t offset = 0;
            uint8_t chunk[65536];

            while (offset < size) {
                int64_t to_read = size - offset;
                int64_t n_read;
                if (to_read > (int64_t)sizeof(chunk)) to_read = (int64_t)sizeof(chunk);
                n_read = xx_ms_pdb_read_stream(context->pdb, i, offset, chunk, to_read);
                if (n_read <= 0) {
                    write_ok = false;
                    break;
                }
                if (xx_io_write(out_file, chunk, (size_t)n_read) != (ssize_t)n_read) {
                    write_ok = false;
                    break;
                }
                offset += n_read;
            }

            xx_io_close(out_file);
            if (write_ok) {
                written_count++;
            } else {
                io_failed = true;
            }
        } else {
            io_failed = true;
        }
        if (io_failed) break;
    }

    if (roles) xx_mem_free((void *)roles);
    xx_arena_free(&role_arena);

    if (xxsym_int_pdb_oom(context)) {
        xxsym_int_pdb_error(context, "Out of memory");
        return -1;
    }

    if (io_failed) {
        xxsym_int_pdb_error(context, "Cannot write extracted file");
        return -1;
    }

    return written_count;
}

/* ---- Symbol Index ------------------------------------------------------- */

typedef struct dbg_idx_sym {
    const char *name;
    bool is_proc;
    uint64_t rva;
    uint32_t size;
    uint32_t type_index;
    /* procedures: the parameter names (no "this"), NULL when unknown */
    const char **params;
    uint32_t param_count;
    /* S_CONSTANT (is_proc false) */
    bool is_constant;
    int64_t value;
    uint16_t value_leaf;
    struct dbg_idx_sym *next;
} dbg_idx_sym;

typedef struct dbg_idx_udt {
    uint32_t type_index;
    const char *source;
    struct dbg_idx_udt *next;
} dbg_idx_udt;

#define DBG_SYM_BUCKETS 16384
#define DBG_UDT_BUCKETS 8192

struct xxsym_pdb_symbol_index {
    xx_arena_t arena;
    dbg_idx_sym *sym_buckets[DBG_SYM_BUCKETS];
    dbg_idx_udt *udt_buckets[DBG_UDT_BUCKETS];
};

static uint32_t dbg_hash_name(const char *name)
{
    uint32_t h = 2166136261u;
    if (!name) return 0;
    while (*name) {
        h ^= (unsigned char)*name++;
        h *= 16777619u;
    }
    return h;
}

/* The names of the parameters of a procedure, in order, without "this". Kept
 * only when every parameter of the procedure type has one. */
static void dbg_index_params(xxsym_pdb_symbol_index *idx, dbg_idx_sym *item, const xx_ms_pdb_proc_detail *pd)
{
    size_t i;
    uint32_t count = 0;

    item->params = NULL;
    item->param_count = 0;

    for (i = 0; i < pd->local_count; i++) {
        const xx_ms_pdb_local *local = &pd->locals[i];

        if (local->is_param && (local->depth == 0) && local->name && strcmp(local->name, "this") != 0) {
            count++;
        }
    }

    if (count == 0) {
        return;
    }

    item->params = (const char **)xx_arena_alloc(&idx->arena, count * sizeof(const char *));

    if (!item->params) {
        return;
    }

    for (i = 0; i < pd->local_count; i++) {
        const xx_ms_pdb_local *local = &pd->locals[i];

        if (local->is_param && (local->depth == 0) && local->name && strcmp(local->name, "this") != 0) {
            item->params[item->param_count] = xx_arena_strdup(&idx->arena, local->name);
            if (!item->params[item->param_count]) return;
            item->param_count++;
        }
    }
}

xxsym_pdb_symbol_index *xxsym_pdb_symbol_index_build(xxsym_pdb_context *context)
{
    xxsym_pdb_symbol_index *idx = NULL;
    xx_ms_pdb_names *names = NULL;
    xx_ms_pdb_addr_map *map = NULL;
    xx_ms_pdb_module_list modules = {0};
    xx_ms_pdb_symbol_list globals = {0};
    xx_ms_pdb_tpi_info ipi_info = {0};
    size_t m, i;

    if (!context || !context->pdb) {
        return NULL;
    }

    idx = (xxsym_pdb_symbol_index *)xx_mem_calloc(1, sizeof(xxsym_pdb_symbol_index));
    if (!idx) {
        context->failed = true;
        xxsym_int_pdb_error(context, "Out of memory");
        return NULL;
    }
    xx_arena_init(&idx->arena);

    names = xx_ms_pdb_names_open(context->pdb);
    map = xx_ms_pdb_addr_map_open(context->pdb);

    /* Module procedures & static symbols */
    if (xx_ms_pdb_get_modules(context->pdb, &modules)) {
        for (m = 0; m < modules.count; m++) {
            const xx_ms_pdb_module *mod = &modules.items[m];
            xx_ms_pdb_module_procs procs = {0};
            xx_ms_pdb_symbol_list syms = {0};

            if (xx_ms_pdb_get_module_procs(context->pdb, mod->index, map, &procs)) {
                for (i = 0; i < procs.proc_count; i++) {
                    const xx_ms_pdb_proc_detail *pd = &procs.procs[i];
                    if (pd->rva != XX_MS_PDB_NO_RVA && pd->name && pd->name[0]) {
                        uint32_t h = dbg_hash_name(pd->name) % DBG_SYM_BUCKETS;
                        dbg_idx_sym *item = (dbg_idx_sym *)xx_arena_alloc(&idx->arena, sizeof(dbg_idx_sym));
                        if (!item) continue;
                        memset(item, 0, sizeof(*item));
                        item->name = xx_arena_strdup(&idx->arena, pd->name);
                        if (!item->name) continue;
                        item->is_proc = true;
                        item->rva = pd->rva;
                        item->size = pd->code_size;
                        item->type_index = pd->type_index;
                        dbg_index_params(idx, item, pd);
                        if (idx->arena.failed) continue;
                        item->next = idx->sym_buckets[h];
                        idx->sym_buckets[h] = item;
                    }
                }
                xx_ms_pdb_module_procs_free(&procs);
            }

            if (xx_ms_pdb_get_module_symbols(context->pdb, mod->index, -1, &syms)) {
                for (i = 0; i < syms.count; i++) {
                    const xx_ms_pdb_symbol *sym = &syms.items[i];
                    if (sym->address != (uint64_t)-1 && sym->name && sym->name[0]) {
                        if (sym->kind == XX_MS_PDB_S_GDATA32 || sym->kind == XX_MS_PDB_S_LDATA32 || sym->kind == XX_MS_PDB_S_GTHREAD32 ||
                            sym->kind == XX_MS_PDB_S_LTHREAD32) {
                            uint32_t h = dbg_hash_name(sym->name) % DBG_SYM_BUCKETS;
                            dbg_idx_sym *item = (dbg_idx_sym *)xx_arena_alloc(&idx->arena, sizeof(dbg_idx_sym));
                            if (!item) continue;
                            memset(item, 0, sizeof(*item));
                            item->name = xx_arena_strdup(&idx->arena, sym->name);
                            if (!item->name) continue;
                            item->is_proc = false;
                            item->rva = sym->address;
                            item->size = 0;
                            item->next = idx->sym_buckets[h];
                            idx->sym_buckets[h] = item;
                        }
                    }
                }
                xx_ms_pdb_symbol_list_free(&syms);
            }
        }
        xx_ms_pdb_module_list_free(&modules);
    }

    /* Global data symbols */
    if (xx_ms_pdb_get_symbols(context->pdb, -1, &globals)) {
        for (i = 0; i < globals.count; i++) {
            const xx_ms_pdb_symbol *sym = &globals.items[i];
            if ((sym->kind == XX_MS_PDB_S_CONSTANT) && sym->is_value_valid && sym->name && sym->name[0]) {
                /* "Class::kMax": the value of a static const member */
                uint32_t h = dbg_hash_name(sym->name) % DBG_SYM_BUCKETS;
                dbg_idx_sym *item = (dbg_idx_sym *)xx_arena_alloc(&idx->arena, sizeof(dbg_idx_sym));
                if (item) {
                    memset(item, 0, sizeof(*item));
                    item->name = xx_arena_strdup(&idx->arena, sym->name);
                    if (!item->name) continue;
                    item->is_constant = true;
                    item->value = sym->value;
                    item->value_leaf = sym->value_leaf;
                    item->type_index = sym->type_index;
                    item->next = idx->sym_buckets[h];
                    idx->sym_buckets[h] = item;
                }
                continue;
            }
            if (sym->address != (uint64_t)-1 && sym->name && sym->name[0]) {
                if (sym->kind == XX_MS_PDB_S_GDATA32 || sym->kind == XX_MS_PDB_S_GTHREAD32) {
                    uint32_t h = dbg_hash_name(sym->name) % DBG_SYM_BUCKETS;
                    dbg_idx_sym *item = (dbg_idx_sym *)xx_arena_alloc(&idx->arena, sizeof(dbg_idx_sym));
                    if (!item) continue;
                    memset(item, 0, sizeof(*item));
                    item->name = xx_arena_strdup(&idx->arena, sym->name);
                    if (!item->name) continue;
                    item->is_proc = false;
                    item->rva = sym->address;
                    item->size = 0;
                    item->next = idx->sym_buckets[h];
                    idx->sym_buckets[h] = item;
                }
            }
        }
        xx_ms_pdb_symbol_list_free(&globals);
    }

    /* IPI stream for UDT source lines (LF_UDT_SRC_LINE / LF_UDT_MOD_SRC_LINE) */
    ipi_info = xx_ms_pdb_get_ipi_info(context->pdb);
    if (ipi_info.is_valid && ipi_info.number_of_types > 0) {
        uint32_t id;
        for (id = ipi_info.type_index_begin; id < ipi_info.type_index_end; id++) {
            xx_ms_pdb_id_record rec = {0};
            if (xx_ms_pdb_get_id_by_index(context->pdb, id, &rec) && rec.is_valid) {
                const char *f_name = NULL;
                if (rec.kind == XX_MS_PDB_LF_UDT_SRC_LINE) {
                    xx_ms_pdb_id_record src_rec = {0};
                    if (xx_ms_pdb_get_id_by_index(context->pdb, rec.source_index, &src_rec) && src_rec.is_valid) {
                        f_name = src_rec.name;
                    }
                } else if (rec.kind == XX_MS_PDB_LF_UDT_MOD_SRC_LINE) {
                    if (rec.name && rec.name[0]) {
                        f_name = rec.name;
                    } else if (names) {
                        f_name = xx_ms_pdb_names_get(names, rec.source_index);
                    }
                }

                if (f_name && f_name[0]) {
                    char src_buf[512];
                    uint32_t uh = rec.type_index % DBG_UDT_BUCKETS;
                    dbg_idx_udt *uitem = (dbg_idx_udt *)xx_arena_alloc(&idx->arena, sizeof(dbg_idx_udt));
                    if (!uitem) continue;
                    snprintf(src_buf, sizeof(src_buf), "%s:%u", f_name, rec.line);
                    uitem->type_index = rec.type_index;
                    uitem->source = xx_arena_strdup(&idx->arena, src_buf);
                    if (!uitem->source) continue;
                    uitem->next = idx->udt_buckets[uh];
                    idx->udt_buckets[uh] = uitem;
                }
            }
        }
    }

    if (map) xx_ms_pdb_addr_map_close(map);
    if (names) xx_ms_pdb_names_close(names);

    if (idx->arena.failed || xxsym_int_pdb_oom(context)) {
        context->failed = true;
        xxsym_int_pdb_error(context, "Out of memory");
        xxsym_pdb_symbol_index_free(idx);
        return NULL;
    }

    return idx;
}

void xxsym_pdb_symbol_index_free(xxsym_pdb_symbol_index *index)
{
    if (!index) return;
    xx_arena_free(&index->arena);
    xx_mem_free(index);
}

bool xxsym_pdb_symbol_index_proc(const xxsym_pdb_symbol_index *index, const char *full_name, uint64_t *rva, uint32_t *size)
{
    uint32_t h;
    const dbg_idx_sym *cur;

    if (!index || !full_name) return false;

    h = dbg_hash_name(full_name) % DBG_SYM_BUCKETS;
    cur = index->sym_buckets[h];

    while (cur) {
        if (cur->is_proc && strcmp(cur->name, full_name) == 0) {
            if (rva) *rva = cur->rva;
            if (size) *size = cur->size;
            return true;
        }
        cur = cur->next;
    }

    return false;
}

bool xxsym_pdb_symbol_index_proc_typed(const xxsym_pdb_symbol_index *index, const char *full_name, uint32_t type_index, uint64_t *rva, uint32_t *size)
{
    const dbg_idx_sym *cur;

    if (!index || !full_name) return false;

    cur = index->sym_buckets[dbg_hash_name(full_name) % DBG_SYM_BUCKETS];
    while (cur) {
        if (cur->is_proc && (cur->type_index == type_index) && strcmp(cur->name, full_name) == 0) {
            if (rva) *rva = cur->rva;
            if (size) *size = cur->size;
            return true;
        }
        cur = cur->next;
    }

    return false;
}

bool xxsym_pdb_symbol_index_data(const xxsym_pdb_symbol_index *index, const char *full_name, uint64_t *rva)
{
    uint32_t h;
    const dbg_idx_sym *cur;

    if (!index || !full_name) return false;

    h = dbg_hash_name(full_name) % DBG_SYM_BUCKETS;
    cur = index->sym_buckets[h];

    while (cur) {
        if (!cur->is_proc && !cur->is_constant && strcmp(cur->name, full_name) == 0) {
            if (rva) *rva = cur->rva;
            return true;
        }
        cur = cur->next;
    }

    return false;
}

bool xxsym_pdb_symbol_index_params(const xxsym_pdb_symbol_index *index, const char *full_name, uint32_t type_index, const char *const **names, size_t *count)
{
    const dbg_idx_sym *cur;

    if (!index || !full_name) return false;

    cur = index->sym_buckets[dbg_hash_name(full_name) % DBG_SYM_BUCKETS];
    while (cur) {
        if (cur->is_proc && (cur->type_index == type_index) && cur->param_count && strcmp(cur->name, full_name) == 0) {
            *names = cur->params;
            *count = cur->param_count;
            return true;
        }
        cur = cur->next;
    }

    return false;
}

bool xxsym_pdb_symbol_index_constant(const xxsym_pdb_symbol_index *index, const char *full_name, int64_t *value, uint16_t *leaf)
{
    const dbg_idx_sym *cur;

    if (!index || !full_name) return false;

    cur = index->sym_buckets[dbg_hash_name(full_name) % DBG_SYM_BUCKETS];
    while (cur) {
        if (cur->is_constant && strcmp(cur->name, full_name) == 0) {
            *value = cur->value;
            *leaf = cur->value_leaf;
            return true;
        }
        cur = cur->next;
    }

    return false;
}

const char *xxsym_pdb_symbol_index_udt_source(const xxsym_pdb_symbol_index *index, uint32_t type_index)
{
    uint32_t uh;
    const dbg_idx_udt *cur;

    if (!index) return NULL;

    uh = type_index % DBG_UDT_BUCKETS;
    cur = index->udt_buckets[uh];

    while (cur) {
        if (cur->type_index == type_index) {
            return cur->source;
        }
        cur = cur->next;
    }

    return NULL;
}

#include "xxsym_pdb_debug_parse.inc"
