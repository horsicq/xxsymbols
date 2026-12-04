/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "../../src/query/symtab/xxsym_native_private.h"
#include "xxfclib/formats/executable/dwarf/xx_dwarf.h"
#include <stdio.h>
#include <string.h>
static size_t observed_length;
static size_t reader_opens;
static bool fail_second_reader;
static bool root_probe;
static size_t remote_probes;
static size_t merge_adds;
static size_t fail_merge_add;
static xxsym_ctype_type *observed_add_type(xxsym_ctype_db *db, uint32_t id)
{
    ++merge_adds;
    if (fail_merge_add && merge_adds == fail_merge_add)
    {
        return NULL;
    }
    return xxsym_ctype_add_type(db, id);
}
static xxsym_status observed_input(const xxsym_backend_input *input, const xxsym_module_options *options, xxsym_s_native *state)
{
    if (input->path)
    {
        if (!strncmp(input->path, "\\\\", 2) || !strncmp(input->path, "//", 2))
        {
            remote_probes++;
            return XXSYM_E_IO;
        }
        size_t n = strlen(input->path);
        if (n > observed_length)
        {
            observed_length = n;
        }
        if (input->path[0] == '/' && !strcmp(input->path + 1, "missing.dwo"))
        {
            root_probe = true;
            return XXSYM_E_IO;
        }
    }
    return xxsym_s_input(input, options, state);
}
static xx_dwarf *observed_reader(xx_io_device *device, uint32_t slice, xx_pd_struct *pd, xx_dwarf_open_status *status)
{
    ++reader_opens;
    if (fail_second_reader && reader_opens == 2)
    {
        if (status) *status = XX_DWARF_OPEN_OUT_OF_MEMORY;
        return NULL;
    }
    return xx_dwarf_open_fat_slice_checked(device, slice, pd, status);
}
#define xxsym_s_input observed_input
#define xx_dwarf_open_fat_slice_checked observed_reader
#define xxsym_ctype_add_type observed_add_type
#include "../../src/query/dwarf/xxsym_dwarf_query.c"
#undef xxsym_s_input
#undef xx_dwarf_open_fat_slice_checked
#undef xxsym_ctype_add_type

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); return 1; } } while (0)
static const char *root;
static bool defect_cancel(void *user)
{
    return *(bool *)user;
}
static xxsym_status open_companion(const char *image, const char *debug, xxsym_module **module)
{
    char path[4096], companion[4096];
    xxsym_module_options options;
    (void)xxsym_module_default_options(&options);
    options.source_mask = XXSYM_SOURCE_BIT(XXSYM_SOURCE_DWARF);
    (void)snprintf(path, sizeof(path), "%s/%s", root, image);
    if (debug)
    {
        (void)snprintf(companion, sizeof(companion), "%s/%s", root, debug);
        options.debug_path = companion;
    }
    return xxsym_module_open_file(path, &options, module);
}
int main(int argc, char **argv)
{
    xxsym_module *module = NULL;
    xxsym_status status;
    if (argc != 3)
    {
        return 2;
    }
    root = argv[2];
    if (!strcmp(argv[1], "1.1"))
    {
        char path[6000], image[4096];
        xxsym_module_options options;
        memset(path, 'x', sizeof(path) - 1);
        path[sizeof(path) - 1] = 0;
        (void)xxsym_module_default_options(&options);
        options.source_mask = XXSYM_SOURCE_BIT(XXSYM_SOURCE_DWARF);
        options.debug_path = path;
        (void)snprintf(image, sizeof(image), "%s/plain.elf", root);
        CHECK(xxsym_module_open_file(image, &options, &module) == XXSYM_E_IO);
        CHECK(observed_length == strlen(path));
    }
    else if (!strcmp(argv[1], "1.2"))
    {
        CHECK(open_companion("linked.elf", "corrupt.debug", &module) == XXSYM_E_BAD_FORMAT);
        CHECK(open_companion("linked.elf", "bad-info.debug", &module) == XXSYM_E_BAD_FORMAT);
    }
    else if (!strcmp(argv[1], "1.3"))
    {
        /* Primary reader fails naturally (no DWARF). Inject failure in the
         * redundant reopen after a companion has already validated. */
        dw_state s = {0};
        xxsym_backend_input input = {0};
        xxsym_module_options options;
        char image[4096], debug[4096];
        FILE *file;
        uint8_t bytes[4096];
        size_t size;
        (void)xxsym_module_default_options(&options);
        (void)snprintf(image, sizeof(image), "%s/plain.elf", root);
        (void)snprintf(debug, sizeof(debug), "%s/valid.debug", root);
        file = fopen(image, "rb");
        CHECK(file != NULL);
        size = fread(bytes, 1, sizeof(bytes), file);
        fclose(file);
        options.debug_path = debug;
        input.path = image;
        xxsym_s_init(&s.s, XXSYM_SOURCE_DWARF, &options);
        s.s.input_size = size;
        fail_second_reader = true;
        status = dw_companion(&s, &input, &options, bytes);
        CHECK((reader_opens == 1 && status == XXSYM_OK) || status == XXSYM_E_OUT_OF_MEMORY);
        dw_destroy(&s.s);
        xx_arena_free(&s.s.arena);
        xx_arena_free(&s.s.inline_scratch);
    }
    else if (!strcmp(argv[1], "1.4"))
    {
        CHECK(open_companion("empty-compdir.elf", NULL, &module) == XXSYM_OK);
        CHECK(!root_probe);
        CHECK(xxsym_module_release(module) == XXSYM_OK);
    }
    else if (!strcmp(argv[1], "3.1-valid"))
    {
        const char *names[] = {"valid.debug", "zdebug.debug", "compressed.debug", "types.debug", "lines.debug"};
        size_t i;
        for (i = 0; i < sizeof(names) / sizeof(names[0]); i++)
        {
            CHECK(open_companion("plain.elf", names[i], &module) == XXSYM_OK);
            CHECK(xxsym_module_release(module) == XXSYM_OK);
        }
    }
    else if (!strcmp(argv[1], "3.1-lines"))
    {
        CHECK(open_companion("plain.elf", "empty-lines.debug", &module) == XXSYM_OK);
        CHECK(xxsym_module_release(module) == XXSYM_OK);
        CHECK(open_companion("plain.elf", "bad-lines.debug", &module) == XXSYM_E_BAD_FORMAT);
    }
    else if (!strcmp(argv[1], "M3"))
    {
        char path[4096];
        bool cancel = false;
        xxsym_module_options options;
        xxsym_symbol_info symbol;
        xxsym_inline_stack stack;
        const xxsym_inline_frame *saved;
        uint64_t pc;
        (void)xxsym_module_default_options(&options);
        options.max_records = 16;
        options.cancel = defect_cancel;
        options.user = &cancel;
        (void)snprintf(path, sizeof(path), "%s/valid.debug", root);
        CHECK(xxsym_module_open_file(path, &options, &module) == XXSYM_OK);
        cancel = true;
        CHECK(xxsym_module_resolve_address(module, 0x1010, NULL, &symbol) == XXSYM_OK);
        CHECK(xxsym_module_get_inline_stack(module, 0x1000, &stack) == XXSYM_OK);
        saved = stack.frames;
        for (pc = 0x1001; pc < 0x1200; pc++)
        {
            CHECK(xxsym_module_get_inline_stack(module, pc, &stack) == XXSYM_OK);
            CHECK(stack.frames == saved);
        }
        CHECK(!strcmp(saved[0].function_name, "function"));
        CHECK(xxsym_module_release(module) == XXSYM_OK);
    }
    else if (!strcmp(argv[1], "M6"))
    {
        xxsym_symbol_info first, second;
        xxsym_func_info a, b;
        const xxsym_ctype_type *type_a, *type_b;
        CHECK(open_companion("multi.elf", NULL, &module) == XXSYM_OK);
        CHECK(xxsym_module_resolve_name(module, "first", 0, &first) == XXSYM_OK);
        CHECK(xxsym_module_resolve_name(module, "second", 0, &second) == XXSYM_OK);
        CHECK(first.id != second.id);
        CHECK(xxsym_module_get_func_at(module, 0x1001, &a) == XXSYM_OK);
        CHECK(xxsym_module_get_func_at(module, 0x1101, &b) == XXSYM_OK);
        CHECK(a.variable_count == 1 && b.variable_count == 1);
        CHECK(a.return_type_id != b.return_type_id);
        CHECK(a.variables[0].id != b.variables[0].id);
        CHECK(xxsym_module_get_type(module, a.return_type_id, &type_a) == XXSYM_OK);
        CHECK(xxsym_module_get_type(module, b.return_type_id, &type_b) == XXSYM_OK);
        CHECK(type_a->size == 4 && type_b->size == 8);
        CHECK(xxsym_module_release(module) == XXSYM_OK);
        {
            char path[4096];
            xxsym_module_options options;
            xxsym_inline_stack stack;
            bool cancel = false;
            (void)xxsym_module_default_options(&options);
            options.source_mask = XXSYM_SOURCE_BIT(XXSYM_SOURCE_DWARF);
            options.cancel = defect_cancel;
            options.user = &cancel;
            (void)snprintf(path, sizeof(path), "%s/multi.elf", root);
            CHECK(xxsym_module_open_file(path, &options, &module) == XXSYM_OK);
            cancel = true;
            CHECK(xxsym_module_get_inline_stack(module, 0x1101, &stack) == XXSYM_OK);
            CHECK(!strcmp(stack.frames[stack.count - 1].function_name, "second"));
            CHECK(xxsym_module_release(module) == XXSYM_OK);
        }
    }
    else if (!strcmp(argv[1], "review-3.1"))
    {
        xxsym_backend_input input = {0};
        xxsym_module_options options;
        xxsym_backend backend = {0};
        const xxsym_ctype_db *db = NULL;
        const xxsym_ctype_type *saved;
        dw_state *state;
        char path[4096];
        size_t attempt;
        (void)xxsym_module_default_options(&options);
        (void)snprintf(path, sizeof(path), "%s/multi.elf", root);
        input.kind = XXSYM_INPUT_FILE;
        input.path = path;
        CHECK(xxsym_dwarf_query_open(&input, &options, &backend) == XXSYM_OK);
        state = backend.state;
        CHECK(state->parts && state->parts->next);
        for (attempt = 0; attempt < 2; attempt++)
        {
            /* Fail after the first CU's type has already been copied. */
            merge_adds = 0;
            fail_merge_add = 2;
            CHECK(xxsym_s_db(state, &db) == XXSYM_E_OUT_OF_MEMORY);
            printf("failed merge: types = %zu, max_id = %u\n", state->model.db.count, state->model.db.max_id);
            CHECK(merge_adds == 2 && state->s.types == NULL && db == NULL);
            CHECK(state->model.db.count == 0 && state->model.db.max_id == 0);
            CHECK(state->model.db.items == NULL && state->model.db.arena.failed == false);
        }
        fail_merge_add = 0;
        CHECK(xxsym_s_db(state, &db) == XXSYM_OK && db == &state->model.db);
        CHECK(db->count > 2);
        saved = xxsym_ctype_find(db, state->parts->type_base + 1);
        CHECK(saved != NULL && saved->size == 4);
        CHECK(xxsym_s_db(state, &db) == XXSYM_OK);
        CHECK(xxsym_ctype_find(db, state->parts->type_base + 1) == saved);
        CHECK(xxsym_ctype_find(db, state->parts->next->type_base + 1)->size == 8);
        backend.vtable->close(backend.state);
    }
    else if (!strcmp(argv[1], "review-5.1-valid"))
    {
        const char *names[] = {"valid.debug", "zdebug.debug", "compressed.debug", "types.debug", "lines.debug",
                               "empty-lines.debug", "valid-line.macho"};
        size_t i;
        for (i = 0; i < sizeof(names) / sizeof(names[0]); i++)
        {
            status = open_companion(names[i], NULL, &module);
            printf("valid primary %s status = %d\n", names[i], status);
            CHECK(status == XXSYM_OK);
            CHECK(xxsym_module_release(module) == XXSYM_OK);
        }
    }
    else if (!strncmp(argv[1], "review-5.1-", 11))
    {
        char name[128];
        (void)snprintf(name, sizeof(name), "%s.debug", argv[1]);
        status = open_companion(name, NULL, &module);
        printf("primary %s status = %d\n", name, status);
        CHECK(status == XXSYM_E_BAD_FORMAT && module == NULL);
        /* A valid explicit companion cannot conceal the corrupt primary. */
        CHECK(open_companion(name, "valid.debug", &module) == XXSYM_E_BAD_FORMAT && module == NULL);
    }
    else if (!strcmp(argv[1], "5.1"))
    {
        char path[4096], big[4096], bad[4096], good[4096];
        const char *search[3];
        xxsym_module_options options;
        const char *images[] = {"ordered.elf", "dwo-ordered.elf"};
        size_t i;
        CHECK(open_companion("dot.elf", NULL, &module) == XXSYM_OK);
        CHECK(xxsym_module_release(module) == XXSYM_OK);
        CHECK(open_companion("linked.elf", "other.debug", &module) == XXSYM_OK);
        CHECK(xxsym_module_release(module) == XXSYM_OK);
        CHECK(open_companion("unmatched.elf", "other.debug", &module) == XXSYM_E_NOT_FOUND);
        CHECK(open_companion("app.macho", NULL, &module) == XXSYM_OK);
        CHECK(xxsym_module_release(module) == XXSYM_OK);
        CHECK(open_companion("app.macho", "other.macho", &module) == XXSYM_OK);
        CHECK(xxsym_module_release(module) == XXSYM_OK);
        CHECK(open_companion("no-bundle.macho", "other.macho", &module) == XXSYM_E_NOT_FOUND);
        CHECK(open_companion("no-bundle.macho", "bad.macho", &module) == XXSYM_E_BAD_FORMAT);
        CHECK(open_companion("plain.elf", "other.macho", &module) == XXSYM_E_NOT_FOUND);
        CHECK(open_companion("dwo-compdir.elf", NULL, &module) == XXSYM_OK);
        CHECK(xxsym_module_release(module) == XXSYM_OK);
        (void)snprintf(big, sizeof(big), "%s/big", root);
        (void)snprintf(bad, sizeof(bad), "%s/bad", root);
        (void)snprintf(good, sizeof(good), "%s/good", root);
        (void)xxsym_module_default_options(&options);
        options.source_mask = XXSYM_SOURCE_BIT(XXSYM_SOURCE_DWARF);
        options.max_input_bytes = 4096;
        options.debug_search_paths = search;
        for (i = 0; i < 2; i++)
        {
            (void)snprintf(path, sizeof(path), "%s/%s", root, images[i]);
            search[0] = big;
            search[1] = bad;
            search[2] = good;
            options.debug_search_path_count = 2;
            CHECK(xxsym_module_open_file(path, &options, &module) == XXSYM_E_LIMIT);
            search[0] = bad;
            search[1] = big;
            CHECK(xxsym_module_open_file(path, &options, &module) == XXSYM_E_BAD_FORMAT);
            options.debug_search_path_count = 3;
            CHECK(xxsym_module_open_file(path, &options, &module) == XXSYM_OK);
            CHECK(xxsym_module_release(module) == XXSYM_OK);
        }
        options.debug_path = "\\\\review.invalid\\share\\debug";
        options.debug_search_path_count = 0;
        (void)snprintf(path, sizeof(path), "%s/linked.elf", root);
        CHECK(xxsym_module_open_file(path, &options, &module) == XXSYM_OK);
        CHECK(remote_probes == 0);
        CHECK(xxsym_module_release(module) == XXSYM_OK);
        options.debug_path = NULL;
        search[0] = "\\\\review.invalid\\share";
        search[1] = good;
        options.debug_search_path_count = 2;
        (void)snprintf(path, sizeof(path), "%s/unmatched.elf", root);
        CHECK(xxsym_module_open_file(path, &options, &module) == XXSYM_OK);
        CHECK(remote_probes == 0);
        CHECK(xxsym_module_release(module) == XXSYM_OK);
    }
    else
    {
        return 2;
    }
    printf("DWARF_DEFECT_%s_OK\n", argv[1]);
    return 0;
}
