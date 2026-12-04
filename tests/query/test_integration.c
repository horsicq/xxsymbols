/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "xxsymbols/xxsym_adapters.h"
#include "xxfclib/io/xx_io.h"
#include <stdio.h>
#ifdef _WIN32
#include <direct.h>
#include <wchar.h>
/* Count companion opens of the unwind provider compiled into this test, so a
 * remote path is detected even if the local-path policy regresses. */
static size_t remote_opens;
static xx_io_device *integration_open_w(const wchar_t *path, const char *mode);
#define xx_io_file_open_w integration_open_w
#endif
/* Exercise private CFI source selection as well as the public dispatcher. */
#include "../../src/unwind/xxsym_unwind_query.c"
#ifdef _WIN32
#undef xx_io_file_open_w

static xx_io_device *integration_open_w(const wchar_t *path, const char *mode)
{
    bool remote = (path[0] == L'\\' || path[0] == L'/') && (path[1] == L'\\' || path[1] == L'/');
    if (remote)
    {
        remote_opens++;
        return NULL;
    }
    return xx_io_file_open_w(path, mode);
}
#endif

#define CHECK(x)                                                                                                       \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(x))                                                                                                      \
        {                                                                                                              \
            fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x);                                                    \
            return 1;                                                                                                  \
        }                                                                                                              \
    } while (0)

typedef struct fixture
{
    xxsym_symbol_info symbol;
    xxsym_range ranges[2];
    size_t count;
    xxsym_status status;
    xxsym_status inline_status;
    xxsym_inline_frame frames[2];
} fixture;

static void fixture_close(void *state)
{
    (void)state;
}

static xxsym_status fixture_address(void *state, uint64_t pc, const xxsym_query_filter *filter, xxsym_symbol_info *out)
{
    fixture *f = state;
    (void)filter;
    (void)pc;
    *out = f->symbol;
    return f->status;
}

static xxsym_status fixture_name(void *state, const char *name, uint32_t flags, xxsym_symbol_info *out)
{
    (void)name;
    (void)flags;
    return fixture_address(state, 0, NULL, out);
}

static xxsym_status fixture_function(void *state, xxsym_symbol_id id, xxsym_func_info *out)
{
    fixture *f = state;
    (void)id;
    memset(out, 0, sizeof(*out));
    out->symbol = f->symbol;
    out->ranges = f->ranges;
    out->range_count = f->count;
    return XXSYM_OK;
}

static xxsym_status fixture_unwind(void *state, uint64_t pc, xxsym_unwind_info *out)
{
    (void)pc;
    memset(out, 0, sizeof(*out));
    return ((fixture *)state)->status;
}

static xxsym_status fixture_inlines(void *state, uint64_t pc, xxsym_inline_stack *out)
{
    fixture *f = state;
    (void)pc;
    out->frames = f->frames;
    out->count = 2;
    return f->inline_status;
}

static bool file_exists(const char *path)
{
    FILE *file = fopen(path, "rb");
    if (!file)
    {
        return false;
    }
    fclose(file);
    return true;
}

/* The generator writes frame.ready only after the x86 PE and PDB both linked. */
static bool frame_ready(const char *exe)
{
    char path[4096];
    const char *slash = strrchr(exe, '/');
    const char *backslash = strrchr(exe, '\\');
    size_t prefix;
    if (backslash && (!slash || backslash > slash))
    {
        slash = backslash;
    }
    prefix = slash ? (size_t)(slash - exe + 1) : 0;
    if (prefix > 4000)
    {
        return false;
    }
    (void)snprintf(path, sizeof(path), "%.*sframe.ready", (int)prefix, exe);
    return file_exists(path) && file_exists(exe);
}

static int attach(xxsym_module *module, fixture *state, xxsym_source source)
{
    xxsym_backend_vtable table = {0};
    xxsym_backend backend = {0};
    table.struct_size = sizeof(table);
    table.abi_version = XXSYM_QUERY_ABI_VERSION;
    table.source = source;
    table.close = fixture_close;
    table.resolve_address = fixture_address;
    table.resolve_name = fixture_name;
    table.func_by_id = fixture_function;
    table.inline_stack = fixture_inlines;
    table.unwind_info = fixture_unwind;
    backend.state = state;
    backend.vtable = &table;
    CHECK(xxsym_query_attach_backend(module, &backend) == XXSYM_OK);
    return 0;
}

static int create(xxsym_module **module)
{
    xxsym_module_info info = {0};
    info.struct_size = sizeof(info);
    info.machine = XXSYM_MACHINE_X64;
    info.address_size = 8;
    info.image_size = 0x3000;
    info.name = "sample";
    CHECK(xxsym_module_create(&info, module) == XXSYM_OK);
    return 0;
}

static void symbol_init(fixture *f, xxsym_source source, uint64_t size)
{
    memset(f, 0, sizeof(*f));
    f->symbol.kind = XXSYM_SYM_FUNCTION;
    f->symbol.id = XXSYM_MAKE_ID(source, 1);
    f->symbol.rva = 0x1000;
    f->symbol.size = size;
    f->symbol.name = "physical";
    f->symbol.raw_name = "physical";
    f->symbol.alias_count = 1;
    f->ranges[0].start_rva = 0x1000;
    f->ranges[0].end_rva = 0x1000 + size;
    f->count = 1;
}

static int test_ranges(void)
{
    fixture pdb;
    fixture symtab;
    xxsym_module *module;
    xxsym_symbol_info result;
    symbol_init(&pdb, XXSYM_SOURCE_PDB, 0x1100);
    pdb.ranges[0].end_rva = 0x1010;
    pdb.ranges[1].start_rva = 0x2000;
    pdb.ranges[1].end_rva = 0x2100;
    pdb.count = 2;
    symbol_init(&symtab, XXSYM_SOURCE_SYMTAB, 0x80);
    CHECK(create(&module) == 0);
    CHECK(attach(module, &pdb, XXSYM_SOURCE_PDB) == 0);
    CHECK(attach(module, &symtab, XXSYM_SOURCE_SYMTAB) == 0);
    CHECK(xxsym_module_resolve_address(module, 0x1005, NULL, &result) == XXSYM_OK);
    CHECK(result.source == XXSYM_SOURCE_PDB && result.size == 0x1100);
    /* A bounding interval must never turn a gap into a containing range. */
    CHECK(xxsym_module_resolve_address(module, 0x1020, NULL, &result) == XXSYM_OK);
    CHECK(result.source == XXSYM_SOURCE_SYMTAB);
    CHECK(xxsym_module_release(module) == XXSYM_OK);
    return 0;
}

static int test_names(void)
{
    fixture dwarf;
    fixture symtab;
    xxsym_module *module;
    xxsym_symbol_info result;
    xxsym_adapter *adapter;
    uint64_t address = 123;
    symbol_init(&dwarf, XXSYM_SOURCE_DWARF, 0x10);
    symbol_init(&symtab, XXSYM_SOURCE_SYMTAB, 0x10);
    CHECK(create(&module) == 0);
    CHECK(attach(module, &dwarf, XXSYM_SOURCE_DWARF) == 0);
    CHECK(attach(module, &symtab, XXSYM_SOURCE_SYMTAB) == 0);
    CHECK(xxsym_module_resolve_name(module, "helper", 0, &result) == XXSYM_OK);
    symtab.status = XXSYM_E_AMBIGUOUS;
    CHECK(xxsym_module_resolve_name(module, "helper", 0, &result) == XXSYM_E_AMBIGUOUS);
    CHECK(result.source == XXSYM_SOURCE_DWARF);
    symtab.status = XXSYM_OK;
    symtab.symbol.rva = 0x2000;
    CHECK(xxsym_module_resolve_name(module, "helper", 0, &result) == XXSYM_E_AMBIGUOUS);
    CHECK(result.source == XXSYM_SOURCE_DWARF);
    CHECK(xxsym_adapter_create(8, 1024, &adapter) == XXSYM_OK);
    CHECK(xxsym_adapter_map(adapter, module, 0x5000, 0x3000, "sample", NULL) == XXSYM_OK);
    CHECK(xxsym_adapter_script_resolve(adapter, "sample", "helper", &address) == -10);
    CHECK(address == 123);
    symtab.symbol.kind = XXSYM_SYM_PUBLIC;
    CHECK(xxsym_module_resolve_name(module, "helper", 0, &result) == XXSYM_OK);
    CHECK(xxsym_adapter_destroy(adapter) == XXSYM_OK);
    CHECK(xxsym_module_release(module) == XXSYM_OK);
    return 0;
}

static int test_status(void)
{
    fixture first = {0};
    fixture second = {0};
    xxsym_module *module;
    xxsym_unwind_info result;
    CHECK(create(&module) == 0);
    CHECK(attach(module, &first, XXSYM_SOURCE_PDB) == 0);
    CHECK(attach(module, &second, XXSYM_SOURCE_UNWIND) == 0);
    first.status = XXSYM_E_NOT_IMPLEMENTED;
    second.status = XXSYM_E_UNSUPPORTED;
    CHECK(xxsym_module_get_unwind_info(module, 0x1000, &result) == XXSYM_E_UNSUPPORTED);
    first.status = XXSYM_E_NOT_FOUND;
    CHECK(xxsym_module_get_unwind_info(module, 0x1000, &result) == XXSYM_E_UNSUPPORTED);
    first.status = XXSYM_E_UNSUPPORTED;
    second.status = XXSYM_E_NOT_FOUND;
    CHECK(xxsym_module_get_unwind_info(module, 0x1000, &result) == XXSYM_E_UNSUPPORTED);
    second.status = XXSYM_OK;
    CHECK(xxsym_module_get_unwind_info(module, 0x1000, &result) == XXSYM_OK);
    CHECK(xxsym_module_release(module) == XXSYM_OK);
    return 0;
}

static size_t cfi_bytes(uint8_t *bytes, bool eh, uint64_t begin, uint64_t length, uint8_t cfa)
{
    /* DWARF v1 CIE, absolute addresses, CFA=RSP+offset, RA=[CFA-8]. */
    memset(bytes, 0, 64);
    xu_put(bytes, 4, false, 14);
    xu_put(bytes + 4, 4, false, eh ? 0 : UINT32_MAX);
    bytes[8] = 1;
    bytes[10] = 1;
    bytes[11] = 0x78;
    bytes[12] = 16;
    bytes[13] = 0x0c;
    bytes[14] = 7;
    bytes[15] = cfa;
    bytes[16] = 0x90;
    bytes[17] = 1;
    xu_put(bytes + 18, 4, false, 20);
    xu_put(bytes + 22, 4, false, eh ? 22 : 0);
    xu_put(bytes + 26, 8, false, begin);
    xu_put(bytes + 34, 8, false, length);
    return 42;
}

static int test_history(void)
{
    xu_provider *provider = calloc(1, sizeof(*provider));
    uint8_t debug[64];
    uint8_t eh[64];
    xx_qcfi_section section = {0};
    xxsym_unwind_info warm;
    xxsym_unwind_info cold;
    xxsym_unwind_info prior;
    xxsym_unwind_info repeated;
    CHECK(provider != NULL);
    provider->max_records = 64;
    provider->max_operations = 10000;
    provider->meta.machine = XXSYM_MACHINE_X64;
    provider->meta.address_size = 8;
    section.address_size = 8;
    section.bytes = debug;
    section.size = cfi_bytes(debug, false, 0x1080, 0x20, 32);
    CHECK(xx_qcfi_open(&section, 64, &provider->cfi[0]) == XX_QCFI_OK);
    section.bytes = eh;
    section.eh_frame = true;
    section.size = cfi_bytes(eh, true, 0x1000, 0x100, 8);
    CHECK(xx_qcfi_open(&section, 64, &provider->cfi[1]) == XX_QCFI_OK);
    CHECK(xu_info(provider, 0x1088, &cold) == XXSYM_OK && !cold.eh_frame && cold.cfa_offset == 32);
    CHECK(xu_info(provider, 0x1040, &prior) == XXSYM_OK && prior.eh_frame);
    CHECK(xu_info(provider, 0x1088, &warm) == XXSYM_OK);
    CHECK(!warm.eh_frame && warm.cfa_offset == cold.cfa_offset);
    CHECK(xu_info(provider, 0x1040, &repeated) == XXSYM_OK && repeated.provider_data == prior.provider_data);
    CHECK(cold.cfa_offset == 32 && cold.fde[0] == 20 && prior.cfa_offset == 8);
    xu_close(provider);
    return 0;
}

static int test_inline(void)
{
    fixture f;
    xxsym_module *module;
    xxsym_adapter *adapter;
    const char *name;
    symbol_init(&f, XXSYM_SOURCE_PDB, 0x100);
    f.frames[0].function_name = "inline_leaf";
    f.frames[0].inlined = true;
    f.frames[1].function_name = "physical";
    CHECK(create(&module) == 0);
    CHECK(attach(module, &f, XXSYM_SOURCE_PDB) == 0);
    CHECK(xxsym_adapter_create(8, 1024, &adapter) == XXSYM_OK);
    CHECK(xxsym_adapter_map(adapter, module, 0x5000, 0x3000, "mapped", NULL) == XXSYM_OK);
    CHECK(xxsym_adapter_name(adapter, 0x6005, true, &name) == XXSYM_OK);
    CHECK(!strcmp(name, "mapped!inline_leaf"));
    f.inline_status = XXSYM_E_UNSUPPORTED;
    CHECK(xxsym_adapter_name(adapter, 0x6005, true, &name) == XXSYM_OK);
    CHECK(!strcmp(name, "mapped!physical+0x5"));
    f.inline_status = XXSYM_E_BAD_FORMAT;
    CHECK(xxsym_adapter_name(adapter, 0x6005, true, &name) == XXSYM_E_BAD_FORMAT && name == NULL);
    CHECK(xxsym_adapter_overlay_name(adapter, 0x6005, true, "modeled", &name) == XXSYM_OK);
    CHECK(!strcmp(name, "modeled"));
    CHECK(xxsym_adapter_destroy(adapter) == XXSYM_OK);
    CHECK(xxsym_module_release(module) == XXSYM_OK);
    return 0;
}

static int test_companion(const char *path)
{
    xxsym_module *module;
    xxsym_module_options options;
    xxsym_unwind_info result;
    xxsym_backend_input input = {0};
    xxsym_backend pdb = {0};
    xu_provider *provider;
    char pdb_path[4096];
    uint64_t pc;
    CHECK(path != NULL && strlen(path) < sizeof(pdb_path));
    if (!frame_ready(path))
    {
        puts("Optional x86 compiler fixture unavailable.");
        return 77;
    }
    strcpy(pdb_path, path);
    strcpy(strrchr(pdb_path, '.'), ".pdb");
    CHECK(xxsym_module_default_options(&options) == XXSYM_OK);
    input.kind = XXSYM_INPUT_FILE;
    input.path = pdb_path;
    CHECK(xxsym_unwind_query_open(&input, &options, &pdb) == XXSYM_OK);
    provider = pdb.state;
    CHECK(provider->frames.frame_count || provider->frames.fpo_count);
    pc = provider->frames.frame_count ? provider->frames.frames[0].rva_start : provider->frames.fpo[0].rva_start;
    CHECK(pdb.vtable->unwind_info(pdb.state, pc, &result) == XXSYM_OK);
    pdb.vtable->close(pdb.state);
    options.source_mask = XXSYM_SOURCE_BIT(XXSYM_SOURCE_UNWIND);
    CHECK(xxsym_module_open_file(path, &options, &module) == XXSYM_OK);
    CHECK(xxsym_module_get_unwind_info(module, pc, &result) == XXSYM_OK);
    CHECK(result.kind == XXSYM_UNWIND_PDB_FPO || result.kind == XXSYM_UNWIND_PDB_FRAMEDATA);
    CHECK(xxsym_module_release(module) == XXSYM_OK);
    return 0;
}

#ifdef _WIN32
typedef struct companion_files
{
    char directory[4096];
    char exe[4096];
    char pdb[4096];
    char corrupt[4096];
    char search[4096];
    char mismatch[4096];
    bool has_mismatch;
    size_t limit;
    uint64_t pc;
} companion_files;

static uint8_t *read_file(const char *path, size_t *size)
{
    FILE *file = fopen(path, "rb");
    uint8_t *bytes;
    long length;
    if (!file)
    {
        return NULL;
    }
    if (fseek(file, 0, SEEK_END) != 0)
    {
        fclose(file);
        return NULL;
    }
    length = ftell(file);
    if (length < 0 || fseek(file, 0, SEEK_SET) != 0)
    {
        fclose(file);
        return NULL;
    }
    bytes = malloc((size_t)length + 1);
    if (bytes && fread(bytes, 1, (size_t)length, file) != (size_t)length)
    {
        free(bytes);
        bytes = NULL;
    }
    fclose(file);
    *size = (size_t)length;
    return bytes;
}

static bool write_file(const char *path, const uint8_t *bytes, size_t size)
{
    FILE *file = fopen(path, "wb");
    bool ok;
    if (!file)
    {
        return false;
    }
    ok = fwrite(bytes, 1, size, file) == size;
    if (fclose(file) != 0)
    {
        ok = false;
    }
    return ok;
}

static bool copy_file(const char *from, const char *to)
{
    size_t size = 0;
    uint8_t *bytes = read_file(from, &size);
    bool ok;
    if (!bytes)
    {
        return false;
    }
    ok = write_file(to, bytes, size);
    free(bytes);
    return ok;
}

/* Write a copy of the x86 fixture whose CodeView record names frame-x87.pdb,
 * so the original build-tree PDB path never resolves. age_delta changes the
 * recorded age; unc turns the absolute CodeView path into a UNC path. */
static int patch_exe(const char *source, const char *target, uint32_t age_delta, bool unc)
{
    size_t size = 0;
    uint8_t *bytes = read_file(source, &size);
    size_t i;
    size_t record = SIZE_MAX;
    CHECK(bytes != NULL);
    for (i = 0; i + 24 < size; ++i)
    {
        if (!memcmp(bytes + i, "RSDS", 4))
        {
            record = i;
            break;
        }
    }
    CHECK(record != SIZE_MAX);
    xu_put(bytes + record + 20, 4, false, xu_uint(bytes + record + 20, 4, false) + age_delta);
    for (i = record + 24; i + 13 <= size && bytes[i]; ++i)
    {
        if (!memcmp(bytes + i, "frame-x86.pdb", 13))
        {
            bytes[i + 8] = '7';
            break;
        }
    }
    CHECK(i + 13 <= size && bytes[i]);
    if (unc)
    {
        CHECK(bytes[record + 25] == ':');
        bytes[record + 24] = '\\';
        bytes[record + 25] = '\\';
    }
    CHECK(write_file(target, bytes, size));
    free(bytes);
    return 0;
}

static int companion_setup(const char *path, const char *folder, companion_files *files)
{
    char fixture_dir[4096];
    char source_pdb[4096];
    char name[4096];
    size_t exe_size = 0;
    size_t pdb_size = 0;
    uint8_t *bytes;
    xxsym_module_options options;
    xxsym_backend_input input = {0};
    xxsym_backend backend = {0};
    xu_provider *provider;
    memset(files, 0, sizeof(*files));
    CHECK(strlen(path) < 3000);
    strcpy(fixture_dir, path);
    *(char *)xu_basename(fixture_dir) = 0;
    (void)snprintf(source_pdb, sizeof(source_pdb), "%sframe-x86.pdb", fixture_dir);
    (void)snprintf(files->corrupt, sizeof(files->corrupt), "%scorrupt.pdb", fixture_dir);
    (void)snprintf(files->directory, sizeof(files->directory), "%s%s", fixture_dir, folder);
    (void)snprintf(files->search, sizeof(files->search), "%s/search", files->directory);
    (void)snprintf(files->mismatch, sizeof(files->mismatch), "%s/mismatch", files->directory);
    (void)_mkdir(files->directory);
    (void)_mkdir(files->search);
    (void)_mkdir(files->mismatch);
    (void)snprintf(files->exe, sizeof(files->exe), "%s/app.exe", files->directory);
    (void)snprintf(files->pdb, sizeof(files->pdb), "%s/frame-x87.pdb", files->search);
    CHECK(patch_exe(path, files->exe, 0, false) == 0);
    CHECK(copy_file(source_pdb, files->pdb));
    /* A real PDB of another image (different GUID) under the expected name. */
    (void)snprintf(name, sizeof(name), "%s/frame-x87.pdb", files->mismatch);
    (void)remove(name);
    bytes = read_file(files->exe, &exe_size);
    CHECK(bytes != NULL);
    free(bytes);
    bytes = read_file(files->pdb, &pdb_size);
    CHECK(bytes != NULL);
    free(bytes);
    files->limit = exe_size > pdb_size ? exe_size : pdb_size;
    {
        char other[4096];
        size_t other_size = 0;
        (void)snprintf(other, sizeof(other), "%sfixture.pdb", fixture_dir);
        bytes = read_file(other, &other_size);
        if (bytes)
        {
            files->has_mismatch = write_file(name, bytes, other_size);
            free(bytes);
            /* Keep the input limit from hiding the identity check. */
            if (other_size > files->limit)
            {
                files->limit = other_size;
            }
        }
    }
    (void)snprintf(name, sizeof(name), "%s/frame-x87.pdb", files->directory);
    (void)remove(name);
    CHECK(xxsym_module_default_options(&options) == XXSYM_OK);
    input.kind = XXSYM_INPUT_FILE;
    input.path = files->pdb;
    CHECK(xxsym_unwind_query_open(&input, &options, &backend) == XXSYM_OK);
    provider = backend.state;
    CHECK(provider->frames.frame_count || provider->frames.fpo_count);
    if (provider->frames.frame_count)
    {
        files->pc = provider->frames.frames[0].rva_start;
    }
    else
    {
        files->pc = provider->frames.fpo[0].rva_start;
    }
    backend.vtable->close(backend.state);
    return 0;
}

/* Open through the public dispatcher with only one provider. For the unwind
 * provider report whether the companion PDB supplied frame data at the fixture
 * function; for the PDB provider report whether it attached to the module. */
static xxsym_status companion_open_source(xxsym_source source, const char *exe, const companion_files *files,
                                          const char *debug_path, const char *const *search, size_t count,
                                          bool *attached)
{
    xxsym_module_options options;
    xxsym_module *module = NULL;
    xxsym_module_info module_info = {0};
    xxsym_unwind_info info;
    xxsym_status status;
    *attached = false;
    (void)xxsym_module_default_options(&options);
    options.source_mask = XXSYM_SOURCE_BIT(source);
    options.max_input_bytes = files->limit;
    options.debug_path = debug_path;
    options.debug_search_paths = search;
    options.debug_search_path_count = count;
    status = xxsym_module_open_file(exe, &options, &module);
    if (status != XXSYM_OK)
    {
        return status;
    }
    if (source == XXSYM_SOURCE_UNWIND)
    {
        if (xxsym_module_get_unwind_info(module, files->pc, &info) == XXSYM_OK)
        {
            *attached = info.kind == XXSYM_UNWIND_PDB_FPO || info.kind == XXSYM_UNWIND_PDB_FRAMEDATA;
        }
    }
    else
    {
        module_info.struct_size = sizeof(module_info);
        if (xxsym_module_get_info(module, &module_info) == XXSYM_OK)
        {
            *attached = (module_info.source_mask & XXSYM_SOURCE_BIT(source)) != 0;
        }
    }
    (void)xxsym_module_release(module);
    return XXSYM_OK;
}

static xxsym_status companion_open(const char *exe, const companion_files *files, const char *debug_path,
                                   const char *const *search, size_t count, bool *pdb_frames)
{
    return companion_open_source(XXSYM_SOURCE_UNWIND, exe, files, debug_path, search, count, pdb_frames);
}

/* "Explicit fails, implicit continues" for one provider. */
static int companion_rule(xxsym_source source, const companion_files *files, const char *const *search)
{
    char adjacent[4096];
    char big[4096];
    char missing[4096];
    uint8_t *bytes;
    bool attached;
    /* Explicit: a corrupt debug path fails the open, also when a later
     * candidate is valid. */
    CHECK(companion_open_source(source, files->exe, files, files->corrupt, search, 1, &attached) == XXSYM_E_BAD_FORMAT);
    CHECK(companion_open_source(source, files->exe, files, files->corrupt, NULL, 0, &attached) == XXSYM_E_BAD_FORMAT);
    /* Explicit: so does an oversized or an absent one. */
    (void)snprintf(big, sizeof(big), "%s/big.pdb", files->directory);
    bytes = calloc(1, files->limit + 1);
    CHECK(bytes != NULL);
    memcpy(bytes, "Microsoft C/C++ MSF 7.00\r\n\x1a" "DS", 30);
    CHECK(write_file(big, bytes, files->limit + 1));
    CHECK(companion_open_source(source, files->exe, files, big, search, 1, &attached) == XXSYM_E_LIMIT);
    CHECK(companion_open_source(source, files->exe, files, big, NULL, 0, &attached) == XXSYM_E_LIMIT);
    (void)snprintf(missing, sizeof(missing), "%s/absent.pdb", files->directory);
    (void)remove(missing);
    CHECK(companion_open_source(source, files->exe, files, missing, search, 1, &attached) == XXSYM_E_IO);
    /* Explicit: a valid matching PDB is used. */
    CHECK(companion_open_source(source, files->exe, files, files->pdb, NULL, 0, &attached) == XXSYM_OK);
    CHECK(attached);
    /* Explicit: a file that is not a PDB does not apply to this image; it
     * is no error and the implicit candidates are still searched. */
    CHECK(companion_open_source(source, files->exe, files, files->exe, search, 1, &attached) == XXSYM_OK);
    CHECK(attached);
    /* Implicit: a corrupt PDB beside the executable does not hide the valid
     * one in the search directory... */
    (void)snprintf(adjacent, sizeof(adjacent), "%s/frame-x87.pdb", files->directory);
    CHECK(copy_file(files->corrupt, adjacent));
    CHECK(companion_open_source(source, files->exe, files, NULL, search, 1, &attached) == XXSYM_OK);
    CHECK(attached);
    /* ...and its error is reported when no candidate matches. */
    CHECK(companion_open_source(source, files->exe, files, NULL, NULL, 0, &attached) == XXSYM_E_BAD_FORMAT);
    /* Implicit: the same for an oversized candidate. */
    CHECK(write_file(adjacent, bytes, files->limit + 1));
    free(bytes);
    CHECK(companion_open_source(source, files->exe, files, NULL, search, 1, &attached) == XXSYM_OK);
    CHECK(attached);
    CHECK(companion_open_source(source, files->exe, files, NULL, NULL, 0, &attached) == XXSYM_E_LIMIT);
    CHECK(remove(adjacent) == 0);
    return 0;
}

static int test_companion_search(const char *path)
{
    companion_files files;
    const char *search[2];
    const char *with_null[2];
    bool frames;
    if (!path || !frame_ready(path))
    {
        puts("Optional x86 compiler fixture unavailable.");
        return 77;
    }
    CHECK(companion_setup(path, "companion-search", &files) == 0);
    search[0] = files.search;
    with_null[0] = NULL;
    with_null[1] = files.search;
    /* Baseline: only the configured search directory holds the PDB. */
    CHECK(companion_open(files.exe, &files, NULL, search, 1, &frames) == XXSYM_OK);
    CHECK(frames);
    CHECK(companion_open(files.exe, &files, NULL, NULL, 0, &frames) == XXSYM_OK);
    CHECK(!frames);
    /* The PDB provider alone: found in the search directory, absent without. */
    CHECK(companion_open_source(XXSYM_SOURCE_PDB, files.exe, &files, NULL, search, 1, &frames) == XXSYM_OK);
    CHECK(frames);
    CHECK(companion_open_source(XXSYM_SOURCE_PDB, files.exe, &files, NULL, NULL, 0, &frames) == XXSYM_E_NOT_FOUND);
    /* The search rule is the same in the unwind and the PDB provider. */
    CHECK(companion_rule(XXSYM_SOURCE_UNWIND, &files, search) == 0);
    CHECK(companion_rule(XXSYM_SOURCE_PDB, &files, search) == 0);
    /* A NULL search-path entry is an invalid option, never a "(null)" path. */
    CHECK(companion_open(files.exe, &files, NULL, with_null, 2, &frames) == XXSYM_E_INVALID_ARGUMENT);
    return 0;
}

static int test_companion_policy(const char *path)
{
    companion_files files;
    const char *search[2];
    char exe[4096];
    bool frames;
    if (!path || !frame_ready(path))
    {
        puts("Optional x86 compiler fixture unavailable.");
        return 77;
    }
    CHECK(companion_setup(path, "companion-policy", &files) == 0);
    /* A remote search directory is never opened; the local one still is. */
    search[0] = "\\\\review.invalid\\share";
    search[1] = files.search;
    remote_opens = 0;
    CHECK(companion_open(files.exe, &files, NULL, search, 2, &frames) == XXSYM_OK);
    CHECK(frames);
    CHECK(remote_opens == 0);
    /* A UNC CodeView path is not opened either. */
    (void)snprintf(exe, sizeof(exe), "%s/unc.exe", files.directory);
    CHECK(patch_exe(path, exe, 0, true) == 0);
    remote_opens = 0;
    CHECK(companion_open(exe, &files, NULL, NULL, 0, &frames) == XXSYM_OK);
    CHECK(!frames);
    CHECK(remote_opens == 0);
    /* A PDB whose age or GUID differs from the CodeView record is skipped. */
    (void)snprintf(exe, sizeof(exe), "%s/age.exe", files.directory);
    CHECK(patch_exe(path, exe, 1, false) == 0);
    search[0] = files.search;
    CHECK(companion_open(exe, &files, NULL, search, 1, &frames) == XXSYM_OK);
    CHECK(!frames);
    if (files.has_mismatch)
    {
        search[0] = files.mismatch;
        CHECK(companion_open(files.exe, &files, NULL, search, 1, &frames) == XXSYM_OK);
        CHECK(!frames);
    }
    return 0;
}
#endif

/* Dispatcher ranking and status merging with the real providers on the
 * compiler-built lane S fixture (x64 PE + PDB, /OPT:ICF folds folded_a/b).
 * The default options attach the PDB, symbol-table and unwind providers; the
 * PE has no symbol table, so the symbol-table provider reports NOT_FOUND and
 * the PDB provider has no unwind slot (NOT_IMPLEMENTED). */
static int test_real_dispatch(const char *directory)
{
    char path[4096];
    xxsym_module_options options;
    xxsym_module *module;
    xxsym_module_info info = {0};
    xxsym_symbol_info function;
    xxsym_symbol_info symbol;
    xxsym_symbol_info folded_a;
    xxsym_symbol_info folded_b;
    xxsym_unwind_info unwind;
    uint32_t expected = XXSYM_SOURCE_BIT(XXSYM_SOURCE_PDB) | XXSYM_SOURCE_BIT(XXSYM_SOURCE_SYMTAB) |
                        XXSYM_SOURCE_BIT(XXSYM_SOURCE_UNWIND);
    if (!directory)
    {
        return 2;
    }
    (void)snprintf(path, sizeof(path), "%s/compiled.ready", directory);
    if (!file_exists(path))
    {
        puts("Optional compiled fixture unavailable.");
        return 77;
    }
    (void)snprintf(path, sizeof(path), "%s/fixture.exe", directory);
    CHECK(xxsym_module_default_options(&options) == XXSYM_OK);
    options.enable_demangle = false;
    CHECK(xxsym_module_open_file(path, &options, &module) == XXSYM_OK);
    info.struct_size = sizeof(info);
    CHECK(xxsym_module_get_info(module, &info) == XXSYM_OK);
    CHECK(info.source_mask == expected);
    CHECK(xxsym_module_resolve_name(module, "lane_function", 0, &function) == XXSYM_OK);
    CHECK(function.source == XXSYM_SOURCE_PDB && function.kind == XXSYM_SYM_FUNCTION);
    CHECK(function.size > 1);
    CHECK(xxsym_module_resolve_address(module, function.rva + 1, NULL, &symbol) == XXSYM_OK);
    CHECK(symbol.source == XXSYM_SOURCE_PDB && symbol.rva == function.rva && symbol.displacement == 1);
    CHECK(!strcmp(symbol.name, "lane_function"));
    /* ICF-folded functions: each name lookup is exact... */
    CHECK(xxsym_module_resolve_name(module, "folded_a", 0, &folded_a) == XXSYM_OK);
    CHECK(xxsym_module_resolve_name(module, "folded_b", 0, &folded_b) == XXSYM_OK);
    CHECK(folded_a.rva == folded_b.rva && folded_a.source == XXSYM_SOURCE_PDB);
    /* ...while the folded address is AMBIGUOUS in the PDB provider. Merged
     * with NOT_FOUND and NOT_IMPLEMENTED from the others it stays AMBIGUOUS,
     * and the documented best candidate is still returned. */
    memset(&symbol, 0, sizeof(symbol));
    CHECK(xxsym_module_resolve_address(module, folded_a.rva, NULL, &symbol) == XXSYM_E_AMBIGUOUS);
    CHECK(symbol.source == XXSYM_SOURCE_PDB && symbol.rva == folded_a.rva && symbol.alias_count == 2);
    CHECK(!strcmp(symbol.name, "folded_a") || !strcmp(symbol.name, "folded_b"));
    /* NOT_FOUND outranks NOT_IMPLEMENTED in the merged status. */
    CHECK(xxsym_module_resolve_name(module, "integration_missing_name", 0, &symbol) == XXSYM_E_NOT_FOUND);
    CHECK(xxsym_module_resolve_address(module, 0, NULL, &symbol) == XXSYM_E_NOT_FOUND);
    CHECK(xxsym_module_get_unwind_info(module, function.rva, &unwind) == XXSYM_OK);
    CHECK(unwind.kind == XXSYM_UNWIND_PE_X64);
    CHECK(xxsym_module_get_unwind_info(module, 0, &unwind) == XXSYM_E_NOT_FOUND);
    CHECK(xxsym_module_release(module) == XXSYM_OK);
    return 0;
}

static xxsym_status open_object(const char *path, uint32_t mask, xxsym_module **module)
{
    xxsym_module_options options;
    (void)xxsym_module_default_options(&options);
    options.source_mask = mask;
    options.enable_demangle = false;
    return xxsym_module_open_file(path, &options, module);
}

/* Two real providers that both know the same symbols: DWARF and the ELF
 * symbol table of the clang-built session fixture. */
static int test_real_elf(const char *path)
{
    xxsym_module *both;
    xxsym_module *symtab;
    xxsym_module_info info = {0};
    xxsym_symbol_info function;
    xxsym_symbol_info data;
    xxsym_symbol_info symbol;
    xxsym_unwind_info unwind;
    uint32_t mask = XXSYM_SOURCE_BIT(XXSYM_SOURCE_DWARF) | XXSYM_SOURCE_BIT(XXSYM_SOURCE_SYMTAB);
    if (!path || !file_exists(path))
    {
        puts("Optional clang ELF fixture unavailable.");
        return 77;
    }
    CHECK(open_object(path, mask, &both) == XXSYM_OK);
    info.struct_size = sizeof(info);
    CHECK(xxsym_module_get_info(both, &info) == XXSYM_OK);
    CHECK(info.source_mask == mask);
    CHECK(open_object(path, XXSYM_SOURCE_BIT(XXSYM_SOURCE_SYMTAB), &symtab) == XXSYM_OK);
    /* The symbol table alone knows the same function and object. */
    CHECK(xxsym_module_resolve_name(symtab, "session_fixture_value", 0, &function) == XXSYM_OK);
    CHECK(function.source == XXSYM_SOURCE_SYMTAB && function.kind == XXSYM_SYM_FUNCTION);
    CHECK(xxsym_module_resolve_name(symtab, "session_fixture", 0, &data) == XXSYM_OK);
    CHECK(data.source == XXSYM_SOURCE_SYMTAB && data.kind == XXSYM_SYM_DATA);
    /* Equal-rank answers naming the same target are not ambiguous; the
     * earlier (DWARF) source is the deterministic result. */
    CHECK(xxsym_module_resolve_name(both, "session_fixture_value", 0, &symbol) == XXSYM_OK);
    CHECK(symbol.source == XXSYM_SOURCE_DWARF && symbol.rva == function.rva && symbol.kind == function.kind);
    CHECK(xxsym_module_resolve_name(both, "session_fixture", 0, &symbol) == XXSYM_OK);
    CHECK(symbol.source == XXSYM_SOURCE_DWARF && symbol.rva == data.rva && symbol.kind == XXSYM_SYM_DATA);
    /* Both providers contain the PC with the same extent: DWARF wins. */
    CHECK(xxsym_module_resolve_address(both, function.rva + 1, NULL, &symbol) == XXSYM_OK);
    CHECK(symbol.source == XXSYM_SOURCE_DWARF && symbol.rva == function.rva && symbol.displacement == 1);
    CHECK(!strcmp(symbol.name, "session_fixture_value"));
    CHECK(xxsym_module_resolve_name(both, "integration_missing_name", 0, &symbol) == XXSYM_E_NOT_FOUND);
    /* No attached provider implements unwinding. */
    CHECK(xxsym_module_get_unwind_info(both, function.rva, &unwind) == XXSYM_E_NOT_IMPLEMENTED);
    CHECK(xxsym_module_release(symtab) == XXSYM_OK);
    CHECK(xxsym_module_release(both) == XXSYM_OK);
    return 0;
}

typedef struct bridge_output
{
    uint64_t pc;
    uint64_t sp;
} bridge_output;

static xxsym_status bridge_read(void *user, xxsym_reg_desc reg, void *bytes, size_t count)
{
    uint64_t value = reg.reg == XXSYM_REG_X86_RSP ? 0x8000 : 0x1111;
    (void)user;
    memset(bytes, 0, count);
    if (count <= 8)
    {
        xu_put(bytes, (unsigned)count, false, value);
    }
    return XXSYM_OK;
}

static xxsym_status bridge_write(void *user, xxsym_reg_desc reg, const void *bytes, size_t count)
{
    bridge_output *output = user;
    if (count == 8 && reg.reg == XXSYM_REG_X86_RSP)
    {
        output->sp = xu_uint(bytes, 8, false);
    }
    if (count == 8 && reg.reg == XXSYM_REG_X86_RIP)
    {
        output->pc = xu_uint(bytes, 8, false);
    }
    return XXSYM_OK;
}

static xxsym_status bridge_memory(void *user, uint64_t address, void *bytes, size_t count)
{
    (void)user;
    if (address != 0x8018 || count != 8)
    {
        return XXSYM_E_UNAVAILABLE;
    }
    xu_put(bytes, 8, false, 0x9000);
    return XXSYM_OK;
}

static int test_bridge(void)
{
    uint8_t bytes[64];
    xu_provider *provider = calloc(1, sizeof(*provider));
    xx_qcfi_section section = {0};
    xxsym_backend backend = {0};
    xxsym_module *module;
    xxsym_adapter *adapter;
    xxsym_mapping_id id;
    xxsym_unwind_context context = {0};
    xxsym_unwind_result result;
    bridge_output output = {0};
    CHECK(provider != NULL);
    provider->max_records = 64;
    provider->max_operations = 10000;
    provider->meta.machine = XXSYM_MACHINE_X64;
    provider->meta.address_size = 8;
    section.address_size = 8;
    section.bytes = bytes;
    section.size = cfi_bytes(bytes, false, 0x1080, 0x20, 32);
    CHECK(xx_qcfi_open(&section, 64, &provider->cfi[0]) == XX_QCFI_OK);
    CHECK(create(&module) == 0);
    CHECK(xxsym_module_rebase(module, 0x100000) == XXSYM_OK);
    backend.vtable = &xu_vtable;
    backend.state = provider;
    CHECK(xxsym_query_attach_backend(module, &backend) == XXSYM_OK);
    CHECK(xxsym_adapter_create(8, 1024, &adapter) == XXSYM_OK);
    CHECK(xxsym_adapter_map(adapter, module, 0x5000, 0x3000, "mapped", &id) == XXSYM_OK);
    context.struct_size = sizeof(context);
    context.pc = 0x6088;
    context.load_base = 0xdead;
    context.input.machine = XXSYM_MACHINE_X64;
    context.input.read = bridge_read;
    context.output.machine = XXSYM_MACHINE_X64;
    context.output.write = bridge_write;
    context.output.user = &output;
    context.read_memory = bridge_memory;
    CHECK(xxsym_adapter_unwind_step(adapter, &context, &result) == XXSYM_OK);
    CHECK(result.caller_pc == 0x9000 && result.caller_sp == 0x8020);
    CHECK(output.pc == result.caller_pc && output.sp == result.caller_sp);
    CHECK(xxsym_adapter_rebase(adapter, id, 0x7000) == XXSYM_OK);
    context.pc = 0x8088;
    CHECK(xxsym_adapter_unwind_step(adapter, &context, &result) == XXSYM_OK);
    CHECK(result.caller_pc == 0x9000 && result.caller_sp == 0x8020);
    CHECK(xxsym_adapter_unload(adapter, 0x7000) == XXSYM_OK);
    CHECK(xxsym_adapter_unwind_step(adapter, &context, &result) == XXSYM_E_NOT_FOUND);
    CHECK(xxsym_adapter_destroy(adapter) == XXSYM_OK);
    CHECK(xxsym_module_release(module) == XXSYM_OK);
    return 0;
}

/* Open a review fixture with the DWARF provider only. found reports whether
 * the named function resolves, i.e. whether the companion supplied DWARF. */
static xxsym_status dwarf_open(const char *root, const char *image, const char *debug_path, const char *const *search,
                               size_t count, const char *function, bool *found)
{
    char path[4096];
    xxsym_module_options options;
    xxsym_module *module = NULL;
    xxsym_symbol_info symbol;
    xxsym_status status;
    *found = false;
    (void)snprintf(path, sizeof(path), "%s/%s", root, image);
    (void)xxsym_module_default_options(&options);
    options.source_mask = XXSYM_SOURCE_BIT(XXSYM_SOURCE_DWARF);
    options.max_input_bytes = 4096;
    options.debug_path = debug_path;
    options.debug_search_paths = search;
    options.debug_search_path_count = count;
    options.enable_demangle = false;
    status = xxsym_module_open_file(path, &options, &module);
    if (status != XXSYM_OK)
    {
        return status;
    }
    *found = xxsym_module_resolve_name(module, function, 0, &symbol) == XXSYM_OK;
    (void)xxsym_module_release(module);
    return XXSYM_OK;
}

/* "Explicit fails, implicit continues" for DWARF companions (.gnu_debuglink)
 * and the implicit-only .dwo search. Fixtures: review_fixtures.py
 * generate_dwarf_companions. */
static int test_dwarf_companion(const char *directory)
{
    char root[4096];
    char stamp[4096];
    char valid_dir[4096];
    char big_dir[4096];
    char corrupt[4096];
    char valid[4096];
    char big[4096];
    char missing[4096];
    char text[4096];
    char plain[4096];
    const char *search[2];
    bool found;
    if (!directory || strlen(directory) > 3000)
    {
        puts("Review fixtures unavailable.");
        return 77;
    }
    (void)snprintf(stamp, sizeof(stamp), "%s/dwarf_companion/app.elf", directory);
    if (!file_exists(stamp))
    {
        puts("Review fixtures unavailable (Python3 generation was skipped).");
        return 77;
    }
    (void)snprintf(root, sizeof(root), "%s/dwarf_companion", directory);
    (void)snprintf(valid_dir, sizeof(valid_dir), "%s/valid", root);
    (void)snprintf(big_dir, sizeof(big_dir), "%s/big", root);
    (void)snprintf(corrupt, sizeof(corrupt), "%s/corrupt.debug", root);
    (void)snprintf(valid, sizeof(valid), "%s/valid/app.debug", root);
    (void)snprintf(big, sizeof(big), "%s/big/lone.debug", root);
    (void)snprintf(missing, sizeof(missing), "%s/absent.debug", root);
    (void)snprintf(text, sizeof(text), "%s/notdwarf.txt", root);
    (void)snprintf(plain, sizeof(plain), "%s/plain.elf", root);
    search[0] = valid_dir;
    /* Explicit: a corrupt debug file (CRC matches, truncated ELF) fails the
     * open, also when a valid candidate follows; so do an oversized and an
     * absent one. */
    CHECK(dwarf_open(root, "app.elf", corrupt, search, 1, "outer", &found) == XXSYM_E_BAD_FORMAT);
    CHECK(dwarf_open(root, "plain.elf", corrupt, NULL, 0, "outer", &found) == XXSYM_E_BAD_FORMAT);
    CHECK(dwarf_open(root, "lone.elf", big, search, 1, "outer", &found) == XXSYM_E_LIMIT);
    CHECK(dwarf_open(root, "app.elf", missing, search, 1, "outer", &found) == XXSYM_E_IO);
    /* Explicit: a valid debug file is used, with and without a debuglink. */
    CHECK(dwarf_open(root, "app.elf", valid, NULL, 0, "outer", &found) == XXSYM_OK && found);
    CHECK(dwarf_open(root, "plain.elf", valid, NULL, 0, "outer", &found) == XXSYM_OK && found);
    /* Explicit: a file without DWARF does not apply; it is skipped and the
     * implicit search continues. Without a debuglink nothing else is tried. */
    CHECK(dwarf_open(root, "app.elf", text, search, 1, "outer", &found) == XXSYM_OK && found);
    CHECK(dwarf_open(root, "app.elf", plain, search, 1, "outer", &found) == XXSYM_OK && found);
    CHECK(dwarf_open(root, "plain.elf", text, NULL, 0, "outer", &found) == XXSYM_E_NOT_FOUND);
    CHECK(dwarf_open(root, "plain.elf", plain, NULL, 0, "outer", &found) == XXSYM_E_NOT_FOUND);
    /* Implicit: the corrupt app.debug beside the image does not hide the
     * valid one in the search directory, and its error is reported when no
     * candidate matches. */
    CHECK(dwarf_open(root, "app.elf", NULL, search, 1, "outer", &found) == XXSYM_OK && found);
    CHECK(dwarf_open(root, "app.elf", NULL, NULL, 0, "outer", &found) == XXSYM_E_BAD_FORMAT);
    /* Implicit: the same for an oversized candidate. */
    search[0] = big_dir;
    search[1] = valid_dir;
    CHECK(dwarf_open(root, "lone.elf", NULL, search, 2, "outer", &found) == XXSYM_OK && found);
    CHECK(dwarf_open(root, "lone.elf", NULL, search, 1, "outer", &found) == XXSYM_E_LIMIT);
    CHECK(dwarf_open(root, "lone.elf", NULL, NULL, 0, "outer", &found) == XXSYM_E_NOT_FOUND);
    /* .dwo (always implicit): a corrupt unit at the recorded path does not
     * hide a valid one beside the image; a corrupt one alone fails the open;
     * a missing one degrades to the skeleton unit. */
    CHECK(dwarf_open(root, "dwo_fallback.elf", NULL, NULL, 0, "split_fn", &found) == XXSYM_OK && found);
    CHECK(dwarf_open(root, "dwo_corrupt.elf", NULL, NULL, 0, "split_fn", &found) == XXSYM_E_BAD_FORMAT);
    CHECK(dwarf_open(root, "dwo_missing.elf", NULL, NULL, 0, "split_fn", &found) == XXSYM_OK && !found);
    puts("DWARF_COMPANION_OK");
    return 0;
}

int main(int argc, char **argv)
{
    if (argc < 2)
    {
        return 2;
    }
    if (!strcmp(argv[1], "dwarf_companion"))
    {
        return test_dwarf_companion(argc > 2 ? argv[2] : NULL);
    }
    if (!strcmp(argv[1], "history"))
    {
        return test_history();
    }
    if (!strcmp(argv[1], "ranges"))
    {
        return test_ranges();
    }
    if (!strcmp(argv[1], "names"))
    {
        return test_names();
    }
    if (!strcmp(argv[1], "status"))
    {
        return test_status();
    }
    if (!strcmp(argv[1], "inline"))
    {
        return test_inline();
    }
    if (!strcmp(argv[1], "bridge"))
    {
        return test_bridge();
    }
    if (!strcmp(argv[1], "companion"))
    {
        return test_companion(argc > 2 ? argv[2] : NULL);
    }
#ifdef _WIN32
    if (!strcmp(argv[1], "companion_search"))
    {
        return test_companion_search(argc > 2 ? argv[2] : NULL);
    }
    if (!strcmp(argv[1], "companion_policy"))
    {
        return test_companion_policy(argc > 2 ? argv[2] : NULL);
    }
#endif
    if (!strcmp(argv[1], "real_dispatch"))
    {
        return test_real_dispatch(argc > 2 ? argv[2] : NULL);
    }
    if (!strcmp(argv[1], "real_elf"))
    {
        return test_real_elf(argc > 2 ? argv[2] : NULL);
    }
    return 2;
}
