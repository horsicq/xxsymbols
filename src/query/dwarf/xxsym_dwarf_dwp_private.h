/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "xxsym_dwarf_dwp_index_private.h"
typedef struct dw_dwp_entry
{
    uint64_t signature;
    uint32_t row;
} dw_dwp_entry;

/* One context per package path, owned by the primary module. All CU readers
 * borrow immutable section bytes from image. Children are freed before image. */
typedef struct dw_package
{
    struct dw_package *next;
    char path[4096];
    xxsym_input_image *image;
    xxsym_status status;
    xx_query_image elf;
    xx_query_section sections[10];
    const uint8_t *index;
    uint64_t columns, offsets, sizes;
    uint32_t version;
    dw_dwp_entry *entries;
    size_t entry_count;
} dw_package;

static void dw_packages_free(dw_state *s)
{
    dw_package *p = s->packages;
    while (p)
    {
        dw_package *next = p->next;
        xxsym_input_release(p->image);
        xx_mem_free(p->entries);
        xx_mem_free(p);
        p = next;
    }
}

static int dw_dwp_compare(const void *a, const void *b)
{
    const dw_dwp_entry *x = a, *y = b;
    return x->signature < y->signature ? -1 : x->signature > y->signature;
}

static xxsym_status dw_dwp_index(dw_package *pkg, const xxsym_s_native *input)
{
    /* Only sections consumed by this reader are resolved/validated. v2 IDs 7/8
     * are macinfo/macro; v5 IDs 7/8 are macro/rnglists. Types, macro, macinfo
     * and producer extension IDs have no bearing on compile-unit lookup. */
    static const char *const v2[] = {NULL, ".debug_info.dwo", NULL, ".debug_abbrev.dwo",
        ".debug_line.dwo", ".debug_loc.dwo", ".debug_str_offsets.dwo", NULL, NULL};
    static const char *const v5[] = {NULL, ".debug_info.dwo", NULL, ".debug_abbrev.dwo",
        ".debug_line.dwo", ".debug_loclists.dwo", ".debug_str_offsets.dwo", NULL, ".debug_rnglists.dwo"};
    xx_query_section index = {0};
    const uint8_t *p;
    uint64_t i, units, slots, cells, ids;
    if (xx_query_elf_open(input->input_bytes, input->input_size, &pkg->elf)) return XXSYM_E_BAD_FORMAT;
    for (i = 0; i < pkg->elf.section_count; i++)
    {
        xx_query_section section;
        if (xx_query_elf_section(&pkg->elf, i, &section)) return XXSYM_E_BAD_FORMAT;
        if (!strcmp(section.name, ".debug_cu_index")) index = section;
    }
    if (!xx_query_span(input->input_size, index.offset, index.size) || index.size > SIZE_MAX) return XXSYM_E_BAD_FORMAT;
    p = input->input_bytes + (size_t)index.offset;
    if (!dw_dwp_header(p, (size_t)index.size, pkg->elf.big_endian, &pkg->version)) return XXSYM_E_BAD_FORMAT;
    pkg->columns = xx_query_read_uint(p + 4, 4, pkg->elf.big_endian);
    units = xx_query_read_uint(p + 8, 4, pkg->elf.big_endian);
    slots = xx_query_read_uint(p + 12, 4, pkg->elf.big_endian);
    if (!pkg->columns || pkg->columns > 9 || !units || !slots) return XXSYM_E_BAD_FORMAT;
    if (units > input->options.max_records || slots > input->options.max_records ||
        slots > SIZE_MAX / sizeof(*pkg->entries)) return XXSYM_E_LIMIT;
    cells = pkg->columns * units;
    ids = 16 + slots * 12;
    pkg->offsets = ids + pkg->columns * 4;
    pkg->sizes = pkg->offsets + cells * 4;
    if (pkg->sizes > index.size || cells * 4 > index.size - pkg->sizes) return XXSYM_E_BAD_FORMAT;
    pkg->index = p;
    /* Resolve/validate consumed columns only; ignored columns may be absent. */
    for (i = 0; i < pkg->columns; i++)
    {
        uint64_t id = xx_query_read_uint(p + (size_t)(ids + i * 4), 4, pkg->elf.big_endian), j;
        const char *name = id < 9 ? (pkg->version == 2 ? v2[id] : v5[id]) : NULL;
        if (!name) continue;
        for (j = 0; j < i; j++)
            if (xx_query_read_uint(p + (size_t)(ids + j * 4), 4, pkg->elf.big_endian) == id) return XXSYM_E_BAD_FORMAT;
        for (j = 0; j < pkg->elf.section_count; j++)
        {
            xx_query_section section;
            if (xx_query_elf_section(&pkg->elf, j, &section)) return XXSYM_E_BAD_FORMAT;
            if (!strcmp(section.name, name)) pkg->sections[i] = section;
        }
        if (!xx_query_span(input->input_size, pkg->sections[i].offset, pkg->sections[i].size)) return XXSYM_E_BAD_FORMAT;
        for (j = 0; j < units; j++)
        {
            uint64_t cell = j * pkg->columns + i;
            uint64_t off = xx_query_read_uint(p + (size_t)(pkg->offsets + cell * 4), 4, pkg->elf.big_endian);
            uint64_t len = xx_query_read_uint(p + (size_t)(pkg->sizes + cell * 4), 4, pkg->elf.big_endian);
            if (off > pkg->sections[i].size || len > pkg->sections[i].size - off) return XXSYM_E_BAD_FORMAT;
        }
    }
    for (i = 0; i < pkg->elf.section_count; i++)
    {
        xx_query_section section;
        if (xx_query_elf_section(&pkg->elf, i, &section)) return XXSYM_E_BAD_FORMAT;
        if (!strcmp(section.name, ".debug_str.dwo")) pkg->sections[9] = section;
    }
    if (!xx_query_span(input->input_size, pkg->sections[9].offset, pkg->sections[9].size)) return XXSYM_E_BAD_FORMAT;
    pkg->entries = xx_mem_alloc((size_t)slots * sizeof(*pkg->entries));
    if (!pkg->entries) return XXSYM_E_OUT_OF_MEMORY;
    for (i = 0; i < slots; i++)
    {
        uint64_t sig = xx_query_read_uint(p + (size_t)(16 + i * 8), 8, pkg->elf.big_endian);
        uint64_t row = xx_query_read_uint(p + (size_t)(16 + slots * 8 + i * 4), 4, pkg->elf.big_endian);
        xxsym_status st = xxsym_s_poll(input);
        if (st) return st;
        if ((!sig && row) || (sig && (!row || row > units))) return XXSYM_E_BAD_FORMAT;
        if (sig)
        {
            pkg->entries[pkg->entry_count].signature = sig;
            pkg->entries[pkg->entry_count++].row = (uint32_t)row;
        }
    }
    qsort(pkg->entries, pkg->entry_count, sizeof(*pkg->entries), dw_dwp_compare);
    for (i = 1; i < pkg->entry_count; i++)
        if (pkg->entries[i-1].signature == pkg->entries[i].signature && pkg->entries[i-1].row != pkg->entries[i].row)
            return XXSYM_E_BAD_FORMAT; /* ambiguous signature, never pick a first row */
    return XXSYM_OK;
}

static xxsym_status dw_dwp_reader(dw_state *s, const char *path, const xxsym_backend_input *input,
                                 const xxsym_module_options *options, uint64_t signature, xx_dwarf **out)
{
    static const char *const names[] = {".debug_info.dwo", ".debug_abbrev.dwo", ".debug_line.dwo", ".debug_loc.dwo",
        ".debug_str_offsets.dwo", ".debug_rnglists.dwo"};
    dw_state *owner = s->package_owner ? s->package_owner : s;
    dw_package *pkg;
    xx_dwarf_section sections[10] = {{0}};
    xx_dwarf_section_set set = {0};
    size_t lo = 0, hi, count = 0;
    uint64_t column, row;
    xx_dwarf_open_status reader_status = XX_DWARF_OPEN_OK;
    *out = NULL;
    for (pkg = owner->packages; pkg && strcmp(pkg->path, path); pkg = pkg->next) {}
    if (!pkg)
    {
        xxsym_s_native companion;
        xxsym_backend_input in = {0};
        pkg = xx_mem_calloc(1, sizeof(*pkg));
        if (!pkg) return XXSYM_E_OUT_OF_MEMORY;
        memcpy(pkg->path, path, strlen(path) + 1);
        pkg->next = owner->packages;
        owner->packages = pkg;
        in.kind = XXSYM_INPUT_FILE;
        in.path = path;
        in.parent_image = owner->s.image ? owner->s.image : input->image;
        xxsym_s_init(&companion, XXSYM_SOURCE_DWARF, options);
        pkg->status = xxsym_s_input(&in, options, &companion);
        if (!pkg->status)
        {
            if (companion.input_size > options->max_input_bytes - owner->package_bytes) pkg->status = XXSYM_E_LIMIT;
            else
            {
                pkg->status = dw_dwp_index(pkg, &companion);
                if (!pkg->status)
                {
                    owner->package_bytes += companion.input_size;
                    pkg->image = companion.image;
                    companion.image = NULL; /* transfer the sole retained image reference */
                }
            }
        }
        if (companion.device) xx_io_close(companion.device);
        xxsym_input_release(companion.image);
        xx_arena_free(&companion.arena);
    }
    if (pkg->status) return pkg->status;
    hi = pkg->entry_count;
    while (lo < hi)
    {
        size_t mid = lo + (hi - lo) / 2;
        if (pkg->entries[mid].signature < signature) lo = mid + 1;
        else hi = mid;
    }
    if (lo == pkg->entry_count || pkg->entries[lo].signature != signature) return XXSYM_E_NOT_FOUND;
    row = pkg->entries[lo].row - 1;
    for (column = 0; column < pkg->columns; column++)
    {
        xx_query_section *section = &pkg->sections[column];
        uint64_t cell = row * pkg->columns + column;
        uint64_t begin = xx_query_read_uint(pkg->index + (size_t)(pkg->offsets + cell * 4), 4, pkg->elf.big_endian);
        uint64_t length = xx_query_read_uint(pkg->index + (size_t)(pkg->sizes + cell * 4), 4, pkg->elf.big_endian);
        size_t n;
        if (!length || !section->name || !strcmp(section->name, ".debug_types.dwo")) continue;
        /* Names are validated at context construction; preserve v5 loclists. */
        for (n = 0; n < sizeof(names)/sizeof(names[0]); n++) if (!strcmp(section->name, names[n])) break;
        if (n == sizeof(names)/sizeof(names[0]) && strcmp(section->name, ".debug_loclists.dwo")) continue;
        sections[count].name = section->name;
        sections[count].data = pkg->elf.data + (size_t)section->offset + (size_t)begin;
        sections[count++].size = length;
    }
    if (pkg->sections[9].size)
    {
        sections[count].name = ".debug_str.dwo";
        sections[count].data = pkg->elf.data + (size_t)pkg->sections[9].offset;
        sections[count++].size = pkg->sections[9].size;
    }
    set.sections = sections;
    set.section_count = count;
    set.big_endian = pkg->elf.big_endian;
    set.address_size = pkg->elf.address_size;
    *out = xx_dwarf_open_sections_shared(&set, NULL, UINT32_MAX, &reader_status);
    return reader_status == XX_DWARF_OPEN_OUT_OF_MEMORY ? XXSYM_E_OUT_OF_MEMORY : *out ? XXSYM_OK : XXSYM_E_BAD_FORMAT;
}
