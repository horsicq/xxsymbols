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
    struct dw_package *types;
    const struct dw_package *parent_views; /* TU index borrows matching CU views */
    bool types_loaded;
    xxsym_status types_status;
    char path[4096];
    xxsym_input_image *image;
    xxsym_status status;
    xx_query_image elf;
    xx_query_section sections[10];
    const uint8_t *data[10];  /* section bytes: file view, or decoded copy */
    uint8_t *owned[10];       /* decoded SHF_COMPRESSED / .zdebug sections */
    const char *names[10];    /* canonical ".debug_*.dwo" name per column */
    uint8_t *owned_index;     /* decoded .debug_cu_index */
    uint64_t decoded_bytes;   /* charged to the module's package budget */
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
        size_t i;
        for (i = 0; i < sizeof(p->owned) / sizeof(p->owned[0]); i++) xx_mem_free(p->owned[i]);
        xx_mem_free(p->owned_index);
        xxsym_input_release(p->image);
        xx_mem_free(p->entries);
        if (p->types)
        {
            dw_state temporary = {0};
            temporary.packages = p->types;
            dw_packages_free(&temporary);
        }
        xx_mem_free(p);
        p = next;
    }
}

static int dw_dwp_compare(const void *a, const void *b)
{
    const dw_dwp_entry *x = a, *y = b;
    if (x->signature != y->signature) return x->signature < y->signature ? -1 : 1;
    return x->row < y->row ? -1 : x->row > y->row;
}

/* ".debug_<x>" or the GNU ".zdebug_<x>" spelling of a canonical ".debug_<x>". */
static bool dw_dwp_name(const char *section, const char *canonical, bool *zdebug)
{
    *zdebug = false;
    if (!section) return false;
    if (!strcmp(section, canonical)) return true;
    if (section[0] == '.' && section[1] == 'z' && !strcmp(section + 2, canonical + 1))
    {
        *zdebug = true;
        return true;
    }
    return false;
}

#define DW_SHF_COMPRESSED UINT64_C(0x800)
/* The only zlib/zstd decode call of the package path. A decoder-internal
 * allocation failure is XXSYM_E_OUT_OF_MEMORY; malformed data, a size limit or
 * a short result is XXSYM_E_BAD_FORMAT (the corrupt-package fallback).
 * type: 1 = zlib (ELFCOMPRESS_ZLIB and GNU .zdebug), 2 = zstd. The output must
 * decode to exactly size bytes. */
static xxsym_status dw_dwp_decode(uint64_t type, const uint8_t *input, size_t input_size, uint8_t *output, size_t size)
{
    size_t written = 0;
    bool ok;
    bool oom;
    if (type == 1)
    {
        xx_deflate_decode_status status = XX_DEFLATE_DECODE_OK;
        ok = xx_zlib_stream_decode_memory_ex(input, input_size, output, size, &written, &status);
        oom = !ok && status == XX_DEFLATE_DECODE_OUT_OF_MEMORY;
    }
    else
    {
        xx_zstd_decode_status status = XX_ZSTD_DECODE_OK;
        ok = xx_zstd_decompress_memory_ex(input, input_size, output, size, &written, &status);
        oom = !ok && status == XX_ZSTD_DECODE_OUT_OF_MEMORY;
    }
    if (oom) return XXSYM_E_OUT_OF_MEMORY;
    return ok && written == size ? XXSYM_OK : XXSYM_E_BAD_FORMAT;
}
/* Bytes of one package section. SHF_COMPRESSED (ELF compression header, zlib
 * or zstd) and GNU ".zdebug" ("ZLIB" + big-endian size + zlib) sections are
 * decoded once with the same xxfclib decoders the DWARF reader uses for
 * ordinary sections. The decoded size is checked against the remaining
 * package budget before anything is allocated. */
static xxsym_status dw_dwp_view(const dw_package *pkg, const xxsym_s_native *input, const xx_query_section *where,
                                bool zdebug, uint64_t *budget, const uint8_t **data, uint64_t *size, uint8_t **owned)
{
    const xx_query_section copy = *where; /* size may alias where->size */
    const xx_query_section *section = &copy;
    const uint8_t *raw;
    uint64_t header, decoded, type;
    uint8_t *buffer;
    xxsym_status st;
    *data = NULL;
    *size = 0;
    *owned = NULL;
    if (!xx_query_span(input->input_size, section->offset, section->size)) return XXSYM_E_BAD_FORMAT;
    raw = input->input_bytes + (size_t)section->offset;
    if (!(section->flags & DW_SHF_COMPRESSED) && !zdebug)
    {
        *data = raw;
        *size = section->size;
        return XXSYM_OK;
    }
    if (section->flags & DW_SHF_COMPRESSED)
    {
        bool wide = pkg->elf.address_size == 8;
        header = wide ? 24 : 12;
        if (section->size < header) return XXSYM_E_BAD_FORMAT;
        type = xx_query_read_uint(raw, 4, pkg->elf.big_endian);
        decoded = xx_query_read_uint(raw + (wide ? 8 : 4), wide ? 8 : 4, pkg->elf.big_endian);
    }
    else
    {
        header = 12;
        if (section->size < header || memcmp(raw, "ZLIB", 4)) return XXSYM_E_BAD_FORMAT;
        type = 1;
        decoded = xx_query_read_uint(raw + 4, 8, true);
    }
    if (type != 1 && type != 2) return XXSYM_E_BAD_FORMAT; /* ELFCOMPRESS_ZLIB / ELFCOMPRESS_ZSTD */
    if (decoded > *budget || decoded > SIZE_MAX) return XXSYM_E_LIMIT;
    if (!decoded)
    {
        *data = raw;
        return XXSYM_OK;
    }
    buffer = xx_mem_alloc((size_t)decoded);
    if (!buffer) return XXSYM_E_OUT_OF_MEMORY;
    st = dw_dwp_decode(type, raw + header, (size_t)(section->size - header), buffer, (size_t)decoded);
    if (st)
    {
        xx_mem_free(buffer);
        return st;
    }
    *budget -= decoded;
    *owned = buffer;
    *data = buffer;
    *size = decoded;
    return XXSYM_OK;
}

/* Last section of the package whose name is canonical (or its .zdebug form). */
static xxsym_status dw_dwp_find(dw_package *pkg, const char *canonical, xx_query_section *out, bool *zdebug)
{
    uint64_t j;
    memset(out, 0, sizeof(*out));
    *zdebug = false;
    for (j = 0; j < pkg->elf.section_count; j++)
    {
        xx_query_section section;
        bool z;
        if (xx_query_elf_section(&pkg->elf, j, &section)) return XXSYM_E_BAD_FORMAT;
        if (dw_dwp_name(section.name, canonical, &z))
        {
            *out = section;
            *zdebug = z;
        }
    }
    return XXSYM_OK;
}

static bool dw_dwp_shared_view(dw_package *pkg, const char *name, xx_query_section *section, const uint8_t **data)
{
    const dw_package *parent = pkg->parent_views;
    uint64_t i;
    if (!parent) return false;
    if (!strcmp(name, ".debug_str.dwo"))
    {
        *section = parent->sections[9];
        *data = parent->data[9];
        return *data != NULL;
    }
    for (i = 0; i < parent->columns; i++)
        if (parent->names[i] && !strcmp(parent->names[i], name))
        {
            *section = parent->sections[i];
            *data = parent->data[i];
            return *data != NULL;
        }
    return false;
}

static xxsym_status dw_dwp_index(dw_package *pkg, const xxsym_s_native *input, uint64_t budget, bool types)
{
    /* Only sections consumed by this reader are resolved/validated. v2 IDs 7/8
     * are macinfo/macro; v5 IDs 7/8 are macro/rnglists. Types, macro, macinfo
     * and producer extension IDs have no bearing on compile-unit lookup. */
    static const char *const v2[] = {NULL, ".debug_info.dwo", ".debug_types.dwo", ".debug_abbrev.dwo",
        ".debug_line.dwo", ".debug_loc.dwo", ".debug_str_offsets.dwo", NULL, NULL};
    static const char *const v5[] = {NULL, ".debug_info.dwo", NULL, ".debug_abbrev.dwo",
        ".debug_line.dwo", ".debug_loclists.dwo", ".debug_str_offsets.dwo", NULL, ".debug_rnglists.dwo"};
    xx_query_section index = {0};
    const uint8_t *p;
    uint64_t i, units, slots, cells, ids, index_size;
    bool z;
    xxsym_status st;
    pkg->decoded_bytes = budget;
    if (xx_query_elf_open(input->input_bytes, input->input_size, &pkg->elf)) return XXSYM_E_BAD_FORMAT;
    st = dw_dwp_find(pkg, types ? ".debug_tu_index" : ".debug_cu_index", &index, &z);
    if (st) return st;
    st = dw_dwp_view(pkg, input, &index, z, &budget, &p, &index_size, &pkg->owned_index);
    if (st) return st;
    if (index_size > SIZE_MAX) return XXSYM_E_BAD_FORMAT;
    if (!dw_dwp_header(p, (size_t)index_size, pkg->elf.big_endian, &pkg->version)) return XXSYM_E_BAD_FORMAT;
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
    if (pkg->sizes > index_size || cells * 4 > index_size - pkg->sizes) return XXSYM_E_BAD_FORMAT;
    pkg->index = p;
    /* Resolve/validate consumed columns only; ignored columns may be absent. */
    for (i = 0; i < pkg->columns; i++)
    {
        uint64_t id = xx_query_read_uint(p + (size_t)(ids + i * 4), 4, pkg->elf.big_endian), j;
        const char *name = id < 9 ? (pkg->version == 2 ? v2[id] : v5[id]) : NULL;
        if (!name || (!types && id == 2) || (types && pkg->version == 2 && id == 1)) continue;
        for (j = 0; j < i; j++)
            if (xx_query_read_uint(p + (size_t)(ids + j * 4), 4, pkg->elf.big_endian) == id) return XXSYM_E_BAD_FORMAT;
        if (!dw_dwp_shared_view(pkg, name, &pkg->sections[i], &pkg->data[i]))
        {
            st = dw_dwp_find(pkg, name, &pkg->sections[i], &z);
            if (st) return st;
            st = dw_dwp_view(pkg, input, &pkg->sections[i], z, &budget, &pkg->data[i], &pkg->sections[i].size, &pkg->owned[i]);
            if (st) return st;
        }
        pkg->names[i] = name;
        for (j = 0; j < units; j++)
        {
            uint64_t cell = j * pkg->columns + i;
            uint64_t off = xx_query_read_uint(p + (size_t)(pkg->offsets + cell * 4), 4, pkg->elf.big_endian);
            uint64_t len = xx_query_read_uint(p + (size_t)(pkg->sizes + cell * 4), 4, pkg->elf.big_endian);
            if (off > pkg->sections[i].size || len > pkg->sections[i].size - off) return XXSYM_E_BAD_FORMAT;
        }
    }
    if (!dw_dwp_shared_view(pkg, ".debug_str.dwo", &pkg->sections[9], &pkg->data[9]))
    {
        st = dw_dwp_find(pkg, ".debug_str.dwo", &pkg->sections[9], &z);
        if (st) return st;
        st = dw_dwp_view(pkg, input, &pkg->sections[9], z, &budget, &pkg->data[9], &pkg->sections[9].size, &pkg->owned[9]);
        if (st) return st;
    }
    pkg->decoded_bytes -= budget;
    pkg->entries = xx_mem_alloc((size_t)slots * sizeof(*pkg->entries));
    if (!pkg->entries) return XXSYM_E_OUT_OF_MEMORY;
    for (i = 0; i < slots; i++)
    {
        uint64_t sig = xx_query_read_uint(p + (size_t)(16 + i * 8), 8, pkg->elf.big_endian);
        uint64_t row = xx_query_read_uint(p + (size_t)(16 + slots * 8 + i * 4), 4, pkg->elf.big_endian);
        st = xxsym_s_poll(input);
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
        if (!types && pkg->entries[i-1].signature == pkg->entries[i].signature && pkg->entries[i-1].row != pkg->entries[i].row)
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
    xxsym_status st;
    *out = NULL;
    for (pkg = owner->packages; pkg && strcmp(pkg->path, path); pkg = pkg->next) {}
    if (!pkg)
    {
        xxsym_s_native companion;
        xxsym_backend_input in = {0};
        const char *reason = NULL;
        pkg = xx_mem_calloc(1, sizeof(*pkg));
        if (!pkg) return XXSYM_E_OUT_OF_MEMORY;
        memcpy(pkg->path, path, strlen(path) + 1);
        {
            dw_package **tail = &owner->packages;
            while (*tail) tail = &(*tail)->next;
            *tail = pkg;
        }
        in.kind = XXSYM_INPUT_FILE;
        in.path = path;
        in.parent_image = owner->s.image ? owner->s.image : input->image;
        xxsym_s_init(&companion, XXSYM_SOURCE_DWARF, options);
        pkg->status = xxsym_s_input(&in, options, &companion);
        if (pkg->status == XXSYM_E_LIMIT) reason = "larger than max_input_bytes";
        if (!pkg->status)
        {
            if (companion.input_size > options->max_input_bytes - owner->package_bytes - owner->type_bytes)
            {
                pkg->status = XXSYM_E_LIMIT;
                reason = "exceeds the module's package byte budget (max_input_bytes)";
            }
            else
            {
                pkg->status = dw_dwp_index(pkg, &companion, options->max_input_bytes - owner->package_bytes - owner->type_bytes - companion.input_size, false);
                if (!pkg->status)
                {
                    owner->package_bytes += companion.input_size + pkg->decoded_bytes;
                    pkg->image = companion.image;
                    companion.image = NULL; /* transfer the sole retained image reference */
                }
                else
                {
                    /* A failed context keeps only its status: release decoded copies now. */
                    size_t i;
                    for (i = 0; i < sizeof(pkg->owned) / sizeof(pkg->owned[0]); i++)
                    {
                        xx_mem_free(pkg->owned[i]);
                        pkg->owned[i] = NULL;
                    }
                    xx_mem_free(pkg->owned_index);
                    pkg->owned_index = NULL;
                }
                if (pkg->status == XXSYM_E_LIMIT)
                    reason = "index or decoded sections exceed the record limit or package byte budget";
                else if (pkg->status == XXSYM_E_BAD_FORMAT)
                    reason = "corrupt package (index, section or compressed data)";
            }
        }
        if (companion.device) xx_io_close(companion.device);
        xxsym_input_release(companion.image);
        xx_arena_free(&companion.arena);
        if (reason)
        {
            st = dw_note(owner, path, "skipped .dwp package: %s; split units fall back to their skeletons", reason);
            if (st) return st;
        }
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
        const char *name = pkg->names[column];
        uint64_t cell = row * pkg->columns + column;
        uint64_t begin = xx_query_read_uint(pkg->index + (size_t)(pkg->offsets + cell * 4), 4, pkg->elf.big_endian);
        uint64_t length = xx_query_read_uint(pkg->index + (size_t)(pkg->sizes + cell * 4), 4, pkg->elf.big_endian);
        size_t n;
        if (!length || !name || !pkg->data[column]) continue;
        /* Names are validated at context construction; preserve v5 loclists. */
        for (n = 0; n < sizeof(names)/sizeof(names[0]); n++) if (!strcmp(name, names[n])) break;
        if (n == sizeof(names)/sizeof(names[0]) && strcmp(name, ".debug_loclists.dwo")) continue;
        sections[count].name = name;
        sections[count].data = pkg->data[column] + (size_t)begin;
        sections[count++].size = length;
    }
    if (pkg->sections[9].size && pkg->data[9])
    {
        sections[count].name = ".debug_str.dwo";
        sections[count].data = pkg->data[9];
        sections[count++].size = pkg->sections[9].size;
    }
    set.sections = sections;
    set.section_count = count;
    set.big_endian = pkg->elf.big_endian;
    set.address_size = pkg->elf.address_size;
    *out = xx_dwarf_open_sections_shared(&set, NULL, UINT32_MAX, &reader_status);
    if (reader_status == XX_DWARF_OPEN_OUT_OF_MEMORY) return XXSYM_E_OUT_OF_MEMORY;
    if (*out) return XXSYM_OK;
    st = dw_note(owner, path, "corrupt .dwp contribution for DWO id 0x%016llx; that unit falls back to its skeleton",
                 (unsigned long long)signature);
    return st ? st : XXSYM_E_BAD_FORMAT;
}
