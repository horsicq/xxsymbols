/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "xxsym_unwind_internal.h"
#include "../query/symtab/xxsym_native_private.h"
#include <stdio.h>
#ifdef _WIN32
#include <windows.h>
#endif
#include "xxfclib/io/xx_io.h"
#include "xxfclib/memory/xx_memory.h"
#include "xxfclib/formats/executable/elf/xx_elf.h"
#include "xxfclib/formats/executable/dwarf/xx_dwarf.h"
#include "xxfclib/formats/executable/pe/xx_pe.h"
#include "xxfclib/formats/executable/microsoft_pdb/xx_microsoft_pdb_debug.h"
#include <stdlib.h>
#include <string.h>
#include <limits.h>

typedef struct xu_fde_reference
{
    size_t offset;
    size_t index;
} xu_fde_reference;

/* Cached record ranges for lookup. seq orders records by creation. */
typedef struct xu_slot
{
    uint64_t start;
    uint64_t end;
    uint64_t prefix_end;
    uint64_t seq;
    xu_record *record;
} xu_slot;

/* A PDB frame-data or FPO record with a valid mapped range. */
typedef struct xu_span
{
    uint64_t start;
    uint64_t end;
    uint64_t prefix_end;
    size_t index;
} xu_span;

/* Identity of a cached record within its source. pc is an RVA inside the
 * record's range; the lookup index uses it to reach the candidates. */
typedef enum xu_key_type
{
    XU_KEY_CFI,
    XU_KEY_PE_LEAF,
    XU_KEY_PE_FUNCTION,
    XU_KEY_PDB_RANGE
} xu_key_type;

typedef struct xu_key
{
    xu_key_type type;
    uint64_t pc;
    bool eh_frame;
    const uint8_t *fde;
    const xx_qpe_function *function;
    xxsym_unwind_kind kind;
    uint64_t start;
    uint64_t end;
} xu_key;

typedef struct xu_provider
{
    xxsym_input_image *image, *pdb_image, *peer_image;
    const uint8_t *bytes;
    size_t size;
    size_t max_records;
    size_t max_operations;
    size_t cached;
    xx_io_device *device;
    xx_io_device *pdb_device;
    xx_qpe_image pe;
    bool is_pe;
    bool has_peer;
    xx_qcfi_index cfi[2];
    uint8_t *cfi_owned[3];
    xx_qcfi_section hdr;
    xu_fde_reference *eh_references;
    xx_ms_pdb *pdb;
    xx_ms_pdb_names *names;
    xx_ms_pdb_addr_map *map;
    xx_ms_pdb_frame_info frames;
    xxsym_module_info meta;
    bool mips_fp64;
    xu_record *records;
    /* Lookup index over records: a sorted run (by start, then seq, with
     * running maximum end) plus a small unsorted run of the newest records.
     * It only narrows a lookup to the records whose range contains an RVA;
     * the selected source identity (xu_key) decides which record matches. */
    xu_slot *sorted;
    size_t sorted_count;
    xu_slot *recent;
    size_t recent_count;
    size_t recent_capacity;
    uint64_t next_seq;
    bool index_failed;
    size_t unindexed;
    /* Lazily built lookup tables over PDB frame data / FPO records. */
    bool pdb_index_built;
    bool pdb_index_failed;
    xu_span *frame_spans;
    size_t frame_span_count;
    uint64_t *frame_bounds;
    size_t frame_bound_count;
    xu_span *fpo_spans;
    size_t fpo_span_count;
    xxsym_cancel_fn cancel;
    void *user;
} xu_provider;

xxsym_status xu_status(xx_qcfi_status s)
{
    switch (s)
    {
        case XX_QCFI_OK:
            return XXSYM_OK;
        case XX_QCFI_END:
            return XXSYM_E_NOT_FOUND;
        case XX_QCFI_LIMIT:
            return XXSYM_E_LIMIT;
        case XX_QCFI_UNSUPPORTED:
            return XXSYM_E_UNSUPPORTED;
        case XX_QCFI_OOM:
            return XXSYM_E_OUT_OF_MEMORY;
        default:
            return XXSYM_E_BAD_FORMAT;
    }
}

static xxsym_machine xu_machine(uint16_t m)
{
    switch (m)
    {
        case 3:
        case 0x14c:
            return XXSYM_MACHINE_X86;
        case 62:
        case 0x8664:
            return XXSYM_MACHINE_X64;
        case 40:
        case 0x1c0:
        case 0x1c4:
            return XXSYM_MACHINE_ARM32;
        case 8: /* EM_MIPS; callers must distinguish Mach-O CPU types. */
        case 10: /* EM_MIPS_RS3_LE */
        case 0x160: /* R3000 */
        case 0x162:
        case 0x166:
        case 0x168:
        case 0x169:
        case 0x266:
        case 0x366:
        case 0x466:
            return XXSYM_MACHINE_MIPS32;
        case 183:
        case 0xaa64:
            return XXSYM_MACHINE_ARM64;
        default:
            return XXSYM_MACHINE_UNKNOWN;
    }
}

static void xu_close(void *state)
{
    xu_provider *p = (xu_provider *)state;
    xu_record *r;
    unsigned i;
    if (!p)
    {
        return;
    }
    while ((r = p->records) != NULL)
    {
        p->records = r->next;
        free(r->pe);
        free(r);
    }
    for (i = 0; i < 2; ++i)
    {
        xx_qcfi_close(&p->cfi[i]);
    }
    for (i = 0; i < 3; ++i)
    {
        xx_mem_free(p->cfi_owned[i]);
    }
    free(p->eh_references);
    free(p->sorted);
    free(p->recent);
    free(p->frame_spans);
    free(p->frame_bounds);
    free(p->fpo_spans);
    xx_ms_pdb_frame_info_free(&p->frames);
    xx_ms_pdb_addr_map_close(p->map);
    xx_ms_pdb_names_close(p->names);
    xx_ms_pdb_close(p->pdb);
    if (p->pdb_device)
    {
        xx_io_close(p->pdb_device);
    }
    if (p->device)
    {
        xx_io_close(p->device);
    }
    xxsym_input_release(p->pdb_image);
    xxsym_input_release(p->peer_image);
    xxsym_input_release(p->image);
    free(p);
}

static xu_record *xu_new_record(xu_provider *p)
{
    xu_record *r;
    if (p->cached >= p->max_records)
    {
        return NULL;
    }
    r = (xu_record *)calloc(1, sizeof(*r));
    if (r)
    {
        r->magic = XU_MAGIC;
        r->address_size = p->meta.address_size;
        r->big_endian = p->meta.big_endian;
        r->preferred_base = p->meta.preferred_base;
        r->mips_fp64 = p->mips_fp64;
        r->info.struct_size = sizeof(r->info);
        r->info.machine = p->meta.machine;
        r->info.provider_data = r;
        if (p->is_pe || p->has_peer)
        {
            r->image = &p->pe;
        }
    }
    return r;
}

static int xu_slot_order(const void *left, const void *right)
{
    const xu_slot *a = (const xu_slot *)left;
    const xu_slot *b = (const xu_slot *)right;
    if (a->start != b->start)
    {
        return a->start < b->start ? -1 : 1;
    }
    if (a->seq != b->seq)
    {
        return a->seq < b->seq ? -1 : 1;
    }
    return 0;
}

/* Folds the recent run into the sorted run. */
static bool xu_index_merge(xu_provider *p)
{
    size_t total = p->sorted_count + p->recent_count;
    xu_slot *merged = (xu_slot *)malloc(total * sizeof(*merged));
    size_t a = 0;
    size_t b = 0;
    size_t k;
    uint64_t prefix = 0;
    if (!merged)
    {
        return false;
    }
    qsort(p->recent, p->recent_count, sizeof(*p->recent), xu_slot_order);
    for (k = 0; k < total; ++k)
    {
        bool take_sorted;
        if (a == p->sorted_count)
        {
            take_sorted = false;
        }
        else if (b == p->recent_count)
        {
            take_sorted = true;
        }
        else
        {
            take_sorted = xu_slot_order(&p->sorted[a], &p->recent[b]) <= 0;
        }
        if (take_sorted)
        {
            merged[k] = p->sorted[a];
            ++a;
        }
        else
        {
            merged[k] = p->recent[b];
            ++b;
        }
        if (merged[k].end > prefix)
        {
            prefix = merged[k].end;
        }
        merged[k].prefix_end = prefix;
    }
    free(p->sorted);
    p->sorted = merged;
    p->sorted_count = total;
    p->recent_count = 0;
    return true;
}

static bool xu_index_add(xu_provider *p, xu_record *r)
{
    xu_slot *slot;
    size_t limit = 64;
    while (limit * limit < p->sorted_count)
    {
        limit *= 2;
    }
    if (p->recent_count >= limit && !xu_index_merge(p))
    {
        return false;
    }
    if (p->recent_count == p->recent_capacity)
    {
        size_t capacity = p->recent_capacity ? p->recent_capacity * 2 : 64;
        xu_slot *items = (xu_slot *)realloc(p->recent, capacity * sizeof(*items));
        if (!items)
        {
            return false;
        }
        p->recent = items;
        p->recent_capacity = capacity;
    }
    slot = &p->recent[p->recent_count];
    slot->start = r->info.range.start_rva;
    slot->end = r->info.range.end_rva;
    slot->prefix_end = 0;
    slot->seq = p->next_seq;
    slot->record = r;
    ++p->next_seq;
    ++p->recent_count;
    return true;
}

static bool xu_key_match(const xu_record *r, const xu_key *key)
{
    switch (key->type)
    {
        case XU_KEY_CFI:
            /* A row may span a region containing a higher-priority source or
             * FDE, so the row range alone never identifies a CFI record. */
            return r->info.kind == XXSYM_UNWIND_DWARF_CFI && r->info.eh_frame == key->eh_frame &&
                   r->info.fde == key->fde && key->pc >= r->info.range.start_rva && key->pc < r->info.range.end_rva;
        case XU_KEY_PE_LEAF:
            return r->leaf && key->pc == r->info.range.start_rva;
        case XU_KEY_PE_FUNCTION:
            return r->pe && r->pe->function.begin == key->function->begin &&
                   r->pe->function.end == key->function->end && r->pe->function.unwind == key->function->unwind;
        default:
            return r->info.kind == key->kind && r->info.range.start_rva == key->start &&
                   r->info.range.end_rva == key->end;
    }
}

static xu_record *xu_list_find(const xu_provider *p, const xu_key *key)
{
    xu_record *r;
    for (r = p->records; r; r = r->next)
    {
        if (xu_key_match(r, key))
        {
            return r;
        }
    }
    return NULL;
}

/* Cached record of the selected source identity, or NULL. Among the records
 * whose range contains key->pc at most one matches a key, because a record
 * is created only after this lookup missed. */
static xu_record *xu_cache_find(const xu_provider *p, const xu_key *key)
{
    size_t lo = 0;
    size_t hi = p->sorted_count;
    size_t k = p->recent_count;
    uint64_t pc = key->pc;
    if (p->index_failed)
    {
        return xu_list_find(p, key);
    }
    while (k)
    {
        const xu_slot *slot = &p->recent[k - 1];
        --k;
        if (pc >= slot->start && pc < slot->end && xu_key_match(slot->record, key))
        {
            return slot->record;
        }
    }
    while (lo < hi)
    {
        size_t mid = lo + (hi - lo) / 2;
        if (p->sorted[mid].start <= pc)
        {
            lo = mid + 1;
        }
        else
        {
            hi = mid;
        }
    }
    k = lo;
    while (k)
    {
        const xu_slot *slot = &p->sorted[k - 1];
        --k;
        if (slot->prefix_end <= pc)
        {
            break;
        }
        if (pc < slot->end && xu_key_match(slot->record, key))
        {
            return slot->record;
        }
    }
    /* Records with an empty range cannot be reached through the index. */
    return p->unindexed ? xu_list_find(p, key) : NULL;
}

static void xu_keep(xu_provider *p, xu_record *r)
{
    r->next = p->records;
    p->records = r;
    ++p->cached;
    if (r->info.range.end_rva <= r->info.range.start_rva)
    {
        ++p->unindexed;
    }
    if (!p->index_failed && !xu_index_add(p, r))
    {
        p->index_failed = true;
    }
}

static bool xu_cfi_key_b(const xx_qcfi_index *idx, const xx_qcfi_cie *cie)
{
    const uint8_t *p = idx->section.bytes + cie->offset;
    size_t at;
    if (cie->size < 9)
    {
        return false;
    }
    at = xu_uint(p, 4, idx->section.big_endian) == UINT32_MAX ? 21 : 9;
    for (; at < cie->size && p[at]; ++at)
    {
        if (p[at] == 'B')
        {
            return true;
        }
    }
    return false;
}

static bool xu_mips_fpr(xxsym_reg_desc d)
{
    return d.reg >= XXSYM_REG_MIPS_F0 && d.reg <= XXSYM_REG_MIPS_F31 && !d.bit_offset;
}

/* FR=1 view of one legacy 32-bit FPR column: DWARF 32+n names the low word
 * of the 64-bit register n (n even) or, for odd n, the high word of n-1. */
static xxsym_reg_desc xu_mips_fp64_half(xxsym_reg_desc d)
{
    unsigned n = (unsigned)(d.reg - XXSYM_REG_MIPS_F0);
    d.reg = (xxsym_reg)(XXSYM_REG_MIPS_F0 + (n & ~1u));
    d.bit_offset = (uint16_t)((n & 1u) ? 32u : 0u);
    d.bit_width = 32;
    return d;
}

/* o32 FR=1 (-mfp64): FPRs are 64 bits wide. GCC and LLVM describe a saved
 * 64-bit FPR n (even) as two 32-bit CFA_OFFSET halves: DWARF n names the low
 * word and n+1 the high word (at the lower offset on big-endian). Only such a
 * complete, adjacent pair proves the whole register and becomes one 64-bit
 * rule at the 8-byte slot start. Every other FPR column stays a 32-bit rule
 * for the half it names ({n, 0, 32} or {n-1, 32, 32}); the executor then
 * reports only that slice (an UNDEFINED half drops the whole register). */
static void xu_mips_fp64_rules(xu_record *r, bool big)
{
    bool removed[XX_QCFI_REGISTERS];
    bool merged[XX_QCFI_REGISTERS];
    size_t i, j, k = 0;
    memset(removed, 0, sizeof(removed));
    memset(merged, 0, sizeof(merged));
    for (i = 0; i < r->info.rule_count; ++i)
    {
        xxsym_unwind_rule *t = &r->rules[i];
        if (removed[i] || !xu_mips_fpr(t->target) || t->target.bit_width != 32 ||
            t->kind != XXSYM_RULE_CFA_OFFSET || ((unsigned)(t->target.reg - XXSYM_REG_MIPS_F0) & 1u))
        {
            continue;
        }
        for (j = 0; j < r->info.rule_count; ++j)
        {
            const xxsym_unwind_rule *h = &r->rules[j];
            if (j != i && !removed[j] && h->kind == XXSYM_RULE_CFA_OFFSET && !h->target.bit_offset &&
                h->target.bit_width == 32 && h->target.reg == (xxsym_reg)(t->target.reg + 1) &&
                (big ? t->offset >= INT64_MIN + 4 && h->offset == t->offset - 4
                     : t->offset <= INT64_MAX - 4 && h->offset == t->offset + 4))
            {
                if (big)
                {
                    t->offset = h->offset;
                }
                removed[j] = true;
                merged[i] = true;
                break;
            }
        }
    }
    for (i = 0; i < r->info.rule_count; ++i)
    {
        if (removed[i])
        {
            continue;
        }
        if (merged[i])
        {
            r->rules[i].target.bit_width = 64;
        }
        else
        {
            if (xu_mips_fpr(r->rules[i].target) && r->rules[i].target.bit_width == 32)
            {
                r->rules[i].target = xu_mips_fp64_half(r->rules[i].target);
            }
            if (r->rules[i].kind == XXSYM_RULE_REGISTER && xu_mips_fpr(r->rules[i].source) &&
                r->rules[i].source.bit_width == 32)
            {
                r->rules[i].source = xu_mips_fp64_half(r->rules[i].source);
            }
        }
        r->rules[k++] = r->rules[i];
    }
    r->info.rule_count = k;
}

static xxsym_status xu_cfi_info(xu_provider *p, unsigned slot, size_t fi, uint64_t pc, xxsym_unwind_info *out)
{
    xx_qcfi_index *idx = &p->cfi[slot];
    const xx_qcfi_fde *f = &idx->fdes[fi];
    const xx_qcfi_cie *c = &idx->cies[f->cie_index];
    xx_qcfi_budget b;
    xx_qcfi_row *row;
    xu_record *r;
    xu_key key;
    xxsym_status s;
    unsigned i;
    /* Source and FDE identity must be selected before consulting row caches.
     * A row may span a region containing a higher-priority source or FDE. */
    memset(&key, 0, sizeof(key));
    key.type = XU_KEY_CFI;
    key.pc = pc - p->meta.preferred_base;
    key.eh_frame = slot == 1;
    key.fde = idx->section.bytes + f->offset;
    r = xu_cache_find(p, &key);
    if (r)
    {
        *out = r->info;
        return XXSYM_OK;
    }
    b.operations = p->max_operations;
    b.stack = 64;
    b.cancel = p->cancel;
    b.user = p->user;
    row = (xx_qcfi_row *)malloc(sizeof(*row));
    if (!row)
    {
        return XXSYM_E_OUT_OF_MEMORY;
    }
    s = xu_status(xx_qcfi_row_at(idx, fi, pc, &b, row));
    if (p->cancel && p->cancel(p->user))
    {
        s = XXSYM_E_CANCELLED;
    }
    if (s != XXSYM_OK)
    {
        free(row);
        return s;
    }
    r = xu_new_record(p);
    if (!r)
    {
        free(row);
        return p->cached >= p->max_records ? XXSYM_E_LIMIT : XXSYM_E_OUT_OF_MEMORY;
    }
    r->cfi_cost = p->max_operations - b.operations;
    r->ra_signed = row->ra_signed;
    r->ra_key_b = row->ra_signed && p->meta.machine == XXSYM_MACHINE_ARM64 && xu_cfi_key_b(idx, c);
    r->info.kind = XXSYM_UNWIND_DWARF_CFI;
    if (row->begin < p->meta.preferred_base || row->end < p->meta.preferred_base)
    {
        s = XXSYM_E_BAD_FORMAT;
        goto fail;
    }
    r->info.range.start_rva = row->begin - p->meta.preferred_base;
    r->info.range.end_rva = row->end - p->meta.preferred_base;
    r->info.cfa_offset = row->cfa_offset;
    r->info.cfa_expression = row->cfa_expression;
    r->info.cfa_expression_size = row->cfa_expression_size;
    if (row->has_cfa && !row->cfa_expression)
    {
        s = xxsym_reg_from_dwarf(p->meta.machine, row->cfa_register, &r->info.cfa_register);
        if (s != XXSYM_OK)
        {
            goto fail;
        }
    }
    if (c->return_register > UINT32_MAX)
    {
        s = XXSYM_E_UNSUPPORTED;
        goto fail;
    }
    /* GCC's SEH target uses unwind column 32 for RIP in .debug_frame.
     * This is a CFI ABI convention, not the SysV DWARF register-32 mapping. */
    if (p->is_pe && p->meta.machine == XXSYM_MACHINE_X64 && c->return_register == 32)
    {
        r->info.return_register = xu_pc(p->meta.machine);
    }
    else
    {
        s = xxsym_reg_from_dwarf(p->meta.machine, (uint32_t)c->return_register, &r->info.return_register);
        if (s != XXSYM_OK)
        {
            goto fail;
        }
    }
    for (i = 0; i < XX_QCFI_REGISTERS; ++i)
    {
        if (row->rules[i].explicit_rule)
        {
            const xx_qcfi_rule *q = &row->rules[i];
            xxsym_unwind_rule *t = &r->rules[r->info.rule_count];
            if (i == c->return_register)
            {
                t->target = r->info.return_register;
            }
            else
            {
                s = xxsym_reg_from_dwarf(p->meta.machine, i, &t->target);
                if (s != XXSYM_OK)
                {
                    goto fail;
                }
            }
            t->kind = (xxsym_unwind_rule_kind)q->kind;
            t->offset = q->offset;
            t->expression = q->expression;
            t->expression_size = q->expression_size;
            if (q->kind == XX_QCFI_REGISTER)
            {
                s = xxsym_reg_from_dwarf(p->meta.machine, q->reg, &t->source);
                if (s != XXSYM_OK)
                {
                    goto fail;
                }
            }
            ++r->info.rule_count;
        }
    }
    if (p->mips_fp64 && p->meta.machine == XXSYM_MACHINE_MIPS32)
    {
        xu_mips_fp64_rules(r, p->meta.big_endian);
    }
    r->info.rules = r->rules;
    r->info.params_size = row->args_size;
    r->info.cie = idx->section.bytes + c->offset;
    r->info.cie_size = c->size;
    r->info.fde = idx->section.bytes + f->offset;
    r->info.fde_size = f->size;
    r->info.eh_frame = idx->section.eh_frame;
    r->info.signal_frame = c->signal_frame;
    if ((c->has_personality && c->personality < p->meta.preferred_base) ||
        (f->has_lsda && f->lsda < p->meta.preferred_base))
    {
        s = XXSYM_E_BAD_FORMAT;
        goto fail;
    }
    r->info.has_personality = c->has_personality;
    r->info.has_lsda = f->has_lsda;
    r->info.personality_rva = c->has_personality ? c->personality - p->meta.preferred_base : 0;
    r->info.lsda_rva = f->has_lsda ? f->lsda - p->meta.preferred_base : 0;
    r->personality_indirect = c->personality_indirect;
    r->lsda_indirect = f->lsda_indirect;
    xu_keep(p, r);
    *out = r->info;
    free(row);
    return XXSYM_OK;
fail:
    free(row);
    free(r);
    return s == XXSYM_E_NOT_FOUND ? XXSYM_E_UNSUPPORTED : s;
}

static xxsym_status xu_pe_info(xu_provider *p, uint64_t pc, xxsym_unwind_info *out)
{
    xx_qpe_function fn;
    xu_record *r;
    xu_key key;
    xx_qcfi_status q;
    size_t i;
    q = xx_qpe_find(&p->pe, pc, &fn);
    if (q == XX_QCFI_END && (p->meta.machine == XXSYM_MACHINE_X64 || p->meta.machine == XXSYM_MACHINE_ARM64))
    {
        bool executable = false;
        for (i = 0; i < p->pe.count; ++i)
        {
            const uint8_t *section = p->pe.bytes + p->pe.sections + i * 40;
            uint64_t va = xu_uint(section + 12, 4, false);
            uint64_t length = xu_uint(section + 8, 4, false);
            if ((xu_uint(section + 36, 4, false) & 0x20000000) && pc >= va && pc - va < length)
            {
                executable = true;
                break;
            }
        }
        if (!executable || !xx_qpe_rva(&p->pe, pc, 1))
        {
            return XXSYM_E_NOT_FOUND;
        }
        memset(&key, 0, sizeof(key));
        key.type = XU_KEY_PE_LEAF;
        key.pc = pc;
        r = xu_cache_find(p, &key);
        if (r)
        {
            *out = r->info;
            return XXSYM_OK;
        }
        r = xu_new_record(p);
        if (!r)
        {
            return p->cached >= p->max_records ? XXSYM_E_LIMIT : XXSYM_E_OUT_OF_MEMORY;
        }
        r->leaf = true;
        r->info.kind = p->meta.machine == XXSYM_MACHINE_X64 ? XXSYM_UNWIND_PE_X64 : XXSYM_UNWIND_PE_ARM64;
        r->info.range.start_rva = pc;
        r->info.range.end_rva = pc + 1;
        r->info.cfa_register = xu_sp(p->meta.machine);
        r->info.cfa_offset = p->meta.machine == XXSYM_MACHINE_X64 ? 8 : 0;
        r->info.return_register =
            p->meta.machine == XXSYM_MACHINE_X64 ? xu_pc(p->meta.machine) : xu_reg(XXSYM_REG_ARM64_X30, 64);
        xu_keep(p, r);
        *out = r->info;
        return XXSYM_OK;
    }
    if (q != XX_QCFI_OK)
    {
        return xu_status(q);
    }
    /* The cached record covers [fn.begin, fn.end), so it is indexed at fn.begin. */
    memset(&key, 0, sizeof(key));
    key.type = XU_KEY_PE_FUNCTION;
    key.pc = fn.begin;
    key.function = &fn;
    r = xu_cache_find(p, &key);
    if (r)
    {
        *out = r->info;
        return XXSYM_OK;
    }
    r = xu_new_record(p);
    if (!r)
    {
        return p->cached >= p->max_records ? XXSYM_E_LIMIT : XXSYM_E_OUT_OF_MEMORY;
    }
    r->pe = (xx_qpe_unwind *)malloc(sizeof(*r->pe));
    if (!r->pe)
    {
        free(r);
        return XXSYM_E_OUT_OF_MEMORY;
    }
    q = xx_qpe_decode(&p->pe, &fn, r->pe);
    if (q != XX_QCFI_OK)
    {
        free(r->pe);
        free(r);
        return xu_status(q);
    }
    r->image = &p->pe;
    r->lookup_pc = pc;
    r->info.kind = p->meta.machine == XXSYM_MACHINE_X64 ? XXSYM_UNWIND_PE_X64 : XXSYM_UNWIND_PE_ARM64;
    r->info.range.start_rva = fn.begin;
    r->info.range.end_rva = fn.end;
    r->info.unwind_bytes = r->pe->raw;
    r->info.unwind_size = r->pe->raw_size;
    r->info.chained = r->pe->chained;
    r->info.packed = r->pe->packed;
    r->info.handler_rva = r->pe->handler;
    r->info.has_handler = r->pe->handler != 0;
    r->info.prologue_size = r->pe->prologue_size;
    r->info.cfa_register = xu_sp(p->meta.machine);
    r->info.return_register = xu_pc(p->meta.machine);
    if (p->meta.machine == XXSYM_MACHINE_X64)
    {
        r->info.cfa_offset = 8;
        for (i = 0; i < r->pe->count; ++i)
        {
            const xx_qpe_code *c = &r->pe->codes[i];
            if (c->op == 0)
            {
                r->info.saved_regs_size += 8;
                r->info.frame_size += 8;
            }
            if (c->op == 1 || c->op == 2)
            {
                r->info.locals_size += c->operand;
                r->info.frame_size += c->operand;
            }
            if (c->op == 10)
            {
                r->info.signal_frame = true;
            }
        }
        r->info.cfa_offset += (int64_t)r->info.frame_size;
    }
    else if (r->pe->packed)
    {
        r->info.frame_size = (uint64_t)(fn.unwind >> 23) * 16;
    }
    xu_keep(p, r);
    *out = r->info;
    return XXSYM_OK;
}

static bool xu_pdb_range(xu_provider *p, uint32_t begin, uint32_t len, uint64_t pc, xxsym_range *r)
{
    uint64_t b;
    uint64_t e;
    if (!len || len - 1 > UINT32_MAX - begin)
    {
        return false;
    }
    b = xx_ms_pdb_addr_map_omap(p->map, begin);
    e = xx_ms_pdb_addr_map_omap(p->map, begin + len - 1);
    if (b == UINT64_MAX || e == UINT64_MAX || e < b || e - b != len - 1)
    {
        return false;
    }
    r->start_rva = b;
    r->end_rva = e + 1;
    return pc >= b && pc <= e;
}

/* Original selection over every frame-data record: the covering record with
 * the latest start (then the shortest range, then the first), and the
 * interval [left, right) on which the covering set cannot change. */
static size_t xu_frame_select_linear(xu_provider *p, uint64_t pc, xxsym_range *best_range, uint64_t *left, uint64_t *right)
{
    size_t i;
    size_t best = SIZE_MAX;
    xxsym_range range;
    *left = 0;
    *right = UINT64_MAX;
    best_range->start_rva = 0;
    best_range->end_rva = 0;
    for (i = 0; i < p->frames.frame_count; ++i)
    {
        const xx_ms_pdb_frame_data *f = &p->frames.frames[i];
        uint64_t begin = xx_ms_pdb_addr_map_omap(p->map, f->rva_start);
        if (!xu_pdb_range(p, f->rva_start, f->code_size, begin, &range))
        {
            continue;
        }
        /* Frame data describes overlapping states, including shrink-wrapped
         * register saves. The most recent starting state wins. Cache only the
         * interval on which the set of covering records cannot change. */
        if (range.start_rva <= pc && range.start_rva > *left)
        {
            *left = range.start_rva;
        }
        if (range.end_rva <= pc && range.end_rva > *left)
        {
            *left = range.end_rva;
        }
        if (range.start_rva > pc && range.start_rva < *right)
        {
            *right = range.start_rva;
        }
        if (range.end_rva > pc && range.end_rva < *right)
        {
            *right = range.end_rva;
        }
        if (pc >= range.start_rva && pc < range.end_rva &&
            (best == SIZE_MAX || range.start_rva > best_range->start_rva ||
             (range.start_rva == best_range->start_rva && range.end_rva < best_range->end_rva)))
        {
            best = i;
            *best_range = range;
        }
    }
    return best;
}

/* Original FPO selection: the first record (in table order) covering pc. */
static size_t xu_fpo_select_linear(xu_provider *p, uint64_t pc, xxsym_range *range)
{
    size_t i;
    for (i = 0; i < p->frames.fpo_count; ++i)
    {
        const xx_ms_pdb_fpo *f = &p->frames.fpo[i];
        if (xu_pdb_range(p, f->rva_start, f->proc_size, pc, range))
        {
            return i;
        }
    }
    return SIZE_MAX;
}

/* Frame spans: by start ascending, end descending, index descending, so a
 * backwards walk meets the latest start first and, within it, the shortest
 * range and then the lowest index. */
static int xu_frame_span_order(const void *left, const void *right)
{
    const xu_span *a = (const xu_span *)left;
    const xu_span *b = (const xu_span *)right;
    if (a->start != b->start)
    {
        return a->start < b->start ? -1 : 1;
    }
    if (a->end != b->end)
    {
        return a->end > b->end ? -1 : 1;
    }
    if (a->index != b->index)
    {
        return a->index > b->index ? -1 : 1;
    }
    return 0;
}

/* FPO spans: by start ascending, then index ascending. */
static int xu_fpo_span_order(const void *left, const void *right)
{
    const xu_span *a = (const xu_span *)left;
    const xu_span *b = (const xu_span *)right;
    if (a->start != b->start)
    {
        return a->start < b->start ? -1 : 1;
    }
    if (a->index != b->index)
    {
        return a->index < b->index ? -1 : 1;
    }
    return 0;
}

static int xu_bound_order(const void *left, const void *right)
{
    uint64_t a = *(const uint64_t *)left;
    uint64_t b = *(const uint64_t *)right;
    if (a != b)
    {
        return a < b ? -1 : 1;
    }
    return 0;
}

static void xu_span_prefix(xu_span *spans, size_t count)
{
    size_t i;
    uint64_t prefix = 0;
    for (i = 0; i < count; ++i)
    {
        if (spans[i].end > prefix)
        {
            prefix = spans[i].end;
        }
        spans[i].prefix_end = prefix;
    }
}

/* Validity of a record's mapped range does not depend on pc, so the valid
 * ranges are collected once and sorted. */
static bool xu_pdb_build_index(xu_provider *p)
{
    size_t i;
    xxsym_range range;
    size_t frames = p->frames.frame_count ? p->frames.frame_count : 1;
    size_t fpos = p->frames.fpo_count ? p->frames.fpo_count : 1;
    p->frame_spans = (xu_span *)malloc(frames * sizeof(*p->frame_spans));
    p->frame_bounds = (uint64_t *)malloc(frames * 2 * sizeof(*p->frame_bounds));
    p->fpo_spans = (xu_span *)malloc(fpos * sizeof(*p->fpo_spans));
    if (!p->frame_spans || !p->frame_bounds || !p->fpo_spans)
    {
        return false;
    }
    for (i = 0; i < p->frames.frame_count; ++i)
    {
        const xx_ms_pdb_frame_data *f = &p->frames.frames[i];
        uint64_t begin = xx_ms_pdb_addr_map_omap(p->map, f->rva_start);
        xu_span *span;
        if (!xu_pdb_range(p, f->rva_start, f->code_size, begin, &range))
        {
            continue;
        }
        span = &p->frame_spans[p->frame_span_count];
        span->start = range.start_rva;
        span->end = range.end_rva;
        span->index = i;
        ++p->frame_span_count;
        p->frame_bounds[p->frame_bound_count] = range.start_rva;
        p->frame_bounds[p->frame_bound_count + 1] = range.end_rva;
        p->frame_bound_count += 2;
    }
    for (i = 0; i < p->frames.fpo_count; ++i)
    {
        const xx_ms_pdb_fpo *f = &p->frames.fpo[i];
        uint64_t begin = xx_ms_pdb_addr_map_omap(p->map, f->rva_start);
        xu_span *span;
        if (!xu_pdb_range(p, f->rva_start, f->proc_size, begin, &range))
        {
            continue;
        }
        span = &p->fpo_spans[p->fpo_span_count];
        span->start = range.start_rva;
        span->end = range.end_rva;
        span->index = i;
        ++p->fpo_span_count;
    }
    qsort(p->frame_spans, p->frame_span_count, sizeof(*p->frame_spans), xu_frame_span_order);
    qsort(p->frame_bounds, p->frame_bound_count, sizeof(*p->frame_bounds), xu_bound_order);
    qsort(p->fpo_spans, p->fpo_span_count, sizeof(*p->fpo_spans), xu_fpo_span_order);
    xu_span_prefix(p->frame_spans, p->frame_span_count);
    xu_span_prefix(p->fpo_spans, p->fpo_span_count);
    return true;
}

/* Number of spans whose start is <= pc. */
static size_t xu_span_upper(const xu_span *spans, size_t count, uint64_t pc)
{
    size_t lo = 0;
    size_t hi = count;
    while (lo < hi)
    {
        size_t mid = lo + (hi - lo) / 2;
        if (spans[mid].start <= pc)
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

/* Same result as xu_frame_select_linear, from the sorted tables: left is the
 * largest boundary <= pc (at least 0), right the smallest boundary > pc. */
static size_t xu_frame_select_indexed(xu_provider *p, uint64_t pc, xxsym_range *best_range, uint64_t *left, uint64_t *right)
{
    size_t lo = 0;
    size_t hi = p->frame_bound_count;
    size_t k;
    *left = 0;
    *right = UINT64_MAX;
    best_range->start_rva = 0;
    best_range->end_rva = 0;
    while (lo < hi)
    {
        size_t mid = lo + (hi - lo) / 2;
        if (p->frame_bounds[mid] <= pc)
        {
            lo = mid + 1;
        }
        else
        {
            hi = mid;
        }
    }
    if (lo)
    {
        *left = p->frame_bounds[lo - 1];
    }
    if (lo < p->frame_bound_count)
    {
        *right = p->frame_bounds[lo];
    }
    k = xu_span_upper(p->frame_spans, p->frame_span_count, pc);
    while (k)
    {
        const xu_span *span = &p->frame_spans[k - 1];
        --k;
        if (span->prefix_end <= pc)
        {
            break;
        }
        if (pc < span->end)
        {
            best_range->start_rva = span->start;
            best_range->end_rva = span->end;
            return span->index;
        }
    }
    return SIZE_MAX;
}

/* Same result as xu_fpo_select_linear: the lowest-index covering record. */
static size_t xu_fpo_select_indexed(xu_provider *p, uint64_t pc, xxsym_range *range)
{
    size_t best = SIZE_MAX;
    size_t k = xu_span_upper(p->fpo_spans, p->fpo_span_count, pc);
    while (k)
    {
        const xu_span *span = &p->fpo_spans[k - 1];
        --k;
        if (span->prefix_end <= pc)
        {
            break;
        }
        if (pc < span->end && span->index < best)
        {
            best = span->index;
            range->start_rva = span->start;
            range->end_rva = span->end;
        }
    }
    return best;
}

static xxsym_status xu_pdb_info(xu_provider *p, uint64_t pc, xxsym_unwind_info *out)
{
    size_t chosen;
    xu_record *r;
    xu_key key;
    xxsym_range range;
    xxsym_range best_range;
    uint64_t left;
    uint64_t right;
    if (!p->pdb_index_built && !p->pdb_index_failed)
    {
        if (xu_pdb_build_index(p))
        {
            p->pdb_index_built = true;
        }
        else
        {
            p->pdb_index_failed = true;
        }
    }
    if (p->pdb_index_built)
    {
        chosen = xu_frame_select_indexed(p, pc, &best_range, &left, &right);
    }
    else
    {
        chosen = xu_frame_select_linear(p, pc, &best_range, &left, &right);
    }
    memset(&key, 0, sizeof(key));
    key.type = XU_KEY_PDB_RANGE;
    if (chosen != SIZE_MAX)
    {
        const xx_ms_pdb_frame_data *f = &p->frames.frames[chosen];
        /* The frame record is selected first; the cache is keyed by the
         * interval on which that selection holds. */
        key.kind = XXSYM_UNWIND_PDB_FRAMEDATA;
        key.pc = left;
        key.start = left;
        key.end = right;
        r = xu_cache_find(p, &key);
        if (r)
        {
            *out = r->info;
            return XXSYM_OK;
        }
        r = xu_new_record(p);
        if (!r)
        {
            return p->cached >= p->max_records ? XXSYM_E_LIMIT : XXSYM_E_OUT_OF_MEMORY;
        }
        r->info.kind = XXSYM_UNWIND_PDB_FRAMEDATA;
        r->info.range.start_rva = left;
        r->info.range.end_rva = right;
        r->info.locals_size = f->locals_size;
        r->info.params_size = f->params_size;
        r->info.saved_regs_size = f->saved_regs_size;
        r->info.frame_size = (uint64_t)f->locals_size + f->saved_regs_size;
        r->info.prologue_size = left - best_range.start_rva < f->prolog_size
                                    ? (uint32_t)(f->prolog_size - (left - best_range.start_rva))
                                    : 0;
        r->info.frame_program = f->program;
        r->frame_max_stack = f->max_stack_size;
        r->info.cfa_register = xu_sp(XXSYM_MACHINE_X86);
        r->info.return_register = xu_pc(XXSYM_MACHINE_X86);
        xu_keep(p, r);
        *out = r->info;
        return XXSYM_OK;
    }
    if (p->pdb_index_built)
    {
        chosen = xu_fpo_select_indexed(p, pc, &range);
    }
    else
    {
        chosen = xu_fpo_select_linear(p, pc, &range);
    }
    if (chosen != SIZE_MAX)
    {
        const xx_ms_pdb_fpo *f = &p->frames.fpo[chosen];
        key.kind = XXSYM_UNWIND_PDB_FPO;
        key.pc = range.start_rva;
        key.start = range.start_rva;
        key.end = range.end_rva;
        r = xu_cache_find(p, &key);
        if (r)
        {
            *out = r->info;
            return XXSYM_OK;
        }
        r = xu_new_record(p);
        if (!r)
        {
            return p->cached >= p->max_records ? XXSYM_E_LIMIT : XXSYM_E_OUT_OF_MEMORY;
        }
        r->info.kind = XXSYM_UNWIND_PDB_FPO;
        r->info.range = range;
        r->info.locals_size = (uint64_t)f->locals_dwords * 4;
        r->info.params_size = (uint64_t)f->params_dwords * 4;
        r->info.saved_regs_size = f->saved_regs;
        r->info.frame_size = r->info.locals_size + r->info.saved_regs_size;
        r->info.prologue_size = f->prolog_size;
        r->info.use_bp = f->use_bp != 0;
        r->info.frame_type = f->frame_type;
        r->info.cfa_register = f->frame_type == 3 ? xu_reg(XXSYM_REG_X86_RBP, 32) : xu_sp(XXSYM_MACHINE_X86);
        r->info.cfa_offset = f->frame_type == 3 ? 8 : (int64_t)r->info.frame_size + 4;
        r->info.return_register = xu_pc(XXSYM_MACHINE_X86);
        xu_keep(p, r);
        *out = r->info;
        return XXSYM_OK;
    }
    return XXSYM_E_NOT_FOUND;
}

static xx_qcfi_status xu_find_cfi(xu_provider *p, unsigned slot, uint64_t pc, size_t *index)
{
    const xx_qcfi_index *cfi = &p->cfi[slot];
    if (slot == 1 && p->eh_references)
    {
        uint64_t frame;
        uint64_t fde;
        xx_qcfi_status status = xx_qcfi_hdr_find(&p->hdr, pc, &frame, &fde);
        if (status == XX_QCFI_OK && frame == cfi->section.address && fde >= frame && fde - frame < cfi->section.size)
        {
            size_t lo = 0;
            size_t hi = cfi->fde_count;
            size_t offset = (size_t)(fde - frame);
            while (lo < hi)
            {
                size_t mid = lo + (hi - lo) / 2;
                if (p->eh_references[mid].offset < offset)
                {
                    lo = mid + 1;
                }
                else
                {
                    hi = mid;
                }
            }
            if (lo < cfi->fde_count && p->eh_references[lo].offset == offset)
            {
                const xx_qcfi_fde *candidate = &cfi->fdes[p->eh_references[lo].index];
                if (pc >= candidate->begin && pc < candidate->end)
                {
                    *index = p->eh_references[lo].index;
                    return XX_QCFI_OK;
                }
            }
        }
        /* The header is an optional accelerator. Missing, stale, unsupported
         * or invalid entries fall back to the validated complete FDE index. */
    }
    return xx_qcfi_find(cfi, pc, index);
}

static xxsym_status xu_info(void *state, uint64_t pc, xxsym_unwind_info *out)
{
    xu_provider *p = (xu_provider *)state;
    unsigned i;
    if (p->cancel && p->cancel(p->user))
    {
        return XXSYM_E_CANCELLED;
    }
    for (i = 0; i < 2; ++i)
    {
        size_t fi;
        uint64_t link;
        if (pc > UINT64_MAX - p->meta.preferred_base)
        {
            return XXSYM_E_BAD_FORMAT;
        }
        link = pc + p->meta.preferred_base;
        if (xu_find_cfi(p, i, link, &fi) == XX_QCFI_OK)
        {
            return xu_cfi_info(p, i, fi, link, out);
        }
    }
    if (p->is_pe && p->meta.machine != XXSYM_MACHINE_X86 &&
        p->meta.machine != XXSYM_MACHINE_MIPS32 && p->meta.machine != XXSYM_MACHINE_MIPS64)
    {
        xxsym_status status = xu_pe_info(p, pc, out);
        if (status != XXSYM_E_NOT_FOUND)
        {
            return status;
        }
    }
    if (p->pdb)
    {
        return xu_pdb_info(p, pc, out);
    }
    return XXSYM_E_NOT_FOUND;
}

static const xxsym_backend_vtable xu_vtable = {.struct_size = sizeof(xxsym_backend_vtable),
                                               .abi_version = XXSYM_QUERY_ABI_VERSION,
                                               .source = XXSYM_SOURCE_UNWIND,
                                               .close = xu_close,
                                               .unwind_info = xu_info};

static xxsym_status xu_open_pe(xu_provider *p)
{
    size_t i;
    xx_qcfi_status q = xx_qpe_open(p->bytes, p->size, &p->pe);
    if (q != XX_QCFI_OK)
    {
        return xu_status(q);
    }
    p->is_pe = true;
    p->meta.machine = xu_machine(p->pe.machine);
    p->meta.address_size = p->meta.machine == XXSYM_MACHINE_X64 || p->meta.machine == XXSYM_MACHINE_ARM64 ? 8 : 4;
    p->meta.preferred_base = p->pe.image_base;
    p->meta.image_size = p->pe.image_size;
    for (i = 0; i < p->pe.count; ++i)
    {
        xx_qpe_section s;
        unsigned slot;
        xx_qcfi_section c;
        q = xx_qpe_section_at(&p->pe, i, &s);
        if (q != XX_QCFI_OK)
        {
            return xu_status(q);
        }
        if (!strcmp(s.name, ".debug_frame") || !strcmp(s.name, ".zdebug_frame"))
        {
            slot = 0;
        }
        else if (!strcmp(s.name, ".eh_frame"))
        {
            slot = 1;
        }
        else
        {
            continue;
        }
        if (p->cfi[slot].section.bytes)
        {
            return XXSYM_E_BAD_FORMAT;
        }
        memset(&c, 0, sizeof(c));
        c.bytes = s.bytes;
        c.size = s.virtual_size && s.virtual_size < s.size ? s.virtual_size : s.size;
        c.address = p->pe.image_base + s.rva;
        c.text_base = p->pe.image_base;
        c.data_base = p->pe.image_base;
        c.address_size = p->meta.address_size;
        c.eh_frame = slot == 1;
        if (s.name[1] == 'z')
        {
            xx_dwarf *d = xx_dwarf_open(p->device, NULL);
            uint64_t n = 0;
            const uint8_t *raw = d ? xx_dwarf_get_section_data(d, XX_DWARF_SECTION_FRAME, &n) : NULL;
            if (!raw || !n || n > 512u * 1024u * 1024u)
            {
                xx_dwarf_free(d);
                return XXSYM_E_BAD_FORMAT;
            }
            p->cfi_owned[slot] = (uint8_t *)xx_mem_alloc((size_t)n);
            if (!p->cfi_owned[slot])
            {
                xx_dwarf_free(d);
                return XXSYM_E_OUT_OF_MEMORY;
            }
            memcpy(p->cfi_owned[slot], raw, (size_t)n);
            xx_dwarf_free(d);
            c.bytes = p->cfi_owned[slot];
            c.size = (size_t)n;
        }
        q = xx_qcfi_open(&c, p->max_records, &p->cfi[slot]);
        if (q != XX_QCFI_OK)
        {
            return xu_status(q);
        }
    }
    return XXSYM_OK;
}

static int xu_compare_fde_references(const void *left, const void *right)
{
    const xu_fde_reference *a = (const xu_fde_reference *)left;
    const xu_fde_reference *b = (const xu_fde_reference *)right;
    return a->offset < b->offset ? -1 : a->offset > b->offset ? 1 : 0;
}

static xxsym_status xu_open_elf(xu_provider *p)
{
    xx_elf *e;
    unsigned i;
    uint64_t low = UINT64_MAX;
    uint64_t high = 0;
    xx_qcfi_status q;
    xxsym_status status = XXSYM_OK;
    static const char *const names[] = {".debug_frame", ".eh_frame", ".eh_frame_hdr"};
    if (p->size < 4 || memcmp(p->bytes, "\177ELF", 4))
    {
        return XXSYM_E_NOT_FOUND;
    }
    e = xx_elf_create(p->device, 0);
    if (!e)
    {
        return XXSYM_E_OUT_OF_MEMORY;
    }
    if (!xx_elf_check_is_valid(&e->format, NULL) || !xx_elf_handle_base_info(&e->format, NULL))
    {
        xx_elf_free(e);
        return XXSYM_E_BAD_FORMAT;
    }
    p->meta.machine = xu_machine(e->machine);
    p->meta.address_size = e->elf_class == 2 ? 8 : 4;
    if ((e->machine == 8 || e->machine == 10) && (e->elf_class == 2 || (e->flags & UINT32_C(0x20)) ||
        (e->flags & UINT32_C(0xf000)) == UINT32_C(0x2000) ||
        (e->flags & UINT32_C(0xf000)) == UINT32_C(0x4000)))
    {
        p->meta.machine = XXSYM_MACHINE_MIPS64;
    }
    p->meta.big_endian = e->data_encoding == 2;
    p->mips_fp64 = p->meta.machine == XXSYM_MACHINE_MIPS32 && xxsym_s_elf_mips_fp64(p->bytes, p->size);
    if (e->section_header_count > p->max_records)
    {
        status = XXSYM_E_LIMIT;
        goto done;
    }
    for (i = 0; i < e->program_header_count; ++i)
    {
        const xx_elf_program_header *h = &e->program_headers[i];
        if (h->type != 1)
        {
            continue;
        }
        if (h->virtual_address < low)
        {
            low = h->virtual_address;
        }
        if (h->memory_size > UINT64_MAX - h->virtual_address)
        {
            status = XXSYM_E_BAD_FORMAT;
            goto done;
        }
        if (h->virtual_address + h->memory_size > high)
        {
            high = h->virtual_address + h->memory_size;
        }
    }
    p->meta.preferred_base = low == UINT64_MAX ? 0 : low;
    p->meta.image_size = high >= p->meta.preferred_base ? high - p->meta.preferred_base : 0;
    for (i = 0; i < 3; ++i)
    {
        xx_qcfi_section s;
        memset(&s, 0, sizeof(s));
        q = xx_qcfi_elf_section(e, names[i], p->size, p->max_records, &p->cfi_owned[i], &s.size, &s.address);
        if (q == XX_QCFI_END)
        {
            continue;
        }
        if (q != XX_QCFI_OK)
        {
            status = xu_status(q);
            goto done;
        }
        s.bytes = p->cfi_owned[i];
        s.address_size = p->meta.address_size;
        s.big_endian = p->meta.big_endian;
        s.text_base = p->meta.preferred_base;
        s.data_base = i == 2 ? s.address : p->meta.preferred_base;
        s.eh_frame = i == 1;
        if (i == 2)
        {
            p->hdr = s;
        }
        else
        {
            size_t k;
            q = xx_qcfi_open(&s, p->max_records, &p->cfi[i]);
            if (q != XX_QCFI_OK)
            {
                status = xu_status(q);
                goto done;
            }
            for (k = 0; k < p->cfi[i].fde_count; ++k)
            {
                if (p->cfi[i].fdes[k].end >= p->meta.preferred_base &&
                    p->cfi[i].fdes[k].end - p->meta.preferred_base > p->meta.image_size)
                {
                    p->meta.image_size = p->cfi[i].fdes[k].end - p->meta.preferred_base;
                }
            }
        }
    }
    if (p->hdr.bytes && p->cfi[1].fde_count)
    {
        size_t k;
        size_t count = p->cfi[1].fde_count;
        if (count > SIZE_MAX / sizeof(*p->eh_references))
        {
            status = XXSYM_E_LIMIT;
            goto done;
        }
        p->eh_references = (xu_fde_reference *)malloc(count * sizeof(*p->eh_references));
        if (!p->eh_references)
        {
            status = XXSYM_E_OUT_OF_MEMORY;
            goto done;
        }
        for (k = 0; k < count; ++k)
        {
            p->eh_references[k].offset = p->cfi[1].fdes[k].offset;
            p->eh_references[k].index = k;
        }
        qsort(p->eh_references, count, sizeof(*p->eh_references), xu_compare_fde_references);
    }
    if (!p->cfi[0].fde_count && !p->cfi[1].fde_count)
    {
        status = XXSYM_E_NOT_FOUND;
    }
done:
    xx_elf_free(e);
    return status;
}

static xxsym_status xu_load_pdb_frames(xu_provider *p)
{
    p->names = xx_ms_pdb_names_open(p->pdb);
    p->map = xx_ms_pdb_addr_map_open(p->pdb);
    if (!p->map)
    {
        return XXSYM_E_OUT_OF_MEMORY;
    }
    if (!xx_ms_pdb_get_frame_info(p->pdb, p->names, &p->frames))
    {
        return XXSYM_E_BAD_FORMAT;
    }
    if (p->frames.frame_count > p->max_records || p->frames.fpo_count > p->max_records - p->frames.frame_count)
    {
        return XXSYM_E_LIMIT;
    }
    return p->frames.frame_count || p->frames.fpo_count ? XXSYM_OK : XXSYM_E_NOT_FOUND;
}

static xxsym_status xu_open_pdb(xu_provider *p)
{
    xx_ms_pdb_dbi_info dbi;
    if (p->size < 24 ||
        (memcmp(p->bytes, "Microsoft C/C++ MSF", 19) && memcmp(p->bytes, "Microsoft C/C++ program", 22)))
    {
        return XXSYM_E_NOT_FOUND;
    }
    p->pdb = xx_ms_pdb_open(p->device, NULL);
    if (!p->pdb)
    {
        return XXSYM_E_BAD_FORMAT;
    }
    dbi = xx_ms_pdb_get_dbi_info(p->pdb);
    p->meta.machine = xu_machine(dbi.machine);
    p->meta.address_size = p->meta.machine == XXSYM_MACHINE_X86 ? 4 : 8;
    if (p->meta.machine != XXSYM_MACHINE_X86)
    {
        return XXSYM_E_NOT_FOUND;
    }
    return xu_load_pdb_frames(p);
}

static const char *xu_basename(const char *path)
{
    const char *base = path;
    for (; *path; ++path)
    {
        if (*path == '/' || *path == '\\')
        {
            base = path + 1;
        }
    }
    return base;
}

/* The first error among rejected implicit companion candidates is the one
 * reported when no candidate yields a matching PDB. */
static xxsym_status xu_pending_error(xxsym_status pending, xxsym_status error)
{
    if (pending != XXSYM_OK)
    {
        return pending;
    }
    return error;
}

static xxsym_status xu_pe_pdb(xu_provider *p, const xxsym_backend_input *input, const xxsym_module_options *options)
{
    xx_pe *pe;
    xx_pe_codeview_info cv;
    const char *base;
    size_t prefix;
    size_t i;
    xxsym_status pending = XXSYM_OK;
    if (p->meta.machine != XXSYM_MACHINE_X86)
    {
        return XXSYM_OK;
    }
    pe = xx_pe_create(p->device, 0);
    if (!pe)
    {
        return XXSYM_E_OUT_OF_MEMORY;
    }
    if (!xx_pe_get_codeview_info(pe, &cv))
    {
        xx_pe_free(pe);
        return XXSYM_OK;
    }
    xx_pe_free(pe);
    base = xu_basename(cv.pdb_path);
    prefix = input->path ? (size_t)(xu_basename(input->path) - input->path) : 0;
    if (options->debug_search_path_count > p->max_records || options->debug_search_path_count > SIZE_MAX - 3)
    {
        return XXSYM_E_LIMIT;
    }
    for (i = 0; i < options->debug_search_path_count + 3; ++i)
    {
        char path[4096];
        int length;
        xx_io_device *device;
        xxsym_input_image *image = NULL;
        int64_t size;
        uint8_t signature[14];
        xx_ms_pdb *pdb;
        xx_ms_pdb_info info;
        xx_ms_pdb_dbi_info dbi;
        char guid[40];
        bool matches;
        bool explicit_path = i == 0;
        xxsym_status status;
        xxsym_status error = XXSYM_OK;
        if (p->cancel && p->cancel(p->user))
        {
            return XXSYM_E_CANCELLED;
        }
        if (i == 0)
        {
            if (!options->debug_path)
            {
                continue;
            }
            length = snprintf(path, sizeof(path), "%s", options->debug_path);
        }
        else if (i == 1)
        {
            if (!input->path || prefix >= sizeof(path))
            {
                continue;
            }
            length = snprintf(path, sizeof(path), "%.*s%s", (int)prefix, input->path, base);
        }
        else if (i == 2)
        {
            length = snprintf(path, sizeof(path), "%s", cv.pdb_path);
        }
        else
        {
            if (!options->debug_search_paths[i - 3])
            {
                continue;
            }
            length = snprintf(path, sizeof(path), "%s/%s", options->debug_search_paths[i - 3], base);
        }
        if (length <= 0 || (size_t)length >= sizeof(path) || !xxsym_s_companion_path(path, options))
        {
            continue;
        }
        /* Explicit fails, implicit continues. The caller's debug_path must
         * be usable: when it cannot be opened or is oversized or corrupt,
         * open fails with that error. A bad implicit candidate must not hide
         * a valid one later in the search order: its error is remembered and
         * reported only if no candidate matches. A candidate that is not a
         * PDB, or is the PDB of another image, is skipped in both cases. */
#ifdef _WIN32
        /* Preserve the pre-image unwind policy: a non-UTF-8 explicit path
         * fails with IO; an implicit CodeView candidate is skipped. Portable
         * PDB uses xx_io's ACP fallback, as before. */
        if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, NULL, 0))
        {
            if (explicit_path) return XXSYM_E_IO;
            continue;
        }
#endif
        status = xxsym_input_cached_file(p->image, path, options, &image);
        if (status != XXSYM_OK && status != XXSYM_E_NOT_FOUND)
        {
            if (explicit_path || status == XXSYM_E_OUT_OF_MEMORY || status == XXSYM_E_CANCELLED)
                return status;
            if (status == XXSYM_E_LIMIT || status == XXSYM_E_BAD_FORMAT)
                pending = xu_pending_error(pending, status);
            continue;
        }
        /* A symbol provider's retained snapshot is reusable. Unwind alone
         * streams only the required PDB streams, as before shared images. */
        device = image ? xx_io_mem_open_ro(xxsym_input_bytes(image), xxsym_input_size(image))
                       : xx_io_file_open(path, "rb");
        if (!device)
        {
            xxsym_input_release(image);
            if (image) return XXSYM_E_OUT_OF_MEMORY;
            if (explicit_path) return XXSYM_E_IO;
            continue;
        }
        pdb = NULL;
        size = xx_io_get_size(device);
        if (size < 0)
        {
            error = XXSYM_E_IO;
        }
        else if ((uint64_t)size > options->max_input_bytes)
        {
            error = XXSYM_E_LIMIT;
        }
        /* The 14-byte prefix only selects MSF candidates; xx_ms_pdb_open
         * validates the complete MSF 2.00/7.00 signature. */
        else if (size < (int64_t)sizeof(signature) || !xx_io_read_at(device, 0, signature, sizeof(signature)) ||
                 memcmp(signature, "Microsoft C/C++", sizeof(signature)))
        {
            xx_io_close(device);
            xxsym_input_release(image);
            continue;
        }
        else
        {
            pdb = xx_ms_pdb_open(device, NULL);
            if (!pdb)
            {
                error = XXSYM_E_BAD_FORMAT;
            }
        }
        if (error != XXSYM_OK)
        {
            xx_io_close(device);
            xxsym_input_release(image);
            if (explicit_path)
            {
                return error;
            }
            if (error == XXSYM_E_LIMIT || error == XXSYM_E_BAD_FORMAT)
                pending = xu_pending_error(pending, error);
            continue;
        }
        info = xx_ms_pdb_get_pdb_info(pdb);
        dbi = xx_ms_pdb_get_dbi_info(pdb);
        matches = false;
        if (cv.signature == XX_PE_CODEVIEW_SIGNATURE_RSDS && info.guid &&
            xx_pe_codeview_guid_to_string(cv.guid, true, guid, sizeof(guid)))
        {
            matches = !strcmp(info.guid, guid);
        }
        else if (cv.signature == XX_PE_CODEVIEW_SIGNATURE_NB10)
        {
            matches = info.signature == cv.nb10_signature;
        }
        if (!matches || dbi.age != cv.age || xu_machine(dbi.machine) != XXSYM_MACHINE_X86)
        {
            xx_ms_pdb_close(pdb);
            xx_io_close(device);
            xxsym_input_release(image);
            continue;
        }
        p->pdb = pdb;
        p->pdb_device = device;
        p->pdb_image = image;
        xx_ms_pdb_set_strict(pdb, true);
        status = xu_load_pdb_frames(p);
        return status == XXSYM_E_NOT_FOUND ? XXSYM_OK : status;
    }
    return pending;
}

static xxsym_status xu_pdb_peer(xu_provider *p, const xxsym_backend_input *input, const xxsym_module_options *o)
{
    static const char *const exts[] = {".exe", ".dll", ".sys", ".ocx"};
    size_t i;
    size_t n;
    char *path;
    char *dot;
    xx_ms_pdb_info pi = xx_ms_pdb_get_pdb_info(p->pdb);
    if (input->kind != XXSYM_INPUT_FILE || !input->path)
    {
        return XXSYM_OK;
    }
    n = strlen(input->path);
    if (n > SIZE_MAX - 5)
    {
        return XXSYM_E_LIMIT;
    }
    path = (char *)malloc(n + 5);
    if (!path)
    {
        return XXSYM_E_OUT_OF_MEMORY;
    }
    memcpy(path, input->path, n + 1);
    dot = strrchr(path, '.');
    if (!dot)
    {
        dot = path + n;
    }
    for (i = 0; i < 4; ++i)
    {
        xx_io_device *mem;
        size_t sz;
        const uint8_t *bytes;
        xxsym_input_image *image = NULL;
        xxsym_status status;
        xx_pe *pe;
        xx_pe_codeview_info cv;
        char guid[40];
        bool matches = false;
        memcpy(dot, exts[i], 5);
        if (!xxsym_s_companion_path(path, o))
        {
            continue;
        }
        if (p->cancel && p->cancel(p->user))
        {
            free(path);
            return XXSYM_E_CANCELLED;
        }
        status = xxsym_input_file(p->image, path, o, &image);
        if (status != XXSYM_OK)
        {
            if (status == XXSYM_E_OUT_OF_MEMORY || status == XXSYM_E_CANCELLED)
            {
                free(path);
                return status;
            }
            continue;
        }
        sz = xxsym_input_size(image);
        bytes = xxsym_input_bytes(image);
        mem = xx_io_mem_open_ro(bytes, (size_t)sz);
        if (!mem)
        {
            xxsym_input_release(image);
            free(path);
            return XXSYM_E_OUT_OF_MEMORY;
        }
        pe = xx_pe_create(mem, 0);
        if (pe && xx_pe_get_codeview_info(pe, &cv) && cv.age == xx_ms_pdb_get_dbi_info(p->pdb).age)
        {
            if (cv.signature == XX_PE_CODEVIEW_SIGNATURE_RSDS && pi.guid &&
                xx_pe_codeview_guid_to_string(cv.guid, true, guid, sizeof(guid)))
            {
                matches = !strcmp(pi.guid, guid);
            }
            else if (cv.signature == XX_PE_CODEVIEW_SIGNATURE_NB10)
            {
                matches = cv.nb10_signature == pi.signature;
            }
        }
        if (pe)
        {
            xx_pe_free(pe);
        }
        if (mem)
        {
            xx_io_close(mem);
        }
        if (matches && xx_qpe_open(bytes, (size_t)sz, &p->pe) == XX_QCFI_OK && p->pe.machine == 0x14c)
        {
            p->peer_image = image;
            p->has_peer = true;
            p->meta.preferred_base = p->pe.image_base;
            p->meta.image_size = p->pe.image_size;
            break;
        }
        xxsym_input_release(image);
    }
    free(path);
    return XXSYM_OK;
}

xxsym_status xxsym_unwind_query_open(const xxsym_backend_input *input, const xxsym_module_options *o,
                                     xxsym_backend *out)
{
    xu_provider *p;
    xxsym_status s;
    if (!input || !o || !out)
    {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    memset(out, 0, sizeof(*out));
    p = (xu_provider *)calloc(1, sizeof(*p));
    if (!p)
    {
        return XXSYM_E_OUT_OF_MEMORY;
    }
    p->max_records = o->max_records;
    p->max_operations = o->max_expression_operations ? o->max_expression_operations : 100000;
    p->cancel = o->cancel;
    p->user = o->user;
    p->meta.struct_size = sizeof(p->meta);
    s = xxsym_input_acquire(input, o, &p->image);
    if (s != XXSYM_OK)
        goto fail;
    xxsym_input_provider_open(p->image, XXSYM_SOURCE_UNWIND);
    p->bytes = xxsym_input_bytes(p->image);
    p->size = xxsym_input_size(p->image);
    p->device = xx_io_mem_open_ro(p->bytes, p->size);
    if (!p->device)
    {
        s = XXSYM_E_OUT_OF_MEMORY;
        goto fail;
    }
    s = xu_open_pe(p);
    if (s == XXSYM_E_NOT_FOUND)
    {
        s = xu_open_elf(p);
    }
    if (s == XXSYM_E_NOT_FOUND)
    {
        s = xu_open_pdb(p);
    }
    if (s != XXSYM_OK)
    {
        goto fail;
    }
    if (p->is_pe)
    {
        s = xu_pe_pdb(p, input, o);
        if (s != XXSYM_OK)
        {
            goto fail;
        }
    }
    else if (p->pdb)
    {
        s = xu_pdb_peer(p, input, o);
        if (s != XXSYM_OK)
        {
            goto fail;
        }
    }
    if (p->meta.machine == XXSYM_MACHINE_UNKNOWN)
    {
        s = XXSYM_E_UNSUPPORTED;
        goto fail;
    }
    out->vtable = &xu_vtable;
    out->state = p;
    out->info = p->meta;
    p->cancel = NULL;
    p->user = NULL;
    return XXSYM_OK;
fail:
    xu_close(p);
    return s;
}
