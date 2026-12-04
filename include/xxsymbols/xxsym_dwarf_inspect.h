/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#ifndef XXSYMBOLS_DWARF_INSPECT_H
#define XXSYMBOLS_DWARF_INSPECT_H
#include "xxsymbols/xxsym_defs.h"
#include "xxfclib/formats/executable/dwarf/xx_dwarf.h"
#ifdef __cplusplus
extern "C" {
#endif
typedef struct xxsym_dwarf_line_program {
    uint64_t offset;
    uint16_t version;
    size_t unit_index; /* (size_t)-1 when no compilation unit references it */
    size_t file_start;
    size_t file_count;
    size_t row_start;
    size_t row_count;
} xxsym_dwarf_line_program;

/* Owned arrays. Zero initialize before first build; release with index_free.
 * CSR parents are DIE indices followed by one root parent per unit.
 * Build replaces existing contents; failure leaves a zeroed result. */
typedef struct xxsym_dwarf_index {
    uint64_t section_count;
    uint64_t total_size;
    uint64_t unit_count;
    uint64_t cu_count;
    uint64_t tu_count;
    uint32_t max_version;
    uint64_t abbrev_count;
    uint64_t die_count;
    uint64_t line_file_count;
    uint64_t line_row_count;
    uint64_t source_file_count;
    uint64_t unhandled_relocs;
    bool has_valid_lines;
    bool big_endian;
    xxsym_dwarf_line_program *line_programs;
    size_t line_program_count;
    size_t *lp_file_indices;
    size_t *lp_row_indices;
    uint64_t *lp_file_numbers; /* encoded local file indexes, indexed like lp_file_indices */
    size_t *child_starts; /* CSR: DIE parents followed by one root parent per unit */
    uint32_t *child_indices;
} xxsym_dwarf_index;
typedef bool (*xxsym_dwarf_index_progress_fn)(void *user, const char *status, size_t current, size_t total);
typedef struct xxsym_dwarf_index_options {
    xxsym_cancel_fn cancelled;
    xxsym_dwarf_index_progress_fn progress;
    void *user;
} xxsym_dwarf_index_options;
XXSYM_API bool xxsym_dwarf_index_build(const xx_dwarf *dwarf, xxsym_dwarf_index *index,
                                      const xxsym_dwarf_index_options *options);
XXSYM_API void xxsym_dwarf_index_free(xxsym_dwarf_index *index);
XXSYM_API const char *xxsym_dwarf_tag_name(uint64_t tag, char *buf, size_t cap);
XXSYM_API const char *xxsym_dwarf_attr_name(uint64_t attr, char *buf, size_t cap);
XXSYM_API const char *xxsym_dwarf_form_name(uint64_t form, char *buf, size_t cap);
XXSYM_API const char *xxsym_dwarf_lang_name(uint64_t lang, char *buf, size_t cap);
XXSYM_API const char *xxsym_dwarf_encoding_name(uint64_t enc, char *buf, size_t cap);
XXSYM_API const char *xxsym_dwarf_unit_type_name(uint16_t version, uint8_t ut);
XXSYM_API const char *xxsym_dwarf_section_name(uint32_t section_id);
XXSYM_API const char *xxsym_dwarf_value_kind_name(xx_dwarf_value_kind_t kind);
XXSYM_API void xxsym_dwarf_format_attr_value(const xx_dwarf *dwarf, const xx_dwarf_attribute *attr, char *buf, size_t cap);
XXSYM_API uint64_t xxsym_dwarf_unit_language(const xx_dwarf *dwarf, const xx_dwarf_unit *unit);
#ifdef __cplusplus
}
#endif
#endif
