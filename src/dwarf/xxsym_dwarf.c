/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "xxsymbols/xxsym_dwarf.h"
#include "../query/dwarf/xxsym_dwarf_document_private.h"
#include <stdio.h>
#include <string.h>
bool xxsym_dwarf_supported_container(const uint8_t *magic)
{
    if (!magic) return false;
    uint32_t little = (uint32_t)magic[0] | ((uint32_t)magic[1] << 8) | ((uint32_t)magic[2] << 16) | ((uint32_t)magic[3] << 24);
    uint32_t big = ((uint32_t)magic[0] << 24) | ((uint32_t)magic[1] << 16) | ((uint32_t)magic[2] << 8) | (uint32_t)magic[3];

    if ((magic[0] == 0x7fU) && (magic[1] == 'E') && (magic[2] == 'L') && (magic[3] == 'F')) {
        return true;
    }
    if ((little == 0xfeedfaceUL) || (little == 0xfeedfacfUL) || (little == 0xcefaedfeUL) || (little == 0xcffaedfeUL)) {
        return true; /* Mach-O thin, either endianness */
    }
    if ((big == 0xcafebabeUL) || (big == 0xcafebabfUL) || (big == 0xbebafecaUL) || (big == 0xbfbafecaUL)) {
        return true; /* fat Mach-O */
    }
    if ((magic[0] == 'M') && (magic[1] == 'Z')) {
        return true; /* PE image */
    }
    return false;
}


xx_dwarf *xxsym_dwarf_open_device(xx_io_device *device, bool qt_compat, xx_pd_struct *pd)
{
    uint8_t magic[4];
    xx_dwarf_open_status status;
    if (!device || xx_io_seek64(device, 0, SEEK_SET) < 0) return NULL;
    if (qt_compat) {
        size_t count = xx_io_read(device, magic, 4);
        xx_io_seek64(device, 0, SEEK_SET);
        if (count != 4 || !xxsym_dwarf_supported_container(magic)) return NULL;
        return xx_dwarf_open_unrelocated_checked(device, pd, &status);
    }
    return xx_dwarf_open_checked(device, pd, &status);
}
xx_dwarf *xxsym_dwarf_open_file(const char *path, bool qt_compat, xx_pd_struct *pd)
{
    xx_io_device *device = path ? xx_io_file_open(path, "rb") : NULL;
    xx_dwarf *dwarf = device ? xxsym_dwarf_open_device(device, qt_compat, pd) : NULL;
    if (device) xx_io_close(device);
    if (dwarf && !qt_compat && !xxsym_dwarf_complete_document(dwarf, path, pd)) {
        xx_dwarf_free(dwarf);
        dwarf = NULL;
    }
    return dwarf;
}
void xxsym_dwarf_get_info(const xx_dwarf *dwarf, xxsym_dwarf_info *out)
{
    uint64_t i;
    uint32_t section;
    if (!out) return;
    memset(out, 0, sizeof(*out));
    if (!dwarf) return;
    for (i = 0; i < xx_dwarf_get_number_of_units(dwarf); i++) {
        const xx_dwarf_unit *unit = xx_dwarf_get_unit(dwarf, i);
        if (!unit) continue;
        if (unit->version > out->max_version) out->max_version = unit->version;
        if (unit->section == XX_DWARF_SECTION_TYPES || unit->unit_type == 2 || unit->unit_type == 6) out->type_units++;
        else out->compile_units++;
        if (!out->producer && unit->producer) out->producer = unit->producer;
        if (!out->display_producer && unit->producer && unit->producer[0]) out->display_producer = unit->producer;
    }
    for (section = 0; section < XX_DWARF_SECTION_COUNT; section++) {
        uint64_t size = 0;
        if (xx_dwarf_get_section_data(dwarf, section, &size)) {
            out->section_count++;
            out->section_bytes += size;
        }
    }
    out->die_count = xx_dwarf_get_number_of_dies(dwarf);
    out->line_rows = xx_dwarf_get_number_of_line_rows(dwarf);
}
bool xxsym_dwarf_prepare_header(const xx_dwarf *dwarf, const xxsym_dwarf_ctype_options *options,
                               xxsym_dwarf_ctype *model, xxsym_dwarf_metrics *metrics)
{
    size_t i;
    if (!metrics || !model || !dwarf) return false;
    memset(metrics, 0, sizeof(*metrics));
    if (!xxsym_dwarf_ctype_build(dwarf, options, model)) return false;
    metrics->units = xx_dwarf_get_number_of_units(dwarf);
    metrics->dies = xx_dwarf_get_number_of_dies(dwarf);
    for (i = 1; i < model->db.count; i++) if (model->db.items[i].is_valid) metrics->mapped++;
    metrics->roots = model->root_count;
    metrics->pointer_size = model->pointer_size;
    metrics->source_language = model->source_language;
    metrics->big_endian = model->big_endian;
    metrics->merged = model->merged_types;
    metrics->dynamic = model->dynamic_locations;
    metrics->opaque = model->opaque_types;
    metrics->unresolved_references = model->unresolved_references;
    metrics->unknown_lower_bounds = model->unknown_lower_bounds;
    return true;
}
uint16_t xxsym_dwarf_line_program_version(const xx_dwarf *dwarf, uint64_t offset)
{
    uint64_t size = 0, pos;
    bool big;
    const uint8_t *data;
    if (!dwarf) return 0;
    data = xx_dwarf_get_section_data(dwarf, XX_DWARF_SECTION_LINE, &size);
    if (!data || offset > size || size - offset < 6u) return 0;
    pos = offset + ((data[offset] == 255 && data[offset + 1] == 255 &&
                    data[offset + 2] == 255 && data[offset + 3] == 255) ? 12u : 4u);
    if (pos > size || size - pos < 2u) return 0;
    big = xx_dwarf_is_big_endian(dwarf);
    return big ? (uint16_t)((uint16_t)data[pos] * 256u + data[pos + 1u]) :
                 (uint16_t)((uint16_t)data[pos + 1u] * 256u + data[pos]);
}
void xxsym_dwarf_header_default_options(xxsym_ctype_language language, xxsym_ctype_header_options *writer)
{
    if (!writer) return;
    memset(writer, 0, sizeof(*writer));
    writer->language = language;
    writer->abi = language == XXSYM_CTYPE_LANGUAGE_CLASSES ? XXSYM_CTYPE_ABI_ITANIUM : XXSYM_CTYPE_ABI_MSVC;
    writer->layout_checks = true;
    writer->guard = "XXDW_EXPORT_H";
    writer->generator_name = "dwarfripperc";
    writer->generator_version = XXFCLIB_VERSION_STRING;
    writer->identity = "DWARF types";
    writer->input_format_name = "DWARF";
    writer->explicit_layout_name = "--compilable=cpp";
    writer->names.macro_prefix = "XXDW";
    writer->names.ident_prefix = "xxdw";
    writer->preamble = "\n// Explicit DWARF layout. Define @MACRO@_LAYOUT_CHECKS to enable sizeof/offsetof checks.\n\n";
    if (language == XXSYM_CTYPE_LANGUAGE_CLASSES)
        writer->preamble = "\n// Native Itanium classes. Define @MACRO@_LAYOUT_CHECKS for layout checks.\n"
                           "// Nonvirtual base checks also run during optimized compilation.\n"
                           "// Virtual-base and bit-field predictions are checked by compile_gate.py.\n\n";
}
bool xxsym_dwarf_write_header(const xxsym_dwarf_ctype *model, xx_io_device *device, const xxsym_ctype_header_options *options)
{
    xxsym_ctype_header_options writer;
    if (!model || !device || !options) return false;
    writer = *options;
    writer.pointer_size = model->pointer_size;
    writer.big_endian = model->big_endian;
    return xxsym_ctype_write_header(&model->db, device, model->roots, model->root_count, &writer);
}
