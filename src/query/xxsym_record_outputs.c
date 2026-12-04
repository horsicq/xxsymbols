/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "xxsym_sized.h"
#define REGISTER_OUTPUT(name, legacy) \
xxsym_status name(xxsym_machine machine, uint32_t number, xxsym_reg_desc_ex *out) \
{ \
    xxsym_reg_desc_ex value = {0}; \
    xxsym_status status; \
    if (!xxsym_sized_valid(out, XXSYM_REG_DESC_EX_SIZE_V3)) \
        return XXSYM_E_INVALID_ARGUMENT; \
    status = legacy(machine, number, &value.value); \
    xxsym_sized_copy(out, &value, sizeof(value)); \
    return status; \
}
REGISTER_OUTPUT(xxsym_reg_from_codeview_sized, xxsym_reg_from_codeview)
REGISTER_OUTPUT(xxsym_reg_from_dwarf_sized, xxsym_reg_from_dwarf)
xxsym_status xxsym_reg_table_entry_sized(xxsym_machine m, bool dwarf, size_t i, xxsym_reg_mapping_ex *out)
{
    xxsym_reg_mapping_ex value = {0};
    xxsym_status status;
    if (!xxsym_sized_valid(out, XXSYM_REG_MAPPING_EX_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    status = xxsym_reg_table_entry(m, dwarf, i, &value.value);
    xxsym_sized_copy(out, &value, sizeof(value));
    return status;
}
xxsym_status xxsym_location_get_piece_ex(const xxsym_location *location, size_t i, xxsym_location_piece_ex *out)
{
    xxsym_location_piece_ex value = {0};
    xxsym_status status = XXSYM_OK;
    if (!xxsym_sized_valid(out, XXSYM_LOCATION_PIECE_EX_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    if (!location || location->struct_size != sizeof(*location) || (location->piece_count && !location->pieces))
        status = XXSYM_E_INVALID_ARGUMENT;
    else if (i >= location->piece_count)
        status = XXSYM_E_NOT_FOUND;
    else
        value.value = location->pieces[i];
    xxsym_sized_copy(out, &value, sizeof(value));
    return status;
}
xxsym_status xxsym_loc_list_get_range_ex(const xxsym_loc_list *list, size_t i, xxsym_loc_range_ex *out)
{
    xxsym_loc_range_ex value = {0};
    xxsym_status status = XXSYM_OK;
    if (!xxsym_sized_valid(out, XXSYM_LOC_RANGE_EX_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    if (!list || (list->count && !list->items))
        status = XXSYM_E_INVALID_ARGUMENT;
    else if (i >= list->count)
        status = XXSYM_E_NOT_FOUND;
    else
        value.value = list->items[i];
    xxsym_sized_copy(out, &value, sizeof(value));
    return status;
}
xxsym_status xxsym_variable_get_locations_ex(const xxsym_variable *variable, xxsym_loc_list_ex *out)
{
    xxsym_loc_list_ex value = {0};
    if (!xxsym_sized_valid(out, XXSYM_LOC_LIST_EX_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    if (variable)
        value.value = variable->locations;
    xxsym_sized_copy(out, &value, sizeof(value));
    return variable ? XXSYM_OK : XXSYM_E_INVALID_ARGUMENT;
}
xxsym_status xxsym_module_get_func_range_ex(xxsym_module *m, xxsym_symbol_id id, size_t i, xxsym_range_ex *out)
{
    xxsym_range_ex value = {0};
    xxsym_func_info function = {0};
    xxsym_status status;
    if (!xxsym_sized_valid(out, XXSYM_RANGE_EX_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    status = id ? xxsym_module_get_func_by_id(m, id, &function) : XXSYM_E_NOT_FOUND;
    if (status == XXSYM_OK && i >= function.range_count)
        status = XXSYM_E_NOT_FOUND;
    if (status == XXSYM_OK)
        value.value = function.ranges[i];
    xxsym_sized_copy(out, &value, sizeof(value));
    return status;
}
