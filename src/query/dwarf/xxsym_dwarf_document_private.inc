/* Ctype export needs the same split type contexts as query consumers. A raw
 * device has no companion path; the file/session entry points supply it here.
 * Legacy Qt-compatible declaration export retains its raw reader semantics. */
static bool dw_document_cancel(void *user)
{
    return xx_pd_is_stopped(user);
}
bool xxsym_dwarf_complete_document(xx_dwarf *reader, const char *path, xx_pd_struct *pd)
{
    xxsym_backend_input input = {0};
    xxsym_backend instance = {0};
    xxsym_module_options options;
    dw_state *state, *part;
    uint64_t i;
    bool split = false, ok = true;
    for (i = 0; i < xx_dwarf_get_number_of_units(reader); i++)
    {
        const xx_dwarf_unit *unit = xx_dwarf_get_unit(reader, i);
        const xx_dwarf_die *root = xx_dwarf_get_die(reader, unit->die_index);
        if (unit->unit_type == 4 || xx_dwarf_find_die_attribute(reader, root, XX_DW_AT_GNU_DWO_NAME) ||
            xx_dwarf_find_die_attribute(reader, root, XX_DW_AT_DWO_NAME)) split = true;
    }
    if (!split) return true;
    if (xx_pd_is_stopped(pd)) return false;
    (void)xxsym_module_default_options(&options);
    options.cancel = dw_document_cancel;
    options.user = pd;
    input.kind = XXSYM_INPUT_FILE; input.path = path;
    if (dw_open_context(&input, &options, &instance, true)) return false;
    state = instance.state;
    /* Preserve historical answers for split files without attached TUs. The
     * document bridge is needed only for the new signature-type contexts. */
    split = xx_dwarf_has_imports(state->dwarf);
    for (part = state->parts; part && !split; part = part->next)
        split = xx_dwarf_has_imports(part->dwarf);
    if (!split) {
        xxsym_s_close(state);
        return true;
    }
    part = state;
    do
    {
        for (i = 0; ok && i < xx_dwarf_get_number_of_units(part->dwarf); i++)
            {
                const xx_dwarf_unit *unit = xx_dwarf_get_unit(part->dwarf, i);
                /* The raw main-image CUs are already present, but newly
                 * imported primary TUs must be composed as well. Existing
                 * signatures keep their original first definition. */
                if (part == state && !state->line_dwarf && unit->unit_type != 2 && unit->unit_type != 6) continue;
                if (xx_pd_is_stopped(pd) || xx_dwarf_import_unit(reader, part->dwarf, i,
                        options.max_records, options.max_input_bytes)) ok = false;
            }
        part = part == state ? state->parts : part->next;
    } while (ok && part);
    if (ok && xx_dwarf_imports_to_info(reader, options.max_input_bytes)) ok = false;
    xxsym_s_close(state);
    return ok;
}
