/* SPDX-License-Identifier: MIT */
bool xxsym_pdb_dump_parse_sections(const char *csv, uint32_t *mask)
{
    const char *cursor = csv;
    uint32_t result = 0;
    if (!mask) return false;
    while (cursor && *cursor) {
        const char *end = strchr(cursor, ',');
        size_t length = end ? (size_t)(end - cursor) : strlen(cursor);
        uint32_t bit;
        bool found = false;
        for (bit = 1; bit && (bit & XX_MS_PDB_DUMP_ALL); bit <<= 1) {
            const char *section = xx_ms_pdb_dump_section_name(bit);
            if (section && strlen(section) == length && !strncmp(section, cursor, length)) {
                result |= bit; found = true; break;
            }
        }
        if (!found) return false;
        cursor += length;
        if (*cursor == ',') cursor++;
    }
    *mask = result;
    return true;
}
