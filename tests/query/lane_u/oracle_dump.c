/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
/* Included by the registered lane-U test, keeping central CMake frozen. */
static int ut_dump_index(const char *name, const xx_qcfi_section *section)
{
    xx_qcfi_index idx;
    xx_qcfi_status s;
    size_t i;
    xx_qcfi_row *row = (xx_qcfi_row *)malloc(sizeof(*row));
    if (!row)
    {
        return 2;
    }
    s = xx_qcfi_open(section, 1000000, &idx);
    if (s != XX_QCFI_OK)
    {
        printf("ERROR\t%s\topen\t%d\n", name, (int)s);
        free(row);
        return 1;
    }
    for (i = 0; i < idx.cie_count; ++i)
    {
        const xx_qcfi_cie *c = &idx.cies[i];
        printf("C\t%s\t%zx\t%u\t%" PRIu64 "\t%" PRId64 "\t%" PRIu64 "\n", name, c->offset, c->version,
               c->code_alignment, c->data_alignment, c->return_register);
    }
    for (i = 0; i < idx.fde_count; ++i)
    {
        const xx_qcfi_fde *f = &idx.fdes[i];
        uint64_t pc = f->begin;
        size_t rows = 0;
        printf("F\t%s\t%zx\t%" PRIx64 "\t%" PRIx64 "\n", name, f->offset, f->begin, f->end);
        while (pc < f->end)
        {
            xx_qcfi_budget b;
            unsigned j;
            b.operations = 100000;
            b.stack = 64;
            b.cancel = NULL;
            b.user = NULL;
            s = xx_qcfi_row_at(&idx, i, pc, &b, row);
            if (s != XX_QCFI_OK)
            {
                printf("ERROR\t%s\trow\t%d\t%zx\t%" PRIx64 "\n", name, (int)s, f->offset, pc);
                break;
            }
            printf("R\t%s\t%zx\t%" PRIx64 "\t", name, f->offset, row->begin);
            if (!row->has_cfa)
            {
                printf("ZERO");
            }
            else if (row->cfa_expression)
            {
                printf("exp");
            }
            else
            {
                printf("%u%+" PRId64, row->cfa_register, row->cfa_offset);
            }
            for (j = 0; j < XX_QCFI_REGISTERS; ++j)
            {
                if (row->rules[j].explicit_rule)
                {
                    const xx_qcfi_rule *r = &row->rules[j];
                    printf("\t%u:", j);
                    switch (r->kind)
                    {
                        case XX_QCFI_UNDEFINED:
                            printf("u");
                            break;
                        case XX_QCFI_SAME:
                            printf("s");
                            break;
                        case XX_QCFI_OFFSET:
                            printf("c%+" PRId64, r->offset);
                            break;
                        case XX_QCFI_VALUE_OFFSET:
                            printf("v%+" PRId64, r->offset);
                            break;
                        case XX_QCFI_REGISTER:
                            printf("r%u", r->reg);
                            break;
                        case XX_QCFI_EXPRESSION:
                            printf("exp");
                            break;
                        default:
                            printf("vexp");
                            break;
                    }
                }
            }
            putchar('\n');
            if (row->end <= pc || ++rows > 100000)
            {
                s = XX_QCFI_BAD;
                break;
            }
            pc = row->end;
        }
        if (s != XX_QCFI_OK)
        {
            xx_qcfi_close(&idx);
            free(row);
            return 1;
        }
    }
    xx_qcfi_close(&idx);
    free(row);
    return 0;
}

static int ut_dump_cfi(const char *path)
{
    xx_io_device *d = xx_io_file_open(path, "rb");
    uint8_t sig[4];
    int rc = 0;
    if (!d)
    {
        return 2;
    }
    if (!xx_io_read_at(d, 0, sig, 4))
    {
        xx_io_close(d);
        return 2;
    }
    if (!memcmp(sig, "\177ELF", 4))
    {
        xx_elf *e = xx_elf_create(d, 0);
        unsigned i;
        static const char *const names[] = {".debug_frame", ".eh_frame"};
        if (!e || !xx_elf_check_is_valid(&e->format, NULL) || !xx_elf_handle_base_info(&e->format, NULL))
        {
            xx_elf_free(e);
            xx_io_close(d);
            return 2;
        }
        for (i = 0; i < 2; ++i)
        {
            xx_qcfi_section s;
            uint8_t *owned = NULL;
            xx_qcfi_status q;
            memset(&s, 0, sizeof(s));
            q = xx_qcfi_elf_section(e, names[i], 512u * 1024u * 1024u, 1000000, &owned, &s.size, &s.address);
            if (q == XX_QCFI_END)
            {
                continue;
            }
            if (q != XX_QCFI_OK)
            {
                printf("ERROR\t%s\tload\t%d\n", names[i], (int)q);
                rc = 1;
                continue;
            }
            s.bytes = owned;
            s.address_size = e->elf_class == 2 ? 8 : 4;
            s.big_endian = e->data_encoding == 2;
            s.eh_frame = i == 1;
            rc |= ut_dump_index(names[i], &s);
            xx_mem_free(owned);
        }
        xx_elf_free(e);
    }
    else if (sig[0] == 'M' && sig[1] == 'Z')
    {
        int64_t n = xx_io_get_size(d);
        uint8_t *bytes;
        xx_qpe_image pe;
        size_t i;
        if (n < 0 || (uint64_t)n > 512u * 1024u * 1024u)
        {
            xx_io_close(d);
            return 2;
        }
        bytes = (uint8_t *)malloc((size_t)n);
        if (!bytes)
        {
            xx_io_close(d);
            return 2;
        }
        if (!xx_io_read_at(d, 0, bytes, (size_t)n) || xx_qpe_open(bytes, (size_t)n, &pe) != XX_QCFI_OK)
        {
            free(bytes);
            xx_io_close(d);
            return 2;
        }
        for (i = 0; i < pe.count; ++i)
        {
            xx_qpe_section sec;
            xx_qcfi_section s;
            bool eh;
            if (xx_qpe_section_at(&pe, i, &sec) != XX_QCFI_OK)
            {
                rc = 1;
                break;
            }
            eh = !strcmp(sec.name, ".eh_frame");
            if (!eh && strcmp(sec.name, ".debug_frame") && strcmp(sec.name, ".zdebug_frame"))
            {
                continue;
            }
            memset(&s, 0, sizeof(s));
            s.bytes = sec.bytes;
            s.size = sec.virtual_size < sec.size ? sec.virtual_size : sec.size;
            s.eh_frame = eh;
            s.address_size = pe.machine == 0x8664 ? 8 : 4;
            s.address = pe.image_base + sec.rva;
            s.text_base = pe.image_base;
            s.data_base = pe.image_base;
            if (sec.name[1] == 'z')
            {
                xx_dwarf *dw = xx_dwarf_open(d, NULL);
                uint64_t sz = 0;
                const uint8_t *b = dw ? xx_dwarf_get_section_data(dw, XX_DWARF_SECTION_FRAME, &sz) : NULL;
                if (!b || sz > SIZE_MAX)
                {
                    rc = 1;
                }
                else
                {
                    s.bytes = b;
                    s.size = (size_t)sz;
                    rc |= ut_dump_index(".debug_frame", &s);
                }
                xx_dwarf_free(dw);
            }
            else
            {
                rc |= ut_dump_index(sec.name, &s);
            }
        }
        free(bytes);
    }
    else
    {
        rc = 3;
    }
    xx_io_close(d);
    return rc;
}

static int ut_dump_pe(const char *path)
{
    xx_io_device *d = xx_io_file_open(path, "rb");
    int64_t n;
    uint8_t *bytes;
    xx_qpe_image pe;
    xx_qpe_unwind *u;
    size_t i;
    int rc = 0;
    if (!d)
    {
        return 2;
    }
    n = xx_io_get_size(d);
    if (n < 0 || (uint64_t)n > 512u * 1024u * 1024u)
    {
        xx_io_close(d);
        return 2;
    }
    bytes = (uint8_t *)malloc((size_t)n);
    u = (xx_qpe_unwind *)malloc(sizeof(*u));
    if (!bytes || !u)
    {
        free(bytes);
        free(u);
        xx_io_close(d);
        return 2;
    }
    if (!xx_io_read_at(d, 0, bytes, (size_t)n) || xx_qpe_open(bytes, (size_t)n, &pe) != XX_QCFI_OK)
    {
        free(bytes);
        free(u);
        xx_io_close(d);
        return 2;
    }
    printf("PE\t%04x\t%" PRIx64 "\n", pe.machine, pe.image_base);
    for (i = 0; i < 1000000; ++i)
    {
        xx_qpe_function f;
        xx_qcfi_status s = xx_qpe_function_at(&pe, i, &f);
        size_t j;
        if (s == XX_QCFI_END || s == XX_QCFI_UNSUPPORTED)
        {
            break;
        }
        if (s != XX_QCFI_OK)
        {
            printf("ERROR\tentry\t%zu\t%d\n", i, (int)s);
            rc = 1;
            break;
        }
        s = xx_qpe_decode(&pe, &f, u);
        if (s != XX_QCFI_OK)
        {
            printf("ERROR\tdecode\t%x\t%d\n", f.begin, (int)s);
            rc = 1;
            continue;
        }
        printf("P\t%x\t%x\t%x\t%u\t%u\t%u\t%zu\n", f.begin, f.end, f.unwind, u->version, u->flags, u->prologue_size,
               u->count);
        for (j = 0; j < u->count; ++j)
        {
            const xx_qpe_code *c = &u->codes[j];
            printf("O\t%x\t%u\t%u\t%u\t%u\n", f.begin, c->code_offset, c->op, c->op == 3 ? c->frame_reg : c->info,
                   c->op == 3 ? (unsigned)c->frame_offset * 16 : c->operand);
        }
        if (pe.machine == 0xaa64 && !u->packed)
        {
            for (j = 0; j < u->arm_code_size;)
            {
                xx_qpe_arm_code c;
                s = xx_qpe_arm_decode_at(u->arm_codes, u->arm_code_size, j, &c);
                if (s != XX_QCFI_OK)
                {
                    printf("ERROR\tarmcode\t%x\t%zu\t%d\n", f.begin, j, (int)s);
                    rc = 1;
                    break;
                }
                printf("A\t%x\t%zu\t%u\t%u\t%u\t%u\t%u\t%u\t%u\t%u\t%u\t", f.begin, j, c.op, c.reg, c.reg2, c.count,
                       c.width, c.floating ? 1 : 0, c.offset, c.allocation, c.preindexed ? 1 : 0);
                {
                    size_t k;
                    for (k = 0; k < c.size; ++k)
                    {
                        printf("%02x", u->arm_codes[j + k]);
                    }
                }
                putchar('\n');
                j += c.size;
            }
        }
    }
    free(bytes);
    free(u);
    xx_io_close(d);
    return rc;
}
