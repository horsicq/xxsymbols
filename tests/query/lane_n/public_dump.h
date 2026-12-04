/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
/* Oracle-facing code uses only public module queries and public records. */
typedef struct public_dump_context {
    const char *file;
    uint32_t line;
    const xxsym_il_metadata *metadata;
    uint32_t *max_lines;
} public_dump_context;

static xxsym_status dump_public_point(void *user, const xxsym_il_sequence_point *p)
{
    public_dump_context *c = (public_dump_context *)user;
    if (!c->file && !p->line.is_hidden)
    {
        for (size_t i = 0; i < c->metadata->document_count; ++i)
            if (!strcmp(c->metadata->documents[i].file, p->line.file) && c->max_lines[i] < p->line.line_end)
                c->max_lines[i] = p->line.line_end;
    }
    printf("%s\t", c->file ? "R" : "P");
    texthex(stdout, c->file ? c->file : p->line.file);
    printf("\t%u\t%u\t%u\t%u\t%u\t%u\t%u\t%u\t%d\n", c->file ? c->line : p->line.line,
           p->method_token & 0xffffffu, p->il_offset, p->end_il_offset, p->line.line,
           p->line.column, p->line.line_end, p->line.column_end, p->line.is_hidden ? 1 : 0);
    return XXSYM_OK;
}

static int dump_public(const char *path)
{
    xxsym_module_options options;
    xxsym_module *module = NULL;
    xxsym_il_metadata metadata;
    size_t scope_row = 0;
    uint32_t *max_lines;
    public_dump_context forward = {0};
    CHECK(xxsym_module_default_options(&options) == XXSYM_OK);
    options.source_mask = XXSYM_SOURCE_BIT(XXSYM_SOURCE_PORTABLE_PDB);
    CHECK(xxsym_module_open_file(path, &options, &module) == XXSYM_OK);
    CHECK(xxsym_module_il_get_metadata(module, &metadata) == XXSYM_OK);
    CHECK(metadata.struct_size == sizeof(metadata));
    max_lines = (uint32_t *)calloc(metadata.document_count + 1, sizeof(*max_lines));
    CHECK(max_lines != NULL);
    forward.metadata = &metadata;
    forward.max_lines = max_lines;
    for (size_t i = 0; i < metadata.document_count; ++i)
    {
        const xxsym_il_document_info *d = metadata.documents + i;
        printf("D\t%u\t", d->document_id);
        texthex(stdout, d->file);
        putchar('\t');
        hex(stdout, d->hash_algorithm, 16);
        putchar('\t');
        hex(stdout, d->language, 16);
        putchar('\t');
        hex(stdout, d->checksum.data, d->checksum.size);
        printf("\t%d\t", d->has_embedded_source ? 1 : 0);
        hex(stdout, d->embedded_source.data, d->embedded_source.size);
        putchar('\n');
    }
    for (size_t i = 0; i < metadata.local_count; ++i)
    {
        const xxsym_il_local_details *v = metadata.locals + i;
        uint32_t row = (uint32_t)(XXSYM_ID_LOCAL(v->id) & 0xffffffu);
        CHECK(XXSYM_ID_SOURCE(v->id) == XXSYM_SOURCE_PORTABLE_PDB);
        if (v->is_constant)
        {
            printf("K\t%u\t", row);
            texthex(stdout, v->name);
            putchar('\t');
            hex(stdout, v->signature.data, v->signature.size);
            printf("\nQ\t%u\t%u\t", row, v->value_type);
            hex(stdout, v->value.data, v->value.size);
        }
        else
        {
            printf("V\t%u\t%u\t%u\t", row, v->attributes, v->slot);
            texthex(stdout, v->name);
        }
        putchar('\n');
    }
    for (size_t i = 0; i < metadata.import_scope_count; ++i)
    {
        const xxsym_il_import_scope_info *s = metadata.import_scopes + i;
        printf("I\t%u\t%u\n", s->id, s->parent_id);
        for (size_t j = 0; j < s->count; ++j)
        {
            const xxsym_il_import *d = s->imports + j;
            printf("J\t%u\t%zu\t%u\t%u\t%u\t", s->id, j, d->kind, d->assembly_reference_token, d->type_token);
            hex(stdout, d->alias.data, d->alias.size);
            putchar('\t');
            hex(stdout, d->target_namespace.data, d->target_namespace.size);
            putchar('\n');
        }
    }
    for (size_t i = 0; i < metadata.method_count; ++i)
    {
        const xxsym_il_method_details *d = metadata.methods + i;
        xxsym_il_method_info m;
        CHECK(xxsym_module_il_get_method(module, d->method_token, &m) == XXSYM_OK);
        CHECK(m.scope_count == d->scope_count);
        if (d->has_body_length)
            printf("L\t%u\t%u\n", d->method_token & 0xffffffu, d->body_length);
        printf("M\t%u\t%u\t%u\n", d->method_token & 0xffffffu,
               m.kickoff_method_token & 0xffffffu, m.move_next_method_token & 0xffffffu);
        CHECK(xxsym_module_il_enum_sequence_points(module, d->method_token, dump_public_point, &forward) == XXSYM_OK);
        for (size_t j = 0; j < m.scope_count; ++j)
        {
            const xxsym_il_scope *s = m.scopes + j;
            size_t variables = 0;
            size_t constants = 0;
            for (size_t k = 0; k < s->variable_count; ++k)
            {
                const xxsym_variable *v = s->variables + k;
                bool joined = false;
                for (size_t n = 0; n < metadata.local_count; ++n)
                {
                    const xxsym_il_local_details *local = metadata.locals + n;
                    if (local->id == v->id)
                    {
                        CHECK(!strcmp(local->name, v->name));
                        CHECK(local->is_constant == (v->kind == XXSYM_VAR_CONSTANT));
                        if (!local->is_constant)
                            CHECK(local->slot == v->locations.items[0].location.il_slot);
                        joined = true;
                        break;
                    }
                }
                CHECK(joined);
                if (v->kind == XXSYM_VAR_CONSTANT)
                    ++constants;
                else
                    ++variables;
            }
            printf("S\t%zu\t%u\t%u\t%u\t%u\t%zu\t%zu\n", ++scope_row, d->method_token & 0xffffffu,
                   d->scope_import_ids[j], s->start_il_offset, s->end_il_offset, variables, constants);
        }
        for (size_t j = 0; j < d->hoisted_scope_count; ++j)
            printf("H\t%u\t%zu\t%u\t%u\n", d->method_token & 0xffffffu, j,
                   d->hoisted_scopes[j].start_il_offset, d->hoisted_scopes[j].end_il_offset);
        for (size_t j = 0; j < m.async_step_count; ++j)
            printf("W\t%u\t%zu\t%u\t%u\t%u\n", d->method_token & 0xffffffu, j,
                   m.async_steps[j].yield_offset, m.async_steps[j].resume_offset,
                   m.async_steps[j].resume_method_token & 0xffffffu);
    }
    printf("SL\t");
    hex(stdout, metadata.source_link.data, metadata.source_link.size);
    putchar('\n');
    /* Query all starting and ending source lines, and neighbors, independently
     * of the API's own results. The Python oracle checks complete hit sets. */
    for (size_t i = 0; i < metadata.document_count; ++i)
    {
        const char *file = metadata.documents[i].file;
        CHECK(max_lines[i] < 1000000u);
        for (uint32_t line = 1; line <= max_lines[i] + 1; ++line)
        {
            public_dump_context context = {0};
            context.file = file;
            context.line = line;
            xxsym_status status = xxsym_module_il_line_to_ranges(module, file, line, dump_public_point, &context);
            CHECK(status == XXSYM_OK || status == XXSYM_E_NOT_FOUND);
        }
    }
    free(max_lines);
    CHECK(xxsym_module_release(module) == XXSYM_OK);
    return 0;
}
