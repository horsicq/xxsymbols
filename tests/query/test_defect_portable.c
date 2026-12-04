/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "../../src/query/portable/xxsym_portable_query.c"
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); return 1; } } while (0)
int main(int argc, char **argv)
{
    char image[4096], path[4096];
    const uint8_t *bytes;
    xxsym_input_image *image_bytes = NULL;
    size_t size;
    xx_qp_file parsed = {0};
    xx_qp_pe pe = {0};
    portable_state state = {0};
    xxsym_backend_input input = {0};
    xxsym_module_options options;
    xxsym_status status;
    if (argc != 3)
    {
        return 2;
    }
    (void)xxsym_module_default_options(&options);
    (void)snprintf(path, sizeof(path), "%s/valid.pdb", argv[2]);
    {
        FILE *file = fopen(path, "rb");
        if (!file)
        {
            puts("Portable PDB sample unavailable.");
            return 77;
        }
        fclose(file);
    }
    CHECK(xxsym_input_file(NULL, path, &options, &image_bytes) == XXSYM_OK);
    bytes = xxsym_input_bytes(image_bytes);
    size = xxsym_input_size(image_bytes);
    CHECK(xx_qp_open(bytes, size, options.max_records, options.max_input_bytes, &parsed) == XX_QP_OK);
    pe.has_codeview = true;
    pe.age = 1;
    memcpy(pe.guid, parsed.info.pdb_id_raw, 16);
    pe.stamp = parsed.info.pdb_stamp;
    pe.pdb_path = "valid.pdb";
    xx_qp_close(&parsed);
    xxsym_input_release(image_bytes);
    (void)snprintf(image, sizeof(image), "%s/image.dll", argv[2]);
    input.path = image;
    if (!strcmp(argv[1], "missing"))
    {
        (void)snprintf(path, sizeof(path), "%s/missing.pdb", argv[2]);
        options.debug_path = path;
        CHECK(find_pdb(&state, &input, &options, &pe) == XXSYM_E_IO);
    }
    else if (!strcmp(argv[1], "other-format"))
    {
        (void)snprintf(path, sizeof(path), "%s/not-pdb.txt", argv[2]);
        options.debug_path = path;
        CHECK(find_pdb(&state, &input, &options, &pe) == XXSYM_OK);
    }
    else if (!strcmp(argv[1], "identity"))
    {
        (void)snprintf(path, sizeof(path), "%s/other.pdb", argv[2]);
        options.debug_path = path;
        CHECK(find_pdb(&state, &input, &options, &pe) == XXSYM_OK);
    }
    else if (!strcmp(argv[1], "implicit-limit"))
    {
        options.max_input_bytes = 16 * 1024 * 1024;
        CHECK(find_pdb(&state, &input, &options, &pe) == XXSYM_OK);
    }
    else if (!strcmp(argv[1], "corrupt"))
    {
        (void)snprintf(path, sizeof(path), "%s/corrupt.pdb", argv[2]);
        options.debug_path = path;
        CHECK(find_pdb(&state, &input, &options, &pe) == XXSYM_E_BAD_FORMAT);
    }
    else if (!strcmp(argv[1], "mismatch-only"))
    {
        pe.guid[0] ^= 1;
        (void)snprintf(image, sizeof(image), "%s/no-image.dll", argv[2]);
        status = find_pdb(&state, &input, &options, &pe);
        CHECK(status == XXSYM_E_NOT_FOUND);
    }
    else
    {
        return 2;
    }
    xx_qp_close(&state.pdb);
    xxsym_input_release(state.pdb_image);
    printf("PORTABLE_POLICY_%s_OK\n", argv[1]);
    return 0;
}
