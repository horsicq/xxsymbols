/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
static int ut_eh_provider(const char *path)
{
    xx_io_device *device = xx_io_file_open(path, "rb");
    xx_elf *elf;
    int64_t file_size;
    uint8_t *bytes;
    uint8_t *header_bytes = NULL;
    uint8_t *frame_bytes = NULL;
    xx_qcfi_section header = {0};
    xx_qcfi_section frame = {0};
    xx_qcfi_index index;
    xxsym_module_options options;
    size_t header_at = SIZE_MAX;
    size_t i;
    unsigned mode;
    size_t queries = 0;
    CHECK(device != NULL);
    file_size = xx_io_get_size(device);
    CHECK(file_size > 0 && file_size < 1024 * 1024);
    bytes = (uint8_t *)malloc((size_t)file_size);
    CHECK(bytes != NULL && xx_io_read_at(device, 0, bytes, (size_t)file_size));
    elf = xx_elf_create(device, 0);
    CHECK(elf && xx_elf_check_is_valid(&elf->format, NULL) && xx_elf_handle_base_info(&elf->format, NULL));
    CHECK(xx_qcfi_elf_section(elf, ".eh_frame_hdr", (size_t)file_size, 1000, &header_bytes, &header.size,
                              &header.address) == XX_QCFI_OK);
    CHECK(xx_qcfi_elf_section(elf, ".eh_frame", (size_t)file_size, 1000, &frame_bytes, &frame.size, &frame.address) ==
          XX_QCFI_OK);
    xx_elf_free(elf);
    xx_io_close(device);
    header.bytes = header_bytes;
    header.address_size = 8;
    header.data_base = header.address;
    frame.bytes = frame_bytes;
    frame.address_size = 8;
    frame.eh_frame = true;
    CHECK(xx_qcfi_open(&frame, 1000, &index) == XX_QCFI_OK && index.fde_count == 1);
    for (i = 0; i + header.size <= (size_t)file_size; ++i)
    {
        if (!memcmp(bytes + i, header_bytes, header.size))
        {
            CHECK(header_at == SIZE_MAX);
            header_at = i;
        }
    }
    CHECK(header_at != SIZE_MAX);
    CHECK(xxsym_module_default_options(&options) == XXSYM_OK);
    options.source_mask = XXSYM_SOURCE_BIT(XXSYM_SOURCE_UNWIND);
    for (mode = 0; mode < 2; ++mode)
    {
        xxsym_module *module;
        xxsym_module_info meta;
        static const unsigned offsets[] = {0, 1, 4, 5, 6};
        if (mode)
        {
            bytes[header_at] = 7; /* Unsupported optional header: use FDE index. */
        }
        CHECK(xxsym_module_open_memory("header.elf", bytes, (size_t)file_size, &options, &module) == XXSYM_OK);
        CHECK(xxsym_module_get_info(module, &meta) == XXSYM_OK);
        for (i = 0; i < sizeof(offsets) / sizeof(offsets[0]); ++i)
        {
            uint64_t pc = index.fdes[0].begin + offsets[i];
            uint64_t eh_address;
            uint64_t fde_address;
            xxsym_unwind_info info;
            CHECK(xx_qcfi_hdr_find(&header, pc, &eh_address, &fde_address) == XX_QCFI_OK);
            CHECK(eh_address == frame.address && fde_address == frame.address + index.fdes[0].offset);
            CHECK(xxsym_module_get_unwind_info(module, pc - meta.preferred_base, &info) == XXSYM_OK);
            CHECK(info.eh_frame && info.fde_size == index.fdes[0].size);
            CHECK(!memcmp(info.fde, frame.bytes + index.fdes[0].offset, info.fde_size));
            CHECK(info.cfa_offset == (offsets[i] == 0 || offsets[i] == 6 ? 8 : 16));
            ++queries;
        }
        CHECK(xxsym_module_release(module) == XXSYM_OK);
    }
    printf("EH_PROVIDER_OK: %zu boundary queries; indexed header and unsupported-header fallback\n", queries);
    xx_qcfi_close(&index);
    xx_mem_free(header_bytes);
    xx_mem_free(frame_bytes);
    free(bytes);
    return 0;
}
