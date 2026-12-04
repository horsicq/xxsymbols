/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 *
 * CPDBRipper core: PE input. Not in PDBRipper.
 *
 * The CodeView record of the PE debug directory (IMAGE_DEBUG_TYPE_CODEVIEW,
 * "RSDS" + GUID + age + PDB path) names the PDB and the GUID/age it must
 * have. It is read with xxfclib's xx_pe_get_codeview_info.
 *
 * The PDB is looked for in a symbol store layout
 * (<dir>/<name>/<GUID><AGE>/<name>) and flat, and downloaded from a symbol
 * server (SymSrv HTTP layout, same path) into the cache when asked to.
 */
#include "xxsym_pdb_int.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "xxfclib/formats/archive/cab/xx_cab.h"
#include "xxfclib/formats/executable/pe/xx_pe.h"
#include "xxfclib/fs/xx_fs.h"
#include "xxfclib/io/xx_io.h"
#include "xxfclib/memory/xx_memory.h"
#include "../xxsym_internal.h"
#include "xxfclib/rt/xx_rt.h"
#include "xxfclib/strings/xx_string.h"

#ifdef XXSYMBOLS_WITH_NET
#include "xxnetlib/xx_net_http.h"
#endif

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <unistd.h>
#endif

bool xxsym_pe_is_file(const char *path)
{
    xx_io_device *device = xx_io_file_open(path, "rb");
    bool result;

    if (!device) {
        return false;
    }

    result = xx_pe_fast_detect(device, 0, false);
    xx_io_close(device);

    return result;
}

static const char *file_name_part(const char *path)
{
    const char *result = path;
    const char *cursor;

    for (cursor = path; *cursor; cursor++) {
        if ((*cursor == '/') || (*cursor == '\\') || (*cursor == ':')) {
            result = cursor + 1;
        }
    }

    return result;
}

bool xxsym_int_pe_read_codeview_device(xx_io_device *device, const char *pe_path, xxsym_pe_codeview *codeview, char *error, size_t error_size)
{
    xx_pe pe;
    xx_pe_codeview_info info;
    bool found = false;

    memset(codeview, 0, sizeof(*codeview));
    snprintf(error, error_size, "No CodeView (RSDS) record in the debug directory");


    if (!device) {
        snprintf(error, error_size, "Cannot open file: %s", pe_path);
        return false;
    }

    xx_pe_init(&pe, device, 0);

    if (!xx_pe_handle_base_info(xx_pe_to_format(&pe), NULL)) {
        snprintf(error, error_size, "Not a PE file: %s", pe_path);
        xx_pe_destroy(&pe);
        return false;
    }

    codeview->machine = xx_pe_get_machine(&pe);

    {
        /* TimeDateStamp + SizeOfImage: the Breakpad / symbol store code id */
        uint8_t header[0x40];
        uint8_t nt[0x60];
        uint32_t lfanew = 0;

        if ((xx_io_seek64(device, 0, SEEK_SET) == 0) && (xx_io_read(device, header, sizeof(header)) == (ssize_t)sizeof(header))) {
            lfanew = (uint32_t)header[0x3C] | ((uint32_t)header[0x3D] << 8) | ((uint32_t)header[0x3E] << 16) | ((uint32_t)header[0x3F] << 24);
            if ((lfanew < 0x10000000u) && (xx_io_seek64(device, (int64_t)lfanew, SEEK_SET) == 0) && (xx_io_read(device, nt, sizeof(nt)) == (ssize_t)sizeof(nt)) &&
                (nt[0] == 'P') && (nt[1] == 'E')) {
                codeview->time_date_stamp = (uint32_t)nt[8] | ((uint32_t)nt[9] << 8) | ((uint32_t)nt[10] << 16) | ((uint32_t)nt[11] << 24);
                /* optional header at +24, SizeOfImage at +56 there (PE32 and PE32+) */
                codeview->size_of_image = (uint32_t)nt[80] | ((uint32_t)nt[81] << 8) | ((uint32_t)nt[82] << 16) | ((uint32_t)nt[83] << 24);
            }
        }
    }

    /* Only RSDS records name a PDB 7.00 by GUID; an NB10 one is not used */
    if (xx_pe_get_codeview_info(&pe, &info) && (info.signature == XX_PE_CODEVIEW_SIGNATURE_RSDS) && (info.record_size >= 25)) {
        xx_pe_codeview_guid_to_string(info.guid, true, codeview->guid, sizeof(codeview->guid));
        xx_pe_codeview_guid_to_string(info.guid, false, codeview->guid_key, sizeof(codeview->guid_key));
        codeview->age = info.age;
        snprintf(codeview->pdb_path, sizeof(codeview->pdb_path), "%s", info.pdb_path);
        snprintf(codeview->pdb_name, sizeof(codeview->pdb_name), "%s", file_name_part(codeview->pdb_path));
        codeview->valid = (codeview->pdb_name[0] != 0);
        found = codeview->valid;
    }

    xx_pe_destroy(&pe);

    if (found) {
        error[0] = 0;
    }

    return found;
}
bool xxsym_pe_read_codeview(const char *pe_path, xxsym_pe_codeview *codeview, char *error, size_t error_size)
{
    xx_io_device *device = xx_io_file_open(pe_path, "rb");
    bool ok = xxsym_int_pe_read_codeview_device(device, pe_path, codeview, error, error_size);
    if (device) xx_io_close(device);
    return ok;
}


static int hex_value(char value)
{
    if ((value >= '0') && (value <= '9')) return value - '0';
    if ((value >= 'a') && (value <= 'f')) return value - 'a' + 10;
    if ((value >= 'A') && (value <= 'F')) return value - 'A' + 10;
    return -1;
}

bool xxsym_pe_codeview_from_id(const char *spec, xxsym_pe_codeview *codeview, char *error, size_t error_size)
{
    const char *comma = spec ? strchr(spec, ',') : NULL;
    const char *cursor;
    char digits[64];
    size_t count = 0;
    size_t name_length;
    unsigned long long age = 0;

    memset(codeview, 0, sizeof(*codeview));
    snprintf(error, error_size, "Bad PDB id (expected <name>,<GUID>,<age> or <name>,<GUID><AGE>): %s", spec ? spec : "");

    if ((!comma) || (comma == spec)) {
        return false;
    }

    name_length = (size_t)(comma - spec);

    if (name_length >= sizeof(codeview->pdb_name)) {
        return false;
    }

    /* the GUID: hex digits, braces and dashes ignored, up to the next ',' */
    for (cursor = comma + 1; *cursor && (*cursor != ','); cursor++) {
        if ((*cursor == '{') || (*cursor == '}') || (*cursor == '-') || (*cursor == ' ')) {
            continue;
        }
        if ((hex_value(*cursor) < 0) || (count + 1 >= sizeof(digits))) {
            return false;
        }
        digits[count++] = (char)((*cursor >= 'a') ? (*cursor - 'a' + 'A') : *cursor);
    }
    digits[count] = 0;

    if (*cursor == ',') {
        char *end = NULL;

        if (count != 32) {
            return false;
        }
        cursor++;
        age = strtoull(cursor, &end, 0);
        if ((end == cursor) || *end) {
            return false;
        }
    } else {
        /* <GUID><AGE>: 32 digits, then 1..8 hex digits of the age */
        size_t index;

        if ((count < 33) || (count > 40)) {
            return false;
        }
        for (index = 32; index < count; index++) {
            age = (age << 4) | (unsigned long long)hex_value(digits[index]);
        }
        digits[32] = 0;
    }

    if (age > 0xFFFFFFFFull) {
        return false;
    }

    memcpy(codeview->pdb_name, spec, name_length);
    codeview->pdb_name[name_length] = 0;
    /* a bare file name only: the store path is built from it */
    if (strcmp(file_name_part(codeview->pdb_name), codeview->pdb_name) != 0) {
        return false;
    }
    snprintf(codeview->pdb_path, sizeof(codeview->pdb_path), "%s", codeview->pdb_name);
    memcpy(codeview->guid_key, digits, 32);
    codeview->guid_key[32] = 0;
    snprintf(codeview->guid, sizeof(codeview->guid), "{%.8s-%.4s-%.4s-%.4s-%.12s}", digits, digits + 8, digits + 12, digits + 16, digits + 20);
    codeview->age = (uint32_t)age;
    codeview->valid = true;
    error[0] = 0;

    return true;
}

/* The 32 hex digits of "{...}", upper case */
static void guid_digits(const char *guid, char *out)
{
    size_t count = 0;

    for (; *guid && (count < 32); guid++) {
        char value = *guid;

        if ((value >= 'a') && (value <= 'f')) {
            value = (char)(value - 'a' + 'A');
        }

        if (((value >= '0') && (value <= '9')) || ((value >= 'A') && (value <= 'F'))) {
            out[count++] = value;
        }
    }

    out[count] = 0;
}

bool xxsym_pdb_matches(const char *pdb_path, const xxsym_pe_codeview *codeview, char *error, size_t error_size)
{
    xx_io_device *device;
    xx_ms_pdb *pdb;
    bool result = false;

    error[0] = 0;

    if (!xx_fs_is_file(pdb_path)) {
        snprintf(error, error_size, "Not found: %s", pdb_path);
        return false;
    }

    device = xx_io_file_open(pdb_path, "rb");

    if (!device) {
        snprintf(error, error_size, "Cannot open file: %s", pdb_path);
        return false;
    }

    pdb = xx_ms_pdb_open(device, NULL);

    if (pdb) {
        xx_ms_pdb_info info = xx_ms_pdb_get_pdb_info(pdb);
        xx_ms_pdb_dbi_info dbi = xx_ms_pdb_get_dbi_info(pdb);
        char have[40];
        char want[40];

        guid_digits(info.is_valid && info.guid ? info.guid : "", have);
        guid_digits(codeview->guid, want);

        if (strcmp(have, want) != 0) {
            snprintf(error, error_size, "GUID mismatch: %s has %s, the PE wants %s", pdb_path, info.guid ? info.guid : "", codeview->guid);
        } else if ((info.age != codeview->age) && ((!dbi.is_valid) || (dbi.age != codeview->age))) {
            /* The RSDS age is the DBI age; the info stream may count higher */
            snprintf(error, error_size, "Age mismatch: %s has %u, the PE wants %u", pdb_path, (unsigned)(dbi.is_valid ? dbi.age : info.age), (unsigned)codeview->age);
        } else {
            result = true;
        }

        xx_ms_pdb_close(pdb);
    } else {
        snprintf(error, error_size, "Not a PDB: %s", pdb_path);
    }

    xx_io_close(device);

    return result;
}

static void report(xxsym_pdb_message_fn message, void *user, bool is_error, const char *text)
{
    if (message) {
        message(user, is_error, text);
    }
}

static bool try_candidate(const char *path, const xxsym_pe_codeview *codeview, xxsym_pdb_message_fn message, void *user, char *out_path, size_t out_size)
{
    char error[1400];

    if (xxsym_pdb_matches(path, codeview, error, sizeof(error))) {
        snprintf(out_path, out_size, "%s", path);
        return true;
    }

    if (strncmp(error, "Not found", 9) != 0) {
        report(message, user, false, error);
    }

    return false;
}

static char native_separator(void)
{
#ifdef _WIN32
    return '\\';
#else
    return '/';
#endif
}

/* <dir>/<name>/<GUID><AGE>/<name> */
static void store_path(char *out, size_t out_size, const char *dir, const xxsym_pe_codeview *codeview, char separator)
{
    size_t length = strlen(dir);
    bool has_separator = (length > 0) && ((dir[length - 1] == '/') || (dir[length - 1] == '\\'));

    snprintf(out, out_size, "%s%s%s%c%s%X%c%s", dir, has_separator ? "" : (separator == '/' ? "/" : "\\"), codeview->pdb_name, separator, codeview->guid_key,
             (unsigned)codeview->age, separator, codeview->pdb_name);
}

/* The same path with the last character of the file name replaced by '_'
 * (the compressed form a symbol store keeps: name.pd_). */
static void compressed_path(char *out, size_t out_size, const char *path)
{
    size_t length = strlen(path);

    snprintf(out, out_size, "%s", path);
    if ((length > 0) && (length < out_size)) {
        out[length - 1] = '_';
    }
}

/* Unpacks the one file of a compressed store file (a cabinet, makecab output)
 * to pdb_path, through pdb_path.part. */
static bool expand_compressed(const char *cab_path, const char *pdb_path, xxsym_pdb_message_fn message, void *user)
{
    char part[2100];
    char text[2400];
    xx_io_device *in;
    xx_io_device *out;
    bool ok = false;

    in = xx_io_file_open(cab_path, "rb");
    if (!in) {
        return false;
    }
    snprintf(part, sizeof(part), "%s.part", pdb_path);
    xx_rt_remove(part);
    out = xx_io_file_open(part, "wb");
    if (out) {
        ok = xx_cab_unpack_file_to_device(in, 0, 0, out, NULL, 0);
        xx_io_close(out);
    }
    xx_io_close(in);

    if (ok) {
        xx_rt_remove(pdb_path);
        ok = xx_fs_rename(part, pdb_path);
    }
    if (!ok) {
        xx_rt_remove(part);
        snprintf(text, sizeof(text), "Cannot expand %s", cab_path);
        report(message, user, true, text);
    } else {
        snprintf(text, sizeof(text), "Expanded: %s", cab_path);
        report(message, user, false, text);
    }
    return ok;
}

/* <store entry folder>/file.ptr: "PATH:<file>" points at the real file (or
 * "MSG:<text>"); the path, or "" when there is none. */
static void read_file_ptr(const char *ptr_path, char *out, size_t out_size, xxsym_pdb_message_fn message, void *user)
{
    int64_t size = 0;
    char *text = xx_fs_read_file(ptr_path, &size);

    out[0] = 0;
    if (!text) {
        return;
    }
    if (strncmp(text, "PATH:", 5) == 0) {
        size_t length = strcspn(text + 5, "\r\n");
        snprintf(out, out_size, "%.*s", (int)length, text + 5);
    } else if (strncmp(text, "MSG:", 4) == 0) {
        char line[1200];
        snprintf(line, sizeof(line), "Symbol store: %.*s", (int)strcspn(text + 4, "\r\n"), text + 4);
        report(message, user, false, line);
    }
    xx_str_free(text);
}

/* One symbol store folder: <name>.pdb, the compressed <name>.pd_ (expanded
 * next to it, or into expand_into when given) and file.ptr, in the flat
 * (<dir>/<name>/<key>/) and the two-tier (<dir>/<na>/<name>/<key>/, when
 * index2.txt exists) layouts. */
static bool try_store(const char *dir, const xxsym_pe_codeview *codeview, xxsym_pdb_message_fn message, void *user, char *out_path, size_t out_size)
{
    char candidate[2048];
    char other[2048];
    char tier_dir[2048];
    char *index2;
    int layout;

    index2 = xx_fs_path_join(dir, "index2.txt");
    snprintf(tier_dir, sizeof(tier_dir), "%s", "");
    if (index2 && xx_fs_is_file(index2) && strlen(codeview->pdb_name) >= 2) {
        size_t length = strlen(dir);
        bool has_separator = (length > 0) && ((dir[length - 1] == '/') || (dir[length - 1] == '\\'));
        snprintf(tier_dir, sizeof(tier_dir), "%s%s%.2s", dir, has_separator ? "" : (native_separator() == '/' ? "/" : "\\"), codeview->pdb_name);
    }
    if (index2) {
        xx_mem_free(index2);
    }

    for (layout = 0; layout < 2; layout++) {
        const char *base = layout ? tier_dir : dir;
        char *folder;

        if (!base[0]) {
            continue;
        }
        store_path(candidate, sizeof(candidate), base, codeview, native_separator());
        if (try_candidate(candidate, codeview, message, user, out_path, out_size)) {
            return true;
        }
        compressed_path(other, sizeof(other), candidate);
        if (xx_fs_is_file(other) && expand_compressed(other, candidate, message, user) &&
            try_candidate(candidate, codeview, message, user, out_path, out_size)) {
            return true;
        }
        folder = xx_fs_path_dir(candidate);
        if (folder) {
            char *ptr = xx_fs_path_join(folder, "file.ptr");
            xx_mem_free(folder);
            if (ptr && xx_fs_is_file(ptr)) {
                read_file_ptr(ptr, other, sizeof(other), message, user);
                if (other[0]) {
                    size_t length = strlen(other);
                    if ((length > 0) && (other[length - 1] == '_')) {
                        if (expand_compressed(other, candidate, message, user) &&
                            try_candidate(candidate, codeview, message, user, out_path, out_size)) {
                            xx_mem_free(ptr);
                            return true;
                        }
                    } else if (try_candidate(other, codeview, message, user, out_path, out_size)) {
                        xx_mem_free(ptr);
                        return true;
                    }
                }
            }
            if (ptr) {
                xx_mem_free(ptr);
            }
        }
    }
    return false;
}

/* Removes the folder of path, then its parent, up to levels folders, while
 * they are empty. */
static void remove_empty_parents(const char *path, int levels)
{
    char folder[2048];
    int level;

    snprintf(folder, sizeof(folder), "%s", path);

    for (level = 0; level < levels; level++) {
        char *separator = strrchr(folder, '/');
        char *back = strrchr(folder, '\\');
        bool removed;

        if (back && ((!separator) || (back > separator))) {
            separator = back;
        }
        if ((!separator) || (separator == folder)) {
            return;
        }
        *separator = 0;
#ifdef _WIN32
        {
            wchar_t wide[2048];

            removed = (MultiByteToWideChar(CP_UTF8, 0, folder, -1, wide, (int)(sizeof(wide) / sizeof(wide[0]))) > 0) && RemoveDirectoryW(wide);
        }
#else
        removed = rmdir(folder) == 0;
#endif
        if (!removed) {
            return; /* not empty (or not there) */
        }
    }
}

/* Step 4 of cpdbr_find_pdb for one server: the cache first (a store), then
 * <server>/<name>/<GUID><AGE>/<name>, <name with _>, file.ptr. */
static bool try_server(const char *server_name, const char *cache, const xxsym_pe_codeview *codeview, const xxsym_sym_search *search, xxsym_pdb_message_fn message,
                       void *user, char *out_path, size_t out_size)
{
    const char *server = xxsym_sym_server_url(server_name);
    char default_cache[1024];
    char candidate[2048];
    {
        xxsym_download_fn download = search->download ? search->download : xxsym_net_download;
        char url[2048];
        char error[512];
        size_t length = strlen(server);

        if ((!cache) || (!cache[0])) {
            cache = search->cache_path ? search->cache_path : ((search->symbol_path_count > 0) ? search->symbol_paths[0] : NULL);
        }
        if (((!cache) || (!cache[0])) && xxsym_sym_default_cache(default_cache, sizeof(default_cache))) {
            cache = default_cache;
        }
        if ((!cache) || (!cache[0])) {
            report(message, user, true, "A symbol server needs a cache folder (--symbol-path or --symbol-cache)");
            return false;
        }

        /* a PDB downloaded before */
        if (try_store(cache, codeview, message, user, out_path, out_size)) {
            return true;
        }

        store_path(candidate, sizeof(candidate), cache, codeview, native_separator());
        snprintf(url, sizeof(url), "%.*s/%s/%s%X/%s", (int)(((length > 0) && (server[length - 1] == '/')) ? length - 1 : length), server,
                 codeview->pdb_name, codeview->guid_key, (unsigned)codeview->age, codeview->pdb_name);

        {
            char text[2600];

            snprintf(text, sizeof(text), "Download: %s", url);
            report(message, user, false, text);
        }

        if (!xx_io_create_dirs_a(candidate, false)) {
            snprintf(error, sizeof(error), "Cannot create the cache folder for %s", candidate);
            report(message, user, true, error);
            return false;
        }

        if (download(search->download_user, url, candidate, error, sizeof(error))) {
            if (try_candidate(candidate, codeview, message, user, out_path, out_size)) {
                return true;
            }
        } else {
            /* the compressed form <name>.pd_ (a cabinet), then file.ptr */
            char compressed[2048];
            char compressed_url[2048];
            char error2[512];

            report(message, user, false, error);
            compressed_path(compressed, sizeof(compressed), candidate);
            compressed_path(compressed_url, sizeof(compressed_url), url);
            {
                char text[2600];
                snprintf(text, sizeof(text), "Download: %s", compressed_url);
                report(message, user, false, text);
            }
            if (download(search->download_user, compressed_url, compressed, error2, sizeof(error2))) {
                if (expand_compressed(compressed, candidate, message, user)) {
                    xx_rt_remove(compressed);
                    if (try_candidate(candidate, codeview, message, user, out_path, out_size)) {
                        return true;
                    }
                }
            } else {
                char ptr_url[2048];
                char ptr_path[2100];
                char *slash = strrchr(url, '/');

                report(message, user, false, error2);
                snprintf(ptr_url, sizeof(ptr_url), "%.*sfile.ptr", slash ? (int)(slash - url + 1) : 0, url);
                snprintf(ptr_path, sizeof(ptr_path), "%s.ptr", candidate);
                if (download(search->download_user, ptr_url, ptr_path, error2, sizeof(error2))) {
                    char target[2048];
                    read_file_ptr(ptr_path, target, sizeof(target), message, user);
                    xx_rt_remove(ptr_path);
                    if (target[0]) {
                        size_t target_length = strlen(target);
                        if ((target[target_length - 1] == '_') ? (expand_compressed(target, candidate, message, user) &&
                                                           try_candidate(candidate, codeview, message, user, out_path, out_size))
                                                        : try_candidate(target, codeview, message, user, out_path, out_size)) {
                            return true;
                        }
                    }
                } else {
                    char text[2600];

                    snprintf(text, sizeof(text), "Not on the symbol server (neither the file, its compressed form nor file.ptr): %s", url);
                    report(message, user, true, text);
                }
            }
        }

        /* nothing was stored: no empty <name>/<GUID><AGE> folders in the cache */
        remove_empty_parents(candidate, 2);
    }

    return false;
}

bool xxsym_pe_find_pdb(const char *pe_path, const xxsym_pe_codeview *codeview, const xxsym_sym_search *search, xxsym_pdb_message_fn message, void *user, char *out_path,
                    size_t out_size)
{
    char *pe_dir;
    size_t i;

    if ((!codeview->valid) || (!out_size)) {
        return false;
    }

    out_path[0] = 0;

    /* 1. The path recorded in the PE */
    if (codeview->pdb_path[0] && try_candidate(codeview->pdb_path, codeview, message, user, out_path, out_size)) {
        return true;
    }

    /* 2. Next to the PE */
    pe_dir = pe_path ? xx_fs_path_dir(pe_path) : NULL;

    if (pe_dir) {
        char *joined = xx_fs_path_join(pe_dir[0] ? pe_dir : ".", codeview->pdb_name);

        if (joined) {
            bool found = try_candidate(joined, codeview, message, user, out_path, out_size);

            xx_mem_free(joined);

            if (found) {
                xx_mem_free(pe_dir);
                return true;
            }
        }

        xx_mem_free(pe_dir);
    }

    /* 3. Symbol paths: symbol store layout, then flat */
    for (i = 0; search && (i < search->symbol_path_count); i++) {
        const char *dir = search->symbol_paths[i];
        char *joined;

        if ((!dir) || (!dir[0])) {
            continue;
        }

        if (try_store(dir, codeview, message, user, out_path, out_size)) {
            return true;
        }

        joined = xx_fs_path_join(dir, codeview->pdb_name);

        if (joined) {
            bool found = try_candidate(joined, codeview, message, user, out_path, out_size);

            xx_mem_free(joined);

            if (found) {
                return true;
            }
        }
    }

    /* 4. The symbol servers, each into its cache */
    if (search && search->symbol_server && search->symbol_server[0] &&
        try_server(search->symbol_server, search->cache_path, codeview, search, message, user, out_path, out_size)) {
        return true;
    }

    for (i = 0; search && (i < search->server_count); i++) {
        if (search->servers[i] && search->servers[i][0] &&
            try_server(search->servers[i], search->server_caches ? search->server_caches[i] : NULL, codeview, search, message, user, out_path, out_size)) {
            return true;
        }
    }

    return false;
}

bool xxsym_net_available(void)
{
#ifdef XXSYMBOLS_WITH_NET
    return true;
#else
    return false;
#endif
}


bool xxsym_net_download(void *user, const char *url, const char *path, char *error, size_t error_size)
{
#ifdef XXSYMBOLS_WITH_NET
    xx_net_request_t request;
    xx_net_status_t net_status = XX_NET_ERROR_NO_MEMORY;
    int status = 0;

    xx_net_request_init(&request);

    if (xx_net_request_setup(&request, "GET", url) && xx_net_request_set_header(&request, "User-Agent", XXSYM_PDB_SYMBOL_SERVER_USER_AGENT)) {
        request.pd = (xx_pd_struct *)user; /* progress and stop, may be NULL */
        net_status = xx_net_http_download_request(&request, path, &status);
    }

    xx_net_request_free(&request);

    if ((net_status == XX_NET_OK) && (status >= 200) && (status < 300)) {
        return true;
    }

    if (net_status != XX_NET_OK) {
        snprintf(error, error_size, "Download failed: %s (%s)", url, xx_net_status_string(net_status));
    } else {
        snprintf(error, error_size, "Download failed: %s (HTTP %d)", url, status);
    }

    return false;
#else
    (void)user;
    (void)path;
    snprintf(error, error_size, "Cannot download %s: built without CPDBRIPPER_WITH_NET", url);
    return false;
#endif
}

/* ---- symbol paths ----------------------------------------------------------- */

static bool same_text_nocase(const char *left, const char *right, size_t length)
{
    size_t index;

    for (index = 0; index < length; index++) {
        char a = left[index];
        char b = right[index];

        if ((a >= 'A') && (a <= 'Z')) a = (char)(a - 'A' + 'a');
        if ((b >= 'A') && (b <= 'Z')) b = (char)(b - 'A' + 'a');
        if (a != b) {
            return false;
        }
        if (!a) {
            return true;
        }
    }

    return true;
}

static bool is_alias(const char *name, size_t length)
{
    static const char *const aliases[] = {"ms", "microsoft", "msdl"};
    size_t index;

    for (index = 0; index < sizeof(aliases) / sizeof(aliases[0]); index++) {
        if ((strlen(aliases[index]) == length) && same_text_nocase(name, aliases[index], length)) {
            return true;
        }
    }

    return false;
}

const char *xxsym_sym_server_url(const char *name)
{
    if (name && is_alias(name, strlen(name))) {
        return XXSYM_PDB_MICROSOFT_SYMBOL_SERVER;
    }

    return name;
}

/* An environment variable as UTF-8 into out; false when unset or empty. */
static bool env_value(const char *name, char *out, size_t out_size)
{
#ifdef _WIN32
    wchar_t wide_name[64];
    wchar_t value[1024];
    DWORD length;
    size_t index;

    for (index = 0; name[index] && (index + 1 < sizeof(wide_name) / sizeof(wide_name[0])); index++) {
        wide_name[index] = (wchar_t)(unsigned char)name[index];
    }
    wide_name[index] = 0;
    length = GetEnvironmentVariableW(wide_name, value, (DWORD)(sizeof(value) / sizeof(value[0])));
    if ((length == 0) || (length >= sizeof(value) / sizeof(value[0]))) {
        return false;
    }
    return WideCharToMultiByte(CP_UTF8, 0, value, -1, out, (int)out_size, NULL, NULL) > 1;
#else
    const char *value = getenv(name);

    if ((!value) || (!value[0]) || (strlen(value) >= out_size)) {
        return false;
    }
    snprintf(out, out_size, "%s", value);
    return true;
#endif
}

bool xxsym_sym_env_path(const char *name, char *out, size_t out_size)
{
    return env_value(name, out, out_size);
}

bool xxsym_sym_default_cache(char *out, size_t out_size)
{
    char base[1024];

    if (!out_size) {
        return false;
    }
    out[0] = 0;
#ifdef _WIN32
    if (env_value("LOCALAPPDATA", base, sizeof(base))) {
        return snprintf(out, out_size, "%s\\CPDBRipper\\symbols", base) < (int)out_size;
    }
    return false;
#else
    if (env_value("XDG_CACHE_HOME", base, sizeof(base))) {
        return snprintf(out, out_size, "%s/cpdbripper/symbols", base) < (int)out_size;
    }
    if (env_value("HOME", base, sizeof(base))) {
        return snprintf(out, out_size, "%s/.cache/cpdbripper/symbols", base) < (int)out_size;
    }
    return false;
#endif
}

void xxsym_sym_list_init(xxsym_sym_list *list)
{
    memset(list, 0, sizeof(*list));
}

void xxsym_sym_list_free(xxsym_sym_list *list)
{
    size_t index;

    for (index = 0; index < list->path_count; index++) {
        xx_mem_free(list->paths[index]);
    }
    for (index = 0; index < list->server_count; index++) {
        xx_mem_free(list->servers[index]);
        xx_mem_free(list->server_caches[index]);
    }
    memset(list, 0, sizeof(*list));
}

static char *copy_text(const char *text, size_t length)
{
    char *result = (char *)xx_mem_alloc(length + 1);

    if (result) {
        memcpy(result, text, length);
        result[length] = 0;
    }

    return result;
}

static bool list_add_folder(xxsym_sym_list *list, const char *dir, size_t length, char *error, size_t error_size)
{
    size_t index;

    for (index = 0; index < list->path_count; index++) {
        if ((strlen(list->paths[index]) == length) && (strncmp(list->paths[index], dir, length) == 0)) {
            return true; /* searched once */
        }
    }
    if (list->path_count >= XXSYM_PDB_SYMBOL_LIST_MAX) {
        snprintf(error, error_size, "Too many symbol folders (at most %d)", XXSYM_PDB_SYMBOL_LIST_MAX);
        return false;
    }
    list->paths[list->path_count] = copy_text(dir, length);
    if (!list->paths[list->path_count]) {
        snprintf(error, error_size, "Out of memory");
        return false;
    }
    list->path_count++;
    return true;
}

static bool is_server_url(const char *text, size_t length)
{
    return ((length > 7) && same_text_nocase(text, "http://", 7)) || ((length > 8) && same_text_nocase(text, "https://", 8)) || is_alias(text, length);
}

bool xxsym_sym_list_add_server(xxsym_sym_list *list, const char *server, const char *cache, char *error, size_t error_size)
{
    char default_cache[1024];
    const char *url = xxsym_sym_server_url(server);

    if ((!url) || (!url[0]) || (!is_server_url(url, strlen(url)))) {
        snprintf(error, error_size, "Not a symbol server URL: %s", server ? server : "");
        return false;
    }
    if ((!cache) || (!cache[0])) {
        cache = xxsym_sym_default_cache(default_cache, sizeof(default_cache)) ? default_cache : NULL;
    }
    if (list->server_count >= XXSYM_PDB_SYMBOL_LIST_MAX) {
        snprintf(error, error_size, "Too many symbol servers (at most %d)", XXSYM_PDB_SYMBOL_LIST_MAX);
        return false;
    }
    /* the cache is a store too: what was downloaded before is found offline */
    if (cache && !list_add_folder(list, cache, strlen(cache), error, error_size)) {
        return false;
    }
    list->servers[list->server_count] = copy_text(url, strlen(url));
    list->server_caches[list->server_count] = cache ? copy_text(cache, strlen(cache)) : NULL;
    if ((!list->servers[list->server_count]) || (cache && !list->server_caches[list->server_count])) {
        xx_mem_free(list->servers[list->server_count]);
        xx_mem_free(list->server_caches[list->server_count]);
        list->servers[list->server_count] = NULL;
        list->server_caches[list->server_count] = NULL;
        snprintf(error, error_size, "Out of memory");
        return false;
    }
    list->server_count++;
    return true;
}

/* srv*a*b*url / symsrv*dll*a*url: every store before the URL is searched,
 * the first is the download cache. */
static bool add_srv_entry(xxsym_sym_list *list, const char *cursor, const char *limit, const char *cache, char *error, size_t error_size)
{
    char first_cache[1024];

    first_cache[0] = 0;

    for (;;) {
        const char *star = (const char *)memchr(cursor, '*', (size_t)(limit - cursor));
        const char *part_end = star ? star : limit;
        size_t length = (size_t)(part_end - cursor);

        /* an empty part (srv**url) is the default downstream store */
        if (length) {
            if ((!star) && is_server_url(cursor, length)) {
                char url[1024];

                if (length >= sizeof(url)) {
                    snprintf(error, error_size, "Symbol server URL too long");
                    return false;
                }
                memcpy(url, cursor, length);
                url[length] = 0;
                return xxsym_sym_list_add_server(list, url, first_cache[0] ? first_cache : ((cache && cache[0]) ? cache : NULL), error, error_size);
            }
            if (!list_add_folder(list, cursor, length, error, error_size)) {
                return false;
            }
            if ((!first_cache[0]) && (length < sizeof(first_cache))) {
                memcpy(first_cache, cursor, length);
                first_cache[length] = 0;
            }
        }

        if (!star) {
            return true; /* srv*<dir>: a store, no server */
        }
        cursor = star + 1;
    }
}

bool xxsym_sym_list_add_path(xxsym_sym_list *list, const char *text, const char *default_cache, char *error, size_t error_size)
{
    char cache[1024];

    cache[0] = 0;
    if (default_cache && default_cache[0]) {
        snprintf(cache, sizeof(cache), "%s", default_cache);
    } else {
        xxsym_sym_default_cache(cache, sizeof(cache));
    }

    while (text && *text) {
        const char *end = strchr(text, ';');
        const char *entry = text;
        size_t length = end ? (size_t)(end - text) : strlen(text);

        /* blanks around an entry are not part of it */
        while (length && ((*entry == ' ') || (*entry == '\t'))) {
            entry++;
            length--;
        }
        while (length && ((entry[length - 1] == ' ') || (entry[length - 1] == '\t'))) {
            length--;
        }

        if (length) {
            if ((length > 4) && same_text_nocase(entry, "srv*", 4)) {
                if (!add_srv_entry(list, entry + 4, entry + length, cache, error, error_size)) {
                    return false;
                }
            } else if ((length > 7) && same_text_nocase(entry, "symsrv*", 7)) {
                /* symsrv*symsrv.dll*...: the DLL name is skipped */
                const char *star = (const char *)memchr(entry + 7, '*', length - 7);

                if ((!star) || (star + 1 >= entry + length)) {
                    snprintf(error, error_size, "Bad symbol path entry: %.*s", (int)length, entry);
                    return false;
                }
                if (!add_srv_entry(list, star + 1, entry + length, cache, error, error_size)) {
                    return false;
                }
            } else if ((length >= 6) && same_text_nocase(entry, "cache*", 6)) {
                /* cache*: the default cache; cache*<dir>: that folder */
                if (length == 6) {
                    xxsym_sym_default_cache(cache, sizeof(cache));
                } else if (length - 6 < sizeof(cache)) {
                    memcpy(cache, entry + 6, length - 6);
                    cache[length - 6] = 0;
                } else {
                    snprintf(error, error_size, "Bad symbol path entry: %.*s", (int)length, entry);
                    return false;
                }
                if (cache[0] && !list_add_folder(list, cache, strlen(cache), error, error_size)) {
                    return false;
                }
            } else if (is_server_url(entry, length)) {
                if (!add_srv_entry(list, entry, entry + length, cache, error, error_size)) {
                    return false;
                }
            } else if (!list_add_folder(list, entry, length, error, error_size)) {
                return false;
            }
        }

        if (!end) {
            break;
        }
        text = end + 1;
    }

    return true;
}

void xxsym_sym_list_to_search(const xxsym_sym_list *list, xxsym_sym_search *search)
{
    search->symbol_paths = (const char *const *)list->paths;
    search->symbol_path_count = list->path_count;
    search->servers = (const char *const *)list->servers;
    search->server_caches = (const char *const *)list->server_caches;
    search->server_count = list->server_count;
}

#include "xxsymbols/xxsym_pe.h"
#include "xxsym_pe_resolve.inc"

bool xxsym_pe_breakpad_identity(const char *pe_path, const xxsym_pe_codeview *codeview,
    char *code_id, size_t id_size, char *code_file, size_t file_size)
{
    if (!code_id || !id_size || !code_file || !file_size) return false;
    code_id[0] = 0; code_file[0] = 0;
    if (!codeview || !pe_path || (!codeview->time_date_stamp && !codeview->size_of_image)) return false;
    snprintf(code_id, id_size, "%08X%x", (unsigned)codeview->time_date_stamp, (unsigned)codeview->size_of_image);
    snprintf(code_file, file_size, "%s", file_name_part(pe_path));
    return true;
}
