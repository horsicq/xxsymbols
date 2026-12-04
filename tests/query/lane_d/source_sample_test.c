/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "source_sample.h"
#include <xxemul/xxemul.h>
#include <stdio.h>
typedef const char *(*xxsym_sample_emul_symbol_fn)(const xxemul *, uint64_t);
_Static_assert(_Generic(&xxemul_symbol_name, xxsym_sample_emul_symbol_fn: 1, default: 0), "xxemul symbol signature");
_Static_assert(_Generic(&xxemul_symbol_qualified_name, xxsym_sample_emul_symbol_fn: 1, default: 0), "xxemul qualified signature");
/* Engine calls and the copy below must share the engine owner's lock. */
static xxsym_status xxsym_sample_emul_name(xxsym_adapter *a, const xxemul *emulator, uint64_t address, bool qualified,
                                           xxsym_sample_emul_symbol_fn plain, xxsym_sample_emul_symbol_fn decorated, const char **out)
{
    const char *native = qualified ? decorated(emulator, address) : plain(emulator, address);
    return xxsym_adapter_overlay_name(a, address, qualified, native, out);
}
static const char *modeled(const xxemul *emulator, uint64_t address)
{
    (void)emulator;
    return address == 0 ? "modeled!entry" : NULL;
}
int main(void)
{
    xxsym_source_sample source;
    xxdecompiler_source_callee callee;
    xxanalyze_summary summary = {0};
    xxsym_adapter *a = NULL;
    const char *name = NULL;
    if (xxsym_sample_source(NULL, NULL, XXSYM_MACHINE_X64, NULL, NULL, NULL, NULL, &source) != XXSYM_E_INVALID_ARGUMENT) {
        return 1;
    }
    if (xxsym_sample_callee(NULL, 0, &callee) != XXSYM_E_INVALID_ARGUMENT) {
        return 2;
    }
    if (xxsym_sample_analyzer(NULL, &summary) != XXSYM_E_INVALID_ARGUMENT) {
        return 3;
    }
    if (xxsym_adapter_create(4, 1024, &a) != XXSYM_OK) {
        return 4;
    }
    if (xxsym_sample_emul_name(a, NULL, 0, true, modeled, modeled, &name) != XXSYM_OK || strcmp(name, "modeled!entry")) {
        return 5;
    }
    if (xxsym_adapter_destroy(a) != XXSYM_OK) {
        return 6;
    }
    puts("CONSUMER_SOURCE_OK: decompiler/analyzer/emulator samples compiled with real headers, linked and exercised");
    return 0;
}
