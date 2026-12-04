/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#ifndef XXSYM_CONSUMER_SAMPLE_H
#define XXSYM_CONSUMER_SAMPLE_H
/* Real, unmodified consumer headers copied as authorized by TASK.md. */
#include "../../../../xxdebug/include/xxdebug/xxdebug.h"
#include "../../../../xxdebugscript/include/xxdebugscript/xxdebugscript_target.h"
#include "xxsymbols/xxsym_adapters.h"
#include <string.h>
typedef struct xxsym_sample_target {
    xxsym_adapter *symbols;
    xxsym_status last_symbol_status;
    bool pause_requested;
} xxsym_sample_target;
static const char *xxsym_sample_symbol_name(void *state, uint64_t address)
{
    return xxsym_adapter_symbol_name(((xxsym_sample_target *)state)->symbols, address);
}
static xxdebugscript_status xxsym_sample_resolve_symbol(void *state, const char *module, const char *name, uint64_t *address)
{
    return xxsym_adapter_script_resolve(((xxsym_sample_target *)state)->symbols, module, name, address);
}
static xxdebug_action xxsym_sample_module_event(void *user, xxdebug *debugger, const xxdebug_event *event)
{
    xxsym_sample_target *t = (xxsym_sample_target *)user;
    xxsym_adapter_event e = {0};
    uint32_t action = XXDEBUG_ACTION_CONTINUE;
    (void)debugger;
    if (event->kind == XXDEBUG_EVENT_PROCESS_EXITED) {
        e.kind = XXSYM_ADAPTER_RESET;
    } else if (event->kind == XXDEBUG_EVENT_MODULE_UNLOADED) {
        e.kind = XXSYM_ADAPTER_UNLOAD;
    } else if (event->kind == XXDEBUG_EVENT_MODULE_LOADED || event->kind == XXDEBUG_EVENT_PROCESS_CREATED) {
        e.kind = XXSYM_ADAPTER_LOAD;
        e.base = event->u.module.base;
        e.size = event->u.module.size;
        e.path = event->u.module.path;
        e.is_exec = event->u.module.is_exec != 0 || event->kind == XXDEBUG_EVENT_PROCESS_CREATED;
    } else {
        return XXDEBUG_ACTION_CONTINUE;
    }
    if (e.kind == XXSYM_ADAPTER_UNLOAD) {
        e.base = event->u.module.base;
    }
    e.pause_requested = t->pause_requested;
    t->last_symbol_status = xxsym_adapter_handle_event(t->symbols, &e, &action);
    return action;
}
/* Preserve every other backend/target operation. Their state/context is the
 * containing target, so symbols are forwarded through the same context. */
static void xxsym_sample_bind(xxdebug_backend *backend, xxdebug_callbacks *events, xxdebugscript_target_ops *ops,
                              xxsym_sample_target *target)
{
    backend->symbol_name = xxsym_sample_symbol_name;
    ops->symbol_name = xxsym_sample_symbol_name;
    ops->resolve_symbol = xxsym_sample_resolve_symbol;
    events->user = target;
    events->on_module_loaded = xxsym_sample_module_event;
    events->on_module_unloaded = xxsym_sample_module_event;
    events->on_process_created = xxsym_sample_module_event;
    events->on_process_exited = xxsym_sample_module_event;
}
#endif
