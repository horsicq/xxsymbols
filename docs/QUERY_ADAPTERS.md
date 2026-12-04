<!-- Copyright (c) 2026 hors<horsicq@gmail.com>; SPDX-License-Identifier: MIT -->
# Query consumer adapters

Include `xxsymbols/xxsym_adapters.h` explicitly. The frozen umbrella is unchanged.
All code is C11; consumers and offline ripping/export paths are unchanged.
`src/adapters/` is discovered by the existing build, including the shared DLL.

Space loads now require explicit load bases: use default module options, then
set `has_load_base=true` and `load_base`, including for address zero, before
`xxsym_space_load_file/memory`. Missing bases return `INVALID_ARGUMENT` before
I/O. `space_add_module` and adapter load/map/event APIs take required base
parameters already; adapter load_image sets the option explicitly. Standalone
module opens retain their preferred-base default.

For source breakpoints use `xxsym_space_line_to_addrs(space, mapping_id, ...)`;
zero selects all mappings. Analyzer or debugger symbol/line enumeration can use
`xxsym_space_enum_symbols/lines` with load-VA filter ranges. Each callback gets
the mapping ID/name/base and mapped VAs. Space aliases, next-step lines, function
details/by-ID and inline stacks cover the remaining VA-bearing module queries.
Inline frame copies are owned and must be freed with `xxsym_free`.
All five space outputs include a library-filled `struct_size`. Empty inline
stacks return a NULL frame pointer, and absent call-site lines remain absent.
Space results remain independent of standalone module rebasing, including
when a mapping supplies a different extent. PE mappings use an inferred
extent no larger than available `SizeOfImage`.

Use the module/space `_ex` address-to-symbol/line/function/inline variants with
`XXSYM_PC_RETURN_ADDRESS` for ordinary caller return PCs. Keep flags zero for
the initial PC and after signal frames; adjustment happens before mapping
selection. `xxsym_eval_variable` uses PDB's parameter or local base as required,
and `xxsym_eval_frame_base/parameter_base` return integers directly. Evaluation
contexts inherit module address size/byte order when unset; the appended
`XXSYM_EVAL_EXPLICIT_ENDIAN` context flag allows an explicit little-endian
override. Old context prefixes remain accepted. See the stack/locals sample in
[QUERY_API.md](QUERY_API.md) for lookup, value reads and separate unwind output.
PDB frame-base records now decode the same registers as the integer helpers;
legacy BPREL locations without frame records use architectural BP. Variable
evaluation shares one operation budget across frame-base discovery and retry.

## Demangling and names

`xxsym_demangle_name(raw, &owned)` implements the frozen API. It uses
xxdemangle's size-query and caller-buffer interface, allocates with
`xx_mem_alloc`, and returns an owned UTF-8 string freed with `xxsym_free`.
An unsupported/plain name returns `XXSYM_E_NOT_FOUND` and NULL, rather than
pretending the unchanged input is demangled. Invalid arguments, result-buffer
allocation failure and the 65,536-byte input limit have distinct statuses.
Worker-resource failures use the raw-name fallback described below. The original name is
never changed. xxdemangle is never allowed to allocate an API-owned result.

`xxsym_demangle_name_ex` adds `xxsym_name_hint` and the selected scheme. Providers
can supply the compilation unit's metadata. An explicit `hint.scheme` wins,
including NONE. AUTO first recognizes the name's actual encoding, so plain C
names and a different ABI inside a mixed-language unit are not forced through
the producer's C++ parser. C/C89/C99/C11/C17/Assembly language hints suppress
ambiguous GNU v2 interpretation. MSVC AUTO detection applies the supplied
x86/x64/ARM32/ARM64 machine. A Delphi `@...$q...` name selects Borland even
without a producer; Pascal and both Rust legacy/v0 encodings remain distinct
from other recognized languages. Explicit modes handle ambiguous encodings.
NOT_FOUND reports scheme NONE; argument/limit errors leave the scheme unchanged.

Cache misses use one lazy reusable worker per cache with an 8 MiB stack.
The cache mutex is released before either parser pass; hot hits do not acquire
the worker's submission mutex. Insertion checks for races after parsing.
Raw-size admission is checked before invoking the worker. Plain names need no
worker. Standalone demangling runs inputs of at most 64 bytes directly; longer
inputs use an isolated 8 MiB worker. This input-length check bounds recursion
on the direct path. A worker allocation/thread-creation failure returns
NOT_FOUND and preserves raw-name display, without parsing deep input on the
caller's small stack. A failed join leaves the worker's own reference alive.
No mutable global/TLS cache or change to xxdemangle is used.

`xxsym_name_cache_create(max_entries, max_string_bytes, &cache)` creates an
explicit, hash-indexed, mutex-protected cache. `get` keys by exact raw bytes and effective
xxdemangle mode, including machine-specific MSVC differences. Both successful
and NOT_FOUND results are cached. `xxsym_names.raw` is always copied for a
cached result; `demangled` is NULL for NOT_FOUND. Cache strings are immutable
until cache destruction. The limits bound entries/string storage; entry
overhead is additionally bounded by max_entries. LIMIT never evicts or
invalidates earlier returned pointers. No process-global cache exists.

Provider example (cache lifetime must cover all borrowed provider outputs):

```c
xxsym_names names;
xxsym_name_hint hint = { XXSYM_NAME_AUTO, XXSYM_MACHINE_X64,
                         "Microsoft C/C++", "C++" };
xxsym_status status = xxsym_name_cache_get(cache, raw, &hint, &names);
if (status == XXSYM_OK || status == XXSYM_E_NOT_FOUND) {
    symbol.raw_name = names.raw;
    symbol.demangled_name = names.demangled;
    symbol.name = names.demangled ? names.demangled : names.raw;
}
```

Native providers populate raw/demangled query fields through the demangler
or cache. Session/ripper rendering retains its existing behavior.

## Adapter ownership, threading and buffers

`xxsym_adapter_create(max_names, max_name_bytes, &adapter)` owns an independent
`xxsym_space` and recursive mutex. Mapping, lookup, unload/rebase and event
operations serialize through this mutex. Publication and release of temporary
module references share that critical section, preventing a race with unload.
File/memory opens use private modules,
offline default options, explicit load bases and copied input bytes. A memory
open is a file-image byte buffer, not an arbitrary target virtual-memory dump.
The caller can immediately discard its input after a successful memory open.

`map` retains an already-open module. Its caller may release its reference.
The same module shared with another adapter/space or accessed outside this
adapter still needs the shared query API's graph-wide external serialization.
The adapter mutex cannot protect unrelated external references. Callbacks may
not reenter the same graph. Destroy only after all callers and borrowed-name
readers have finished.

Names returned by `name`, `overlay_name`, or `symbol_name` are borrowed until
the next name/overlay/symbol-name lookup on the same adapter or its destruction.
Copy the result while holding the consumer owner's lock if another thread may
perform a lookup. Locking only the call does not protect later pointer reads.
Mapping changes do not themselves invalidate the returned copy.

A hash table interns formatted strings. FIFO eviction enforces `max_names`
and retained `max_name_bytes`; removal from both hash and FIFO is constant
work per evicted entry. Capacity is reused indefinitely. A single transient
buffer accommodates an answer larger than the retention budget, so capacity
never turns a valid lookup into LIMIT/NULL. Memory is bounded by the two caches'
configured retained-string budgets and entry/bucket overhead, one transient
answer, and the active formatting/demangling result. Actual allocation failure
can still return OUT_OF_MEMORY. Short formatting uses a 512-byte stack buffer.
The internal demangle cache uses the same independent count/string-byte
budgets, resetting its entries when full while keeping its worker alive. No
borrowed demangle-cache pointer escapes the adapter lock. Optional demangler
errors fall back to the provider's raw/display name. The public name-cache
API still keeps its separate lifetime-until-destroy contract and LIMIT behavior.
Every request resolves the current mapping; there is no address-result cache.

The shorter callback lifetime is safe for each consumer:

- **xxdebug:** its header documents single-threaded engine use except `break`.
  The public name APIs synchronously return the borrowed backend result (the
  plain-name API returns a slice after `!`). The built-in export resolver also
  uses a 256-byte last-name scratch buffer. Neither header promises permanent
  storage. Copy before the next lookup and serialize lookup plus consumption.
- **xxdebugscript:** target-owned strings are documented valid until the next
  target operation. The adapter promises at least that interval when target
  operations and result consumption share the owner lock.
- **xxemul:** engine names must be copied before another symbol operation,
  guest/memory mutation, module lifetime change, or destruction. The overlay
  immediately copies the engine result under the engine owner's lock and its
  caller consumes/copies the answer before the next overlay lookup.

## xxdebug

The exact backend slot is `const char *(*symbol_name)(void *state, uint64_t)`.
`xxsym_adapter_symbol_name` matches it and returns `module!name+0xoffset`.
It uses an existing `demangled_name` when present. `xxdebug_symbol_name` and
`xxdebug_symbol_qualified_name` consume that backend result; the former's
existing implementation removes qualification, the latter retains it. Do not
replace all backend state with the adapter when other operations require their
own state; use a forwarding shim in a containing backend state.

When the provider supplies an inline stack, display uses the innermost inline
function name with the displacement from that inline instance's entry RVA
(`xxsym_inline_frame_ex.entry_rva` from `xxsym_module_get_inline_frames`). An
address before the entry (a discontiguous instance) and a provider without
inline extents show the bare name. Missing or unsupported inline information
falls back to the physical symbol and its offset. Exact modeled overlay names retain
their existing priority.

`xxsym_adapter_unwind_step(adapter, &context, &result)` executes one unwind step
against the adapter's current mappings while holding its mutex. Context PC and
memory callbacks use load addresses; the mapped module supplies the active load
base, including after rebase. Set input/output register callbacks, memory reads,
and budgets as for `xxsym_space_unwind_step`. Callbacks are synchronous and must
not reenter the adapter or its shared module graph. No borrowed space accessor
or consumer callback-table changes are required.

The complete compilable callback/event example is
[`consumer_sample.h`](../tests/query/lane_d/consumer_sample.h), included in the
registered lane test against the actual xxdebug and xxdebugscript headers.
`xxsym_sample_bind` assigns pointers to the real consumer structs, so mismatched
callback signatures fail the `/W4 /WX` build. An existing callback table needs
a containing context that also forwards its other callbacks; the sample table
is for a new owner of those event slots.

Call flow:

```text
PROCESS_CREATED / MODULE_LOADED
  -> xxsym_adapter_handle_event(LOAD, actual base/size/path)
  -> open offline module / retain supplied module -> space mapping
  -> CONTINUE (even if symbols are missing or malformed)
MODULE_UNLOADED -> UNLOAD by exact mapping base -> CONTINUE
is_exec -> clear previous mappings, then load replacement
PROCESS_EXITED -> RESET
explicit user pause -> STOP; symbol load alone never requests STOP
backend.symbol_name -> adapter -> space resolve -> immutable formatted name
```

`xxsym_adapter_handle_event` returns the symbol-operation status separately from
`action`; `action` is set even on errors. Values 0/2 are checked against the real
CONTINUE/STOP constants in the tests. Do not dereference an event path after
dispatch; the module open and mapping name copy complete inside the handler.
An unload address must equal the mapping base; an interior address is rejected.
Rebase uses the stable mapping ID and atomically rejects overlaps/overflow.
Mapping base zero is always explicit; no truthiness fallback is used.

xxdebug itself documents single-threaded use except `xxdebug_break`. Keep its
engine calls on that thread; adapter name storage does not make the engine
thread safe. A front end using several threads must serialize engine calls separately.

## xxdebugscript

Both exact slots are supplied:

```c
const char *xxsym_adapter_symbol_name(void *context, uint64_t address);
int32_t xxsym_adapter_script_resolve(void *context, const char *module,
                                   const char *name, uint64_t *address);
```

The script typedef `xxdebugscript_status` is int32_t. Use the same containing
context forwarding pattern as `xxsym_sample_resolve_symbol` in the sample.
Do not install these two pointers with a different context from the remaining
required target operations. The sample preserves the other operations.

Resolve searches loaded mappings only: module names are case insensitive,
symbol names case sensitive. NULL/empty module searches all mappings. Matching
uses the dispatcher's basename/optional-extension rules. Duplicate matches
produce AMBIGUOUS, translated to `XXDEBUGSCRIPT_E_EXISTS`, and leave the output
address unchanged. A missing provider capability maps to UNSUPPORTED, malformed
data to BAD_IMAGE, resource limits to NO_RESOURCES. An address display may use
the dispatcher's deterministic folded alias, while name resolution refuses an
ambiguous target. Consume or copy the returned string before the next target operation,
satisfying the documented borrowed-string lifetime.

CREATED carries the main image base/size; retain the launch path in the
containing script target to open it. This event API has no path and no module
load/unload events. Observe xxdebug module events or the emulator/backend's
module model to keep DLL mappings current; the script event alone is
insufficient. Clear mappings on exit and exec.

## xxemul overlay

xxemul remains symbol-file-agnostic. Its exact API is
`const char *xxemul_symbol_name(const xxemul *, uint64_t)`, with a qualified
counterpart. Neither has a replaceable callback. The host/backend owns this
adapter and wraps the APIs at its own call sites. On every request, call the
real engine first and pass its result to the overlay immediately:

```c
const char *borrowed = qualified
    ? xxemul_symbol_qualified_name(emulator, address)
    : xxemul_symbol_name(emulator, address);
const char *result = NULL;
xxsym_status status = xxsym_adapter_overlay_name(symbols, address, qualified,
                                                borrowed, &result);
```

Hold the engine owner's lock across that sequence. An exact modeled OS/native
Windows EAT name wins; it is copied before another engine symbol operation,
guest mutation, unload or destruction can invalidate it. If absent, the
overlay queries the space. The wrapper must never cache the engine answer by
address. Original `xxemul_symbol_name` callers retain their existing behavior;
use this wrapper explicitly wherever debug-file enrichment is desired.

Map actual PE/ELF/Mach-O module load bases. `xxemul_get_region_address` reports
the entire mapped region and is zero for DOS flat physical memory, so a DOS
program's symbol base may need the actual COM/MZ program byte address instead.
Pass the chosen explicit base (including a meaningful zero) to `map`,
`load_file`, or `load_memory`. DLL mappings come from the backend's module
model, not one guessed image-region span. No helper loads executable code.

## xxdecompiler source inputs

[`source_sample.h`](../tests/query/lane_d/source_sample.h) compiles against the
real decompiler source/type headers and analyzer header. Its bounded builder
fills x64 function, parameter, local, static and register-lock descriptors; it
requires a finalized caller-owned type graph and a source-ID-to-reference map.
It does not invoke a decompiler or infer unsupported ABI/storage facts.

1. Open a `xxsym_function_view` with module RVA and the active mapping base.
   It retains the module and exposes borrowed `xxsym_func_info`, discontiguous
   ranges/scopes, calling convention, return type and entry VA.
2. Map `XXSYM_CC_WIN64`/`SYSV_AMD64` to the corresponding source ABI (the sample
   rejects others). Supply target family, mode, code bytes and valid-byte mask
   from the image/consumer; symbols cannot supply executable memory.
3. Build a `xxdecompiler_type_graph` for the target pointer size/alignment and
   endianness. Use a map keyed by the full source-tagged type ID. Query records
   through `xxsym_function_view_type`/`xxsym_module_get_type`. Declare records
   before defining their fields; translate scalar, pointer, array, alias,
   enum and function nodes through `xxdecompiler_types_add_*`, then finalize
   with `xxdecompiler_types_finalize`. Check layouts against debug size/member
   offsets and reject unsupported qualifiers/layouts rather than guessing.
   Database-native nested IDs need `XXSYM_MAKE_ID(XXSYM_ID_SOURCE(id), local)`;
   do not confuse them with graph references. `xxsym_ctype_type*` is never a
   `xxdecompiler_type_ref` or `xxdecompiler_type_graph*`.
4. At a selected PC, `xxsym_function_view_variable` checks function and ancestor
   lexical scopes, skips home copies, and selects explicit live locations
   before defaults, preserving UNAVAILABLE gaps. Native ranges are RVAs.
   REGISTER results carry the physical index after explicit neutral-register
   lookup. x86 GPR IDs are not contiguous after RDI, and SIMD IDs are not
   contiguous; the helper uses tables. ARM32 R0..R14 and ARM64 X0..X30 are also
   supported by the register helper. Unsupported subregister offsets fail.
5. FRAME_REL/CFA_REL/SP-relative locations become stack locals only when the
   caller supplies a proven base delta from incoming SP. Frame size alone is
   insufficient. Checked signed addition gives `stack_offset`; static ADDRESS
   locations use checked mapping-base addition and `function_scope=true`.
   Computed stack-value expressions, composite locations, arbitrary DWARF
   expressions, TLS and managed slots
   require separate evaluation/translation; the helper returns UNSUPPORTED.
6. Parameter declarations use `parameter_index` order and real register/stack
   placements. Stack-slot support in the sample is x64 slots SP+8+8k; callers
   must respect the selected ABI's reserved home area and descriptor limits.
   A register local's live-range start is not a defining instruction. Supply
   an independently proven definition address for a register lock; otherwise
   omit it. The decompiler itself can reject a lock its data-flow proof cannot
   satisfy. Do not turn unavailable parameters into invented signatures.
7. `xxsym_function_view_callee` returns flags/signature inputs for a target VA
   in this module. For external calls first find the owning space mapping and
   query that module with its RVA. The sample copies noreturn/variadic and
   defaults memory effects to UNKNOWN; add translated parameters/return type
   and the ABI caller-saved mask before use. Enumerate LABEL symbols separately
   for source labels. Names must satisfy the consumer's identifier rules.
8. `xxsym_function_view_lines` intersects line intervals with each function
   range and applies the active mapping base. Enumeration is filtered to the
   bounding function interval, and empty ranges need no line-table walk. Hidden markers stay hidden.
   Build `xxdecompiler_source_comment {address, text}` from nonhidden file/line
   rows using caller-owned, printable sanitized text. Feed all descriptors to
   `xxdecompiler_decompile_source_function` while view, graph, code and arrays
   remain alive, then free the consumer result and close the view.

The helper view is an offline operation and uses the frozen API's external
serialization policy. It does not evaluate target memory or claim a source
decompilation is possible from debug records alone.

## xxanalyze enumeration

Open the input with `xxsym_module_default_options`; keep symbol servers disabled.
Set `has_load_base=true` when applying `xxanalyze_options.base_address`, including
zero. Bridge the consumer's cooperative PD/progress cancellation to the open
options and enumeration filter's cancel callback; callbacks stay synchronous.

`xxsym_adapter_analyze` enumerates through the real dispatcher and calls optional
symbol/function sinks. Counts are enumeration rows, retaining folded aliases:
symbols, functions, data/TLS, publics/exports and thunks. A function sink obtains
full details by source-tagged symbol ID after enumeration has returned, avoiding
module reentry from enumeration callbacks. Staging is capped at 1,048,576 IDs.
END stops successfully; cancellation and limits propagate. Missing per-symbol
function details (NOT_FOUND/NOT_IMPLEMENTED) skip only that detail callback;
symbol counts/sinks and remaining detailed functions are preserved. Counts are partial on error.
`xxsym_sample_analyzer` shows transferring completed counts to the real summary.
Deduplicate function entries explicitly if the database requires one row per VA.
Use each function's ranges, noreturn and calling convention to seed CFG work;
annotate instructions via module RVA line lookup. Complete the analyzer's own
SQLite transaction/cancellation policy around any custom ingestion.

The current `xxanalyze_file` public API has no symbol-provider callback or DB
enrichment argument. A host can enumerate into its own analysis/index pipeline,
but cannot inject these rows into the library's private database transaction
without an upstream extension. No consumer source is edited here.

## Verification

The registered `xxsymbols_query_lane_d` test replaces skip 77 with real tests.
It attaches a synthetic provider through `xxsym_query_attach_backend` and
exercises the plain dispatcher, adapters and view helpers. Native and managed provider queries have their own lane tests and oracles.
The MSVC/Ninja Release build uses `/W4 /WX`; the standalone sample verification
also compiles with real consumer include directories and links against
xxsymbols. `oracles.py` calls local `undname` and MinGW `c++filt` only. It retains
both original strings and records exact, whitespace-only and `__ptr64`
normalization separately: xxdemangle's MSVC presentation omits that explicit
pointer-width annotation. Full gate
results, exact counts, exclusions and the output baseline are in lane D's report.


The common query API is now version 2; unchanged version-1 module options and
validated version-1 provider prefixes remain accepted. Adapter callback names
still expire at the next name lookup on that adapter or its destruction;
serialize lookup and consumption together. Public `xxsym_name_cache` strings
instead remain immutable until cache destruction and capacity exhaustion returns
`LIMIT`. See [QUERY_API.md](QUERY_API.md) for managed metadata lifetimes, IL
reverse lookup, and the input-PC/signal-frame/CFA unwind conventions.


## ABI 3 completion names

`xxsym_adapter_unload` keeps its scalar base contract;
`xxsym_adapter_unload_by_id` removes exactly the ID returned by map/load.
`xxsym_function_view_open` accepts an explicit mapping base;
`xxsym_module_function_view_open` uses the standalone module base. Both return
opaque handles, so there is no structured output capacity to negotiate.
`xxsym_demangle_name` remains the basic spelling. `xxsym_demangle_name_sized`
accepts a negotiated `xxsym_name_hint_ex` input. Name-cache, variable-binding
and analysis `_sized` calls negotiate envelopes for formerly size-less outputs.
Use `_sized` for negotiated callee/unwind legacy results. Initialize struct_size
for every negotiated input/output. Callback user fields remain role-specific
and are assigned directly. All legacy exports and lifetimes are preserved.
See QUERY_API.md for the single old-to-new contract table.

`xxsym_adapter_unwind_step_ex` forwards the complete ABI-3 unwind context,
including authenticate_return_address, authenticate_user and pac_va_bits,
under the adapter mutex. It uses the space mapping for load_base and the
same frozen result minimum, bytes-filled size and zero-tail contract as
xxsym_space_unwind_step_ex. Authentication callbacks must not reenter the
adapter. Pure envelope forms use name_cache_get_sized,
function_view_variable_sized, adapter_analyze_sized and
adapter_handle_event_sized. Use adapter_unload for base-based unload and
function_view_open for an explicit base; redundant aliases were removed.
