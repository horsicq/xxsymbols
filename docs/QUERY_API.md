# Query API (ABI 3)

Include `xxsym_query.h`, `xxsym_regs.h`, `xxsym_location.h` and
`xxsym_unwind.h`, or the umbrella `xxsymbols.h`. The offline ripping/session API
keeps its existing behavior. Query functions return `xxsym_status` and opaque
modules/spaces hide provider implementation details. Initialize module options
with `xxsym_module_default_options`; defaults forbid symbol-server access, copy
memory input and impose input, record and expression limits. Options default to ABI version 3 and require sizeof(xxsym_module_options).
The unchanged options layout remains accepted with versions 1 and 2. Legacy output struct_size
is filled by the library; it does not declare the caller's buffer capacity.
The structs added with ABI 3 (`xxsym_inline_stack_ex`, `xxsym_inline_frame_ex`,
`xxsym_inline_step_out`, `xxsym_location_ex`) are the exception: there the
caller sets `struct_size` to the size it was built with, the library fills at
most that many bytes and stores the filled size (see "Inline frames").

## Addresses and mappings

All `module_*` native query arguments, provider records and nested ranges use
image-relative byte offsets (RVAs), including ELF and Mach-O. They are never
file offsets, except for CPython `.pyc` input (see "CPython .pyc provider"). `rva = link_va - preferred_base`; load VA is `load_base + rva`,
with checked arithmetic. Ranges are half-open. Module rebasing changes one
base in O(1). Lines returned directly also carry computed start/end load VAs;
symbol results carry both RVA and VA. Nested borrowed function/inline records
use only their RVA fields. Explicit conversion functions check module bounds.
For PE input, available `SizeOfImage` bounds inferred image extents: symbol or
line records cannot enlarge that extent. Formats without that bound retain
their existing inference rules.

A space retains modules in sorted nonoverlapping mappings. Address lookup is
O(log n); insertion/rebase maintains the ordering. Overlap and overflowing
ranges are rejected without changing mappings. Each mapping has its own base,
name, size and stable mapping ID. The same module can be mapped twice or shared
between spaces. Changing its standalone base does not change space mappings.
Zero is a valid load base; `has_load_base` distinguishes an explicit zero.
`xxsym_space_load_file` and `xxsym_space_load_memory` require options with
`has_load_base=true`; NULL options or a missing base return
`XXSYM_E_INVALID_ARGUMENT` before file access, with mapping ID zero and no
mapping added. `space_add_module` always requires its explicit base parameter.
Adapter load/map/event APIs already require and forward explicit bases.
Standalone `module_open_*` still defaults to the preferred image base.
`space_*` address arguments are load VAs. Space symbol/line outputs apply that
mapping's base; other nested records remain RVAs. Unwind contexts also carry
the active base so the executor and memory callbacks use correct load VAs.

Space enumeration and reverse queries are available through
`xxsym_space_enum_symbols`, `xxsym_space_enum_lines`, and
`xxsym_space_line_to_addrs`. Pass mapping ID zero for every mapping, or a
nonzero ID for exactly that mapping. Results carry `mapping` (ID, name, module,
base and size) plus `symbol` or `line`; each direct VA uses that mapping's base.
Mappings are visited in ascending load-base order, including repeated mappings
of one module. A missing ID/empty space returns `NOT_FOUND`. Query-filter ranges
are load VAs intersected with each mapping; the module query sees converted
RVAs. A caller limit applies across all mappings; the shared record budget is
the smallest selected module's max_records. Callback END ends the entire query;
other errors propagate. Returned payloads retain the normal borrowed lifetimes.

The other native module queries with VA-bearing output now have space forms:
`enum_aliases`, `next_step_line`, `get_func_at`, `get_func_by_id`, and
`get_inline_stack`. Existing space resolve-address/name and address-to-line
queries already apply the mapping base. Function results decorate the embedded
symbol; ranges, entry/prologue/epilogue offsets and variable locations remain
RVAs. `space_get_inline_stack` copies its frame array and rebases both executing
and call-site line VAs. Free `frames` with `xxsym_free`; strings/checksums are
still module-borrowed. Unwind records use RVAs rather than VA fields and already
have space forms. IL records have no native VAs. `xxsym_space_rva_to_va` requires
one nonzero mapping ID, checks its bounds, and returns mapping identity and the
converted RVA/VA pair. Module info describes the standalone base; mapping info
already provides the space equivalent. `module_va_to_rva` returns no VA.

All five space result types carry their own library-filled `struct_size`.
Space queries compute addresses directly with the mapping's base and extent;
an unrelated standalone base (including one whose addition would overflow)
does not affect them. A filtered enumeration outside every selected mapping
returns `NOT_IMPLEMENTED` when none exposes the requested enumeration hook.
Absent inline call-site lines remain zeroed. Empty successful inline stacks
have `frames=NULL` and `count=0`; inline-query failures clear the whole result.

The `_ex` variants of module/space `resolve_address`, `addr_to_line`,
`get_func_at`, and `get_inline_stack` accept `XXSYM_PC_RETURN_ADDRESS`. A nonzero
PC is decremented once **before** mapping/function/line/inline selection; PC zero
stays zero. Pass flags zero for an instruction/fault PC, or an interrupted PC
from an unwind result with signal_frame=true. Unknown bits return
`INVALID_ARGUMENT`. Original entry points keep their instruction-PC semantics.
The `_ex` flag is for lookup only; do not also decrement the supplied PC.

Portable PDB uses `{module, method_token, il_offset}`. The token includes the
metadata table tag, and offsets/ranges are method-relative IL bytes. Native
address lookup and native rebasing do not apply. Managed local slots use
`XXSYM_LOC_IL_SLOT` and a separate slot callback, never a native register ID.

xxsym_module_il_get_metadata exposes module-owned documents, local details,
imports, method details, embedded source and Source Link bytes. Arrays,
strings and blobs remain valid until final module release, including after
native rebasing. Blobs are length-delimited; they need not be NUL-terminated.
GUIDs preserve the original 16 metadata bytes. Nil IDs/tokens are zero.
Source Link is returned as data; the query does not fetch URLs.

Local-detail IDs identify the corresponding public variables.
scope_import_ids follows the scope ordering of the matching public
xxsym_il_method_info. Import kinds and signature/value bytes retain their
Portable PDB encodings; this API does not materialize CLR types.

xxsym_module_il_line_to_ranges matches the exact UTF-8 file path and
1-based starting source line of non-hidden sequence points. It enumerates
all matching method-token/IL intervals without snapping or native rebasing.
An empty document name is a valid exact-match key when present in metadata.
Callbacks follow the existing sequence-point ownership and END/error rules.

IL intervals are half-open. Without a known method body length, a final
sequence point may have end_il_offset == UINT32_MAX, meaning unknown rather
than an actual executable end. UINT32_MAX is not a valid lookup IL offset.

Nested metadata arrays use contiguous elements with stride `sizeof` their
public element type (including imports, hoisted scopes and uint32_t scope IDs).
These layouts and strides are frozen within this ABI; element structs have no
size negotiation. `xxsym_il_metadata.struct_size` is library-filled, not capacity.
`method_count` covers MethodDef tokens, including methods without debug rows.
Document/import-scope IDs are 1-based. Locals include unreferenced metadata rows;
only scoped rows join to variables from `xxsym_module_il_get_method`.
Import assembly references retain Portable PDB AssemblyRef RIDs and type
references retain TypeDefOrRef coded indices, despite the token field names.
`has_body_length` distinguishes known PE lengths (including zero) from unknown
standalone-PDB lengths. Hidden sequence points terminate preceding IL intervals
and remain visible in forward enumeration; reverse lookup excludes them.

## Results, lookup and ownership

FUNCTION takes precedence over THUNK, DATA/TLS, then PUBLIC/EXPORT fallback.
Providers choose the smallest enclosing function range, retain all folded
aliases and return `E_AMBIGUOUS` with a deterministic lowest-ID candidate for
exact ties. Enumerate aliases for all matches. Public fallbacks are bounded by
their section and optional maximum distance. IDs are stable until module
release; their high byte identifies the provider and low 56 bits its local ID.
Type database references are native uint32 IDs in the selected source database;
wrap them with `XXSYM_MAKE_ID` before module type lookup.

The dispatcher compares actual containing function intervals across providers.
Native providers expose open-time ranges without building locals or types.
The public symbol size
remains its provider's bounding size, and a query in a gap between a
function's discontiguous ranges keeps that bounding metric. Equal-rank name matches at the same
native address and kind are equivalent; distinct targets retain ambiguity,
including ambiguity reported by a later provider. The earlier source supplies
the deterministic candidate. alias_count continues to describe provider-local
folded aliases, rather than a cross-provider name-match count.
PUBLIC/EXPORT aliases at one address do not make address lookup ambiguous.
`get_func_at` returns `E_AMBIGUOUS` with valid function details for exact folded
FUNCTION ties. Discontiguous containing ranges may precede the entry RVA;
displacement is zero there, and entry/ranges retain their actual RVAs.

Local LABEL records remain enumerable and explicitly filterable. In default
address lookup they rank below PUBLIC/EXPORT and do not shorten native
fallback intervals.

Adapter name results remain valid until the next name, overlay-name or
symbol-name lookup on that adapter, or its destruction. Shared callers must
serialize lookup and consumption, or copy the name before another lookup.
The public xxsym_name_cache API instead retains immutable strings until cache
destruction and returns LIMIT when its fixed capacity is exhausted.

Raw, qualified and demangled names are separate. Demangling uses xxdemangle;
its dependency is already linked. Direct allocated demangled/type-name/evaluated
byte results use `xxsym_free`. Other query strings, arrays, function details,
inline stacks, type records and unwind payloads are borrowed until final module
release. Enumeration record pointers are callback-only; their payloads remain
module-owned. Mapping names returned by `space_get/find_module` expire when
that mapping is removed; space symbol output module names have that same lifetime.
Inline arrays are interned by complete answer rather than queried PC. Their
storage is bounded by the loaded symbol, line and inline-range boundaries,
and they remain immutable until final module release, including after rebase.

File/device input is read-only. File strings and copied input bytes are owned
by the module. With `copy_memory=false`, bytes must outlive the module. Devices
are borrowed `xx_io_device*` objects and must outlive it. Providers copy any
option strings they retain.

Each `module_open_file` (also used by `space_load_file` and adapter `load_file`)
reads its primary file once into one immutable, reference-counted input image.
PDB, DWARF, symtab, Portable PDB and unwind providers retain that image and use
small independent memory-reader views; they do not retain separate whole-file
copies. Every buffered companion PDB, `.debug`, `.dwo`, dSYM file or PDB peer
executable has an image in the same module's input set. Windows sharing uses
`FileIdInfo`'s 128-bit file ID and volume serial; the 64-bit index is used only
when `FileIdInfo` is unsupported. POSIX uses device and inode. Equal identity,
size and last-write time are required; a zero or unavailable ID disables
sharing. This permits case/spelling aliases and hard links while avoiding
sharing distinct or changed files. The cache is local to one module open.
It releases raw bytes immediately when only its cache reference remains;
identity records can remain until discovery finishes. A later request for an
unretained candidate reads it again. During discovery raw storage is bounded
by the largest current candidate plus images retained by the module/providers,
including the primary; decoded sections have separate storage.

For x86 unwind, a companion PDB already retained by the PDB provider is borrowed
from the cache. Otherwise unwind retains an ordinary streaming file device and
reads only the required streams; it does not allocate/retain a whole-file PDB
image. This also applies to rejected candidates in unwind-only opens.

`module_open_memory` / `space_load_memory` preserve their existing contract:
`copy_memory=true` (default) makes exactly one whole-input copy; after a
successful open the caller can discard its buffer. With `copy_memory=false`,
every provider borrows the exact caller buffer without a whole-input copy;
keep its bytes alive and unchanged through final module release, including
all space/adapter references. `module_open_device` snapshots the borrowed
device once, preserving its seek position, and keeps the documented requirement
that the device outlive the module. Adapter `load_memory` continues to copy once.

Plain bounded reads, rather than file mapping, provide stable owned bytes and
avoid faults from truncating a live mapping. Windows uses `CreateFileW` with `GENERIC_READ` and
`FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE`, with the same extended-path
conversion and UTF-8/CP_ACP retry as `xx_io_file_open`. POSIX uses `open(O_RDONLY)`
and `fstat`. Size and last-write time are compared before and after each
snapshot; a difference, failed metadata read or incomplete read returns `IO`.
The handle then closes. This detects observable changes during the read; it is
not a transactional snapshot if a writer restores both size and timestamp.
Callers needing that guarantee must serialize writes. Later file changes do
not affect completed snapshots. A retained streaming unwind PDB keeps the
previous streaming contract: callers must prevent mutation during its use. Inputs are
size-checked before allocation against `max_input_bytes`, `SIZE_MAX` and the
reader's signed 64-bit offset limit, including files above 4 GiB on 32-bit
builds. Empty files have a valid empty image and are passed to normal format
recognition. No mapping capability or mapping fallback is needed.

One owned buffer per retained file/device, or one/zero per copied/borrowed
memory input, describes raw input storage only. Decoded PDB streams, relocated
or decompressed DWARF/CFI sections, embedded Portable PDB inflation, symbol/line
indexes, types and query caches still require their existing storage. The
input image's references are released only after reader/decoder teardown, and
the module releases its final reference after closing every provider. Error
paths obey the same order. Reference counts use the existing graph-wide caller
serialization contract and require no additional atomics. Cancellation callbacks/user are used during open
only and are released before a successful open returns. Per-query filter,
location-evaluation and unwind cancellation remain separate. Release the caller's reference after adding
a module to a space; the space keeps its own reference.
Final release invalidates the module pointer; further calls using it are invalid.
`open_memory` requires file layout, including headers and file-offset sections.

Query options `progress`, `symbol_search` and filter `resolve_flags` are
currently unused. `XXSYM_RESOLVE_ALLOW_OUT_OF_SECTION` does not relax section
bounds. `allow_symbol_server` permits companion network paths; query opens do
not contact HTTP symbol servers. `merge_symtab_gaps=true` attaches the symtab
provider alongside debug providers, including duplicate rows; it does not
deduplicate or suppress covered symbols. With false, symtab attaches only when
no PDB/DWARF provider applies. The dispatcher uses the native providers
already opened for this decision; it does not construct them again. `source_mask` and `enable_symtab_fallback` still
control which providers may attach.

Flag families offer distinct tagged `_V2` constants. Combine constants within
one family, or OR its `*_FLAGS` tag with existing names; passing a tagged flag
to another family returns `E_INVALID_ARGUMENT`. Existing flag names and numeric
values remain accepted for compatibility. Their untagged historical bit values
overlap across families and cannot identify accidental cross-family use.

`NOT_IMPLEMENTED` means a missing capability, `NOT_FOUND` means a completed
search without a match, and malformed recognized input must return `BAD_FORMAT`
instead of being hidden by fallback. When fallback finds no successful answer, `UNSUPPORTED` takes precedence over
`NOT_FOUND`, which takes precedence over `NOT_IMPLEMENTED`. Hard errors and
cancellation still propagate immediately. `UNAVAILABLE` means a variable has no live
location at the requested PC. `END` from enumeration callbacks stops normally;
other errors propagate. Limits/cancellation bound hostile input and total
enumeration work. Output arguments are valid only on OK or the documented
ambiguous-candidate result. Native PDB, DWARF and symbol-table providers, managed IL queries, location
evaluation, unwind parsing/execution, demangling and adapters are implemented.
Capability coverage depends on the format; unsupported queries retain their
explicit status. These additions do not establish full unwind coverage or
resolve the remaining lane U x64 simulation failures.
Whenever `max_records` truncates an enumeration, it returns `E_LIMIT`, including
a shared budget across providers. A smaller explicit filter limit and callback
`E_END` stop successfully. Line zero is invalid for native and IL reverse lookup;
type ID zero means unknown and returns `NOT_FOUND`. unwrap/type-size outputs are
cleared on failure.

## Lines, variables and unwinding

Source lines and columns are 1-based, zero unknown. Convert present CodeView
zero-based columns by adding one. Preserve hidden line markers FEEFEE/F00F00
and set `is_hidden`; do not infer undocumented step-through semantics. DWARF
line indexes stop at end-sequence boundaries. Inline stacks are innermost first
and keep both executing line and parent call-site line. Functions expose ranges,
signature/calling convention, lexical scopes, parameters/locals/statics/constants,
frame bases and location lists. Deduplicate PDB home copies including BPREL.
`next_step_line` requires a current line and selects the earliest later visible
statement row in the same function when one is known. It does not cross a gap
in line coverage; no eligible row returns `NOT_FOUND`. It describes a source
step target rather than control-flow execution. `format_type_name` treats `name`
as an optional declarator identifier; NULL/empty requests an abstract spelling.

Locations describe register slices, register/frame/CFA-relative memory, rebased
addresses, TLS, constants, composite bit pieces, raw DWARF expressions and IL
slots. The evaluator takes PC RVA, load base, frame/CFA/TLS values with presence
flags, target endian/address size, callbacks and budgets. It selects live ranges
and preserves gaps; callbacks read exact target-order bytes at load VAs.
The last matching explicit location range wins. If no explicit range matches,
the last default applies; an explicit unavailable range overrides a default.

`xxsym_eval_frame_base(module, function, context, &integer)` evaluates
`DW_AT_frame_base` or the PDB local-frame register, returning the scalar value
without dereferencing an address result or making the caller decode register
bytes. `xxsym_eval_parameter_base` does the same for PDB's distinct parameter
base. `xxsym_eval_variable` selects the parameter base for PDB PARAM variables
and the local frame base for other frame-relative variables; register and
constant locations need neither. PDB parameters never borrow the local frame
base supplied in context. The original FRAME_REL records remain unchanged;
low-level `eval_location` still uses the caller's frame_base. Use the variable
helper to avoid selecting that base yourself. An unavailable live range stays
unavailable without trying to read an unrelated frame register.
PDB function frame/parameter-base records and the integer helpers use the same
architecture-aware decoding: x86/x64 decoded CodeView registers, ARM selectors
from S_FRAMEPROC flags. Legacy x86/x64 S_BPREL32 records without S_FRAMEPROC use
the architectural BP. S_LOCAL parameter flags consume their type-declared
parameter slots before remaining legacy records are classified; home copies
consume no extra slot. Only valid procedure/member-function types supply a
parameter count. These corrections change previously unavailable PDB base
records and misclassified legacy variables; public record layouts and provider
tables remain unchanged.

When DW_OP_call_frame_cfa or CFA_REL needs an unset CFA, evaluation computes it
from the selected DWARF CFI row and this frame's registers/memory. Register plus
offset and CFA-expression rules share the expression operation/cancellation
budget; recursive CFA expressions fail with BAD_FORMAT. Non-DWARF unwind
caller-SP conventions are not treated as DWARF CFA rules. A supplied CFA wins.
CFI expression operands use the module's byte order and address width. Missing
CFI returns `UNAVAILABLE`. One `max_operations` budget covers location selection,
frame-base evaluation and retry within each `xxsym_eval_variable` call.
Evaluation `pc_rva` always denotes the instruction: after a return-address
lookup, derive it as `(pc ? pc-1 : 0) - mapping.load_base`.

An unset context address_size (zero) inherits the module width. An unset
big_endian (false) inherits the module byte order; true explicitly requests big
endian. To explicitly select little endian on a big-endian module, set
`context_flags=XXSYM_EVAL_EXPLICIT_ENDIAN` and big_endian=false. This input
extension is appended after the entire original context layout. Evaluators
accept the original size (`offsetof(xxsym_eval_context, context_flags)`), the
size ending with `context_flags`
(`offsetof(xxsym_eval_context, read_entry_register)`) or the current sizeof,
copying only the validated byte count into a zeroed local context. Unknown
sizes or flags are invalid. Existing fields keep their offsets, values and
meaning; the entry-value fields below are a second appended extension.

### Inline frames

`xxsym_module_get_inline_stack` stays as it was (names and lines). The ABI 3
queries describe every frame of the inline stack as an object of its own:

| Query | Result |
|---|---|
| `xxsym_module_get_inline_frames(module, pc, flags, &stack)` | `xxsym_inline_frame_ex` per frame, innermost first, the physical function last |
| `xxsym_module_get_inline_by_id(module, inline_id, &frame)` | one inline instance, without an executing line |
| `xxsym_module_get_frame_func(module, frame_id, &function)` | the frame's own variables as a `xxsym_func_info` |
| `xxsym_module_get_func_by_id(module, inline_id, &function)` | the same view for an inline id (ids of inline instances used to be `NOT_FOUND`) |
| `xxsym_module_inline_step_out(module, pc, flags, &out)` | ranges to leave and the call-site line |
| `xxsym_space_get_inline_frames`, `xxsym_space_inline_step_out` | the same for a load VA, with the mapping |

The name `get_inline_stack_ex` already belongs to the variant with PC flags,
so the extended query is `get_inline_frames`. `pc` and `flags` follow the other
`_ex` queries (`XXSYM_PC_RETURN_ADDRESS` looks up `pc - 1`).

The caller owns the frame array: set `stack.struct_size`,
`stack.frame_struct_size = sizeof(xxsym_inline_frame_ex)` (also the array
stride), `stack.frames` and `stack.capacity`. `stack.count` receives the number
of frames at `pc`. If it exceeds the capacity, the first `capacity` frames are
filled and the status is `BUFFER_TOO_SMALL`; capacity 0 with a NULL array asks
for the count. A caller built against a later, larger frame struct gets the
tail zeroed and `struct_size` tells how much was filled; sizes below the first
published ones, and a `frame_struct_size` that is not a multiple of the frame
struct's alignment, are `INVALID_ARGUMENT`.

Frame fields:

- `inline_id` names one inline instance: the DWARF `DW_TAG_inlined_subroutine`
  DIE, or the PDB `S_INLINESITE` of its function. For the physical frame it is
  the function's symbol id. It is stable for the module lifetime (also across
  rebases and when the module is mapped several times) and is not stable across
  module opens. `get_func_by_id` and `get_frame_func` accept every `inline_id`;
  `get_inline_by_id` accepts inline instances only: a function id (the physical
  frame) or any other id of a known source is `NOT_FOUND`, id zero or an
  unknown source byte is `INVALID_ARGUMENT`, a source without a provider in
  the module is `NOT_IMPLEMENTED`.
- `symbol_id` repeats `xxsym_inline_frame.symbol_id`. For DWARF it equals
  `inline_id`; for PDB it is the inlinee and is shared by all instances of one
  function, so it does not select an instance.
- `origin_id` identifies the inlined function itself (DWARF abstract origin,
  PDB inlinee): equal for all instances of one function, an identity only.
  `origin_function_id` is the FUNCTION symbol of that function's out-of-line
  copy when the module has one, else zero.
- `function_id` is the physical function, `parent_id` the enclosing frame's
  `inline_id` (zero for the physical frame), `depth` is 0 for the physical
  function, 1 for an instance inlined directly into it, and so on.
- `entry_rva`: DWARF `DW_AT_entry_pc` (address or DWARF 5 offset form) when it
  lies in the instance, else the instance's lowest address; PDB: the first
  annotated code range of the site.
- `ranges`: all code ranges of the instance as RVAs, sorted and merged, so a
  discontiguous instance (cold parts, code moved by the optimizer) has several.
  They are borrowed until the final module release. The physical frame reports
  the function's ranges exactly as `xxsym_func_info` does.
- `line` is the line executing in the frame at `pc` (for an enclosing frame:
  the call it is in), `call_line` the call site in the enclosing frame. A line
  with a code range gets VAs from the module or mapping base; an unknown line
  has `struct_size` zero. PDB call lines come from the enclosing site's
  annotations at `pc`; `get_inline_by_id` reports the one at the instance's
  entry.

Variables per frame: `xxsym_module_get_frame_func` (and `get_func_by_id` with
an inline id) returns a function view of the instance: `symbol` (id, name,
entry RVA, size = bytes of its ranges), `ranges`, `entry_rva`, and only the
instance's own parameters, locals and nested lexical blocks. Scope 0 is the
instance; instances inlined into it are not included, they are frames of their
own. Frame fields, calling convention, `frame_base` and `parameter_base` are
those of the physical function, therefore `xxsym_eval_variable`,
`xxsym_eval_frame_base` and `xxsym_eval_parameter_base` work unchanged with
the physical frame's registers. DWARF takes the return type from the abstract
origin; PDB reports no return type for an instance. For a function id
`get_frame_func` returns the function without the variables and scopes of the
instances inlined into it, while `get_func_by_id` keeps listing every variable
of the function as before. Variable ids are the same in all these lists;
parameter indexes are renumbered per frame. Views are built once and borrowed
until the final module release.

Stepping out: `xxsym_module_inline_step_out` returns the innermost instance at
`pc`, its ranges and its call-site line. Run until the PC is outside all
ranges; execution is then in the frame `parent_id`. `NOT_FOUND` means `pc` is
not inside an inline instance. `UNAVAILABLE` means the innermost instance has
no code range to report (an older provider table, or a provider frame without
ranges).

A provider that only has the plain inline stack (an older table) still answers
`get_inline_frames`, with `inline_id` zero and no ranges for its inline
frames; `inline_step_out` is then `UNAVAILABLE`.

### Entry values

`DW_OP_entry_value` / `DW_OP_GNU_entry_value` describe a variable by the value
a register had when the function was entered. The evaluator asks, in order:

1. `read_entry_register(entry_user, reg, bytes, size)`: the debugger's own
   record of the registers on entry to the function containing `pc_rva` (same
   slice and byte order as `read_register`). `UNAVAILABLE` or `NOT_FOUND` mean
   it does not know that register; any other error ends the evaluation.
2. The caller's call-site parameters, when `has_caller` is set: the
   `DW_TAG_call_site` (or `DW_TAG_GNU_call_site`) whose return address is
   `caller_pc_rva`, and its `DW_TAG_call_site_parameter` for that register.
   Its `DW_AT_call_value` is evaluated against the caller frame:
   `read_caller_register(caller_user, ...)` supplies the registers as unwound
   to the caller, memory uses `read_memory`/`user`, the PC is
   `caller_pc_rva - 1`. `caller_module` NULL means the caller is in the
   evaluated module. `caller_frame_base` and `caller_cfa` are optional; a
   missing frame base is computed from the caller function, a missing CFA from
   its unwind row. A call site that names another callee is not used: the
   frame was then entered through a tail call and the values would be wrong.
   The comparison is by raw symbol name only, so a call site whose target is
   spelled differently from the callee's symbol (import thunks, decorated
   names) is skipped as well: the result is `UNAVAILABLE`, never a wrong
   value. Indirect calls carry no callee and are accepted.
   `caller_module` is queried during the evaluation and must be serialized
   by the caller like the evaluated module.
3. Otherwise the result is `XXSYM_E_UNAVAILABLE`.

A register block (`DW_OP_regN`, `DW_OP_regx`, `DW_OP_regval_type`) uses both
sources. Any other block is evaluated with the entry registers and current
memory, which needs `read_entry_register`. Entry values nested inside a
call-site value are `UNAVAILABLE` (the caller's own entry state is not part of
the context). Expressions evaluated inside one another (entry-value blocks,
call-site values, `DW_OP_call*` targets) are limited to 16 levels in total;
deeper or self-referential expressions end with `XXSYM_E_LIMIT`.

### Location provider context

Some DWARF operators name things relative to their compilation unit: base
types (`DW_OP_const_type`, `regval_type`, `deref_type`, `convert`,
`reinterpret` and the GNU forms), other DIEs (`DW_OP_call2`, `call4`,
`call_ref`) and `.debug_addr` entries (`DW_OP_addrx`, `constx`,
`GNU_addr_index`, `GNU_const_index`). `xxsym_location` cannot carry that unit
and its layout is frozen, so the provider keeps it:

- `xxsym_module_get_location_ex(module, &location, &extended)` returns a copy
  of the location with `provider_context`, an opaque borrowed handle valid
  until the final module release (also across rebases), plus the unit's offset
  and DWARF version. NULL means there is none: other providers, or expression
  bytes the caller built itself.
- `xxsym_eval_location_ex(module, &extended, &context, &result)` evaluates one
  location with that context. A context of another module is
  `INVALID_ARGUMENT`.
- `xxsym_eval_location`, `xxsym_eval_variable` and the base helpers look the
  context up themselves for locations the module handed out, so most callers
  need nothing new.
- The context is recorded per expression bytes. If two units share one
  location-list entry, the unit decoded last is the one found.

Typed stack entries are integers of 1, 2, 4 or 8 bytes (signed, unsigned,
boolean, character, address encodings) and IEEE float/double; arithmetic and
comparisons follow the operand type, the generic type converts as a signed
address-sized integer. A typed entry under `DW_OP_stack_value` yields a value
of the base type's size. Other base types (16-byte integers, long double,
complex, decimal) and typed operators without a context are `UNSUPPORTED`.
Operands of two different base types in one operation (except an integer
shift count) and a typed address operand of `DW_OP_deref_type` are
`BAD_FORMAT`.
`DW_OP_call*` runs the target DIE's location for `pc_rva` on the same stack;
a target without a live location has no effect.

### Debugger stack and locals sample

The host supplies separate current/caller register snapshots through callbacks;
`host_frame` contains registers and a target-memory handle. `host_read_register`,
`host_write_register`, and `host_read_memory` use the public callback signatures.
This example prints scalar locals up to eight bytes; a UI can instead format
them using the variable's type. Limit depth and keep both snapshots alive.

```c
static void show_stack(xxsym_space *space, uint64_t pc, host_frame current)
{
    bool return_pc = false;
    for (unsigned depth = 0; depth < 64 && pc; ++depth) {
        xxsym_space_func_info f;
        xxsym_line_info line;
        xxsym_eval_context e = {0};
        xxsym_unwind_context u = {0};
        xxsym_unwind_result step;
        host_frame caller = current; /* separate output registers */
        uint32_t flags = return_pc ? XXSYM_PC_RETURN_ADDRESS : 0;
        xxsym_status st = xxsym_space_get_func_at_ex(space, pc, flags, &f);
        if (st == XXSYM_OK || st == XXSYM_E_AMBIGUOUS) {
            printf("%s!%s", f.mapping.name, f.function.symbol.name);
            if (xxsym_space_addr_to_line_ex(space, pc, flags, &line) == XXSYM_OK)
                printf(" %s:%u", line.file, line.line);
            putchar('\n');
            e.struct_size = sizeof(e);
            e.pc_rva = (return_pc && pc ? pc - 1 : pc) - f.mapping.load_base;
            e.load_base = f.mapping.load_base;
            e.read_register = host_read_register;
            e.read_memory = host_read_memory;
            e.user = &current;
            for (size_t i = 0; i < f.function.variable_count; ++i) {
                const xxsym_variable *v = &f.function.variables[i];
                xxsym_eval_result value = {0};
                uint64_t size;
                unsigned char bytes[8];
                if (xxsym_module_type_size(f.mapping.module, v->type_id, &size) != XXSYM_OK || size > 8)
                    continue;
                if (xxsym_eval_variable(f.mapping.module, &f.function, v, &e, &value) == XXSYM_OK) {
                    st = XXSYM_E_UNAVAILABLE;
                    if (value.kind == XXSYM_EVAL_ADDRESS)
                        st = host_read_memory(&current, value.address, bytes, (size_t)size);
                    else if (value.byte_count >= size) {
                        memcpy(bytes, value.bytes, (size_t)size);
                        st = XXSYM_OK;
                    }
                    if (st == XXSYM_OK) {
                        printf("  %s = 0x", v->name);
                        for (size_t j = 0; j < size; ++j) printf("%02x", bytes[j]);
                        putchar('\n'); /* bytes are in target order */
                    }
                }
                xxsym_free(value.bytes);
            }
        }
        u.struct_size = sizeof(u);
        u.pc = pc;
        u.pc_is_return_address = return_pc;
        u.input = (xxsym_register_set){host_machine(&current), host_read_register, NULL, &current};
        u.output = (xxsym_register_set){u.input.machine, NULL, host_write_register, &caller};
        u.read_memory = host_read_memory;
        u.memory_user = &current;
        if (xxsym_space_unwind_step(space, &u, &step) != XXSYM_OK) break;
        current = caller;
        pc = step.caller_pc;
        return_pc = !step.signal_frame;
    }
}
```

Unwind records represent CFI rules/CIE/FDE, PE x64/ARM64 payloads, PDB FPO and
FRAMEDATA programs. All frame/local/parameter/saved-register sizes are bytes;
multiply FPO dword counts by four, and treat cbSavedRegs as bytes, not a mask.
CFI source/FDE selection precedes row-cache reuse, so earlier queries cannot
change the winning source. An x86 PE opens its matching local companion PDB
independently for FPO/FRAMEDATA; CodeView identity and age must match. Explicit
debug paths, adjacent PDBs, original local CodeView paths, and configured search
directories follow the native provider's companion-path policy and input limits.
A NULL entry in `debug_search_paths` makes module open fail with
`XXSYM_E_INVALID_ARGUMENT`.

Companion PDB search rule - "explicit fails, implicit continues". It is the
same in the PDB provider and in the unwind provider's x86 companion discovery:

- The explicit candidate is `debug_path` from the module options. When that
  file cannot be opened or read (`XXSYM_E_IO`), exceeds `max_input_bytes`
  (`XXSYM_E_LIMIT`) or is a corrupt PDB (`XXSYM_E_BAD_FORMAT`), opening fails
  with that error. There is no fallback to other candidates.
- Implicit candidates are tried in order: the CodeView file name next to the
  executable, the original CodeView path, then each `debug_search_paths`
  directory. A missing candidate is skipped. An oversized or corrupt one does not stop the search;
  only `LIMIT` and `BAD_FORMAT` are remembered (the first one) and returned
  when no candidate yields a valid matching PDB. Other candidate errors are
  skipped, except out of memory and cancellation.
- A candidate that is not a PDB at all, or a PDB whose CodeView identity or age
  differs, does not apply to this image. It is skipped without an error, also
  when it is the explicit path, and the search continues.
- The companion-path policy is unchanged: without `allow_symbol_server` a
  network, UNC or device path is never opened, explicit or not, and is skipped.
- Out of memory and cancellation always end the search at once.

On Windows, Portable PDB preserves `xx_io_file_open`'s ACP fallback for a
non-UTF-8 explicit `debug_path`: it succeeds for an existing matching ANSI path
and returns `IO` when unreadable. Unwind preserves its earlier strict UTF-8
companion policy: a non-UTF-8 explicit path returns `IO`; an implicit CodeView
candidate is skipped without failing the module.

The DWARF and Portable PDB providers apply the same companion rule. Portable
PDB identity uses CodeView GUID, stamp and age; a valid identity mismatch or
another format is skipped, including for `debug_path`. Portable implicit
candidates include the adjacent image `.pdb`, adjacent CodeView filename,
recorded CodeView path and configured directories, in that order. The first
implicit oversized/corrupt error is returned only after all candidates fail.

The DWARF provider searches when the image has no usable DWARF units or line
tables. Valid empty line tables, line-only files, compressed sections (ELF
SHF_COMPRESSED zlib/zstd, zlib-gnu `.zdebug_*` and Mach-O `__zdebug_*`) and
type-only units are accepted:

- The explicit candidate is `debug_path`. `XXSYM_E_IO`, `XXSYM_E_LIMIT` and
  `XXSYM_E_BAD_FORMAT` (a recognized ELF/Mach-O that is malformed or whose
  DWARF cannot be read) fail the open with no fallback.
- Implicit candidates, in order: the `.gnu_debuglink` name next to the image,
  the same name in a `.debug/` folder next to the image, the Mach-O dSYM
  bundle `<image>.dSYM/Contents/Resources/DWARF/<image name>`, then the
  debuglink name in each `debug_search_paths` directory. Missing or
  unreadable candidates are skipped; the first oversized or corrupt one is
  reported only when no candidate yields matching DWARF.
- Identity: malformed recognized containers/debug payloads are diagnosed before
  comparing identity. A valid debuglink candidate must match the recorded CRC-32 and a dSYM
  candidate the image's `LC_UUID`; a mismatch is skipped like a file without
  usable DWARF, explicit or not. With no debuglink and
  no UUID only an explicit `debug_path` is tried, without an identity check.
- A malformed `.gnu_debuglink` or `LC_UUID` in the image itself is image
  corruption and fails with `XXSYM_E_BAD_FORMAT` before any search.
- The companion-path policy, out of memory and cancellation behave as above.

Split DWARF (`.dwo`) follows each skeleton unit, including images with multiple
compile units. Each split unit retains independent sections and inherited
skeleton address/line context; provider records and type IDs are joined. Every
candidate is implicit because its name comes from the image - the
`DW_AT_dwo_name` path as recorded, its file name next to the image, the name
under `DW_AT_comp_dir`, then each search directory. A candidate whose single
unit has a different DWO id is skipped. A missing `.dwo` degrades: the module
opens with the skeleton unit only (its ranges and line table; no split
functions, variables or types). An oversized or corrupt `.dwo` does not stop
the search, but when no candidate matches, its error (the first one) fails
the DWARF provider's open. The query API has no per-unit diagnostic status,
so a corrupt split unit is reported rather than silently dropped.

Split DWARF companion search tries loose `.dwo` files first, followed by
`<image-path>.dwp` and `<image-basename>.dwp` in the debug search directories.
The existing companion path policy applies to both. A CU is attached only
when its GNU DWARF-4 signature or DWARF-5 header signature matches the skeleton
and its unit kind is appropriate. Missing, mismatched or corrupt packages
degrade to skeleton-only data; allocation failure and cancellation propagate.
Packages larger than `max_input_bytes`, or exceeding the module's cumulative
package-byte budget (also `max_input_bytes`), degrade to skeleton-only data.
Compressed package sections (SHF_COMPRESSED zlib/zstd and GNU `.zdebug_*.dwo`)
are decoded; see "Round 4 DWARF" below. v2 types/macinfo/macro and v5 macro columns, and unknown
column IDs, are ignored because compile-unit queries do not consume them.
Package contexts and section bytes are owned once by the module and shared by
its CUs; a sorted signature index supports logarithmic lookup. Combined readers
borrow skeleton line/address/frame/ranges sections and reuse its parsed line
tables; package contributions are borrowed too. Loose split contributions are
copied while the temporary loose reader is alive.

GNU DWARF-4 `.dwo` companions now attach using the root GNU DWO id (older
versions retained only their skeletons). Accordingly, corrupt or oversized v4
loose `.dwo` files now follow the same error policy as v5 loose companions
above. A loose `.dwo` containing multiple units (including type units)
attaches its one matching split compile unit; see "Round 4 DWARF" below.

Checked DWARF opens classify allocation failures using reader-owned sticky
status, including private nested ELF allocation status. Allocations failed by
caller progress/cancel callbacks do not change this status. Compressed-section
zlib/zstd decoders expose per-call status from their own allocation sites, so
decoder allocation failures also return OUT_OF_MEMORY. Corrupt compressed data
continues to return BAD_FORMAT. Compressed-section, uncompressed package and
loose-open OOM sweeps verify explicit OOM, leak-free cleanup and successful retry. GNU v4 `.debug_loc.dwo` kinds 0..3 are supported; GNU
defines no kind-4 offset-pair encoding (DWARF-5 offset pairs use `.debug_loclists`).


The executor handles supported CFI, PE and x86 frame programs; unsupported
encodings and states return an explicit error. A successful step writes caller registers using callbacks; write
callback failure can leave partial output and propagates its status.

For `XXSYM_UNWIND_DWARF_CFI`, unwind_result.cfa is the CFA computed from the
selected CFI row. For `XXSYM_UNWIND_PE_X64`, `XXSYM_UNWIND_PE_ARM64`,
`XXSYM_UNWIND_PDB_FPO` and `XXSYM_UNWIND_PDB_FRAMEDATA` it is the recovered
caller SP after architectural return and any RET cleanup (equal to
caller_sp).

pc_is_return_address describes the input PC. Clear it for an initial
instruction/fault PC. When stepping to caller_pc, set it to
`!result.signal_frame`:

- signal_frame=true: caller_pc is an exact interrupted instruction address;
  the next step uses pc_is_return_address=false.
- signal_frame=false: caller_pc is a return address; the next step uses
  pc_is_return_address=true.

Do not change the current lookup adjustment based on the selected row's
signal-frame flag.

`xxsym_module_get_unwind_info_ex` and `xxsym_space_get_unwind_info_ex`
return `xxsym_unwind_info_ex`: the unchanged legacy record in `info`, plus
`personality_indirect` and `lsda_indirect`. For DW_EH_PE_indirect (0x80), the
corresponding RVA identifies the pointer slot, not its contents. This is also
the legacy API's slot convention. Direct encodings identify the target.
Absent values and PE x64/ARM64 unwind records have both flags false. The
library does not read target memory to dereference personality/LSDA slots.

ARM64 return-address authentication uses `xxsym_unwind_step_ex` or its
space wrapper and `xxsym_unwind_context_ex`. Initialize the outer struct_size
and the nested legacy context.struct_size. The callback has signature:

```c
xxsym_status authenticate_return_address(void *user, xxsym_machine machine,
    uint64_t signed_pc, uint64_t modifier, uint32_t flags, uint64_t *caller_pc);
```

The callback runs synchronously, is never retained, must not reenter the
module/space graph, and supplies a canonical caller PC on success. Its user
pointer is authenticate_user. Flag bit 0 (XXSYM_UNWIND_AUTH_KEY_B) selects key
B; clear selects key A; other bits are zero. The library tracks
DW_CFA_AARCH64_negate_ra_state (0x2d), including CFI remember/restore state,
and the CIE B augmentation. DWARF uses the selected row's CFA as the signing
modifier. Windows ARM64 pac_sign_lr (0xfc) uses key B and SP at that unwind
operation, after preceding stack restorations. Unsigned rows do not invoke
the callback. Callback errors propagate before any output-register writes.

With no callback, a signed ARM64 address is stripped: pac_va_bits=0 selects
48; explicit widths 1..56 are accepted. For the 8-byte ARM64 address, keep
the low N bits and fill bits 63:N from the original address-range selector
in bit 55. This discards PAC bits and the top byte used by TBI; pointer tags
are not retained. The selector is independent of bit N-1. Select N to
match the target address space. Other address sizes or machines with a
signed-RA state return UNSUPPORTED. Stripping never verifies a signature.
The extended result flags contain XXSYM_UNWIND_RA_AUTHENTICATED on callback
success or XXSYM_UNWIND_RA_STRIPPED on fallback; unsigned addresses have zero
flags. Both the PC and the restored return register receive the canonical
address. The legacy step API retains UNSUPPORTED for signed return addresses;
use the extended API for authentication or stripping and its provenance flag.
This is host-independent processing of recorded target state; the
library does not execute target authentication instructions or hold keys.
The extended ARM64 executor uses live X30 when a row omits a return-register
rule, as required at entry and after restoring LR. An explicit undefined rule
still returns END. For compatibility, the legacy step retains its earlier
END result for omitted return-register rules; metadata rule lists are unchanged.

The three ABI-3 unwind records begin with uint32_t struct_size. Their
minimum sizes are XXSYM_UNWIND_CONTEXT_EX_SIZE_V3,
XXSYM_UNWIND_RESULT_EX_SIZE_V3 and XXSYM_UNWIND_INFO_EX_SIZE_V3.
They include all published callback/PAC/provenance/indirection fields.
Sizes below the minimum or above XXSYM_STRUCT_SIZE_MAX (64 KiB) return
INVALID_ARGUMENT before writes. Larger inputs ignore unknown tail bytes.
Outputs copy min(capacity, library sizeof), zero the unknown tail within
capacity, and return bytes filled in the outer struct_size. This applies to
module and space get_unwind_info_ex, unwind_step_ex, space_unwind_step_ex,
and adapter_unwind_step_ex. Nested legacy outputs keep library-filled sizes.
Initialize context.context.struct_size to sizeof(xxsym_unwind_context).
Execution failures may return zero or partial diagnostics; register-write
callback failures retain the legacy partial-write contract.

## MIPS targets

`XXSYM_MACHINE_MIPS32 = 5` denotes o32; `XXSYM_MACHINE_MIPS64 = 6`
denotes n32, n64, o64 and EABI64. `address_size` remains 4 for ELF32
(including n32, o64 and EABI64) and 8 for ELF64; these machines have 64-bit
general registers. ELF EM_MIPS (8) and EM_MIPS_RS3_LE (10) select MIPS64
for ELFCLASS64 or ELFCLASS32 with EF_MIPS_ABI2 (0x20), EF_MIPS_ABI_O64
(0x2000), or EF_MIPS_ABI_EABI64 (0x4000), and MIPS32 otherwise.
For MIPS64 with four-byte addresses, CFA, memory addresses and recovered
PC/SP/RA are reduced to 32 bits; register callbacks may supply sign-extended
addresses. Byte order follows the ELF header. PE machine codes 0x160,
0x162, 0x166, 0x168, 0x169, 0x266, 0x366 and 0x466 map to MIPS32.
PE 0x266 (MIPS16) and 0x466 (MIPSFPU16) identify the register family only;
PE MIPS16 instruction decoding/unwind is not implemented. Mach-O CPU types
8 and 10 are not interpreted as ELF MIPS machines (10 is MC98000).

The shared MIPS register family is appended after ARM64_RA_SIGN_STATE (312):
R0-R31 (313-344), LO (345), HI (346), FIR (347), PSR (348), F0-F31
(349-380), FCSR (381), PC (382). Canonical GPR/FPR/HI/LO/PC widths are
64 bits; MIPS32 mappings use 32-bit slices. FIR/PSR/FCSR are 32-bit.
ELF32 o64/EABI64 use the MIPS64 register/slot widths, with the same preserved
register policy as n32; the ABI itself is reported as the calling convention.
DWARF columns 0-31 are R0-R31, 32-63 are F0-F31, 64 is HI and 65 is LO.
There is no DWARF or CodeView PC column. CodeView uses the CV_M4 register
numbers and names, shared by CV_CFL_MIPS variants 16-24.

SP is R29, FP/s8 is R30 and the CFI return column is R31 (31).
For standard MIPS instructions a jal/jalr return address is call+8,
including the delay slot. For CFI lookup, the unwind executor removes the
MIPS16/microMIPS ISA tag and subtracts one byte when `pc_is_return_address`
is true. This selects the call or its delay slot, including Release 6
compact calls whose return address is call+4 and two-byte call models.
It does not decode MIPS16/microMIPS instructions. For a standard delay-slot
calling instruction's source line, query the return RVA minus 8 explicitly;
that source-line rule does not apply to R6 compact calls. The generic
address-query `XXSYM_PC_RETURN_ADDRESS` convention remains its documented
one-byte containment adjustment.

Functions of MIPS modules report `XXSYM_CC_MIPS_O32` (11), `_N32` (12),
`_N64` (13), `_O64` (14) or `_EABI` (15), appended to
`xxsym_calling_convention` in ABI 3, also for functions of split (.dwo)
units, which take the convention from the image. DWARF and symtab take it from the ELF
header: EF_MIPS_ABI EABI32/EABI64 (0x3000/0x4000) select EABI; otherwise
ELFCLASS64 is n64, ELF32 with EF_MIPS_ABI2 is n32, EF_MIPS_ABI_O64 is o64
and the rest o32. PE images and PDBs (MIPS32 only) report o32, the
convention Windows NT/CE MIPS follows. `xxsym_adapter_cc_registers`
returns the argument/return register sets keyed on the convention:
o32/o64 integer arguments R4-R7 and FP arguments F12/F14; n32/n64 R4-R11
and F12-F19; EABI R4-R11 and F12-F19 (even F12-F18 on MIPS32); integer
returns R2/R3 and FP returns F0/F2, as machine-width slices. Other
conventions return UNSUPPORTED. `xxsym_adapter_source_register` still maps
architectural GPR indices 0-31 without guessing an ABI.
C++ `_Z` names use the existing automatic Itanium demangler.
DWARF register locations and CFI use the generated mappings. Scalar
R_MIPS_32/R_MIPS_64 debug relocations are applied in either byte order,
including n64's packed relocation fields. Nonzero r_ssym is ignored when
type2/type3 are NONE. Compound n64 relocations are skipped, preserving other
scalar relocations in the section. The DWARF reader exposes its unhandled
relocation count; the existing CFI loader ABI has no diagnostic count output.
MIPS PE `.pdata` unwind and CP0 registers other than CodeView PSR are not
supported.

Round-4 registers follow MIPS_PC (382): DSP accumulators HI1 (383),
LO1 (384), HI2 (385), LO2 (386), HI3 (387), LO3 (388) with DWARF 176-181
(LLVM MipsRegisterInfo.td and GCC mips_dwarf_regno: ac<n> hi first, as
HI=64/LO=65; machine-width slices); FP condition codes FCC0-FCC7 (389-396,
1 bit); MSA vectors W0-W31 (397-428, 128 bits); MSA control registers
MSAIR, MSACSR, MSAACCESS, MSASAVE, MSAMODIFY, MSAREQUEST, MSAMAP, MSAUNMAP
(429-436, 32 bits). DSPControl has no DWARF number and is not added. FCC,
W and MSA control registers have no DWARF or CodeView number: LLVM emits
MSA vector locations as DWARF 32-63 (DW_OP_regx 32 for $w0), which
continue to decode as F0-F31. W<n> is a separate 128-bit register whose low
64 bits alias F<n> (FR=1); the canonical width of F0-F31 stays 64 bits, so
a 128-bit MSA value at DWARF 32-63 is reported as the F register only.

o32 FR=1 (`-mfp64`) is detected from EF_MIPS_FP64 (0x200) or the
`.MIPS.abiflags` fp_abi FP64/FP64A (6/7; LLVM sets only abiflags). FPXX stays
FR=0. In such modules DWARF locations DW_OP_reg/regx/breg 32-63 select the
whole 64-bit F register (also for the caller module of a call-site value,
which uses its own FP mode). In CFI, GCC and LLVM describe a saved 64-bit
F<n> (n even) as two 32-bit halves, n (low word) and n+1 (high word; lower
offset on big-endian). Only a complete pair of CFA_OFFSET halves at adjacent
offsets in that order becomes one 64-bit CFA_OFFSET rule for F<n> at the
8-byte slot start. Any other FPR column stays a 32-bit rule for the half it
names: DWARF n is {F<n>, 0, 32}, an odd n+1 is {F<n>, 32, 32} (never F<n+1>).
The unwinder then writes only those slices (the preserved full register is
dropped); an UNDEFINED half leaves the whole register unavailable. Unwinding
preserves even F20-F30 as 64-bit registers (odd FPRs are caller-saved in
FR=1). These 64-bit and high-half MIPS32 FPR descriptors have no
`xxsym_reg_to_dwarf` inverse (the MIPS32 table keeps 32-bit low slices).

MIPS16e/microMIPS: function symbols with the ISA bit (bit 0, e.g. lld's
.dynsym values for microMIPS) and line-table rows with the ISA bit (LLVM
microMIPS line programs tag every address) are stored at the even
instruction address; symbol sizes keep their extent. Plain address queries
accept tagged or untagged PCs by containment. With `XXSYM_PC_RETURN_ADDRESS`
on a MIPS module an odd PC first drops the ISA bit and then takes the
one-byte adjustment, so a tagged return address next|1 selects the call or
delay slot, not the following instruction. Space queries and space unwind
steps first try that normalized address, (pc & ~1) - 1: when it lies in a MIPS
mapping, that mapping is used, even at the exact mapping end and when another
(MIPS or non-MIPS) mapping starts at pc & ~1. Otherwise the generic rule is
unchanged (an odd return address one past a non-MIPS mapping selects the
mapping at pc - 1). Unwinding already strips the tag. No MIPS16/microMIPS
instruction decoding is done; FDEs or DWARF ranges/location lists with
ISA-tagged addresses (not produced by LLVM) are not normalized.

## Registers and threading

Register IDs are neutral whole registers plus explicit bit slices. x86 SIMD
aliases use ZMM storage; ARM32 scalar/vector aliases use Q storage; ARM64 W/S/D/Q
aliases use X/V storage. CodeView data is generated from the exact tables used
by `xx_ms_pdb_register_to_string`, with no handwritten CodeView numbers. The
generator preserves debugger-specific names as distinct IDs. Missing exact
DWARF/CodeView equivalents return NOT_FOUND; there is no invented CodeView RIP.
Inverse aliases choose the lowest table number. Register tables are immutable,
reentrant and thread safe. Regenerate with `python -I tools/generate_query_regs.py`
or verify with `--check`.

Externally serialize every operation on a module and all spaces retaining it,
including queries, lazy caches, retain/release and callbacks. Independent object
graphs can run concurrently. Callbacks are synchronous and must not reenter the
same object graph. The library uses no mutable global state for queries.

## Implementation lanes

S owns PDB/DWARF/plain symtab providers and location evaluation, plus new xxfclib
range/symtab/debuglink/UUID decoders. U owns unwind parsing/execution and its new
xxfclib CFI/PE decoders. N owns Portable PDB/IL operations and its new decoder
extension. D owns adapters, xxdemangle integration and consumer call flows;
module-load events return CONTINUE, and xxemul stays symbol-file-agnostic.
`.dwo` and CU-index v2/v5 `.dwp` companions are supported by the DWARF provider.
`xx_elf_dwarf_analysis` stays unchanged. Exact path/function ownership is recorded
in the delivered `LANES.md`. Provider folders and reserved new xxfclib source
names are discovered by CMake so lanes need not compete over central lists.

Tests: `xxsymbols_query_regs` checks all 393216 machine/CodeView IDs against
xxfclib plus DWARF roundtrips; `xxsymbols_query_dispatch` exercises routing,
lifetime, shared mappings, rebasing, errors and cancellation. The shared-library
register test checks DLL exports. All four lane tests execute their implementations. Lane N also compares
public managed metadata and reverse IL ranges against the offline SRM oracle.


## Provider compatibility

Defaults report `XXSYM_QUERY_ABI_VERSION == 3u`. The unchanged options layout
accepts versions 1, 2 and 3 with exactly `sizeof(xxsym_module_options)`.
The internal provider interface accepts version 1 with a size ending at
`offsetof(xxsym_backend_vtable, il_metadata)`, version 2 with a size ending at
`offsetof(xxsym_backend_vtable, inline_frames)`, or version 3 with the full
table size. The dispatcher copies only the validated byte count into a zeroed,
module-owned full table. Slots a version does not have are absent and return
`NOT_IMPLEMENTED` (inline frames fall back to the plain inline stack);
existing slots continue routing normally. Other version/size pairs are
rejected. ABI 3 changed no existing struct layout, signature or enum value:
it added functions and size-negotiated structs, and appended the entry-value
fields to `xxsym_eval_context`, whose two earlier sizes stay accepted.

PE module metadata (machine, image base, size) is read from the fixed headers
with the same header rules as the PE reader, without building its section
map. A PE whose section table cannot be mapped (for example an image base plus
section RVA that overflows) therefore still opens with its header metadata,
where it used to fail with `BAD_FORMAT`; well-formed PEs get identical values.


## Query completion (ABI 3)

Pre-round-3 declarations, layouts, signatures, numeric enum values and exported
names are unchanged. `XXSYM_QUERY_ABI_VERSION` remains 3. Negotiated direct outputs
negotiate capacity: set `struct_size` before calling. The minimum is the first
published complete struct size; smaller buffers and capacities above 64 KiB
(XXSYM_STRUCT_SIZE_MAX) return INVALID_ARGUMENT before any provider call or
output write. Exact-size buffers are filled within that
size. Larger buffers have their unknown tail zeroed, and `struct_size` returns
the bytes filled by this library. Reinitialize capacity before reusing a larger
buffer. Input envelopes require their first published size, ignore larger
unknown tails, and never write input bytes. Overlapping input/output buffers
are not supported. The caller must actually allocate its advertised capacity.

Legacy names retain their legacy contracts. `_sized` adds only negotiated
output capacity (or a sized input envelope) to the same call. `_ex` adds
new behavior only. Pure envelope wrappers use `_sized`; record element
accessors retain `_ex` because selecting an element is new query behavior.
ABI-3 unwind `_ex` outputs follow the same complete frozen-minimum model as
`_sized`; no `_ex_sized` wrappers are needed. Frozen minima are published
as `XXSYM_*_SIZE_V3` in `xxsym_sizes.h`: fixed values for x86/x64 Windows and frozen named-field
prefixes with original alignment types for other ABIs. They never grow
when a struct gains fields. Copies use min(capacity, library size).

New consistent names negotiate outputs that carry struct_size. Handle outputs,
scalar outputs, and functions without a structured output have no capacity to
negotiate. Every pre-round-3 export retains its implementation and contract.

The `_ex` record envelopes contain struct_size and a frozen legacy value.
Borrowed arrays retain their frozen strides. Native variable/scope/range getters,
managed metadata element getters, location piece/list getters, register mapping
getters, cache, analysis and variable binding outputs all negotiate capacity.
`xxsym_inline_frame` is superseded by `xxsym_inline_frame_ex` and the existing
strided `xxsym_inline_stack_ex` protocol; use get_inline_frames for these records.

Native function element getters obtain a function again; IL getters obtain a method
or metadata again, then index a borrowed array. get_unwind_rule_ex repeats the
unwind-info query for each rule. Provider details are commonly
cached, but dispatcher work and provider lookup are repeated on every call;
enumerating N elements can cost N full lookups (quadratic if that lookup scans
N records). For bulk work, obtain get_func_by_id, il_get_method, or
il_get_metadata, or get_unwind_info once and walk the frozen borrowed array. No new cache lifetime
or invalidation contract is introduced by these convenience accessors.

`xxsym_register_set`, `xxsym_il_location`, `xxsym_adapter_event`,
`xxsym_name_hint` and `xxsym_binding_context` are inputs. Their `_ex` envelopes
are consumed by unwind_context_set_registers_sized, module_il_location_to_line_sized,
adapter_handle_event_sized, demangle_name_sized/name_cache_get_sized, and
function_view_variable_sized respectively. Existing user, memory_user, cancel_user,
entry_user, caller_user and authenticate_user fields retain their distinct roles;
set them directly. There is no common callback-storage envelope or setter API.


### Complete inline-origin enumeration

`module_get_inline_instances(module, origin_id, filter, callback, user)` reports
every instance of one abstract DWARF origin or PDB IPI inlinee, even before any
PC lookup. `space_get_inline_instances` additionally selects a mapping ID.
An `origin_function_id` is accepted when the out-of-line function has a known
origin: DWARF follows its origin/specification chain; PDB requires a procedure
with an IPI `id_index`. Name equality does not establish identity.

Each callback receives the same fields as `get_inline_by_id(inline_id)`, with
`line` zeroed. Order is deterministic by `entry_rva`, then `inline_id`.
The callback record and its pointees are valid only during the callback,
except `ranges` and `function_name`, borrowed until final module release.
Module call-site VAs use its standalone base; space call-site VAs use the
selected mapping base, including after rebase. Instance ranges always stay RVAs.

NULL filter is allowed. The filter uses the existing exact `struct_size` check.
`has_range` retains any instance with an intersecting nonempty code range;
module bounds are RVAs, space bounds are VAs clipped to the selected mapping.
Empty/disjoint space intervals produce zero callbacks for a valid origin.
`limit` stops successfully after N callbacks; zero means no caller truncation.
`pattern` and `kind_mask` are ignored, as are distance/matching/resolution fields
after normal filter validation. `E_END` stops successfully; every other callback
error propagates. Cancellation is polled during discovery and enumeration.

A lazy per-provider module index stores `(origin_id, entry_rva, inline_id)` in
that order. Discovery visits all non-type DWARF units in the main image and
retained dwo/dwp parts, and every PDB procedure's retained inline sites.
DWARF package discovery tries the image path plus `.dwp`, then that name in
the debug-search directories. CU-index versions 2 and 5 select contributions
by skeleton signature; shared strings and skeleton address/range/line context
are retained. GNU DWARF-4 `dwo_id` and address-base attributes are accepted.
Type-unit contributions do not enter the inline index. Provider
record constructors and ID encodings are reused. The temporary index has checked
allocation/growth arithmetic, is bounded by the module's `max_records`, and is
published only after complete discovery, sorting and a final cancellation poll.
OOM, cancellation or limit failure frees the temporary index, so a later call
retries; already constructed by-ID records remain valid. Published-index queries
binary-search the origin and scan just its ordered list. Access to lazy caches
of one module must be externally serialized; callback mutation is unsupported.

Zero, unknown and non-origin IDs return `NOT_FOUND`. A valid DWARF subprogram
or PDB function/method IPI ID with no sites returns `OK` with zero callbacks.
An invalid nonzero source byte returns `INVALID_ARGUMENT`; unavailable providers,
including portable PDB and symtab-only providers, return `NOT_IMPLEMENTED`.
Unknown, stale and zero mapping IDs follow `space_get_inline_by_id`.

PDB C1 overflow sites beyond stored stack depth 256 are all enumerated when
they have an inline ID; their retained parent/depth match by-ID lookup. The
existing ID limits are 2^20 sites per procedure and function index below 2^33;
exceeding either returns `E_LIMIT`. Procedures without a usable RVA have no
function record/inline IDs and cannot be enumerated. Existing DWARF by-ID lookup
requires a physical function record and applies its existing ancestor guard.

### Stable mapping iteration

`space_get_module(i)` enumerates ascending load-base order; its indices are
unstable after insertion, removal or rebase. Mapping IDs were already assigned
monotonically at successful add. They are never reused, including after clear;
ID exhaustion returns LIMIT. `space_get_mapping_by_id` retrieves an identity
without relying on its current index. Initialize a `xxsym_mapping_id` cursor to
zero and call `space_next_mapping_id`; it returns the smallest surviving ID
strictly greater than the cursor, updates the cursor only on success, and returns
END when exhausted. Removed IDs disappear, rebases cannot duplicate a visit,
and subsequently added mappings have larger IDs and can be seen by later calls.
This is not a snapshot. All graph calls remain externally serialized; changes
between calls are supported, concurrent or callback-reentrant mutation is not.
Both new mapping outputs negotiate their existing `xxsym_mapping_info` layout.
Lookup and cursor advancement binary-search an ID-sorted index in O(log N);
mutations rebuild that index while preserving the existing load-base ordering.

### Section-qualified addresses

Use `module_get_section_count` and `module_get_section` (zero-based enumeration
ordinal) to obtain the native section `index`, exact name, byte size and native
container flags. ELF indices are shndx, COFF indices are one-based section
numbers, and Mach-O indices are one-based section ordinals. Section index zero
is invalid as an address (reported as NOT_FOUND); an offset at/after the section
size is NOT_FOUND. `xxsym_section_address` contains size, section_index and
section-relative offset. Input size is negotiated. Linked section addresses
have a link address (`preferred_base + RVA` for PE); section+offset queries
route to the equivalent existing module RVA query and preserve its results
and load VAs, including rebasing, only for mapped sections. ELF sections without
SHF_ALLOC and NOBITS TLS sections, and linked Mach-O sections at address zero
or outside a mapped segment, return NOT_FOUND. A non-allocated section is never
treated as code even when an ET_DYN preferred base is zero.

`module_resolve_section_address`, `module_section_addr_to_line` and
`module_get_section_func_at` negotiate their legacy result types. In relocatable
objects, returned RVA/range/entry fields are section-relative offsets; VA fields
are zero because the object has no unique load address. Filter ranges are
section-relative for relocatable objects; linked-image filter ranges remain
module RVAs, matching the corresponding legacy query. Names/checksums/ranges
remain borrowed through module release.
Section results map identities to the primary provider's stable IDs when an
original record exists; otherwise ID is zero. Legacy by-ID queries still have
the flat address model: repeat the qualified func-at query for qualified ranges.

| Format/provider | Section capability |
|---|---|
| Linked ELF, PE, Mach-O / attached providers | All three queries use the corresponding existing RVA query. |
| ELF ET_REL / DWARF | A lazy separate reader view gives allocated sections distinct bounded synthetic bases, adjusts their ELF symbol values, and uses xxfclib's existing relocation reader. Unhandled relocations return NOT_IMPLEMENTED. Section-relative output is translated back; legacy readers are untouched. |
| ELF ET_REL / symtab | Native symbol section indices select records without flattening overlapping sections. |
| COFF .obj / symtab | Section-qualified symbols and function extents. PDB section contributions are unavailable for standalone objects; source lines return NOT_IMPLEMENTED, including MinGW COFF .o files that contain DWARF lines (the separate relocation view supports ELF only). |
| Mach-O MH_OBJECT / DWARF | Existing link addresses can be used when the selected section has disjoint extents. Overlapping layouts return NOT_IMPLEMENTED for lines. |
| Mach-O MH_OBJECT / symtab | Native n_sect selects symbols and function extents. |
| Portable PDB, PDB-only, formats with no section table | NOT_IMPLEMENTED. |

Relocatable qualified function results provide function identity, signature and
code extent. Scope/variable/frame-base locations are omitted from translated
DWARF results because the original location API cannot represent a section;
use the original function query only where its flat address model is adequate.
The isolated ELF DWARF view queries its provider directly: module-level merging
and decoration are bypassed. It sets module, section offsets and zero VAs, but
does not merge symtab signatures or other provider details. Symtab is a fallback
when the view cannot answer, including a hard view-construction failure; OOM
and cancellation propagate. Invalid symbol values are skipped during rebasing.
All translation errors clear the outer result (apart from filled struct_size).
Cross-section function ranges cannot be represented in one section result and
return NOT_IMPLEMENTED. ELF synthetic layouts are limited to a 32-bit address
span; unsupported layouts return NOT_IMPLEMENTED. A reader view is allocated
only by a qualified query, uses the already shared immutable input without
another file read, and retains one transformed input copy plus its decoded
sections until module release. Allocation failure releases partial state and
can be retried. Ordinary module opens and legacy queries have no extra view.
Symbol inventory is bucketed per section in one pass. Stable native IDs use a
sorted index; translated ranges use a per-section hash index. Construction
errors are cached except retryable OOM/cancellation. The options cancel callback
and user are retained for lazy section operations; their storage must outlive
all section-qualified calls. Legacy query callbacks keep their existing open-only
contract. Query-filter cancellation remains per call.

### Old-to-new contract table

| Old name | New name | Contract |
|---|---|---|
| Existing direct-output query F | F_sized (including PC-flag F_ex_sized) | Same query; frozen minimum, capacity-negotiated output, zero larger tail, returned size = bytes filled. The exact declarations are in the headers. |
| xxsym_unwind_step | xxsym_module_unwind_step | Same VA/base inputs; negotiated xxsym_unwind_result output. |
| xxsym_module_il_addr_to_line | xxsym_module_il_offset_to_line | Module/token/offset order; negotiated sequence-point output. |
| xxsym_module_il_addr_to_line | xxsym_module_il_location_to_line_sized | Negotiated location input envelope and sequence-point output. |
| xxsym_function_view_open | xxsym_module_function_view_open | Standalone module base; opaque handle output, no struct_size. |
| xxsym_space_unload_module | xxsym_adapter_unload_by_id | Adapter-owned mapping ID; scalar status output. |
| xxsym_demangle_name_ex | xxsym_demangle_name_sized | Negotiated hint envelope; allocated string and optional scalar scheme outputs. |
| Function/method/metadata borrowed arrays | get_variable_ex, get_scope_ex, get_func_range_ex, il_get_*_ex | Indexed size-less-record envelope; repeated lookup cost described above. |
| Location/register/unwind-rule borrowed records | *_get_piece_ex, *_get_range_ex, *_get_locations_ex, reg_*_sized, get_unwind_rule_ex | Indexed record envelope; unwind-rule address is module RVA. |
| Name cache / function variable / analyzer legacy calls | name_cache_get_sized, function_view_variable_sized, adapter_analyze_sized | Negotiated forms of existing outputs; legacy payload lifetimes preserved. |
| Adapter event / unwind register inputs | adapter_handle_event_sized, unwind_context_set_registers_sized | Negotiated input envelopes, unchanged legacy payload roles. |
| space_get_module(i) | space_get_mapping_by_id, space_next_mapping_id | Stable identity lookup/iteration and negotiated mapping output; IDs are not reused after clear. |
| Flat module address queries | get_section_count, get_section, resolve_section_address, section_addr_to_line, get_section_func_at | Section-qualified behavior; structured outputs negotiate size. |

### Input growth and coverage

xxsym_sizes.h publishes frozen XXSYM_QUERY_FILTER_SIZE_V3,
XXSYM_MODULE_OPTIONS_SIZE_V3, XXSYM_UNWIND_CONTEXT_SIZE_V3,
XXSYM_UNWIND_CONTEXT_EX_SIZE_V3, XXSYM_EVAL_CONTEXT_SIZE_V3 and
XXSYM_LOCATION_EX_SIZE_V3. Pre-round-3 query_filter, module_options and
unwind_context retain exact checks; eval_context retains its three published
sizes. Their future growth requires a new entry point/input envelope.
New ABI-3 inputs (including unwind_context_ex, location_ex, section_address
and record envelopes) accept their frozen complete minimum or larger, up to
64 KiB, and ignore unknown tails. location_ex has the same input/output minimum.

Every ABI-3 direct structured output has a negotiated route. In particular,
get_frame_func_sized negotiates xxsym_func_info, eval_location_ex_sized
negotiates xxsym_eval_result, and space_get_inline_frames_sized /
space_inline_step_out_sized also negotiate their mapping outputs. Legacy
frame_func and eval_location_ex retain their full-layout output contracts.
The legacy pc-flag get_inline_stack_ex names were already occupied; the
strided xxsym_inline_stack_ex record is used by get_inline_frames instead.

### Lookup identity, mapping and status details

Space lookup range filters are load VAs, normalized and intersected with the
selected mapping exactly as for enumeration; module filters are RVAs.
Address lookup polls filter.cancel before dispatch, between providers and
while scanning native overlapping candidates. Provider callbacks must also
observe the filter during their work. Entry-value fallback propagates
CANCELLED, LIMIT and OUT_OF_MEMORY from caller lookup or frame-base evaluation.
Section fallback retains UNSUPPORTED over NOT_FOUND over NOT_IMPLEMENTED,
unless another provider supplies a result or a hard failure.

resolve_address and get_func_at select across providers with one rule; see
"Cross-provider function selection" below.

module_get_inline_by_id uses the standalone module base for call_line VAs.
space_get_inline_by_id(space, mapping_id, inline_id, &frame) selects that mapping's
base, including after rebase or repeated mappings; nested ranges stay RVAs.
Both negotiate xxsym_inline_frame_ex and return no executing line. Unknown
call lines remain zero. The legacy space_get_inline_stack can report a nonzero
call_line.struct_size and base-valued VAs for an unknown zero-length line;
use get_inline_frames for the zero-line convention.

New inline/frame identity queries return NOT_FOUND for ID zero; invalid
nonzero source tags return INVALID_ARGUMENT. Legacy get_func_by_id keeps
INVALID_ARGUMENT for zero; get_type keeps NOT_FOUND. Zero-based array indices,
including managed document/local/method-detail indices, are valid at zero;
section address index zero means no section and returns NOT_FOUND. The new
il_get_hoisted_scope_ex key is a MethodDef token followed by an element index,
matching method-based scope and async-step queries. Method-detail enumeration
itself remains zero-based. On space_get_inline_frames lookup failure, count
is reset to zero after validating the stack descriptor.

DWARF location context is keyed by expression pointer identity, not byte
equality. Registering the same pointer from distinct units marks it ambiguous
permanently. Context lookup and implicit evaluation return UNAVAILABLE for
ambiguous storage; they never select the last decoded unit. Explicit owned
unit contexts remain usable. This covers addrx/constx and typed/CU-relative
operators as well as shared location lists.

The pure aliases module_unwind_step_ex, adapter_unload_by_base and
function_view_open_at_base were removed before release. Use unwind_step_ex,
adapter_unload and function_view_open. demangle_name_sized is the sized-hint
form of legacy demangle_name_ex; it adds no second demangling policy.

| Existing operation | New operation | Contract |
|---|---|---|
| space_unwind_step | adapter_unwind_step_ex | Adapter locking plus PAC callback/stripping and negotiated result. |
| module_get_inline_by_id | space_get_inline_by_id | Mapping ID selects call-site VAs; negotiated frame. |
| Inline-origin identity | module_get_inline_instances, space_get_inline_instances | Complete lazy enumeration; deterministic entry/ID order, mapping-aware call sites. |

### Cross-provider function selection

Module and space `resolve_address`, `get_func_at` and their `_ex` forms rank
provider candidates with one rule: symbol kind first (FUNCTION, THUNK,
DATA/TLS, PUBLIC/other, LABEL), then the smallest actual range containing the
address, then the smallest distance from that range's start. Exact ties keep
the earlier provider in PDB, DWARF, symtab order. get_func_at ranks each
provider's func_at answer (its best FUNCTION/THUNK at the address) with this
rule, so whenever both succeed get_func_by_id(resolve_address(a).id) and
get_func_at(a) describe the same function. When resolve_address returns a
non-function (no provider has a function there), get_func_at returns NOT_FOUND.
The winning provider's status is returned (E_AMBIGUOUS for folded FUNCTION
ties within that provider). As for resolve_address, cancellation is polled
before every provider, a hard provider error stops the query and clears the
result, and soft failures keep the UNSUPPORTED > NOT_FOUND > NOT_IMPLEMENTED
precedence. Before this change get_func_at returned the first answering
provider, which could differ where providers overlapped.
## Round 4 DWARF: compressed packages, diagnostics, type units, probe cache

- Big-endian Mach-O: thin big-endian Mach-O images (`0xfeedface` stored
  big-endian) with plain `__debug_*` or zlib-gnu `__zdebug_*` sections answer
  symbols, lines and variable locations with `big_endian=true`. No current
  toolchain emits such files; the tests synthesize PowerPC Mach-O executables
  from linked big-endian PowerPC ELF DWARF (`tests/query/dwarf_r4/be_macho.py`).
- Compressed `.dwp` sections: package sections with `SHF_COMPRESSED` (ELF
  compression header, zlib or zstd) and GNU `.zdebug_<name>.dwo` sections
  ("ZLIB" + big-endian size + zlib), including `.debug_cu_index`, are decoded
  once per package with xxfclib's zlib/zstd decoders (the decoders the DWARF
  reader uses for ordinary sections). Contribution offsets refer to the
  decoded bytes. Decoded bytes are charged to the module's cumulative package
  budget (`max_input_bytes`) before allocation; an over-budget package
  degrades like an oversized one, a malformed stream like a corrupt one.
  All decoding goes through one helper (`dw_dwp_decode`), which uses the
  status-returning decoders: an allocation failure inside a decoder returns
  `XXSYM_E_OUT_OF_MEMORY`; malformed data still degrades like a corrupt package.
- Diagnostics: `xxsym_module_enum_diagnostics(module, fn, user)` reports, once
  per file, a `.dwp` skipped because it exceeds `max_input_bytes`, the
  package byte budget (including decoded bytes) or the record limit, a
  corrupt package or package contribution, and a loose multi-unit `.dwo`
  without exactly one matching split compile unit. Messages start with
  `DWARF: <path>: `; `fn` receives `error=false`. Deduplication uses a
  spelling-independent key of the path (Windows: full path, `\` separators,
  ASCII case folded; POSIX: repeated `/` and `/./` collapsed), so one file
  reached through differently spelled candidates reports once. File identity
  (hard links, symbolic links) is not compared. At most 256 messages are
  kept. They do not change answers. Modules without an attached DWARF
  provider report none. The query options have no message callback (their
  layout is unchanged), so the messages are retrieved after open.
- Loose `.dwo` files with type units: when a loose file holds several units,
  the provider attaches the single split compile unit (DWARF 5 unit type 5,
  or a DWARF 4 compile unit) whose DWO id matches the skeleton, exactly like
  a package contribution: only that unit's `.debug_info.dwo` bytes are used,
  type units (`.debug_types.dwo` or DWARF 5 type units) are not attached, and
  other sections are used as before. Single-unit files keep the previous
  path unchanged. No match or several matches: one diagnostic, skeleton-only
  data, and the search continues.
- Probe cache: during one module open, a loose `.dwo` candidate path whose
  open failed and that the file system then positively reports as missing
  (Windows file/path not found, POSIX `ENOENT`/`ENOTDIR`) is not opened again;
  any other failure (sharing violation, access denied, read error) is retried
  by later candidates. After four such proven misses in one directory, that
  directory is listed once. A later candidate whose file name the complete
  listing cannot contain (ASCII case-insensitive comparison, so
  case-insensitive file systems are covered) is not opened. Directory
  separators are platform-specific: `/` and `\` on Windows, only `/` on POSIX
  (where a backslash is part of a file name). On Windows the listed directory
  and the absence check use the input loader's path preparation (the full
  path, in the extended `\\?\` form beyond the legacy length limit), so long
  absolute paths and short relative paths under a long current directory are
  interpreted exactly as the open would interpret them; a path that cannot be
  prepared that way is not excluded. Candidates with non-ASCII, special,
  8.3-alias (`~`), device or space-containing names, and remote paths bypass
  every cache (the exact-path cache too) and are opened as before; so are
  directories with non-ASCII entries and incomplete or failed listings. The
  candidate order is unchanged, so a loose `.dwo` that exists when its
  directory is listed still wins over a package. Allocation failure while
  listing is reported as `XXSYM_E_OUT_OF_MEMORY`.
- Snapshot semantics: a directory listing is a snapshot valid for the
  duration of ONE module open. A companion created (or a directory symlink or
  junction retargeted) after its directory was listed may be missed by that
  open, which then uses the package or skeleton-only data for that unit.
  Opening the module again takes new listings and picks the companion up.
  Nothing is cached across opens.


## Round 5: split-DWARF type units

Loose DWO files attach their single matching compile unit and their DWARF 4
`.debug_types.dwo` / DWARF 5 `DW_UT_split_type` units. Package type contributions
use the independent `.debug_tu_index` (v2 TYPES, v5 INFO): indexes and section
views are cached, but a TU's DIEs are decoded only when a signature references
it. Referenced types can themselves reference other signatures, including
cycles. Unreferenced corrupt TU bodies do not affect a package's usable CUs.

Each imported unit retains decoded strings, local references, block bytes and
tree links from its original context. Equal offsets from different DWO files
cannot alias. Imports allocate and validate before committing; failed opens
publish no module. Retained loose input bytes, package bytes/decompression
and imported type bytes/strings share the companion `max_input_bytes` budget; imported DIEs count
toward `max_records`. Cancellation and allocation failures propagate as
`CANCELLED` / `OUT_OF_MEMORY`; type-attachment limits propagate as `LIMIT`.

Signature precedence is deterministic: the destination reader's own type unit,
then the main/skeleton image, then successfully matched loose files in skeleton
discovery order, then successfully opened packages in discovery order. Within
one source, the first unit wins; duplicate signature rows in a TU index choose
the lowest row number. Content is not compared: even different definitions
with the same signature follow this rule. Each CU can therefore retain its
own conflicting local definition. Ambiguous CU-index rows retain the existing
reject-and-diagnose behavior.

Unusable TU indexes/contributions are reported through
`xxsym_module_enum_diagnostics`, with the existing per-file deduplication and
256-message bound. A loose file with corrupt type DIEs can retain its CU:
the file's type set is dropped and references can resolve through another
file. A malformed DWARF 5 unit header/length that prevents finding later CUs
still fails the file. Other valid type units in that corrupt loose file are
not recovered individually.

File-backed DWARF sessions and `xxsym_dwarf_open_file(..., false, ...)` also
compose the split units for ctype, inspection and default declaration export.
The document bridge gives these decoded units one unique INFO offset space;
its exposed section bytes are an inspection view, not serialized DWARF.
Pathless device opens have no companion path. Qt-compatible opens/export keep
their historical raw-file contract. Imported absolute DIE references outside
their original unit are rejected; cross-unit type references use signatures.
The composite document has one signature namespace. Collision precedence is
the raw main image first, then the completed primary reader, then split readers
in skeleton discovery order; within each reader, its first definition wins.
All composite references to a colliding signature use that winning definition,
including references from a later CU with a different local query definition.
This applies to inspection, ctype and declaration/header exports. Query readers
retain the per-CU local precedence described above. No content comparison is made.
Repeated exports of the same input and options are byte-for-byte deterministic.

Document completion discovers split contexts separately from query record
population and resolves them only when type units exist. Without TUs, implicit
absent, corrupt or oversized CU-only companions retain the successful raw-reader
open and its exports; allocation failures and explicit cancellation still fail.

No public xxsymbols layout, prototype, enum, ABI version or export changes.

## CPython .pyc provider (round 8)

`XXSYM_SOURCE_PYC` (6, appended to `xxsym_source`; bit `0x40`, included in the
default `source_mask`, now `0x7e`) answers for CPython `.pyc` files. It is built
when the CMake option `XXSYMBOLS_WITH_PYTHON` is ON (default when
`../xxbyte/CMakeLists.txt` exists; cache path `XXSYMBOLS_XXBYTE_SOURCE_DIR`).
xxbyte is a private static build dependency; consumers of an installed static
xxsymbols built with it also `find_dependency(xxbyte CONFIG)` (install xxbyte
from its own tree, as xxdemangle). With the option OFF the provider is absent
and `.pyc` input has no provider.

Recognition: a known magic number followed by `\r\n`. Other input is
`NOT_FOUND`; a recognized file whose marshal data does not parse (truncated,
wrong root object) is `BAD_FORMAT`, an unsupported code-object layout
`UNSUPPORTED`. Parsing uses xxbyte's bounded reader: `max_input_bytes` bounds
the file, `max_records` bounds code objects, symbols and line rows (`LIMIT`),
cancellation is polled per code object.

Address space: the file offset of the bytecode inside the `.pyc` (`co_code`'s
first byte, counted from the first byte of the file; the same space as
xxfclib's `xx_pyc` and radare2). `preferred_base` is 0, `image_size` the file
size, machine `XXSYM_MACHINE_UNKNOWN`, `address_size` 4. Rebasing and spaces
work as for any module (VA = load base + offset).

Symbols: one `XXSYM_SYM_FUNCTION` per code object in dis order (module, then
depth-first the code objects among `co_consts`); a shared code object listed
again by the walk keeps its first entry. `rva` = bytecode offset, `size` =
`len(co_code)`, one range `[rva, rva + size)`, `entry_rva` = `rva`.
`name` and `qualified_name` are `co_qualname` (3.11+) or, before 3.11, the name
CPython's compiler gives (`outer.<locals>.inner`, `Class.method`,
`f.<locals>.<listcomp>`; names a parent declares `global` cannot be detected
and keep the nested form); the module code object is `<module>`. `raw_name` is
`co_name`; `demangled_name` is NULL. `resolve_name` matches qualified names
first and falls back to `co_name` (an ambiguous bare name returns `AMBIGUOUS`
with its count). The function record has no variables, scopes, frame or
calling convention.

Lines: rows come from `co_positions()` (3.11+) or `co_lines()` (3.6 to 3.10;
2.7 `co_lnotab`), as decoded by xxbyte: consecutive entries with identical
positions are merged, entries without a line (artificial instructions) have
no row, a line 0 (3.12+ module `RESUME`) stays a row. `file` is `co_filename`,
`line`/`line_end` and the columns are 1-based (`column = col_offset + 1`,
`column_end = end_col_offset + 1`, zero when unknown, always before 3.11).
`is_statement` is set on a row whose line differs from the previous row of
its code object. `next_step_line` returns the next statement row of the same
code object, also across artificial instructions. Releases whose line table
xxbyte does not decode (before 3.6 except 2.7) have symbols only.

`resolve_address`, `resolve_name`, `enum_symbols`, `enum_aliases`,
`addr_to_line`, `enum_lines`, `line_to_addrs`, `next_step_line`,
`get_func_at`, `get_func_by_id`, `get_frame_func` and the inline queries (one
physical frame) work as for native providers, including filters, limits and
cancellation. Types (`get_type`, `get_ctype_db`, `unwrap_type`, `type_size`,
`format_type_name`), IL queries, unwind and variable locations return
`NOT_IMPLEMENTED`; section-qualified queries see no section table.
Fixtures: `tests/query/pyc` (`make_oracle.py` compiles `fixture.py` with each
CPython and records its walk, `co_lines()` and `co_positions()`).
