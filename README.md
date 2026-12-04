# xxsymbols

MIT-licensed C11 symbol and declaration library extracted from CPDBRipper,
CDWARFRipper and xxfclib. It depends on xxfclib's format readers and generic
utilities. xxnetlib is optional; there is no xxdemangle dependency.

Include `xxsymbols/xxsymbols.h`, or individual headers:

| Header | API |
| --- | --- |
| `xxsym_defs.h` | `XXSYM_API`, version, callbacks, `xxsym_free` |
| `xxsym_session.h` | Opaque PDB/DWARF session, probing, type enumeration, previews and exports |
| `xxsym_ctype.h` | Owned, format-neutral C/C++ type database |
| `xxsym_ctype_header.h` | Explicit C/C++ layout and MSVC/Itanium native class writers |
| `xxsym_pdb.h` | PDB lifecycle, legacy C++/XNTSV, JSON, tables, portable PDB summaries |
| `xxsym_pdb_debug.h` | Debug reports, extraction, dump-section parsing and symbol indexes |
| `xxsym_pe.h` | RSDS identity, symbol paths, cache/store lookup and high-level resolution |
| `xxsym_target.h` | ELF, Mach-O thin/fat32/fat64, PE/COFF target detection |
| `xxsym_dwarf.h` | DWARF opening, information, metrics and common header pipeline |
| `xxsym_dwarf_inspect.h` | Owned DIE/line indexes, constant names, attribute/expression display and unit language |
| `xxsym_dwarf_ctype.h` | DWARF-to-type-model adapter |
| `xxsym_dwarf_export.h` | Fourteen export languages; native emitters and C fallbacks |

```c
#include <xxsymbols/xxsymbols.h>

int export_types(const char *input, const char *output)
{
    xxsym_open_options open;
    xxsym_export_options options;
    xxsym_export_result result;
    xxsym_session *session;
    bool ok;
    xxsym_open_default_options(&open);
    session = xxsym_open(input, &open, NULL, 0);
    if (!session) return 1;
    xxsym_export_default_options(XXSYM_EXPORT_COMPILABLE_C,
                                 xxsym_get_format(session), &options);
    options.output_path = output;
    ok = xxsym_export(session, &options, &result);
    xxsym_export_result_free(&result);
    xxsym_close(session);
    return ok ? 0 : 1;
}
```

Initialize options with their default helpers. Free a previous export result
before reusing its storage. Direct string results (including
`xxsym_dwarf_export_to_string`) are released by `xxsym_free`; aggregate results,
type lists, models, tables and sessions have their own release functions.
Borrowed reader/model handles are valid only while their owner remains alive.
The producer fields of `xxsym_dwarf_get_info` are borrowed; file probing clears
both before releasing its temporary reader. `producer` preserves the console's
first-producer rule; `display_producer` preserves the GUI's first-nonempty rule.

The session is format-neutral for compilable C/C++ and native classes. Legacy
element trees, JSON, XNTSV and symbol tables remain PDB-only. DWARF declaration
export retains the independent XDWARF multi-language text engine. Portable PDB
is probe-only at session level; its reports and embedded source extraction use
the file-level PDB APIs. Explicit `expected_format` disambiguates PE-with-DWARF
from PE-to-PDB lookup. There is no fat-slice option: the reader selects its first
slice. Device export rejects XNTSV, which requires a filename and sibling folder.

For DWARF headers, initialize a model, call `xxsym_dwarf_prepare_header` to build
it and obtain every metric, initialize writer branding with
`xxsym_dwarf_header_default_options`, then call `xxsym_dwarf_write_header`.
Callers retain control of output opening and presentation (including the
original 12-field stderr line and exit code 3 for no mapped types). A model
built with `native_classes=true` is exclusively for the classes/Itanium writer;
explicit C/C++ models must be built separately.

`xxsym_pe_resolve_pdb` owns the shared search policy: explicit symbol paths,
explicit/Microsoft servers, then `_NT_SYMBOL_PATH` and `_NT_ALT_SYMBOL_PATH`
unless disabled. The first plain folder supplies the server cache when none is
specified. The default cache remains `%LOCALAPPDATA%\CPDBRipper\symbols` (or the
historical cpdbripper XDG/home path). Low-level lookup also supports a caller
download callback when xxnetlib is disabled.

Generated output preserves the original defaults: CPDBR/cpdbr, XXDW/xxdw,
pdbripper 2.03, cpdbripper JSON, XDWARF, and the original application/xxfclib
versions. Naming and generator fields are configurable through export/writer
options; renaming C symbols does not rename generated text. PDB NAME sorting
deliberately uses the host user's Windows locale (`CompareStringEx`) for Qt
parity. Identical inputs can sort differently under different user locales.

Separate sessions are independent. Session type queries and exports serialize
their lazy model and symbol-index caches. Changing callbacks, resetting cancellation,
closing a session, and using its borrowed raw handles require caller coordination.
Lower-level PDB contexts and mutable models require caller synchronization.
Callbacks run synchronously on the
calling thread. Reader progress observers are thread-local bindings, restored
after calls, and are not process globals or cross-thread setters. The adapter
currently polls session cancellation before/after model construction; writer
and reader operations poll their existing callbacks. The library has no mutable
global state.

Shared builds must run with a compatible xxfclib DLL. In particular, a build
whose strict-mode probe detects `xx_ms_pdb_set_strict` cannot load against an
older xxfclib lacking that export. See [build instructions](docs/BUILD.md).

`xxsym_open_ex` adds an optional error buffer to `xxsym_open`; it clears that
buffer on success. Probe diagnostics are likewise empty on successful detection,
including PE files with DWARF and no RSDS record. Format-specific export defaults
populate generator names, versions and prefixes. DWARF previews apply language,
native-class and target options; native classes require a detected or explicit
target. Session PDB class exports cache their symbol index, and
`auto_pdb_symbols=false` suppresses implicit construction. A caller-provided
`pdb_symbols_override` remains borrowed.

The offline download diagnostic deliberately retains `CPDBRIPPER_WITH_NET` for
console byte compatibility; the build option is `XXSYMBOLS_WITH_NET`. Default cache
discovery and the opt-in `CPDBR_DEPTH_STATS` diagnostic retain their historical
environment-variable policy.
