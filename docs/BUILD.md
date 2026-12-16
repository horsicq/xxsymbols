# Building

Use CMake 3.21+, a C11 compiler and Ninja (or another CMake generator).

```bat
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
cmake -S _mylibs/xxsymbols -B build/symbols -G Ninja -DCMAKE_BUILD_TYPE=Release -DXXSYMBOLS_BUILD_BOTH=ON
cmake --build build/symbols
ctest --test-dir build/symbols --output-on-failure
```

`xxsymbols::xxsymbols` is the primary target. `BUILD_SHARED_LIBS` selects its
kind; `XXSYMBOLS_BUILD_BOTH` adds the opposite kind. Static consumers inherit
`XXSYMBOLS_STATIC`; shared exports use `XXSYM_API`. Library targets require C11
without language extensions. MSVC compilation uses `/W4 /WX /utf-8`.

`XXSYMBOLS_XXFCLIB_SOURCE_DIR` defaults to the sibling xxfclib checkout.
`XXSYMBOLS_XXFCLIB_TARGET` may name an existing compatible target, which is
reused. If absent, the sibling reader library is built shared. Frontends,
xxwidgets and xxnetlib reuse that same target; do not load a second xxfclib
instance into the process.

`XXSYMBOLS_WITH_NET=OFF` excludes xxnetlib and retains offline PE/PDB resolution
and caller-supplied downloads. With networking enabled, source/target overrides
are `XXSYMBOLS_XXNETLIB_SOURCE_DIR` and `XXSYMBOLS_XXNETLIB_TARGET`.
`CPDBRIPPER_WITH_NET` supplies this option when CPDBRipper adds xxsymbols.
Building network support performs no network access; online tests are opt-in.

`XXSYMBOLS_WITH_PYTHON` (default ON when `../xxbyte/CMakeLists.txt` exists; source
override `XXSYMBOLS_XXBYTE_SOURCE_DIR`, or an existing `xxbyte::xxbyte` target)
builds the CPython `.pyc` query provider (`src/pyc`). xxbyte is added as a
private static library with only its Python family, without its tests, CLI or
install rules. OFF removes the provider; `.pyc` input then has no provider.

`XXSYMBOLS_BUILD_TESTS` and `XXSYMBOLS_INSTALL` default on for a standalone
build and off for a subdirectory. Fault-injection tests compile only the moved
adapter/model/writer and generic allocation infrastructure directly; format
readers remain in xxfclib. White-box PDB tests link a static variant so private
cross-file symbols need not be exported by the shared library.

`XXSYMBOLS_BUILD_FRONTENDS=ON` adds the repository's build-suite driver, both
programs and offline gate tools to the same build. Enable their GUIs with
`CPDBRIPPER_BUILD_GUI=ON` and `CDWARFRIPPER_BUILD_GUI=ON`. GUI smoke tests create
hidden windows; omit them when window creation is prohibited. Console version
paths and the separate GUI resolver test do not create windows. Stack flags
remain on executables.

`XXSYMBOLS_OOM_TESTS=ON` (default OFF) adds the deterministic allocation-failure
regression tests of `tests/oom` (`pdb_oom_regression`, `pdb_oom_review_regression`,
`pdb_oom_review2_regression`, `pdb_oom_review4_regression`,
`pdb_oom_review5_regression`). It replaces xxfclib's allocator with an
instrumented one and wraps `pdbripperc`, so configure it in its own build folder,
never in one whose binaries are used or shipped. It needs MSVC on Windows,
`XXSYMBOLS_BUILD_TESTS`, `XXSYMBOLS_BUILD_FRONTENDS`, `CPDBRIPPER_BUILD_GUI`, a
source-built xxfclib and Python 3; see `tests/oom/README.md`. When OFF, the build
and the test list are unchanged.

Installation exports the library targets and headers plus a package config:
`find_package(xxsymbols CONFIG REQUIRED)` and link `xxsymbols::xxsymbols`.
The config finds xxfclib, xxdemangle and, when enabled, xxnetlib. With `XXSYMBOLS_WITH_PYTHON`, the
xxbyte archive built here is installed as `xxsymbols_xxbyte` and imported as `xxbyte::xxbyte` for static
consumers unless an xxbyte package is found. Install or provide these
dependencies on the consumer's `CMAKE_PREFIX_PATH`.
The source build uses sibling `xxdemangle` by default; override it with
`XXSYMBOLS_XXDEMANGLE_SOURCE_DIR`, or supply an existing `xxdemangle::xxdemangle`
target. Its CLI/tests are not enabled by this library's dependency setup.

Both applications try `find_package(xxsymbols CONFIG QUIET)` before adding source.
They forward source-build defaults in a function scope without forcing the cache.
CPDBRipper rejects a pre-existing xxsymbols target without networking when
`CPDBRIPPER_WITH_NET=ON`. CDWARFRipper leaves the shared library's network option
alone, so adding it first cannot disable CPDBRipper's symbol servers.

Installed packages provide `xxsymbols::xxsymbols_static` and/or
`xxsymbols::xxsymbols_shared` for the variants built, including an alias for the
primary target's kind. Exported dependency target overrides are preserved. An
injected reader target needs compatible include directories and no source tree;
strict-mode support is detected from those includes.

For fallback dependency discovery, `XXFCLIB_RUNTIME` / `XXNETLIB_RUNTIME` can name
a Windows DLL; the find modules also search beside the library and in `bin`/`lib`.
Use `XXFCLIB_USE_STATIC_LIBS=ON` or `XXNETLIB_USE_STATIC_LIBS=ON` for ambiguous Windows
static `.lib` archives. A missing DLL or a MinGW `.dll.a` import library alone does
not imply static linkage. Prefer dependency package targets when available.

## Backends

Each query backend is a CMake option, all ON by default. A default build is
identical to one without these options (same sources, exports and answers).

| Option | Compiles | Public API that goes with it |
|---|---|---|
| `XXSYMBOLS_WITH_PDB` | `src/pdb`, `src/pe`, `src/query/pdb` | PDB provider (`XXSYM_SOURCE_PDB`), `xxsym_pdb.h`, `xxsym_pdb_debug.h`, `xxsym_pe.h` (PE->PDB lookup) |
| `XXSYMBOLS_WITH_DWARF` | `src/dwarf`, `src/query/dwarf` (not `xxsym_location.c`) | DWARF provider (`XXSYM_SOURCE_DWARF`), `xxsym_dwarf.h`, `xxsym_dwarf_ctype.h`, `xxsym_dwarf_export.h`, `xxsym_dwarf_inspect.h` |
| `XXSYMBOLS_WITH_SYMTAB` | `src/query/symtab` (not the shared files below) | ELF/Mach-O/COFF/PE symbol-table provider (`XXSYM_SOURCE_SYMTAB`) |
| `XXSYMBOLS_WITH_PORTABLE_PDB` | `src/query/portable` | Portable PDB provider (`XXSYM_SOURCE_PORTABLE_PDB`) |
| `XXSYMBOLS_WITH_UNWIND` | `src/unwind` | unwind provider (`XXSYM_SOURCE_UNWIND`) and frame stepping |
| `XXSYMBOLS_WITH_PYTHON` | `src/pyc` (+ xxbyte) | `.pyc` provider (`XXSYM_SOURCE_PYC`) |

Shared code is compiled with the backends that use it:

* Core, always: the dispatcher and query API (`src/query/*.c`: `xxsym_query.h`,
  `xxsym_location.h`, `xxsym_unwind.h`, `xxsym_regs.h`, `xxsym_sizes.h`, sized
  and `_ex` entry points, section tables, input image), the native record store
  every provider fills (`src/query/symtab/xxsym_native.c`), the location
  evaluator (`src/query/dwarf/xxsym_location.c`), adapters (`src/adapters`,
  `xxsym_adapters.h`), the ctype model (`xxsym_ctype.h`), `xxsym_target.h`,
  `xxsym_version` and `xxsym_free` (`src/xxsym_core.c`).
* ELF/Mach-O/COFF/PE image metadata (`src/query/symtab/xxsym_native_image.c`):
  PDB, DWARF, SYMTAB or UNWIND.
* The C header writer (`xxsym_ctype_header.h`): PDB or DWARF.
* The ripper session (`xxsym_session.h`): PDB and DWARF.

Rules, checked at configure time (an impossible combination fails, nothing is
switched on silently):

* At least one of the six provider options must be ON.
* `XXSYMBOLS_WITH_NET` (symbol-server downloads of the PE->PDB lookup) requires
  `XXSYMBOLS_WITH_PDB`; its default is OFF when PDB is OFF.
* `XXSYMBOLS_BUILD_FRONTENDS` (CPDBRipper, CDWARFRipper) requires PDB and DWARF.
* No backend requires another to build. At run time the DWARF provider answers
  CFA-based locations through the unwind provider and a PE image finds its PDB
  through the PDB provider: with that backend OFF those answers are
  `XXSYM_E_NOT_IMPLEMENTED` / `XXSYM_E_UNAVAILABLE`, as for a module without the data.

A backend that is OFF is absent: the dispatcher registers only compiled
providers, so a module never gets that source (opening a file that only that
source reads fails with `XXSYM_E_NOT_FOUND`, as for a file no provider
recognizes; queries for that source answer as for any source the module lacks,
mostly `XXSYM_E_NOT_IMPLEMENTED`). Source ids
and `XXSYM_SOURCE_COUNT` do not change. Without UNWIND the unwind API is still
exported and checks its arguments, then answers `XXSYM_E_NOT_IMPLEMENTED`;
without DWARF the location evaluator evaluates expressions without a DWARF unit
context; without native image metadata section tables answer
`XXSYM_E_NOT_IMPLEMENTED`. Headers stay complete: the functions of a disabled
backend are declared but not compiled or exported. Test the generated, installed
`<xxsymbols/xxsym_config.h>` before calling them:

```c
#include <xxsymbols/xxsym_config.h>
#if XXSYMBOLS_HAS_PDB
    /* xxsym_pdb_*, xxsym_pe_* */
#endif
```

It defines `XXSYMBOLS_HAS_PDB`, `_DWARF`, `_SYMTAB`, `_PORTABLE_PDB`, `_UNWIND`,
`_PYTHON`, `_NET` (1 or 0), `XXSYMBOLS_HAS_CTYPE_HEADER` and
`XXSYMBOLS_HAS_SESSION`. The package config sets the same `XXSYMBOLS_HAS_*`
variables, and the targets carry `XXSYMBOLS_WITH_*` properties. Tests of a
disabled backend are not registered.

### Minimal Python-only build

`-DXXSYMBOLS_WITH_PDB=OFF -DXXSYMBOLS_WITH_DWARF=OFF -DXXSYMBOLS_WITH_SYMTAB=OFF
-DXXSYMBOLS_WITH_PORTABLE_PDB=OFF -DXXSYMBOLS_WITH_UNWIND=OFF` leaves the `.pyc`
provider and the core. It needs none of xxfclib's PDB, DWARF, ELF, Mach-O or PE
readers, nor its content detector: from xxfclib's focused profiles (`bytecode`,
or `native_emul` with `XXFC_EMUL_READERS=none`) it needs only these extra
sources:

* `src/memory/xx_arena.c`, `src/memory/xx_mem_array.c`: the ctype model, the
  native record store and the `.pyc` provider allocate from them;
* `src/threads/xx_threads.c` and `src/threads/platforms/xx_threads_<os>.c`: the
  adapters' and the demangler's locks.

`tests/minimal-pyc-consumer` builds such a consumer over both profiles, resolves
a function of the `.pyc` fixtures and checks the link map for reader objects
(`-DXXSYMBOLS_TEST_MINIMAL_CONSUMER=ON` adds it as the tests
`xxsymbols_minimal_pyc_consumer_bytecode` and `_core`).
