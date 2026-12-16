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
