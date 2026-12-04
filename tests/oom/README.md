# Allocation-failure (OOM) regression tests

Deterministic out-of-memory tests for the PDB path: every allocation index N of a
run is made to fail once (and a few size limits are tried), and each run must end
with exit code 0 or 1, no leak, no crash, and either byte-identical output or an
output that is clearly unfinished.

Enabled by the CMake option `XXSYMBOLS_OOM_TESTS` (default OFF). When ON it:

- **replaces xxfclib's allocator** with `memory.c`, which compiles the real
  `xx_memory.c` under other names and counts/fails `xx_mem_*` (and, with `OOM_RT=1`,
  `xx_rt_*`) allocations; it exports the `oom_*` hooks;
- wraps `pdbripperc` (`console.c`, `plain.h` force-included: CRT allocations go
  through the same counter) and builds `pdb_gui_oom` (`gui.c`: the GUI open/export
  jobs without windows);
- builds the white-box harnesses `pdb_oom_review` (`review.c`), `pdb_oom_review2`
  (`review2.c`) and `pdb_oom_review4` (`review4.c`);
- registers `pdb_oom_regression` (`sweep.py`), `pdb_oom_review_regression`
  (`review_sweep.py`), `pdb_oom_review2_regression` (`review2_sweep.py`),
  `pdb_oom_review4_regression` (`review4_sweep.py`) and
  `pdb_oom_review5_regression` (`review5_sweep.py`), label `oom`.

Because xxfclib and pdbripperc are instrumented, **use a separate build folder**;
never ship or reuse its binaries. Requirements: MSVC on Windows,
`XXSYMBOLS_BUILD_TESTS=ON`, `XXSYMBOLS_BUILD_FRONTENDS=ON`,
`CPDBRIPPER_BUILD_GUI=ON`, xxfclib built from source (shared), Python 3.

Inputs: CPDBRipper's `tests/data` (`bom2.pdb`, `nest_20.pdb`, `dbg_x64.pdb`) and
`fixtures/` (`empty.pdb`, `anonymous.pdb`). Work folders are created under
`<build>/tests/oom/`.

```bat
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
cmake -S _mylibs/xxsymbols -B build/oom -G Ninja -DCMAKE_BUILD_TYPE=Release ^
      -DXXSYMBOLS_BUILD_BOTH=ON -DXXSYMBOLS_BUILD_FRONTENDS=ON -DCPDBRIPPER_BUILD_GUI=ON ^
      -DCDWARFRIPPER_BUILD_GUI=ON -DXXSYMBOLS_OOM_TESTS=ON
cmake --build build/oom
ctest --test-dir build/oom -L oom --output-on-failure
```

Manual runs: set `OOM_N=<n>` (fail the n-th allocation), `OOM_SIZE=<bytes>`
(fail larger requests), `OOM_RT=1` (include `xx_rt_*`), `OOM_TRACE=1` (stack of
each injected failure) when running the wrapped `pdbripperc` or `pdb_gui_oom`;
each prints `OOM_RESULT allocations=.. injected=.. status=..` on stderr.
`sweep.py` without `--regression` sweeps corpus ids from `--corpus <corpus.tsv>`.
