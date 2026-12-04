# Query performance benchmark

`query_perf.c` (Windows, QueryPerformanceCounter, 100 ns resolution on the
lane PC) measures debugger-style queries through the public API:
`resolve_address`, `addr_to_line`, `get_inline_stack`, `get_func_at` (with
variables), `next_step_line`, `get_unwind_info`, `unwind_step`,
`enum_symbols` (range filter `[a, a+0x1000)`, limit 64, and a full
enumeration), and IL `addr_to_line` (Portable PDB).

Modes:

* `query_perf addrs <input> <file> <count>` writes the query inputs once:
  random addresses (90% inside a random function at a random offset, 10%
  anywhere in the image), sequential addresses (every byte of consecutive
  functions, starting at the function one third into the sorted list, at most
  4096 bytes per function) and real `(method token, IL offset)` pairs taken
  from the Portable PDB sequence points (random and sequential). Inputs are
  generated with the baseline build and reused unchanged for every run.
* `query_perf run <input> <op> random|sequential <file> <dump|->` opens the
  module (timed) and runs one operation over one pattern in a fresh process,
  so no run is warmed by another and the peak working set is open + that
  operation. The first query after open is reported separately (lazy
  indexes); p50/p99/throughput cover all queries.
* `query_perf multi <input> <file>` opens once and runs every operation in
  sequence (later operations are warm). Used for the timing reps of inputs
  whose baseline open takes minutes.

Every answer is serialized into the dump outside the timed region (all
fields of symbols, lines, inline frames, functions with ranges, scopes,
variables and location lists, unwind records with rules and raw bytes,
register writes and results of `unwind_step` with deterministic synthetic
registers/memory, enumerated records, IL sequence points).

Scripts (`python -I`):

* `run.py <exe> <out> <label>`: rep 0 writes dumps to `<out>/<label>/dump`,
  reps 1..N are timing only; rows go to `<out>/<label>/results.csv`.
* `timing.sh <before.exe> <after.exe> <out> [reps]`: interleaved before/after
  timing reps so host noise hits both sides.
* `compare_dumps.py <before/dump> <after/dump>`: byte-for-byte equality with
  line counts.
* `summarize.py <before/results.csv> [<after/results.csv>]`: median and
  min..max per metric.

Build: `link_perf.bat <dest>` in the lane root compiles the harness against
`xxsymbols_shared` of the lane build and copies its DLLs.
