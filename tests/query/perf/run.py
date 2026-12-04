"""Drive query_perf over the benchmark inputs.

python -I run.py <query_perf.exe> <out-dir> <label> [--reps N] [--count N] [--cases a,b] [--ops a,b]

* inputs/<case>.txt is generated once (first run) and reused, so before and
  after runs query exactly the same addresses.
* rep 0 writes answer dumps to <out-dir>/<label>/dump/ (timing discarded);
  reps 1..N are timing-only. Reps are the outer loop so host noise spreads
  over all cases.
* every row goes to <out-dir>/<label>/results.csv.
"""
import argparse
import csv
import pathlib
import subprocess
import sys
import time

CASES = [
    ("pdb_xbv_x86", r"F:\tests\tmp\xbv_smoke\bin_final2\XBinaryViewer.exe"),
    ("pdb_xarc_x64", r"F:\tests\archives\build\Debug\test_xarchive_file_cases.exe"),
    ("pdb_xbv_pdbonly", r"F:\tests\tmp\xbv_smoke\bin_final2\XBinaryViewer.pdb"),
    ("pdb_mypdb_limit", r"F:\ownCloud\prepare\qt5\pdbripper_source\pdb\MyPDB.pdb"),
    ("pdb_clang_x86", r"F:\tests\compilers\clang\22.1.8\x86\crt_dbg_x86.exe"),
    ("portable_pdb", r"F:\ownCloud_build\CPDBRipper\samples\portable_testwindow_interfaces.pdb"),
    ("elf_zig_o", r"F:\ownCloud_build\CDWARFRipper\corpus\bin\zig_native__x86_64-linux-gnu.o"),
    ("elf_go_amd64", r"F:\ownCloud_build\CDWARFRipper\corpus\bin\go__linux-amd64"),
    ("elf_dw5_o2_so", r"F:\ownCloud_build\CDWARFRipper\corpus\bin\clang_elf_cpp__x86_64-linux-gnu__dw5__O2.so"),
    ("elf_dw4_o2_so", r"F:\ownCloud_build\CDWARFRipper\corpus\bin\clang_elf_cpp__x86_64-linux-gnu__dw4__O2.so"),
    ("mingw_dw4_o2", r"F:\ownCloud_build\CDWARFRipper\corpus\bin\mingw_gpp__cpp__dw4__O2.exe"),
    ("mingw_dw5_o0", r"F:\ownCloud_build\CDWARFRipper\corpus\bin\mingw_gpp__cpp__dw5__O0.exe"),
    ("macho_arm64_o2", r"F:\ownCloud_build\CDWARFRipper\corpus\bin\macho__arm64-apple-macos11__dw4__O2.o"),
    ("pe_go_windows", r"F:\ownCloud_build\CDWARFRipper\corpus\bin\go__windows-amd64.exe"),
]
OPS = ["resolve_address", "addr_to_line", "inline_stack", "func_at", "next_step_line", "unwind_info", "unwind_step",
       "enum_range", "enum_all", "il_addr_to_line"]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("exe")
    parser.add_argument("out", type=pathlib.Path)
    parser.add_argument("label")
    parser.add_argument("--reps", type=int, default=5)
    parser.add_argument("--count", type=int, default=4000)
    parser.add_argument("--cases", default="")
    parser.add_argument("--ops", default="")
    parser.add_argument("--no-dump", action="store_true")
    parser.add_argument("--multi", default="", help="cases timed with one process (one open) per rep")
    args = parser.parse_args()
    cases = [c for c in CASES if not args.cases or c[0] in args.cases.split(",")]
    ops = [o for o in OPS if not args.ops or o in args.ops.split(",")]
    inputs = args.out / "inputs"
    inputs.mkdir(parents=True, exist_ok=True)
    dest = args.out / args.label
    (dest / "dump").mkdir(parents=True, exist_ok=True)
    for name, path in cases:
        addr = inputs / f"{name}.txt"
        if not addr.exists():
            r = subprocess.run([args.exe, "addrs", path, str(addr), str(args.count)], capture_output=True, text=True, timeout=3600)
            print(name, "addrs", r.returncode, r.stdout.strip(), r.stderr.strip(), flush=True)
    with open(dest / "results.csv", "a", newline="", encoding="utf-8") as out:
        writer = csv.writer(out)
        first_rep = 1 if args.no_dump else 0
        for rep in range(first_rep, args.reps + 1):
            for name, path in cases:
                addr = inputs / f"{name}.txt"
                if rep > 0 and name in args.multi.split(","):
                    t0 = time.time()
                    r = subprocess.run([args.exe, "multi", path, str(addr)], capture_output=True, text=True, timeout=7200)
                    wall = time.time() - t0
                    for line in r.stdout.splitlines():
                        fields = line.split(",")
                        if len(fields) < 2 or fields[0] not in ops:
                            continue
                        writer.writerow([rep, name, fields[0], fields[1], r.returncode, f"{wall:.2f}", "multi," + line])
                        print(rep, name, "multi", line, flush=True)
                    out.flush()
                    continue
                for op in ops:
                    patterns = ["full"] if op == "enum_all" else ["random", "sequential"]
                    for pattern in patterns:
                        dump = str(dest / "dump" / f"{name}.{op}.{pattern}.txt") if rep == 0 else "-"
                        t0 = time.time()
                        try:
                            r = subprocess.run([args.exe, "run", path, op, pattern, str(addr), dump], capture_output=True, text=True,
                                               timeout=3600)
                            line = r.stdout.strip()
                            code = r.returncode
                        except subprocess.TimeoutExpired:
                            line = "timeout"
                            code = -1
                        wall = time.time() - t0
                        writer.writerow([rep, name, op, pattern, code, f"{wall:.2f}", line])
                        out.flush()
                        print(rep, name, op, pattern, code, f"{wall:.1f}s", line, flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
