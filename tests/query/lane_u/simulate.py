# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
"""Offline LLVM instruction boundaries plus the independent C forward model."""
import argparse
import concurrent.futures
import hashlib
import json
import pathlib
import re
import struct
import subprocess

LLVM = pathlib.Path(r"F:\dev\llvm\22.1.8\bin")


def run_one(item, exe, out):
    ident, path = item
    raw = path.read_bytes()
    nt = struct.unpack_from("<I", raw, 60)[0]
    machine = struct.unpack_from("<H", raw, nt + 4)[0]
    if machine not in (0x8664, 0xAA64):
        return {"id": ident, "status": "other_machine"}
    base = struct.unpack_from("<Q", raw, nt + 48)[0]
    disassembly = out / (ident + ".asm")
    boundaries = out / (ident + ".insns")
    fingerprint = out / (ident + ".sha256")
    digest = hashlib.sha256(raw).hexdigest()
    if not disassembly.exists() or not fingerprint.exists() or fingerprint.read_text() != digest:
        with disassembly.open("wb") as stream:
            subprocess.run([str(LLVM / "llvm-objdump.exe"), "-d", str(path)], stdout=stream, stderr=subprocess.PIPE, check=True, timeout=600)
        fingerprint.write_text(digest, encoding="ascii")
    entries = []
    for line in disassembly.read_text(encoding="utf-8", errors="replace").splitlines():
        match = re.match(r"\s*([0-9a-f]+):\s+((?:[0-9a-f]{2} )*[0-9a-f]{2}|[0-9a-f]{8})\s+\S", line)
        if match:
            address, encoded = match.groups()
            length = len(encoded.replace(" ", "")) // 2
            rva = int(address, 16) - base
            if 0 <= rva <= 0xFFFFFFFF:
                entries.append((rva, length))
    entries = sorted(set(entries))
    boundaries.write_text("".join(f"{rva:x} {length}\n" for rva, length in entries), encoding="ascii")
    log = out / (ident + ".log")
    with log.open("wb") as stream:
        result = subprocess.run([str(exe), "--simulate", str(path), str(boundaries)], stdout=stream, stderr=subprocess.STDOUT, timeout=1800)
    text = log.read_text(encoding="utf-8", errors="replace")
    summary = re.search(r"SIMULATION (.*)", text)
    record = {"id": ident, "path": str(path), "status": "PASS" if result.returncode == 0 else "FAIL"}
    if summary:
        record.update({key: int(value) if value.isdecimal() else value for key, value in re.findall(r"(\w+)=(\w+)", summary[1])})
    else:
        record["error"] = text[-2000:]
    return record


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("exe", type=pathlib.Path)
    parser.add_argument("out", type=pathlib.Path)
    parser.add_argument("--filter", default="")
    parser.add_argument("--corpus-results", type=pathlib.Path, default=pathlib.Path(r"F:\ownCloud_build\xxsymbols\agents\r2_u_fix\out\pe-oracle\pe-results.json"))
    args = parser.parse_args()
    args.out.mkdir(exist_ok=True, parents=True)
    rows = json.loads(args.corpus_results.read_text())
    items = [(row["id"], pathlib.Path(row["path"])) for row in rows if row.get("machine") in (0x8664, 0xAA64)]
    fixtures = args.out.parent / "fixtures"
    present = {path.resolve() for _, path in items}
    items += [(path.stem, path) for path in fixtures.glob("sim-*.exe") if path.resolve() not in present]
    items = [(ident, path) for ident, path in items if args.filter in str(path)]
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        for result in pool.map(lambda item: run_one(item, args.exe, args.out), items):
            results.append(result)
            print(json.dumps(result), flush=True)
    totals = {}
    for machine in ("arm64", "x64"):
        selected = [row for row in results if row.get("machine") == machine]
        totals[machine] = {key: sum(row.get(key, 0) for row in selected) for key in ("functions", "skipped", "prologue", "body", "epilogue", "mismatches", "unsupported", "registers", "oracle_agree", "oracle_disagree", "oracle_fault")}
        totals[machine]["images"] = len(selected)
    (args.out / "results.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    (args.out / "summary.json").write_text(json.dumps(totals, indent=2), encoding="utf-8")
    print("SIMULATION_TOTAL:", json.dumps(totals), flush=True)
    return int(any(row["status"] == "FAIL" for row in results))


if __name__ == "__main__":
    raise SystemExit(main())
