# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
"""Deterministic, sequential PDB OOM sweeps. N is one-based, shared by reader and frontend.

--regression sweeps bom2/nest_20/dbg_x64 from --data-dir (CPDBRipper tests/data); otherwise --ids are
looked up in --corpus (a corpus.tsv of id<TAB>path). Temporary files go to <work>/tmp.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import time

MODES = {"c": ["--compilable=c"], "cpp": ["--compilable=cpp"], "classes": ["--classes"], "legacy": []}

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--exe", required=True)
    p.add_argument("--gui")
    p.add_argument("--work", required=True, type=Path)
    p.add_argument("--regression", action="store_true")
    p.add_argument("--data-dir", type=Path, help="CPDBRipper tests/data (for --regression)")
    p.add_argument("--corpus", type=Path, help="corpus.tsv: id<TAB>path (without --regression)")
    p.add_argument("--ids", default="0234,0000,0003,0122")
    p.add_argument("--modes", default="c,classes,legacy,gui")
    p.add_argument("--full-below", type=int, default=2500)
    p.add_argument("--runtime", action="store_true")
    p.add_argument("--timeout", type=int, default=180)
    p.add_argument("--dense", type=int, default=64)
    p.add_argument("--samples", type=int, default=24)
    p.add_argument("--stop-after", type=int, default=0)
    p.add_argument("--n", type=int)
    args = p.parse_args()
    args.work.mkdir(parents=True, exist_ok=True)
    tmp = args.work / "tmp"
    tmp.mkdir(exist_ok=True)
    env = dict(os.environ, TEMP=str(tmp), TMP=str(tmp), _NT_SYMBOL_PATH="", _NT_ALT_SYMBOL_PATH="")
    if args.runtime:
        env["OOM_RT"] = "1"
    else:
        env.pop("OOM_RT", None)
    env.pop("OOM_N", None)
    env.pop("OOM_SIZE", None)
    if args.regression:
        if not args.data_dir:
            p.error("--regression needs --data-dir")
        inputs = {name: str(args.data_dir / (name + ".pdb")) for name in ("bom2", "nest_20", "dbg_x64")}
    else:
        if not args.corpus:
            p.error("--corpus is required without --regression")
        corpus = dict(line.rstrip("\n").split("\t", 1) for line in args.corpus.read_text(encoding="utf-8").splitlines())
        inputs = {k: corpus[k] for k in args.ids.split(",")}
    records = []
    failures = 0
    start = time.monotonic()
    log = (args.work / "runs.jsonl").open("w", encoding="utf-8")
    def run(cid, pdb, mode, n=None, limit=None, baseline_hash=None):
        nonlocal failures
        trial_env = dict(env)
        if n is not None:
            trial_env["OOM_N"] = str(n)
        if limit is not None:
            trial_env["OOM_SIZE"] = str(limit)
        output = args.work / "output.h"
        output.unlink(missing_ok=True)
        command = [args.gui, pdb, str(output)] if mode == "gui" else [args.exe, *MODES[mode], "-o", str(output), pdb]
        began = time.monotonic()
        try:
            proc = subprocess.run(command, env=trial_env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=args.timeout, creationflags=0x08000000)
            rc = proc.returncode
            err = proc.stderr.decode("utf-8", "replace")
        except subprocess.TimeoutExpired as e:
            rc = "timeout"
            err = (e.stderr or b"").decode("utf-8", "replace")
            proc = None
        match = re.search(r"OOM_RESULT allocations=(\d+) injected=(\d+) status=(\d+)", err)
        record = dict(id=cid, mode=mode, n=n, limit=limit, rc=rc, allocations=int(match[1]) if match else None, injected=int(match[2]) if match else None, seconds=round(time.monotonic()-began, 3), sha256=hashlib.sha256(output.read_bytes()).hexdigest() if output.exists() else None)
        valid = rc in (0, 1) and match is not None
        if rc == 0 and baseline_hash is not None:
            valid = valid and record["sha256"] == baseline_hash
        if rc == 0 and match is not None and int(match[2]) > 0 and record["sha256"] != baseline_hash:
            valid = False
        if n is not None and match is not None and int(match[2]) == 0:
            valid = False
        if not valid:
            failures += 1
            stem = f"failure-{cid}-{mode}-{n}-{limit}"
            (args.work / (stem + ".stderr")).write_text(err, encoding="utf-8")
            if proc:
                (args.work / (stem + ".stdout")).write_bytes(proc.stdout)
            print("FAIL", json.dumps(record), flush=True)
        record["valid_exit"] = valid
        records.append(record)
        log.write(json.dumps(record) + "\n")
        log.flush()
        return record
    for cid, pdb in inputs.items():
        for mode in args.modes.split(","):
            if mode == "gui" and not args.gui:
                continue
            if args.n is not None:
                run(cid, pdb, mode, args.n)
                continue
            baseline = run(cid, pdb, mode)
            if baseline["rc"] != 0 or baseline["allocations"] is None:
                raise RuntimeError(f"baseline failed: {baseline}")
            count = baseline["allocations"]
            stride = max(1, count // args.samples)
            dense = count if count <= args.full_below else args.dense
            ns = sorted(set(range(1, min(dense, count)+1)) | set(range(dense+1, count+1, stride)) | {count})
            for n in ns:
                record = run(cid, pdb, mode, n=n, baseline_hash=baseline["sha256"])
                if record["rc"] == 0:
                    record["recovered_identical"] = record["sha256"] == baseline["sha256"]
                if args.stop_after and failures >= args.stop_after:
                    break
            if args.stop_after and failures >= args.stop_after:
                break
            for limit in [0, 64, 4096, 65536, 1048576, 16777216]:
                run(cid, pdb, mode, limit=limit, baseline_hash=baseline["sha256"])
            print(f"DONE {cid} {mode}: allocations={count} nth={len(ns)} stride={stride} failures={failures}", flush=True)
        if args.stop_after and failures >= args.stop_after:
            break
    summary = dict(runs=len(records), invalid_runs=failures, abnormal_exits=sum(r["rc"] not in (0, 1) for r in records), access_violations=sum(isinstance(r["rc"], int) and r["rc"] & 0xFFFFFFFF == 0xC0000005 for r in records), error_exits=sum(r["rc"] == 1 for r in records), success_exits=sum(r["rc"] == 0 for r in records), seconds=round(time.monotonic()-start, 3))
    (args.work / "summary.json").write_text(json.dumps(summary, indent=2)+"\n")
    print(json.dumps(summary), flush=True)
    return int(failures != 0)

if __name__ == "__main__":
    raise SystemExit(main())
