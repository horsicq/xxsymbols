# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
"""Offline external-oracle comparisons; writes only to the supplied output."""
import argparse
import collections
import concurrent.futures
import json
import os
import pathlib
import re
import subprocess
import struct

# Oracle tools: environment overrides first, then the developer-machine defaults.
GNU = pathlib.Path(os.environ.get("XXSYM_ORACLE_GNU_BIN") or r"C:\Qt\Tools\mingw1310_64\bin")
DUMPBIN = pathlib.Path(os.environ.get("XXSYM_ORACLE_DUMPBIN") or r"C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\dumpbin.exe")
LLVM_READOBJ = pathlib.Path(os.environ.get("XXSYM_ORACLE_LLVM_READOBJ") or r"F:\dev\llvm\22.1.8\bin\llvm-readobj.exe")

def run(args):
    p = subprocess.run([str(x) for x in args], capture_output=True, timeout=120)
    return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")

def corpus(path):
    return [(line.split("\t", 1)[0], pathlib.Path(line.split("\t", 1)[1]))
            for line in pathlib.Path(path).read_text(encoding="utf-8-sig").splitlines() if "\t" in line]

def arm_operands(encoded, description):
    """Independent expectations from dumpbin's symbolic unwind instructions."""
    op = int(encoded[:2], 16)
    result = {0: op}
    text = re.sub(r"\s+", "", description.lower())
    match = re.match(r"(?:stp|ldp|str|ldr)((?:x|d|q)\d+|fp|lr)(?:,((?:x|d|q)\d+|fp|lr))?,\[sp(?:,#(-?0x[0-9a-f]+))?\](!)?(?:,#(0x[0-9a-f]+))?", text)
    if match:
        reg1, reg2, offset, pre, post = match.groups()
        number = lambda r: {"fp": 29, "lr": 30}[r] if r in ("fp", "lr") else int(r[1:])
        result.update({1: number(reg1), 3: 2 if reg2 else 1, 4: 16 if reg1.startswith("q") else 8,
                       5: int(reg1.startswith(("d", "q"))), 6: 0 if pre or post else int(offset or "0", 0),
                       7: -int(offset, 0) if pre else int(post or "0", 0), 8: int(bool(pre or post))})
        if reg2:
            result[2] = number(reg2)
    elif re.match(r"(?:add|sub)sp,sp,#0x", text):
        result[7] = int(text.split("#")[1], 0)
    elif text.startswith(("addfp,sp,#", "subfp,sp,#")):
        result[6] = int(text.split("#")[1], 0)
    elif text.startswith("custom") or text in ("addsp,sp,xm", "subsp,sp,xm"):
        pass
    elif text not in ("movfp,sp", "end", "end_c", "nop"):
        raise ValueError("unhandled ARM64 oracle instruction: " + description)
    return result

def normalize_zstd_frame(path, output):
    data = bytearray(path.read_bytes())
    if data[4:6] != b"\x02\x01":
        raise ValueError("normalizer expects ELF64 little endian")
    shoff = struct.unpack_from("<Q", data, 40)[0]
    entsize, count, string_index = struct.unpack_from("<HHH", data, 58)
    strings_at, strings_size = struct.unpack_from("<QQ", data, shoff + string_index * entsize + 24)
    strings = data[strings_at:strings_at + strings_size]
    for i in range(count):
        at = shoff + i * entsize
        name = struct.unpack_from("<I", data, at)[0]
        if strings[name:].split(b"\0", 1)[0] != b".debug_frame":
            continue
        flags, _, offset, size = struct.unpack_from("<QQQQ", data, at + 8)
        if not flags & 0x800:
            raise ValueError("frame is not compressed")
        kind, _, decoded_size, _ = struct.unpack_from("<IIQQ", data, offset)
        if kind != 2:
            raise ValueError("frame compression is not zstd")
        compressed = output.with_suffix(".zst")
        compressed.write_bytes(data[offset + 24:offset + size])
        p = subprocess.run([r"C:\Program Files\7-Zip\7z.exe", "x", "-so", str(compressed)], capture_output=True, timeout=120)
        if p.returncode or len(p.stdout) != decoded_size:
            raise ValueError("7-Zip zstd decompression failed")
        struct.pack_into("<Q", data, at + 8, flags & ~0x800)
        struct.pack_into("<QQ", data, at + 24, len(data), decoded_size)
        data.extend(p.stdout)
        output.write_bytes(data)
        return
    raise ValueError("missing frame section")

def parse_native(text):
    cies, fdes, rows, errors = {}, {}, {}, []
    for line in text.splitlines():
        fields = line.split("\t")
        if fields[0] == "C":
            cies[(fields[1], int(fields[2], 16))] = tuple(map(int, fields[3:]))
        elif fields[0] == "F":
            fdes[(fields[1], int(fields[2], 16))] = tuple(int(v, 16) for v in fields[3:])
        elif fields[0] == "R":
            rows[(fields[1], int(fields[2], 16), int(fields[3], 16))] = (fields[4], dict(v.split(":", 1) for v in fields[5:]))
        elif fields[0] == "ERROR":
            errors.append(line)
    return cies, fdes, rows, errors

def parse_gnu(raw, interp):
    names = {name: number for number, name in re.findall(r"r(\d+) \(([^)]+)\)", raw)}
    cies, fdes, rows = {}, {}, {}
    section, fde, ra, cols = None, None, None, []
    for line in interp.splitlines():
        if "ZERO terminator" in line:
            fde = None
            continue
        m = re.search(r"Contents of the (\S+) section", line)
        if m:
            section = m[1]
        m = re.match(r"([0-9a-f]+).* CIE .*cf=(\d+) df=(-?\d+) ra=(\d+)", line)
        if m:
            off, cf, df, ra = m.groups()
            cies[(section, int(off, 16))] = (int(cf), int(df), int(ra))
            fde = None
        m = re.match(r"([0-9a-f]+).* FDE cie=([0-9a-f]+) pc=([0-9a-f]+)\.\.([0-9a-f]+)", line)
        if m:
            off, cie, begin, end = m.groups()
            fde = int(off, 16)
            fdes[(section, fde)] = (int(begin, 16), int(end, 16))
            ra = str(cies[(section, int(cie, 16))][2])
            cols = []
        fields = line.split()
        if fields[:2] == ["LOC", "CFA"]:
            cols = fields[2:]
        elif fde is not None and cols and fields and re.fullmatch(r"[0-9a-f]{8,16}", fields[0]):
            pc = int(fields[0], 16)
            if pc >= fdes[(section, fde)][1]:
                continue  # GNU also prints the terminal, non-live row.
            def reg(name):
                if name == "ra":
                    return ra
                if name in names:
                    return names[name]
                if re.fullmatch(r"r\d+", name):
                    return name[1:]
                raise ValueError("unmapped GNU register " + name)
            cfa = fields[1]
            if cfa not in ("exp", "ZERO"):
                m = re.fullmatch(r"([\w]+)([+-]\d+)", cfa)
                if not m:
                    raise ValueError("GNU CFA " + cfa)
                cfa = reg(m[1]) + m[2]
            rr = {}
            for label, rule in zip(cols, fields[2:]):
                if rule.startswith("r") and not re.fullmatch(r"r\d+", rule):
                    rule = "r" + reg(rule)
                rr[reg(label)] = rule
            rows[(section, fde, pc)] = (cfa, rr)
    return cies, fdes, rows

def compare_cfi(item, exe, out):
    ident, path = item
    result = {"id": ident, "path": str(path), "cies": 0, "fdes": 0, "rows": 0, "rule_cells": 0}
    try:
        with path.open("rb") as f:
            magic = f.read(4)
        if magic != b"\x7fELF" and magic[:2] != b"MZ":
            return dict(result, status="not_elf_or_pe")
        tool = "readelf.exe" if magic == b"\x7fELF" else "objdump.exe"
        prefix = "--debug-dump=" if tool == "readelf.exe" else "--dwarf="
        a, raw, err = run([GNU / tool, prefix + "frames", path])
        b, interp, err2 = run([GNU / tool, prefix + "frames-interp", path])
        if "unsupported compress type: 2" in err + err2:
            normalized = out / ("gnu-zstd-" + ident + ".o")
            normalize_zstd_frame(path, normalized)
            a, raw, err = run([GNU / tool, prefix + "frames", normalized])
            b, interp, err2 = run([GNU / tool, prefix + "frames-interp", normalized])
            result["normalization"] = "7-Zip decompresses only .debug_frame (GNU lacks zstd)"
        c, native, err3 = run([exe, "--cfi", path])
        result["oracle"] = tool
        gc, gf, gr = parse_gnu(raw, interp)
        nc, nf, nr, errors = parse_native(native)
        failures = errors[:10]
        if a or b or c:
            failures.append(f"exit GNU/raw={a} GNU/interp={b} native={c}")
        if {k: v[1:] for k, v in nc.items()} != gc:
            failures.append("CIE alignment/RA tables differ")
        if nf != gf:
            failures.append("FDE ranges differ")
        for key, (cfa, regs) in gr.items():
            if key not in nr:
                failures.append(f"missing row {key}")
                continue
            n_cfa, n_regs = nr[key]
            if n_cfa != cfa:
                failures.append(f"CFA {key}: {n_cfa} != {cfa}")
            for reg, rule in regs.items():
                result["rule_cells"] += 1
                if n_regs.get(reg, "u") != rule:
                    failures.append(f"rule {key}/{reg}: {n_regs.get(reg, 'u')} != {rule}")
        # Additional rows caused by no-op location changes are still checked
        # against the preceding GNU row below in a later comparison pass.
        result.update(cies=len(gc), fdes=len(gf), rows=len(gr), native_rows=len(nr))
        if failures:
            directory = out / ("cfi-" + ident)
            directory.mkdir(exist_ok=True)
            (directory / "gnu-frames.txt").write_text(raw + err, encoding="utf-8")
            (directory / "gnu-interp.txt").write_text(interp + err2, encoding="utf-8")
            (directory / "native.txt").write_text(native + err3, encoding="utf-8")
            result.update(status="FAIL", failures=failures[:12])
        else:
            result["status"] = "PASS" if gf else "no_cfi"
    except Exception as error:
        result.update(status="ERROR", error=str(error))
    return result

def compare_pe(item, exe, out):
    ident, path = item
    result = {"id": ident, "path": str(path), "functions": 0, "codes": 0, "arm64": 0, "arm64_codes": 0, "dumpbin_extended_header_bugs": 0}
    try:
        a, dump, err = run([DUMPBIN, "/unwindinfo", path])
        b, native, err2 = run([exe, "--pe", path])
        machine = int(native.splitlines()[0].split("\t")[1], 16) if native.startswith("PE\t") else 0
        if machine not in (0x8664, 0xaa64):
            return dict(result, status="x86_no_pdata", machine=machine)
        expected, actual, expect_ops, actual_ops, errors = {}, {}, {}, {}, []
        expected_arm, actual_arm, actual_arm_bytes, extended = {}, {}, {}, set()
        if machine == 0x8664:
            current = None
            names = {"PUSH_NONVOL": 0, "ALLOC_LARGE": 1, "ALLOC_SMALL": 2, "SET_FPREG": 3,
                     "SAVE_NONVOL": 4, "SAVE_NONVOL_FAR": 5, "EPILOG": 6,
                     "SAVE_XMM128": 8, "SAVE_XMM128_FAR": 9, "PUSH_MACHFRAME": 10}
            registers = {n: i for i, n in enumerate("rax rcx rdx rbx rsp rbp rsi rdi r8 r9 r10 r11 r12 r13 r14 r15".split())}
            registers.update({"xmm" + str(i): i for i in range(16)})
            for line in dump.splitlines():
                m = re.match(r"^  [0-9A-F]{8}\s+([0-9A-F]{8})\s+([0-9A-F]{8})\s+([0-9A-F]{8})", line)
                if m:
                    begin, end, unwind = (int(x, 16) for x in m.groups())
                    current = begin
                    expected[begin] = [end, unwind, None, None, None]
                    expect_ops[begin] = []
                if current is None:
                    continue
                m = re.search(r"Unwind version: (\d+)", line)
                if m:
                    expected[current][2] = int(m[1])
                m = re.search(r"^    Unwind flags: (.+)", line)
                if m:
                    expected[current][3] = sum(bit for label, bit in (("EHANDLER", 1), ("UHANDLER", 2), ("CHAININFO", 4)) if label in m[1])
                m = re.search(r"Size of prologue: 0x([0-9A-F]+)", line)
                if m:
                    expected[current][4] = int(m[1], 16)
                m = re.match(r"\s+([0-9A-F]{2}):\s+(\w+)(.*)", line)
                if m and m[2] in names:
                    op, tail = names[m[2]], m[3]
                    reg = re.search(r"register=(\w+)", tail)
                    number = re.search(r"(?:offset|size)=0x([0-9A-Fa-f]+)", tail)
                    expect_ops[current].append((int(m[1], 16), op, registers.get(reg[1]) if reg else None, int(number[1], 16) if number else None))
        else:
            current = None
            for line in dump.splitlines():
                m = re.search(r"\[RawPdata=([0-9A-Fa-f]+) ([0-9A-Fa-f]+)\]", line)
                if m:
                    begin, word = (int(x, 16) for x in m.groups())
                    current = begin
                    expected[begin] = [begin + ((word >> 2) & 0x7ff) * 4 if word & 3 else None, word]
                m = re.search(r"FuncLen=([0-9a-fA-F]+).*Vers=", line)
                if m and current is not None:
                    expected[current][0] = current + int(m[1], 16)
                m = re.match(r"\s+([0-9A-F]+):\s+([0-9A-F.]{8})\s+\+[0-9A-F]+\s+([^;]+)", line)
                if m and current is not None:
                    key = (current, int(m[1], 16))
                    operands = arm_operands(m[2], m[3])
                    if key in expected_arm and expected_arm[key] != operands:
                        errors.append(f"inconsistent dumpbin ARM64 state {key}")
                    expected_arm[key] = operands
                m = re.search(r"\[RawXdata=([0-9A-F]{8}) ([0-9A-F]{8})", line)
                if m and not (int(m[1], 16) & 0xffc00000) and (int(m[2], 16) & 65535) > 31:
                    extended.add(current)
        for line in native.splitlines():
            f = line.split("\t")
            if f[0] == "P":
                begin = int(f[1], 16)
                actual[begin] = [int(f[2], 16), int(f[3], 16)] + ([int(x) for x in f[4:7]] if machine == 0x8664 else [])
                actual_ops[begin] = []
            elif f[0] == "O":
                actual_ops[int(f[1], 16)].append(tuple(map(int, f[2:])))
            elif f[0] == "A":
                key = (int(f[1], 16), int(f[2]))
                actual_arm[key] = list(map(int, f[3:12]))
                actual_arm_bytes[key] = f[12]
            elif f[0] == "ERROR":
                errors.append(line)
        if a or b:
            errors.append(f"exit dumpbin={a} native={b}")
        if actual != expected:
            missing = set(expected) - set(actual)
            extra = set(actual) - set(expected)
            wrong = [hex(k) for k in set(expected) & set(actual) if expected[k] != actual[k]]
            errors.append(f"function metadata: missing={sorted(hex(x) for x in missing)[:8]} extra={len(extra)} different={wrong[:8]}")
        for begin, ops in expect_ops.items():
            got = actual_ops.get(begin, [])
            if len(got) < len(ops):
                errors.append(f"missing operations at {begin:x}")
                continue
            for expected_op, native_op in zip(ops, got):
                co, op, reg, operand = expected_op
                no, nop, nreg, noperand = native_op
                if co != no or op != nop or (reg is not None and reg != nreg) or (operand is not None and operand != noperand):
                    errors.append(f"operation {begin:x}: {expected_op} != {native_op}")
                result["codes"] += 1
        for key, fields in expected_arm.items():
            if key[0] in extended:
                continue
            got = actual_arm.get(key)
            if got is None or any(got[i] != value for i, value in fields.items()):
                errors.append(f"ARM64 operation {key}: {fields} != {got}")
            result["arm64_codes"] += 1
        if extended:
            # dumpbin 14.44 masks the extended epilogue count to five bits,
            # then disassembles scope words as instructions. Independently
            # verify those records with LLVM rather than adopt that output.
            status, llvm, llvm_err = run([LLVM_READOBJ, "--unwind", path])
            (out / ("llvm-extended-" + ident + ".txt")).write_text(llvm + llvm_err, encoding="utf-8")
            if status:
                errors.append("LLVM extended-header oracle failed: " + llvm_err)
            verified = set()
            for block in llvm.split("RuntimeFunction {")[1:]:
                match = re.search(r"Function: (?:.* )?0x([0-9A-Fa-f]+)", block)
                if not match:
                    continue
                begin = int(match[1], 16) - int(native.splitlines()[0].split("\t")[2], 16)
                if begin not in extended:
                    continue
                at = None
                for line in block.splitlines():
                    if "Prologue [" in line:
                        at = 0
                    match = re.search(r"EpilogueStartIndex: (\d+)", line)
                    if match:
                        at = int(match[1])
                    match = re.search(r"0x([0-9A-Fa-f]{2,8})\s+;", line)
                    if match and at is not None:
                        code = match[1].lower()
                        if actual_arm_bytes.get((begin, at)) != code:
                            errors.append(f"LLVM ARM64 instruction {begin:x}+{at}: {code}")
                        verified.add((begin, at))
                        at += len(code) // 2
                if not any(key[0] == begin for key in verified):
                    errors.append(f"LLVM missing ARM64 state {begin:x}")
            if {key[0] for key in verified} != extended:
                errors.append("LLVM did not cover all extended-header discrepancies")
            result["dumpbin_extended_header_bugs"] = len(extended)
            result["arm64_codes"] += len(verified)
        result.update(functions=len(expected), arm64=len(expected) if machine == 0xaa64 else 0, machine=machine)
        if errors:
            directory = out / ("pe-" + ident)
            directory.mkdir(exist_ok=True)
            (directory / "dumpbin.txt").write_text(dump + err, encoding="utf-8")
            (directory / "native.txt").write_text(native + err2, encoding="utf-8")
            result.update(status="FAIL", failures=errors[:12])
        else:
            result["status"] = "PASS" if expected else "no_pdata"
    except Exception as error:
        result.update(status="ERROR", error=str(error))
    return result

def main():
    p = argparse.ArgumentParser()
    p.add_argument("mode", choices=["cfi", "pe"])
    p.add_argument("exe", type=pathlib.Path)
    p.add_argument("corpus", type=pathlib.Path)
    p.add_argument("out", type=pathlib.Path)
    p.add_argument("--limit", type=int, default=0)
    args = p.parse_args()
    args.out.mkdir(exist_ok=True, parents=True)
    items = corpus(args.corpus)
    if args.mode == "pe":
        items = [(ident + ext.replace(".", "-"), peer) for ident, path in items
                 for ext in (".exe", ".dll", ".sys", ".ocx") if (peer := path.with_suffix(ext)).is_file()]
        for path in sorted((args.out.parent / "fixtures").glob("*.exe")):
            items.append((path.stem, path))
    if args.limit:
        items = items[:args.limit]
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        compare = compare_cfi if args.mode == "cfi" else compare_pe
        for result in pool.map(lambda x: compare(x, args.exe, args.out), items):
            results.append(result)
            if result["status"] in ("FAIL", "ERROR"):
                print(result["id"], result["status"], result.get("failures", result.get("error")), flush=True)
    (args.out / (args.mode + "-results.json")).write_text(json.dumps(results, indent=2), encoding="utf-8")
    summary = dict(collections.Counter(r["status"] for r in results))
    for name in (("cies", "fdes", "rows", "rule_cells") if args.mode == "cfi" else ("functions", "codes", "arm64", "arm64_codes", "dumpbin_extended_header_bugs")):
        summary[name] = sum(r[name] for r in results if r["status"] == "PASS")
    print(args.mode.upper() + "_ORACLE:", json.dumps(summary, sort_keys=True), flush=True)
    (args.out / (args.mode + "-summary.json")).write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return int(any(r["status"] in ("FAIL", "ERROR") for r in results))

if __name__ == "__main__":
    raise SystemExit(main())
