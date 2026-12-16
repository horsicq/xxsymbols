# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
"""Compile fixture.py with the running CPython and write its oracle.

    <python> -I make_oracle.py fixture.py <out dir> [--qualnames-from <oracle of 3.11+>]

Writes <out dir>/fixture.cpython-<XY>.pyc (py_compile, unchecked-hash header, co_filename "fixture.py") and
<out dir>/fixture.cpython-<XY>.oracle.txt, read back from that .pyc with marshal. The fixtures are real compiler
output: run this once per interpreter (3.13: C:\\Python313\\python.exe; 3.10 to 3.12: the uv interpreters under
%APPDATA%\\uv\\python), 3.11+ first. Releases before 3.11 have no co_qualname; for them --qualnames-from takes the
qualified names, by walk index, from the oracle of a 3.11 build of the same source (same compiler naming rules, same
code-object walk), after checking that co_name and co_firstlineno agree entry by entry.

Oracle lines (tab separated, LF):
  PYC_ORACLE 1 / version X.Y / pyc <file name> / size <bytes> / codes <n>
  C <index> <parent index or -1> <qualname> <co_name> <co_filename> <co_firstlineno> <len(co_code)> <co_code hex>
  L <start> <end> <line or -1>                       co_lines() of the preceding C
  R <start> <end> <line> <end line> <col> <end col>  expected line rows of the preceding C: co_positions() per
                                                     code unit (3.11+) or co_lines() (3.10), consecutive equal
                                                     positions merged, no-line entries dropped; -1 = unknown
Code objects are listed in dis order (module, then depth-first the code objects among co_consts), each once.
"""
import argparse
import marshal
import pathlib
import py_compile
import sys
import types


def walk(code, parent, out, seen):
    if id(code) in seen:
        return
    seen.add(id(code))
    index = len(out)
    out.append((code, parent))
    for const in code.co_consts:
        if isinstance(const, types.CodeType):
            walk(const, index, out, seen)


def grouped(items):
    """items: (start, end, key) with key None for no location; merges contiguous equal keys."""
    rows = []
    for start, end, key in items:
        if key is None or start >= end:
            continue
        if rows and rows[-1][1] == start and rows[-1][2] == key:
            rows[-1][1] = end
        else:
            rows.append([start, end, key])
    return rows


def expected_rows(code):
    if hasattr(code, "co_positions") and sys.version_info >= (3, 11):
        units = []
        for unit, (line, end_line, col, end_col) in enumerate(code.co_positions()):
            key = None if line is None else (line, -1 if end_line is None else end_line,
                                             -1 if col is None else col, -1 if end_col is None else end_col)
            units.append((unit * 2, unit * 2 + 2, key))
        return grouped(units)
    return grouped((start, end, None if line is None else (line, -1, -1, -1)) for start, end, line in code.co_lines())


def clean(text):
    if any(c in text for c in "\t\r\n"):
        raise SystemExit("make_oracle: tab or newline in a name: %r" % text)
    return text


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("source", type=pathlib.Path)
    p.add_argument("out", type=pathlib.Path)
    p.add_argument("--qualnames-from", type=pathlib.Path)
    a = p.parse_args()
    tag = "%d%d" % sys.version_info[:2]
    a.out.mkdir(parents=True, exist_ok=True)
    pyc = a.out / ("%s.cpython-%s.pyc" % (a.source.stem, tag))
    py_compile.compile(str(a.source), cfile=str(pyc), dfile=a.source.name, doraise=True,
                       invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH)
    data = pyc.read_bytes()
    module = marshal.loads(data[16:])
    codes = []
    walk(module, -1, codes, set())
    names = None
    if not hasattr(module, "co_qualname"):
        if not a.qualnames_from:
            raise SystemExit("make_oracle: CPython %s has no co_qualname; pass --qualnames-from" % tag)
        names = [line.split("\t") for line in a.qualnames_from.read_text(encoding="utf-8").split("\n")
                 if line.startswith("C\t")]
        if len(names) != len(codes):
            raise SystemExit("make_oracle: %d code objects here, %d in %s" % (len(codes), len(names), a.qualnames_from))
        for (code, _), fields in zip(codes, names):
            if fields[4] != code.co_name or int(fields[6]) != code.co_firstlineno:
                raise SystemExit("make_oracle: walk differs at %s/%s" % (code.co_name, fields[4]))
    lines = ["PYC_ORACLE 1", "version %d.%d" % sys.version_info[:2], "pyc " + pyc.name, "size %d" % len(data),
             "codes %d" % len(codes)]
    for index, (code, parent) in enumerate(codes):
        qualname = code.co_qualname if names is None else names[index][3]
        lines.append("\t".join(["C", str(index), str(parent), clean(qualname), clean(code.co_name),
                                clean(code.co_filename), str(code.co_firstlineno), str(len(code.co_code)),
                                code.co_code.hex()]))
        for start, end, line in code.co_lines():
            lines.append("L\t%d\t%d\t%d" % (start, end, -1 if line is None else line))
        for start, end, key in expected_rows(code):
            lines.append("R\t%d\t%d\t%d\t%d\t%d\t%d" % ((start, end) + key))
    oracle = a.out / ("%s.cpython-%s.oracle.txt" % (a.source.stem, tag))
    oracle.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print("PYC_ORACLE: %s %s codes=%d bytes=%d" % (pyc.name, oracle.name, len(codes), len(data)))


if __name__ == "__main__":
    main()
