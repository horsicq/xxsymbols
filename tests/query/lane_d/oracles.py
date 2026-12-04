"""Offline comparisons to independent MSVC/Itanium demanglers. MIT license."""
import json
import pathlib
import re
import subprocess
import sys

exe, output = sys.argv[1:]
itanium = ["_Z3foov", "_Z3fooi", "_Z3fooid", "_ZN2ns3fooEi", "_ZN3Foo3barEv", "_Z3fooPi", "_Z3fooPKc", "_Z3food", "_Z3fool", "_Z3fooif"]
msvc = ["?foo@@YAHH@Z", "?bar@@YAXXZ", "?f@@YAHHH@Z", "?value@ns@@3HA", "?bar@ns@@YAXPEBD@Z", "?f@@YAXHZZ"]

def run(args):
    return subprocess.check_output(args, text=True, encoding="utf-8", errors="strict").strip()

rows = []
for raw in itanium:
    actual = run([exe, "--demangle", raw])
    expected = run([r"C:\Qt\Tools\mingw1310_64\bin\c++filt.exe", raw])
    whitespace_equal = re.sub(r"\s+", "", actual) == re.sub(r"\s+", "", expected)
    rows.append(dict(scheme="Itanium", raw=raw, expected=expected, actual=actual,
                     exact=actual == expected, whitespace_equal=whitespace_equal, equal=whitespace_equal))
for raw in msvc:
    actual = run([exe, "--demangle", raw])
    oracle = run(["undname.exe", raw])
    match = re.search(r'is :- "(.*)"', oracle)
    if not match:
        raise RuntimeError(oracle)
    expected = match.group(1)
    # undname separates '*'/'&' from the identifier; xxdemangle attaches it.
    normalize = lambda s: re.sub(r"\s+", "", s)
    whitespace_equal = normalize(actual) == normalize(expected)
    # xxdemangle's own expected MSVC presentation omits explicit __ptr64.
    # Keep both originals and record this normalization separately.
    canonical = lambda s: normalize(re.sub(r"\b__ptr64\b", "", s))
    rows.append(dict(scheme="MSVC", raw=raw, expected=expected, actual=actual,
                     exact=actual == expected, whitespace_equal=whitespace_equal,
                     equal=canonical(actual) == canonical(expected)))
pathlib.Path(output).write_text(json.dumps(rows, indent=2) + "\n", encoding="utf-8")
for scheme in ("Itanium", "MSVC"):
    subset = [r for r in rows if r["scheme"] == scheme]
    exact = sum(r["exact"] for r in subset)
    spaces = sum(r["whitespace_equal"] and not r["exact"] for r in subset)
    ptr64 = sum(r["equal"] and not r["whitespace_equal"] for r in subset)
    print(f"ORACLE_{scheme.upper()}_OK: {sum(r['equal'] for r in subset)}/{len(subset)} comparisons; {exact} exact, {spaces} whitespace-only, {ptr64} __ptr64-normalized")
if any(not r["equal"] for r in rows):
    for row in rows:
        if not row["equal"]:
            print(row)
    sys.exit(1)
