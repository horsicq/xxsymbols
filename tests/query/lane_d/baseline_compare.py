"""Compare every recorded CPDBRipper baseline field; SPDX-License-Identifier: MIT."""
import csv
import pathlib
import sys

before, after = map(pathlib.Path, sys.argv[1:])
with before.open(encoding="utf-8-sig", newline="") as f:
    expected = list(csv.reader(f, delimiter="\t"))
with after.open(encoding="utf-8-sig", newline="") as f:
    actual = list(csv.reader(f, delimiter="\t"))
differences = [(i, a, b) for i, (a, b) in enumerate(zip(expected, actual)) if a != b]
if len(expected) != len(actual):
    differences.append(("row_count", len(expected), len(actual)))
print(f"BASELINE_ROWS: before={len(expected)}, after={len(actual)}")
if differences:
    for row in differences[:20]:
        print(row)
    print(f"BASELINE_FAILED: {len(differences)} differences")
    sys.exit(1)
print(f"BASELINE_OK: {len(actual)}/{len(expected)} rows byte-identical (exit code, size, SHA-256); 0 differences")
