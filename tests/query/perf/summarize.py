"""Summarize query_perf results: median and min..max over timing reps.

python -I summarize.py <results.csv> [<after-results.csv>]
Prints one markdown table (before, or before/after side by side).
"""
import csv
import statistics
import sys
from collections import defaultdict

METRICS = ["open_ns", "first_ns", "p50_ns", "p99_ns", "qps", "peak_ws"]


def load(path):
    data = defaultdict(lambda: defaultdict(list))
    meta = {}
    with open(path, newline="", encoding="utf-8") as f:
        for row in csv.reader(f):
            rep, case, op, pattern, code, wall, line = row
            if int(rep) == 0:
                continue
            shared = line.startswith("multi,")
            if shared:
                line = line[len("multi,"):]
            fields = line.split(",")
            if len(fields) < 4 or "open_ns" not in fields:
                meta[(case, op, pattern)] = line
                continue
            values = dict(zip(fields[2::2], fields[3::2]))
            key = (case, op, pattern)
            for m in METRICS:
                data[key][m].append(float(values[m]))
            meta[key] = f"ok {values['ok']}/{values['count']}" + (" (shared open)" if shared else "")
    return data, meta


def fmt(values, metric):
    if not values:
        return "-"
    med = statistics.median(values)
    lo = min(values)
    hi = max(values)
    if metric == "peak_ws":
        return f"{med / 1048576:.0f} MB"
    if metric == "qps":
        return f"{med:,.0f} ({lo:,.0f}..{hi:,.0f})"
    scale, unit = (1e6, "ms") if metric in ("open_ns",) or med >= 1e6 else (1e3, "us")
    return f"{med / scale:.2f} ({lo / scale:.2f}..{hi / scale:.2f}) {unit}"


def main():
    before, meta = load(sys.argv[1])
    after, meta_after = load(sys.argv[2]) if len(sys.argv) > 2 else ({}, {})
    keys = sorted(set(before) | set(meta))
    cols = ["open_ns", "first_ns", "p50_ns", "p99_ns", "qps", "peak_ws"]
    if after:
        print("| case | op | pattern | answers | " + " | ".join(f"{c} before | {c} after" for c in cols) + " |")
        print("|" + "---|" * (4 + 2 * len(cols)))
    else:
        print("| case | op | pattern | answers | " + " | ".join(cols) + " |")
        print("|" + "---|" * (4 + len(cols)))
    for key in keys:
        if key not in before:
            continue
        cells = [key[0], key[1], key[2], meta.get(key, "")]
        for c in cols:
            cells.append(fmt(before[key][c], c))
            if after:
                cells.append(fmt(after.get(key, {}).get(c, []), c))
        print("| " + " | ".join(cells) + " |")


if __name__ == "__main__":
    main()
