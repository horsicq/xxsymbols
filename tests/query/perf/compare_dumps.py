"""Byte-for-byte comparison of two query_perf dump folders.

python -I compare_dumps.py <before/dump> <after/dump>
Reports, per dump file, the number of answer lines and how many differ.
Exit code 0 only when every file exists on both sides and is identical.
"""
import pathlib
import sys


def main():
    a = pathlib.Path(sys.argv[1])
    b = pathlib.Path(sys.argv[2])
    names = sorted({p.name for p in a.glob("*.txt")} | {p.name for p in b.glob("*.txt")})
    files = 0
    same_files = 0
    lines = 0
    diff_lines = 0
    ok_answers = 0
    for name in names:
        pa = a / name
        pb = b / name
        files += 1
        if not pa.exists() or not pb.exists():
            print(f"MISSING {name}")
            continue
        da = pa.read_bytes()
        db = pb.read_bytes()
        la = da.split(b"\n")
        lb = db.split(b"\n")
        n = max(len(la), len(lb))
        bad = sum(1 for i in range(n) if i >= len(la) or i >= len(lb) or la[i] != lb[i])
        answers = sum(1 for x in la if x and not x.startswith(b"open "))
        ok_answers += sum(1 for x in la if b" st=0 " in x)
        lines += answers
        diff_lines += bad
        if da == db:
            same_files += 1
        else:
            print(f"DIFF {name}: {bad} differing lines of {answers}")
    print(f"files {files}, identical {same_files}; answer lines {lines} (status OK {ok_answers}), differing {diff_lines}")
    return 0 if files and same_files == files else 1


if __name__ == "__main__":
    sys.exit(main())
