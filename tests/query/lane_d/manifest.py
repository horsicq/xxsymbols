"""Record owned changes and verify frozen sources/header copies. SPDX-License-Identifier: MIT."""
import csv
import hashlib
import pathlib

root = pathlib.Path(r"C:\xxfc_work\xxsymbols\r2d")
out = pathlib.Path(r"F:\ownCloud_build\xxsymbols\agents\r2_d_fix\out")
digest = lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
with pathlib.Path(r"F:\ownCloud_build\xxsymbols\agents\r2_api\out\source-manifest.tsv").open(encoding="utf-8-sig", newline="") as f:
    original = {r["path"]: r["sha256"] for r in csv.DictReader(f, delimiter="\t")}
owned = [root / "_mylibs/xxsymbols/include/xxsymbols/xxsym_adapters.h",
         root / "_mylibs/xxsymbols/docs/QUERY_ADAPTERS.md",
         root / "_mylibs/xxsymbols/tests/query/test_lane_d.c"]
for folder in ("_mylibs/xxsymbols/src/adapters", "_mylibs/xxsymbols/tests/query/lane_d"):
    owned += [p for p in (root / folder).rglob("*") if p.is_file()]
relative_owned = {p.relative_to(root).as_posix() for p in owned}
frozen, errors = 0, []
for rel, expected in original.items():
    if rel not in relative_owned:
        frozen += 1
        if digest(root / rel) != expected:
            errors.append(rel)
with (out / "source-manifest.tsv").open("w", encoding="utf-8", newline="") as f:
    w = csv.writer(f, delimiter="\t", lineterminator="\n")
    w.writerow(("state", "path", "sha256"))
    for p in sorted(owned):
        rel = p.relative_to(root).as_posix()
        w.writerow(("modified" if rel in original else "added", rel, digest(p)))
with pathlib.Path(r"F:\ownCloud_build\xxsymbols\agents\r2_d\out\copied-headers.tsv").open(encoding="utf-8-sig", newline="") as f:
    frozen_headers = {r["path"]: r["sha256"] for r in csv.DictReader(f, delimiter="\t")}
count = 0
live_count = 0
upstream_changes = []
with (out / "copied-headers.tsv").open("w", encoding="utf-8", newline="") as f:
    w = csv.writer(f, delimiter="\t", lineterminator="\n")
    w.writerow(("path", "sha256", "identical_to_previous_delivery", "identical_to_current_source"))
    for lib in ("xxdebug", "xxdebugscript", "xxemul", "xxdecompiler", "xxanalyze"):
        dest = root / "_mylibs" / lib / "include"
        source = pathlib.Path(r"F:\ownCloud\prepare\qt5\_mylibs") / lib / "include"
        for p in sorted(dest.rglob("*")):
            if p.is_file():
                rel = p.relative_to(root).as_posix()
                actual = digest(p)
                same = actual == frozen_headers.get(rel)
                live_same = actual == digest(source / p.relative_to(dest))
                w.writerow((rel, actual, same, live_same))
                count += 1
                live_count += live_same
                if not live_same:
                    upstream_changes.append(rel)
                if not same:
                    errors.append(str(p))
print(f"OWNED_FILES: {len(owned)} (all within lane D ownership)")
print(f"FROZEN_SOURCES_OK: {frozen} API-handoff files unchanged" if not errors else f"MANIFEST_FAILED: {errors}")
print(f"CONSUMER_HEADERS_OK: {count} copied public-header files unchanged from previous delivery")
print(f"LIVE_CONSUMER_HEADERS: {live_count}/{count} identical; upstream drift: {upstream_changes}")
if errors:
    raise SystemExit(1)

# Compare this fix round against the previous lane D delivery.
prior_manifest = pathlib.Path(r"F:\ownCloud_build\xxsymbols\agents\r2_d\out\source-manifest.tsv")
with prior_manifest.open(encoding="utf-8-sig", newline="") as f:
    prior = {r["path"]: r["sha256"] for r in csv.DictReader(f, delimiter="\t")}
fix_counts = {}
with (out / "fix-source-manifest.tsv").open("w", encoding="utf-8", newline="") as f:
    w = csv.writer(f, delimiter="\t", lineterminator="\n")
    w.writerow(("state", "path", "sha256"))
    for p in sorted(owned):
        rel = p.relative_to(root).as_posix()
        actual = digest(p)
        state = "added" if rel not in prior else "unchanged" if actual == prior[rel] else "modified"
        fix_counts[state] = fix_counts.get(state, 0) + 1
        w.writerow((state, rel, actual))
print(f"FIX_MANIFEST: {fix_counts}")
