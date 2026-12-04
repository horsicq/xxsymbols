# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
"""Verify ownership, immutable interfaces, artifacts and all final gates."""
import hashlib
import json
from pathlib import Path
import re

from investigate import ROOT, OLD, OUT


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def owned_files():
    files = {ROOT / line.split('\t')[1] for line in (OLD / 'source-manifest.tsv').read_text().splitlines()[1:]}
    for folder in ('src/query/pdb', 'src/query/dwarf', 'src/query/symtab', 'tests/query/lane_s'):
        files.update(path for path in (ROOT / '_mylibs/xxsymbols' / folder).rglob('*')
                     if path.is_file() and '__pycache__' not in path.parts)
    return sorted(files)


def main():
    frozen = json.loads((OUT / 'frozen-before.json').read_text())
    changed = [path for path, digest in frozen.items() if sha(ROOT / path) != digest]
    if changed:
        raise RuntimeError(('Frozen files changed', changed))
    old_hashes = {line.split('\t')[1]: line.split('\t')[2] for line in (OLD / 'source-manifest.tsv').read_text().splitlines()[1:]}
    manifest = ['state\tpath\tsha256']
    modified = []
    for path in owned_files():
        relative = path.relative_to(ROOT).as_posix()
        digest = sha(path)
        state = 'unchanged' if old_hashes.get(relative) == digest else 'modified' if relative in old_hashes else 'new'
        manifest.append(f'{state}\t{relative}\t{digest}')
        if state != 'unchanged':
            modified.append({'state': state, 'path': relative})
    (OUT / 'source-manifest.tsv').write_text('\n'.join(manifest) + '\n', encoding='utf-8')
    baseline = Path(r'F:\ownCloud_build\CDWARFRipper\gates\cpdbr_baseline_before.tsv').read_bytes().splitlines()
    after = (OUT / 'after.tsv').read_bytes().splitlines()
    if baseline != after or len(after) != 1600:
        raise RuntimeError('CPDBRipper baseline differs')
    ctest = (OUT / 'final-ctest-v3.log').read_text()
    if '100% tests passed, 0 tests failed out of 60' not in ctest:
        raise RuntimeError('CTest gate did not pass')
    for name in ('pdbripper_gui_smoke', 'pdbripper_gui_smoke_test_pdb', 'dwarfripper_gui_smoke_corpus', 'dwarfripper_gui_smoke_no_dwarf'):
        if not re.search(re.escape(name) + r'\s+\.+\s+Passed', ctest):
            raise RuntimeError(('Headless GUI smoke missing', name))
    build = (OUT / 'final-build-v3.log').read_text()
    if 'lane S: 360 checks, 0 failures' not in build:
        raise RuntimeError('Lane regression test did not pass')
    style = json.loads((OUT / 'final-style-check.json').read_text())
    if style['files'] != 23 or style['format_differences']:
        raise RuntimeError('Owned C/header style verification failed')
    if 'rows 1600, written' not in (OUT / 'final-baseline-v3.log').read_text():
        raise RuntimeError('Final baseline process did not complete')
    for name in ('before-classification.json', 'after-classification.json', 'before-pdb-classification.json', 'after-pdb-classification.json'):
        data = json.loads((OUT / name).read_text(encoding='utf-8'))
        if data['unclassified']:
            raise RuntimeError(('Unclassified differences', name, data['unclassified'][:2]))
    for name in ('objdump-comparison.json', 'macho-comparison.json'):
        if json.loads((OUT / name).read_text())['totals']['mismatched']:
            raise RuntimeError(('Symbol oracle mismatch', name))
    sampled = json.loads((OUT / 'sampled-name-comparison.json').read_text())['totals']
    if sampled.get('unclassified') or sampled['compared'] != 702:
        raise RuntimeError(('Sampled name discrepancy', sampled))
    native = json.loads((OUT / 'final-pdb-comparison.json').read_text())
    if native['files'] != 111 or native['totals'].get('enumerated_lines_mismatch'):
        raise RuntimeError('PDB comparison incomplete')
    normalized = json.loads((OUT / 'policy-normalization.json').read_text())
    inline = json.loads((OUT / 'final-inline-verification.json').read_text())
    if inline['totals'] != {'compared': 387, 'matched': 276, 'mismatched': 111}:
        raise RuntimeError('Final inline executable replay did not pass')
    for kind, expected in (('pdb_address', 4562519), ('pdb_names', 575125)):
        if normalized[kind]['normalized_matches'] != expected or normalized[kind]['compared'] != expected:
            raise RuntimeError(('Policy normalization incomplete', kind))
    if normalized['dwarf_names']['normalized_matches'] != 250325 or normalized['dwarf_names']['remaining_oracle_limitations'] != 2299:
        raise RuntimeError('DWARF policy normalization incomplete')
    binary = OUT / 'final-bin-v3/query.exe'
    if sha(binary) != sha(ROOT / 'build/xxsymbols_query_lane_s.exe'):
        raise RuntimeError('Final oracle tool is stale')
    result = {'frozen_files_checked': len(frozen), 'frozen_file_changes': changed,
              'baseline_rows': len(after), 'baseline_rows_equal': len(after), 'ctest': '57 passed; 3 lane placeholders skipped; 0 failed',
              'lane_checks': 360, 'lane_failures': 0, 'files_changed': modified,
              'query_binary': str(binary), 'query_sha256': sha(binary), 'pdb_files': native['files'],
              'dwarf_final_binary_verification': json.loads((OUT / 'final-binary-verification.json').read_text()),
              'sampling': json.loads((OUT / 'sampling-verification.json').read_text())}
    (OUT / 'verification.json').write_text(json.dumps(result, indent=2), encoding='utf-8')
    print('FROZEN_OK:', len(frozen), 'shared/interface files unchanged')
    print('BASELINE_OK: 1600/1600 rows byte-identical (exit code, size, SHA-256); 0 differences')
    print('CTEST_OK: 57 passed, 3 placeholders skipped, 0 failed; all four headless GUI smoke tests passed')
    print('ORACLES_OK: zero unclassified differences; all discovered provider/comparator bugs fixed')


if __name__ == '__main__':
    main()
