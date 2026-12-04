# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
"""Preserve the handoff and format only files assigned to lane S."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess

ROOT = Path(r'C:\xxfc_work\xxsymbols\r2s')
OLD = Path(r'F:\ownCloud_build\xxsymbols\agents\r2_s\out')
OUT = Path(r'F:\ownCloud_build\xxsymbols\agents\r2_s_fix\out')
FORMAT = Path(r'C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Tools\Llvm\x64\bin\clang-format.exe')
STYLE = ('{BasedOnStyle: LLVM, IndentWidth: 4, ColumnLimit: 140, BreakBeforeBraces: Allman, '
         'AllowShortFunctionsOnASingleLine: None, AllowShortIfStatementsOnASingleLine: Never, '
         'AllowShortLoopsOnASingleLine: false, AllowShortBlocksOnASingleLine: Never, '
         'AllowShortCaseLabelsOnASingleLine: false, InsertBraces: true, SortIncludes: Never, '
         'SeparateDefinitionBlocks: Always}')


def files():
    paths = [line.split('\t')[1] for line in (OLD / 'source-manifest.tsv').read_text().splitlines()[1:]]
    paths.extend(p.relative_to(ROOT).as_posix() for p in
                 (ROOT / '_mylibs/xxsymbols/tests/query/lane_s').glob('*') if p.is_file())
    return sorted(set(paths))


def snapshot():
    OUT.mkdir(parents=True, exist_ok=True)
    frozen = {}
    baseline = Path(r'F:\ownCloud_build\xxsymbols\agents\r2_api\out\source-manifest.tsv')
    for line in baseline.read_text().splitlines()[1:]:
        path = line.split('\t')[1]
        if path not in files():
            frozen[path] = hashlib.sha256((ROOT / path).read_bytes()).hexdigest()
    (OUT / 'frozen-before.json').write_text(json.dumps(frozen, indent=2))
    for path in files():
        target = OUT / 'source-before' / path
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / path, target)
    for name in ('fixture.exe', 'fixture.pdb', 'dbghelp_oracle.exe'):
        shutil.copyfile(OLD / name, OUT / name)


def format_owned():
    for path in files():
        source = ROOT / path
        if source.suffix in ('.c', '.h'):
            subprocess.run([str(FORMAT), '-i', '-style=' + STYLE, str(source)], check=True,
                           creationflags=subprocess.CREATE_NO_WINDOW)
        elif source.name not in ('investigate.py', 'prepare_fix.py'):
            text = source.read_text(encoding='utf-8')
            text = text.replace(r'agents\r2_s\out', r'agents\r2_s_fix\out')
            text = text.replace('agents/r2_s/out', 'agents/r2_s_fix/out')
            source.write_text(text, encoding='utf-8')


if __name__ == '__main__':
    snapshot()
    format_owned()
