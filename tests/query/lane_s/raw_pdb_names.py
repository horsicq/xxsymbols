# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
"""Run independent DbgHelp raw-name enumeration for every original pair."""
import concurrent.futures
import json
from pathlib import Path
import subprocess
import sys

from investigate import OLD, OUT
MODE = sys.argv[1] if len(sys.argv) > 1 else 'raw'
EXE = 'dbghelp_paired.exe' if MODE == 'paired' else 'dbghelp_raw.exe'


def one(row):
    result = subprocess.run([str(OUT / EXE), row['path'], str(Path(row['pdb']).parent), MODE],
                            input='', capture_output=True, encoding='utf-8', errors='replace', timeout=600,
                            creationflags=subprocess.CREATE_NO_WINDOW)
    if result.returncode:
        raise RuntimeError((row['id'], result.stderr))
    (OUT / (MODE + '-names') / f"pdb-{row['id']}.tsv").write_text(result.stdout, encoding='utf-8')
    return row['id']


if __name__ == '__main__':
    (OUT / (MODE + '-names')).mkdir(exist_ok=True)
    rows = json.loads((OLD / 'verified-oracles-pdb.json').read_text())['rows']
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as executor:
        for ident in executor.map(one, rows):
            print(ident, flush=True)
