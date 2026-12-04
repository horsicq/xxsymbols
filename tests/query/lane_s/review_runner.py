# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
"""Run each hostile fixture in its own headless process and retain evidence."""
import json
from pathlib import Path
import subprocess
import sys

CASES = ('H1 H2_names H2_debuglink M1 M2 M3 M4 M5 M6 M7 M8 M9 '
         'M10_plain M10_pdb M11_debuglink M11_cancel I2 I6_pdb I6_dwarf I9').split()

exe, fixtures, output = map(Path, sys.argv[1:4])
results = []
for case in CASES:
    process = subprocess.run([str(exe), case, str(fixtures)], capture_output=True, text=True,
                             errors='replace', timeout=300, creationflags=subprocess.CREATE_NO_WINDOW)
    row = dict(case=case, exit=process.returncode, stdout=process.stdout, stderr=process.stderr)
    results.append(row)
    print(f'{case}: exit={process.returncode} {process.stdout.strip()}', flush=True)
output.write_text(json.dumps(results, indent=2), encoding='utf-8')
print(f'REVIEW: {sum(r["exit"] == 0 for r in results)}/{len(results)} passed', flush=True)
sys.exit(any(r['exit'] != 0 for r in results))
