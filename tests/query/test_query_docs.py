# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
"""Check that the public contract covers the reviewed query behaviors."""
from pathlib import Path
import re

root = Path(__file__).parents[2]
query = (root / 'include/xxsymbols/xxsym_query.h').read_text()
location = (root / 'include/xxsymbols/xxsym_location.h').read_text()
docs = (root / 'docs/QUERY_API.md').read_text()
checks = {
    'M9 options': all(name in docs and 'unused' in docs for name in ('progress', 'symbol_search', 'resolve_flags', 'merge_symtab_gaps')),
    'M3 open lifetime': 'Cancellation callbacks are used during open only' in query,
    'L9 public comments': not any(re.search(r'lane [SUND]|[DUN] owns|U executes', p.read_text())
                                 for p in (root / 'include/xxsymbols').glob('xxsym_*.h')),
    'L10 input layout': 'file layout' in query,
    'L10 stepping': 'next_step_line' in docs,
    'L10 declarator': 'declarator' in query,
    'L11 precedence': 'last matching' in location,
}
for name, passed in checks.items():
    print(('PASS' if passed else 'FAIL') + ': ' + name)
raise SystemExit(int(not all(checks.values())))
