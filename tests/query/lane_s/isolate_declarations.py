# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
"""Use Clang's C parser to split owned declarations, then apply tree style."""
from pathlib import Path
import re
import subprocess
import sys

from prepare_fix import ROOT, OUT, FORMAT, STYLE, files

TIDY = FORMAT.with_name('clang-tidy.exe')


def split_fields(text):
    pattern = re.compile(r'^(\s*)((?:(?:const|unsigned|signed|struct)\s+)*\w+)\s+'
                         r'((?:\*?\w+(?:\[[^\]]+\])?)(?:\s*,\s*\*?\w+(?:\[[^\]]+\])?)+);$', re.MULTILINE)
    def replace(match):
        return '\n'.join(match[1] + match[2] + ' ' + part.strip() + ';' for part in match[3].split(','))
    return pattern.sub(replace, text)


def main():
    paths = set(files())
    paths.update(p.relative_to(ROOT).as_posix() for folder in ('pdb', 'dwarf', 'symtab')
                 for p in (ROOT / '_mylibs/xxsymbols/src/query' / folder).glob('*.[ch]'))
    with (OUT / 'declarations.log').open('w', encoding='utf-8') as log:
        for path in sorted(paths):
            source = ROOT / path
            if source.suffix == '.c' and '--format-only' not in sys.argv:
                result = subprocess.run([str(TIDY), str(source), '-checks=-*,readability-isolate-declaration',
                                         '-fix', '-quiet', '--', '-std=c11', '-DXXSYMBOLS_STATIC',
                                         '-DXXFC_STATIC', '-D_CRT_SECURE_NO_WARNINGS',
                                         '-I' + str(ROOT / '_mylibs/xxsymbols/include'),
                                         '-I' + str(ROOT / '_mylibs/xxfclib/include')],
                                        capture_output=True, text=True, errors='replace',
                                        creationflags=subprocess.CREATE_NO_WINDOW)
                log.write(path + '\n' + result.stdout + result.stderr + '\n')
                if result.returncode:
                    raise RuntimeError((path, result.stderr[-2000:]))
                print(path, flush=True)
            if source.suffix in ('.c', '.h'):
                source.write_text(split_fields(source.read_text(encoding='utf-8')), encoding='utf-8')
                subprocess.run([str(FORMAT), '-i', '-style=' + STYLE, str(source)], check=True,
                               creationflags=subprocess.CREATE_NO_WINDOW)


if __name__ == '__main__':
    main()
