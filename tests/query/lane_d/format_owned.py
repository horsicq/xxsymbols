# Copyright (c) 2026 hors; SPDX-License-Identifier: MIT
from pathlib import Path
import subprocess
import sys
root=Path('_mylibs/xxsymbols')
files=list((root/'src/adapters').glob('*.c'))+list((root/'src/adapters').glob('*.h'))
files+=[root/'include/xxsymbols/xxsym_adapters.h',root/'tests/query/test_lane_d.c']
files+=list((root/'tests/query/lane_d').glob('*.c'))+list((root/'tests/query/lane_d').glob('*.h'))
style='{BasedOnStyle: Microsoft, IndentWidth: 4, ColumnLimit: 140, BreakBeforeBraces: Custom, BraceWrapping: {AfterFunction: true, AfterStruct: false, AfterEnum: false, AfterUnion: false, AfterControlStatement: Never, BeforeElse: false}, AllowShortFunctionsOnASingleLine: None, AllowShortIfStatementsOnASingleLine: Never, AllowShortLoopsOnASingleLine: false, AllowShortBlocksOnASingleLine: Never, InsertBraces: true, SortIncludes: Never, IndentExternBlock: NoIndent}'
subprocess.run([r'C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Tools\Llvm\bin\clang-format.exe',*(['--dry-run','--Werror'] if '--check' in sys.argv else ['-i']),'-style='+style,*map(str,files)],check=True)
print('FORMAT_CHECK_OK:' if '--check' in sys.argv else 'FORMATTED_FILES:',len(files))
