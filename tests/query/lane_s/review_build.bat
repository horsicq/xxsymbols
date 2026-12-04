@echo off
rem Copyright (c) 2026 hors
rem SPDX-License-Identifier: MIT
set TEMP=C:\xxfc_work\xxsymbols\r2s\build\tmp
set TMP=C:\xxfc_work\xxsymbols\r2s\build\tmp
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 exit /b 1
set XXSYM_REVIEW_OUT=F:\ownCloud_build\xxsymbols\agents\r2_s_fix2\out
cl /nologo /std:c11 /W4 /WX /O2 /MD /D_CRT_SECURE_NO_WARNINGS /DXXSYMBOLS_STATIC /I C:\xxfc_work\xxsymbols\r2s\_mylibs\xxsymbols\include /I C:\xxfc_work\xxsymbols\r2s\_mylibs\xxfclib\include C:\xxfc_work\xxsymbols\r2s\_mylibs\xxsymbols\tests\query\lane_s\review_cases.c /Fo%XXSYM_REVIEW_OUT%\review_cases.obj /Fe%XXSYM_REVIEW_OUT%\review_cases.exe /link C:\xxfc_work\xxsymbols\r2s\build\xxsymbols.lib C:\xxfc_work\xxsymbols\r2s\build\deps\xxfclib\xxfclib.lib C:\xxfc_work\xxsymbols\r2s\build\deps\xxdemangle\xxdemangle.lib
if errorlevel 1 exit /b 1
copy /y C:\xxfc_work\xxsymbols\r2s\build\deps\xxfclib\xxfclib.dll %XXSYM_REVIEW_OUT%\xxfclib.dll >nul
if exist %XXSYM_REVIEW_OUT%\fixtures\fixture.exe exit /b 0
cl /nologo /std:c11 /W4 /WX /Zi /O2 /Gy /D_CRT_SECURE_NO_WARNINGS C:\xxfc_work\xxsymbols\r2s\_mylibs\xxsymbols\tests\query\lane_s\fixture.c /Fo%XXSYM_REVIEW_OUT%\fixtures\fixture.obj /Fd%XXSYM_REVIEW_OUT%\fixtures\fixture_compiler.pdb /Fe%XXSYM_REVIEW_OUT%\fixtures\fixture.exe /link /DEBUG /OPT:ICF /PDB:%XXSYM_REVIEW_OUT%\fixtures\fixture.pdb
