@echo off
set TEMP=C:\xxfc_work\xxsymbols\r2s\build\tmp
set TMP=C:\xxfc_work\xxsymbols\r2s\build\tmp
rem Copyright (c) 2026 hors
rem SPDX-License-Identifier: MIT
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 exit /b 1
cl /nologo /std:c11 /MD /O2 /W4 /WX /utf-8 /D_CRT_SECURE_NO_WARNINGS /I C:\xxfc_work\xxsymbols\r2s\_mylibs\xxfclib\include C:\xxfc_work\xxsymbols\r2s\_mylibs\xxsymbols\tests\query\lane_s\raw_pdb.c /FoF:\ownCloud_build\xxsymbols\agents\r2_s_fix\out\raw_pdb.obj /FeF:\ownCloud_build\xxsymbols\agents\r2_s_fix\out\raw_pdb.exe /link C:\xxfc_work\xxsymbols\r2s\build\deps\xxfclib\xxfclib.lib
if errorlevel 1 exit /b 1
copy /y C:\xxfc_work\xxsymbols\r2s\build\deps\xxfclib\xxfclib.dll F:\ownCloud_build\xxsymbols\agents\r2_s_fix\out\xxfclib.dll >nul
F:\ownCloud_build\xxsymbols\agents\r2_s_fix\out\raw_pdb.exe F:\ownCloud_build\CPDBRipper\samples\vc6_types.pdb > F:\ownCloud_build\xxsymbols\agents\r2_s_fix\out\raw-vc6_types.txt
