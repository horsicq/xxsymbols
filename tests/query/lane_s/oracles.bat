@echo off
set TEMP=C:\xxfc_work\xxsymbols\r2s\build\tmp
set TMP=C:\xxfc_work\xxsymbols\r2s\build\tmp
rem Copyright (c) 2026 hors
rem SPDX-License-Identifier: MIT
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 exit /b 1
cl /nologo /std:c11 /W4 /WX /O2 /D_CRT_SECURE_NO_WARNINGS C:\xxfc_work\xxsymbols\r2s\_mylibs\xxsymbols\tests\query\lane_s\dbghelp_oracle.c /FoF:\ownCloud_build\xxsymbols\agents\r2_s_fix\out\dbghelp_oracle.obj /FeF:\ownCloud_build\xxsymbols\agents\r2_s_fix\out\dbghelp_oracle.exe /link dbghelp.lib
if errorlevel 1 exit /b 1
cl /nologo /std:c11 /W4 /WX /Zi /O2 /Gy C:\xxfc_work\xxsymbols\r2s\_mylibs\xxsymbols\tests\query\lane_s\fixture.c /FoF:\ownCloud_build\xxsymbols\agents\r2_s_fix\out\fixture.obj /FdF:\ownCloud_build\xxsymbols\agents\r2_s_fix\out\fixture_compiler.pdb /FeF:\ownCloud_build\xxsymbols\agents\r2_s_fix\out\fixture.exe /link /DEBUG /OPT:ICF /PDB:F:\ownCloud_build\xxsymbols\agents\r2_s_fix\out\fixture.pdb
