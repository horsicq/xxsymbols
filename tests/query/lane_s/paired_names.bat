@echo off
set TEMP=C:\xxfc_work\xxsymbols\r2s\build\tmp
set TMP=C:\xxfc_work\xxsymbols\r2s\build\tmp
rem Copyright (c) 2026 hors
rem SPDX-License-Identifier: MIT
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 exit /b 1
cl /nologo /std:c11 /W4 /WX /O2 /D_CRT_SECURE_NO_WARNINGS C:\xxfc_work\xxsymbols\r2s\_mylibs\xxsymbols\tests\query\lane_s\dbghelp_oracle.c /FoF:\ownCloud_build\xxsymbols\agents\r2_s_fix\out\dbghelp_paired.obj /FeF:\ownCloud_build\xxsymbols\agents\r2_s_fix\out\dbghelp_paired.exe /link dbghelp.lib
