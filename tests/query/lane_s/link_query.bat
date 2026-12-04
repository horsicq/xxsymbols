@echo off
set TEMP=C:\xxfc_work\xxsymbols\r2s\build\tmp
set TMP=C:\xxfc_work\xxsymbols\r2s\build\tmp
rem Copyright (c) 2026 hors
rem SPDX-License-Identifier: MIT
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 exit /b 1
cl /nologo /std:c11 /MD /O2 /W4 /WX /utf-8 /DXXSYMBOLS_STATIC /D_CRT_SECURE_NO_WARNINGS /I C:\xxfc_work\xxsymbols\r2s\_mylibs\xxsymbols\include /I C:\xxfc_work\xxsymbols\r2s\_mylibs\xxfclib\include C:\xxfc_work\xxsymbols\r2s\_mylibs\xxsymbols\tests\query\test_lane_s.c /FoF:\ownCloud_build\xxsymbols\agents\r2_s_fix\out\query.obj /FeF:\ownCloud_build\xxsymbols\agents\r2_s_fix\out\query.exe /link C:\xxfc_work\xxsymbols\r2s\build\xxsymbols.lib C:\xxfc_work\xxsymbols\r2s\build\deps\xxdemangle\xxdemangle.lib C:\xxfc_work\xxsymbols\r2s\build\deps\xxfclib\xxfclib.lib ws2_32.lib
if errorlevel 1 exit /b 1
"C:\Program Files\CMake\bin\cmake.exe" -E copy_if_different C:\xxfc_work\xxsymbols\r2s\build\deps\xxfclib\xxfclib.dll F:\ownCloud_build\xxsymbols\agents\r2_s_fix\out\xxfclib.dll
