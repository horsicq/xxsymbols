@echo off
rem Copyright (c) 2026 hors; SPDX-License-Identifier: MIT
setlocal
cd /d C:\xxfc_work\xxsymbols\r2d
set TEMP=C:\xxfc_work\xxsymbols\r2d\build-r2-d\tmp
set TMP=%TEMP%
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
if errorlevel 1 exit /b 1
cl /nologo /std:c11 /O2 /W4 /WX /utf-8 /MD /D_CRT_SECURE_NO_WARNINGS /DXXSYMBOLS_STATIC /I_mylibs\xxsymbols\include /I_mylibs\xxfclib\include _mylibs\xxsymbols\tests\query\lane_d\cold_benchmark.c /Fobuild-r2-d\compile\cold_benchmark.obj /Febuild-r2-d\cold_benchmark_%1.exe build-r2-d\xxsymbols.lib build-r2-d\deps\xxdemangle\xxdemangle.lib build-r2-d\deps\xxfclib\xxfclib.lib
if errorlevel 1 exit /b 1
if exist F:\ownCloud_build\xxsymbols\agents\r2_d_fix\out\real-names.txt goto run
build-r2-d\cold_benchmark_%1.exe --extract F:\ownCloud_build\CPDBRipper\tools\corpus.tsv F:\ownCloud_build\xxsymbols\agents\r2_d_fix\out\real-names.txt > F:\ownCloud_build\xxsymbols\agents\r2_d_fix\out\name-extraction.log 2>&1
if errorlevel 1 exit /b 1
:run
build-r2-d\cold_benchmark_%1.exe F:\ownCloud_build\xxsymbols\agents\r2_d_fix\out\real-names.txt > F:\ownCloud_build\xxsymbols\agents\r2_d_fix\out\benchmark-%1.log 2>&1
exit /b %errorlevel%
