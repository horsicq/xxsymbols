@echo off
rem Copyright (c) 2026 hors; SPDX-License-Identifier: MIT
setlocal
cd /d C:\xxfc_work\xxsymbols\r2d
set TEMP=C:\xxfc_work\xxsymbols\r2d\build-r2-d\tmp
set TMP=%TEMP%
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
if errorlevel 1 exit /b 1
if not exist build-r2-d\compile mkdir build-r2-d\compile
set FLAGS=/nologo /std:c11 /W4 /WX /utf-8 /MD /D_CRT_SECURE_NO_WARNINGS /DXXSYMBOLS_STATIC /DXXDEMANGLE_STATIC /I_mylibs\xxsymbols\include /I_mylibs\xxfclib\include /I_mylibs\xxdemangle\include
cl %FLAGS% /c _mylibs\xxsymbols\src\adapters\xxsym_adapters.c /Fobuild-r2-d\compile\adapters.obj
if errorlevel 1 exit /b 1
cl %FLAGS% /c _mylibs\xxsymbols\src\adapters\xxsym_demangle.c /Fobuild-r2-d\compile\demangle.obj
if errorlevel 1 exit /b 1
cl %FLAGS% /c _mylibs\xxsymbols\src\adapters\xxsym_analysis.c /Fobuild-r2-d\compile\analysis.obj
if errorlevel 1 exit /b 1
cl %FLAGS% /c _mylibs\xxsymbols\tests\query\test_lane_d.c /Fobuild-r2-d\compile\lane_d.obj
if errorlevel 1 exit /b 1
cl %FLAGS% /I_mylibs\xxdecompiler\include /I_mylibs\xxanalyze\include /I_mylibs\xxemul\include /c _mylibs\xxsymbols\tests\query\lane_d\source_sample_test.c /Fobuild-r2-d\compile\source_sample.obj
exit /b %errorlevel%
