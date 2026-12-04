@echo off
rem Copyright (c) 2026 hors; SPDX-License-Identifier: MIT
setlocal
cd /d C:\xxfc_work\xxsymbols\r2d
set TEMP=C:\xxfc_work\xxsymbols\r2d\build-r2-d\tmp
set TMP=%TEMP%
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
if errorlevel 1 exit /b 1
if "%1"=="oracles" goto oracles
cmake --build C:/xxfc_work/xxsymbols/r2d/build-r2-d --parallel 8 > F:\ownCloud_build\xxsymbols\agents\r2_d_fix\out\build-final.log 2>&1
if errorlevel 1 exit /b 1
build-r2-d\xxsymbols_query_lane_d.exe > F:\ownCloud_build\xxsymbols\agents\r2_d_fix\out\lane-tests.log 2>&1
if errorlevel 1 exit /b 1
cl /nologo /std:c11 /W4 /WX /utf-8 /MD /D_CRT_SECURE_NO_WARNINGS /DXXSYMBOLS_STATIC /I_mylibs\xxsymbols\include /I_mylibs\xxfclib\include /I_mylibs\xxdecompiler\include /I_mylibs\xxanalyze\include /I_mylibs\xxemul\include _mylibs\xxsymbols\tests\query\lane_d\source_sample_test.c /Fobuild-r2-d\compile\source_sample.obj /Febuild-r2-d\source_sample.exe build-r2-d\xxsymbols.lib build-r2-d\deps\xxdemangle\xxdemangle.lib build-r2-d\deps\xxfclib\xxfclib.lib > F:\ownCloud_build\xxsymbols\agents\r2_d_fix\out\consumer-source-build.log 2>&1
if errorlevel 1 exit /b 1
build-r2-d\source_sample.exe > F:\ownCloud_build\xxsymbols\agents\r2_d_fix\out\consumer-source.log 2>&1
if errorlevel 1 exit /b 1
cl /nologo /std:c11 /W4 /WX /utf-8 /MD /I_mylibs\xxsymbols\include /I_mylibs\xxfclib\include _mylibs\xxsymbols\tests\query\lane_d\dll_probe.c /Fobuild-r2-d\compile\dll_probe.obj /Febuild-r2-d\dll_probe.exe build-r2-d\xxsymbols_shared.lib > F:\ownCloud_build\xxsymbols\agents\r2_d_fix\out\dll-build.log 2>&1
if errorlevel 1 exit /b 1
build-r2-d\dll_probe.exe > F:\ownCloud_build\xxsymbols\agents\r2_d_fix\out\dll-probe.log 2>&1
if errorlevel 1 exit /b 1
:oracles
python -I _mylibs\xxsymbols\tests\query\lane_d\oracles.py build-r2-d\xxsymbols_query_lane_d.exe F:\ownCloud_build\xxsymbols\agents\r2_d_fix\out\oracles.json > F:\ownCloud_build\xxsymbols\agents\r2_d_fix\out\oracles.log 2>&1
if errorlevel 1 exit /b 1
cmake -S _mylibs/xxdemangle -B build-demangle -G Ninja -DCMAKE_MAKE_PROGRAM=C:/Qt/Tools/Ninja/ninja.exe -DCMAKE_BUILD_TYPE=Release -DCMAKE_EXE_LINKER_FLAGS=/STACK:8388608 -DXXDEMANGLE_BUILD_TESTS=ON -DXXDEMANGLE_BUILD_PRIVATE_TESTS=OFF -DXXDEMANGLE_BUILD_CLI=ON > F:\ownCloud_build\xxsymbols\agents\r2_d_fix\out\demangle-configure.log 2>&1
if errorlevel 1 exit /b 1
cmake --build build-demangle --parallel 4 > F:\ownCloud_build\xxsymbols\agents\r2_d_fix\out\demangle-build.log 2>&1
if errorlevel 1 exit /b 1
ctest --test-dir build-demangle --output-on-failure --parallel 2 > F:\ownCloud_build\xxsymbols\agents\r2_d_fix\out\demangle-ctest.log 2>&1
if errorlevel 1 exit /b 1
ctest --test-dir build-r2-d --output-on-failure --parallel 2 -E "^pdbripperc_pd_store$" > F:\ownCloud_build\xxsymbols\agents\r2_d_fix\out\ctest.log 2>&1
if errorlevel 1 exit /b 1
python -I F:\ownCloud_build\CDWARFRipper\gates\cpdbr_baseline.py C:\xxfc_work\xxsymbols\r2d\build-r2-d\bin\pdbripperc.exe F:\ownCloud_build\CPDBRipper\tools\corpus.tsv F:\ownCloud_build\xxsymbols\agents\r2_d_fix\out\after.tsv 6 > F:\ownCloud_build\xxsymbols\agents\r2_d_fix\out\baseline.log 2>&1
if errorlevel 1 exit /b 1
python -I _mylibs\xxsymbols\tests\query\lane_d\baseline_compare.py F:\ownCloud_build\CDWARFRipper\gates\cpdbr_baseline_before.tsv F:\ownCloud_build\xxsymbols\agents\r2_d_fix\out\after.tsv > F:\ownCloud_build\xxsymbols\agents\r2_d_fix\out\baseline-compare.txt 2>&1
exit /b %errorlevel%
