@echo off
rem Copyright (c) 2026 hors
rem SPDX-License-Identifier: MIT
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 exit /b 1
set TEMP=C:\xxfc_work\xxsymbols\r2s\build\tmp
set TMP=C:\xxfc_work\xxsymbols\r2s\build\tmp
set PYTHONDONTWRITEBYTECODE=1
"C:\Program Files\CMake\bin\cmake.exe" -S C:/xxfc_work/xxsymbols/r2s/_mylibs/xxsymbols -B C:/xxfc_work/xxsymbols/r2s/build -DCPDBRIPPER_WITH_NET=OFF -DXXSYMBOLS_WITH_NET=OFF -DCPDBRIPPER_ONLINE_TESTS=OFF
if errorlevel 1 exit /b 1
"C:\Program Files\CMake\bin\cmake.exe" --build C:/xxfc_work/xxsymbols/r2s/build -j 8
if errorlevel 1 exit /b 1
call C:\xxfc_work\xxsymbols\r2s\_mylibs\xxsymbols\tests\query\lane_s\check_compile.bat
if errorlevel 1 exit /b 1
if not exist F:\ownCloud_build\xxsymbols\agents\r2_s_fix\out\final-bin-v3 mkdir F:\ownCloud_build\xxsymbols\agents\r2_s_fix\out\final-bin-v3
copy /y C:\xxfc_work\xxsymbols\r2s\build\xxsymbols_query_lane_s.exe F:\ownCloud_build\xxsymbols\agents\r2_s_fix\out\final-bin-v3\query.exe >nul
copy /y C:\xxfc_work\xxsymbols\r2s\build\deps\xxfclib\xxfclib.dll F:\ownCloud_build\xxsymbols\agents\r2_s_fix\out\final-bin-v3\xxfclib.dll >nul
F:\ownCloud_build\xxsymbols\agents\r2_s_fix\out\final-bin-v3\query.exe
