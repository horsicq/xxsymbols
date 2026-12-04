@echo off
rem Copyright (c) 2026 hors; SPDX-License-Identifier: MIT
setlocal
cd /d C:\xxfc_work\xxsymbols\r2d
set TEMP=C:\xxfc_work\xxsymbols\r2d\build-r2-d\tmp
set TMP=%TEMP%
if not exist "%TEMP%" mkdir "%TEMP%"
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
if errorlevel 1 exit /b 1
cmake -S C:/xxfc_work/xxsymbols/r2d/_mylibs/xxsymbols -B C:/xxfc_work/xxsymbols/r2d/build-r2-d -G Ninja -DCMAKE_MAKE_PROGRAM=C:/Qt/Tools/Ninja/ninja.exe -DCMAKE_BUILD_TYPE=Release -DXXSYMBOLS_BUILD_BOTH=ON -DXXSYMBOLS_BUILD_FRONTENDS=ON -DXXSYMBOLS_WITH_NET=OFF -DCPDBRIPPER_WITH_NET=OFF -DCPDBRIPPER_BUILD_GUI=ON -DCDWARFRIPPER_BUILD_GUI=ON -DCPDBRIPPER_TEST_PDB_DIR=F:/ownCloud/prepare/qt5/pdbripper_source/pdb > F:\ownCloud_build\xxsymbols\agents\r2_d_fix\out\configure.log 2>&1
if errorlevel 1 exit /b 1
cmake --build C:/xxfc_work/xxsymbols/r2d/build-r2-d --parallel 8 > F:\ownCloud_build\xxsymbols\agents\r2_d_fix\out\build.log 2>&1
exit /b %errorlevel%
