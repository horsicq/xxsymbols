@echo off
set TEMP=C:\xxfc_work\xxsymbols\r2s\build\tmp
set TMP=C:\xxfc_work\xxsymbols\r2s\build\tmp
rem Copyright (c) 2026 hors
rem SPDX-License-Identifier: MIT
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 exit /b 1
"C:\Program Files\CMake\bin\cmake.exe" -S C:/xxfc_work/xxsymbols/r2s/_mylibs/xxsymbols -B C:/xxfc_work/xxsymbols/r2s/build -G Ninja -DCMAKE_MAKE_PROGRAM=C:/Qt/Tools/Ninja/ninja.exe -DCMAKE_BUILD_TYPE=Release -DXXSYMBOLS_BUILD_BOTH=ON -DXXSYMBOLS_BUILD_FRONTENDS=ON -DXXSYMBOLS_BUILD_TESTS=ON -DCPDBRIPPER_BUILD_GUI=ON -DCDWARFRIPPER_BUILD_GUI=ON -DXXSYMBOLS_WITH_NET=OFF -DCPDBRIPPER_WITH_NET=OFF -DCPDBRIPPER_ONLINE_TESTS=OFF -DCPDBRIPPER_TEST_PDB_DIR=F:/ownCloud/prepare/qt5/pdbripper_source/pdb
if errorlevel 1 exit /b 1
"C:\Program Files\CMake\bin\cmake.exe" --build C:/xxfc_work/xxsymbols/r2s/build -j 8
