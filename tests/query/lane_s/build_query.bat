@echo off
set TEMP=C:\xxfc_work\xxsymbols\r2s\build\tmp
set TMP=C:\xxfc_work\xxsymbols\r2s\build\tmp
rem Copyright (c) 2026 hors
rem SPDX-License-Identifier: MIT
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 exit /b 1
"C:\Program Files\CMake\bin\cmake.exe" --build C:/xxfc_work/xxsymbols/r2s/build --target xxsymbols -j 8
if errorlevel 1 exit /b 1
call C:\xxfc_work\xxsymbols\r2s\_mylibs\xxsymbols\tests\query\lane_s\link_query.bat
