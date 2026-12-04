@echo off
set TEMP=C:\xxfc_work\xxsymbols\r2s\build\tmp
set TMP=C:\xxfc_work\xxsymbols\r2s\build\tmp
rem Copyright (c) 2026 hors
rem SPDX-License-Identifier: MIT
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 exit /b 1
python -B C:\xxfc_work\xxsymbols\r2s\_mylibs\xxsymbols\tests\query\lane_s\isolate_declarations.py
