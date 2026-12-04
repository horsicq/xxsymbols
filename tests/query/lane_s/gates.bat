@echo off
rem Copyright (c) 2026 hors
rem SPDX-License-Identifier: MIT
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 exit /b 1
set TEMP=C:\xxfc_work\xxsymbols\r2s\build\tmp
set TMP=C:\xxfc_work\xxsymbols\r2s\build\tmp
set PYTHONDONTWRITEBYTECODE=1
"C:\Program Files\CMake\bin\ctest.exe" --test-dir C:\xxfc_work\xxsymbols\r2s\build --output-on-failure --parallel 1 -E "^(xxsymbols_query_dispatch|pdbripperc_pd_store)$"
