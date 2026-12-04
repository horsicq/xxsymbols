@echo off
rem Copyright (c) 2026 hors
rem SPDX-License-Identifier: MIT
set TEMP=C:\xxfc_work\xxsymbols\r2s\build\tmp
set TMP=C:\xxfc_work\xxsymbols\r2s\build\tmp
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 exit /b 1
"C:\Program Files\CMake\bin\cmake.exe" --build C:\xxfc_work\xxsymbols\r2s\build -j 4
if errorlevel 1 exit /b 1
cl /nologo /std:c11 /Zs /W4 /WX /utf-8 /DXXSYMBOLS_STATIC /DXXFC_STATIC /D_CRT_SECURE_NO_WARNINGS /I C:\xxfc_work\xxsymbols\r2s\_mylibs\xxsymbols\include /I C:\xxfc_work\xxsymbols\r2s\_mylibs\xxfclib\include C:\xxfc_work\xxsymbols\r2s\_mylibs\xxsymbols\src\query\symtab\*.c C:\xxfc_work\xxsymbols\r2s\_mylibs\xxsymbols\src\query\dwarf\*.c C:\xxfc_work\xxsymbols\r2s\_mylibs\xxsymbols\src\query\pdb\*.c C:\xxfc_work\xxsymbols\r2s\_mylibs\xxsymbols\tests\query\test_lane_s.c
if errorlevel 1 exit /b 1
cl /nologo /std:c11 /Zs /W4 /WX /utf-8 /DXXFC_STATIC /D_CRT_SECURE_NO_WARNINGS /I C:\xxfc_work\xxsymbols\r2s\_mylibs\xxfclib\include C:\xxfc_work\xxsymbols\r2s\_mylibs\xxfclib\src\formats\executable\dwarf\xx_query_ranges.c C:\xxfc_work\xxsymbols\r2s\_mylibs\xxfclib\src\formats\executable\elf\xx_query_elf_symbols.c C:\xxfc_work\xxsymbols\r2s\_mylibs\xxfclib\src\formats\executable\elf\xx_query_debuglink.c C:\xxfc_work\xxsymbols\r2s\_mylibs\xxfclib\src\formats\executable\macho\xx_query_macho_symbols.c C:\xxfc_work\xxsymbols\r2s\_mylibs\xxfclib\src\formats\executable\macho\xx_query_uuid.c
