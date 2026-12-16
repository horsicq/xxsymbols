# Minimal xxsymbols consumer: the .pyc provider only, over a reduced xxfclib.
# Proves that a PYTHON-only xxsymbols links without xxfclib's PDB, DWARF, ELF,
# Mach-O and PE readers and without its content detector (docs/BUILD.md
# "Minimal Python-only build"). Built by the xxsymbols_minimal_pyc_consumer
# test (XXSYMBOLS_TEST_MINIMAL_CONSUMER=ON) or by hand:
#   cmake -S tests/minimal-pyc-consumer -B <dir> -DMINIMAL_XXFC_PROFILE=bytecode|core
cmake_minimum_required(VERSION 3.21)
project(xxsymbols_minimal_pyc_consumer LANGUAGES C)
enable_testing()
get_filename_component(_xxsymbols "${CMAKE_CURRENT_LIST_DIR}/../.." ABSOLUTE)
set(MINIMAL_XXSYMBOLS_SOURCE_DIR "${_xxsymbols}" CACHE PATH "xxsymbols checkout")
set(MINIMAL_XXFCLIB_SOURCE_DIR "${_xxsymbols}/../xxfclib" CACHE PATH "xxfclib checkout")
set(MINIMAL_XXBYTE_SOURCE_DIR "${_xxsymbols}/../xxbyte" CACHE PATH "xxbyte checkout")
# bytecode: CXPythonDecompiler's focused profile (APK/DEX, managed PE/CLI and
# ELF base readers, none of them used here); core: the native_emul profile
# with no readers at all (XXFC_EMUL_READERS none).
set(MINIMAL_XXFC_PROFILE "bytecode" CACHE STRING "xxfclib profile: bytecode or core")
set_property(CACHE MINIMAL_XXFC_PROFILE PROPERTY STRINGS bytecode core)

# xxfclib sources outside both profiles that xxsymbols' core needs (found by
# linking; docs/BUILD.md lists why): its arena and growable arrays (ctype model,
# native record store, .pyc provider) and threads (adapter and demangler locks).
set(MINIMAL_XXFC_EXTRA_SOURCES
    src/memory/xx_arena.c
    src/memory/xx_mem_array.c
    src/threads/xx_threads.c)
if(WIN32)
    list(APPEND MINIMAL_XXFC_EXTRA_SOURCES src/threads/platforms/xx_threads_windows.c)
else()
    list(APPEND MINIMAL_XXFC_EXTRA_SOURCES src/threads/platforms/xx_threads_posix.c)
endif()
set(XXFC_EMUL_WIDGET_SOURCES ${MINIMAL_XXFC_EXTRA_SOURCES})
set(XXFC_STATIC_NO_CRT OFF CACHE BOOL "Use hosted C runtime" FORCE)
set(XXFC_BUILD_TESTS OFF CACHE BOOL "Build xxfclib tests" FORCE)
set(XXFC_BUILD_SAMPLES OFF CACHE BOOL "Build xxfclib samples" FORCE)
if(MINIMAL_XXFC_PROFILE STREQUAL "bytecode")
    set(XXFC_BUILD_PROFILE bytecode CACHE STRING "xxfclib profile" FORCE)
elseif(MINIMAL_XXFC_PROFILE STREQUAL "core")
    set(XXFC_BUILD_PROFILE native_emul CACHE STRING "xxfclib profile" FORCE)
    set(XXFC_EMUL_READERS none)
else()
    message(FATAL_ERROR "MINIMAL_XXFC_PROFILE must be bytecode or core")
endif()
set(BUILD_SHARED_LIBS OFF)
add_subdirectory("${MINIMAL_XXFCLIB_SOURCE_DIR}" deps/xxfclib EXCLUDE_FROM_ALL)

function(minimal_add_xxsymbols)
    set(XXSYMBOLS_BUILD_BOTH OFF)
    set(XXSYMBOLS_BUILD_TESTS OFF)
    set(XXSYMBOLS_INSTALL OFF)
    set(XXSYMBOLS_BUILD_FRONTENDS OFF)
    set(XXSYMBOLS_OOM_TESTS OFF)
    foreach(_backend PDB DWARF SYMTAB PORTABLE_PDB UNWIND NET)
        set(XXSYMBOLS_WITH_${_backend} OFF)
    endforeach()
    set(XXSYMBOLS_WITH_PYTHON ON)
    set(XXSYMBOLS_XXFCLIB_TARGET xxfclib::xxfclib)
    set(XXSYMBOLS_XXFCLIB_SOURCE_DIR "${MINIMAL_XXFCLIB_SOURCE_DIR}")
    set(XXSYMBOLS_XXBYTE_SOURCE_DIR "${MINIMAL_XXBYTE_SOURCE_DIR}")
    add_subdirectory("${MINIMAL_XXSYMBOLS_SOURCE_DIR}" deps/xxsymbols EXCLUDE_FROM_ALL)
endfunction()
minimal_add_xxsymbols()

add_executable(minimal_pyc_consumer minimal_pyc_consumer.c)
target_link_libraries(minimal_pyc_consumer PRIVATE xxsymbols::xxsymbols)
set_target_properties(minimal_pyc_consumer PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON C_EXTENSIONS OFF)
if(MSVC)
    target_compile_options(minimal_pyc_consumer PRIVATE /W4 /WX /utf-8)
    target_compile_definitions(minimal_pyc_consumer PRIVATE _CRT_SECURE_NO_WARNINGS)
    # The link map lists every object linked; check_link_map.cmake rejects reader objects.
    target_link_options(minimal_pyc_consumer PRIVATE "/MAP:$<TARGET_FILE_DIR:minimal_pyc_consumer>/minimal_pyc_consumer.map")
    add_test(NAME minimal_pyc_link_map COMMAND ${CMAKE_COMMAND}
        -DMAP=$<TARGET_FILE_DIR:minimal_pyc_consumer>/minimal_pyc_consumer.map
        -P "${CMAKE_CURRENT_LIST_DIR}/check_link_map.cmake")
    # The same program with every object of the xxsymbols archive forced in (/WHOLEARCHIVE): the whole
    # PYTHON-only library, not only what this program calls, links against the reduced xxfclib (/OPT:NOREF keeps
    # every object in the map).
    add_executable(minimal_pyc_whole minimal_pyc_consumer.c)
    target_link_libraries(minimal_pyc_whole PRIVATE xxsymbols::xxsymbols)
    set_target_properties(minimal_pyc_whole PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON C_EXTENSIONS OFF)
    target_compile_options(minimal_pyc_whole PRIVATE /W4 /WX /utf-8)
    target_compile_definitions(minimal_pyc_whole PRIVATE _CRT_SECURE_NO_WARNINGS)
    target_link_options(minimal_pyc_whole PRIVATE /OPT:NOREF "/WHOLEARCHIVE:$<TARGET_LINKER_FILE_NAME:xxsymbols::xxsymbols>"
        "/MAP:$<TARGET_FILE_DIR:minimal_pyc_whole>/minimal_pyc_whole.map")
    add_test(NAME minimal_pyc_whole_link_map COMMAND ${CMAKE_COMMAND}
        -DMAP=$<TARGET_FILE_DIR:minimal_pyc_whole>/minimal_pyc_whole.map
        -P "${CMAKE_CURRENT_LIST_DIR}/check_link_map.cmake")
    add_test(NAME minimal_pyc_whole_313 COMMAND minimal_pyc_whole "${MINIMAL_XXSYMBOLS_SOURCE_DIR}/tests/query/pyc/fixture.cpython-313.pyc" 22)
else()
    target_compile_options(minimal_pyc_consumer PRIVATE -Wall -Wextra -Wpedantic)
endif()
set(_pyc_dir "${MINIMAL_XXSYMBOLS_SOURCE_DIR}/tests/query/pyc")
# fixture.py: "def outer(value):" is line 22; before 3.11 the line table starts at its first statement.
foreach(_release 310 311 312 313)
    set(_line 22)
    if(_release STREQUAL "310")
        set(_line 23)
    endif()
    add_test(NAME minimal_pyc_${_release} COMMAND minimal_pyc_consumer "${_pyc_dir}/fixture.cpython-${_release}.pyc" ${_line})
endforeach()
# A native image: with no native provider compiled the module does not open (and nothing crashes).
add_test(NAME minimal_pyc_native_absent COMMAND minimal_pyc_consumer --absent $<TARGET_FILE:minimal_pyc_consumer>)
