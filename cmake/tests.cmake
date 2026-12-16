set(_test_library xxsymbols)
# External test tools are cached FILEPATH/PATH variables found by find_program/find_path; the HINTS keep the
# developer folders. A variable set to NOTFOUND hides its tool (no search); every test that needs a missing tool is
# skipped with a STATUS message, and the full list is printed at the end of this file.
set(XXSYMBOLS_TEST_LLVM_HINTS "F:/dev/llvm/22.1.8/bin" CACHE STRING "Folders searched first for LLVM test tools")
set(XXSYMBOLS_TEST_ZIG_GLOBS "F:/dev/zig/*/*;C:/dev/zig/*/*" CACHE STRING "Globs of folders searched for zig")
set_property(GLOBAL PROPERTY XXSYMBOLS_SKIPPED_TESTS "")
function(xxsymbols_find_test_tool _var)
    if("${${_var}}" STREQUAL "NOTFOUND")
        return()
    endif()
    find_program(${_var} ${ARGN})
    if(${_var} AND NOT EXISTS "${${_var}}")
        message(STATUS "xxsymbols: ${_var}=${${_var}} does not exist; treated as missing")
        set(${_var} "NOTFOUND" PARENT_SCOPE)
    endif()
endfunction()
function(xxsymbols_skip_tests _reason)
    message(STATUS "xxsymbols: ${_reason}; skipped tests: ${ARGN}")
    set_property(GLOBAL APPEND PROPERTY XXSYMBOLS_SKIPPED_TESTS ${ARGN})
endfunction()
xxsymbols_find_test_tool(XXSYMBOLS_TEST_CLANG NAMES clang.exe clang HINTS ${XXSYMBOLS_TEST_LLVM_HINTS})
xxsymbols_find_test_tool(XXSYMBOLS_TEST_LLD NAMES ld.lld.exe ld.lld HINTS ${XXSYMBOLS_TEST_LLVM_HINTS})
xxsymbols_find_test_tool(XXSYMBOLS_TEST_LLVM_DWP NAMES llvm-dwp.exe llvm-dwp HINTS ${XXSYMBOLS_TEST_LLVM_HINTS})
xxsymbols_find_test_tool(XXSYMBOLS_TEST_LLVM_PDBUTIL NAMES llvm-pdbutil.exe llvm-pdbutil HINTS ${XXSYMBOLS_TEST_LLVM_HINTS})
if(NOT XXSYMBOLS_TEST_CLANG)
    message(STATUS "xxsymbols: XXSYMBOLS_TEST_CLANG not found; xxsymbols_session, xxsymbols_contract, "
        "xxsymbols_shared_session and xxsymbols_integration_real_elf run without their clang DWARF fixtures")
endif()
if(XXSYMBOLS_TEST_CLANG)
    set(_session_fixture "${CMAKE_CURRENT_BINARY_DIR}/session_fixture.o")
    add_custom_command(OUTPUT "${_session_fixture}"
        COMMAND "${XXSYMBOLS_TEST_CLANG}" -target x86_64-linux-gnu -g -gdwarf-4 -fstandalone-debug -c
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/session_fixture.c" -o "${_session_fixture}"
        DEPENDS tests/session_fixture.c VERBATIM)
    add_custom_target(xxsymbols_session_fixture DEPENDS "${_session_fixture}")
    set(_cpp_fixture "${CMAKE_CURRENT_BINARY_DIR}/session_fixture_cpp.o")
    add_custom_command(OUTPUT "${_cpp_fixture}"
        COMMAND "${XXSYMBOLS_TEST_CLANG}" -target x86_64-linux-gnu -g -gdwarf-4 -fstandalone-debug -c
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/session_fixture.cpp" -o "${_cpp_fixture}"
        DEPENDS tests/session_fixture.cpp VERBATIM)
    add_custom_target(xxsymbols_cpp_fixture DEPENDS "${_cpp_fixture}")
endif()
get_target_property(_library_type xxsymbols TYPE)
if(_library_type STREQUAL "SHARED_LIBRARY")
    if(TARGET xxsymbols_static)
        set(_test_library xxsymbols_static)
    else()
        add_library(xxsymbols_test_static STATIC)
        xxsymbols_configure(xxsymbols_test_static)
        set(_test_library xxsymbols_test_static)
    endif()
endif()
# Tests of a backend that is not compiled are not registered (docs/BUILD.md "Backends").
set(_core_tests ctype_walk)
if(XXSYMBOLS_WITH_PDB OR XXSYMBOLS_WITH_DWARF)
    list(APPEND _core_tests ctype)
endif()
if(XXSYMBOLS_WITH_PDB)
    list(APPEND _core_tests pdb_core)
endif()
if(XXSYMBOLS_WITH_DWARF)
    list(APPEND _core_tests target)
endif()
if(XXSYMBOLS_WITH_PDB AND XXSYMBOLS_WITH_DWARF)
    list(APPEND _core_tests session contract)
endif()
foreach(_test ${_core_tests})
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_${_test}.c")
        add_executable(xxsymbols_test_${_test} tests/test_${_test}.c)
        target_link_libraries(xxsymbols_test_${_test} PRIVATE ${_test_library})
        target_include_directories(xxsymbols_test_${_test} PRIVATE src/pdb)
        target_compile_definitions(xxsymbols_test_${_test} PRIVATE XXSYM_TEST_DATA="${CMAKE_CURRENT_SOURCE_DIR}/../../CPDBRipper/tests/data")
        if((_test STREQUAL "session" OR _test STREQUAL "contract") AND TARGET xxsymbols_session_fixture)
            add_dependencies(xxsymbols_test_${_test} xxsymbols_session_fixture)
            target_compile_definitions(xxsymbols_test_${_test} PRIVATE XXSYM_TEST_DWARF="${_session_fixture}")
            if(_test STREQUAL "contract")
                add_dependencies(xxsymbols_test_${_test} xxsymbols_cpp_fixture)
                target_compile_definitions(xxsymbols_test_${_test} PRIVATE XXSYM_TEST_CPP="${_cpp_fixture}")
            endif()
        endif()
        xxsymbols_warnings(xxsymbols_test_${_test})
        if(_test STREQUAL "pdb_core")
            add_test(NAME xxsymbols_${_test} COMMAND xxsymbols_test_${_test} "${CMAKE_CURRENT_SOURCE_DIR}/../../CPDBRipper/tests/data")
        else()
            add_test(NAME xxsymbols_${_test} COMMAND xxsymbols_test_${_test})
        endif()
        if(WIN32)
            add_custom_command(TARGET xxsymbols_test_${_test} POST_BUILD
                COMMAND ${CMAKE_COMMAND} -E copy_if_different $<TARGET_RUNTIME_DLLS:xxsymbols_test_${_test}> $<TARGET_FILE_DIR:xxsymbols_test_${_test}> COMMAND_EXPAND_LISTS)
        endif()
    endif()
endforeach()

# API extensions: inspect real compiler frames while fixture DLLs are running.
if(MSVC AND CMAKE_SIZEOF_VOID_P EQUAL 8 AND XXSYMBOLS_WITH_PDB AND XXSYMBOLS_WITH_DWARF)
    foreach(_fixture a b)
        add_library(xxsymbols_extension_fixture_${_fixture} SHARED tests/query/extension_fixture.c)
        target_compile_options(xxsymbols_extension_fixture_${_fixture} PRIVATE /Zi /GS-)
        target_link_options(xxsymbols_extension_fixture_${_fixture} PRIVATE /DEBUG /INCREMENTAL:NO /BASE:0x180000000)
        xxsymbols_warnings(xxsymbols_extension_fixture_${_fixture})
    endforeach()
    xxsymbols_find_test_tool(XXSYMBOLS_TEST_MINGW_GCC NAMES gcc.exe HINTS "C:/Qt/Tools/mingw1310_64/bin" NO_DEFAULT_PATH)
    if(NOT XXSYMBOLS_TEST_MINGW_GCC)
        set(_mingw_skipped xxsymbols_extension_review_pe-extent xxsymbols_inline_frames_dw4 xxsymbols_inline_frames_dw5
            xxsymbols_inline_binutils_dw4 xxsymbols_inline_binutils_dw5 xxsymbols_inline_frames_split
            xxsymbols_inline_instances_dw4 xxsymbols_inline_instances_dw5 xxsymbols_inline_instances_split
            xxsymbols_inline_instances_symtab xxsymbols_extensions_static xxsymbols_input_sharing xxsymbols_input_review)
        if(TARGET xxsymbols_shared)
            list(APPEND _mingw_skipped xxsymbols_extensions_shared)
        endif()
        xxsymbols_skip_tests("XXSYMBOLS_TEST_MINGW_GCC (MinGW gcc) not found" ${_mingw_skipped})
    endif()
    if(XXSYMBOLS_TEST_MINGW_GCC)
        set(_extension_mingw "${CMAKE_CURRENT_BINARY_DIR}/extension-mingw.dll")
        add_custom_command(OUTPUT "${_extension_mingw}"
            COMMAND "${XXSYMBOLS_TEST_MINGW_GCC}" -shared -g -gdwarf-4 -O0 -fno-omit-frame-pointer
                -Wl,--image-base,0x180000000 "${CMAKE_CURRENT_SOURCE_DIR}/tests/query/extension_fixture.c" -o "${_extension_mingw}"
            DEPENDS tests/query/extension_fixture.c VERBATIM)
        add_custom_target(xxsymbols_extension_mingw DEPENDS "${_extension_mingw}")
        if(XXSYMBOLS_WITH_UNWIND) # the live frames are unwound
            foreach(_extension_variant static shared)
                if(_extension_variant STREQUAL "static")
                    set(_extension_library ${_test_library})
                elseif(TARGET xxsymbols_shared)
                    set(_extension_library xxsymbols_shared)
                else()
                    continue()
                endif()
                add_executable(xxsymbols_extensions_${_extension_variant} tests/query/test_extensions.c)
                target_link_libraries(xxsymbols_extensions_${_extension_variant} PRIVATE ${_extension_library})
                xxsymbols_warnings(xxsymbols_extensions_${_extension_variant})
                add_dependencies(xxsymbols_extensions_${_extension_variant} xxsymbols_extension_fixture_a
                    xxsymbols_extension_fixture_b xxsymbols_extension_mingw)
                add_test(NAME xxsymbols_extensions_${_extension_variant} COMMAND xxsymbols_extensions_${_extension_variant}
                    $<TARGET_FILE:xxsymbols_extension_fixture_a> $<TARGET_FILE:xxsymbols_extension_fixture_b> "${_extension_mingw}")
                add_custom_command(TARGET xxsymbols_extensions_${_extension_variant} POST_BUILD
                    COMMAND ${CMAKE_COMMAND} -E copy_if_different $<TARGET_RUNTIME_DLLS:xxsymbols_extensions_${_extension_variant}>
                        $<TARGET_FILE_DIR:xxsymbols_extensions_${_extension_variant}> COMMAND_EXPAND_LISTS)
            endforeach()
        endif()
    endif()
    add_executable(xxsymbols_extension_contract tests/query/test_extension_contract.c)
    target_link_libraries(xxsymbols_extension_contract PRIVATE ${_test_library})
    xxsymbols_warnings(xxsymbols_extension_contract)
    add_test(NAME xxsymbols_extension_contract COMMAND xxsymbols_extension_contract)
    add_executable(xxsymbols_extension_review tests/query/test_extension_review.c)
    target_link_libraries(xxsymbols_extension_review PRIVATE ${_test_library})
    xxsymbols_warnings(xxsymbols_extension_review)
    add_dependencies(xxsymbols_extension_review xxsymbols_extension_fixture_a)
    foreach(_case base-symbols base-lines base-reverse base-address base-name base-line base-next base-alias
            extent-override capability-symbols capability-lines capability-empty-symbols capability-empty-lines
            inline-absent inline-empty inline-bad inline-limit cfa-endian cfa-missing cfa-unimplemented budget)
        add_test(NAME xxsymbols_extension_review_${_case} COMMAND xxsymbols_extension_review ${_case})
    endforeach()
    foreach(_case pdb-direct pdb-legacy pdb-mixed pdb-type)
        add_test(NAME xxsymbols_extension_review_${_case} COMMAND xxsymbols_extension_review ${_case}
            $<TARGET_FILE:xxsymbols_extension_fixture_a>)
    endforeach()
    if(XXSYMBOLS_TEST_MINGW_GCC)
        add_dependencies(xxsymbols_extension_review xxsymbols_extension_mingw)
        add_test(NAME xxsymbols_extension_review_pe-extent COMMAND xxsymbols_extension_review pe-extent "${_extension_mingw}")
    endif()
    add_custom_command(TARGET xxsymbols_extension_review POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different $<TARGET_RUNTIME_DLLS:xxsymbols_extension_review>
            $<TARGET_FILE_DIR:xxsymbols_extension_review> COMMAND_EXPAND_LISTS)
    add_custom_command(TARGET xxsymbols_extension_contract POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different $<TARGET_RUNTIME_DLLS:xxsymbols_extension_contract>
            $<TARGET_FILE_DIR:xxsymbols_extension_contract> COMMAND_EXPAND_LISTS)
endif()
if(TARGET xxsymbols_shared AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_session.c" AND XXSYMBOLS_WITH_PDB AND XXSYMBOLS_WITH_DWARF)
    add_executable(xxsymbols_test_shared tests/test_session.c)
    target_link_libraries(xxsymbols_test_shared PRIVATE xxsymbols_shared)
    target_compile_definitions(xxsymbols_test_shared PRIVATE XXSYM_TEST_DATA="${CMAKE_CURRENT_SOURCE_DIR}/../../CPDBRipper/tests/data")
    if(TARGET xxsymbols_session_fixture)
        add_dependencies(xxsymbols_test_shared xxsymbols_session_fixture)
        target_compile_definitions(xxsymbols_test_shared PRIVATE XXSYM_TEST_DWARF="${_session_fixture}")
    endif()
    xxsymbols_warnings(xxsymbols_test_shared)
    if(WIN32)
        add_custom_command(TARGET xxsymbols_test_shared POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different $<TARGET_RUNTIME_DLLS:xxsymbols_test_shared> $<TARGET_FILE_DIR:xxsymbols_test_shared> COMMAND_EXPAND_LISTS)
    endif()
    add_test(NAME xxsymbols_shared_session COMMAND xxsymbols_test_shared)
endif()
add_executable(xxsymbols_test_ctype_oom tests/test_ctype_oom.c src/ctype/xxsym_ctype.c src/ctype/xxsym_ctype_header.c
    "${XXSYMBOLS_XXFCLIB_SOURCE_DIR}/src/memory/xx_arena.c" "${XXSYMBOLS_XXFCLIB_SOURCE_DIR}/src/memory/xx_mem_array.c"
    "${XXSYMBOLS_XXFCLIB_SOURCE_DIR}/src/buf/xx_buf.c" "${XXSYMBOLS_XXFCLIB_SOURCE_DIR}/src/buf/xx_buf_text.c")
target_include_directories(xxsymbols_test_ctype_oom PRIVATE include "${XXSYMBOLS_XXFCLIB_SOURCE_DIR}/include")
target_compile_definitions(xxsymbols_test_ctype_oom PRIVATE XXSYMBOLS_STATIC XXFC_STATIC)
xxsymbols_warnings(xxsymbols_test_ctype_oom)
add_test(NAME xxsymbols_ctype_oom COMMAND xxsymbols_test_ctype_oom)

# Compile the optional backend's offline branch too, against the same reader DLL.
function(xxsymbols_add_offline_test)
    set(XXSYMBOLS_WITH_NET OFF)
    add_library(xxsymbols_test_offline_library STATIC)
    xxsymbols_configure(xxsymbols_test_offline_library)
    add_executable(xxsymbols_test_pe_offline tests/test_pe_offline.c)
    target_link_libraries(xxsymbols_test_pe_offline PRIVATE xxsymbols_test_offline_library)
    xxsymbols_warnings(xxsymbols_test_pe_offline)
    if(WIN32)
        add_custom_command(TARGET xxsymbols_test_pe_offline POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different $<TARGET_RUNTIME_DLLS:xxsymbols_test_pe_offline> $<TARGET_FILE_DIR:xxsymbols_test_pe_offline> COMMAND_EXPAND_LISTS)
    endif()
    add_test(NAME xxsymbols_pe_offline COMMAND xxsymbols_test_pe_offline)
endfunction()
if(XXSYMBOLS_WITH_PDB)
    xxsymbols_add_offline_test()
endif()

set(_query_tests regs dispatch lane_d)
if(XXSYMBOLS_WITH_PDB AND XXSYMBOLS_WITH_DWARF AND XXSYMBOLS_WITH_SYMTAB)
    list(APPEND _query_tests lane_s)
endif()
if(XXSYMBOLS_WITH_UNWIND)
    list(APPEND _query_tests lane_u)
endif()
if(XXSYMBOLS_WITH_PORTABLE_PDB)
    list(APPEND _query_tests lane_n)
endif()
foreach(_query ${_query_tests})
    add_executable(xxsymbols_query_${_query} tests/query/test_${_query}.c)
    target_link_libraries(xxsymbols_query_${_query} PRIVATE ${_test_library})
    xxsymbols_warnings(xxsymbols_query_${_query})
    add_test(NAME xxsymbols_query_${_query} COMMAND xxsymbols_query_${_query})
    if(_query MATCHES "^lane_")
        set_tests_properties(xxsymbols_query_${_query} PROPERTIES SKIP_RETURN_CODE 77)
    endif()
    if(WIN32)
        add_custom_command(TARGET xxsymbols_query_${_query} POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different $<TARGET_RUNTIME_DLLS:xxsymbols_query_${_query}> $<TARGET_FILE_DIR:xxsymbols_query_${_query}> COMMAND_EXPAND_LISTS)
    endif()
endforeach()
if(TARGET xxsymbols_shared)
    add_executable(xxsymbols_query_shared tests/query/test_regs.c)
    target_link_libraries(xxsymbols_query_shared PRIVATE xxsymbols_shared)
    xxsymbols_warnings(xxsymbols_query_shared)
    add_test(NAME xxsymbols_query_shared COMMAND xxsymbols_query_shared)
    if(WIN32)
        add_custom_command(TARGET xxsymbols_query_shared POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different $<TARGET_RUNTIME_DLLS:xxsymbols_query_shared> $<TARGET_FILE_DIR:xxsymbols_query_shared> COMMAND_EXPAND_LISTS)
    endif()
endif()

# Integration review regressions exercise the dispatcher and private unwind
# source-selection logic against the same production sources.
if(XXSYMBOLS_WITH_PDB AND XXSYMBOLS_WITH_DWARF AND XXSYMBOLS_WITH_SYMTAB AND XXSYMBOLS_WITH_UNWIND AND XXSYMBOLS_WITH_PORTABLE_PDB)
    add_executable(xxsymbols_query_defects tests/query/test_defects.c)
    target_link_libraries(xxsymbols_query_defects PRIVATE ${_test_library})
    xxsymbols_warnings(xxsymbols_query_defects)
    foreach(_case H1 H2 H3 M1 M2 L1 L2 L3 L5 L11 guarded-close
            review-2.1 review-2.2 review-2.3-symbols review-2.3-lines)
        add_test(NAME xxsymbols_defects_${_case} COMMAND xxsymbols_query_defects ${_case})
    endforeach()
    if(WIN32)
        add_custom_command(TARGET xxsymbols_query_defects POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different $<TARGET_RUNTIME_DLLS:xxsymbols_query_defects>
                $<TARGET_FILE_DIR:xxsymbols_query_defects> COMMAND_EXPAND_LISTS)
    endif()
endif()
if(XXSYMBOLS_WITH_PDB AND XXSYMBOLS_WITH_DWARF AND XXSYMBOLS_WITH_SYMTAB AND XXSYMBOLS_WITH_UNWIND)
    add_executable(xxsymbols_query_integration tests/query/test_integration.c)
    target_link_libraries(xxsymbols_query_integration PRIVATE ${_test_library})
    xxsymbols_warnings(xxsymbols_query_integration)
    foreach(_case history ranges names status inline bridge)
        add_test(NAME xxsymbols_integration_${_case} COMMAND xxsymbols_query_integration ${_case})
    endforeach()
    if(WIN32)
        add_custom_command(TARGET xxsymbols_query_integration POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different $<TARGET_RUNTIME_DLLS:xxsymbols_query_integration>
                $<TARGET_FILE_DIR:xxsymbols_query_integration> COMMAND_EXPAND_LISTS)
    endif()
endif()

# Lane S's hostile review cases are independent CTest processes. Generate
# byte fixtures at build time and compile the PDB fixture with the configured
# compiler. Missing optional tools produce skip 77 rather than a false pass.
find_package(Python3 QUIET COMPONENTS Interpreter)
if(Python3_Interpreter_FOUND)
    add_test(NAME xxsymbols_defects_docs COMMAND "${Python3_EXECUTABLE}" -I "${CMAKE_CURRENT_SOURCE_DIR}/tests/query/test_query_docs.py")
    set(_defect_dir "${CMAKE_CURRENT_BINARY_DIR}/defect-fixtures")
    add_custom_command(OUTPUT "${_defect_dir}/plain.elf"
        COMMAND "${Python3_EXECUTABLE}" -I "${CMAKE_CURRENT_SOURCE_DIR}/tests/query/defect_companions.py" "${_defect_dir}"
        DEPENDS tests/query/defect_companions.py tests/query/lane_s/review_fixtures.py VERBATIM)
    add_custom_target(xxsymbols_defect_fixtures DEPENDS "${_defect_dir}/plain.elf")
    if(XXSYMBOLS_WITH_DWARF)
        add_executable(xxsymbols_defect_dwarf tests/query/test_defect_dwarf.c)
        target_link_libraries(xxsymbols_defect_dwarf PRIVATE ${_test_library})
        xxsymbols_warnings(xxsymbols_defect_dwarf)
        add_dependencies(xxsymbols_defect_dwarf xxsymbols_defect_fixtures)
        foreach(_case 1.1 1.2 1.3 1.4 3.1-valid 3.1-lines M3 M6 5.1 review-3.1
                review-5.1-lines review-5.1-zlines review-5.1-macho-info review-5.1-macho-line
                review-5.1-macho-zinfo review-5.1-macho-zline review-5.1-valid)
            add_test(NAME xxsymbols_defects_dw_${_case} COMMAND xxsymbols_defect_dwarf ${_case} "${_defect_dir}")
        endforeach()
        if(WIN32)
            add_custom_command(TARGET xxsymbols_defect_dwarf POST_BUILD
                COMMAND ${CMAKE_COMMAND} -E copy_if_different $<TARGET_RUNTIME_DLLS:xxsymbols_defect_dwarf>
                    $<TARGET_FILE_DIR:xxsymbols_defect_dwarf> COMMAND_EXPAND_LISTS)
        endif()
    endif()
    if(XXSYMBOLS_WITH_PORTABLE_PDB)
        add_executable(xxsymbols_defect_portable tests/query/test_defect_portable.c)
        target_link_libraries(xxsymbols_defect_portable PRIVATE ${_test_library})
        xxsymbols_warnings(xxsymbols_defect_portable)
        add_dependencies(xxsymbols_defect_portable xxsymbols_defect_fixtures)
        foreach(_case missing other-format identity implicit-limit corrupt mismatch-only)
            add_test(NAME xxsymbols_defects_portable_${_case} COMMAND xxsymbols_defect_portable ${_case} "${_defect_dir}")
            set_tests_properties(xxsymbols_defects_portable_${_case} PROPERTIES SKIP_RETURN_CODE 77)
        endforeach()
        if(WIN32)
            add_custom_command(TARGET xxsymbols_defect_portable POST_BUILD
                COMMAND ${CMAKE_COMMAND} -E copy_if_different $<TARGET_RUNTIME_DLLS:xxsymbols_defect_portable>
                    $<TARGET_FILE_DIR:xxsymbols_defect_portable> COMMAND_EXPAND_LISTS)
        endif()
    endif()
endif()
# Mach-O "__zdebug_*" (zlib-gnu) sections: real clang Mach-O objects and their
# compressed twins must give identical DWARF answers; damaged twins BAD_FORMAT.
if(Python3_Interpreter_FOUND AND XXSYMBOLS_WITH_DWARF)
    set(_zdebug_src "${CMAKE_CURRENT_SOURCE_DIR}/tests/query/zdebug")
    set(_zdebug_dir "${CMAKE_CURRENT_BINARY_DIR}/zdebug-fixtures")
    set(_zdebug_stems macho__x86_64-apple-macos11__dw5__O0 macho__arm64-apple-macos11__dw4__O2
        macho__arm64-apple-macos11__dw5__O2 macho__i386-apple-macos10.13__dw5__O2)
    set(_zdebug_inputs)
    foreach(_stem ${_zdebug_stems})
        list(APPEND _zdebug_inputs "${_zdebug_src}/${_stem}.o")
    endforeach()
    add_custom_command(OUTPUT "${_zdebug_dir}/zdebug.stamp"
        COMMAND "${Python3_EXECUTABLE}" -I "${_zdebug_src}/make_zdebug_macho.py" "${_zdebug_dir}" ${_zdebug_inputs}
        DEPENDS "${_zdebug_src}/make_zdebug_macho.py" ${_zdebug_inputs} VERBATIM)
    add_custom_target(xxsymbols_zdebug_fixtures DEPENDS "${_zdebug_dir}/zdebug.stamp")
    add_executable(xxsymbols_zdebug_macho tests/query/zdebug/test_zdebug_macho.c)
    target_link_libraries(xxsymbols_zdebug_macho PRIVATE ${_test_library})
    xxsymbols_warnings(xxsymbols_zdebug_macho)
    add_dependencies(xxsymbols_zdebug_macho xxsymbols_zdebug_fixtures)
    if(WIN32)
        add_custom_command(TARGET xxsymbols_zdebug_macho POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different $<TARGET_RUNTIME_DLLS:xxsymbols_zdebug_macho>
                $<TARGET_FILE_DIR:xxsymbols_zdebug_macho> COMMAND_EXPAND_LISTS)
    endif()
    foreach(_stem ${_zdebug_stems})
        foreach(_case equal corrupt keepfirst)
            add_test(NAME xxsymbols_zdebug_macho_${_case}_${_stem} COMMAND xxsymbols_zdebug_macho ${_case} "${_zdebug_dir}" ${_stem})
        endforeach()
    endforeach()
    # Fat (universal) file of the x86_64 DW5 O0 and arm64 DW4 O2 slices.
    foreach(_slice 0 1)
        add_test(NAME xxsymbols_zdebug_macho_equal_fat_slice${_slice} COMMAND xxsymbols_zdebug_macho equal "${_zdebug_dir}" fat ${_slice})
    endforeach()
endif()
# Debug-writer diagnostics under allocation failure (tests/oom harness; only in
# the XXSYMBOLS_OOM_TESTS build folder): a failed run must say "Out of memory".
if(XXSYMBOLS_OOM_TESTS AND WIN32 AND MSVC AND Python3_Interpreter_FOUND)
    add_test(NAME pdb_oom_diag_regression COMMAND "${Python3_EXECUTABLE}" -I "${CMAKE_CURRENT_SOURCE_DIR}/tests/oom/diag_sweep.py"
        --exe "$<TARGET_FILE:pdb_oom_review>" --console "$<TARGET_FILE:pdbripperc>" --work "${CMAKE_CURRENT_BINARY_DIR}/tests/oom/oom-diag-regression"
        --data-dir "${CMAKE_CURRENT_SOURCE_DIR}/../../CPDBRipper/tests/data" --runtime --max-n 400 --samples 40)
    set_tests_properties(pdb_oom_diag_regression PROPERTIES TIMEOUT 3600 LABELS oom)
endif()
set(_review_dir "${CMAKE_CURRENT_BINARY_DIR}/review-fixtures")
if(Python3_Interpreter_FOUND)
    add_custom_command(OUTPUT "${_review_dir}/generated.stamp"
        COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tests/query/lane_s/review_generate.py"
            "${_review_dir}" "${CMAKE_C_COMPILER}"
        DEPENDS tests/query/lane_s/review_generate.py tests/query/lane_s/review_fixtures.py
            tests/query/lane_s/fixture.c tests/query/integration_fixture.c VERBATIM)
    add_custom_target(xxsymbols_review_fixtures DEPENDS "${_review_dir}/generated.stamp")
    if(TARGET xxsymbols_query_integration)
        add_dependencies(xxsymbols_query_integration xxsymbols_review_fixtures)
    endif()
    if(XXSYMBOLS_WITH_PDB AND XXSYMBOLS_WITH_DWARF AND XXSYMBOLS_WITH_SYMTAB AND XXSYMBOLS_WITH_UNWIND)
        if(WIN32)
        add_executable(xxsymbols_query_s_review tests/query/lane_s/review_cases.c)
        add_dependencies(xxsymbols_query_s_review xxsymbols_review_fixtures)
        target_link_libraries(xxsymbols_query_s_review PRIVATE ${_test_library})
        else()
            add_executable(xxsymbols_query_s_review tests/query/review_skip.c)
        endif()
    endif()
else()
    if(XXSYMBOLS_WITH_PDB AND XXSYMBOLS_WITH_DWARF AND XXSYMBOLS_WITH_SYMTAB AND XXSYMBOLS_WITH_UNWIND)
        add_executable(xxsymbols_query_s_review tests/query/review_skip.c)
    endif()
endif()
if(XXSYMBOLS_WITH_PDB AND XXSYMBOLS_WITH_DWARF AND XXSYMBOLS_WITH_SYMTAB AND XXSYMBOLS_WITH_UNWIND)
    xxsymbols_warnings(xxsymbols_query_s_review)
    foreach(_case companion companion_search companion_policy)
        add_test(NAME xxsymbols_integration_${_case} COMMAND xxsymbols_query_integration ${_case} "${_review_dir}/frame-x86.exe")
        set_tests_properties(xxsymbols_integration_${_case} PROPERTIES SKIP_RETURN_CODE 77)
    endforeach()
    add_test(NAME xxsymbols_integration_real_dispatch COMMAND xxsymbols_query_integration real_dispatch "${_review_dir}")
    set_tests_properties(xxsymbols_integration_real_dispatch PROPERTIES SKIP_RETURN_CODE 77)
    add_test(NAME xxsymbols_integration_dwarf_companion COMMAND xxsymbols_query_integration dwarf_companion "${_review_dir}")
    set_tests_properties(xxsymbols_integration_dwarf_companion PROPERTIES SKIP_RETURN_CODE 77)
    if(TARGET xxsymbols_session_fixture)
        add_dependencies(xxsymbols_query_integration xxsymbols_session_fixture)
        add_test(NAME xxsymbols_integration_real_elf COMMAND xxsymbols_query_integration real_elf "${_session_fixture}")
    else()
        add_test(NAME xxsymbols_integration_real_elf COMMAND xxsymbols_query_integration real_elf)
    endif()
    set_tests_properties(xxsymbols_integration_real_elf PROPERTIES SKIP_RETURN_CODE 77)
    foreach(_case H1 H2_names H2_debuglink M1 M2 M3 M4 M5 M6 M7 M8 M9
            M10_plain M10_pdb M11_debuglink M11_cancel I2 I6_pdb I6_dwarf I9)
        add_test(NAME xxsymbols_s_review_${_case} COMMAND xxsymbols_query_s_review "${_case}" "${_review_dir}")
        set_tests_properties(xxsymbols_s_review_${_case} PROPERTIES SKIP_RETURN_CODE 77)
    endforeach()
    if(WIN32 AND Python3_Interpreter_FOUND)
        add_custom_command(TARGET xxsymbols_query_s_review POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different $<TARGET_RUNTIME_DLLS:xxsymbols_query_s_review>
                $<TARGET_FILE_DIR:xxsymbols_query_s_review> COMMAND_EXPAND_LISTS)
    endif()
endif()

# Shared input snapshots and deterministic allocation-failure coverage.
add_executable(xxsymbols_input_failures tests/query/test_input_failures.c)
target_link_libraries(xxsymbols_input_failures PRIVATE ${_test_library})
xxsymbols_warnings(xxsymbols_input_failures)
add_test(NAME xxsymbols_input_failures COMMAND xxsymbols_input_failures
    "${CMAKE_CURRENT_SOURCE_DIR}/tests/query/lane_n/portable-debug.pdb")
if(TARGET xxsymbols_extension_fixture_a AND TARGET xxsymbols_extension_mingw AND TARGET xxsymbols_defect_fixtures
        AND XXSYMBOLS_WITH_PDB AND XXSYMBOLS_WITH_DWARF AND XXSYMBOLS_WITH_SYMTAB AND XXSYMBOLS_WITH_UNWIND AND XXSYMBOLS_WITH_PORTABLE_PDB)
    set(_input_managed "${CMAKE_CURRENT_BINARY_DIR}/input-managed")
    add_custom_command(OUTPUT "${_input_managed}/portable-debug.dll"
        COMMAND "${Python3_EXECUTABLE}" -I "${CMAKE_CURRENT_SOURCE_DIR}/tests/query/input_fixture.py"
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/query/lane_n" "${_input_managed}"
        DEPENDS tests/query/input_fixture.py tests/query/lane_n/portable-debug.dll tests/query/lane_n/portable-debug.pdb
        VERBATIM)
    add_custom_target(xxsymbols_input_fixture DEPENDS "${_input_managed}/portable-debug.dll")
    add_executable(xxsymbols_input_sharing tests/query/test_input_sharing.c)
    target_link_libraries(xxsymbols_input_sharing PRIVATE ${_test_library})
    xxsymbols_warnings(xxsymbols_input_sharing)
    add_dependencies(xxsymbols_input_sharing xxsymbols_extension_fixture_a
        xxsymbols_extension_mingw xxsymbols_defect_fixtures xxsymbols_review_fixtures xxsymbols_input_fixture)
    add_test(NAME xxsymbols_input_sharing COMMAND xxsymbols_input_sharing
        $<TARGET_FILE:xxsymbols_extension_fixture_a> "${_extension_mingw}"
        "${_defect_dir}/linked.elf" "${_input_managed}/portable-debug.dll"
        "${_review_dir}/frame-x86.exe" "${_review_dir}/split.elf"
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/query/lane_n/embedded-debug.dll")
endif()
foreach(_input_target xxsymbols_input_failures xxsymbols_input_sharing)
    if(WIN32 AND TARGET ${_input_target})
        add_custom_command(TARGET ${_input_target} POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different $<TARGET_RUNTIME_DLLS:${_input_target}>
                $<TARGET_FILE_DIR:${_input_target}> COMMAND_EXPAND_LISTS)
    endif()
endforeach()

if(WIN32 AND TARGET xxsymbols_input_sharing)
    set(_input_review "${CMAKE_CURRENT_BINARY_DIR}/input-review")
    add_custom_command(OUTPUT "${_input_review}/generated.stamp"
        COMMAND "${Python3_EXECUTABLE}" -I -B "${CMAKE_CURRENT_SOURCE_DIR}/tests/query/input_review_fixture.py"
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/query" "${_review_dir}" "${_input_review}"
        DEPENDS tests/query/input_review_fixture.py tests/query/lane_s/review_fixtures.py
            "${_review_dir}/generated.stamp" VERBATIM)
    add_custom_target(xxsymbols_input_review_fixture DEPENDS "${_input_review}/generated.stamp")
    add_executable(xxsymbols_input_review tests/query/test_input_review.c)
    target_link_libraries(xxsymbols_input_review PRIVATE ${_test_library})
    xxsymbols_warnings(xxsymbols_input_review)
    add_dependencies(xxsymbols_input_review xxsymbols_input_review_fixture xxsymbols_input_fixture)
    add_test(NAME xxsymbols_input_review COMMAND xxsymbols_input_review "${_input_review}"
        "${_input_managed}/portable-debug.dll" "${_review_dir}/frame-x86.exe")
    add_custom_command(TARGET xxsymbols_input_review POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different $<TARGET_RUNTIME_DLLS:xxsymbols_input_review>
            $<TARGET_FILE_DIR:xxsymbols_input_review> COMMAND_EXPAND_LISTS)
endif()

# ARM64 PAC and negotiated unwind metadata, with offline compiler evidence.
if(MSVC AND CMAKE_SIZEOF_VOID_P EQUAL 8 AND MSVC_C_ARCHITECTURE_ID STREQUAL "x64" AND Python3_Interpreter_FOUND
        AND XXSYMBOLS_WITH_PDB AND XXSYMBOLS_WITH_DWARF AND XXSYMBOLS_WITH_SYMTAB AND XXSYMBOLS_WITH_UNWIND)
    if(NOT "${XXSYMBOLS_UNWIND_LLVM_DIR}" STREQUAL "NOTFOUND")
        find_path(XXSYMBOLS_UNWIND_LLVM_DIR NAMES clang.exe
            HINTS ${XXSYMBOLS_TEST_LLVM_HINTS} DOC "LLVM tools directory for compiled unwind fixtures")
    endif()
    xxsymbols_find_test_tool(XXSYMBOLS_UNWIND_READELF NAMES readelf.exe readelf
        HINTS "C:/Qt/Tools/mingw1310_64/bin")
    set(_unwind_ex_tools ON)
    foreach(_tool clang.exe clang++.exe ld.lld.exe lld-link.exe llvm-nm.exe llvm-objdump.exe llvm-readobj.exe)
        if(NOT EXISTS "${XXSYMBOLS_UNWIND_LLVM_DIR}/${_tool}")
            set(_unwind_ex_tools OFF)
        endif()
    endforeach()
    if(_unwind_ex_tools AND XXSYMBOLS_UNWIND_READELF)
    set(_unwind_ex_dir "${CMAKE_CURRENT_BINARY_DIR}/unwind-ex-fixtures")
    add_custom_command(OUTPUT "${_unwind_ex_dir}/addresses.h"
        COMMAND "${Python3_EXECUTABLE}" -I -B "${CMAKE_CURRENT_SOURCE_DIR}/tests/query/unwind_ex/generate.py"
            "${_unwind_ex_dir}" "${XXSYMBOLS_UNWIND_LLVM_DIR}" "${XXSYMBOLS_UNWIND_READELF}"
        DEPENDS tests/query/unwind_ex/generate.py tests/query/unwind_ex/packed_pac_fixture.py
            tests/query/lane_u/sim_arm64.s VERBATIM)
    add_custom_target(xxsymbols_unwind_ex_fixtures DEPENDS "${_unwind_ex_dir}/addresses.h")
    foreach(_variant static shared)
        if(_variant STREQUAL "static")
            set(_unwind_ex_library ${_test_library})
        elseif(TARGET xxsymbols_shared)
            set(_unwind_ex_library xxsymbols_shared)
        else()
            continue()
        endif()
        add_executable(xxsymbols_unwind_ex_${_variant} tests/query/test_unwind_ex.c)
        target_include_directories(xxsymbols_unwind_ex_${_variant} PRIVATE "${_unwind_ex_dir}")
        target_link_libraries(xxsymbols_unwind_ex_${_variant} PRIVATE ${_unwind_ex_library})
        xxsymbols_warnings(xxsymbols_unwind_ex_${_variant})
        add_dependencies(xxsymbols_unwind_ex_${_variant} xxsymbols_unwind_ex_fixtures)
        add_test(NAME xxsymbols_unwind_ex_${_variant} COMMAND xxsymbols_unwind_ex_${_variant} "${_unwind_ex_dir}")
        add_custom_command(TARGET xxsymbols_unwind_ex_${_variant} POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different $<TARGET_RUNTIME_DLLS:xxsymbols_unwind_ex_${_variant}>
                $<TARGET_FILE_DIR:xxsymbols_unwind_ex_${_variant}> COMMAND_EXPAND_LISTS)
    endforeach()
    else()
        message(STATUS "Compiled unwind extension tests disabled: set XXSYMBOLS_UNWIND_LLVM_DIR and XXSYMBOLS_UNWIND_READELF")
        set(_unwind_skipped xxsymbols_unwind_ex_static)
        if(TARGET xxsymbols_shared)
            list(APPEND _unwind_skipped xxsymbols_unwind_ex_shared)
        endif()
        xxsymbols_skip_tests("LLVM tools in XXSYMBOLS_UNWIND_LLVM_DIR or XXSYMBOLS_UNWIND_READELF not found" ${_unwind_skipped})
    endif()
endif()

# Inline frames, entry values and typed DWARF expressions (query ABI 3): an
# optimized fixture runs inside the test, built by MSVC (/O2 /Zi, compared
# with DbgHelp) and by MinGW gcc (-O2 -g, DWARF 4 and 5, compared with
# binutils addr2line / objdump when Python is available).
if(MSVC AND CMAKE_SIZEOF_VOID_P EQUAL 8 AND XXSYMBOLS_WITH_PDB AND XXSYMBOLS_WITH_DWARF)
    add_library(xxsymbols_inline_fixture SHARED tests/query/inline_fixture.c)
    target_compile_options(xxsymbols_inline_fixture PRIVATE /O2 /Ob2 /Zi /GS-)
    target_link_options(xxsymbols_inline_fixture PRIVATE /DEBUG /INCREMENTAL:NO /OPT:REF /BASE:0x180000000)
    xxsymbols_warnings(xxsymbols_inline_fixture)
    add_executable(xxsymbols_inline_frames tests/query/test_inline_frames.c)
    target_link_libraries(xxsymbols_inline_frames PRIVATE ${_test_library} dbghelp)
    xxsymbols_warnings(xxsymbols_inline_frames)
    add_dependencies(xxsymbols_inline_frames xxsymbols_inline_fixture)
    add_test(NAME xxsymbols_inline_frames_provider COMMAND xxsymbols_inline_frames provider)
    add_test(NAME xxsymbols_inline_frames_pdb COMMAND xxsymbols_inline_frames live $<TARGET_FILE:xxsymbols_inline_fixture>)
    add_test(NAME xxsymbols_inline_frames_dbghelp COMMAND xxsymbols_inline_frames dbghelp $<TARGET_FILE:xxsymbols_inline_fixture>)
    if(XXSYMBOLS_TEST_MINGW_GCC)
        get_filename_component(_inline_binutils "${XXSYMBOLS_TEST_MINGW_GCC}" DIRECTORY)
        foreach(_inline_dwarf 4 5)
            set(_inline_mingw "${CMAKE_CURRENT_BINARY_DIR}/inline-dw${_inline_dwarf}.dll")
            add_custom_command(OUTPUT "${_inline_mingw}"
                COMMAND "${XXSYMBOLS_TEST_MINGW_GCC}" -shared -g -gdwarf-${_inline_dwarf} -O2
                    -Wl,--image-base,0x180000000 "${CMAKE_CURRENT_SOURCE_DIR}/tests/query/inline_fixture.c" -o "${_inline_mingw}"
                DEPENDS tests/query/inline_fixture.c VERBATIM)
            add_custom_target(xxsymbols_inline_mingw_dw${_inline_dwarf} DEPENDS "${_inline_mingw}")
            add_dependencies(xxsymbols_inline_frames xxsymbols_inline_mingw_dw${_inline_dwarf})
            if(XXSYMBOLS_WITH_UNWIND) # frame-base locations of the MinGW build go through the CFA
                add_test(NAME xxsymbols_inline_frames_dw${_inline_dwarf} COMMAND xxsymbols_inline_frames live "${_inline_mingw}")
            endif()
            if(Python3_Interpreter_FOUND AND EXISTS "${_inline_binutils}/addr2line.exe" AND EXISTS "${_inline_binutils}/objdump.exe")
                add_test(NAME xxsymbols_inline_binutils_dw${_inline_dwarf} COMMAND "${Python3_EXECUTABLE}" -I -B
                    "${CMAKE_CURRENT_SOURCE_DIR}/tests/query/inline_oracle.py" $<TARGET_FILE:xxsymbols_inline_frames>
                    "${_inline_mingw}" "${_inline_binutils}/addr2line.exe" "${_inline_binutils}/objdump.exe")
            endif()
        endforeach()
        # The same code with split DWARF: units read from the .dwo, addresses
        # through .debug_addr. Offline only (the image is not loadable).
        set(_inline_split "${CMAKE_CURRENT_BINARY_DIR}/inline-split")
        add_custom_command(OUTPUT "${_inline_split}.dll"
            COMMAND "${XXSYMBOLS_TEST_MINGW_GCC}" -c -g -gdwarf-5 -gsplit-dwarf -O2
                "${CMAKE_CURRENT_SOURCE_DIR}/tests/query/inline_fixture.c" -o "${_inline_split}.o"
            COMMAND "${XXSYMBOLS_TEST_MINGW_GCC}" -shared -Wl,--image-base,0x180000000 "${_inline_split}.o" -o "${_inline_split}.dll"
            DEPENDS tests/query/inline_fixture.c VERBATIM)
        add_custom_target(xxsymbols_inline_mingw_split DEPENDS "${_inline_split}.dll")
        add_dependencies(xxsymbols_inline_frames xxsymbols_inline_mingw_split)
        add_test(NAME xxsymbols_inline_frames_split COMMAND xxsymbols_inline_frames split
            "${CMAKE_CURRENT_BINARY_DIR}/inline-dw5.dll" "${_inline_split}.dll")
    endif()
    add_custom_command(TARGET xxsymbols_inline_frames POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different $<TARGET_RUNTIME_DLLS:xxsymbols_inline_frames>
            $<TARGET_FILE_DIR:xxsymbols_inline_frames> COMMAND_EXPAND_LISTS)
endif()

# Query completion ABI and section-address regression tests.
if(XXSYMBOLS_WITH_PDB AND XXSYMBOLS_WITH_DWARF AND XXSYMBOLS_WITH_SYMTAB AND XXSYMBOLS_WITH_UNWIND)
    foreach(_variant static shared)
        if(_variant STREQUAL "static")
            set(_completion_library ${_test_library})
        elseif(TARGET xxsymbols_shared)
            set(_completion_library xxsymbols_shared)
        else()
            continue()
        endif()
        add_executable(xxsymbols_completion_${_variant} tests/query/test_completion.c)
        target_link_libraries(xxsymbols_completion_${_variant} PRIVATE ${_completion_library})
        xxsymbols_warnings(xxsymbols_completion_${_variant})
        add_test(NAME xxsymbols_completion_${_variant} COMMAND xxsymbols_completion_${_variant})
        if(XXSYMBOLS_WITH_PORTABLE_PDB)
            add_test(NAME xxsymbols_completion_managed_${_variant} COMMAND xxsymbols_completion_${_variant} managed
                "${CMAKE_CURRENT_SOURCE_DIR}/tests/query/lane_n/portable-debug.pdb")
        endif()
        if(WIN32)
            add_custom_command(TARGET xxsymbols_completion_${_variant} POST_BUILD
                COMMAND ${CMAKE_COMMAND} -E copy_if_different $<TARGET_RUNTIME_DLLS:xxsymbols_completion_${_variant}>
                $<TARGET_FILE_DIR:xxsymbols_completion_${_variant}> COMMAND_EXPAND_LISTS)
        endif()
    endforeach()
endif()
if(XXSYMBOLS_TEST_CLANG AND MSVC AND XXSYMBOLS_WITH_PDB AND XXSYMBOLS_WITH_DWARF AND XXSYMBOLS_WITH_SYMTAB AND XXSYMBOLS_WITH_UNWIND)
    set(_completion_obj "${CMAKE_CURRENT_BINARY_DIR}/completion.elf.o")
    set(_completion_coff "${CMAKE_CURRENT_BINARY_DIR}/completion.obj")
    add_custom_command(OUTPUT "${_completion_obj}" "${_completion_coff}"
        COMMAND "${XXSYMBOLS_TEST_CLANG}" -target x86_64-linux-gnu -O2 -g -gdwarf-4 -fdeclspec -ffunction-sections -c
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/query/completion_fixture.c" -o "${_completion_obj}"
        COMMAND "${CMAKE_C_COMPILER}" /nologo /c /O2 /Zi /Gy
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/query/completion_fixture.c" /Fo${_completion_coff}
            /Fd${CMAKE_CURRENT_BINARY_DIR}/completion.pdb
        DEPENDS tests/query/completion_fixture.c VERBATIM)
    add_custom_target(xxsymbols_completion_fixtures DEPENDS "${_completion_obj}" "${_completion_coff}")
    add_dependencies(xxsymbols_completion_static xxsymbols_completion_fixtures)
    add_test(NAME xxsymbols_completion_elf COMMAND xxsymbols_completion_static object "${_completion_obj}")
    add_test(NAME xxsymbols_completion_coff COMMAND xxsymbols_completion_static object "${_completion_coff}")
    add_test(NAME xxsymbols_completion_macho COMMAND xxsymbols_completion_static object
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/query/zdebug/macho__x86_64-apple-macos11__dw5__O0.o")
elseif(XXSYMBOLS_WITH_PDB AND XXSYMBOLS_WITH_DWARF AND XXSYMBOLS_WITH_SYMTAB AND XXSYMBOLS_WITH_UNWIND)
    xxsymbols_skip_tests("XXSYMBOLS_TEST_CLANG (or MSVC) missing" xxsymbols_completion_elf xxsymbols_completion_coff
        xxsymbols_completion_macho xxsymbols_completion_cancel)
endif()

# Fix-round fault injection and lazy cancellation regression cases.
if(XXSYMBOLS_WITH_DWARF AND XXSYMBOLS_WITH_SYMTAB)
    add_executable(xxsymbols_completion_fix tests/query/test_completion_fix.c)
    target_link_libraries(xxsymbols_completion_fix PRIVATE ${_test_library})
    xxsymbols_warnings(xxsymbols_completion_fix)
    add_test(NAME xxsymbols_completion_fix COMMAND xxsymbols_completion_fix)
    if(TARGET xxsymbols_completion_fixtures)
        # Without the clang object the argument would vanish and the default suite would run instead.
        add_test(NAME xxsymbols_completion_cancel COMMAND xxsymbols_completion_static cancel "${_completion_obj}")
    endif()
endif()

# The real PDB reader and the provider raw pass must agree past their bounded
# inline stack, including sibling sites and locals after an overflow.
if(Python3_Interpreter_FOUND)
    set(_inline_depth_fixture "${CMAKE_CURRENT_BINARY_DIR}/inline-depth/deep.pdb")
    add_custom_command(OUTPUT "${_inline_depth_fixture}"
        COMMAND "${Python3_EXECUTABLE}" -I -B "${CMAKE_CURRENT_SOURCE_DIR}/tests/query/inline_depth_fixture.py"
            "${CMAKE_CURRENT_SOURCE_DIR}/../../CPDBRipper/tests/data/dbg_x64.pdb" "${_inline_depth_fixture}"
        DEPENDS tests/query/inline_depth_fixture.py
            "${CMAKE_CURRENT_SOURCE_DIR}/../../CPDBRipper/tests/data/dbg_x64.pdb" VERBATIM)
    add_custom_target(xxsymbols_inline_depth_fixture DEPENDS "${_inline_depth_fixture}")
    if(XXSYMBOLS_WITH_PDB)
        add_executable(xxsymbols_inline_depth tests/query/test_inline_depth.c)
        target_include_directories(xxsymbols_inline_depth PRIVATE src/pdb)
        target_link_libraries(xxsymbols_inline_depth PRIVATE ${_test_library})
        xxsymbols_warnings(xxsymbols_inline_depth)
        add_dependencies(xxsymbols_inline_depth xxsymbols_inline_depth_fixture)
        add_test(NAME xxsymbols_inline_depth COMMAND xxsymbols_inline_depth "${_inline_depth_fixture}")
        if(WIN32)
            add_custom_command(TARGET xxsymbols_inline_depth POST_BUILD
                COMMAND ${CMAKE_COMMAND} -E copy_if_different $<TARGET_RUNTIME_DLLS:xxsymbols_inline_depth>
                    $<TARGET_FILE_DIR:xxsymbols_inline_depth> COMMAND_EXPAND_LISTS)
        endif()
    endif()
endif()

if(XXSYMBOLS_WITH_PDB AND XXSYMBOLS_WITH_DWARF AND XXSYMBOLS_WITH_SYMTAB AND XXSYMBOLS_WITH_UNWIND)
    add_executable(xxsymbols_api_review tests/query/test_api_review.c)
    target_link_libraries(xxsymbols_api_review PRIVATE ${_test_library})
    xxsymbols_warnings(xxsymbols_api_review)
    add_test(NAME xxsymbols_api_review COMMAND xxsymbols_api_review)
endif()

add_executable(xxsymbols_api_entry_errors tests/query/test_api_entry_errors.c)
target_link_libraries(xxsymbols_api_entry_errors PRIVATE ${_test_library})
xxsymbols_warnings(xxsymbols_api_entry_errors)
add_test(NAME xxsymbols_api_entry_errors COMMAND xxsymbols_api_entry_errors)
if(Python3_Interpreter_FOUND AND TARGET xxsymbols_api_review)
    add_custom_command(OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/shared-loclist.elf"
        COMMAND "${Python3_EXECUTABLE}" -I -B "${CMAKE_CURRENT_SOURCE_DIR}/tests/query/shared_loclist_fixture.py"
            "${CMAKE_CURRENT_BINARY_DIR}"
        DEPENDS tests/query/shared_loclist_fixture.py VERBATIM)
    add_custom_target(xxsymbols_shared_loclist_fixture DEPENDS "${CMAKE_CURRENT_BINARY_DIR}/shared-loclist.elf")
    add_dependencies(xxsymbols_api_review xxsymbols_shared_loclist_fixture)
    add_test(NAME xxsymbols_api_shared_loclist COMMAND xxsymbols_api_review
        "${CMAKE_CURRENT_BINARY_DIR}/shared-loclist.elf")
endif()


# Complete inline-origin enumeration, including cold, failure/retry and mapping queries.
add_executable(xxsymbols_inline_instances tests/query/test_inline_instances.c)
target_link_libraries(xxsymbols_inline_instances PRIVATE ${_test_library})
xxsymbols_warnings(xxsymbols_inline_instances)
if(WIN32)
    add_custom_command(TARGET xxsymbols_inline_instances POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different $<TARGET_RUNTIME_DLLS:xxsymbols_inline_instances>
            $<TARGET_FILE_DIR:xxsymbols_inline_instances> COMMAND_EXPAND_LISTS)
endif()
if(Python3_Interpreter_FOUND)
    set(_instances_elf "${CMAKE_CURRENT_BINARY_DIR}/inline-instances.elf")
    add_custom_command(OUTPUT "${_instances_elf}"
        COMMAND "${Python3_EXECUTABLE}" -I -B "${CMAKE_CURRENT_SOURCE_DIR}/tests/query/inline_instances_fixture.py" "${_instances_elf}"
        DEPENDS tests/query/inline_instances_fixture.py VERBATIM)
    add_custom_target(xxsymbols_inline_instances_fixture DEPENDS "${_instances_elf}")
    add_dependencies(xxsymbols_inline_instances xxsymbols_inline_instances_fixture)
    if(XXSYMBOLS_WITH_DWARF)
        add_test(NAME xxsymbols_inline_instances_fixture COMMAND xxsymbols_inline_instances fixture dwarf "${_instances_elf}")
    endif()
endif()
if(TARGET xxsymbols_inline_fixture)
    add_dependencies(xxsymbols_inline_instances xxsymbols_inline_fixture xxsymbols_inline_depth_fixture)
    if(XXSYMBOLS_WITH_PDB)
        add_test(NAME xxsymbols_inline_instances_pdb COMMAND xxsymbols_inline_instances probe pdb "$<TARGET_PDB_FILE:xxsymbols_inline_fixture>")
        add_test(NAME xxsymbols_inline_instances_deep COMMAND xxsymbols_inline_instances probe pdb "${_inline_depth_fixture}" 303)
    endif()
    if(TARGET xxsymbols_inline_mingw_dw4 AND XXSYMBOLS_WITH_DWARF)
        add_dependencies(xxsymbols_inline_instances xxsymbols_inline_mingw_dw4 xxsymbols_inline_mingw_dw5 xxsymbols_inline_mingw_split)
        foreach(_dw 4 5)
            add_test(NAME xxsymbols_inline_instances_dw${_dw} COMMAND xxsymbols_inline_instances probe dwarf "${CMAKE_CURRENT_BINARY_DIR}/inline-dw${_dw}.dll")
        endforeach()
        add_test(NAME xxsymbols_inline_instances_split COMMAND xxsymbols_inline_instances probe dwarf "${_inline_split}.dll")
    endif()
endif()
if(XXSYMBOLS_OOM_TESTS)
    target_compile_definitions(xxsymbols_inline_instances PRIVATE INLINE_OOM)
    if(XXSYMBOLS_WITH_DWARF)
        add_test(NAME xxsymbols_inline_instances_oom_dwarf COMMAND xxsymbols_inline_instances oom dwarf "${_instances_elf}")
    endif()
    if(XXSYMBOLS_WITH_PDB AND TARGET xxsymbols_inline_fixture)
        add_test(NAME xxsymbols_inline_instances_oom_pdb COMMAND xxsymbols_inline_instances oom pdb "$<TARGET_PDB_FILE:xxsymbols_inline_fixture>")
    endif()
endif()


if(NOT (XXSYMBOLS_TEST_CLANG AND XXSYMBOLS_TEST_LLD AND XXSYMBOLS_TEST_LLVM_DWP))
    set(_dwp_skipped xxsymbols_inline_instances_dwp)
    if(Python3_Interpreter_FOUND)
        list(APPEND _dwp_skipped xxsymbols_dwp_regressions)
        if(XXSYMBOLS_OOM_TESTS)
            list(APPEND _dwp_skipped xxsymbols_dwp_open_oom xxsymbols_dwo_open_oom)
        endif()
    endif()
    xxsymbols_skip_tests("XXSYMBOLS_TEST_CLANG, XXSYMBOLS_TEST_LLD or XXSYMBOLS_TEST_LLVM_DWP missing" ${_dwp_skipped})
endif()
if(XXSYMBOLS_TEST_CLANG AND XXSYMBOLS_TEST_LLD AND XXSYMBOLS_TEST_LLVM_DWP AND XXSYMBOLS_WITH_DWARF)
    set(_instances_dwp_dir "${CMAKE_CURRENT_BINARY_DIR}/instances-dwp")
    file(MAKE_DIRECTORY "${_instances_dwp_dir}")
    add_custom_command(OUTPUT "${_instances_dwp_dir}/fixture.so" "${_instances_dwp_dir}/fixture.so.dwp"
        COMMAND "${XXSYMBOLS_TEST_CLANG}" -target x86_64-linux-gnu -O2 -g -gdwarf-4 -gsplit-dwarf -fPIC -Wno-ignored-attributes -Wno-unknown-attributes
            -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/query/inline_fixture.c" -o "${_instances_dwp_dir}/fixture.o"
        COMMAND "${XXSYMBOLS_TEST_LLD}" -shared "${_instances_dwp_dir}/fixture.o" -o "${_instances_dwp_dir}/fixture.so"
        COMMAND "${XXSYMBOLS_TEST_LLVM_DWP}" "${_instances_dwp_dir}/fixture.dwo" -o "${_instances_dwp_dir}/fixture.so.dwp"
        COMMAND ${CMAKE_COMMAND} -E rename "${_instances_dwp_dir}/fixture.dwo" "${_instances_dwp_dir}/fixture.retained-dwo"
        DEPENDS tests/query/inline_fixture.c VERBATIM)
    add_custom_target(xxsymbols_inline_instances_dwp_fixture DEPENDS "${_instances_dwp_dir}/fixture.so" "${_instances_dwp_dir}/fixture.so.dwp")
    add_dependencies(xxsymbols_inline_instances xxsymbols_inline_instances_dwp_fixture)
    add_test(NAME xxsymbols_inline_instances_dwp COMMAND xxsymbols_inline_instances probe dwarf "${_instances_dwp_dir}/fixture.so")
endif()

if(XXSYMBOLS_WITH_PORTABLE_PDB)
    add_test(NAME xxsymbols_inline_instances_portable COMMAND xxsymbols_inline_instances portable portable
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/query/lane_n/portable-debug.pdb")
endif()
if(TARGET xxsymbols_inline_mingw_dw4 AND XXSYMBOLS_WITH_SYMTAB)
    add_test(NAME xxsymbols_inline_instances_symtab COMMAND xxsymbols_inline_instances symtab symtab
        "${CMAKE_CURRENT_BINARY_DIR}/inline-dw4.dll")
endif()

if(Python3_Interpreter_FOUND AND TARGET xxsymbols_inline_fixture AND XXSYMBOLS_WITH_PDB AND XXSYMBOLS_WITH_DWARF AND
   EXISTS "F:/ownCloud_build/CDWARFRipper/corpus/bin/clang_elf_cpp__x86_64-linux-gnu__dw4__O2.so")
    set(_instances_pdbutil "")
    if(XXSYMBOLS_TEST_LLVM_PDBUTIL)
        set(_instances_pdbutil "${XXSYMBOLS_TEST_LLVM_PDBUTIL}")
    else()
        message(STATUS "xxsymbols: XXSYMBOLS_TEST_LLVM_PDBUTIL not found; xxsymbols_inline_instances_oracle runs without the llvm-pdbutil cross-check")
    endif()
    add_test(NAME xxsymbols_inline_instances_oracle COMMAND "${Python3_EXECUTABLE}" -I -B
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/query/inline_instances_oracle.py" $<TARGET_FILE:xxsymbols_inline_instances>
        ${_instances_pdbutil})
endif()

add_executable(xxsymbols_dwp_header tests/query/test_dwp_header.c)
target_link_libraries(xxsymbols_dwp_header PRIVATE ${_test_library})
xxsymbols_warnings(xxsymbols_dwp_header)
add_test(NAME xxsymbols_dwp_header COMMAND xxsymbols_dwp_header)
if(Python3_Interpreter_FOUND AND TARGET xxsymbols_inline_instances_dwp_fixture)
    add_test(NAME xxsymbols_dwp_regressions COMMAND "${Python3_EXECUTABLE}" -I -B
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/query/dwp_regressions.py" $<TARGET_FILE:xxsymbols_inline_instances>)
    set_tests_properties(xxsymbols_dwp_regressions PROPERTIES RUN_SERIAL TRUE)
    if(XXSYMBOLS_OOM_TESTS)
        add_test(NAME xxsymbols_dwp_open_oom COMMAND xxsymbols_inline_instances package-oom dwarf "${_instances_dwp_dir}/fixture.so")
        add_test(NAME xxsymbols_dwo_open_oom COMMAND xxsymbols_inline_instances package-oom dwarf "${_inline_split}.dll")
    endif()
endif()

if(XXSYMBOLS_WITH_DWARF)
    add_executable(xxsymbols_dwarf_shared tests/query/test_dwarf_shared.c)
    target_link_libraries(xxsymbols_dwarf_shared PRIVATE ${_test_library})
    xxsymbols_warnings(xxsymbols_dwarf_shared)
    add_test(NAME xxsymbols_dwarf_shared COMMAND xxsymbols_dwarf_shared)
endif()

# MIPS register/provider/unwind model checks use externally decoded CFI rows.
xxsymbols_find_test_tool(XXSYMBOLS_MIPS_OBJDUMP NAMES llvm-objdump HINTS ${XXSYMBOLS_TEST_LLVM_HINTS})
if(NOT (Python3_Interpreter_FOUND AND XXSYMBOLS_MIPS_OBJDUMP) AND XXSYMBOLS_WITH_PDB AND XXSYMBOLS_WITH_DWARF AND XXSYMBOLS_WITH_SYMTAB AND XXSYMBOLS_WITH_UNWIND)
    set(_mips_skipped xxsymbols_mips_model_static xxsymbols_mips_compiler xxsymbols_mips_compiled_static)
    if(TARGET xxsymbols_shared)
        list(APPEND _mips_skipped xxsymbols_mips_model_shared xxsymbols_mips_compiled_shared)
    endif()
    xxsymbols_skip_tests("XXSYMBOLS_MIPS_OBJDUMP (llvm-objdump) or Python missing" ${_mips_skipped})
endif()
if(Python3_Interpreter_FOUND AND XXSYMBOLS_MIPS_OBJDUMP AND XXSYMBOLS_WITH_PDB AND XXSYMBOLS_WITH_DWARF AND XXSYMBOLS_WITH_SYMTAB AND XXSYMBOLS_WITH_UNWIND)
    set(_mips_dir "${CMAKE_CURRENT_BINARY_DIR}/mips-fixtures")
    add_custom_command(OUTPUT "${_mips_dir}/generated.stamp"
        COMMAND "${Python3_EXECUTABLE}" -I -B "${CMAKE_CURRENT_SOURCE_DIR}/tests/query/mips_fixtures.py" "${_mips_dir}"
        DEPENDS tests/query/mips_fixtures.py VERBATIM)
    add_custom_target(xxsymbols_mips_fixtures DEPENDS "${_mips_dir}/generated.stamp")
    foreach(_variant static shared)
        if(_variant STREQUAL "static")
            set(_mips_library ${_test_library})
        elseif(TARGET xxsymbols_shared)
            set(_mips_library xxsymbols_shared)
        else()
            continue()
        endif()
        add_executable(xxsymbols_mips_${_variant} tests/query/test_mips.c)
        target_link_libraries(xxsymbols_mips_${_variant} PRIVATE ${_mips_library})
        xxsymbols_warnings(xxsymbols_mips_${_variant})
        add_dependencies(xxsymbols_mips_${_variant} xxsymbols_mips_fixtures)
        add_test(NAME xxsymbols_mips_model_${_variant} COMMAND "${Python3_EXECUTABLE}" -I -B
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/query/mips_oracle.py" "$<TARGET_FILE:xxsymbols_mips_${_variant}>"
            "${XXSYMBOLS_MIPS_OBJDUMP}" "${_mips_dir}"
            "$<TARGET_RUNTIME_DLLS:xxsymbols_mips_${_variant}>" COMMAND_EXPAND_LISTS)
        if(WIN32)
            add_custom_command(TARGET xxsymbols_mips_${_variant} POST_BUILD
                COMMAND ${CMAKE_COMMAND} -E copy_if_different $<TARGET_RUNTIME_DLLS:xxsymbols_mips_${_variant}>
                    $<TARGET_FILE_DIR:xxsymbols_mips_${_variant}> COMMAND_EXPAND_LISTS)
        endif()
    endforeach()
    set_tests_properties(xxsymbols_mips_model_static PROPERTIES RUN_SERIAL TRUE)
    if(TARGET xxsymbols_mips_shared)
        set_tests_properties(xxsymbols_mips_model_shared PROPERTIES RUN_SERIAL TRUE)
    endif()
    # Compiled MIPS fixtures need a MIPS-capable clang (LLVM release builds for Windows lack the MIPS
    # backend; Zig's bundled clang has it), ld.lld and llvm-objdump. Without them these tests are skipped.
    file(GLOB _mips_zig_dirs LIST_DIRECTORIES true ${XXSYMBOLS_TEST_ZIG_GLOBS})
    xxsymbols_find_test_tool(XXSYMBOLS_MIPS_ZIG NAMES zig HINTS ${_mips_zig_dirs})
    if(XXSYMBOLS_MIPS_ZIG)
        set(_mips_clang_default "${XXSYMBOLS_MIPS_ZIG}")
        set(_mips_clang_args_default "clang")
    else()
        set(_mips_clang_default "")
        set(_mips_clang_args_default "")
    endif()
    set(XXSYMBOLS_MIPS_CLANG "${_mips_clang_default}" CACHE FILEPATH "MIPS-enabled clang (or zig) for compiled C fixtures")
    set(XXSYMBOLS_MIPS_CLANG_ARGS "${_mips_clang_args_default}" CACHE STRING "Prefix arguments for MIPS clang (clang for Zig)")
    xxsymbols_find_test_tool(XXSYMBOLS_MIPS_LLD NAMES ld.lld HINTS ${XXSYMBOLS_TEST_LLVM_HINTS})
    set(_mips_clang "${XXSYMBOLS_MIPS_CLANG}")
    set(_mips_clang_args "${XXSYMBOLS_MIPS_CLANG_ARGS}")
    set(_mips_registered_targets "")
    if(_mips_clang AND XXSYMBOLS_MIPS_LLD)
        execute_process(COMMAND "${_mips_clang}" ${_mips_clang_args} --print-targets
            OUTPUT_VARIABLE _mips_registered_targets ERROR_QUIET TIMEOUT 180)
    endif()
    if(NOT _mips_registered_targets MATCHES "mips[ \t]+-" AND XXSYMBOLS_MIPS_ZIG AND XXSYMBOLS_MIPS_LLD)
        # A stale clang cache may name a Windows LLVM build without MIPS.
        set(_mips_clang "${XXSYMBOLS_MIPS_ZIG}")
        set(_mips_clang_args clang)
        execute_process(COMMAND "${_mips_clang}" ${_mips_clang_args} --print-targets
            OUTPUT_VARIABLE _mips_registered_targets ERROR_QUIET TIMEOUT 180)
        if(_mips_registered_targets MATCHES "mips[ \t]+-")
            message(STATUS "xxsymbols: using Zig clang for compiled MIPS fixtures")
        endif()
    endif()
    if(_mips_registered_targets MATCHES "mips[ \t]+-")
        add_custom_command(OUTPUT "${_mips_dir}/compiled/compiled.json"
            COMMAND "${Python3_EXECUTABLE}" -I -B "${CMAKE_CURRENT_SOURCE_DIR}/tests/query/mips_compile.py"
                "${_mips_dir}/compiled" "${_mips_clang}" "${XXSYMBOLS_MIPS_LLD}"
                "${_mips_clang_args}"
            DEPENDS tests/query/mips_compile.py tests/query/mips_fixture.c tests/query/mips_r6_fixture.S VERBATIM)
        add_custom_target(xxsymbols_mips_compiled_fixtures DEPENDS "${_mips_dir}/compiled/compiled.json")
        add_test(NAME xxsymbols_mips_compiler COMMAND "${CMAKE_COMMAND}" --build
            "${CMAKE_BINARY_DIR}" --config $<CONFIG> --target xxsymbols_mips_compiled_fixtures)
        set_tests_properties(xxsymbols_mips_compiler PROPERTIES RUN_SERIAL TRUE FIXTURES_SETUP mips_compiled)
        foreach(_variant static shared)
            if(TARGET xxsymbols_mips_${_variant})
                add_test(NAME xxsymbols_mips_compiled_${_variant} COMMAND "${Python3_EXECUTABLE}" -I -B
                    "${CMAKE_CURRENT_SOURCE_DIR}/tests/query/mips_compiled_oracle.py"
                    "$<TARGET_FILE:xxsymbols_mips_${_variant}>" "${XXSYMBOLS_MIPS_OBJDUMP}"
                    "${_mips_dir}/compiled" "$<TARGET_RUNTIME_DLLS:xxsymbols_mips_${_variant}>" COMMAND_EXPAND_LISTS)
                set_tests_properties(xxsymbols_mips_compiled_${_variant} PROPERTIES RUN_SERIAL TRUE FIXTURES_REQUIRED mips_compiled)
            endif()
        endforeach()
    else()
        message(STATUS "xxsymbols: compiled MIPS fixture tests skipped (no MIPS-capable clang/zig, ld.lld or llvm-objdump)")
        set(_mips_skipped xxsymbols_mips_compiler xxsymbols_mips_compiled_static)
        if(TARGET xxsymbols_mips_shared)
            list(APPEND _mips_skipped xxsymbols_mips_compiled_shared)
        endif()
        xxsymbols_skip_tests("no MIPS-capable XXSYMBOLS_MIPS_CLANG/XXSYMBOLS_MIPS_ZIG or no XXSYMBOLS_MIPS_LLD" ${_mips_skipped})
    endif()
endif()

# Decoder status and compressed-section allocation-failure coverage.
if(Python3_Interpreter_FOUND AND XXSYMBOLS_WITH_DWARF)
    set(_zstat_dir "${CMAKE_CURRENT_BINARY_DIR}/zstat-fixtures")
    add_custom_command(OUTPUT "${_zstat_dir}/gnu32le.elf"
        COMMAND "${Python3_EXECUTABLE}" -I -B "${CMAKE_CURRENT_SOURCE_DIR}/tests/query/zstat_fixtures.py" "${_zstat_dir}"
        DEPENDS tests/query/zstat_fixtures.py VERBATIM)
    add_custom_target(xxsymbols_zstat_fixtures DEPENDS "${_zstat_dir}/gnu32le.elf")
    add_executable(xxsymbols_zstat tests/query/test_zstat.c)
    target_link_libraries(xxsymbols_zstat PRIVATE ${_test_library})
    xxsymbols_warnings(xxsymbols_zstat)
    add_dependencies(xxsymbols_zstat xxsymbols_zstat_fixtures)
    if(XXSYMBOLS_OOM_TESTS)
        target_compile_definitions(xxsymbols_zstat PRIVATE XXSYM_ZSTAT_OOM)
    endif()
    if(WIN32)
        add_custom_command(TARGET xxsymbols_zstat POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different $<TARGET_RUNTIME_DLLS:xxsymbols_zstat>
                $<TARGET_FILE_DIR:xxsymbols_zstat> COMMAND_EXPAND_LISTS)
    endif()
    add_test(NAME xxsymbols_zstat COMMAND xxsymbols_zstat "${_zstat_dir}")
endif()
# Verification infrastructure (round 4): the lane-N SRM oracle from the source tree, the ctest-free module-open
# benchmark tool (tools/bench_open.c, driven by bench_open.py) and the list of tests skipped for missing tools.
set(XXSYMBOLS_LANE_N_SAMPLES_DIR "F:/ownCloud_build/CPDBRipper/samples" CACHE PATH
    "Folder with the corpus Portable PDBs of the lane-N oracle (absent: those two inputs are skipped)")
if(Python3_Interpreter_FOUND AND TARGET xxsymbols_query_lane_n)
    add_test(NAME xxsymbols_lane_n_oracle COMMAND "${Python3_EXECUTABLE}" -I -B
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/query/lane_n/run_oracle.py" --exe $<TARGET_FILE:xxsymbols_query_lane_n>
        --source "${CMAKE_CURRENT_SOURCE_DIR}" --work "${CMAKE_CURRENT_BINARY_DIR}/lane-n-oracle"
        --samples-dir "${XXSYMBOLS_LANE_N_SAMPLES_DIR}")
elseif(NOT Python3_Interpreter_FOUND)
    xxsymbols_skip_tests("Python 3 not found" xxsymbols_lane_n_oracle)
endif()
add_executable(xxsymbols_bench_open tools/bench_open.c)
target_link_libraries(xxsymbols_bench_open PRIVATE ${_test_library})
xxsymbols_warnings(xxsymbols_bench_open)
if(WIN32)
    add_custom_command(TARGET xxsymbols_bench_open POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different $<TARGET_RUNTIME_DLLS:xxsymbols_bench_open>
            $<TARGET_FILE_DIR:xxsymbols_bench_open> COMMAND_EXPAND_LISTS)
endif()

# Round 4 DWARF lane: big-endian Mach-O __zdebug_*, compressed .dwp packages,
# provider diagnostics, loose .dwo files with type units, probe cache.
if(XXSYMBOLS_WITH_DWARF)
    add_executable(xxsymbols_dwarf_r4 tests/query/dwarf_r4/test_dwarf_r4.c)
    target_link_libraries(xxsymbols_dwarf_r4 PRIVATE ${_test_library})
    xxsymbols_warnings(xxsymbols_dwarf_r4)
    if(WIN32)
        add_custom_command(TARGET xxsymbols_dwarf_r4 POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different $<TARGET_RUNTIME_DLLS:xxsymbols_dwarf_r4>
                $<TARGET_FILE_DIR:xxsymbols_dwarf_r4> COMMAND_EXPAND_LISTS)
    endif()
endif()
if(Python3_Interpreter_FOUND AND XXSYMBOLS_WITH_DWARF)
    set(_r4_src "${CMAKE_CURRENT_SOURCE_DIR}/tests/query/dwarf_r4")
    set(_r4_be_dir "${CMAKE_CURRENT_BINARY_DIR}/dwarf-r4-be")
    add_custom_command(OUTPUT "${_r4_be_dir}/be_macho.stamp"
        COMMAND "${Python3_EXECUTABLE}" -I -B "${_r4_src}/be_macho.py" "${_r4_be_dir}" "${_r4_src}/ppc32be.c"
            "${_r4_src}/ppc32be_dw4.elf" "${_r4_src}/ppc32be_dw5.elf"
        DEPENDS "${_r4_src}/be_macho.py" "${_r4_src}/ppc32be.c" "${_r4_src}/ppc32be_dw4.elf" "${_r4_src}/ppc32be_dw5.elf" VERBATIM)
    add_custom_target(xxsymbols_dwarf_r4_be_fixtures DEPENDS "${_r4_be_dir}/be_macho.stamp")
    add_dependencies(xxsymbols_dwarf_r4 xxsymbols_dwarf_r4_be_fixtures)
    foreach(_r4_dw 4 5)
        add_test(NAME xxsymbols_dwarf_r4_be_macho_dw${_r4_dw} COMMAND xxsymbols_dwarf_r4 be "${_r4_be_dir}" macho_be_ppc32be_dw${_r4_dw})
        if(TARGET xxsymbols_zdebug_macho)
            foreach(_r4_case equal corrupt)
                add_test(NAME xxsymbols_zdebug_macho_${_r4_case}_be_ppc32_dw${_r4_dw}
                    COMMAND xxsymbols_zdebug_macho ${_r4_case} "${_r4_be_dir}" macho_be_ppc32be_dw${_r4_dw})
            endforeach()
        endif()
    endforeach()
    if(XXSYMBOLS_TEST_CLANG AND TARGET xxsymbols_inline_instances_dwp_fixture)
        get_filename_component(_r4_llvm "${XXSYMBOLS_TEST_CLANG}" DIRECTORY)
        foreach(_r4_mode packages loose probe probe-backslash snapshot unit)
            add_test(NAME xxsymbols_dwarf_r4_${_r4_mode} COMMAND "${Python3_EXECUTABLE}" -I -B "${_r4_src}/dwarf_r4_split.py" ${_r4_mode}
                $<TARGET_FILE:xxsymbols_dwarf_r4> $<TARGET_FILE:xxsymbols_inline_instances> "${CMAKE_CURRENT_BINARY_DIR}"
                "${_r4_llvm}" "${_instances_dwp_dir}")
            set_tests_properties(xxsymbols_dwarf_r4_${_r4_mode} PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 1800)
        endforeach()
        set_tests_properties(xxsymbols_dwarf_r4_probe xxsymbols_dwarf_r4_probe-backslash PROPERTIES RUN_SERIAL TRUE)
    endif()
endif()

# Round-4 MIPS: calling conventions + register sets, o32 FR=1 (-mfp64) FPR
# recovery and MIPS16e/microMIPS ISA bits, on Zig-clang compiled fixtures.
if(Python3_Interpreter_FOUND AND XXSYMBOLS_MIPS_OBJDUMP AND XXSYMBOLS_MIPS_LLD AND _mips_registered_targets MATCHES "mips[ 	]+-" AND
        XXSYMBOLS_WITH_PDB AND XXSYMBOLS_WITH_DWARF AND XXSYMBOLS_WITH_SYMTAB AND XXSYMBOLS_WITH_UNWIND)
    set(_mips2_dir "${CMAKE_CURRENT_BINARY_DIR}/mips2-fixtures")
    add_custom_command(OUTPUT "${_mips2_dir}/compiled.json"
        COMMAND "${Python3_EXECUTABLE}" -I -B "${CMAKE_CURRENT_SOURCE_DIR}/tests/query/mips2_compile.py"
            "${_mips2_dir}" "${_mips_clang}" "${XXSYMBOLS_MIPS_LLD}" "${_mips_clang_args}"
        DEPENDS tests/query/mips2_compile.py tests/query/mips2_fixture.c tests/query/mips2_fr1_cfi.S
            tests/query/mips2_callsite.c tests/query/mips2_split.c VERBATIM)
    add_custom_target(xxsymbols_mips2_fixtures DEPENDS "${_mips2_dir}/compiled.json")
    add_test(NAME xxsymbols_mips2_compiler COMMAND "${CMAKE_COMMAND}" --build
        "${CMAKE_BINARY_DIR}" --config $<CONFIG> --target xxsymbols_mips2_fixtures)
    set_tests_properties(xxsymbols_mips2_compiler PROPERTIES RUN_SERIAL TRUE FIXTURES_SETUP mips2_compiled)
    set(_mips2_pdb "${CMAKE_CURRENT_SOURCE_DIR}/../../CPDBRipper/tests/data/dbg_x64.pdb")
    set(_mips2_pdb_args)
    if(EXISTS "${_mips2_pdb}")
        set(_mips2_pdb_args --pdb "${_mips2_pdb}")
    endif()
    foreach(_variant static shared)
        if(_variant STREQUAL "static")
            set(_mips2_library ${_test_library})
        elseif(TARGET xxsymbols_shared)
            set(_mips2_library xxsymbols_shared)
        else()
            continue()
        endif()
        add_executable(xxsymbols_mips2_${_variant} tests/query/test_mips2.c)
        target_link_libraries(xxsymbols_mips2_${_variant} PRIVATE ${_mips2_library})
        xxsymbols_warnings(xxsymbols_mips2_${_variant})
        add_test(NAME xxsymbols_mips2_${_variant} COMMAND "${Python3_EXECUTABLE}" -I -B
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/query/mips2_oracle.py" "$<TARGET_FILE:xxsymbols_mips2_${_variant}>"
            "${XXSYMBOLS_MIPS_OBJDUMP}" "${_mips2_dir}" ${_mips2_pdb_args}
            "$<TARGET_RUNTIME_DLLS:xxsymbols_mips2_${_variant}>" COMMAND_EXPAND_LISTS)
        set_tests_properties(xxsymbols_mips2_${_variant} PROPERTIES RUN_SERIAL TRUE FIXTURES_REQUIRED mips2_compiled)
        if(WIN32)
            add_custom_command(TARGET xxsymbols_mips2_${_variant} POST_BUILD
                COMMAND ${CMAKE_COMMAND} -E copy_if_different $<TARGET_RUNTIME_DLLS:xxsymbols_mips2_${_variant}>
                    $<TARGET_FILE_DIR:xxsymbols_mips2_${_variant}> COMMAND_EXPAND_LISTS)
        endif()
    endforeach()
elseif(XXSYMBOLS_WITH_PDB AND XXSYMBOLS_WITH_DWARF AND XXSYMBOLS_WITH_SYMTAB AND XXSYMBOLS_WITH_UNWIND)
    xxsymbols_skip_tests("MIPS-capable clang/zig, ld.lld, llvm-objdump or Python missing"
        xxsymbols_mips2_compiler xxsymbols_mips2_static xxsymbols_mips2_shared)
endif()
get_property(_xxsym_skipped_tests GLOBAL PROPERTY XXSYMBOLS_SKIPPED_TESTS)
list(REMOVE_DUPLICATES _xxsym_skipped_tests)
list(LENGTH _xxsym_skipped_tests _xxsym_skipped_count)
message(STATUS "xxsymbols: ${_xxsym_skipped_count} tests skipped for missing tools: ${_xxsym_skipped_tests}")

# Round 5 split-DWARF type units: compiled fixtures, independent oracle,
# module/ctype consumers and allocation-failure sweeps of loose/package opens.
if(Python3_Interpreter_FOUND AND XXSYMBOLS_TEST_CLANG AND XXSYMBOLS_WITH_PDB AND XXSYMBOLS_WITH_DWARF)
    add_executable(xxsymbols_dwarf_tu tests/query/dwarf_tu/test_tu.c)
    target_link_libraries(xxsymbols_dwarf_tu PRIVATE ${_test_library})
    xxsymbols_warnings(xxsymbols_dwarf_tu)
    if(XXSYMBOLS_OOM_TESTS)
        target_compile_definitions(xxsymbols_dwarf_tu PRIVATE XXSYM_TU_OOM)
    endif()
    if(WIN32)
        add_custom_command(TARGET xxsymbols_dwarf_tu POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different $<TARGET_RUNTIME_DLLS:xxsymbols_dwarf_tu>
                $<TARGET_FILE_DIR:xxsymbols_dwarf_tu> COMMAND_EXPAND_LISTS)
    endif()
    get_filename_component(_tu_llvm "${XXSYMBOLS_TEST_CLANG}" DIRECTORY)
    add_test(NAME xxsymbols_dwarf_tu COMMAND "${Python3_EXECUTABLE}" -I -B
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/query/dwarf_tu/fixtures.py" check $<TARGET_FILE:xxsymbols_dwarf_tu>
        "${CMAKE_CURRENT_BINARY_DIR}/tu-fixtures" "${_tu_llvm}")
    set_tests_properties(xxsymbols_dwarf_tu PROPERTIES TIMEOUT 1800 RUN_SERIAL TRUE SKIP_RETURN_CODE 77)
endif()

# Round 6: indexed global addresses, independent ELF data oracle, API parity.
if(Python3_Interpreter_FOUND AND XXSYMBOLS_TEST_CLANG AND XXSYMBOLS_WITH_DWARF)
    add_executable(xxsymbols_dwarf_addrx tests/query/dwarf_addrx/test_addrx.c)
    target_link_libraries(xxsymbols_dwarf_addrx PRIVATE ${_test_library})
    xxsymbols_warnings(xxsymbols_dwarf_addrx)
    if(XXSYMBOLS_OOM_TESTS)
        target_compile_definitions(xxsymbols_dwarf_addrx PRIVATE XXSYM_ADDRX_OOM)
    endif()
    if(WIN32)
        add_custom_command(TARGET xxsymbols_dwarf_addrx POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different $<TARGET_RUNTIME_DLLS:xxsymbols_dwarf_addrx>
                $<TARGET_FILE_DIR:xxsymbols_dwarf_addrx> COMMAND_EXPAND_LISTS)
    endif()
    get_filename_component(_addrx_llvm "${XXSYMBOLS_TEST_CLANG}" DIRECTORY)
    add_test(NAME xxsymbols_dwarf_addrx COMMAND "${Python3_EXECUTABLE}" -I -B
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/query/dwarf_addrx/fixtures.py" $<TARGET_FILE:xxsymbols_dwarf_addrx>
        "${CMAKE_CURRENT_BINARY_DIR}/addrx-fixtures" "${_addrx_llvm}")
    set_tests_properties(xxsymbols_dwarf_addrx PROPERTIES TIMEOUT 1800 RUN_SERIAL TRUE)
    if(XXSYMBOLS_OOM_TESTS)
        set_tests_properties(xxsymbols_dwarf_addrx PROPERTIES ENVIRONMENT "XXSYMBOLS_ADDRX_OOM=1")
    endif()
endif()

# Round 8: CPython .pyc provider (src/pyc). Fixtures and oracles are real
# compiler output committed with tests/query/pyc/make_oracle.py; no Python
# is needed at test time.
if(XXSYMBOLS_WITH_PYTHON)
    add_executable(xxsymbols_pyc tests/query/pyc/test_pyc.c)
    target_link_libraries(xxsymbols_pyc PRIVATE ${_test_library} xxbyte::xxbyte)
    xxsymbols_warnings(xxsymbols_pyc)
    if(WIN32)
        add_custom_command(TARGET xxsymbols_pyc POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different $<TARGET_RUNTIME_DLLS:xxsymbols_pyc>
                $<TARGET_FILE_DIR:xxsymbols_pyc> COMMAND_EXPAND_LISTS)
    endif()
    set(_pyc_dir "${CMAKE_CURRENT_SOURCE_DIR}/tests/query/pyc")
    foreach(_pyc_release 310 311 312 313)
        add_test(NAME xxsymbols_pyc_${_pyc_release} COMMAND xxsymbols_pyc check
            "${_pyc_dir}/fixture.cpython-${_pyc_release}.oracle.txt" "${_pyc_dir}/fixture.cpython-${_pyc_release}.pyc")
    endforeach()
    add_test(NAME xxsymbols_pyc_negative COMMAND xxsymbols_pyc negative "${_pyc_dir}/fixture.cpython-313.pyc"
        "${_pyc_dir}/fixture.py" $<TARGET_FILE:xxsymbols_pyc>)
    if(XXSYMBOLS_OOM_TESTS)
        target_compile_definitions(xxsymbols_pyc PRIVATE PYC_OOM)
        foreach(_pyc_release 310 313)
            add_test(NAME xxsymbols_pyc_oom_${_pyc_release} COMMAND xxsymbols_pyc oom
                "${_pyc_dir}/fixture.cpython-${_pyc_release}.pyc")
        endforeach()
    endif()
endif()

# The minimal Python-only consumer (tests/minimal-pyc-consumer): its own build of a PYTHON-only xxsymbols over a
# reduced xxfclib (CXPythonDecompiler's bytecode profile, and the reader-less core profile). Each takes minutes,
# so the tests are opt-in.
option(XXSYMBOLS_TEST_MINIMAL_CONSUMER "Build and run tests/minimal-pyc-consumer (PYTHON-only xxsymbols over a reduced xxfclib)" OFF)
if(XXSYMBOLS_TEST_MINIMAL_CONSUMER)
    foreach(_profile bytecode core)
        add_test(NAME xxsymbols_minimal_pyc_consumer_${_profile} COMMAND "${CMAKE_COMMAND}"
            "-DSOURCE=${CMAKE_CURRENT_SOURCE_DIR}/tests/minimal-pyc-consumer"
            "-DBINARY=${CMAKE_CURRENT_BINARY_DIR}/minimal-pyc-consumer-${_profile}" "-DGENERATOR=${CMAKE_GENERATOR}"
            "-DMAKE_PROGRAM=${CMAKE_MAKE_PROGRAM}" "-DC_COMPILER=${CMAKE_C_COMPILER}" -DCONFIG=$<CONFIG> -DPROFILE=${_profile}
            "-DCDISASM_DIR=${XXFC_CDISASM_DIR}" -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/minimal-pyc-consumer/run.cmake")
        set_tests_properties(xxsymbols_minimal_pyc_consumer_${_profile} PROPERTIES TIMEOUT 3600 RUN_SERIAL TRUE LABELS consumer)
    endforeach()
endif()

# White-box tests compile library sources (src/query/..., src/adapters/...) into themselves: give every test
# executable of this directory the library's backend definitions so those copies match the compiled backends.
get_property(_xxsymbols_test_targets DIRECTORY PROPERTY BUILDSYSTEM_TARGETS)
foreach(_xxsymbols_test_target IN LISTS _xxsymbols_test_targets)
    get_target_property(_xxsymbols_test_type ${_xxsymbols_test_target} TYPE)
    if(_xxsymbols_test_type STREQUAL "EXECUTABLE")
        target_compile_definitions(${_xxsymbols_test_target} PRIVATE ${_backend_defs})
    endif()
endforeach()
