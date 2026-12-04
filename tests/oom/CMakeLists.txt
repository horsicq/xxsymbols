# Allocation-failure (OOM) regression tests; added by XXSYMBOLS_OOM_TESTS=ON.
# Test-only: replaces xxfclib's allocator (memory.c) and wraps pdbripperc, so this
# configuration must live in its own build folder. See README.md.

if(NOT WIN32 OR NOT MSVC)
    message(FATAL_ERROR "XXSYMBOLS_OOM_TESTS needs MSVC on Windows (memory.c uses dllexport/dbghelp, the wrappers /FI)")
endif()
if(NOT XXSYMBOLS_BUILD_TESTS)
    message(FATAL_ERROR "XXSYMBOLS_OOM_TESTS needs XXSYMBOLS_BUILD_TESTS=ON")
endif()
if(NOT XXSYMBOLS_BUILD_FRONTENDS OR NOT TARGET pdbripperc)
    message(FATAL_ERROR "XXSYMBOLS_OOM_TESTS needs XXSYMBOLS_BUILD_FRONTENDS=ON (the tests wrap pdbripperc)")
endif()
if(NOT TARGET pdbripper)
    message(FATAL_ERROR "XXSYMBOLS_OOM_TESTS needs CPDBRIPPER_BUILD_GUI=ON (pdb_gui_oom reuses the GUI job sources)")
endif()

# The xxfclib target whose allocator is replaced: it must be built here, as a DLL.
set(_oom_fc "${XXSYMBOLS_XXFCLIB_TARGET}")
get_target_property(_oom_alias "${_oom_fc}" ALIASED_TARGET)
if(_oom_alias)
    set(_oom_fc "${_oom_alias}")
endif()
get_target_property(_oom_fc_imported "${_oom_fc}" IMPORTED)
get_target_property(_oom_fc_type "${_oom_fc}" TYPE)
if(_oom_fc_imported OR NOT _oom_fc_type STREQUAL "SHARED_LIBRARY")
    message(FATAL_ERROR "XXSYMBOLS_OOM_TESTS needs xxfclib built from source as a shared library in this tree")
endif()
get_target_property(_oom_fc_dir "${_oom_fc}" SOURCE_DIR)
get_target_property(_oom_pdbc_dir pdbripperc SOURCE_DIR)
get_target_property(_oom_gui_dir pdbripper SOURCE_DIR)
set(_oom_data "${_oom_pdbc_dir}/tests/data")
set(_oom_pdb_dir "${xxsymbols_SOURCE_DIR}/src/pdb")
set(_oom_dir "${CMAKE_CURRENT_SOURCE_DIR}")
foreach(_oom_file "${_oom_fc_dir}/src/memory/xx_memory.c" "${_oom_fc_dir}/src/memory/platforms/xx_memory_windows.c"
        "${_oom_gui_dir}/gui_jobs.c" "${_oom_gui_dir}/gui_util.c" "${XXWIDGETS_SOURCE_DIR}/include"
        "${_oom_data}/dbg_x64.pdb" "${_oom_data}/bom2.pdb" "${_oom_data}/nest_20.pdb")
    if(NOT EXISTS "${_oom_file}")
        message(FATAL_ERROR "XXSYMBOLS_OOM_TESTS: missing ${_oom_file}")
    endif()
endforeach()
find_package(Python3 REQUIRED COMPONENTS Interpreter)

# 1. Instrumented allocator: memory.c includes the real xx_memory.c under other names
#    and exports oom_* hooks; xx_rt_* are renamed in the Windows platform source.
get_target_property(_oom_fc_sources "${_oom_fc}" SOURCES)
list(FILTER _oom_fc_sources EXCLUDE REGEX "(^|/)xx_memory[.]c$")
set_property(TARGET "${_oom_fc}" PROPERTY SOURCES "${_oom_fc_sources}")
target_sources("${_oom_fc}" PRIVATE "${_oom_dir}/memory.c")
set_property(SOURCE "${_oom_dir}/memory.c" TARGET_DIRECTORY "${_oom_fc}" APPEND PROPERTY
    COMPILE_DEFINITIONS "OOM_MEMORY_SOURCE=\"${_oom_fc_dir}/src/memory/xx_memory.c\"")
set_property(SOURCE "${_oom_fc_dir}/src/memory/platforms/xx_memory_windows.c" TARGET_DIRECTORY "${_oom_fc}" APPEND PROPERTY
    COMPILE_DEFINITIONS xx_rt_malloc=oom_real_rt_malloc xx_rt_calloc=oom_real_rt_calloc
    xx_rt_realloc=oom_real_rt_realloc xx_rt_free=oom_real_rt_free)
# Count actual nonempty line-table parses in the instrumented reader only.
set_property(SOURCE "${_oom_fc_dir}/src/formats/executable/dwarf/xx_dwarf.c" TARGET_DIRECTORY "${_oom_fc}" APPEND PROPERTY
    COMPILE_DEFINITIONS XXFC_DWARF_TEST_HOOKS)
# Symbols for OOM_TRACE stack traces.
target_compile_options("${_oom_fc}" PRIVATE /Zi)
target_link_options("${_oom_fc}" PRIVATE /DEBUG /MAP)

function(xxsymbols_oom_copy_dlls target)
    add_custom_command(TARGET ${target} POST_BUILD COMMAND ${CMAKE_COMMAND} -E copy_if_different
        $<TARGET_RUNTIME_DLLS:${target}> $<TARGET_FILE_DIR:${target}> COMMAND_EXPAND_LISTS)
endfunction()

# 2. Frontends: pdbripperc with CRT allocations routed to the hooks; the real GUI
#    worker/document lifecycle without windows (pdb_gui_oom).
target_compile_definitions(pdbripperc PRIVATE main=oom_original_main)
target_sources(pdbripperc PRIVATE "${_oom_dir}/console.c")
set_property(SOURCE "${_oom_dir}/console.c" TARGET_DIRECTORY pdbripperc APPEND PROPERTY COMPILE_DEFINITIONS OOM_WRAPPER)
target_compile_options(pdbripperc PRIVATE "/FI${_oom_dir}/plain.h" /Zi)
target_link_options(pdbripperc PRIVATE /DEBUG /MAP)

add_executable(pdb_gui_oom gui.c "${_oom_gui_dir}/gui_jobs.c" "${_oom_gui_dir}/gui_util.c")
target_include_directories(pdb_gui_oom PRIVATE "${_oom_gui_dir}" "${XXWIDGETS_SOURCE_DIR}/include")
target_compile_definitions(pdb_gui_oom PRIVATE PDBRIPPER_GUI_VERSION="1.0.0")
target_compile_options(pdb_gui_oom PRIVATE "/FI${_oom_dir}/plain.h" /Zi)
target_link_libraries(pdb_gui_oom PRIVATE xxsymbols::xxsymbols shell32)
target_link_options(pdb_gui_oom PRIVATE /DEBUG /MAP)
cpdbripper_warnings(pdb_gui_oom)
xxsymbols_oom_copy_dlls(pdb_gui_oom)

# 3. White-box API harnesses (the real writer/reader sources compiled in).
add_executable(pdb_oom_review review.c)
add_executable(pdb_oom_review2 review2.c)
add_executable(pdb_oom_review4 review4.c)
target_compile_definitions(pdb_oom_review2 PRIVATE
    "OOM_PDB_SOURCE=\"${_oom_fc_dir}/src/formats/executable/microsoft_pdb/xx_microsoft_pdb.c\""
    "OOM_PDB_SRCS_SOURCE=\"${_oom_fc_dir}/src/formats/executable/microsoft_pdb/xx_microsoft_pdb_srcs.c\""
    "OOM_PDB_SYMS_SOURCE=\"${_oom_fc_dir}/src/formats/executable/microsoft_pdb/xx_microsoft_pdb_syms.c\""
    "OOM_PDB_ELEM_SOURCE=\"${_oom_pdb_dir}/xxsym_pdb_elem.c\"")
foreach(_oom_target pdb_oom_review pdb_oom_review2 pdb_oom_review4)
    target_link_libraries(${_oom_target} PRIVATE xxsymbols::xxsymbols)
    target_include_directories(${_oom_target} PRIVATE "${_oom_pdb_dir}")
    xxsymbols_warnings(${_oom_target})
    xxsymbols_oom_copy_dlls(${_oom_target})
endforeach()

# 4. Tests (sequential sweeps; work folders under this build folder).
set(_oom_work "${CMAKE_CURRENT_BINARY_DIR}")
add_test(NAME pdb_oom_regression COMMAND "${Python3_EXECUTABLE}" -I "${_oom_dir}/sweep.py"
    --exe "$<TARGET_FILE:pdbripperc>" --gui "$<TARGET_FILE:pdb_gui_oom>" --work "${_oom_work}/oom-regression"
    --regression --data-dir "${_oom_data}")
set_tests_properties(pdb_oom_regression PROPERTIES TIMEOUT 3600)
add_test(NAME pdb_oom_review_regression COMMAND "${Python3_EXECUTABLE}" -I "${_oom_dir}/review_sweep.py"
    --exe "$<TARGET_FILE:pdb_oom_review>" --work "${_oom_work}/oom-review-regression" --data-dir "${_oom_data}"
    --runtime --max-n 64 --cases 20,21,22,23,24,25,26,27,28,29,100,101,102,103,104,105,106,107,110,111,201,202,207,210,300,308,309)
set_tests_properties(pdb_oom_review_regression PROPERTIES TIMEOUT 1200)
add_test(NAME pdb_oom_review2_regression COMMAND "${Python3_EXECUTABLE}" -I "${_oom_dir}/review2_sweep.py"
    --exe "$<TARGET_FILE:pdb_oom_review2>" --out "${_oom_work}/oom-review2-regression" --data-dir "${_oom_data}")
set_tests_properties(pdb_oom_review2_regression PROPERTIES TIMEOUT 1200)
add_test(NAME pdb_oom_review4_regression COMMAND "${Python3_EXECUTABLE}" -I "${_oom_dir}/review4_sweep.py"
    --exe "$<TARGET_FILE:pdb_oom_review4>" --out "${_oom_work}/oom-review4-regression" --data-dir "${_oom_data}")
set_tests_properties(pdb_oom_review4_regression PROPERTIES TIMEOUT 1200)
add_test(NAME pdb_oom_review5_regression COMMAND "${Python3_EXECUTABLE}" -I "${_oom_dir}/review5_sweep.py"
    --exe "$<TARGET_FILE:pdb_oom_review4>" --out "${_oom_work}/oom-review5-regression" --data-dir "${_oom_data}"
    --dense 64 --samples 8)
set_tests_properties(pdb_oom_review5_regression PROPERTIES TIMEOUT 1200)
set_tests_properties(pdb_oom_regression pdb_oom_review_regression pdb_oom_review2_regression
    pdb_oom_review4_regression pdb_oom_review5_regression PROPERTIES LABELS oom)
