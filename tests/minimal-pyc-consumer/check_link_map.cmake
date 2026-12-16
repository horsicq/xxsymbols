# Fails when the link map of minimal_pyc_consumer names an object of an xxfclib
# reader that a PYTHON-only xxsymbols must not need: PDB, DWARF, ELF, Mach-O,
# PE, the query readers or the content detector.
if(NOT EXISTS "${MAP}")
    message(FATAL_ERROR "link map ${MAP} not found")
endif()
file(STRINGS "${MAP}" _lines REGEX "\\.obj")
set(_objects)
foreach(_line IN LISTS _lines)
    if(_line MATCHES "([A-Za-z0-9_]+)\\.c\\.obj")
        list(APPEND _objects "${CMAKE_MATCH_1}")
    elseif(_line MATCHES "([A-Za-z0-9_]+)\\.obj")
        list(APPEND _objects "${CMAKE_MATCH_1}")
    endif()
endforeach()
list(REMOVE_DUPLICATES _objects)
set(_bad)
foreach(_object IN LISTS _objects)
    if(_object MATCHES "^xx_(dwarf|microsoft_pdb|query_|elf|macho|pe|format_detect|detect)" OR
       (_object MATCHES "^xxsym_(pdb|dwarf|pe|symtab|portable|unwind_query|native_image|session|ctype_header)" AND
        NOT _object MATCHES "_absent$"))
        list(APPEND _bad "${_object}")
    endif()
endforeach()
list(LENGTH _objects _count)
if(_bad)
    message(FATAL_ERROR "reader objects linked: ${_bad}")
endif()
message(STATUS "link map: ${_count} objects, no PDB/DWARF/ELF/Mach-O/PE reader or detector object")
