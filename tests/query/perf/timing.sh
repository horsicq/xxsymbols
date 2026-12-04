#!/bin/sh
# Interleaved timing reps: before rep k, then after rep k, for k = 1..REPS.
# usage: timing.sh <before.exe> <after.exe> <out-dir> [reps]
P=$(dirname "$0")
REPS=${4:-5}
CASES=pdb_xbv_x86,pdb_xarc_x64,pdb_xbv_pdbonly,pdb_clang_x86,portable_pdb,elf_zig_o,elf_go_amd64,elf_dw5_o2_so,elf_dw4_o2_so,mingw_dw4_o2,mingw_dw5_o0,macho_arm64_o2,pe_go_windows
MULTI=pdb_xbv_x86,pdb_xarc_x64,pdb_xbv_pdbonly
k=1
while [ $k -le $REPS ]; do
    python -I "$P/run.py" "$1" "$3" ${5:-before} --reps 1 --no-dump --cases $CASES --multi $MULTI
    python -I "$P/run.py" "$2" "$3" ${6:-after} --reps 1 --no-dump --cases $CASES --multi $MULTI
    k=$((k + 1))
done
