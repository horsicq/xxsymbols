"""Build the round-4 MIPS fixtures offline with a MIPS-capable clang (Zig).

o32 FR=0/FR=1 in both byte orders, n32, n64, microMIPS and MIPS16e, each as
an object and a shared library. ELF32 o64/EABI32/EABI64 copies change only
e_flags of the o32 object (LLVM has no o64/EABI code generation): those are
metadata-only fixtures (classification), not argument-allocation evidence.
Also: an FR=1 CFI edge-case assembly file (both byte orders), FR=0/FR=1
caller/callee shared objects for cross-module call-site values, and a
two-unit -gsplit-dwarf shared object re-flagged as EABI32 and o64.
"""
from pathlib import Path
import json
import os
import subprocess
import sys

NO_WINDOW = getattr(subprocess, 'DETACHED_PROCESS', 0)

TARGETS = [
    # name, triple, extra flags, calling convention, machine, address size
    ('o32le', 'mipsel-linux-gnu', ['-mips32r2'], 'O32', 5, 4),
    ('o32be', 'mips-linux-gnu', ['-mips32r2'], 'O32', 5, 4),
    ('fp64le', 'mipsel-linux-gnu', ['-mips32r2', '-mfp64'], 'O32', 5, 4),
    ('fp64be', 'mips-linux-gnu', ['-mips32r2', '-mfp64'], 'O32', 5, 4),
    ('n32le', 'mips64el-linux-gnuabin32', [], 'N32', 6, 4),
    ('n64be', 'mips64-linux-gnuabi64', [], 'N64', 6, 8),
    ('mmle', 'mipsel-linux-gnu', ['-mips32r2', '-mmicromips', '-DMIPS2_NO_FP'], 'O32', 5, 4),
    ('m16le', 'mipsel-linux-gnu', ['-mips32r2', '-mips16', '-DMIPS2_NO_FP'], 'O32', 5, 4),
]
# e_flags EF_MIPS_ABI field patches of the o32 little-endian object (metadata only).
PATCHES = [('o64le', 0x2000, 'O64', 6, 4), ('eabi32le', 0x3000, 'EABI', 5, 4), ('eabi64le', 0x4000, 'EABI', 6, 4)]


FLAGS = ['-g', '-gdwarf-4', '-O1', '-fPIC', '-fno-omit-frame-pointer', '-fno-unwind-tables',
         '-fno-asynchronous-unwind-tables']


def run(args, log, env, cwd=None):
    try:
        result = subprocess.run([str(a) for a in args], capture_output=True, timeout=120, creationflags=NO_WINDOW,
                                env=env, cwd=cwd)
    except (OSError, subprocess.TimeoutExpired) as error:
        print('MIPS2_FIXTURES: BLOCKED ' + log.name + ' ' + str(error))
        return 1
    log.write_bytes(result.stdout + result.stderr)
    if result.returncode:
        print('MIPS2_FIXTURES: BLOCKED ' + log.name + ' ' + result.stderr.decode(errors='replace'))
    return result.returncode


def patch_flags(path, dest, abi):
    data = bytearray(path.read_bytes())
    assert data[4] == 1 and data[5] == 1
    flags = int.from_bytes(data[36:40], 'little')
    data[36:40] = ((flags & ~0xf020) | abi).to_bytes(4, 'little')
    dest.write_bytes(bytes(data))


def main():
    out, clang, linker = map(Path, sys.argv[1:4])
    prefix = [part for arg in sys.argv[4:] for part in arg.split(';') if part]
    clang.read_bytes()
    linker.read_bytes()
    out.mkdir(parents=True, exist_ok=True)
    here = Path(__file__).parent
    source = here / 'mips2_fixture.c'
    env = dict(os.environ, ZIG_LOCAL_CACHE_DIR=str(out / 'cache-local'), ZIG_GLOBAL_CACHE_DIR=str(out / 'cache-global'))
    cc_ = [clang, *prefix]
    results = []
    for name, target, extra, cc, machine, size in TARGETS:
        obj, shared = out / (name + '.o'), out / (name + '.so')
        if run([*cc_, '-target', target, *extra, *FLAGS, '-c', source, '-o', obj], out / (name + '-compile.log'), env) or \
           run([linker, '-shared', obj, '-o', shared], out / (name + '-link.log'), env):
            return 1
        for path in (obj, shared):
            results.append(dict(name=path.name, base=name, cc=cc, machine=machine, size=size, compiled=True,
                                big=not target.startswith('mipsel') and not target.startswith('mips64el')))
    for name, abi, cc, machine, size in PATCHES:
        patch_flags(out / 'o32le.o', out / (name + '.o'), abi)
        results.append(dict(name=name + '.o', base=name, cc=cc, machine=machine, size=size, big=False, compiled=False))
    # FR=1 CFI edge cases (assembly).
    extra = []
    for name, target in (('fr1cfile', 'mipsel-linux-gnu'), ('fr1cfibe', 'mips-linux-gnu')):
        obj, shared = out / (name + '.o'), out / (name + '.so')
        if run([*cc_, '-target', target, '-mips32r2', '-mfp64', '-c', here / 'mips2_fr1_cfi.S', '-o', obj],
               out / (name + '-compile.log'), env) or run([linker, '-shared', obj, '-o', shared], out / (name + '-link.log'), env):
            return 1
        extra.append(dict(kind='fr1cfi', name=shared.name, big=target == 'mips-linux-gnu'))
    # Cross-module call-site values: callee and caller with FR=0 and FR=1.
    for role, define in (('callee', []), ('caller', ['-DMIPS2_CALLER'])):
        for mode, fp in (('fr0', '-mfp32'), ('fr1', '-mfp64')):
            name = 'cs_%s_%s' % (role, mode)
            obj, shared = out / (name + '.o'), out / (name + '.so')
            if run([*cc_, '-target', 'mipsel-linux-gnu', '-mips32r2', fp, *define, '-g', '-gdwarf-4', '-O2', '-fPIC',
                    '-fno-unwind-tables', '-fno-asynchronous-unwind-tables', '-c', here / 'mips2_callsite.c', '-o', obj],
                   out / (name + '-compile.log'), env) or \
               run([linker, '-shared', obj, '-o', shared], out / (name + '-link.log'), env):
                return 1
    for callee in ('fr0', 'fr1'):
        for caller in ('fr0', 'fr1'):
            extra.append(dict(kind='callsite', callee='cs_callee_%s.so' % callee, caller='cs_caller_%s.so' % caller,
                              callee_fr1=callee == 'fr1', caller_fr1=caller == 'fr1'))
    # Two-unit split DWARF; .dwo names are relative to the compile directory.
    objects = []
    for unit, define in ((source, ['-DMIPS2_NO_FP']), (here / 'mips2_split.c', [])):
        obj = 'split_' + unit.stem + '.o'
        if run([*cc_, '-target', 'mipsel-linux-gnu', '-mips32r2', *define, *FLAGS, '-gsplit-dwarf', '-c', unit, '-o', obj],
               out / ('split_' + unit.stem + '-compile.log'), env, cwd=out):
            return 1
        objects.append(out / obj)
    if run([linker, '-shared', *objects, '-o', out / 'split_o32le.so'], out / 'split-link.log', env):
        return 1
    for name, abi, cc, machine, size in (('split_eabi32le', 0x3000, 'EABI', 5, 4), ('split_o64le', 0x2000, 'O64', 6, 4)):
        patch_flags(out / 'split_o32le.so', out / (name + '.so'), abi)
        results.append(dict(name=name + '.so', base=name, cc=cc, machine=machine, size=size, big=False,
                            compiled=False, split=True))
    (out / 'compiled.json').write_text(json.dumps(results, indent=2))
    (out / 'extra.json').write_text(json.dumps(extra, indent=2))
    print('MIPS2_FIXTURES: compiled=%d objects+shared=%d abi_patches=%d fr1_cfi=2 callsite_objects=4 split_patches=2'
          % (len(TARGETS), 2 * len(TARGETS), len(PATCHES)))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
