"""Build real optimized MIPS C fixtures offline using a configured clang.

Unlike the model generator this must fail if the compiler lacks MIPS.
"""
from pathlib import Path
import json
import os
import subprocess
import sys

NO_WINDOW = getattr(subprocess, 'DETACHED_PROCESS', 0)

def main():
    out, clang, linker = map(Path, sys.argv[1:4])
    prefix=[part for arg in sys.argv[4:] for part in arg.split(';') if part]
    # Avoid slow demand paging of a cold Windows tool image.
    clang.read_bytes()
    linker.read_bytes()
    out.mkdir(parents=True,exist_ok=True)
    source = Path(__file__).with_name('mips_fixture.c')
    env=dict(os.environ,ZIG_LOCAL_CACHE_DIR=str(out/'cache-local'),ZIG_GLOBAL_CACHE_DIR=str(out/'cache-global'))
    targets = [('o32be','mips-linux-gnu'),('o32le','mipsel-linux-gnu'),
               ('n64le','mips64el-linux-gnuabi64'),('n64be','mips64-linux-gnuabi64'),
               ('n32le','mips64el-linux-gnuabin32'),('n32be','mips64-linux-gnuabin32')]
    results = []
    targets += [('r6o32le','mipsel-linux-gnu'),('r6n64le','mips64el-linux-gnuabi64')]
    for name,target in targets:
        obj, shared = out/(name+'.o'), out/(name+'.so')
        args = [str(clang),*prefix,'-target',target,'-g','-gdwarf-4','-O1','-fPIC','-fno-omit-frame-pointer',
                '-fno-unwind-tables','-fno-asynchronous-unwind-tables','-c',str(source),'-o',str(obj)]
        r6=name.startswith('r6')
        if r6:
            args[args.index(str(source))]=str(source.with_name('mips_r6_fixture.S'))
            args.insert(-4,'-mips64r6' if '64' in target else '-mips32r6')
        try:
            result = subprocess.run(args,capture_output=True,timeout=60,creationflags=NO_WINDOW,env=env)
        except (OSError,subprocess.TimeoutExpired) as error:
            print('MIPS_COMPILED_FIXTURES: BLOCKED '+target+' '+str(error))
            return 1
        (out/(name+'-compile.log')).write_bytes(result.stdout+result.stderr)
        if result.returncode:
            print('MIPS_COMPILED_FIXTURES: BLOCKED '+target+' '+result.stderr.decode(errors='replace'))
            return 1
        result=subprocess.run([str(linker),'-shared',str(obj),'-o',str(shared)],capture_output=True,timeout=60,creationflags=NO_WINDOW,env=env)
        (out/(name+'-link.log')).write_bytes(result.stdout+result.stderr)
        if result.returncode:
            print('MIPS_COMPILED_FIXTURES: link failed '+name+' '+result.stderr.decode(errors='replace'))
            return result.returncode
        results.append(dict(target=target,object=obj.name,shared=shared.name,unwind_only=r6))
    (out/'compiled.json').write_text(json.dumps(results,indent=2))
    print('MIPS_COMPILED_FIXTURES: targets=8 objects=8 shared=8 R6=2 n32_byte_orders=2')
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
