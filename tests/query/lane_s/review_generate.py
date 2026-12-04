# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
"""Generate review data in the build tree; record optional compiler absence."""
import argparse
import os
from pathlib import Path
import subprocess

from review_fixtures import generate


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=Path)
    parser.add_argument("compiler")
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    generate(output)
    if os.name != 'nt':
        (output / "generated.stamp").write_text("generated\n", encoding="utf-8")
        return 0
    ready = output / "compiled.ready"
    ready.unlink(missing_ok=True)
    source = Path(__file__).with_name("fixture.c")
    command = [args.compiler, "/nologo", "/std:c11", "/W4", "/WX", "/Zi", "/O2", "/Gy",
               "/D_CRT_SECURE_NO_WARNINGS", str(source), "/Fo" + str(output / "fixture.obj"),
               "/Fd" + str(output / "fixture_compiler.pdb"), "/Fe" + str(output / "fixture.exe"),
               "/link", "/DEBUG", "/OPT:ICF", "/INCREMENTAL:NO", "/PDB:" + str(output / "fixture.pdb")]
    try:
        result = subprocess.run(command, cwd=output, capture_output=True, timeout=180,
                                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        (output / "compile.log").write_bytes(result.stdout + result.stderr)
        if result.returncode == 0:
            ready.write_text("ready\n", encoding="utf-8")
        else:
            print("Review compiled fixture unavailable; dependent cases will skip.")
    except (OSError, subprocess.TimeoutExpired) as error:
        (output / "compile.log").write_text(str(error), encoding="utf-8")
        print("Review compiler unavailable; dependent cases will skip.")
    # A CRT-free x86 PE/PDB supplies actual compiler-generated frame data for
    # the integration test. The x64-hosted MSVC cross compiler shares includes.
    cross = Path(args.compiler).parent.parent / "x86/cl.exe"
    source = Path(__file__).parents[1] / "integration_fixture.c"
    (output / "frame.ready").unlink(missing_ok=True)
    (output / "frame-x86.exe").unlink(missing_ok=True)
    command = [str(cross), "/nologo", "/std:c11", "/W4", "/WX", "/Zi", "/O2", "/Oy", "/GS-", "/Zl",
               str(source), "/Fo" + str(output / "frame-x86.obj"), "/Fd" + str(output / "frame-compiler.pdb"),
               "/Fe" + str(output / "frame-x86.exe"), "/link", "/DEBUG:FULL", "/NODEFAULTLIB", "/MACHINE:X86",
               "/ENTRY:entry", "/SUBSYSTEM:CONSOLE", "/INCREMENTAL:NO", "/OPT:NOREF",
               "/PDB:" + str(output / "frame-x86.pdb")]
    try:
        result = subprocess.run(command, cwd=output, capture_output=True, timeout=180,
                                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        (output / "frame-compile.log").write_bytes(result.stdout + result.stderr)
        if result.returncode == 0:
            (output / "frame.ready").write_text("ready\n", encoding="utf-8")
    except (OSError, subprocess.TimeoutExpired) as error:
        (output / "frame-compile.log").write_text(str(error), encoding="utf-8")
    (output / "generated.stamp").write_text("generated\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
