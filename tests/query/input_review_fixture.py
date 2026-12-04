# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
"""Deterministic shared-image review fixtures; writes only to the build tree."""
from pathlib import Path
import importlib.util
import os
import struct
import sys

source, review, dest = map(Path, sys.argv[1:])
dest.mkdir(parents=True, exist_ok=True)
spec = importlib.util.spec_from_file_location('fixtures', source / 'lane_s/review_fixtures.py')
f = importlib.util.module_from_spec(spec)
spec.loader.exec_module(f)
for name, data in [('distinct-a.bin', b'first'), ('distinct-b.bin', b'other'),
                   ('changing.bin', bytes(3 * 1048576))]:
    (dest / name).write_bytes(data)
link = dest / 'hard-link.bin'
if link.exists(): link.unlink()
os.link(dest / 'distinct-a.bin', link)
deep = dest
for _ in range(7): deep /= 'long-path-component-0123456789abcdef'
deep.mkdir(parents=True, exist_ok=True)
(deep / 'input.bin').write_bytes(b'long path')
(deep / 'input.bin.exe').write_bytes((review / 'frame-x86.exe').read_bytes())
(dest / 'long-path.txt').write_text(str(deep / 'input.bin'), encoding='utf-8')
# The explicit ACP spelling must decode to exactly the same Windows path as xx_io.
if os.name == 'nt':
    try:
        ansi = b'ansi-\xe9.pdb'.decode('mbcs')
        (dest / ansi).write_bytes((source / 'lane_n/portable-debug.pdb').read_bytes())
    except UnicodeDecodeError:
        pass
pe = bytearray((review / 'frame-x86.exe').read_bytes())
start = pe.index(b'RSDS') + 24
end = pe.index(0, start)
path = b'C:\\missing-\xe9\\absent.pdb'
assert len(path) <= end - start
pe[start:end] = path + bytes(end - start - len(path))
(dest / 'invalid-codeview.exe').write_bytes(pe)
# 48 independent split CUs. Their raw ELF snapshots must never accumulate.
count = 48
sk_abbrev = f.abbrev(1, 0x4a, 0, [(0x76, 8), (0x11, 1), (0x1b, 8)]) + b'\0'
sp_abbrev = (f.abbrev(1, 0x11, 1, []) + f.abbrev(2, 0x2e, 0, [(3, 8), (0x11, 1), (0x12, 6)]) + b'\0')
skeletons = []
for i in range(count):
    identity = 0x1234567800000000 + i
    address = 0x1000 + i * 0x20
    dwo = dest / ('part-%02d.dwo' % i)
    body = b'\1\2' + ('split_%02d' % i).encode() + b'\0' + struct.pack('<QI', address, 0x10) + b'\0'
    dwo.write_bytes(f.elf([f.sec('.debug_info.dwo', f.unit(body, 5, 5, identity)),
                           f.sec('.debug_abbrev.dwo', sp_abbrev), f.sec('.padding', bytes(65536))]))
    body = b'\1' + str(dwo).encode() + b'\0' + struct.pack('<Q', address) + str(dest).encode() + b'\0'
    skeletons.append(f.unit(body, 5, 4, identity))
(dest / 'many-dwo.elf').write_bytes(f.elf([f.sec('.text', bytes(count * 0x20), flags=6, address=0x1000),
    f.sec('.debug_info', b''.join(skeletons)), f.sec('.debug_abbrev', sk_abbrev)]))
(dest / 'generated.stamp').write_text('48\n')
