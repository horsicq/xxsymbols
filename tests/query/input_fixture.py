# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
"""Keep the managed companion-sharing fixture independent of recorded paths."""
from pathlib import Path
import sys

source, dest = map(Path, sys.argv[1:])
dest.mkdir(parents=True, exist_ok=True)
data = bytearray((source / 'portable-debug.dll').read_bytes())
start = data.index(b'RSDS') + 24
end = data.index(0, start)
name = b'portable-debug.pdb'
assert len(name) <= end - start
data[start:end] = name + bytes(end - start - len(name))
(dest / 'portable-debug.dll').write_bytes(data)
(dest / 'portable-debug.pdb').write_bytes((source / 'portable-debug.pdb').read_bytes())
