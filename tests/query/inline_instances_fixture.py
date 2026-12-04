# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
"""Two CUs sharing foo's abstract origin, six copies including two nested."""
from pathlib import Path
import struct as s
import sys
def u(n):
    out=bytearray()
    while True:
        b=n&127; n>>=7; out.append(b|(128 if n else 0))
        if not n: return bytes(out)
def ab(code,tag,kids,attrs):
    return u(code)+u(tag)+bytes([kids])+b''.join(u(a)+u(f) for a,f in attrs)+b'\0\0'
abbrev=ab(1,0x11,1,[(3,8)])
abbrev+=ab(2,0x2e,1,[(3,8),(0x11,1),(0x12,6)])
abbrev+=ab(3,0x2e,0,[(3,8),(0x20,0xb)])
abbrev+=ab(4,0x1d,0,[(0x31,0x10),(0x11,1),(0x12,6),(0x59,0xb)])
abbrev+=ab(5,0x1d,1,[(0x31,0x10),(0x11,1),(0x12,6),(0x59,0xb)])
abbrev+=ab(6,0x2e,0,[(0x31,0x10),(0x11,1),(0x12,6)])+b'\0'
def unit(name,pc,first=False):
    body=bytearray(s.pack('<HI B',4,0,8)+b'\1'+name.encode()+b'\0')
    if first:
        global foo,wrapper
        foo=4+len(body); body+=b'\3foo\0\3'
        wrapper=4+len(body); body+=b'\3wrapper\0\3'
    body+=b'\2host_'+name.encode()+b'\0'+s.pack('<QI',pc,0x80)
    for off in [0x10,0x30]:
        body+=b'\4'+s.pack('<IQIB',foo,pc+off,0x10,10+off)
    body+=b'\5'+s.pack('<IQIB',wrapper,pc+0x50,0x20,60)
    body+=b'\4'+s.pack('<IQIB',foo,pc+0x58,8,61)+b'\0\0'
    if first:
        body+=b'\2never_inlined\0'+s.pack('<QI',0x300,0x20)+b'\0'
        # An out-of-line copy makes FUNCTION-alias set equality mandatory.
        body+=b'\6'+s.pack('<IQI',foo,0x380,0x20)
    body+=b'\0'
    return s.pack('<I',len(body))+body
info=unit('a',0x100,True)+unit('b',0x200)
names=b'\0.text\0.debug_abbrev\0.debug_info\0.shstrtab\0'
sections=[('',b'',0,0),('.text',bytes(0x400),1,6),('.debug_abbrev',abbrev,1,0),('.debug_info',info,1,0),('.shstrtab',names,3,0)]
data=bytearray(64); headers=[]
for name,payload,kind,flags in sections:
    at=len(data); data.extend(payload)
    headers.append(s.pack('<IIQQQQIIQQ',names.index(name.encode()+b'\0') if name else 0,kind,flags,0,at,len(payload),0,0,1,0))
while len(data)%8: data.append(0)
shoff=len(data); data.extend(b''.join(headers))
data[:64]=b'\x7fELF'+bytes([2,1,1,0])+bytes(8)+s.pack('<HHIQQQIHHHHHH',1,62,1,0,0,shoff,0,64,0,0,64,len(sections),4)
Path(sys.argv[1]).write_bytes(data)
print('INLINE_INSTANCES_FIXTURE: CUs=2 foo=6 wrapper=2 nested=2 never_inlined=0')
