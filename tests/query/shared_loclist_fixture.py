"""Offline ELF with two CUs sharing one loclist and different addr bases."""
from pathlib import Path
import struct as s
import sys
OUT = Path(sys.argv[1])
def uleb(n):
    out = bytearray()
    while True:
        byte = n & 127; n >>= 7
        out.append(byte | (128 if n else 0))
        if not n: return bytes(out)
def abbrev(code, tag, children, attrs):
    return uleb(code)+uleb(tag)+bytes([children])+b''.join(uleb(a)+uleb(f) for a,f in attrs)+b'\0\0'
ab = abbrev(1,0x11,1,[(3,8),(0x11,1),(0x12,6),(0x73,0x17)])
ab += abbrev(2,0x2e,1,[(3,8),(0x11,1),(0x12,6)])
ab += abbrev(3,0x34,0,[(3,8),(2,0x17)])+b'\0'
def unit(name, pc, base):
    body = s.pack('<HBBI',5,1,8,0)
    body += b'\1'+name+b'\0'+s.pack('<QII',pc,16,base)
    body += b'\2function_'+name+b'\0'+s.pack('<QI',pc,16)
    body += b'\3shared\0'+s.pack('<I',12)+b'\0\0'
    return s.pack('<I',len(body))+body
info = unit(b'first',0x100,8)+unit(b'second',0x200,24)
loc = s.pack('<IHBBI',14,5,8,0,0)+bytes([5,3,0x96,0xa1,0,0])
addr = b''.join(s.pack('<IHBBQ',12,5,8,0,value) for value in (0x1111,0x2222))
names = b'\0.text\0.debug_abbrev\0.debug_info\0.debug_loclists\0.debug_addr\0.shstrtab\0'
sections = [('',b'',0,0,0),('.text',bytes(0x300),1,6,0),('.debug_abbrev',ab,1,0,0),
            ('.debug_info',info,1,0,0),('.debug_loclists',loc,1,0,0),('.debug_addr',addr,1,0,0),('.shstrtab',names,3,0,0)]
data = bytearray(64); headers = []
for name, payload, kind, flags, address in sections:
    offset = len(data); data.extend(payload)
    headers.append(s.pack('<IIQQQQIIQQ',names.index(name.encode()+b'\0') if name else 0,kind,flags,address,offset,len(payload),0,0,1,0))
while len(data)%8: data.append(0)
shoff = len(data); data.extend(b''.join(headers))
ident = b'\x7fELF'+bytes([2,1,1,0])+bytes(8)
data[:64] = ident+s.pack('<HHIQQQIHHHHHH',1,62,1,0,0,shoff,0,64,0,0,64,len(sections),6)
path=OUT/'shared-loclist.elf'
path.write_bytes(data)
print('SHARED_LOCLIST_FIXTURE: CUs=2 shared_expression=DW_OP_addrx(0) addr_values=0x1111,0x2222 bytes='+str(len(data)))
