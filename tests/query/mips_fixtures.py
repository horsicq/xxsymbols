"""Deterministic MIPS ELF model fixtures; no cross compiler required.

These are deliberately labelled model fixtures. mips_compile.py separately
builds the real C fixtures when a MIPS-enabled clang is installed.
"""
from pathlib import Path
import json
import struct
import sys

TARGETS = [('o32be', 4, True, 5), ('o32le', 4, False, 5),
           ('n64le', 8, False, 6), ('n64be', 8, True, 6), ('n32le', 4, False, 6), ('n32be', 4, True, 6)]

def uleb(n):
    result = bytearray()
    while True:
        b = n & 127
        n >>= 7
        result.append(b | (128 if n else 0))
        if not n:
            return bytes(result)

def sleb(n):
    result = bytearray()
    while True:
        b = n & 127
        n >>= 7
        done = (n == 0 and not b & 64) or (n == -1 and b & 64)
        result.append(b | (0 if done else 128))
        if done:
            return bytes(result)

def abbrev(code, tag, children, attrs):
    return uleb(code) + uleb(tag) + bytes([children]) + b''.join(uleb(a) + uleb(f) for a, f in attrs) + b'\0\0'

def generate(path, address_size, big, machine, em=8, relocated=False):
    endian = '>' if big else '<'
    pack = lambda fmt, *values: struct.pack(endian + fmt, *values)
    addr = lambda value: pack('Q' if address_size == 8 else 'I', value)
    bits = 32 if machine == 5 else 64
    stride = bits // 8
    wide = address_size == 8
    flags = 0x80000007 if machine == 6 else 0x70001007
    if machine == 6 and not wide:
        flags |= 0x20
    # Actual standard MIPS instruction encodings, including jal + delay slot.
    adjust = 0x67bdffe0 if machine == 6 else 0x27bdffe0
    store = 0xfc000000 if machine == 6 else 0xac000000
    load = 0xdc000000 if machine == 6 else 0x8c000000
    mem = lambda op, r, off: op | (29 << 21) | (r << 16) | off
    fp_store = (0xf4000000 if machine == 6 else 0xe4000000) | (29 << 21) | (24 << 16)
    fp_load = (0xd4000000 if machine == 6 else 0xc4000000) | (29 << 21) | (24 << 16)
    instructions = [adjust, mem(store, 31, 32-stride), mem(store, 16, 32-2*stride),
                    mem(store, 30, 32-3*stride), fp_store, 0x03a0f02d if machine == 6 else 0x03a0f021,
                    0x0c000410, 0, fp_load, mem(load, 16, 32-2*stride), mem(load, 31, 32-stride),
                    mem(load, 30, 32-3*stride), 0x03e00008,
                    0x67bd0020 if machine == 6 else 0x27bd0020, 0, 0, 0x03e00008, 0]
    text = b''.join(pack('I', word) for word in instructions)
    text += bytes(8)+pack('HHHH',0x6500,0xe840,0x6500,0x6500)

    ab = abbrev(1, 0x11, 1, [(3,8), (0x10,0x17), (0x11,1), (0x12,6)])
    ab += abbrev(2, 0x2e, 1, [(3,8), (0x11,1), (0x12,6)])
    ab += abbrev(3, 0x34, 0, [(3,8), (2,0x18)]) + b'\0'
    body = pack('HI', 4, 0) + bytes([address_size])
    body += b'\1mips_model.c\0' + pack('I', 0) + addr(0x1000) + pack('I', len(text))
    body += b'\2mips_model\0' + addr(0x1000) + pack('I', 0x38)
    variables = [('arg'+str(i),4+i) for i in range(8)] + [('ret0',2),('ret1',3),('fp',56),('hi',64),('lo',65)]
    for name, reg in variables:
        expr = bytes([0x50+reg]) if reg < 32 else b'\x90' + uleb(reg)
        body += b'\3' + name.encode() + b'\0' + uleb(len(expr)) + expr
    body += b'\0\0'
    info = pack('I', len(body)) + body
    header = bytes([4,1,1,251,14,13]) + bytes([0,1,1,1,1,0,0,0,1,0,0,1]) + b'\0mips_model.c\0\0\0\0\0'
    program = b'\0' + uleb(address_size+1) + b'\2' + addr(0x1000) + b'\3' + sleb(19) + b'\1'
    for i in range(1, 18):
        program += b'\2\1\3\1\1'
    program += b'\0\1\1'
    line_body = pack('HI', 4, len(header)) + header + program
    line = pack('I', len(line_body)) + line_body
    # CFA rows track every prologue/epilogue change and exercise HI/LO columns.
    cie_body = pack('I', 0xffffffff) + b'\1\0\1' + sleb(-stride) + b'\x1f\x0c\x1d\0\x08\x40\x08\x41'
    cie = pack('I', len(cie_body)) + cie_body
    ops = b'\x44\x0e\x20\x44\x9f\1\x44\x90\2\x44\x9e\3\x44\xb8' + uleb(32//stride)
    ops += b'\x44\x0d\x1e\x4c\xf8\x44\xd0\x44\xdf\x44\xde\x0c\x1d\x20\x48\x0e\0'
    fde = pack('I',0) + addr(0x1000) + addr(0x38) + ops
    leaf = pack('I',0) + addr(0x1040) + addr(8)
    # A two-byte indirect-call/delay-slot model at 0x1052/0x1054.
    # The next row starts at untagged RA=0x1056; tagged RA is 0x1057.
    short = pack('I',0)+addr(0x1050)+addr(8)+b'\x46\x0e\x10'
    frame = cie + pack('I',len(fde)) + fde + pack('I',len(leaf)) + leaf + pack('I',len(short)) + short
    relocations = []
    if relocated:
        info, line, frame = bytearray(info), bytearray(line), bytearray(frame)
        def relocate(payload, offset, addend=0, width=address_size):
            value = bytes(width) if wide else pack(('i' if width==4 else 'q') if addend<0 else ('I' if width==4 else 'Q'),addend)
            payload[offset:offset+width] = value
            kind = 2 if width==4 else 18
            if wide:
                # Elf64_Mips_Rela: r_offset, r_sym, ssym/type3/type2/type, addend.
                return pack('QI',offset,1) + bytes([0,0,0,kind]) + pack('q',addend)
            return pack('II',offset,(1<<8)|kind)
        cu = info.index(b'\1mips_model.c\0') + len(b'\1mips_model.c\0') + 4
        function = info.index(b'\2mips_model\0') + len(b'\2mips_model\0')
        relocations.append(('.debug_info', relocate(info,cu)+relocate(info,function)+relocate(info,cu-4,-0x1000,4)))
        line_address = 4+2+4+len(header)+2+len(uleb(address_size+1))
        relocations.append(('.debug_line',relocate(line,line_address)))
        first = len(cie)+8
        second = len(cie)+4+len(fde)+8
        third = len(cie)+4+len(fde)+4+len(leaf)+8
        relocations.append(('.debug_frame',relocate(frame,first)+relocate(frame,second,0x40)+relocate(frame,third,0x50)))
    strings = b'\0mips_model\0mips_model_leaf\0'
    symbols = bytes(24 if wide else 16)
    if wide:
        symbols += pack('IBBHQQ',1,0x12,0,1,0x1000,0x38) + pack('IBBHQQ',12,0x12,0,1,0x1040,8)
    else:
        symbols += pack('IIIBBH',1,0x1000,0x38,0x12,0,1) + pack('IIIBBH',12,0x1040,8,0x12,0,1)
    # Relocatable objects use a zero-based .text and a nonzero symbol value,
    # so applying S+A is observable (rather than a no-op on a section symbol).
    text_payload = bytes(0x1000)+text if relocated else text
    sections = [('',b'',0,0,0,0,0,0),('.text',text_payload,1,6,0 if relocated else 0x1000,0,0,0),
                ('.debug_abbrev',ab,1,0,0,0,0,0),('.debug_info',info,1,0,0,0,0,0),
                ('.debug_line',line,1,0,0,0,0,0),('.debug_frame',frame,1,0,0,0,0,0),
                ('.strtab',strings,3,0,0,0,0,0),('.symtab',symbols,2,0,0,6,1,24 if wide else 16)]
    for name,payload in relocations:
        target = next(i for i,s in enumerate(sections) if s[0]==name)
        sections.append((('.rela' if wide else '.rel')+name,payload,4 if wide else 9,0,0,7,target,24 if wide else 8))
    names = b'\0' + b''.join(s[0].encode()+b'\0' for s in sections[1:]) + b'.shstrtab\0'
    sections.append(('.shstrtab',names,3,0,0,0,0,0))
    data = bytearray(64 if wide else 52)
    headers = []
    for name,payload,kind,attrs,address,link,local,entsize in sections:
        while len(data) % 8:
            data.append(0)
        offset = len(data)
        data.extend(payload)
        row = (names.index(name.encode()+b'\0') if name else 0,kind,attrs,address,offset,len(payload),link,local,4,entsize)
        headers.append(pack('IIQQQQIIQQ' if wide else 'IIIIIIIIII', *row))
    while len(data) % 8:
        data.append(0)
    shoff = len(data)
    data.extend(b''.join(headers))
    ident = b'\x7fELF'+bytes([2 if wide else 1,2 if big else 1,1,0])+bytes(8)
    header = pack('HHIQQQIHHHHHH' if wide else 'HHIIIIIHHHHHH',1 if relocated else 2,em,1,0 if relocated else 0x1000,0,shoff,flags,
                  64 if wide else 52,0,0,64 if wide else 40,len(sections),len(sections)-1)
    data[:len(ident+header)] = ident + header
    path.write_bytes(data)
    return dict(name=path.name,machine=machine,address_size=address_size,big_endian=big,kind='relocated-model' if relocated else 'model',
                functions=[[0x1000,0x1038],[0x1040,0x1048],[0x1050,0x1058]],call=0x1018,return_address=0x1020,call_line=26)

def main():
    out = Path(sys.argv[1])
    out.mkdir(parents=True,exist_ok=True)
    manifest = []
    for relocated in (False,True):
        suffix = '-reloc' if relocated else ''
        manifest += [generate(out/(name+suffix+'.elf'),size,big,machine,relocated=relocated) for name,size,big,machine in TARGETS]
        manifest.append(generate(out/('rs3le'+suffix+'.elf'),4,False,5,10,relocated))
    (out/'model.json').write_text(json.dumps(manifest,indent=2))
    (out/'generated.stamp').write_text(f'MIPS model fixtures: {len(manifest)}\n')
    print(f'MIPS_MODEL_FIXTURES: ELF={len(manifest)} o32=6 n32=4 n64=4 byte_orders=2 relocated=7')

if __name__ == '__main__':
    main()
