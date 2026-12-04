# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
"""Replace one real PDB module's symbols with a deterministic 300-level stream."""
from pathlib import Path
import struct
import sys

def record(kind, payload=b''):
    return struct.pack('<HH', len(payload)+2, kind)+payload

def symbols():
    proc=bytearray(35)
    struct.pack_into('<I',proc,12,0x100)
    struct.pack_into('<I',proc,24,0x1000)
    struct.pack_into('<H',proc,32,1)
    result=bytearray(struct.pack('<I',4)+record(0x110f,proc+b'deep\0'))
    def site(index, minimum=False):
        kind=0x115d if index%2 else 0x114d
        payload=struct.pack('<III',0,0,0x1000)
        if kind==0x115d and not minimum:
            payload+=struct.pack('<I',1)
        result.extend(record(kind,payload))
    def local(name):
        result.extend(record(0x113e,struct.pack('<IH',0x74,0)+name.encode()+b'\0'))
    for level in range(1,301):
        site(level,level==1)
        local('depth_%03d'%level)
    result.extend(record(0x114e)*44)
    # A lexical block under the retained depth-256 frame tests scope attribution.
    block_at=len(result)
    result.extend(record(0x1103,struct.pack('<IIIIH',0,0,0x10,0,1)+b'block\0'))
    local('after_overflow')
    struct.pack_into('<I',result,block_at+8,len(result))
    result.extend(record(6))
    site(301)
    result.extend(record(0x114e))
    local('after_sibling')
    result.extend(record(0x114e))
    site(302)
    local('retained_sibling')
    result.extend(record(0x114e)*256)
    local('outer')
    site(303,True)  # S_INLINESITE2 at exactly rec_len == 14.
    local('root_sibling')
    result.extend(record(0x114e)+record(6))
    return result

def main(source,dest):
    raw=source.read_bytes()
    block_size,_,_,directory_size,_,block_map=struct.unpack_from('<6I',raw,32)
    count=(directory_size+block_size-1)//block_size
    blocks=struct.unpack_from('<%dI'%count,raw,block_map*block_size)
    directory=b''.join(raw[b*block_size:(b+1)*block_size] for b in blocks)[:directory_size]
    stream_count=struct.unpack_from('<I',directory)[0]
    sizes=struct.unpack_from('<%dI'%stream_count,directory,4)
    at=4+4*stream_count
    streams=[]
    for size in sizes:
        n=0 if size==0xffffffff else (size+block_size-1)//block_size
        blocks=struct.unpack_from('<%dI'%n,directory,at)
        at+=4*n
        streams.append(None if size==0xffffffff else b''.join(raw[b*block_size:(b+1)*block_size] for b in blocks)[:size])
    dbi=bytearray(streams[3])
    stream_index=struct.unpack_from('<H',dbi,64+34)[0]
    stream=symbols()
    struct.pack_into('<III',dbi,64+36,len(stream),0,0)
    streams[3]=dbi
    streams[stream_index]=stream
    # Repack the MSF container; no source fixture is modified.
    block_size=4096
    output=bytearray(4*block_size)
    directory=bytearray(struct.pack('<I',len(streams)))
    directory.extend(b''.join(struct.pack('<I',0xffffffff if s is None else len(s)) for s in streams))
    for stream in streams:
        if stream is None:
            continue
        n=(len(stream)+block_size-1)//block_size
        first=len(output)//block_size
        directory.extend(b''.join(struct.pack('<I',first+i) for i in range(n)))
        output.extend(stream)
        output.extend(bytes((-len(output))%block_size))
    first=len(output)//block_size
    n=(len(directory)+block_size-1)//block_size
    assert 4*n<=block_size
    output.extend(directory)
    output.extend(bytes((-len(output))%block_size))
    output[:32]=raw[:32]
    struct.pack_into('<6I',output,32,block_size,1,len(output)//block_size,len(directory),0,3)
    for i in range(n):
        struct.pack_into('<I',output,3*block_size+4*i,first+i)
    dest.parent.mkdir(parents=True,exist_ok=True)
    dest.write_bytes(output)
    print('INLINE_FIXTURE: nesting=300 sites=303 locals=305; both kinds, including rec_len=14')

if __name__=='__main__':
    main(Path(sys.argv[1]),Path(sys.argv[2]))
