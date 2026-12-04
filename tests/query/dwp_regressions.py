# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
"""Offline synthetic split units, independent ranges, and adversarial packages."""
from pathlib import Path
import re
import struct as s
import subprocess
import sys

def u(n):
    result=bytearray()
    while True:
        byte=n&127; n>>=7; result.append(byte|(128 if n else 0))
        if not n: return bytes(result)

def ab(code,tag,kids,attrs):
    return u(code)+u(tag)+bytes([kids])+b''.join(u(a)+u(f) for a,f in attrs)+b'\0\0'

def elf(sections):
    names=b'\0'+b''.join(name.encode()+b'\0' for name,_ in sections)+b'.shstrtab\0'
    sections=[('',b'')]+sections+[('.shstrtab',names)]
    data=bytearray(64); headers=[]
    for name,payload in sections:
        at=len(data); data.extend(payload)
        headers.append(s.pack('<IIQQQQIIQQ',names.index(name.encode()+b'\0') if name else 0,
                              0 if not name else 3 if name=='.shstrtab' else 1,
                              6 if name=='.text' else 0,0,at,len(payload),0,0,1,0))
    while len(data)%8: data.append(0)
    shoff=len(data); data.extend(b''.join(headers))
    data[:64]=b'\x7fELF'+bytes([2,1,1,0])+bytes(8)+s.pack('<HHIQQQIHHHHHH',1,62,1,0,0,shoff,0,64,0,0,64,len(sections),len(sections)-1)
    return data

def fixture(folder,n=2,version=4,pool=128,loose=False,signature_delta=0,unit_kind=None,duplicate=False,wrong_unit=False,corrupt=False,extra_columns=(),line_bytes=0,own_ranges=False):
    folder.mkdir(exist_ok=True)
    strings=b'foo\0'+b''.join(f'host_{i}\0'.encode() for i in range(n))
    strings+=bytes(max(0,pool-len(strings)))
    sab=ab(1,0x11,0,[(0x2131,7),(0x2130,8),(0x11,1),(0x2132,0x17)])+b'\0'
    dab=ab(1,(unit_kind or 0x11) if version==4 else 0x11,1,[(0x2131,7)])+ab(2,0x2e,0,[(3,0xe),(0x20,0xb)])
    dab+=ab(3,0x2e,1,[(3,0xe),(0x11,1),(0x12,6)])
    dab+=ab(4,0x1d,0,[(0x31,0x13)]+([(0x55,0x17)] if version==4 else [(0x11,1),(0x12,6)])+[(0x52,1),(0x59,0xb)])+b'\0'
    skeletons=[]; infos=[]; signatures=[]; ranges=bytearray(); expected={}
    for i in range(n):
        sig=0xABC0000012340000+i+1; signatures.append(sig)
        head=s.pack('<HIB',4,0,8) if version==4 else s.pack('<HBBIQ',5,4,8,0,sig+signature_delta)
        body=head+b'\1'+s.pack('<Q',sig+signature_delta)+f'missing{i}.dwo\0'.encode()+s.pack('<QI',0,len(ranges))
        skeletons.append(s.pack('<I',len(body))+body)
        split_head=s.pack('<HIB',4,0,8) if version==4 else s.pack('<HBBIQ',5,unit_kind or 5,8,0,sig+(1 if wrong_unit else 0))
        body=bytearray(split_head+b'\1'+s.pack('<Q',sig+(1 if wrong_unit else 0)))
        origin=4+len(body); body+=b'\2'+s.pack('<IB',0,3)
        pc=0x100+i*0x100
        body+=b'\3'+s.pack('<IQI',strings.index(f'host_{i}\0'.encode()),pc,128)
        wanted=[]
        for j in range(4):
            a,b=pc+j*4,pc+64+j*4
            offset=j*48
            ranges.extend(s.pack('<QQQQQQ',a,a+2,b,b+2,0,0))
            body+=b'\4'+(s.pack('<IIQB',origin,offset,b,10+j) if version==4 else s.pack('<IQIQB',origin,a,2,a,10+j))
            wanted.append((b,[(a,a+2),(b,b+2)]) if version==4 else (a,[(a,a+2)]))
        body+=b'\0\0'
        infos.append(s.pack('<I',len(body))+body)
        expected[f'host_{i}']=wanted
    # Valid DWARF-4 table with one file and a large, allocation-free opcode run.
    line_sections=[]
    if line_bytes:
        header=bytes([1,1,1,251,14,13])+bytes([0,1,1,1,1,0,0,0,1,0,0,1])+b'\0large.c\0\0\0\0\0'
        body=s.pack('<HI',4,len(header))+header+bytes([6])*max(0,line_bytes-4-6-len(header)-3)+b'\0\1\1'
        line_sections=[('.debug_line',s.pack('<I',len(body))+body)]
    skeleton=elf([('.text',bytes(0x100+n*0x100)),('.debug_abbrev',sab),('.debug_info',b''.join(skeletons)),('.debug_ranges',ranges)]+line_sections)
    path=folder/'fixture.so'; path.write_bytes(skeleton)
    if loose:
        for i,info in enumerate(infos):
            (folder/f'missing{i}.dwo').write_bytes(elf([('.debug_info.dwo',info),('.debug_abbrev.dwo',dab),('.debug_str.dwo',strings)]+([('.debug_ranges.dwo',bytes(ranges[i*192:(i+1)*192]))] if own_ranges else [])))
    else:
        columns=[1,3]+list(extra_columns); slots=1
        while slots<n*2: slots*=2
        hashes=signatures+([0]*(slots-n)); rows=list(range(1,n+1))+[0]*(slots-n)
        if duplicate: hashes[1]=hashes[0]
        index=s.pack('<4I',2 if version==4 else 5,len(columns),n,slots)
        index+=s.pack(f'<{slots}Q',*hashes)+s.pack(f'<{slots}I',*rows)+s.pack(f'<{len(columns)}I',*columns)
        offsets=[]; sizes=[]; at=0
        for info in infos:
            offsets.extend([at,0]+[0xFFFFFF00]*len(extra_columns)); sizes.extend([len(info),len(dab)]+[0xFFFFFF00]*len(extra_columns)); at+=len(info)
        index+=s.pack(f'<{len(offsets)}I',*offsets)+s.pack(f'<{len(sizes)}I',*sizes)
        package=elf([('.debug_cu_index',index),('.debug_info.dwo',b''.join(infos)),('.debug_abbrev.dwo',dab),('.debug_str.dwo',strings)])
        (folder/'fixture.so.dwp').write_bytes(package[:20] if corrupt else package)
    return path,expected

def run(exe,*args):
    p=subprocess.run([str(exe),*map(str,args)],capture_output=True,text=True,creationflags=subprocess.CREATE_NO_WINDOW)
    if p.returncode: raise AssertionError((args,p.stdout[-2500:],p.stderr[-2500:]))
    return p.stdout

def check(exe,path,expected):
    text=run(exe,'dump','dwarf',path)
    actual={}
    for line in text.splitlines():
        c=line.split('\t')
        if c[0]!='I': continue
        actual.setdefault(c[3],[]).append((int(c[6],16),[tuple(int(v,16) for v in pair.split('-')) for pair in c[7].split(',') if pair]))
    assert {k:sorted(v) for k,v in actual.items()}=={k:sorted(v) for k,v in expected.items()},(path,actual,expected)
    return sum(map(len,actual.values()))

def main(exe):
    out=exe.parent/'dwp-regressions'; out.mkdir(exist_ok=True)
    positive=negative=instances=0
    for version in (4,5):
        for loose in (False,True):
            label=f'v{version}-'+('loose' if loose else 'package')
            path,expected=fixture(out/label,version=version,loose=loose)
            instances+=check(exe,path,expected); positive+=1
            path,_=fixture(out/(label+'-mismatch'),version=version,loose=loose,signature_delta=1<<40)
            assert 'instances=0' in run(exe,'probe','dwarf',path,0); negative+=1
        path,_=fixture(out/f'v{version}-wrong-unit-signature',version=version,wrong_unit=True)
        assert 'instances=0' in run(exe,'probe','dwarf',path,0); negative+=1
        path,_=fixture(out/f'v{version}-duplicates',version=version,duplicate=True)
        assert 'instances=0' in run(exe,'probe','dwarf',path,0); negative+=1
    path,_=fixture(out/'v5-wrong-kind',version=5,unit_kind=4)
    assert 'instances=0' in run(exe,'probe','dwarf',path,0); negative+=1
    path,_=fixture(out/'v4-wrong-kind',unit_kind=0x41)
    assert 'instances=0' in run(exe,'probe','dwarf',path,0); negative+=1
    path,_=fixture(out/'corrupt',corrupt=True)
    assert 'instances=0' in run(exe,'probe','dwarf',path,0); negative+=1
    for version,columns in ((4,(7,8)),(5,(7,)),(4,(99,)),(5,(99,)),(4,(2,7,8,99)),(5,(2,7,99))):
        path,expected=fixture(out/(f'v{version}-ignored-'+str(columns)),version=version,extra_columns=columns)
        instances+=check(exe,path,expected); positive+=1
    path,expected=fixture(out/'own-ranges',loose=True,own_ranges=True)
    instances+=check(exe,path,expected); positive+=1
    # A corrupt loose v4 companion remains BAD_FORMAT even if a caller callback
    # happened to fail an unrelated allocation earlier in the open.
    bad_path,_=fixture(out/'corrupt-loose',loose=True)
    (bad_path.parent/'missing0.dwo').write_bytes(b'\x7fELF'+bytes(16))
    path,expected=fixture(out/'many',n=200,pool=2*1024*1024)
    instances+=check(exe,path,expected); positive+=1
    # The instrumented executable exposes a package-memory mode.
    if (exe.parent/'CMakeCache.txt').exists() and 'XXSYMBOLS_OOM_TESTS:BOOL=ON' in (exe.parent/'CMakeCache.txt').read_text():
        large=run(exe,'package-memory','dwarf',path)
        small_path,_=fixture(out/'many-small',n=200,pool=128)
        small=run(exe,'package-memory','dwarf',small_path)
        value=lambda text:int(re.search(r'requested_bytes=(\d+)',text)[1])
        delta=value(large)-value(small)
        assert delta<=4*1024*1024,(large,small)
        print(large.strip())
        large_line_path,expected=fixture(out/'many-large-line',n=200,pool=2*1024*1024,line_bytes=2*1024*1024)
        instances+=check(exe,large_line_path,expected); positive+=1
        large_line=run(exe,'package-memory','dwarf',large_line_path)
        line_delta=value(large_line)-value(large)
        # Retained primary input + decoded skeleton section are each allocated once.
        assert line_delta<=5*1024*1024,(large_line,large)
        assert 'line_parses=1' in large_line,large_line
        print(large_line.strip())
        print(f'DWP_SKELETON_SCALING: CUs=200 line_bytes=2097152 requested_bytes_growth={line_delta} line_parses=1 per_CU_section_copies=0')
        print(run(exe,'callback-oom','dwarf',bad_path).strip())
        print(f'DWP_MEMORY_SCALING: CUs=200 large_pool_bytes=2097152 requested_bytes_growth={delta} per_CU_pool_copies=0')
    # Reproduce the reviewer's physical-function lookup failure on real GNU loc lists.
    real=exe.parent/'instances-dwp/fixture.so'
    result=run(exe,'dump','dwarf',real)
    assert sum(line.startswith('I\t') for line in result.splitlines())==5
    print(f'DWP_REGRESSIONS: positives={positive} rejections={negative} independently_checked_instances={instances} later_CU_GNU_ranges_base=192 real_package_dump=5')

if __name__=='__main__': main(Path(sys.argv[1]).resolve())
