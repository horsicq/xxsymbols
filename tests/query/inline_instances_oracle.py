"""Independent byte-level DWARF 2-4 and MSF/CodeView walks; no project readers."""
from pathlib import Path
from collections import Counter
import struct as s
import subprocess
import sys
ROOT=Path(__file__).resolve().parents[4]
OUT=Path(sys.argv[1]).resolve().parent/'inline-oracles' if len(sys.argv)>1 else ROOT/'build/inline-oracles'
OUT.mkdir(exist_ok=True)
def run(args):
    p=subprocess.run([str(a) for a in args],capture_output=True,text=True,creationflags=subprocess.CREATE_NO_WINDOW)
    if p.returncode: raise RuntimeError(p.stdout[-3000:]+p.stderr[-3000:])
    return p.stdout
def ours(exe,kind,path):
    text=run([exe,'dump',kind,path])
    (OUT/('inline-oracle-'+path.name+'.dump')).write_text(text)
    return [dict(id=int(c[1],16),origin=int(c[2],16),physical=c[3],name=c[4],depth=int(c[5]),entry=int(c[6],16),ranges=tuple(tuple(int(v,16) for v in pair.split('-')) for pair in c[7].split(',') if pair))
            for line in text.splitlines() if (c:=line.split('\t'))[0]=='I']
def leb(b,at,signed=False):
    value=shift=0
    while True:
        byte=b[at]; at+=1; value|=(byte&127)<<shift; shift+=7
        if not byte&128: break
    if signed and byte&64: value-=1<<shift
    return value,at
def cstr(b,at):
    end=b.index(0,at)
    return b[at:end].decode('utf-8','replace'),end+1
def elf_sections(path):
    b=path.read_bytes(); assert b[:4]==b'\x7fELF' and b[4:6]==b'\2\1'
    shoff=s.unpack_from('<Q',b,40)[0]; shsize,count,namesidx=s.unpack_from('<HHH',b,58)
    headers=[s.unpack_from('<IIQQQQIIQQ',b,shoff+i*shsize) for i in range(count)]
    h=headers[namesidx]; names=b[h[4]:h[4]+h[5]]
    return {cstr(names,h[0])[0]:b[h[4]:h[4]+h[5]] for h in headers}
def merged(ranges):
    result=[]
    for a,b in sorted(ranges):
        if a>=b: continue
        if result and a<=result[-1][1]: result[-1]=(result[-1][0],max(result[-1][1],b))
        else: result.append((a,b))
    return tuple(result)

def dwarf(exe,path):
    sections=elf_sections(path); info=sections['.debug_info']; ab=sections['.debug_abbrev']; strings=sections.get('.debug_str',b'')
    dies=[]; byoff={}; at=0; units=0
    while at<len(info):
        start=at; length=s.unpack_from('<I',info,at)[0]; end=at+4+length
        version,aboff,addr=s.unpack_from('<HIB',info,at+4); assert version in (2,3,4)
        at+=11; apos=aboff; codes={}; units+=1
        while True:
            code,apos=leb(ab,apos)
            if not code: break
            tag,apos=leb(ab,apos); kids=ab[apos]; apos+=1; attrs=[]
            while True:
                attr,apos=leb(ab,apos); form,apos=leb(ab,apos)
                if not attr and not form: break
                attrs.append((attr,form))
            codes[code]=(tag,kids,attrs)
        def form_value(form,pos):
            if form==0x16:
                form,pos=leb(info,pos); return form_value(form,pos)
            if form in (1,5,6,7,0xb,0xc,0xe,0x10,0x11,0x12,0x13,0x14,0x17,0x20):
                n={1:addr,5:2,6:4,7:8,0xb:1,0xc:1,0xe:4,0x10:addr if version==2 else 4,0x11:1,0x12:2,0x13:4,0x14:8,0x17:4,0x20:8}[form]
                value=int.from_bytes(info[pos:pos+n],'little'); pos+=n
                if form==0xe: value=cstr(strings,value)[0]
                if form in (0x11,0x12,0x13,0x14): value+=start
                return value,pos
            if form==8: return cstr(info,pos)
            if form in (0xd,0xf,0x15): return leb(info,pos,form==0xd)
            if form==0x19: return 1,pos
            if form in (3,4,9,0xa,0x18):
                if form in (9,0x18): n,pos=leb(info,pos)
                else:
                    sz={3:2,4:4,0xa:1}[form]; n=int.from_bytes(info[pos:pos+sz],'little'); pos+=sz
                return info[pos:pos+n],pos+n
            raise ValueError('unsupported form '+hex(form))
        stack=[]
        while at<end:
            offset=at; code,at=leb(info,at)
            if not code:
                stack.pop(); continue
            tag,kids,attrs=codes[code]; values={}; forms={}
            for attr,form in attrs:
                values[attr],at=form_value(form,at); forms[attr]=form
            d=dict(offset=offset,index=len(dies),tag=tag,attrs=values,forms=forms,parent=stack[-1] if stack else None,addr=addr)
            dies.append(d); byoff[offset]=d
            if kids: stack.append(d)
        assert at==end
    def origin(d):
        seen=set()
        while d['offset'] not in seen:
            seen.add(d['offset']); ref=d['attrs'].get(0x31,d['attrs'].get(0x47))
            if ref is None: return d
            d=byoff[ref]
        raise ValueError('cyclic origin')
    def name(d,linkage=False):
        if d is None: return ''
        if linkage:
            value=d['attrs'].get(0x6e,d['attrs'].get(0x2007))
            if value: return value
        if 3 in d['attrs']: return d['attrs'][3]
        ref=d['attrs'].get(0x31,d['attrs'].get(0x47))
        return name(byoff.get(ref),linkage)
    def ranges(d):
        attrs=d['attrs']; unit=d
        while unit['parent']: unit=unit['parent']
        initial=unit['attrs'].get(0x11,0)
        if 0x55 in attrs:
            data=sections['.debug_ranges']; pos=attrs[0x55]; result=[]; base=initial; width=d['addr']
            while True:
                a=int.from_bytes(data[pos:pos+width],'little'); b=int.from_bytes(data[pos+width:pos+width*2],'little'); pos+=width*2
                if not a and not b: break
                if a==(1<<(width*8))-1: base=b
                else: result.append((base+a,base+b))
        elif 0x11 in attrs and 0x12 in attrs:
            low=attrs[0x11]; high=attrs[0x12]
            result=[(low,high if d['forms'][0x12]==1 else low+high)]
        else: result=[]
        return merged(result)
    listed={}
    for d in dies:
        if d['tag']!=0x1d: continue
        o=origin(d); parent=d['parent']; depth=1
        while parent and parent['tag']!=0x2e:
            depth+=parent['tag']==0x1d; parent=parent['parent']
        physical=name(parent,True); spans=ranges(d); entry=spans[0][0] if spans else 0
        if 0x52 in d['attrs']:
            candidate=d['attrs'][0x52]
            if d['forms'][0x52]!=1:
                root=d
                while root['parent']: root=root['parent']
                candidate+=d['attrs'].get(0x11,root['attrs'].get(0x11,0))
            if any(a<=candidate<b for a,b in spans): entry=candidate
        listed[(2<<56)+(0x4000000000+d['index'])]=((2<<56)+(0x2000000000+o['index']),depth,physical,name(d),entry,spans)
    result=ours(exe,'dwarf',path)
    actual={x['id']:(x['origin'],x['depth'],x['physical'],x['name'],x['entry'],x['ranges']) for x in result}
    assert listed and actual==listed,('DWARF mismatch',listed,actual)
    print(f'DWARF_INLINE_ORACLE: {path.name} CUs={units} DIEs={len(dies)} instances={len(listed)} exact_id_origin_depth_name_entry_ranges={len(actual)} missing=0 extra=0')

def streams(path):
    b=path.read_bytes(); size,_,_,n,_,blockmap=s.unpack_from('<6I',b,32)
    blocknums=s.unpack_from('<%dI'%((n+size-1)//size),b,blockmap*size)
    directory=b''.join(b[i*size:(i+1)*size] for i in blocknums)[:n]
    count=s.unpack_from('<I',directory)[0]; sizes=s.unpack_from('<%dI'%count,directory,4); at=4+4*count; result=[]
    for n in sizes:
        blocks=0 if n==0xffffffff else (n+size-1)//size
        nums=s.unpack_from('<%dI'%blocks,directory,at); at+=4*blocks
        result.append(b''.join(b[i*size:(i+1)*size] for i in nums)[:n])
    return result
def compressed(data,pos):
    byte=data[pos]; pos+=1
    if byte<128: return byte,pos
    n=1 if byte<192 else 3
    value=byte&(63 if n==1 else 31)
    for _ in range(n): value=(value<<8)|data[pos]; pos+=1
    return value,pos

def annotation_ranges(data,base):
    pos=offset=0; marks=[]
    while pos<len(data):
        op,pos=compressed(data,pos)
        if not op: break
        value,pos=compressed(data,pos)
        if op in (1,3): offset+=value; marks.append([offset,0])
        elif op==2: offset=value
        elif op==4:
            if marks: marks[-1][1]=value
        elif op==11: offset+=value&15; marks.append([offset,0])
        elif op==12:
            delta,pos=compressed(data,pos); offset+=delta; marks.append([offset,value])
        else: assert op in (5,6,7,8,9,10,13),op
    intervals=[]
    for i,(start,length) in enumerate(marks):
        if not length and i+1<len(marks): length=max(0,marks[i+1][0]-start)
        if length: intervals.append((base+start,base+start+length))
    entry=intervals[0][0] if intervals else 0
    return entry,merged(intervals)

def pdb(exe,path):
    st=streams(path); dbi=st[3]; module_bytes=s.unpack_from('<I',dbi,24)[0]; at=64; listed=Counter(); sites=nested=modules=0
    optional=64+sum(s.unpack_from('<I',dbi,k)[0] for k in (24,28,32,36,40,52))
    section_stream=s.unpack_from('<H',dbi,optional+10)[0]
    section_data=st[section_stream]
    section_rvas=[s.unpack_from('<I',section_data,k+12)[0] for k in range(0,len(section_data),40)]
    while at<64+module_bytes:
        stream=s.unpack_from('<H',dbi,at+34)[0]; n=s.unpack_from('<I',dbi,at+36)[0]
        _,end=cstr(dbi,at+64); _,end=cstr(dbi,end); at=(end+3)&~3
        if stream==0xffff: continue
        raw=st[stream][:n]; pos=4; physical=None; stack=[]; overflow=0; modules+=1
        while pos+4<=len(raw):
            length,kind=s.unpack_from('<HH',raw,pos); payload=raw[pos+4:pos+length+2]; pos+=length+2
            if kind in (0x110f,0x1110,0x1146,0x1147,0x1155,0x1156):
                physical=cstr(payload,35)[0]; stack=[]; overflow=0
                offset,segment=s.unpack_from('<IH',payload,28); proc_rva=section_rvas[segment-1]+offset
            elif kind in (0x114d,0x115d) and physical:
                inlinee=s.unpack_from('<I',payload,8)[0]; depth=len(stack)+1
                entry,spans=annotation_ranges(payload[12 if kind==0x114d else 16:],proc_rva)
                listed[(physical,inlinee,depth,entry,spans)]+=1; sites+=1; nested+=depth>1
                if len(stack)<256: stack.append(sites)
                else: overflow+=1
            elif kind==0x114e:
                if overflow: overflow-=1
                elif stack: stack.pop()
            elif kind==6 and not stack:
                physical=None
    result=ours(exe,'pdb',path)
    actual=Counter((x['physical'],(x['origin']&((1<<56)-1))-0x40000000000000,x['depth'],x['entry'],x['ranges']) for x in result)
    assert listed and actual==listed,('PDB mismatch',listed-actual,actual-listed)
    # Optional cross-check: argv[2] is CMake's XXSYMBOLS_TEST_LLVM_PDBUTIL (absent: no llvm-pdbutil comparison).
    llvm=Path(sys.argv[2]) if len(sys.argv)>2 else None
    if llvm and llvm.exists():
        text=run([llvm,'dump','-symbols',path]); (OUT/('llvm-pdbutil-'+path.name+'.txt')).write_text(text)
        # LLVM may reject the intentionally minimum-length deep S_INLINESITE2.
        count=sum('S_INLINESITE ' in line or 'S_INLINESITE2 ' in line for line in text.splitlines())
        if path.name!='deep.pdb': assert count==sites,(count,sites)
        print(f'LLVM_PDBUTIL_INLINE: {path.name} sites={count} raw_sites={sites}')
    print(f'PDB_INLINE_ORACLE: {path.name} modules={modules} sites={sites} nested={nested} identities_depths_entry_ranges={sum(actual.values())} missing=0 extra=0')
if __name__=='__main__':
    exe=Path(sys.argv[1]).resolve() if len(sys.argv)>1 else ROOT/'build/xxsymbols_inline_instances.exe'
    build=exe.parent
    dwarf(exe,build/'inline-instances.elf')
    dwarf(exe,Path(r'F:\ownCloud_build\CDWARFRipper\corpus\bin\clang_elf_cpp__x86_64-linux-gnu__dw4__O2.so'))
    pdb(exe,build/'xxsymbols_inline_fixture.pdb')
    pdb(exe,build/'inline-depth/deep.pdb')
