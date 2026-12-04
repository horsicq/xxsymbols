"""Independent, bounded ELF/relocation and DWARF-4 line decoding for fixtures."""
import struct

class Elf:
    def __init__(self,path):
        self.raw=path.read_bytes()
        assert self.raw[:4]==b'\x7fELF'
        self.wide=self.raw[4]==2
        self.big=self.raw[5]==2
        self.order='>' if self.big else '<'
        self.width=8 if self.wide else 4
        self.kind=self.u(16,2)
        self.flags=self.u(48 if self.wide else 36,4)
        off=self.u(40 if self.wide else 32,self.width)
        stride,count,names=struct.unpack_from(self.order+'HHH',self.raw,58 if self.wide else 46)
        assert count<1000
        self.sections=[]
        for i in range(count):
            v=struct.unpack_from(self.order+('IIQQQQIIQQ' if self.wide else 'IIIIIIIIII'),self.raw,off+i*stride)
            self.sections.append(dict(index=i,name_at=v[0],type=v[1],flags=v[2],address=v[3],offset=v[4],size=v[5],link=v[6],info=v[7],stride=v[9]))
        strings=self.data(self.sections[names])
        for s in self.sections:
            s['name']=strings[s['name_at']:].split(b'\0',1)[0].decode()
        self.base=0
        phoff=self.u(32 if self.wide else 28,self.width)
        ps,pn=struct.unpack_from(self.order+'HH',self.raw,54 if self.wide else 42)
        loads=[self.u(phoff+i*ps+(16 if self.wide else 8),self.width) for i in range(pn) if self.u(phoff+i*ps,4)==1]
        if loads:self.base=min(loads)

    def u(self,off,n):
        assert 0<=off<=len(self.raw)-n
        return int.from_bytes(self.raw[off:off+n],'big' if self.big else 'little')

    def data(self,s):
        assert s['offset']+s['size']<=len(self.raw)
        return self.raw[s['offset']:s['offset']+s['size']]

    def symbols(self,section):
        strings=self.data(self.sections[section['link']])
        result=[]
        for off in range(section['offset'],section['offset']+section['size'],section['stride']):
            if self.wide:
                name,info,_,shndx,value,size=struct.unpack_from(self.order+'IBBHQQ',self.raw,off)
            else:
                name,value,size,info,_,shndx=struct.unpack_from(self.order+'IIIBBH',self.raw,off)
            result.append(dict(name=strings[name:].split(b'\0',1)[0].decode(),info=info,section=shndx,value=value,size=size))
        return result

    def functions(self, r6=False):
        result={}
        for s in self.sections:
            if s['type'] in (2,11):
                for sym in self.symbols(s):
                    if sym['name'] in (('mips_r6_previous','mips_r6_entry','mips_r6_saved','mips_r6_leaf') if r6 else ('mips_leaf','mips_frame')) and sym['info']&15==2:
                        result[sym['name']]=(sym['value'],sym['value']+sym['size'])
        assert len(result)==(4 if r6 else 2)
        return list(result.values())

    def relocated(self,name):
        s=next(s for s in self.sections if s['name']==name)
        data=bytearray(self.data(s))
        for rel in self.sections:
            if rel['type'] not in (4,9) or rel['info']!=s['index']:continue
            syms=self.symbols(self.sections[rel['link']])
            for at in range(rel['offset'],rel['offset']+rel['size'],rel['stride']):
                offset=self.u(at,self.width)
                if self.wide:
                    symbol=self.u(at+8,4);kind=self.raw[at+15]
                    assert not any(self.raw[at+12:at+15])
                else:
                    info=self.u(at+4,4);symbol=info>>8;kind=info&255
                if not kind:continue
                assert kind in (2,18)
                width=4 if kind==2 else 8
                if rel['type']==4:
                    addend=int.from_bytes(self.raw[at+2*self.width:at+3*self.width],'big' if self.big else 'little',signed=True)
                else:
                    addend=int.from_bytes(data[offset:offset+width],'big' if self.big else 'little',signed=True)
                value=syms[symbol]['value']+addend
                if self.kind==1 and syms[symbol]['section']<len(self.sections):
                    value+=self.sections[syms[symbol]['section']]['address']
                data[offset:offset+width]=(value&((1<<(8*width))-1)).to_bytes(width,'big' if self.big else 'little')
        return data

    def lines(self):
        data=self.relocated('.debug_line');at=0;rows=[]
        def fixed(n):
            nonlocal at
            value=int.from_bytes(data[at:at+n],'big' if self.big else 'little');at+=n;return value
        def leb(signed=False):
            nonlocal at
            value=shift=0
            while True:
                b=data[at];at+=1;value|=(b&127)<<shift;shift+=7
                if not b&128:break
                assert shift<70
            return value-(1<<shift) if signed and b&64 else value
        while at<len(data):
            length=fixed(4)
            if not length:break
            end=at+length
            assert fixed(2)==4
            header=fixed(4);program=at+header
            minimum,maxops,default,base,span,first=[fixed(1) for _ in range(6)]
            assert maxops==1
            if base>=128:base-=256
            operands=[0]+[fixed(1) for _ in range(first-1)]
            at=program;address=0;line=1
            while at<end:
                op=fixed(1)
                if not op:
                    n=leb();stop=at+n;kind=fixed(1)
                    if kind==1:
                        rows.append((address,line,True));address=0;line=1
                    elif kind==2:address=fixed(n-1)
                    at=stop
                elif op>=first:
                    value=op-first;address+=(value//span)*minimum;line+=base+value%span
                    rows.append((address,line,False))
                elif op==1:rows.append((address,line,False))
                elif op==2:address+=leb()*minimum
                elif op==3:line+=leb(True)
                elif op==8:address+=((255-first)//span)*minimum
                elif op==9:address+=fixed(2)
                else:
                    for _ in range(operands[op]):leb()
            assert at==end
        return [(a[0],b[0],a[1]) for a,b in zip(rows,rows[1:]) if not a[2] and b[0]>a[0]]

    def calls(self,functions):
        result=[]
        for begin,end in functions:
            s=next(s for s in self.sections if s['flags']&4 and s['address']<=begin and end<=s['address']+s['size'])
            for pc in range(begin,end,4):
                word=self.u(s['offset']+pc-s['address'],4)
                if (self.flags>>28) in (9,10) and word>>26==0x3a: # R6 BALC, no delay slot
                    result.append((pc,pc+4))
                elif word>>26==3 or (word>>26==0 and word&63==9 and (word>>11)&31==31):
                    result.append((pc,pc+8))
        return result
