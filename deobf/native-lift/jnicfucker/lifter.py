from __future__ import annotations

import copy
import json
import re
import struct
import itertools

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG
from unicorn.x86_const import *

from .native import Unsupported, category, descriptor
from .lanes import slice_value,combine,bitop,java_value


def expression(kind, typ='I', **kwargs):
    return {'kind':kind,'type':typ,**kwargs}


def constant(value, typ='I'):
    return expression('const',typ,value=value)


def signed(value, bits=32):
    value &= (1 << bits)-1
    return value-(1 << bits) if value & (1 << (bits-1)) else value


class Lifter:
    """Hybrid concrete/symbolic execution. Unsupported semantics fail the method.

    Concrete execution decodes JNIC cache/string helpers. Java inputs and JNI
    results remain symbolic; both sides of every Java-dependent branch are lifted.
    """
    def __init__(self, image, method, classes, max_steps=100000, max_branches=96):
        self.image=image
        self.u=image.u
        self.method=method
        self.classes={c['name']:c for c in classes}
        self.cs=Cs(CS_ARCH_X86,CS_MODE_64)
        self.cs.detail=True
        self.regs={}
        self.memory={}
        self.flags=None
        self.steps=0
        self.branches=0
        self.max_steps=max_steps
        self.max_branches=max_branches
        self.addresses=set()
        self.jni_calls=[]
        self.next_local=64
        self.insn_cache={}
        self.bounds={}
        self.loop_history={}
        self.effects=0
        self.call_uses={}
        self.loop_label_id=0
        self.memory_events=[]
        self.pending_exception=False
        self.native_buffers=[]
        self.local_defs={}
        self.notes=[]
        self.native_edges={}
        self.dispatcher_cache={}
        self.analysis_cache={}
        self.exception_slot=63
        self.loop_headers,self.live=self.analyze_loops(method['address'])
        self.loop_headers={pc for pc in self.loop_headers if not self.dispatcher_block(pc)}
        args, self.result=descriptor(method['desc'])
        slot=0 if method['access'] & 8 else 1
        sp=image.STACK+image.STACK_SIZE-0x1008
        image.put(sp,image.STOP)
        self.u.reg_write(UC_X86_REG_RSP,sp)
        self.u.reg_write(UC_X86_REG_RCX,image.ENV)
        if method['access'] & 8:
            self.u.reg_write(UC_X86_REG_RDX,image.handle(('class',method['owner'])))
        else:
            self.set_register('rdx',expression('local','L'+method['owner']+';',slot=0))
        for i,typ in enumerate(args):
            value=expression('local',typ,slot=slot)
            pos=i+2
            if pos<4:
                reg=('xmm'+str(pos)) if typ in ('F','D') else ('r8' if pos==2 else 'r9')
                self.set_register(reg,value)
            else:
                addr=sp+40+(pos-4)*8
                self.memory[(addr,8)]=value
                image.put(addr,0x400+i)
            slot+=2 if typ in ('J','D') else 1
        self.exception_slot=max(63,slot)
        self.next_local=max(64,slot+1)
        self.u.reg_write(UC_X86_REG_RIP,method['address'])

    def dispatcher_block(self,pc):
        """A straight-line decoder ending in an indirect transfer has no JVM loop
        identity of its own. Loop headers belong at its Java operation targets.
        """
        if pc in self.dispatcher_cache:return self.dispatcher_cache[pc]
        result=False;table_read=False
        for i in self.cs.disasm(bytes(self.u.mem_read(pc,220)),pc,count=32):
            if i.mnemonic in ('call','ret') or i.mnemonic.startswith('j') and i.mnemonic!='jmp':break
            if i.mnemonic=='jmp':
                result=table_read and i.operands[0].type!=X86_OP_IMM;break
            for op in i.operands:
                if op.type==X86_OP_MEM and op.mem.index:table_read=True
            if i.operands and i.operands[0].type==X86_OP_MEM and i.mnemonic.startswith(('mov','stos')):break
        self.dispatcher_cache[pc]=result
        return result

    def record_native_target(self,pc,target):
        self.native_edges.setdefault(pc,set()).add(target)
        if target<pc and target in self.live and not self.dispatcher_block(target):self.loop_headers.add(target)

    def analyze_loops(self,address,seen=frozenset()):
        if address in seen:return set(),{}
        signature=(address,tuple(sorted((pc,tuple(sorted(v))) for pc,v in self.native_edges.items())),
                   tuple(sorted((pc,tuple(sorted(v))) for pc,v in self.call_uses.items())))
        if signature in self.analysis_cache:return self.analysis_cache[signature]
        seen=seen|{address}
        bounds=next(((self.image.base+x.struct.BeginAddress,self.image.base+x.struct.EndAddress)
                     for x in getattr(self.image.pe,'DIRECTORY_ENTRY_EXCEPTION',[])
                     if self.image.base+x.struct.BeginAddress<=address<self.image.base+x.struct.EndAddress),None)
        if bounds is None:return set(),{}
        start,end=bounds
        insns=list(self.cs.disasm(bytes(self.u.mem_read(start,end-start)),start))
        uses={};defs={};edges={};headers=set()
        for i in insns:
            reads,writes=i.regs_access()
            use={self.canonical(i.reg_name(r)) for r in reads}
            define={self.canonical(i.reg_name(r)) for r in writes}
            if i.mnemonic=='call':
                if i.address in self.call_uses:use|=self.call_uses[i.address]
                elif i.operands[0].type==X86_OP_IMM and self.image.base<=i.operands[0].imm<self.image.base+self.image.size:
                    _,callee=self.analyze_loops(i.operands[0].imm,seen)
                    argument_regs={'rcx','rdx','r8','r9','xmm0','xmm1','xmm2','xmm3'}
                    use|=callee.get(i.operands[0].imm,argument_regs) & argument_regs
                else:use|={'rcx','rdx','r8','r9'}
                define|={'rax','rcx','rdx','r8','r9','r10','r11','xmm0','xmm1','xmm2','xmm3','xmm4','xmm5'}
            uses[i.address]=use-{'rip','rsp','rbp','rflags','eflags','cs','ds','es','fs','gs','ss'}
            defs[i.address]=define
            edges[i.address]=[] if i.mnemonic=='ret' else [i.address+i.size]
            if i.mnemonic.startswith('j') and i.operands[0].type==X86_OP_IMM:
                target=i.operands[0].imm
                if target<i.address and start<=target<end:headers.add(target)
                edges[i.address]=[target] if i.mnemonic=='jmp' else [target,i.address+i.size]
            elif i.mnemonic=='jmp':
                # An indirect JMP does not fall through into the next decoder block.
                # Learned destinations are proven concrete/finite selectors; before
                # learning, keep every local block as a conservative possibility.
                edges[i.address]=list(self.native_edges[i.address]) if i.address in self.native_edges else None
        live={pc:set() for pc in uses}
        for _ in range(len(insns)+1):
            changed=False
            # Unknown indirect transfers have the same conservative successor set.
            # Share its union instead of materializing a dense graph at every JMP.
            unknown=set().union(*live.values()) if any(v is None for v in edges.values()) else set()
            for i in reversed(insns):
                outgoing=unknown if edges[i.address] is None else set().union(*(live.get(s,set()) for s in edges[i.address]))
                new=uses[i.address]|(outgoing-defs[i.address])
                if new!=live[i.address]:live[i.address]=new;changed=True
            if not changed:break
        self.analysis_cache[signature]=(headers,live)
        return headers,live

    @staticmethod
    def canonical(reg):
        aliases={'eax':'rax','ax':'rax','al':'rax','ah':'rax','ebx':'rbx','bx':'rbx','bl':'rbx','bh':'rbx',
                 'ecx':'rcx','cx':'rcx','cl':'rcx','ch':'rcx','edx':'rdx','dx':'rdx','dl':'rdx','dh':'rdx',
                 'esi':'rsi','si':'rsi','sil':'rsi','edi':'rdi','di':'rdi','dil':'rdi',
                 'ebp':'rbp','bp':'rbp','bpl':'rbp','esp':'rsp','sp':'rsp','spl':'rsp'}
        if reg in aliases:return aliases[reg]
        if re.fullmatch(r'r\d+[dwb]',reg):return reg[:-1]
        return reg

    @staticmethod
    def reg_id(reg):
        name='UC_X86_REG_'+reg.upper()
        if name not in globals():raise Unsupported('Unmodeled native register '+reg)
        return globals()[name]

    def register(self, reg):
        value=self.regs.get(self.canonical(reg),self.u.reg_read(self.reg_id(reg)))
        if isinstance(value,dict) and value.get('kind')=='native_lanes' and (reg.startswith('e') or re.fullmatch(r'r\d+d',reg)):
            return slice_value(value,0,4)
        return value

    def set_register(self,reg,value,concrete=None):
        key=self.canonical(reg)
        if isinstance(value,dict):
            self.regs[key]=value
            if concrete is None:concrete=0x70000000+value.get('slot',1)*0x100
        else:
            self.regs.pop(key,None)
            concrete=value if concrete is None else concrete
        self.u.reg_write(self.reg_id(key),concrete & ((1 << (128 if key.startswith('xmm') else 64))-1))

    def mem_read(self,addr,size):
        self.memory_events.append(('read',addr,size,self.steps))
        buffer=next((b for b in self.native_buffers if b['base']<=addr<b['base']+b['capacity']),None)
        if buffer:
            offset=addr-buffer['base']
            if offset%buffer['width'] or size!=buffer['width']:raise Unsupported('Unaligned or vector primitive buffer read')
            return expression('arrayget',buffer['component'],component=buffer['component'],array=buffer['array'],index=constant(offset//buffer['width']))
        if (addr,size) in self.memory:return self.memory[(addr,size)]
        for (a,n),value in self.memory.items():
            if a==addr and size>=n:return value
            if a<=addr and addr+size<=a+n:return slice_value(value,addr-a,size)
            if addr<a+n and a<addr+size:
                raise Unsupported('Partial read of symbolic stack data at 0x%x' % addr)
        return self.image.get(addr,size)

    def mem_write(self,addr,size,value):
        self.memory_events.append(('write',addr,size,self.steps))
        buffer=next((b for b in self.native_buffers if b['base']<=addr<b['base']+b['capacity']),None)
        if buffer:
            offset=addr-buffer['base']
            if offset%buffer['width'] or size!=buffer['width']:raise Unsupported('Unaligned or vector primitive buffer write')
            self.current_nodes.append({'kind':'arrayput','component':buffer['component'],'array':buffer['array'],'index':constant(offset//buffer['width']),'value':self.value(value,buffer['component'])})
            self.effects+=1;return
        for a,n in list(self.memory):
            if addr<a+n and a<addr+size:
                if n==8 and size==4 and addr in (a,a+4):
                    old=self.memory.pop((a,n))
                    low=value if addr==a else slice_value(old,0,4)
                    high=value if addr==a+4 else slice_value(old,4,4)
                    merged=combine(low,high)
                    if isinstance(merged,dict):self.memory[(a,8)]=merged
                    return
                if a<=addr and addr+size<=a+n and size in (1,2):
                    old=self.memory.pop((a,n))
                    parts=[slice_value(old,i,1) for i in range(n)]
                    parts[addr-a:addr-a+size]=[slice_value(value,i,1) for i in range(size)]
                    self.memory[(a,n)]={'kind':'native_bytes','type':'J' if n>4 else 'I','bytes':parts}
                    return
                if a!=addr or size<n:
                    raise Unsupported('Partial overwrite of symbolic memory')
                del self.memory[(a,n)]
        if isinstance(value,dict):self.memory[(addr,size)]=value

    def address(self,insn,op):
        m=op.mem
        for reg in (m.base,m.index):
            if reg and insn.reg_name(reg)!='rip' and isinstance(self.register(insn.reg_name(reg)),dict):
                raise Unsupported('Symbolic native memory address at 0x%x' % insn.address)
        b=(insn.address+insn.size) if m.base and insn.reg_name(m.base)=='rip' else self.u.reg_read(self.reg_id(insn.reg_name(m.base))) if m.base else 0
        idx=self.u.reg_read(self.reg_id(insn.reg_name(m.index))) if m.index else 0
        return (b+idx*m.scale+m.disp)&0xffffffffffffffff

    def read(self,insn,op):
        if op.type==X86_OP_REG:
            value=self.register(insn.reg_name(op.reg))
            if isinstance(value,dict) and category(value['type'])=='J' and op.size==4:
                return expression('numeric_convert','I',value=value)
            return value
        if op.type==X86_OP_IMM:return op.imm
        if op.type==X86_OP_MEM:
            mem=op.mem
            base=self.register(insn.reg_name(mem.base)) if mem.base and insn.reg_name(mem.base)!='rip' else insn.address+insn.size if mem.base else 0
            if isinstance(base,int):
                pointer=base+mem.disp
                buffer=next((b for b in self.native_buffers if b['base']<=pointer<b['base']+b['capacity']),None)
                if buffer and mem.index:
                    index=self.register(insn.reg_name(mem.index))
                    if mem.scale!=buffer['width'] or op.size!=buffer['width'] or (pointer-buffer['base'])%buffer['width']:raise Unsupported('Unsupported primitive buffer index layout')
                    idx=self.value(index,'I');offset=(pointer-buffer['base'])//buffer['width']
                    if offset:idx=expression('binary','I',op='add',left=idx,right=constant(offset))
                    return expression('arrayget',buffer['component'],component=buffer['component'],array=buffer['array'],index=idx)
            if mem.index:
                index=self.register(insn.reg_name(mem.index))
                if isinstance(index,dict):
                    count=self.bounds.get(json.dumps(index,sort_keys=True))
                    keys=list(range(count)) if count is not None and count<=128 else self.correlated_values(index)
                    if keys is None or len(keys)>128:raise Unsupported('Unbounded symbolic native table at 0x%x' % insn.address)
                    base=self.register(insn.reg_name(mem.base)) if mem.base else 0
                    if isinstance(base,dict) or mem.scale!=op.size:raise Unsupported('Unmodeled native table layout')
                    values=[signed(self.image.get(base+mem.disp+i*mem.scale,op.size),op.size*8) for i in keys]
                    return expression('table','J',index=index,keys=keys,values=values)
            return self.mem_read(self.address(insn,op),op.size)
        raise Unsupported('Unknown operand')

    def write_symbol(self,insn,op,value):
        if op.type==X86_OP_REG:
            key=self.canonical(insn.reg_name(op.reg))
            if isinstance(value,dict):self.regs[key]=value
            else:self.regs.pop(key,None)
        elif op.type==X86_OP_MEM:self.mem_write(self.address(insn,op),op.size,value)
        else:raise Unsupported('Unknown destination')

    def value(self,v,typ='I'):
        v=java_value(v,typ)
        if isinstance(v,dict):return v
        if category(typ)=='A':
            if v==0:return constant(None,typ)
            info=self.image.info(v)
            if info[0]=='string':return constant(info[1],'Ljava/lang/String;')
            if info[0]=='class':return expression('class','Ljava/lang/Class;',name=info[1])
            if info[0]=='lookup':return expression('call','Ljava/lang/invoke/MethodHandles$Lookup;',owner='java/lang/invoke/MethodHandles',name='lookup',desc='()Ljava/lang/invoke/MethodHandles$Lookup;',args=[],itf=False,mode='static')
            raise Unsupported('Opaque handle used as Java value: %r' % (info,))
        if typ=='F':return constant(struct.unpack('<f',struct.pack('<I',v&0xffffffff))[0],'F')
        if typ=='D':return constant(struct.unpack('<d',struct.pack('<Q',v&0xffffffffffffffff))[0],'D')
        return constant(signed(v,64 if typ=='J' else 32),typ)

    def temp(self,value,nodes):
        slot=self.next_local
        self.next_local+=2 if value['type'] in ('J','D') else 1
        nodes.append({'kind':'store','slot':slot,'type':value['type'],'value':value})
        self.effects+=1
        result=expression('local',value['type'],slot=slot)
        self.local_defs[slot]=value
        if value['kind']=='alloc':result.update(uninitialized=True,allocation=slot,allocationType=value['owner'])
        return result

    def finite_values(self,value,seen=frozenset()):
        """A proven finite selector domain; loop-phi locals are never assumed constant."""
        if isinstance(value,int):return [value]
        if not isinstance(value,dict) or self.has_exception(value):return None
        kind=value['kind']
        if kind=='const' and isinstance(value['value'],int):return [value['value']]
        if kind=='local':
            if value['type']=='Z':return [0,1]
            slot=value['slot']
            if slot in seen or slot not in self.local_defs:return None
            return self.finite_values(self.local_defs[slot],seen|{slot})
        if kind=='compare':return [0,1]
        if kind=='select':
            a=self.finite_values(value['yes'],seen);b=self.finite_values(value['no'],seen)
            return sorted(set(a+b)) if a is not None and b is not None else None
        if kind in ('convert','numeric_convert'):
            values=self.finite_values(value['value'],seen)
            if values is None:return None
            if kind=='numeric_convert':return [signed(n,32) if value['type']=='I' else n for n in values]
            bits={'B':8,'S':16,'I':32}[value['source']]
            return sorted({n&((1<<bits)-1) if value.get('unsigned') else signed(n,bits) for n in values})
        if kind=='binary':
            a=self.finite_values(value['left'],seen);b=self.finite_values(value['right'],seen)
            if a is None or b is None or len(a)*len(b)>128:return None
            result=set();bits=64 if value['type']=='J' else 32
            for x in a:
                for y in b:
                    op=value['op']
                    if op=='add':n=x+y
                    elif op=='sub':n=x-y
                    elif op=='mul':n=x*y
                    elif op=='and':n=x&y
                    elif op=='or':n=x|y
                    elif op=='xor':n=x^y
                    elif op=='shl':n=x<<(y&(bits-1))
                    elif op=='shr':n=signed(x,bits)>>(y&(bits-1))
                    elif op=='ushr':n=(x&((1<<bits)-1))>>(y&(bits-1))
                    else:return None
                    result.add(signed(n,bits))
            return sorted(result)
        return None

    def correlated_values(self,root):
        atoms={}
        def evaluate(v,env,collect=False):
            if isinstance(v,int):return v
            if not isinstance(v,dict) or self.has_exception(v):raise Unsupported('Non-finite selector input')
            k=v['kind']
            if k=='const' and isinstance(v['value'],int):return v['value']
            if k=='local':
                if v['type']!='Z':raise Unsupported('Unbounded selector local')
                key=('bool',v['slot']);atoms[key]=[0,1]
                return env.get(key,0)
            if k=='compare':
                try:a=evaluate(v['left'],env,collect);b=evaluate(v['right'],env,collect)
                except Unsupported:
                    pair={'ne':('eq',True),'ge':('lt',True),'le':('gt',True),'uge':('ult',True),'ule':('ugt',True)}
                    op,negated=pair.get(v['op'],(v['op'],False));canon={**v,'op':op}
                    key=('predicate',json.dumps(canon,sort_keys=True));atoms[key]=[0,1]
                    return int(not env.get(key,0)) if negated else env.get(key,0)
                op=v['op']
                if op.startswith('u'):
                    bits=64 if v['left']['type']=='J' else 32;a&=(1<<bits)-1;b&=(1<<bits)-1;op=op[1:]
                return int({'eq':a==b,'ne':a!=b,'lt':a<b,'le':a<=b,'gt':a>b,'ge':a>=b}[op])
            if k=='select':
                cond=evaluate(v['condition'],env,collect)
                if collect:evaluate(v['yes'],env,True);evaluate(v['no'],env,True)
                return evaluate(v['yes'] if cond else v['no'],env,collect)
            if k=='table':
                index=evaluate(v['index'],env,collect);keys=v.get('keys',list(range(len(v['values']))))
                if index not in keys:raise Unsupported('Selector outside proven native table domain')
                return v['values'][keys.index(index)]
            if k in ('convert','numeric_convert'):
                n=evaluate(v['value'],env,collect)
                if k=='numeric_convert':return signed(n,32) if v['type']=='I' else n
                bits={'B':8,'S':16,'I':32}[v['source']]
                return n&((1<<bits)-1) if v.get('unsigned') else signed(n,bits)
            if k=='binary':
                a=evaluate(v['left'],env,collect);b=evaluate(v['right'],env,collect);op=v['op'];bits=64 if v['type']=='J' else 32
                if op=='add':n=a+b
                elif op=='sub':n=a-b
                elif op=='mul':n=a*b
                elif op=='and':n=a&b
                elif op=='or':n=a|b
                elif op=='xor':n=a^b
                elif op=='shl':n=a<<(b&(bits-1))
                elif op=='shr':n=signed(a,bits)>>(b&(bits-1))
                elif op=='ushr':n=(a&((1<<bits)-1))>>(b&(bits-1))
                else:raise Unsupported('Unbounded selector operator')
                return signed(n,bits)
            raise Unsupported('Unbounded selector expression')
        try:
            evaluate(root,{},True)
            if len(atoms)>7:return None
            keys=list(atoms);values=set()
            for combination in itertools.product(*(atoms[k] for k in keys)):
                values.add(evaluate(root,dict(zip(keys,combination))))
            return sorted(values)
        except (Unsupported,KeyError,ValueError):return self.finite_values(root)

    def terminal_epilogue(self,pc):
        for i in self.cs.disasm(bytes(self.u.mem_read(pc,160)),pc):
            if i.mnemonic=='ret':return True
            if i.mnemonic not in ('mov','movzx','movsx','movsxd','movaps','movdqa','add','sub','lea','pop','nop'):return False
            if i.mnemonic in ('mov','movaps','movdqa') and i.operands[0].type==X86_OP_MEM:
                if i.reg_name(i.operands[0].mem.base) not in ('rsp','rbp'):return False
        return False

    def native_args(self,name):
        count=4
        concrete=self.image.arguments(4)
        if name.startswith('Call') or name in ('NewObject','NewObjectV','NewObjectA'):
            start=4 if 'Nonvirtual' in name else 3
            info=self.image.info(concrete[3] if 'Nonvirtual' in name else concrete[2])
            if len(info)!=4 or info[0] not in ('GetMethodID','GetStaticMethodID'):raise Unsupported('Invalid method ID in '+name)
            types,_=descriptor(info[3])
            count=max(4,start+(1 if name.endswith(('MethodA','MethodV','ObjectA','ObjectV')) else len(types)))
        elif name.endswith('ArrayRegion'):count=5
        concrete=self.image.arguments(count)
        sp=self.u.reg_read(UC_X86_REG_RSP)
        symbolic=[self.register(x) for x in ('rcx','rdx','r8','r9')]
        symbolic += [self.mem_read(sp+40+i*8,8) for i in range(count-4)]
        return concrete,symbolic

    def method_params(self,name,info,a,c):
        args,_=descriptor(info[3])
        start=4 if 'Nonvirtual' in name else 3
        by_array=name.endswith(('MethodA','MethodV')) or name in ('NewObjectA','NewObjectV')
        if by_array:
            ptr=c[start]
            values=[self.mem_read(ptr+i*8,8) for i in range(len(args))]
        else:values=a[start:start+len(args)]
        if len(values)!=len(args):raise Unsupported('JNI argument count overflow')
        return [self.value(v,'D' if t=='F' and not by_array else t) for v,t in zip(values,args)]

    def jni(self,name,nodes):
        c,a=self.native_args(name)
        self.jni_calls.append(name)
        used={'rcx'}
        if name in ('FindClass','NewStringUTF','GetDirectBufferAddress','Throw','AllocObject','GetArrayLength','NewGlobalRef','NewLocalRef','DeleteGlobalRef','DeleteLocalRef','PopLocalFrame'):used.add('rdx')
        elif name in ('GetFieldID','GetStaticFieldID','GetMethodID','GetStaticMethodID','RegisterNatives'):used|={'rdx','r8','r9'}
        elif name.startswith(('Get','Set')) and name.endswith('Field'):
            used|={'rdx','r8'}
            if name.startswith('Set'):used.add('xmm3' if 'Float' in name or 'Double' in name else 'r9')
        elif name.startswith('Call') or name in ('NewObject','NewObjectV','NewObjectA'):
            used|={'rdx','r8'}
            mid=c[3] if 'Nonvirtual' in name else c[2]
            entry=self.image.info(mid)
            if len(entry)!=4 or entry[0] not in ('GetMethodID','GetStaticMethodID'):
                raise Unsupported('JNI method ID has invalid provenance in '+name+': '+repr(entry))
            argtypes,_=descriptor(entry[3])
            if 'Nonvirtual' in name or argtypes or name.endswith(('MethodV','MethodA','ObjectV','ObjectA')):used.add('r9')
        elif name in ('IsInstanceOf','IsSameObject','ThrowNew','NewString','GetObjectArrayElement'):used|={'rdx','r8'}
        elif name=='SetObjectArrayElement':used|={'rdx','r8','r9'}
        elif name not in ('ExceptionCheck','ExceptionOccurred','ExceptionClear','ExceptionDescribe'):used|={'rdx','r8','r9'}
        return_pc=self.image.get(self.u.reg_read(UC_X86_REG_RSP))
        call_pc=next((pc for pc,i in self.insn_cache.items() if i.mnemonic=='call' and pc+i.size==return_pc),None)
        if call_pc is not None:self.call_uses[call_pc]=used
        pointers=[c[1]] if name in ('FindClass','NewStringUTF') else [c[2],c[3]] if name in ('GetFieldID','GetStaticFieldID','GetMethodID','GetStaticMethodID') else []
        for pointer in pointers:
            length=len(self.image.string(pointer).encode('utf8'))+1
            if any(pointer<addr+size and addr<pointer+length for addr,size in self.memory):raise Unsupported('Symbolic native string content')
        # Class resolution is infrastructure, not an application call.
        if name in ('FindClass','GetFieldID','GetStaticFieldID','GetMethodID','GetStaticMethodID','RegisterNatives','GetDirectBufferAddress'):
            arity=2 if name in ('FindClass','GetDirectBufferAddress') else 4
            if any(isinstance(x,dict) for x in a[1:arity]):raise Unsupported('Symbolic JNI metadata lookup '+name)
            return self.image.concrete_jni(name,c)
        if name in ('DeleteLocalRef','DeleteGlobalRef','PushLocalFrame','EnsureLocalCapacity'):return 0
        if name in ('NewGlobalRef','NewLocalRef','PopLocalFrame'):return a[1]
        if name=='ExceptionCheck':return 1 if self.pending_exception else expression('exception','I')
        if name=='ExceptionOccurred':return expression('pending','Ljava/lang/Throwable;',slot=self.exception_slot)
        if name=='ExceptionClear':
            self.pending_exception=False
            nodes.append({'kind':'clear_exception'})
            return 0
        if name=='NewStringUTF':return self.image.handle(('string',self.image.string(c[1])))
        if name=='NewString':
            buffer=next((b for b in self.native_buffers if b['base']<=c[1]<b['base']+b['capacity']),None)
            if buffer:
                if buffer['component']!='C':raise Unsupported('NewString from a non-char native buffer')
                start=(c[1]-buffer['base'])//2
                return self.temp(expression('new','Ljava/lang/String;',owner='java/lang/String',desc='([CII)V',args=[buffer['array'],constant(start),self.value(a[2])]),nodes)
            if isinstance(a[2],dict):raise Unsupported('Symbolic UTF-16 string length')
            text=bytes(self.u.mem_read(c[1],c[2]*2)).decode('utf-16-le')
            return self.image.handle(('string',text))
        if name in ('GetStringCritical','GetStringChars'):
            value=self.value(a[1],'Ljava/lang/String;')
            array=self.temp(expression('call','[C',owner='java/lang/String',name='toCharArray',desc='()[C',args=[],itf=False,mode='virtual',object=value),nodes)
            ptr=self.image.concrete_import('calloc',[65536,2])
            self.native_buffers.append({'base':ptr,'capacity':131072,'width':2,'component':'C','array':array,'string':value})
            if c[2]:self.image.put(c[2],1,1)
            return ptr
        if name in ('ReleaseStringCritical','ReleaseStringChars'):return 0
        if name.startswith(('CallStaticObjectMethod','CallObjectMethod')):
            info=self.image.info(c[2])
            if info[1:3] in (('java/lang/invoke/MethodHandles','lookup'),('java/lang/invoke/MethodHandles$Lookup','findClass')):
                return self.image.concrete_jni(name,c)
        field=re.fullmatch(r'(Get|Set)(Static)?(Object|Boolean|Byte|Char|Short|Int|Long|Float|Double)Field',name)
        if field:
            action,static,_=field.groups()
            info=self.image.info(c[2])
            if info[0] not in ('GetFieldID','GetStaticFieldID'):raise Unsupported('Not a field ID')
            owner,member,typ=info[1:]
            attrs={'owner':owner,'name':member,'type':typ,'static':bool(static)}
            if not static:attrs['object']=self.value(a[1],'L'+owner+';')
            if action=='Get':return self.temp(expression('field',**attrs),nodes)
            v=a[3]
            if typ in ('F','D'):v=self.register('xmm3')
            nodes.append({'kind':'putfield',**attrs,'value':self.value(v,typ)})
            self.effects+=1
            return 0
        if name=='IsInstanceOf':
            owner=self.image.info(c[2])[1]
            return expression('instanceof','I',value=self.value(a[1],'Ljava/lang/Object;'),name=owner)
        if name=='IsSameObject':return expression('compare','I',op='eq',left=self.value(a[1],'Ljava/lang/Object;'),right=self.value(a[2],'Ljava/lang/Object;'))
        if name=='ThrowNew':
            owner=self.image.info(c[1])[1]
            nodes.append({'kind':'throw','value':expression('new','L'+owner+';',owner=owner,desc='(Ljava/lang/String;)V',args=[constant(self.image.string(c[2]),'Ljava/lang/String;')])})
            self.pending_exception=True
            return 0
        if name=='Throw':
            v=self.value(a[1],'Ljava/lang/Throwable;')
            nodes.append({'kind':'propagate','slot':self.exception_slot} if v['kind']=='pending' else {'kind':'throw','value':v})
            self.pending_exception=True
            return 0
        if name=='AllocObject':
            owner=self.image.info(c[1])[1]
            return self.temp(expression('alloc','L'+owner+';',owner=owner),nodes)
        if name in ('NewObject','NewObjectV','NewObjectA'):
            info=self.image.info(c[2])
            return self.temp(expression('new','L'+info[1]+';',owner=info[1],desc=info[3],args=self.method_params(name,info,a,c)),nodes)
        call=re.fullmatch(r'Call(Static|Nonvirtual)?(Object|Boolean|Byte|Char|Short|Int|Long|Float|Double|Void)Method([VA])?',name)
        if call:
            mode,_,_=call.groups()
            info=self.image.info(c[3] if mode=='Nonvirtual' else c[2])
            owner,member,desc=info[1:]
            _,typ=descriptor(desc)
            itf=bool(self.classes.get(owner,{}).get('access',0)&0x200)
            attrs={'owner':owner,'name':member,'desc':desc,'args':self.method_params(name,info,a,c),'itf':itf,
                   'mode':'static' if mode=='Static' else 'special' if mode=='Nonvirtual' or member=='<init>' else 'interface' if itf else 'virtual'}
            if mode!='Static':attrs['object']=self.value(a[1],'L'+owner+';')
            value=expression('call',typ,**attrs)
            if member=='<init>' and attrs.get('object',{}).get('uninitialized'):
                allocation=attrs['object']['allocation']
                def initialized(v):
                    if isinstance(v,dict):
                        if v.get('allocation')==allocation:v.pop('uninitialized',None)
                        for x in v.values():initialized(x)
                    elif isinstance(v,(list,tuple)):
                        for x in v:initialized(x)
                # Keep the constructor receiver tagged until emission; update all aliases.
                value['object']=copy.deepcopy(attrs['object'])
                initialized(self.regs);initialized(self.memory);initialized(self.loop_history)
            if typ=='V':nodes.append({'kind':'eval','value':value});self.effects+=1;return 0
            return self.temp(value,nodes)
        newarray=re.fullmatch(r'New(Boolean|Byte|Char|Short|Int|Long|Float|Double)Array',name)
        if newarray:
            typ={'Boolean':'Z','Byte':'B','Char':'C','Short':'S','Int':'I','Long':'J','Float':'F','Double':'D'}[newarray[1]]
            return self.temp(expression('newarray','['+typ,component=typ,length=self.value(a[1])),nodes)
        if name=='NewObjectArray':
            component=self.image.info(c[2])[1]
            if a[3]!=0:raise Unsupported('Object array requires a non-null fill operation')
            return self.temp(expression('newarray','[L'+component+';',component='L'+component+';',length=self.value(a[1])),nodes)
        if name=='GetArrayLength':return self.temp(expression('arraylength','I',value=self.value(a[1],'[Ljava/lang/Object;')),nodes)
        if name=='GetStringLength':
            return self.temp(expression('call','I',owner='java/lang/String',name='length',desc='()I',args=[],itf=False,mode='virtual',object=self.value(a[1],'Ljava/lang/String;')),nodes)
        if name=='GetObjectArrayElement':return self.temp(expression('arrayget','Ljava/lang/Object;',array=self.value(a[1],'[Ljava/lang/Object;'),index=self.value(a[2])),nodes)
        if name=='SetObjectArrayElement':
            nodes.append({'kind':'arrayput','array':self.value(a[1],'[Ljava/lang/Object;'),'index':self.value(a[2]),'value':self.value(a[3],'Ljava/lang/Object;')});return 0
        region=re.fullmatch(r'(Get|Set)(Boolean|Byte|Char|Short|Int|Long|Float|Double)ArrayRegion',name)
        if region:
            # One-element regions are scalar array operations, including the
            # JNI bounds/null check. Larger copies need a separate snapshot model.
            if isinstance(a[3],dict) or signed(a[3])!=1:raise Unsupported('Primitive array region requires a single concrete element')
            if isinstance(a[4],dict):raise Unsupported('Symbolic primitive array region buffer')
            typ={'Boolean':'Z','Byte':'B','Char':'C','Short':'S','Int':'I','Long':'J','Float':'F','Double':'D'}[region[2]]
            width={'Z':1,'B':1,'C':2,'S':2,'I':4,'J':8,'F':4,'D':8}[typ]
            attrs={'component':typ,'array':self.value(a[1],'['+typ),'index':self.value(a[2])}
            if region[1]=='Get':
                value=self.temp(expression('arrayget',typ,**attrs),nodes)
                self.mem_write(c[4],width,value)
            else:
                nodes.append({'kind':'arrayput',**attrs,'value':self.value(self.mem_read(c[4],width),typ)})
                self.effects+=1
            return 0
        raise Unsupported('Unmodeled JNI operation '+name)

    def compare(self,mnemonic):
        if self.flags is None:raise Unsupported('Symbolic jump with no modeled flags')
        left,right,origin,width=self.flags
        if mnemonic in ('js','jns'):
            typ='J' if width==64 else 'I'
            value=self.value(left,typ)
            if origin=='cmp':value=expression('binary',typ,op='sub',left=value,right=self.value(right,typ))
            if width<32:value=expression('convert','I',value=value,source='B' if width==8 else 'S',unsigned=False)
            return expression('compare','I',op='lt' if mnemonic=='js' else 'ge',left=value,right=constant(0,typ))
        rel={'je':'eq','jz':'eq','jne':'ne','jnz':'ne','jl':'lt','jnge':'lt','jle':'le','jng':'le','jg':'gt','jnle':'gt','jge':'ge','jnl':'ge','jb':'ult','jc':'ult','jnae':'ult','jbe':'ule','jna':'ule','ja':'ugt','jnbe':'ugt','jae':'uge','jnb':'uge','jnc':'uge'}.get(mnemonic)
        if rel is None:raise Unsupported('Unmodeled symbolic condition '+mnemonic)
        if origin not in ('cmp','test','and','or','xor') and not (origin in ('add','sub','inc','dec') and rel in ('eq','ne')):
            raise Unsupported('Condition depends on unmodeled native carry/overflow flags after '+origin)
        typ=left.get('type','I') if isinstance(left,dict) else right.get('type','I') if isinstance(right,dict) else 'I'
        a,b=self.value(left,typ),self.value(right,typ)
        if width<32:
            if category(typ)=='A':raise Unsupported('Partial native reference comparison')
            source='B' if width==8 else 'S'
            unsigned=rel not in ('lt','le','gt','ge')
            a=expression('convert','I',value=a,source=source,unsigned=unsigned)
            b=expression('convert','I',value=b,source=source,unsigned=unsigned)
        return expression('compare','I',op=rel,left=a,right=b)

    def state(self):
        return self.image.snapshot(),copy.deepcopy(self.regs),copy.deepcopy(self.memory),copy.deepcopy(self.flags),copy.deepcopy(self.bounds),copy.deepcopy(self.loop_history),self.effects,copy.deepcopy(self.memory_events),self.pending_exception,copy.deepcopy(self.native_buffers)

    def restore(self,state):
        image,regs,memory,flags,bounds,history,effects,events,pending,buffers=state
        self.image.restore(image);self.regs=copy.deepcopy(regs);self.memory=copy.deepcopy(memory);self.flags=copy.deepcopy(flags);self.bounds=copy.deepcopy(bounds)
        self.loop_history=copy.deepcopy(history);self.effects=effects
        self.memory_events=copy.deepcopy(events)
        self.pending_exception=pending
        self.native_buffers=copy.deepcopy(buffers)

    def constrain(self,cond,truth):
        if cond['kind']!='compare':return
        right=cond['right']
        if right['kind']!='const' or not isinstance(right['value'],int):return
        op=cond['op'];limit=right['value']
        if (op=='ule' and truth) or (op=='ugt' and not truth):count=limit+1
        elif (op=='ult' and truth) or (op=='uge' and not truth):count=limit
        else:return
        if 0<count<=128:self.bounds[json.dumps(cond['left'],sort_keys=True)]=count

    @staticmethod
    def find_table(value):
        if not isinstance(value,dict):return None
        if value.get('kind')=='table':return value
        found=[Lifter.find_table(x) for x in value.values() if isinstance(x,dict)]
        return next((x for x in found if x is not None),None)

    @staticmethod
    def table_address(value,index):
        kind=value['kind']
        if kind=='table':return value['values'][index]
        if kind=='const':return value['value']
        if kind=='convert':return Lifter.table_address(value['value'],index)
        if kind=='binary':
            a=Lifter.table_address(value['left'],index);b=Lifter.table_address(value['right'],index)
            if value['op']=='add':return (a+b)&0xffffffffffffffff
            if value['op']=='sub':return (a-b)&0xffffffffffffffff
        raise Unsupported('Unmodeled switch target expression')

    @staticmethod
    def exception_value(x,v):
        if x['kind']=='exception':return v
        if x['kind']=='const':return x['value']
        if x['kind']=='convert':
            n=Lifter.exception_value(x['value'],v);bits=8 if x['source']=='B' else 16 if x['source']=='S' else 32
            return n&((1<<bits)-1) if x.get('unsigned') else signed(n,bits)
        if x['kind']=='compare':
            a=Lifter.exception_value(x['left'],v);b=Lifter.exception_value(x['right'],v)
            return int({'eq':a==b,'ne':a!=b,'lt':a<b,'le':a<=b,'gt':a>b,'ge':a>=b}[x['op']])
        raise Unsupported('Nontrivial exception predicate')

    @staticmethod
    def has_exception(x):
        if isinstance(x,dict):return x.get('kind')=='exception' or any(Lifter.has_exception(v) for v in x.values())
        if isinstance(x,list):return any(Lifter.has_exception(v) for v in x)
        return False

    @staticmethod
    def propagates(nodes):
        for node in nodes:
            if node['kind'] in ('return','propagate','label'):continue
            if node['kind']=='store' and node.get('phiInit'):continue
            if node['kind']=='if' and Lifter.propagates(node['then']) and Lifter.propagates(node['else']):continue
            return False
        return True

    def path(self,visited=frozenset()):
        nodes=[]
        while True:
            self.current_nodes=nodes
            self.steps+=1
            if self.steps>self.max_steps:raise Unsupported('Native instruction budget exceeded')
            pc=self.u.reg_read(UC_X86_REG_RIP)
            if pc==self.image.STOP:
                if self.pending_exception:nodes.append({'kind':'propagate','slot':self.exception_slot});return nodes
                v=None if self.result=='V' else self.value(self.register('xmm0' if self.result in ('F','D') else 'rax'),self.result)
                nodes.append({'kind':'return','value':v});return nodes
            if self.image.GATE<=pc<self.image.GATE+len(self.image.names)*16:
                name=self.image.names[(pc-self.image.GATE)//16]
                value=self.jni(name,nodes)
                self.image.return_from_call()
                self.set_register('rax',value)
                if isinstance(value,dict) and value['type'] in ('F','D'):self.set_register('xmm0',value)
                self.flags=None
                continue
            if pc in self.image.imports:raise Unsupported('Native import in method: '+self.image.imports[pc])
            if pc in self.loop_headers:
                if pc not in self.loop_history:
                    self.loop_label_id+=1
                    label='N%x_%d'%(pc,self.loop_label_id)
                    values={r:copy.deepcopy(self.register(r)) for r in self.live[pc]}
                    phis={}
                    # Concrete counters in call-free decoder loops are native
                    # infrastructure, not Java values. Keep executing them concretely.
                    loop_calls=False
                    interval=next(((self.image.base+x.struct.BeginAddress,self.image.base+x.struct.EndAddress) for x in getattr(self.image.pe,'DIRECTORY_ENTRY_EXCEPTION',[]) if self.image.base+x.struct.BeginAddress<=pc<self.image.base+x.struct.EndAddress),None)
                    if interval:
                        candidates=list(self.cs.disasm(bytes(self.u.mem_read(interval[0],interval[1]-interval[0])),interval[0]))
                        tails=[i.address for i in candidates if i.mnemonic.startswith('j') and i.operands[0].type==X86_OP_IMM and i.operands[0].imm==pc and i.address>pc]
                        loop_calls=any(i.mnemonic=='call' and pc<=i.address<=max(tails,default=pc) for i in candidates)
                    # Critical-string loops expose Java characters even with no JNI
                    # call in the backedge interval. Their counters are Java dataflow.
                    loop_calls=loop_calls or any(isinstance(v,int) and any(b['base']<=v<b['base']+b['capacity'] for b in self.native_buffers) for v in values.values())
                    # Only data already proven to be Java-dependent is promoted.
                    # Metadata addresses and cryptographic helper constants stay concrete.
                    for reg,value in values.items():
                        if isinstance(value,dict) and value['kind']=='native_lanes':
                            lower=value['low']
                            if isinstance(lower,dict) and lower.get('kind')!='reference_fragment':
                                slot=self.next_local;self.next_local+=1
                                lowphi=expression('local','I',slot=slot)
                                nodes.append({'kind':'store','slot':slot,'type':'I','value':self.value(lower,'I'),'phiInit':True})
                                phi=combine(lowphi,value['high']);self.regs[reg]=phi;values[reg]=phi;phis[reg]=phi
                            continue
                        if loop_calls and isinstance(value,int) and not reg.startswith('xmm') and -1<=signed(value,64)<=65535:
                            value=constant(signed(value,64),'I')
                        if isinstance(value,dict) and value['kind'] not in ('exception','pending'):
                            typ='Ljava/lang/Object;' if category(value['type'])=='A' else value['type']
                            slot=self.next_local;self.next_local+=2 if typ in ('J','D') else 1
                            phi=expression('local',typ,slot=slot)
                            if value.get('uninitialized'):phi.update(uninitialized=True,allocation=value['allocation'],allocationType=value['allocationType'])
                            nodes.append({'kind':'store','slot':slot,'type':typ,'value':value,'phiInit':True})
                            self.regs[reg]=phi;values[reg]=phi;phis[reg]=phi
                    memory=copy.deepcopy(self.memory);memory_phis={}
                    for cell,value in memory.items():
                        if value['kind']=='native_lanes':
                            lower=value['low']
                            if isinstance(lower,dict) and lower.get('kind')!='reference_fragment':
                                slot=self.next_local;self.next_local+=1
                                lowphi=expression('local','I',slot=slot)
                                nodes.append({'kind':'store','slot':slot,'type':'I','value':self.value(lower,'I'),'phiInit':True})
                                phi=combine(lowphi,value['high']);self.memory[cell]=phi;memory[cell]=phi;memory_phis[cell]=phi
                            continue
                        if value['kind'] in ('exception','pending'):continue
                        typ='Ljava/lang/Object;' if category(value['type'])=='A' else value['type']
                        slot=self.next_local;self.next_local+=2 if typ in ('J','D') else 1
                        phi=expression('local',typ,slot=slot)
                        if value.get('uninitialized'):phi.update(uninitialized=True,allocation=value['allocation'],allocationType=value['allocationType'])
                        nodes.append({'kind':'store','slot':slot,'type':typ,'value':value,'phiInit':True})
                        self.memory[cell]=phi;memory[cell]=phi;memory_phis[cell]=phi
                    self.loop_history[pc]={'label':label,'values':values,'effects':self.effects,'memory':memory,'phis':phis,'memoryPhis':memory_phis,'step':self.steps}
                    nodes.append({'kind':'label','label':label})
                    # LLVM can enter a loop after its increment block on iteration one.
                    # Entering that block later creates a new loop region, not a repeated
                    # unexplored branch in the initial straight-line prefix.
                    visited=frozenset()
                elif self.effects>self.loop_history[pc]['effects'] or any(isinstance(v,dict) and self.register(r)!=v for r,v in self.loop_history[pc]['values'].items()):
                    previous=self.loop_history[pc]
                    _,refined=self.analyze_loops(self.method['address'])
                    assignments=[]
                    for reg,value in previous['values'].items():
                        if reg not in refined.get(pc,set()):continue
                        current=self.register(reg)
                        if current!=value:
                            if reg not in previous['phis']:raise Unsupported('Loop needs a phi for native register '+reg+' at 0x%x'%pc)
                            phi=previous['phis'][reg]
                            assignments.append((phi['low'],self.value(current,'I')) if phi['kind']=='native_lanes' else (phi,self.value(current,phi['type'])))
                    for cell,value in previous['memory'].items():
                        addr,size=cell
                        first=next((e for e in self.memory_events if e[3]>previous['step'] and addr<e[1]+e[2] and e[1]<addr+size),None)
                        if first and first[0]=='write':continue
                        current=self.mem_read(addr,size)
                        if current!=value:
                            if cell not in previous['memoryPhis']:raise Unsupported('Loop needs a phi for symbolic stack data at 0x%x'%pc)
                            phi=previous['memoryPhis'][cell]
                            assignments.append((phi['low'],self.value(current,'I')) if phi['kind']=='native_lanes' else (phi,self.value(current,phi['type'])))
                    parallel=[]
                    for phi,value in assignments:
                        slot=self.next_local;self.next_local+=2 if phi['type'] in ('J','D') else 1
                        nodes.append({'kind':'store','slot':slot,'type':phi['type'],'value':value})
                        parallel.append((phi,expression('local',phi['type'],slot=slot)))
                    for phi,value in parallel:nodes.append({'kind':'store','slot':phi['slot'],'type':phi['type'],'value':value})
                    nodes.append({'kind':'goto','label':previous['label']});return nodes
            if pc not in self.insn_cache:
                insn=next(self.cs.disasm(bytes(self.u.mem_read(pc,15)),pc,count=1),None)
                if insn is None:raise Unsupported('Invalid x64 instruction at 0x%x' % pc)
                self.insn_cache[pc]=insn
            insn=self.insn_cache[pc];self.addresses.add(pc)
            m=insn.mnemonic;ops=insn.operands
            if m.startswith('j') and m!='jmp' and self.flags is not None:
                if pc in visited:raise Unsupported('Symbolic loop/backedge at 0x%x' % pc)
                self.branches+=1
                if self.branches>self.max_branches:raise Unsupported('Symbolic branch budget exceeded')
                cond=self.compare(m)
                state=self.state();target=self.read(insn,ops[0]);fallthrough=pc+insn.size
                is_exception=self.has_exception(cond)
                failed_true=bool(self.exception_value(cond,1)) if is_exception else False
                self.constrain(cond,True)
                if is_exception:self.pending_exception=failed_true
                self.u.reg_write(UC_X86_REG_RIP,target)
                yes=self.path(visited|{pc})
                self.restore(state);self.constrain(cond,False)
                if is_exception:self.pending_exception=not failed_true
                self.u.reg_write(UC_X86_REG_RIP,fallthrough)
                no=self.path(visited|{pc})
                if self.has_exception(cond):
                    exceptional=yes if self.exception_value(cond,1) else no
                    normal=no if self.exception_value(cond,1) else yes
                    if self.propagates(exceptional):nodes.extend(normal)
                    else:
                        index=next((i for i in range(len(nodes)-1,-1,-1) if nodes[i]['kind'] in ('eval','putfield') or (nodes[i]['kind']=='store' and not nodes[i].get('phiInit'))),None)
                        if index is None:raise Unsupported('Exception handler has no local triggering JVM operation')
                        operation=nodes[index];after=nodes[index+1:];nodes=nodes[:index]
                        if operation['kind']=='store' and operation['value'].get('kind')=='alloc':
                            raise Unsupported('JNI allocation has a catch handler before constructor')
                        nodes.append({'kind':'try','operation':operation,'after':after,'normal':normal,'handler':exceptional,'slot':self.exception_slot})
                else:nodes.append({'kind':'if','condition':cond,'then':yes,'else':no})
                return nodes
            if m=='jmp':
                dest=self.read(insn,ops[0])
                if isinstance(dest,dict):
                    table=self.find_table(dest)
                    if table is None:raise Unsupported('Unmodeled symbolic indirect jump')
                    if pc in visited:raise Unsupported('Symbolic switch loop/backedge')
                    state=self.state();cases=[]
                    for i in range(len(table['values'])):self.record_native_target(pc,self.table_address(dest,i))
                    for index in range(len(table['values'])):
                        self.restore(state)
                        self.u.reg_write(UC_X86_REG_RIP,self.table_address(dest,index))
                        cases.append({'value':table.get('keys',list(range(len(table['values']))))[index],'body':self.path(visited|{pc})})
                    nodes.append({'kind':'switch','index':table['index'],'cases':cases});return nodes
                self.record_native_target(pc,dest)
            updates=[]
            if m in ('push','pop'):
                sp=self.u.reg_read(UC_X86_REG_RSP)
                if m=='push':updates.append(('memory',sp-8,8,self.read(insn,ops[0])))
                else:updates.append(('operand',ops[0],self.mem_read(sp,8)))
            elif m.startswith('mov'):
                value=self.read(insn,ops[1])
                if isinstance(value,dict) and value['kind']!='table' and m in ('movsx','movsxd','movzx'):
                    if category(value['type'])=='A':raise Unsupported('Object reference integer conversion')
                    target='J' if ops[0].size==8 else 'I'
                    source='B' if ops[1].size==1 else 'S' if ops[1].size==2 else 'I'
                    value=expression('convert',target,value=value,source=source,unsigned=m=='movzx')
                updates.append(('operand',ops[0],value))
            elif m in ('addss','addsd','subss','subsd','mulss','mulsd','divss','divsd'):
                a,b=self.read(insn,ops[0]),self.read(insn,ops[1])
                if isinstance(a,dict) or isinstance(b,dict):
                    typ='F' if m.endswith('ss') else 'D'
                    updates.append(('operand',ops[0],expression('binary',typ,op=m[:3],left=self.value(a,typ),right=self.value(b,typ))))
                else:updates.append(('operand',ops[0],0))
            elif m in ('cvttsd2si','cvttss2si'):
                value=self.read(insn,ops[1])
                if isinstance(value,dict):
                    updates.append(('operand',ops[0],expression('float_to_int','J' if ops[0].size==8 else 'I',value=value)))
                else:updates.append(('operand',ops[0],0))
            elif m in ('cvtsi2sd','cvtsi2ss'):
                value=self.read(insn,ops[1])
                if isinstance(value,dict):
                    updates.append(('operand',ops[0],expression('numeric_convert','D' if m.endswith('sd') else 'F',value=self.value(value,'J' if ops[1].size==8 else 'I'))))
                else:updates.append(('operand',ops[0],0))
            elif m in ('cvtss2sd','cvtsd2ss'):
                value=self.read(insn,ops[1])
                updates.append(('operand',ops[0],expression('numeric_convert','D' if m=='cvtss2sd' else 'F',value=value) if isinstance(value,dict) else 0))
            elif m=='lea':
                op=ops[1];syms=[]
                for reg in (op.mem.base,op.mem.index):
                    if reg and insn.reg_name(reg)!='rip':
                        v=self.register(insn.reg_name(reg))
                        if isinstance(v,dict):syms.append(v)
                if syms:
                    base=self.register(insn.reg_name(op.mem.base)) if op.mem.base else 0
                    index=self.register(insn.reg_name(op.mem.index)) if op.mem.index else 0
                    if any(category(v['type'])=='A' for v in syms):raise Unsupported('LEA on a Java reference')
                    typ='I' if ops[0].size==4 else 'J'
                    value=expression('binary',typ,op='add',left=self.value(base,typ),right=expression('binary',typ,op='mul',left=self.value(index,typ),right=constant(op.mem.scale,typ)))
                    if op.mem.disp:value=expression('binary',typ,op='add',left=value,right=constant(op.mem.disp,typ))
                    updates.append(('operand',ops[0],value))
                else:updates.append(('operand',ops[0],self.address(insn,op)))
            elif m in ('cmp','test'):
                a,b=self.read(insn,ops[0]),self.read(insn,ops[1])
                if isinstance(a,dict) or isinstance(b,dict):
                    if m=='test' and a!=b:
                        typ=a.get('type','I') if isinstance(a,dict) else b.get('type','I')
                        a=expression('binary',typ,op='and',left=self.value(a,typ),right=self.value(b,typ))
                    self.flags=(a,0 if m=='test' else b,m,ops[0].size*8)
                else:self.flags=None
            elif m in ('add','sub','imul','and','or','xor','shl','sal','shr','sar','neg','inc','dec'):
                if m=='imul' and len(ops)==3:a,b=self.read(insn,ops[1]),self.read(insn,ops[2])
                else:a=self.read(insn,ops[0]);b=self.read(insn,ops[1]) if len(ops)>1 else 1
                if m=='xor' and len(ops)>1 and ops[0].type==ops[1].type==X86_OP_REG and ops[0].reg==ops[1].reg:
                    value=0
                elif isinstance(a,dict) or isinstance(b,dict):
                    opaque=any(category(v['type'])=='A' or v['kind'] in ('native_lanes','reference_fragment') for v in (a,b) if isinstance(v,dict))
                    if opaque:
                        if m not in ('and','or','xor'):raise Unsupported('Arithmetic on Java reference: '+m+' at 0x%x'%pc)
                        value=bitop(m,a,b)
                        updates.append(('operand',ops[0],value));self.flags=(value,0,m,ops[0].size*8) if isinstance(value,dict) else None
                        self.u.emu_start(pc,self.image.STOP,count=1)
                        for update in updates:
                            if update[0]=='operand':self.write_symbol(insn,update[1],update[2])
                        continue
                    typ='I' if ops[0].size<=4 else 'J'
                    op={'imul':'mul','sal':'shl','shr':'ushr','sar':'shr','inc':'add','dec':'sub'}.get(m,m)
                    value=expression('unary',typ,op='neg',value=self.value(a,typ)) if m=='neg' else expression('binary',typ,op=op,left=self.value(a,typ),right=self.value(b,'I' if op in ('shl','shr','ushr') else typ))
                else:value=None
                self.flags=(value,0,m,ops[0].size*8) if isinstance(value,dict) else None
                if value is not None:updates.append(('operand',ops[0],value))
                else:updates.append(('operand',ops[0],0))
            elif m.startswith('set'):
                if self.flags is not None:updates.append(('operand',ops[0],self.compare('j'+m[3:])))
            elif m.startswith('cmov'):
                left,right=self.read(insn,ops[0]),self.read(insn,ops[1])
                if self.flags is not None:
                    cond=self.compare('j'+m[4:])
                    typ=left['type'] if isinstance(left,dict) else right['type'] if isinstance(right,dict) else 'J' if ops[0].size==8 else 'I'
                    if self.has_exception(cond):
                        normal=right if self.exception_value(cond,0) else left
                        exceptional=left if self.exception_value(cond,0) else right
                        if exceptional!=0 and not self.terminal_epilogue(pc+insn.size):raise Unsupported('Exception cmov has non-default exceptional value')
                        if exceptional!=0:self.notes.append('Pending JNI exception suppresses epilogue return bits at 0x%x'%pc)
                        updates.append(('operand',ops[0],normal))
                    else:updates.append(('operand',ops[0],expression('select',typ,condition=cond,yes=self.value(right,typ),no=self.value(left,typ))))
                elif isinstance(left,dict) or isinstance(right,dict):
                    f=self.u.reg_read(UC_X86_REG_EFLAGS);zf=bool(f&64);cf=bool(f&1);sf=bool(f&128);of=bool(f&2048)
                    truth={'e':zf,'z':zf,'ne':not zf,'nz':not zf,'b':cf,'be':cf or zf,'a':not cf and not zf,'ae':not cf,'l':sf!=of,'le':zf or sf!=of,'g':not zf and sf==of,'ge':sf==of}.get(m[4:])
                    if truth is None:raise Unsupported('Unmodeled concrete cmov condition '+m)
                    updates.append(('operand',ops[0],right if truth else left))
            elif m in ('nop','call','ret','jmp','leave','endbr64') or m.startswith('j'):
                pass
            else:
                reads,writes=insn.regs_access()
                tainted=any(isinstance(self.register(insn.reg_name(r)),dict) for r in reads if insn.reg_name(r) not in ('rflags','eflags','rip'))
                for op in ops:
                    if op.type==X86_OP_MEM and isinstance(self.read(insn,op),dict):tainted=True
                if tainted:raise Unsupported('Unmodeled symbolic instruction %s at 0x%x' % (m,pc))
                for r in writes:
                    name=insn.reg_name(r)
                    if name in ('eflags','rflags'):self.flags=None
                    else:self.regs.pop(self.canonical(name),None)
            for op in ops:
                if op.type==X86_OP_MEM and op.mem.index and isinstance(self.register(insn.reg_name(op.mem.index)),dict):
                    self.u.reg_write(self.reg_id(self.canonical(insn.reg_name(op.mem.index))),0)
            self.u.emu_start(pc,self.image.STOP,count=1)
            for update in updates:
                if update[0]=='memory':self.mem_write(update[1],update[2],update[3])
                else:self.write_symbol(insn,update[1],update[2])

    def lift(self):
        nodes=self.path()
        return {'tree':nodes,'steps':self.steps,'branches':self.branches,'adaptations':self.notes,
                'nativeAddresses':sorted(self.addresses),'jniCalls':self.jni_calls}
