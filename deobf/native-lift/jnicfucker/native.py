from __future__ import annotations

import copy
import json
import lzma
import re
import struct
import zipfile
from pathlib import Path

import pefile
from unicorn import Uc, UcError, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE
from unicorn.x86_const import *


class Unsupported(RuntimeError):
    pass


def descriptor(desc):
    """Return argument and return descriptors without losing array dimensions."""
    def read(i):
        start = i
        while desc[i] == '[':
            i += 1
        if desc[i] == 'L':
            i = desc.index(';', i) + 1
        else:
            i += 1
        return desc[start:i], i
    args, i = [], 1
    while desc[i] != ')':
        typ, i = read(i)
        args.append(typ)
    return args, desc[i+1:]


def category(typ):
    return 'A' if typ.startswith(('L', '[')) else ('I' if typ in 'ZBCSI' else typ)


def jni_mangle(name):
    return ''.join('/'.replace('/', '_') if c == '/' else '_1' if c == '_' else
                   '_2' if c == ';' else '_3' if c == '[' else c if c.isascii() and c.isalnum()
                   else '_0%04x' % ord(c) for c in name)


def extract(jar, inventory, output):
    loaders = [c for c in inventory['classes'] if c['name'].endswith('/JNICLoader')]
    if len(loaders) != 1:
        raise Unsupported('Expected one JNICLoader; found %d' % len(loaders))
    loader = loaders[0]
    code = next(m['code'] for m in loader['methods'] if m['name'] == '<clinit>')
    resources = [i['value'].lstrip('/') for i in code if isinstance(i.get('value'), str) and i['value'].endswith('.dat')]
    if len(set(resources)) != 1:
        raise Unsupported('Ambiguous native resource')
    from .platform import select_windows,common_keys
    begin,end,keys,tail=select_windows(code)
    keys+=common_keys(code,tail)
    if len(keys)>16:raise Unsupported('Initialization key exceeds the verified 64-byte buffer: %d words'%len(keys))
    with zipfile.ZipFile(jar) as z:
        data = z.read(resources[0])
    decoder=next((m for m in loader['methods'] if m['name']=='<init>' and m['desc']=='(Ljava/io/InputStream;)V'),None)
    dict_size=8388608
    if decoder:
        constants=[x.get('value') for x in decoder['code'] if isinstance(x.get('value'),int) and x['value']>=4096]
        if len(constants)==1:dict_size=constants[0]
    try:
        combined = lzma.decompress(data, format=lzma.FORMAT_RAW,
                              filters=[{'id': lzma.FILTER_LZMA2, 'dict_size': dict_size}])
    except lzma.LZMAError as ex:
        raise Unsupported('Native resource is not the verified raw LZMA2 layout') from ex
    if end>len(combined):raise Unsupported('Selected native library range exceeds decompressed resource')
    raw=combined[begin:end]
    pe = pefile.PE(data=raw)
    if pe.FILE_HEADER.Machine != 0x8664 or pe.OPTIONAL_HEADER.Magic != 0x20b:
        raise Unsupported('Only PE32+ AMD64 is supported')
    Path(output).write_bytes(raw)
    versions={i.get('value') for m in loader['methods'] for i in m['code'] if isinstance(i.get('value'),str) and re.fullmatch(r'\d+\.\d+\.\d+',i['value'])}
    Path(output).with_suffix('.layout.json').write_text(json.dumps({'platform':'WINDOWS_X86_64','begin':begin,'end':end,'combinedBytes':len(combined),'lzmaDictionary':dict_size,'keyWords':len(keys),'loaderVersions':sorted(versions)},indent=2))
    return loader['name'], resources[0], keys, raw


class NativeImage:
    ENV = 0x20000000
    VM = ENV + 0x10
    JNI_TABLE = ENV + 0x1000
    VM_TABLE = ENV + 0x2000
    BUFFER = ENV + 0x3000
    STACK = 0x10000000
    STACK_SIZE = 0x20000
    GATE = 0x30000000
    VM_GATE = GATE + 0x10000
    STOP = 0x40000000
    REG_ARGS = (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9)

    def __init__(self, raw, keys, jni_names):
        self.pe = pefile.PE(data=raw)
        self.base = self.pe.OPTIONAL_HEADER.ImageBase
        self.size = self.pe.OPTIONAL_HEADER.SizeOfImage
        self.u = Uc(UC_ARCH_X86, UC_MODE_64)
        for addr, size in ((self.base, self.size), (self.STACK, self.STACK_SIZE),
                           (self.ENV, 0x200000), (self.GATE, 0x20000), (self.STOP, 4096)):
            self.u.mem_map(addr, (size + 4095) & ~4095)
        self.u.mem_write(self.base, self.pe.get_memory_mapped_image())
        self.names = jni_names
        self.put(self.ENV, self.JNI_TABLE)
        self.put(self.VM, self.VM_TABLE)
        for i in range(len(self.names)):
            self.put(self.JNI_TABLE + i*8, self.GATE + i*16)
        for i in range(8):
            self.put(self.VM_TABLE + i*8, self.VM_GATE + i*16)
        self.u.mem_write(self.BUFFER, struct.pack('<16I', *(keys + [0]*(16-len(keys)))))
        self.handles = {}
        self.next_handle = self.ENV + 0x10000
        self.heap_next=self.ENV+0x100000
        self.allocations={}
        self.registrations = []
        self.jni_log = []
        self.exports = {e.name.decode(): self.base+e.address for e in self.pe.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
        self.imports = {}
        for d in getattr(self.pe, 'DIRECTORY_ENTRY_IMPORT', []):
            for imp in d.imports:
                gate = self.GATE + 0x11000 + len(self.imports)*16
                self.put(imp.address, gate)
                self.imports[gate] = imp.name.decode() if imp.name else '#%d' % imp.ordinal

    def get(self, addr, size=8):
        return int.from_bytes(self.u.mem_read(addr, size), 'little')

    def put(self, addr, value, size=8):
        self.u.mem_write(addr, int(value & ((1 << (size*8))-1)).to_bytes(size, 'little'))

    def string(self, addr):
        result = bytearray()
        for _ in range(65536):
            if not addr:
                return ''
            b = self.u.mem_read(addr, 1)
            if b == b'\0':
                return result.decode('utf8')
            result += b
            addr += 1
        raise Unsupported('Unterminated native string')

    def handle(self, info):
        info = self.freeze(info)
        if info not in self.handles:
            self.handles[info] = self.next_handle
            self.next_handle += 0x100
        return self.handles[info]

    @staticmethod
    def freeze(value):
        return tuple(NativeImage.freeze(x) for x in value) if isinstance(value, (tuple, list)) else value

    def info(self, addr):
        for info, value in self.handles.items():
            if value == addr:
                return info
        raise Unsupported('Unknown JNI handle 0x%x' % addr)

    def arguments(self, count=8):
        result = [self.u.reg_read(r) for r in self.REG_ARGS]
        sp = self.u.reg_read(UC_X86_REG_RSP)
        return result + [self.get(sp+40+i*8) for i in range(count-4)]

    def return_from_call(self, value=0):
        sp = self.u.reg_read(UC_X86_REG_RSP)
        self.u.reg_write(UC_X86_REG_RAX, value & 0xffffffffffffffff)
        self.u.reg_write(UC_X86_REG_RIP, self.get(sp))
        self.u.reg_write(UC_X86_REG_RSP, sp+8)

    def concrete_jni(self, name, a):
        self.jni_log.append(name)
        if name == 'FindClass':
            return self.handle(('class', self.string(a[1])))
        if name in ('GetFieldID','GetStaticFieldID','GetMethodID','GetStaticMethodID'):
            owner = self.info(a[1])
            if owner[0] != 'class':
                raise Unsupported('JNI ID lookup on a non-class')
            return self.handle((name, owner[1], self.string(a[2]), self.string(a[3])))
        if name in ('NewGlobalRef','NewLocalRef'):
            return a[1]
        if name in ('DeleteLocalRef','DeleteGlobalRef','ExceptionCheck','ExceptionOccurred','ExceptionClear','PushLocalFrame','EnsureLocalCapacity'):
            return 0
        if name == 'PopLocalFrame':
            return a[1]
        if name == 'GetDirectBufferAddress':
            return self.BUFFER
        if name == 'GetStaticObjectField':
            entry = self.info(a[2])
            if entry[1].endswith('/JNICLoader'):
                return self.handle(('buffer',))
            raise Unsupported('Unexpected static object during discovery: %r' % (entry,))
        if name == 'NewStringUTF':
            return self.handle(('string', self.string(a[1])))
        if name.startswith('CallStaticObjectMethod'):
            entry = self.info(a[2])
            if entry[1:3] == ('java/lang/invoke/MethodHandles','lookup'):
                return self.handle(('lookup',))
        if name.startswith('CallObjectMethod'):
            entry = self.info(a[2])
            if entry[1:3] == ('java/lang/invoke/MethodHandles$Lookup','findClass'):
                arg = a[3] if name.endswith('Method') else self.get(a[3])
                return self.handle(('class', self.info(arg)[1].replace('.', '/')))
        if name == 'RegisterNatives':
            if a[3] > 65535:
                raise Unsupported('Invalid native method table count')
            owner = self.info(a[1])[1]
            for i in range(a[3]):
                ptr = a[2] + i*24
                self.registrations.append({'owner':owner,'name':self.string(self.get(ptr)),
                                           'desc':self.string(self.get(ptr+8)), 'address':self.get(ptr+16)})
            return 0
        raise Unsupported('Unmodeled initialization JNI call: %s' % name)

    def concrete_import(self,name,a):
        if name in ('malloc','calloc','realloc'):
            size=a[0]*a[1] if name=='calloc' else a[1] if name=='realloc' else a[0]
            if size<0 or size>0x100000:raise Unsupported('Unmodeled native allocation size')
            ptr=(self.heap_next+15)&~15
            if ptr+max(1,size)>self.ENV+0x200000:raise Unsupported('Native emulation heap exhausted')
            self.heap_next=ptr+max(1,size);self.allocations[ptr]=size
            self.u.mem_write(ptr,bytes(max(1,size)))
            if name=='realloc' and a[0]:
                old=self.allocations.get(a[0])
                if old is None:raise Unsupported('Realloc on unknown pointer')
                self.u.mem_write(ptr,bytes(self.u.mem_read(a[0],min(size,old))))
            return ptr
        if name=='free':
            if a[0] and a[0] not in self.allocations:raise Unsupported('Free on unknown pointer')
            return 0
        if name=='strlen':return len(self.string(a[0]).encode('utf8'))
        if name in ('memcpy','memmove'):
            if a[2]>0x100000:raise Unsupported('Unbounded native copy')
            self.u.mem_write(a[0],bytes(self.u.mem_read(a[1],a[2])));return a[0]
        if name=='memset':
            if a[2]>0x100000:raise Unsupported('Unbounded native memset')
            self.u.mem_write(a[0],bytes([a[1]&255])*a[2]);return a[0]
        if name=='strncmp':
            if a[2]>65536:raise Unsupported('Unbounded native string comparison')
            for i in range(a[2]):
                x,y=self.get(a[0]+i,1),self.get(a[1]+i,1)
                if x!=y:return x-y
                if x==0:return 0
            return 0
        raise Unsupported('Unmodeled initialization import: '+name)

    def initialize_call(self, address, first, second):
        sp = self.STACK + self.STACK_SIZE - 0x1008
        self.put(sp, self.STOP)
        self.u.reg_write(UC_X86_REG_RSP, sp)
        self.u.reg_write(UC_X86_REG_RCX, first)
        self.u.reg_write(UC_X86_REG_RDX, second)
        self.u.reg_write(UC_X86_REG_RIP,address)
        hook=self.u.hook_add(UC_HOOK_CODE,lambda u,pc,size,data:u.emu_stop(),begin=self.GATE,end=self.GATE+0x20000-1)
        try:
            for _ in range(10000):
                pc = self.u.reg_read(UC_X86_REG_RIP)
                if pc == self.STOP:return
                if self.GATE <= pc < self.GATE + len(self.names)*16:
                    self.return_from_call(self.concrete_jni(self.names[(pc-self.GATE)//16],self.arguments()))
                elif self.VM_GATE <= pc < self.VM_GATE + 128:
                    if (pc-self.VM_GATE)//16 != 6:raise Unsupported('Unmodeled JavaVM operation')
                    self.put(self.arguments()[1], self.ENV);self.return_from_call()
                elif pc in self.imports:self.return_from_call(self.concrete_import(self.imports[pc],self.arguments()))
                else:
                    self.u.emu_start(pc,self.STOP,count=50000000,timeout=5000000)
                    end=self.u.reg_read(UC_X86_REG_RIP)
                    if end!=self.STOP and not self.GATE<=end<self.GATE+0x20000:
                        raise Unsupported('Initialization segment exceeded budget at 0x%x'%end)
        finally:self.u.hook_del(hook)
        raise Unsupported('Initialization JNI-call budget exceeded')

    def initialize_call_step_reference(self, address, first, second):
        """Slow reference implementation retained for emulator diagnostics."""
        sp=self.STACK+self.STACK_SIZE-0x1008;self.put(sp,self.STOP)
        self.u.reg_write(UC_X86_REG_RSP,sp);self.u.reg_write(UC_X86_REG_RCX,first);self.u.reg_write(UC_X86_REG_RDX,second)
        for _ in range(2000000):
            pc=self.u.reg_read(UC_X86_REG_RIP) if _ else address
            if pc == self.STOP:
                return
            if self.GATE <= pc < self.GATE + len(self.names)*16:
                self.return_from_call(self.concrete_jni(self.names[(pc-self.GATE)//16],self.arguments()))
            elif self.VM_GATE <= pc < self.VM_GATE + 128:
                if (pc-self.VM_GATE)//16 != 6:
                    raise Unsupported('Unmodeled JavaVM operation')
                self.put(self.arguments()[1], self.ENV)
                self.return_from_call()
            elif pc in self.imports:
                self.return_from_call(self.concrete_import(self.imports[pc],self.arguments()))
            else:
                self.u.emu_start(pc, self.STOP, count=1)
        raise Unsupported('Initialization instruction budget exceeded')

    def discover(self, inventory, symbols=None):
        if 'JNI_OnLoad' in self.exports:
            self.initialize_call(self.exports['JNI_OnLoad'],self.VM,0)
        for c in inventory['classes']:
            if not any(m['name']=='$jnicLoader' and m['desc']=='()V' for m in c['methods']):
                continue
            symbol = 'Java_' + jni_mangle(c['name']) + '__00024jnicLoader'
            if symbols:symbol=symbols.loaders.get(c['name'],symbol)
            if symbol not in self.exports:
                raise Unsupported('Missing loader export: '+symbol)
            owner=symbols.inverse.get(c['name'],c['name']) if symbols else c['name']
            self.initialize_call(self.exports[symbol],self.ENV,self.handle(('class',owner)))
        return self.registrations

    def snapshot(self):
        return (self.u.context_save(), bytes(self.u.mem_read(self.base,self.size)),
                bytes(self.u.mem_read(self.STACK,self.STACK_SIZE)),
                bytes(self.u.mem_read(self.ENV,0x200000)), copy.deepcopy(self.handles), self.next_handle,self.heap_next,copy.deepcopy(self.allocations))

    def restore(self, snap):
        ctx,image,stack,env,handles,next_handle,heap_next,allocations = snap
        self.u.context_restore(ctx)
        self.u.mem_write(self.base,image)
        self.u.mem_write(self.STACK,stack)
        self.u.mem_write(self.ENV,env)
        self.handles=copy.deepcopy(handles)
        self.next_handle=next_handle
        self.heap_next=heap_next;self.allocations=copy.deepcopy(allocations)
