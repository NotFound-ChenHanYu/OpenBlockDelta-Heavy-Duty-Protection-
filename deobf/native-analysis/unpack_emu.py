"""在 Unicorn 中仿真壳的 DLL 初始化,原始节填充后转储内存镜像。样本不在宿主 CPU 上执行。

用法: python -I unpack_emu.py <dll> <out-dir> [秒数上限]

系统 DLL 只作为数据映射(供导出表解析),其函数一律由下面的 Python 桩处理。
"""
import collections
import json
import pickle
import struct
import sys
import time
import zlib
from pathlib import Path

import pefile
from unicorn import *
from unicorn.x86_const import *

ARGV = [a for a in sys.argv[1:] if not a.startswith("--")]
DLL, OUT = Path(ARGV[0]), Path(ARGV[1])
LIMIT = float(ARGV[2]) if len(ARGV) > 2 and __name__ == "__main__" else 60
SYS32 = Path("C:/Windows/System32")
PAGE = 0x1000
STACK, STACK_SIZE = 0x10_0000_0000, 0x200000
TEB, PEB, HEAP, HEAP_SIZE = 0x20_0000_0000, 0x20_0001_0000, 0x30_0000_0000, 0x10000000
RET_MAGIC = 0x40_0000_0000
SAVED_REGS = [globals()["UC_X86_REG_" + n] for n in
              "RAX RBX RCX RDX RSI RDI RBP RSP R8 R9 R10 R11 R12 R13 R14 R15 RIP EFLAGS GS_BASE MXCSR".split()] + \
             [globals()[f"UC_X86_REG_XMM{i}"] for i in range(16)]
ARGS = (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9)


def align(v, a=PAGE):
    return (v + a - 1) & ~(a - 1)


class Module:
    def __init__(self, name, pe, base):
        self.name, self.base, self.size = name, base, align(pe.OPTIONAL_HEADER.SizeOfImage)
        self.entry = pe.OPTIONAL_HEADER.AddressOfEntryPoint
        self.exports, self.by_addr, self.forwards = {}, {}, {}
        for e in getattr(pe, "DIRECTORY_ENTRY_EXPORT", None).symbols if hasattr(pe, "DIRECTORY_ENTRY_EXPORT") else []:
            if e.name and e.forwarder:
                self.forwards[e.name.decode()] = e.forwarder.decode()
            elif e.name:
                self.exports[e.name.decode()] = base + e.address
                self.by_addr.setdefault(base + e.address, e.name.decode())


class Emu:
    def __init__(self):
        self.u = u = Uc(UC_ARCH_X86, UC_MODE_64)
        self.modules, self.log, self.heap = {}, [], HEAP
        self.unknown, self.handles = collections.Counter(), {}
        self.sizes, self.slots, self.nslot = {}, {}, 0
        self.vallocs, self.vnext = [], 0x50_0000_0000
        u.mem_map(STACK, STACK_SIZE)
        u.mem_map(TEB, 0x40000)
        u.mem_map(HEAP, HEAP_SIZE)
        u.mem_map(RET_MAGIC, PAGE)
        u.mem_write(RET_MAGIC, b"\xf4" * PAGE)
        u.mem_map(0x7FFE0000, PAGE)
        # KUSER_SHARED_DATA: 与 PEB 一致的系统版本
        for off, fmt, v in ((0x26C, "<I", 10), (0x270, "<I", 0), (0x260, "<I", 26200)):
            u.mem_write(0x7FFE0000 + off, struct.pack(fmt, v))
        self.syscalls = {}
        self.clock = 0
        self.tick(36_000_000_000)
        for i, n in enumerate(("ntdll.dll", "kernel32.dll", "kernelbase.dll", "user32.dll", "ucrtbase.dll")):
            self.load(n, SYS32 / n, 0x7FF8_0000_0000 + i * 0x1000_0000, UC_PROT_ALL)
        nt = self.modules["ntdll.dll"]
        for name, a in nt.exports.items():
            if name.startswith("Nt"):
                code = bytes(u.mem_read(a, 8))
                if code[:4] == b"\x4c\x8b\xd1\xb8":
                    self.syscalls[struct.unpack_from("<I", code, 4)[0]] = name
        self.target = self.load("jnic.dll", DLL, None, UC_PROT_ALL)
        self.setup_process()
        self.bind_imports()
        lo = 0x7FF8_0000_0000
        u.hook_add(UC_HOOK_BLOCK, self.on_api, begin=lo, end=lo + 0x6000_0000)
        u.hook_add(UC_HOOK_INSN, self.on_syscall, aux1=UC_X86_INS_SYSCALL)
        u.hook_add(UC_HOOK_INSN, self.on_cpuid, aux1=UC_X86_INS_CPUID)
        u.hook_add(UC_HOOK_MEM_INVALID, self.on_invalid)
        u.hook_add(UC_HOOK_INTR, self.on_intr)

    def load(self, name, path, base, prot):
        pe = pefile.PE(data=path.read_bytes(), fast_load=True)
        pe.parse_data_directories([pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_" + d] for d in ("EXPORT", "IMPORT")])
        base = base or pe.OPTIONAL_HEADER.ImageBase
        # 系统 DLL 只供导出表解析,不执行其代码,故不做重定位
        size = align(pe.OPTIONAL_HEADER.SizeOfImage)
        self.u.mem_map(base, size, prot)
        self.u.mem_write(base, bytes(pe.header))
        for s in pe.sections:
            self.u.mem_write(base + s.VirtualAddress, bytes(s.get_data()[:s.Misc_VirtualSize]))
        m = self.modules[name] = Module(name, pe, base)
        m.pe = pe
        return m

    def setup_process(self):
        u = self.u
        q = lambda a, v: u.mem_write(a, struct.pack("<Q", v))
        q(TEB + 0x08, STACK + STACK_SIZE); q(TEB + 0x10, STACK); q(TEB + 0x30, TEB)
        q(TEB + 0x40, 0x1234); q(TEB + 0x48, 0x5678); q(TEB + 0x60, PEB); q(TEB + 0x58, TEB + 0x8000)
        q(TEB + 0x8000, TEB + 0x9000)
        ldr, params = PEB + 0x1000, PEB + 0x3000
        q(PEB + 0x10, 0x7FF6_0000_0000); q(PEB + 0x18, ldr); q(PEB + 0x20, params); q(PEB + 0x30, HEAP)
        u.mem_write(PEB + 0x118, struct.pack("<IIHHI", 10, 0, 26200, 0, 2))
        u.mem_write(ldr, struct.pack("<II", 0x58, 1))
        nodes = list(self.modules.values())
        entries = [PEB + 0x4000 + i * 0x200 for i in range(len(nodes))]
        for lst, off in ((0x10, 0x00), (0x20, 0x10), (0x30, 0x20)):
            ring = [ldr + lst] + [e + off for e in entries]
            for i, a in enumerate(ring):
                q(a, ring[(i + 1) % len(ring)]); q(a + 8, ring[i - 1])
        for e, m in zip(entries, nodes):
            full = ("C:\\Windows\\System32\\" + m.name).encode("utf-16le")
            s = PEB + 0x8000 + (e - entries[0])
            u.mem_write(s, full + b"\0\0")
            q(e + 0x30, m.base); q(e + 0x38, m.base + m.entry); u.mem_write(e + 0x40, struct.pack("<I", m.size))
            u.mem_write(e + 0x48, struct.pack("<HHIQ", len(full), len(full) + 2, 0, s))
            n = len(m.name) * 2
            u.mem_write(e + 0x58, struct.pack("<HHIQ", n, n + 2, 0, s + len(full) - n))
        u.reg_write(UC_X86_REG_GS_BASE, TEB)

    def bind_imports(self):
        for d in self.target.pe.DIRECTORY_ENTRY_IMPORT:
            dll = d.dll.decode().lower()
            for i in d.imports:
                a = self.resolve(dll, i.name.decode())
                self.u.mem_write(i.address, struct.pack("<Q", a))

    def resolve(self, dll, name):
        order = ([dll] if dll in self.modules else []) + ["kernel32.dll", "kernelbase.dll", "ntdll.dll", "ucrtbase.dll", "user32.dll"]
        for m in map(self.modules.get, order):
            if name in m.exports: return m.exports[name]
            if name in m.forwards:
                dll2, name2 = m.forwards[name].rsplit(".", 1)
                a = self.resolve(dll2.lower() + ".dll", name2)
                if a: return a
        return 0

    # ---- 基本读写 ----
    def r(self, reg): return self.u.reg_read(reg)
    def q(self, a): return struct.unpack("<Q", self.u.mem_read(a, 8))[0]
    def arg(self, i): return self.r(ARGS[i]) if i < 4 else self.q(self.r(UC_X86_REG_RSP) + 8 + i * 8)
    def wq(self, a, v): a and self.u.mem_write(a, struct.pack("<Q", v & (2**64 - 1)))
    def wd(self, a, v): a and self.u.mem_write(a, struct.pack("<I", v & 0xFFFFFFFF))

    def cstr(self, a, wide=False):
        if not a: return ""
        raw = b""
        while len(raw) < 1024:
            c = bytes(self.u.mem_read(a + len(raw), 2 if wide else 1))
            if not any(c): break
            raw += c
        return raw.decode("utf-16le" if wide else "latin1", "replace")

    def alloc(self, n):
        a, self.heap = self.heap, align(self.heap + max(n, 1), 16)
        if self.heap > HEAP + HEAP_SIZE: raise MemoryError("仿真堆耗尽")
        self.sizes[a] = n
        return a

    def note(self, text):
        self.log.append(text)
        if len(self.log) <= 400: print(text, flush=True)

    # ---- 钩子 ----
    def on_api(self, u, addr, size, _):
        m = next(m for m in self.modules.values() if m.base <= addr < m.base + m.size)
        name = m.by_addr.get(addr)
        if name is None:
            self.stop(f"进入系统 DLL 的非导出地址 {m.name}+{addr - m.base:#x}"); return
        caller = self.q(self.r(UC_X86_REG_RSP))
        h = getattr(self, "api_" + name, None) or (getattr(self, "nt_" + name[2:], None) if name[:2] in ("Nt", "Zw") else None)
        if h is None:
            self.unknown[name] += 1
            self.stop(f"未实现 API {m.name}!{name} args={[hex(self.arg(i)) for i in range(4)]} caller={caller:#x}"); return
        self.reason, self.redirected = None, False
        res = h()
        if self.reason: return
        if self.redirected: self.note(f"[api] {name} (仿真内执行)"); return
        self.note(f"[api] {name} -> {res if res is None else hex(res & (2**64-1))} caller={caller:#x}")
        if res is not None: u.reg_write(UC_X86_REG_RAX, res & (2**64 - 1))
        u.reg_write(UC_X86_REG_RSP, self.r(UC_X86_REG_RSP) + 8)
        u.reg_write(UC_X86_REG_RIP, caller)

    def on_syscall(self, u, _):
        n = self.r(UC_X86_REG_RAX) & 0xFFFFFFFF
        name = self.syscalls.get(n, f"#{n:#x}")
        # syscall 直接调用: 第 1 参数在 r10
        u.reg_write(UC_X86_REG_RCX, self.r(UC_X86_REG_R10))
        h = getattr(self, "nt_" + name[2:], None)
        if h is None:
            self.unknown[name] += 1
            self.stop(f"未实现 syscall {name} args={[hex(self.arg(i)) for i in range(5)]} rip={self.r(UC_X86_REG_RIP):#x}"); return
        self.reason = None
        res = h()
        if self.reason: return
        self.note(f"[sys] {name} -> {res:#x} rip={self.r(UC_X86_REG_RIP):#x}")
        u.reg_write(UC_X86_REG_RAX, res)

    def on_cpuid(self, u, _):
        leaf = self.r(UC_X86_REG_EAX)
        table = {0: (0x16, 0x756E6547, 0x6C65746E, 0x49656E69), 1: (0x906EA, 0x100800, 0x7FFAFBBF & ~(1 << 31), 0xBFEBFBFF),
                 0x80000000: (0x80000008, 0, 0, 0)}
        a, b, c, d = table.get(leaf, (0, 0, 0, 0))
        for reg, v in ((UC_X86_REG_RAX, a), (UC_X86_REG_RBX, b), (UC_X86_REG_RCX, c), (UC_X86_REG_RDX, d)):
            u.reg_write(reg, v)
        self.note(f"[cpuid] {leaf:#x} rip={self.r(UC_X86_REG_RIP):#x}")
        return 1

    def on_invalid(self, u, access, addr, size, value, _):
        self.stop(f"非法内存访问 type={access} addr={addr:#x} size={size} rip={self.r(UC_X86_REG_RIP):#x}")
        return False

    def on_intr(self, u, no, _):
        self.stop(f"中断 {no} rip={self.r(UC_X86_REG_RIP):#x}")

    def stop(self, why):
        self.reason = why
        self.u.emu_stop()

    # ---- API ----
    def api_GetModuleHandleA(self): return self._module(self.cstr(self.arg(0)))
    def api_GetModuleHandleW(self): return self._module(self.cstr(self.arg(0), True))
    def api_LoadLibraryA(self): return self._module(self.cstr(self.arg(0)))
    def api_LoadLibraryW(self): return self._module(self.cstr(self.arg(0), True))

    def _module(self, name):
        if not name: return 0x7FF6_0000_0000
        n = name.lower().replace("/", "\\").rsplit("\\", 1)[-1]
        n += "" if "." in n else ".dll"
        if n.startswith("api-ms-win-crt"): n = "ucrtbase.dll"
        self.note(f"      module {name}")
        return self.modules[n].base if n in self.modules else 0

    def api_GetProcAddress(self):
        base, p = self.arg(0), self.arg(1)
        name = f"#{p}" if p < 0x10000 else self.cstr(p)
        dll = next((m.name for m in self.modules.values() if m.base == base), "")
        self.note(f"      proc {dll}!{name}")
        return self.resolve(dll, name)

    def api_HeapAlloc(self): return self.alloc(self.arg(2))
    def api_RtlAllocateHeap(self): return self.alloc(self.arg(2))
    def api_LocalAlloc(self): return self.alloc(self.arg(1))
    def api_calloc(self): return self.alloc(self.arg(0) * self.arg(1))
    def api_malloc(self): return self.alloc(self.arg(0))
    def api_HeapFree(self): return 1
    def api_RtlFreeHeap(self): return 1
    def api_LocalFree(self): return 0
    def api_free(self): return None
    def api_GetProcessHeap(self): return HEAP
    def api_GetCurrentProcess(self): return -1
    def api_GetCurrentThread(self): return -2
    def api_GetCurrentProcessId(self): return 0x1234
    def api_GetCurrentThreadId(self): return 0x5678
    def api_GetTickCount(self): return 0x1234567
    def api_GetTickCount64(self): return 0x1234567
    def api_GetLastError(self): return 0
    def api_IsDebuggerPresent(self): return 0
    def api_Sleep(self): return None

    def api_VirtualAlloc(self): return self.vmap(self.arg(0), self.arg(1))
    def api_VirtualFree(self): return 1

    def vmap(self, addr, size):
        """分配内存;指定地址已被别的映射占用时返回 0(与 Windows 一致)。"""
        if addr:
            size = align(addr + size) - (addr & ~0xFFF)
            addr &= ~0xFFF
            if any(a <= addr and addr + size <= a + n for a, n in self.vallocs): return addr  # 对已保留区域提交
            addr &= ~0xFFFF
            if any(a < addr + size and addr <= b for a, b, _ in self.u.mem_regions()): return 0
        else:
            size = align(size)
            addr, self.vnext = self.vnext, align(self.vnext + size, 0x10000)
        self.u.mem_map(addr, size)
        self.vallocs.append((addr, size))
        return addr

    def api_VirtualProtect(self):
        self.note(f"      protect {self.arg(0):#x}+{self.arg(1):#x} -> {self.arg(2):#x}")
        self.wd(self.arg(3), 0x40)
        return 1

    def api_GetSystemTimeAsFileTime(self): self.wq(self.arg(0), 133_000_000_000_000_000)
    def api_QueryPerformanceCounter(self): self.wq(self.arg(0), 10_000_000); return 1
    def api_InitializeCriticalSection(self): return None
    def api_EnterCriticalSection(self): return None
    def api_LeaveCriticalSection(self): return None

    def api_GetModuleFileNameW(self):
        s = "C:\\work\\jnic.dll"
        self.u.mem_write(self.arg(1), s.encode("utf-16le") + b"\0\0")
        return len(s)

    # C 运行库初始化用到的常规 API
    def api_HeapCreate(self): return HEAP
    def api_HeapDestroy(self): return 1
    def api_HeapSetInformation(self): return 1
    def api_HeapSize(self): return self.sizes.get(self.arg(2), 0)
    def api_RtlSizeHeap(self): return self.sizes.get(self.arg(2), 0)
    def api_HeapReAlloc(self): return self._realloc(self.arg(2), self.arg(3))
    def api_RtlReAllocateHeap(self): return self._realloc(self.arg(2), self.arg(3))
    def api_realloc(self): return self._realloc(self.arg(0), self.arg(1))

    def _realloc(self, old, n):
        new = self.alloc(n)
        if old: self.u.mem_write(new, bytes(self.u.mem_read(old, min(n, self.sizes.get(old, 0)))))
        return new

    def _slot(self):
        self.nslot += 1
        return self.nslot

    def api_FlsAlloc(self): return self._slot()
    def api_TlsAlloc(self): return self._slot()
    def api_FlsSetValue(self): self.slots[self.arg(0) & 0xFFFFFFFF] = self.arg(1); return 1
    def api_TlsSetValue(self): self.slots[self.arg(0) & 0xFFFFFFFF] = self.arg(1); return 1
    def api_FlsGetValue(self): return self.slots.get(self.arg(0) & 0xFFFFFFFF, 0)
    def api_TlsGetValue(self): return self.slots.get(self.arg(0) & 0xFFFFFFFF, 0)
    def api_FlsFree(self): return 1
    def api_TlsFree(self): return 1
    def api_EncodePointer(self): return self.arg(0)
    def api_DecodePointer(self): return self.arg(0)
    def api_RtlEncodePointer(self): return self.arg(0)
    def api_RtlDecodePointer(self): return self.arg(0)
    def api_SetLastError(self): return None
    def api_RtlSetLastWin32Error(self): return None
    def api_RtlGetLastWin32Error(self): return 0
    def api_InitializeCriticalSectionAndSpinCount(self): return 1
    def api_InitializeCriticalSectionEx(self): return 1
    def api_RtlInitializeCriticalSection(self): return 0
    def api_RtlEnterCriticalSection(self): return 0
    def api_RtlLeaveCriticalSection(self): return 0
    def api_RtlDeleteCriticalSection(self): return 0
    def api_DeleteCriticalSection(self): return None
    def api_SetUnhandledExceptionFilter(self): return 0
    def api_IsProcessorFeaturePresent(self): return 1 if self.arg(0) in (6, 10, 13) else 0
    def api_GetStartupInfoW(self): self.u.mem_write(self.arg(0), struct.pack("<Q", 104) + bytes(96)); return None
    def api_GetStartupInfoA(self): return self.api_GetStartupInfoW()
    def api_GetStdHandle(self): return 0
    def api_GetFileType(self): return 0
    def api_SetHandleCount(self): return self.arg(0)
    def api_GetACP(self): return 1252
    def api_GetOEMCP(self): return 437
    def api_IsValidCodePage(self): return 1
    def api_GetCPInfo(self): self.u.mem_write(self.arg(1), struct.pack("<I2s12s2x", 1, b"?", b"")); return 1
    def api_GetVersion(self): return 0x65F0000A
    def _static(self, data): a = self.alloc(len(data)); self.u.mem_write(a, data); return a
    def api_GetCommandLineA(self): return self._static(b"javaw.exe\0")
    def api_GetCommandLineW(self): return self._static("javaw.exe\0".encode("utf-16le"))
    def api_GetEnvironmentStringsW(self): return self._static("A=B\0\0".encode("utf-16le"))
    def api_FreeEnvironmentStringsW(self): return 1

    def api_GetModuleFileNameA(self):
        self.u.mem_write(self.arg(1), b"C:\\work\\jnic.dll\0")
        return 16

    def api_WideCharToMultiByte(self):
        src, n, dst, cap = self.arg(2), self.arg(3) & 0xFFFFFFFF, self.arg(4), self.arg(5) & 0xFFFFFFFF
        raw = (self.cstr(src, True) + "\0").encode("utf-16le") if n == 0xFFFFFFFF else bytes(self.u.mem_read(src, n * 2))
        out = raw.decode("utf-16le", "replace").encode("latin1", "replace")
        if cap: self.u.mem_write(dst, out[:cap])
        return len(out)

    def api_MultiByteToWideChar(self):
        src, n, dst, cap = self.arg(2), self.arg(3) & 0xFFFFFFFF, self.arg(4), self.arg(5) & 0xFFFFFFFF
        raw = self.cstr(src).encode("latin1") + b"\0" if n == 0xFFFFFFFF else bytes(self.u.mem_read(src, n))
        out = raw.decode("latin1").encode("utf-16le")
        if cap: self.u.mem_write(dst, out[:cap * 2])
        return len(out) // 2

    def api_GetStringTypeW(self):
        n = self.arg(2) & 0xFFFFFFFF
        text = bytes(self.u.mem_read(self.arg(1), n * 2)).decode("utf-16le", "replace")
        kind = lambda c: (1 * c.isupper() | 2 * c.islower() | 4 * c.isdigit() | 8 * c.isspace() | 0x100 * c.isalpha())
        self.u.mem_write(self.arg(3), b"".join(struct.pack("<H", kind(c)) for c in text))
        return 1

    def api_LCMapStringW(self): return self._lcmap(self.arg(1), self.arg(2), self.arg(3), self.arg(4), self.arg(5))
    def api_LCMapStringEx(self): return self._lcmap(self.arg(1), self.arg(2), self.arg(3), self.arg(4), self.arg(5))

    def _lcmap(self, flags, src, n, dst, cap):
        n, cap = n & 0xFFFFFFFF, cap & 0xFFFFFFFF
        text = bytes(self.u.mem_read(src, n * 2)).decode("utf-16le", "replace")
        f = str.lower if flags & 0x100 else str.upper if flags & 0x200 else str
        if cap: self.u.mem_write(dst, "".join(f(c) if len(f(c)) == 1 else c for c in text).encode("utf-16le")[:cap * 2])
        return n

    # 进程里只有当前这一个线程
    def api_CreateToolhelp32Snapshot(self): return self.handle("snapshot")
    def api_Thread32First(self): self.u.mem_write(self.arg(1) + 4, struct.pack("<IIIiiI", 0, 0x5678, 0x1234, 8, 0, 0)); return 1
    def api_Thread32Next(self): return 0
    def api_CloseHandle(self): return 1
    def api_OpenThread(self): return self.handle("thread")
    def api_SuspendThread(self): return 0
    def api_ResumeThread(self): return 0
    def api_FlushInstructionCache(self): return 1

    def api_VirtualQuery(self):
        out = self.arg(1)
        regs = {r: self.r(r) for r in ARGS}
        addr, n = self.arg(0), self.arg(2)
        ptr = self.alloc(8)
        for reg, v in zip(ARGS, (-1 & (2**64 - 1), addr, 0, out)): self.u.reg_write(reg, v)
        sp = self.r(UC_X86_REG_RSP)
        saved = bytes(self.u.mem_read(sp + 0x28, 16))
        self.wq(sp + 0x28, n); self.wq(sp + 0x30, ptr)
        status = self.nt_QueryVirtualMemory()
        self.u.mem_write(sp + 0x28, saved)
        for reg, v in regs.items(): self.u.reg_write(reg, v)
        return 48 if status == 0 else 0

    def api_GetSystemInfo(self):
        self.u.mem_write(self.arg(0), struct.pack("<IIQQQIIIHH", 9, PAGE, 0x10000, 0x7FFFFFFEFFFF, 0xFF, 8, 8664, 0x10000, 6, 0x9E0A))
        return None

    def api_WriteProcessMemory(self):
        data = bytes(self.u.mem_read(self.arg(2), self.arg(3)))
        m = next((m for m in self.modules.values() if m.base <= self.arg(1) < m.base + m.size), None)
        self.note(f"      write {m.by_addr.get(self.arg(1), m.name) if m else ''} {self.arg(1):#x} <- {data.hex()}")
        self.u.mem_write(self.arg(1), data); self.wq(self.arg(4), len(data))
        return 1

    def api_GetNativeSystemInfo(self): return self.api_GetSystemInfo()

    # ucrt 启动代码: _initterm 需要回调目标函数,用一小段仿真机器码完成遍历
    def _initterm(self, check):
        code = bytes.fromhex("53564883ec284889cb4889d64839f37314488b034883c3084885c074efffd0"
                             + ("85c07504" if check else "90909090") + "ebe731c04883c4285e5bc3")
        self.u.mem_write(RET_MAGIC + 0x100, code)
        self.u.reg_write(UC_X86_REG_RIP, RET_MAGIC + 0x100)
        self.redirected = True

    def api__initterm(self): self._initterm(False)
    def api__initterm_e(self): self._initterm(True)
    def api__initialize_onexit_table(self): return 0
    def api__register_onexit_function(self): return 0
    def api__execute_onexit_table(self): return 0
    def api__configure_narrow_argv(self): return 0
    def api__initialize_narrow_environment(self): return 0
    def api__crt_atexit(self): return 0
    def api__cexit(self): return None
    def api_RtlInitializeSListHead(self): self.u.mem_write(self.arg(0), bytes(16)); return None
    def api_InitializeSListHead(self): self.u.mem_write(self.arg(0), bytes(16)); return None
    def api_DisableThreadLibraryCalls(self): return 1

    def api_strlen(self): return len(self.cstr(self.arg(0)))
    def api_MessageBoxA(self): return self._box(False)
    def api_MessageBoxW(self): return self._box(True)

    def _box(self, wide):
        self.stop(f"壳弹窗: {self.cstr(self.arg(2), wide)} | {self.cstr(self.arg(1), wide)}")
        return 1

    def api_ExitProcess(self): self.stop("ExitProcess"); return 0

    # ---- syscalls ----
    def nt_ProtectVirtualMemory(self):
        self.note(f"      protect {self.q(self.arg(1)):#x}+{self.q(self.arg(2)):#x} -> {self.arg(3):#x}")
        self.wd(self.arg(4), 0x40)
        return 0

    def nt_AllocateVirtualMemory(self):
        size = align(self.q(self.arg(3)))
        a = self.vmap(self.q(self.arg(1)), size)
        if not a: return 0xC0000018
        self.wq(self.arg(1), a); self.wq(self.arg(3), size)
        return 0

    def nt_FreeVirtualMemory(self): return 0
    def nt_Close(self): return 0 if self.arg(0) in self.handles else 0xC0000008

    def objname(self, oa):
        us = self.q(oa + 0x10)
        n = struct.unpack("<H", self.u.mem_read(us, 2))[0]
        return bytes(self.u.mem_read(self.q(us + 8), n)).decode("utf-16le")

    def handle(self, value):
        h = 0x100 + 4 * len(self.handles)
        self.handles[h] = value
        return h

    def nt_OpenSection(self):
        name = self.objname(self.arg(2))
        self.note(f"      section {name}")
        m = name.lower().rsplit("\\", 1)[-1]
        if m not in self.modules: return 0xC0000034
        self.wq(self.arg(0), self.handle(m))
        return 0

    def nt_OpenFile(self):
        name = self.objname(self.arg(2))
        self.note(f"      file {name}")
        m = name.lower().rsplit("\\", 1)[-1]
        if m not in self.modules: return 0xC0000034
        self.wq(self.arg(0), self.handle(m))
        return 0

    def nt_CreateSection(self):
        self.wq(self.arg(0), self.handle(self.handles.get(self.arg(6))))
        return 0

    def nt_MapViewOfSection(self):
        m = self.modules[self.handles[self.arg(0)]]
        a = self.vmap(0, m.size)
        self.u.mem_write(a, bytes(self.u.mem_read(m.base, m.size)))
        self.wq(self.arg(2), a); self.wq(self.arg(6), m.size)
        self.note(f"      map {m.name} -> {a:#x}")
        return 0x40000003 if a != m.base else 0

    def nt_UnmapViewOfSection(self): return 0

    # 以下信息查询如实反映"未被调试的普通进程"
    def nt_QueryInformationProcess(self):
        cls, buf, n = self.arg(1), self.arg(2), self.arg(3)
        self.note(f"      process info {cls:#x} len={n}")
        if cls == 0x1E: self.wq(buf, 0); return 0xC0000353
        if cls == 0 and n >= 48:
            self.u.mem_write(buf, struct.pack("<QQQQQQ", 0x103, PEB, 0xFF, 8, 0x1234, 0x1000)); self.wd(self.arg(4), 48)
            return 0
        values = {0x07: 0, 0x1F: 1, 0x22: 0, 0x24: 0x12345678}
        if cls not in values: self.stop(f"未知 ProcessInformationClass {cls:#x}"); return 0xC0000003
        self.u.mem_write(buf, values[cls].to_bytes(n, "little")); self.wd(self.arg(4), n)
        return 0

    def nt_QueryInformationThread(self):
        cls, buf, n = self.arg(1), self.arg(2), self.arg(3)
        self.note(f"      thread query {cls:#x} len={n}")
        if cls == 0 and n >= 48:
            self.u.mem_write(buf, struct.pack("<QQQQQII", 0x103, TEB, 0x1234, 0x5678, 0xFF, 8, 8)); self.wd(self.arg(4), 48)
            return 0
        if cls == 0x11: self.u.mem_write(buf, b"\1"[:n]); self.wd(self.arg(4), 1); return 0
        self.stop(f"未知 ThreadInformationClass {cls:#x} len={n}"); return 0xC0000003

    def nt_DelayExecution(self):
        delay = max(-struct.unpack("<q", self.u.mem_read(self.arg(1), 8))[0], 0)
        self.tick(delay)
        self.note(f"      sleep {delay / 10000:g} ms")
        return 0

    def tick(self, units):
        """把仿真时钟推进 units 个 100ns。"""
        self.clock += units
        for off, v in ((0x08, self.clock), (0x14, 133_000_000_000_000_000 + self.clock)):
            self.u.mem_write(0x7FFE0000 + off, struct.pack("<QI", v, v >> 32))
        self.u.mem_write(0x7FFE0320, struct.pack("<Q", self.clock // 156250))

    def nt_SetInformationThread(self): self.note(f"      thread info {self.arg(1):#x}"); return 0

    def nt_QuerySystemInformation(self):
        cls, buf, n = self.arg(0), self.arg(1), self.arg(2)
        self.note(f"      system info {cls:#x} len={n}")
        if cls == 0x23: self.u.mem_write(buf, b"\0\1"[:n]); self.wd(self.arg(3), 2); return 0
        if cls == 0 and n >= 64:
            self.u.mem_write(buf, struct.pack("<IIIIIIIIQQQB7x", 0, 156250, PAGE, 0x400000, 1, 0x43FFFF, 0x10000, 0,
                                              0x10000, 0x7FFFFFFEFFFF, 0xFF, 8)[:n])
            self.wd(self.arg(3), 64)
            return 0
        self.stop(f"未知 SystemInformationClass {cls:#x} len={n}"); return 0xC0000003

    def nt_QueryVirtualMemory(self):
        addr, cls, buf = self.arg(1), self.arg(2), self.arg(3)
        self.note(f"      vm query {addr:#x} class={cls}")
        m = next((m for m in self.modules.values() if m.base <= addr < m.base + m.size), None)
        if cls == 0 and m is None:
            lo, hi = next(((a, b + 1) for a, b, _ in self.u.mem_regions() if a <= addr <= b), (addr & ~0xFFF, 0))
            info = (addr & ~0xFFF, lo, 4, 0, hi - (addr & ~0xFFF), 0x1000, 4, 0x20000, 0) if hi else \
                   (addr & ~0xFFF, 0, 0, 0, 0x10000, 0x10000, 1, 0, 0)
            self.u.mem_write(buf, struct.pack("<QQIIQIIII", *info)); self.wq(self.arg(5), 48)
            return 0
        if cls != 0: self.stop(f"未支持的内存查询 {addr:#x} class={cls}"); return 0xC0000003
        s = m.pe.get_section_by_rva(addr - m.base)
        b = m.base + s.VirtualAddress if s else m.base
        self.u.mem_write(buf, struct.pack("<QQIIQIIII", b, m.base, 0x80, 0, align(s.Misc_VirtualSize if s else PAGE), 0x1000, 0x20, 0x1000000, 0))
        self.wq(self.arg(5), 48)
        return 0

    # ---- 运行 ----
    def call(self, addr, args, deadline):
        u, self.reason = self.u, None
        rsp = STACK + STACK_SIZE - 0x10008
        self.wq(rsp, RET_MAGIC)
        u.reg_write(UC_X86_REG_RSP, rsp)
        for reg, v in zip(ARGS, args): u.reg_write(reg, v)
        return self.run(addr, deadline)

    def run(self, addr, deadline):
        u = self.u
        try: u.emu_start(addr, RET_MAGIC, timeout=int(max(deadline - time.time(), 1) * 1e6))
        except UcError as e: self.reason = self.reason or f"{e} rip={self.r(UC_X86_REG_RIP):#x}"
        rip = self.r(UC_X86_REG_RIP)
        if rip == RET_MAGIC: return "returned rax=%#x" % self.r(UC_X86_REG_RAX)
        return self.reason or f"超时 rip={rip:#x}"


    def save(self, path):
        """完整状态快照(仅含仿真内存与寄存器),供后续脚本直接恢复。"""
        regs = {r: self.r(r) for r in SAVED_REGS}
        mem = [(a, zlib.compress(bytes(self.u.mem_read(a, b - a + 1)), 1)) for a, b, _ in self.u.mem_regions()]
        path.write_bytes(pickle.dumps({"regs": regs, "mem": mem, "heap": self.heap, "vnext": self.vnext,
                                       "handles": self.handles, "extra": (self.sizes, self.slots, self.nslot, self.clock, self.vallocs)}))

    def restore(self, path):
        st = pickle.loads(path.read_bytes())
        mapped = {a for a, _, _ in self.u.mem_regions()}
        for a, z in st["mem"]:
            data = zlib.decompress(z)
            if a not in mapped: self.u.mem_map(a, len(data))
            self.u.mem_write(a, data)
        for reg, v in st["regs"].items(): self.u.reg_write(reg, v)
        self.heap, self.vnext, self.handles = st["heap"], st["vnext"], st["handles"]
        if "extra" in st: self.sizes, self.slots, self.nslot, self.clock, self.vallocs = st["extra"]

    def resume(self, deadline):
        """从未实现的 API/syscall 处继续: RIP 仍停在该调用上。"""
        self.reason = None
        return self.run(self.r(UC_X86_REG_RIP), deadline)


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    t0 = time.time()
    emu = Emu()
    m = emu.target
    fill = lambda: {s.Name.rstrip(b"\0").decode("latin1"): round(1 - bytes(emu.u.mem_read(m.base + s.VirtualAddress, s.Misc_VirtualSize)).count(0) / s.Misc_VirtualSize, 3)
                    for s in m.pe.sections}
    status = {}
    stages = [("tls0", 0xDA80F4), ("entry", m.entry)]
    stopped = OUT / "stopped.pkl"
    resume = "--resume" in sys.argv and stopped.exists()
    if resume:
        done = (OUT / "stopped.txt").read_text()
        emu.restore(stopped)
        stages = stages[[n for n, _ in stages].index(done):]
    for name, rva in stages:
        status[name] = emu.resume(t0 + LIMIT) if resume else emu.call(m.base + rva, (m.base, 1, 0), t0 + LIMIT)
        resume = False
        print(f"== {name}: {status[name]} ({time.time() - t0:.1f}s)\n   nonzero {fill()}", flush=True)
        if not status[name].startswith("returned"):
            emu.save(stopped); (OUT / "stopped.txt").write_text(name)
            break
        emu.save(OUT / f"state-{name}.pkl")
    (OUT / "image.bin").write_bytes(bytes(emu.u.mem_read(m.base, m.size)))
    (OUT / "unpack.json").write_text(json.dumps({"status": status, "nonzero": fill(), "log": emu.log}, indent=1, ensure_ascii=False), encoding="utf-8")


if __name__ == "__main__":
    main()
