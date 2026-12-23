"""在 Unicorn 里运行脱壳后的原生函数,JNI 调用转发给 JniHost 进程。"""
import json, os, re, struct, subprocess, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent; LIFT = HERE.parent / "native-lift"
sys.path[:0] = [str(LIFT), str(HERE)]
from snapshot_image import SnapshotImage, BOOT, DATA
from jnicfucker.native import descriptor
from unicorn import UC_HOOK_CODE
from unicorn.x86_const import *

XMM = [UC_X86_REG_XMM0, UC_X86_REG_XMM1, UC_X86_REG_XMM2, UC_X86_REG_XMM3]
TN = {"Boolean": "Z", "Byte": "B", "Char": "C", "Short": "S", "Int": "I", "Long": "J", "Float": "F", "Double": "D"}
SZ = dict(Z=1, B=1, C=2, S=2, I=4, J=8, F=4, D=8)
JDK = os.environ.get("DEOBF_JDK", os.path.expanduser(r"~\.jdks\jdk-25.0.5+8"))


class Host:
    def __init__(self, classes, deobf, original, cp):
        libs = ";".join([str(LIFT / "lib" / "*"), *(l.strip() for l in open(cp, encoding="utf8") if "joml" in l or "gson" in l)])
        self.p = subprocess.Popen([JDK + r"\bin\java", "-Xmx1g", "-XX:+UseSerialGC", *os.environ.get("DIFF_JVM", "-XX:TieredStopAtLevel=1").split(), *[f"--add-opens=java.base/{p}=ALL-UNNAMED" for p in ("java.util", "java.util.concurrent", "java.util.concurrent.atomic", "java.io", "java.lang", "java.util.regex", "java.util.zip")], "-cp", classes + ";" + libs, "JniHost", deobf, original, str(HERE.parent.parent / "mappings/native-bindings.tsv")],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.pending = False

    def ask(self, op, body=b""):
        self.p.stdin.write(bytes([op]) + body); self.p.stdin.flush()
        h = self.p.stdout.read(13)
        if len(h) < 13: raise RuntimeError(f"JVM 进程退出 {self.p.wait()} {h}")
        r, e, n = struct.unpack(">QBi", h); self.pending = bool(e)
        self.data = self.p.stdout.read(n) if n >= 0 else None
        return r

    @staticmethod
    def utf(s): b = s.encode("utf8"); return struct.pack(">H", len(b)) + b
    def text(self, cmd): self.ask(22, self.utf(cmd)); return self.data.decode("utf8")


class Vm(SnapshotImage):
    def __init__(self, host):
        super().__init__(); self.host = host
        self.boot = {}
        for off in range(DATA, DATA + 5456, 8):
            v = self.get(self.base + off)
            for info, h in self.handles.items():
                if v == h: self.boot[self.base + off] = info
        self.clean = bytes(self.u.mem_read(self.base + DATA, 0x2000)); self.calls = 0; self.chars = {}

    def begin(self, owner):
        """每次运行都从干净的数据段开始"""
        self.u.mem_write(self.base + DATA, self.clean); self.heap_next = self.ENV + 0x100000; self.chars = {}
        look = self.host.ask(21, Host.utf(owner)); mh = self.host.ask(1, Host.utf("java/lang/invoke/MethodHandles"))
        for a, info in self.boot.items():
            self.put(a, mh if info[0] == "class" else look if info[0] == "lookup" else
                     self.host.ask(2, struct.pack(">Q", mh) + Host.utf(info[2]) + Host.utf(info[3]) + b"\1"))

    def fp(self, i, n): return self.u.reg_read(XMM[i]) & ((1 << 8 * n) - 1)

    def jni(self, name, a):
        h, Q = self.host, lambda *v: b"".join(struct.pack(">Q", x & (1 << 64) - 1) for x in v); I = lambda v: struct.pack(">I", v & 0xFFFFFFFF)
        if name == "ExceptionCheck": return int(h.pending)
        if name == "ExceptionOccurred": return h.ask(17)
        if name == "ExceptionClear": h.ask(18); return 0
        if name in ("NewGlobalRef", "NewLocalRef", "PopLocalFrame"): return a[1]
        if name in ("DeleteLocalRef", "DeleteGlobalRef", "PushLocalFrame", "EnsureLocalCapacity", "ReleaseStringChars"): return 0
        if name == "FindClass": return h.ask(1, h.utf(self.string(a[1])))
        if name in ("GetFieldID", "GetStaticFieldID", "GetMethodID", "GetStaticMethodID"):
            n, d = self.string(a[2]), self.string(a[3]); m = h.ask(2, Q(a[1]) + h.utf(n) + h.utf(d) + bytes(["Static" in name])); self.ids[m] = (n, d); return m
        if name == "NewStringUTF": return self.new_string(self.string(a[1]))
        if name == "NewString": return self.new_string(bytes(self.u.mem_read(a[1], 2 * (a[2] & 0xFFFFFFFF))).decode("utf-16-le", "surrogatepass"))
        if name in ("GetStringChars", "GetStringCritical"):
            h.ask(7, Q(a[1])); b = h.data + b"\0\0"; p = (self.heap_next + 15) & ~15; self.heap_next = p + len(b); self.u.mem_write(p, b); return p
        if name == "GetStringLength": h.ask(7, Q(a[1])); return len(h.data) // 2
        if name == "ThrowNew": h.ask(20, Q(a[1]) + h.utf(self.string(a[2]))); return 0
        if name == "Throw": h.ask(19, Q(a[1])); return 0
        if name == "IsInstanceOf": return h.ask(14, Q(a[1], a[2]))
        if name == "IsSameObject": return h.ask(15, Q(a[1], a[2]))
        if name == "AllocObject": return h.ask(16, Q(a[1]))
        m = re.fullmatch(r"(Get|Set)(Static)?(\w+)Field", name)
        if m:
            d = self.ids[a[2]][1]
            if m[1] == "Get":
                r = h.ask(4, Q(0 if m[2] else a[1], a[2])); return (d, r) if d in "FD" else r
            v = self.fp(3, SZ[d]) if d in "FD" else a[3]; h.ask(5, Q(0 if m[2] else a[1], a[2], v)); return 0
        m = re.fullmatch(r"Call(Static|Nonvirtual)?(\w+?)Method([VA])?", name)
        if m:
            nv = m[1] == "Nonvirtual"; k = 4 if nv else 3; mid = a[k - 1]; n, d = self.ids[mid]; ts, rt = descriptor(d); vals = []
            raw = [self.get(a[k] + 8 * i) for i in range(len(ts))] if m[3] else self.arguments(max(8, k + len(ts)))[k:]
            for i, t in enumerate(ts):
                v = raw[i]
                if t == "F" and m[3] != "A": v = struct.unpack("<I", struct.pack("<f", struct.unpack("<d", struct.pack("<Q", v))[0]))[0]
                vals.append(v)
            r = h.ask(3, bytes([2 if m[1] == "Static" else 1 if nv else 0]) + Q(0 if m[1] == "Static" else a[1], mid) + bytes([len(vals)]) + Q(*vals))
            return (rt, r) if rt in "FD" else r
        if name == "GetArrayLength": return h.ask(9, Q(a[1]))
        if name == "GetObjectArrayElement": return h.ask(10, Q(a[1]) + I(a[2]))
        if name == "SetObjectArrayElement": h.ask(11, Q(a[1]) + I(a[2]) + Q(a[3])); return 0
        m = re.fullmatch(r"(Get|Set)(\w+)ArrayRegion", name)
        if m:
            t = TN[m[2]]; n = SZ[t]
            for i in range(a[3] & 0xFFFFFFFF):
                if m[1] == "Get":
                    v = h.ask(10, Q(a[1]) + I(a[2] + i))
                    if h.pending: break
                    self.put(a[4] + i * n, v, n)
                else: h.ask(11, Q(a[1]) + I(a[2] + i) + Q(self.get(a[4] + i * n, n)))
            return 0
        m = re.fullmatch(r"New(\w+)Array", name)
        if m:
            if m[1] == "Object": return h.ask(12, Q(a[2]) + I(a[1]))
            return h.ask(13, TN[m[1]].encode() + I(a[1]))
        raise RuntimeError("未建模 JNI " + name)

    def new_string(self, s): b = s.encode("utf-16-be", "surrogatepass"); return self.host.ask(6, struct.pack(">I", len(b) // 2) + b)

    ids = {}

    def run(self, address, desc, args, limit=2000000):
        """args: 含 this/class 在内的原始 64 位值; 返回原始返回值"""
        u = self.u; sp = self.STACK + self.STACK_SIZE - 0x1008; self.put(sp, self.STOP); types, rt = descriptor(desc)
        u.reg_write(UC_X86_REG_RSP, sp); vals = [self.ENV, *args]; kinds = ["A", "A", *types]
        for i, (v, t) in enumerate(zip(vals, kinds)):
            if i < 4: u.reg_write(XMM[i], v) if t in "FD" else u.reg_write(self.REG_ARGS[i], v & (1 << 64) - 1)
            else: self.put(sp + 8 + 8 * i, v)
        u.reg_write(UC_X86_REG_RIP, address); self.calls = 0; pc = address
        hook = u.hook_add(UC_HOOK_CODE, lambda u, pc, size, data: u.emu_stop(), begin=self.GATE, end=self.GATE + 0x20000 - 1)
        try:
            while True:
                if pc == self.STOP: break
                if self.GATE <= pc < self.GATE + len(self.names) * 16:
                    self.calls += 1
                    if self.calls > limit: raise RuntimeError("JNI 调用次数超限")
                    r = self.jni(self.names[(pc - self.GATE) // 16], self.arguments())
                    if isinstance(r, tuple): u.reg_write(UC_X86_REG_XMM0, r[1]); r = 0
                    self.return_from_call(r)
                    pc = u.reg_read(UC_X86_REG_RIP); continue
                u.emu_start(pc, self.STOP, count=200000000); end = u.reg_read(UC_X86_REG_RIP)
                if end == pc or end != self.STOP and not self.GATE <= end < self.GATE + 0x20000: raise RuntimeError(f"执行停在 {end - self.base:#x}")
                pc = end
        finally: u.hook_del(hook)
        return self.fp(0, SZ[rt]) if rt in "FD" else u.reg_read(UC_X86_REG_RAX)
