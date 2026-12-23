"""从初始化完成的快照继续: 仿真 JNI_OnLoad 与各类 $jnicLoader,记录 RegisterNatives 绑定。

用法: python -I jni_bind.py <dll> <out-dir> <native-methods.tsv> <bindings.tsv>
"""
import collections
import json
import struct
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
METHODS, BINDINGS = Path(sys.argv[3]), Path(sys.argv[4])
from unpack_emu import *  # noqa: E402,F403

ENV = 0x21_0000_0000
VM, JTAB, VTAB, BUF, GATE = ENV + 0x10, ENV + 0x1000, ENV + 0x2000, ENV + 0x3000, ENV + 0x10000


class JniEmu(Emu):
    def attach(self):
        u = self.u
        u.mem_map(ENV, 0x20000)
        self.names = json.loads((HERE / "jni-table.json").read_text())
        self.vm_names = ["r0", "r1", "r2", "DestroyJavaVM", "AttachCurrentThread", "DetachCurrentThread", "GetEnv", "AttachDaemon"]
        self.wq(ENV, JTAB); self.wq(VM, VTAB)
        for i in range(len(self.names)): self.wq(JTAB + i * 8, GATE + i * 16)
        for i in range(8): self.wq(VTAB + i * 8, GATE + 0x8000 + i * 16)
        keys = json.loads((OUT / "extract.json").read_text())["key_ints"]
        u.mem_write(BUF, struct.pack("<16i", *keys, *[0] * (16 - len(keys))))
        self.objects, self.bindings, self.trace = {}, [], []
        u.hook_add(UC_HOOK_BLOCK, self.on_jni, begin=GATE, end=GATE + 0xFFFF)

    def obj(self, *info):
        for h, v in self.objects.items():
            if v == info: return h
        h = 0x22_0000_0000 + 0x100 * (len(self.objects) + 1)
        self.objects[h] = info
        return h

    def on_jni(self, u, addr, size, _):
        i = (addr - GATE) // 16
        name = self.vm_names[i - 0x800] if i >= 0x800 else self.names[i]
        a = [self.arg(k) for k in range(8)]
        self.reason = None
        res = self.jni(name, a)
        if self.reason: return
        self.trace.append(f"{name} {self.objects.get(res, res)}")
        rsp = self.r(UC_X86_REG_RSP)
        u.reg_write(UC_X86_REG_RAX, res & (2**64 - 1))
        u.reg_write(UC_X86_REG_RSP, rsp + 8)
        u.reg_write(UC_X86_REG_RIP, self.q(rsp))

    def jni(self, name, a):
        o = self.objects.get
        if name == "GetEnv": self.wq(a[1], ENV); return 0
        if name == "GetVersion": return 0x00180000
        if name == "FindClass": return self.obj("class", self.cstr(a[1]))
        if name in ("GetMethodID", "GetStaticMethodID", "GetFieldID", "GetStaticFieldID"):
            return self.obj(name, o(a[1], ("?",))[-1], self.cstr(a[2]), self.cstr(a[3]))
        if name in ("NewGlobalRef", "NewLocalRef", "NewWeakGlobalRef", "PopLocalFrame"): return a[1]
        if name in ("DeleteLocalRef", "DeleteGlobalRef", "ExceptionCheck", "ExceptionOccurred", "ExceptionClear",
                    "PushLocalFrame", "EnsureLocalCapacity"): return 0
        if name == "GetDirectBufferAddress": return BUF
        if name == "GetStaticObjectField": return self.obj("buffer")
        if name == "NewStringUTF": return self.obj("string", self.cstr(a[1]))
        entry = o(a[2])
        if name.startswith("CallStaticObjectMethod") and entry and entry[2] == "lookup": return self.obj("lookup")
        if name.startswith("CallObjectMethod") and entry and entry[2] == "findClass":
            s = a[3] if name.endswith("Method") else self.q(a[3])
            return self.obj("class", o(s)[1].replace(".", "/"))
        if name == "RegisterNatives":
            owner = o(a[1])[1]
            for k in range(a[3] & 0xFFFFFFFF):
                n, d, f = struct.unpack("<QQQ", self.u.mem_read(a[2] + k * 24, 24))
                self.bindings.append((owner, self.cstr(n), self.cstr(d), f - self.target.base))
            return 0
        self.stop(f"未建模的 JNI 调用 {name} args={[o(x, hex(x)) for x in a[:5]]} caller={self.q(self.r(UC_X86_REG_RSP)):#x}")
        return 0


def main():
    emu = JniEmu()
    emu.restore(OUT / "state-entry.pkl")
    emu.attach()
    base = emu.target.base
    cached = OUT / "state-onload.pkl"  # JNI_OnLoad 有约 90 秒的虚拟化填表循环,完成后缓存
    exports = {n: a for n, a in emu.target.exports.items() if n.startswith("J")}
    fail = {}
    for name in sorted(exports, key=lambda n: n != "JNI_OnLoad"):
        t, n0, k0 = time.time(), len(emu.bindings), len(emu.trace)
        if name == "JNI_OnLoad": args = (VM, 0)
        else: args = (ENV, emu.obj("class", name[5:].split("__00024")[0].replace("_", "/")))
        if name == "JNI_OnLoad" and cached.exists():
            emu.restore(cached)
            print("JNI_OnLoad: 使用缓存快照")
            continue
        res = emu.call(exports[name], args, time.time() + (300 if name == "JNI_OnLoad" else 30))
        if name == "JNI_OnLoad" and res.startswith("returned"): emu.save(cached)
        print(f"{name}: {res} 注册 {len(emu.bindings) - n0}, JNI 调用 {len(emu.trace) - k0} ({time.time() - t:.1f}s)", flush=True)
        if not res.startswith("returned"): fail[name] = res
    rows = [l.split("\t") for l in METHODS.read_text().splitlines()[1:]]
    want = {(r[0], r[1], r[2]) for r in rows if r[1] != "$jnicLoader"}
    got = {(o, n, d): a for o, n, d, a in emu.bindings}
    funcs = {int(f[0], 16): f for f in (l.split("\t") for l in (OUT / "functions.tsv").read_text(encoding="utf-8").splitlines()[1:])}
    out, kinds = ["class\tmethod\tdescriptor\trva\tsize\tkind"], collections.Counter()
    for (o, n, d), a in sorted(got.items()):
        f = funcs.get(a)
        kind = f[2] if f else "no-function-entry"
        kinds["bootstrap " + kind if n.startswith("$jnic") else kind] += 1
        out.append("\t".join((o, n, d, hex(a), str(f[1]) if f else "", kind)))
    BINDINGS.write_text("\n".join(out) + "\n", encoding="utf-8")
    print("声明", len(want), "注册", len(got), "缺少", len(want - set(got)), "多出", len(set(got) - want), dict(kinds))
    for m in sorted(want - set(got))[:10]: print("  缺少", m)
    (OUT / "jni-trace.txt").write_text("\n".join(emu.trace), encoding="utf-8")
    (OUT / "image.bin").write_bytes(bytes(emu.u.mem_read(base, emu.target.size)))


if __name__ == "__main__":
    main()
