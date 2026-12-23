"""把脱壳后的内存快照包装成 JNICFucker 的 NativeImage,跳过其自带的加载流程。"""
import json, pickle, struct, zlib
from pathlib import Path
import pefile
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64
from jnicfucker.native import NativeImage

HERE = Path(__file__).resolve().parent
OUT = HERE.parent / "native-analysis" / "out"
CODE_END = 0x2C7000          # 之后是壳自己的节,功能函数不引用
DATA, DATA_SIZE = 0x2C2000, 0x2000
HEAP = 0x30_0000_0000
BOOT = {0x2200000500: ("class", "java/lang/invoke/MethodHandles"),
        0x2200000600: ("GetStaticMethodID", "java/lang/invoke/MethodHandles", "lookup", "()Ljava/lang/invoke/MethodHandles$Lookup;"),
        0x2200000700: ("lookup",)}


class SnapshotImage(NativeImage):
    def __init__(self):
        raw = (OUT / "image.bin").read_bytes()
        st = pickle.loads((OUT / "state-onload.pkl").read_bytes())
        heap = zlib.decompress(next(z for a, z in st["mem"] if a == HEAP))
        used = (st["heap"] - HEAP + 0xFFF) & ~0xFFF
        self.pe = pefile.PE(str(OUT / "jnic-unpacked.dll"), fast_load=True)
        self.pe.parse_data_directories([pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXCEPTION"]])
        self.base, self.size = 0x180000000, CODE_END
        self.u = u = Uc(UC_ARCH_X86, UC_MODE_64)
        for a, n in ((self.base, self.size), (self.STACK, self.STACK_SIZE), (self.ENV, 0x200000),
                     (self.GATE, 0x20000), (self.STOP, 4096), (HEAP, used)):
            u.mem_map(a, (n + 4095) & ~4095)
        u.mem_write(self.base, raw[:CODE_END])
        u.mem_write(HEAP, heap[:used])
        self.names = json.loads((HERE / "jnicfucker" / "jni-table.json").read_text())
        self.put(self.ENV, self.JNI_TABLE); self.put(self.VM, self.VM_TABLE)
        for i in range(len(self.names)): self.put(self.JNI_TABLE + i * 8, self.GATE + i * 16)
        self.handles, self.next_handle = {}, self.ENV + 0x10000
        self.heap_next, self.allocations = self.ENV + 0x100000, {}
        self.registrations, self.jni_log, self.imports, self.exports = [], [], {}, {}
        for off in range(DATA, DATA + 5456, 8):
            v = self.get(self.base + off)
            if v in BOOT: self.put(self.base + off, self.handle(BOOT[v]))
            elif v >> 32 == 0x22: raise ValueError("未知引导句柄 %x" % v)

    # .text/.rdata 不可写,只快照会变化的部分
    def snapshot(self):
        r = self.u.mem_read
        return (self.u.context_save(), bytes(r(self.base + DATA, DATA_SIZE)), bytes(r(self.STACK + self.STACK_SIZE - 0x9000, 0x9000)),
                bytes(r(self.ENV + 0x100000, max(16, self.heap_next - self.ENV - 0x100000))),
                dict(self.handles), self.next_handle, self.heap_next, dict(self.allocations))

    def restore(self, s):
        ctx, data, stack, heap, handles, self.next_handle, self.heap_next, alloc = s
        w = self.u.mem_write
        self.u.context_restore(ctx); w(self.base + DATA, data); w(self.STACK + self.STACK_SIZE - 0x9000, stack)
        w(self.ENV + 0x100000, heap); self.handles, self.allocations = dict(handles), dict(alloc)
