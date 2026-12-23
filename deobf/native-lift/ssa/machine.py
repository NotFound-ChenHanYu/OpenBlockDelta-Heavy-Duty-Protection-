"""x86-64 部分求值器: 常量部分直接算掉,依赖 Java 输入的部分生成 SSA 值。

字节元素: int(已知) | (值, 第几字节) | None(未定义)。节点 = (pc, 调用栈, 异常挂起, 特化常量)。
"""
import json, struct
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG
from jnicfucker.native import descriptor

BASE = 0x180000000
DATA, DATA_END = BASE + 0x2C2000, BASE + 0x2C4000
HEAP = 0x30_0000_0000
STACK_TOP, STACK_LOW = 0x7000_0000, 0x6F00_0000
ENV, JTAB, GATE, STOP = 0x2000_0000, 0x2000_1000, 0x3000_0000, 0x4000_0000
HANDLE = 0x5000_0000
WIDE = {"J", "D", "A"}


class Unsupported(Exception): pass
class Restart(Exception): pass          # 重新处理当前节点
class Refine(Exception): pass           # 增加特化后整函数重来


def cat(t):
    """描述符 -> I J F D A"""
    return None if t is None else "A" if t[0] in "L[A" else "I" if t in "ZBCSI" else t


class Val:
    __slots__ = ("key", "op", "type", "args", "attr", "pos")
    def __init__(self, key): self.key = key; self.op = self.type = None; self.args = (); self.attr = {}; self.pos = None
    def __repr__(self): return f"{self.op}#{hash(self.key) & 0xFFFF:x}:{self.type}"


class K:  # 常量
    __slots__ = ("v", "w")
    def __init__(self, v, w): self.v, self.w = v & ((1 << (8 * w)) - 1), w
    def __eq__(self, o): return isinstance(o, K) and (self.v, self.w) == (o.v, o.w)
    def __hash__(self): return hash((self.v, self.w))
    def __repr__(self): return f"K({self.v:#x},{self.w})"


UNDEF = K(0, 8)
SUB = {}
for i, n in enumerate(("ax", "bx", "cx", "dx")):
    SUB["r" + n] = ("r" + n, 0, 8); SUB["e" + n] = ("r" + n, 0, 4); SUB[n] = ("r" + n, 0, 2)
    SUB[n[0] + "l"] = ("r" + n, 0, 1); SUB[n[0] + "h"] = ("r" + n, 1, 1)
for n in ("si", "di", "bp", "sp"):
    SUB["r" + n] = ("r" + n, 0, 8); SUB["e" + n] = ("r" + n, 0, 4); SUB[n] = ("r" + n, 0, 2); SUB[n + "l"] = ("r" + n, 0, 1)
for i in range(8, 16):
    r = f"r{i}"; SUB[r] = (r, 0, 8); SUB[r + "d"] = (r, 0, 4); SUB[r + "w"] = (r, 0, 2); SUB[r + "b"] = (r, 0, 1)
for i in range(16): SUB[f"xmm{i}"] = (f"xmm{i}", 0, 16)
GPR = ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp"] + [f"r{i}" for i in range(8, 16)]

CC = {"je": "eq", "jz": "eq", "jne": "ne", "jl": "lt", "jge": "ge", "jle": "le", "jg": "gt", "jb": "ult", "jae": "uge", "jbe": "ule",
      "ja": "ugt", "js": "s", "jns": "ns", "jp": "p", "jnp": "np"}
FSET = {"eq": {"eq", "un"}, "ne": {"lt", "gt"}, "ult": {"lt", "un"}, "uge": {"eq", "gt"}, "ule": {"lt", "eq", "un"}, "ugt": {"gt"},
        "p": {"un"}, "np": {"lt", "eq", "gt"}}
NEG = {"eq": "ne", "ne": "eq", "lt": "ge", "ge": "lt", "le": "gt", "gt": "le", "ult": "uge", "uge": "ult", "ule": "ugt", "ugt": "ule"}
ALL4 = frozenset(("lt", "eq", "gt", "un"))


def sgn(v, w): return v - (1 << 8 * w) if v >> (8 * w - 1) & 1 else v


class Cond:
    """('i',op,a,b,w) 整数/引用比较; ('f',frozenset,a,b,w) 浮点比较的结果集合"""
    __slots__ = ("k", "op", "a", "b", "w")
    def __init__(self, k, op, a, b, w): self.k, self.op, self.a, self.b, self.w = k, op, a, b, w
    def neg(self): return Cond(self.k, ALL4 - self.op if self.k == "f" else NEG[self.op], self.a, self.b, self.w)
    def __eq__(self, o): return isinstance(o, Cond) and self.op == o.op and self.same(o)
    def __hash__(self): return hash((self.k, self.op, self.w))
    def same(self, o): return self.k == o.k and self.w == o.w and self.a == o.a and self.b == o.b


class State:
    __slots__ = ("regs", "mem", "flags", "pending", "exc", "bounds", "calls", "facts")
    def copy(self):
        s = State(); s.regs = {k: list(v) for k, v in self.regs.items()}; s.mem = dict(self.mem); s.flags = self.flags
        s.pending, s.exc, s.bounds, s.calls = self.pending, self.exc, dict(self.bounds), self.calls
        s.facts = self.facts
        return s


class Node:
    def __init__(self, key, entry): self.key, self.entry, self.phis, self.ops, self.term, self.succ = key, entry, {}, [], None, []


class Machine:
    def __init__(self, image, heap, names, method, flags0, funcs):
        self.image, self.heap, self.names, self.method, self.flags0 = image, heap, names, method, flags0
        self.globals = {}
        self.zero_slots, self.handles, self.hinfo = set(), {}, {}
        self.cs = Cs(CS_ARCH_X86, CS_MODE_64); self.cs.detail = True
        self.icache, self.funcs = {}, funcs
        self.joins, self.scanned = set(), set()
        self.split, self.forks, self.headers = {}, set(), set()
        self.vals = {}
        self.stats, self.strings = {}, {}

    # ---- 句柄 ----
    def handle(self, *info):
        if info not in self.handles:
            h = HANDLE + 16 * (len(self.handles) + 1); self.handles[info] = h; self.hinfo[h] = info
        return self.handles[info]

    # ---- 静态扫描: 汇合点 ----
    def scan(self, pc):
        f = self.funcs(pc)
        if f is None or f[0] in self.scanned: return
        self.scanned.add(f[0]); s, e = f
        preds, calls, back = {}, [], []
        for i in self.cs.disasm(self.image[s - BASE:e - BASE], s):
            self.icache.setdefault(i.address, self.conv(i))
            if i.mnemonic == "call": calls.append(i.address)
            if i.mnemonic[0] == "j" and i.operands[0].type == X86_OP_IMM:
                t = i.operands[0].imm; preds[t] = preds.get(t, 0) + 1
                if t <= i.address: back.append((t, i.address))
                elif i.mnemonic != "jmp": pass
            if i.mnemonic not in ("jmp", "ret", "int3"): preds.setdefault(i.address + i.size, 0)
        pure = [(a, b) for a, b in back if not any(a <= c <= b for c in calls) and a not in self.headers]
        self.joins |= {t for t, n in preds.items() if n and not any(a <= t <= b for a, b in pure)}

    def conv(self, i):
        ops = []
        for o in i.operands:
            if o.type == X86_OP_REG: ops.append(("r", *SUB[i.reg_name(o.reg)]))
            elif o.type == X86_OP_IMM: ops.append(("i", o.imm, o.size))
            else:
                m = o.mem; b = i.reg_name(m.base) if m.base else None; disp = m.disp
                if b == "rip": b, disp = None, disp + i.address + i.size
                ops.append(("m", b, i.reg_name(m.index) if m.index else None, m.scale, disp, o.size))
        return i.mnemonic, ops, i.size

    def insn(self, pc):
        if pc not in self.icache:
            i = next(self.cs.disasm(self.image[pc - BASE:pc - BASE + 15], pc, count=1), None)
            if i is None: raise Unsupported(f"非法指令 {pc:#x}")
            self.icache[pc] = self.conv(i)
        return self.icache[pc]

    # ---- 值 ----
    def val(self, op, typ, *args, sub="", **attr):
        n = self.seq.get((self.pc, sub), 0); self.seq[self.pc, sub] = n + 1
        key = (self.node.key, self.pc, n, sub)
        v = self.vals.get(key) or self.vals.setdefault(key, Val(key))
        v.op, v.type, v.args, v.attr = op, typ, args, attr
        return v

    def pure(self, op, typ, *args, **attr):
        v = self.val(op, typ, *args, **attr); self.node.ops.append(v); return v

    # ---- 字节读写 ----
    def load(self, a, n):
        s = self.st
        if STACK_LOW <= a < STACK_TOP + 0x1000: return [s.mem.get(a + i) for i in range(n)]
        if DATA <= a < DATA_END:
            if n == 8 and a not in self.globals and a not in self.zero_slots: self.infra = a
            v = self.globals.get(a, 0) if n == 8 else None
            if v is None:
                for b in range(a - 7, a + 1):
                    if b in self.globals: return list((self.globals[b] >> 8 * (a - b)).to_bytes(16, "little")[:n])
                return [0] * n
            return list(v.to_bytes(8, "little"))
        if BASE <= a < BASE + len(self.image): return list(self.image[a - BASE:a - BASE + n])
        if HEAP <= a < HEAP + len(self.heap): return list(self.heap[a - HEAP:a - HEAP + n])
        if a == ENV: return list(JTAB.to_bytes(8, "little"))
        if JTAB <= a < JTAB + 8 * len(self.names): return list((GATE + (a - JTAB) * 2).to_bytes(8, "little"))
        raise Unsupported(f"读取未知地址 {a:#x} @{self.pc - BASE:#x}")

    def store(self, a, bs):
        if STACK_LOW <= a < STACK_TOP + 0x1000:
            for i, b in enumerate(bs): self.st.mem[a + i] = b
        elif DATA <= a < DATA_END and all(isinstance(b, int) for b in bs): self.globals[a] = int.from_bytes(bytes(bs), "little")
        else: raise Unsupported(f"写入未知地址 {a:#x} @{self.pc - BASE:#x}")

    def num(self, bs):
        return int.from_bytes(bytes(bs), "little") if all(isinstance(b, int) for b in bs) else None

    def phi64(self, v):
        """lo 或 hi 半边是 phi 时,取同一节点同一位置的 64 位 phi。"""
        _, nk, loc, _ = v.key
        return self.phi(nk, loc, 8)

    def phi(self, nk, loc, w):
        key = ("phi", nk, loc, w)
        v = self.vals.get(key)
        if v is None: v = self.vals[key] = Val(key); v.op = "phi"; v.type = None; v.attr = {"w": w}
        return v

    def rd(self, bs):
        """字节序列 -> K 或 Val(按宽度 1/2/4/8 解释)"""
        n = len(bs); c = self.num(bs)
        if c is not None: return K(c, n)
        b0 = bs[0]
        if n == 8:
            if isinstance(b0, tuple) and b0[1] == 0 and bs[3] == (b0[0], 3) if isinstance(b0, tuple) else False:
                v = b0[0]
                if v.op == "phi" and v.attr["w"] == 4: return self.phi64(v)
                if cat(v.type) in WIDE or v.attr.get("w") == 8 or v.type is None: return v
                hi = self.num(bs[4:])
                if hi == 0 or bs[4] is None: return self.pure("zext", "J", v)
                if hi is None and cat(v.type) == "I": return self.pure("zext", "J", v)
            hi = bs[4]
            if self.num(bs[:4]) is not None and isinstance(hi, tuple) and hi[1] == 0 and hi[0].op == "phi" and hi[0].attr["w"] == 4 and isinstance(hi[0].key[2][0], str) and hi[0].key[2][0] != "pair" and hi[0].key[2][1] >= 4:
                nk, (r, off) = hi[0].key[1], hi[0].key[2]
                return self.phi(nk, (r, off - 4), 8)
            if self.num(bs[:4]) == 0 and isinstance(hi, tuple) and hi[1] == 0 and bs[7] == (hi[0], 3): return self.pure("bin", "J", self.rd(bs[4:] + [0] * 4), K(32, 4), f="shl")
            if isinstance(b0, tuple) and b0[1] == 4 and self.num(bs[4:]) == 0: return self.pure("bin", "J", b0[0], K(32, 4), f="ushr")
            if isinstance(b0, tuple) and all(b == 0 for b in bs[1:]): return self.pure("zext", "J", self.rd(bs[:4]))
        elif n == 4:
            if isinstance(b0, tuple) and b0[1] == 0 and bs[3] == (b0[0], 3):  # 64 位值的低半边必须显式截断
                v = b0[0]
                if v.op == "phi" and v.attr["w"] == 8 and v.key[2][0] != "pair": return self.phi(v.key[1], v.key[2], 4)
                if v.op in ("zext", "sext"): return v.args[0]
                if v.op == "select" and v.attr.get("w") == 8 and v.type is None and all(isinstance(x, K) and x.v not in self.hinfo or isinstance(x, Val) and cat(x.type) != "A" for x in v.args[-2:]):
                    return self.pure("select", None, *v.args[:2], *(K(x.v, 4) if isinstance(x, K) else self.rd([(x, i) for i in range(4)]) for x in v.args[-2:]), cond=v.attr["cond"], w=4)
                if v.type == "J" and v.op not in ("junk", "chars"): return self.pure("cvt", "I", v, frm="J")
                return v
            if isinstance(b0, tuple) and b0[1] == 4 and bs[3] == (b0[0], 7): return self.pure("bin", "J", b0[0], K(32, 4), f="ushr")
            if isinstance(b0, tuple) and b0[1] == 0 and self.num(bs[1:]) == 0:
                v = b0[0]
                if v.type == "Z": return v
                return self.pure("bin", "I", v, K(0xFF, 4), f="and")
            if isinstance(b0, tuple) and b0[1] == 0 and self.num(bs[2:]) == 0 and bs[1] == (b0[0], 1):
                v = b0[0]
                if v.type == "C": return v
                return self.pure("bin", "I", v, K(0xFFFF, 4), f="and")
        elif isinstance(b0, tuple) and b0[1] == 0:
            v = b0[0]
            if n == 1 and v.type in ("Z", "B") or n == 2 and v.type in ("C", "S"): return v
            return self.pure("bin", "I", v, K(0xFF if n == 1 else 0xFFFF, 4), f="and")
        if all(b is None for b in bs): return K(0, n)
        if n == 8: return self.pure("junk", "J", raw=list(bs))
        if n == 4 and isinstance(b0, tuple) and b0[1] == 0 and None in bs: return self.rd([b0] + [b if b is not None else 0 for b in bs[1:]])
        raise Unsupported(f"无法按 {n} 字节解释 {bs} @{self.pc - BASE:#x}")

    @staticmethod
    def by(v, n):
        if isinstance(v, K): return list((v.v & ((1 << 8 * n) - 1)).to_bytes(n, "little"))
        return [(v, i) for i in range(n)]

    def addr(self, o):
        _, b, x, sc, d, _ = o
        a = d
        for r, m in ((b, 1), (x, sc)):
            if r:
                n = self.num(self.st.regs[r])
                if n is None: return None
                a += n * m
        return a & 0xFFFFFFFFFFFFFFFF

    def get(self, o):
        if o[0] == "r": return self.st.regs[o[1]][o[2]:o[2] + o[3]]
        if o[0] == "i": return list((o[1] & ((1 << 8 * o[2]) - 1)).to_bytes(o[2], "little"))
        a = self.addr(o)
        if a is not None: return self.load(a, o[5])
        return self.table_load(o)

    def table_load(self, o):
        _, b, x, sc, d, n = o
        parts = [(self.st.regs[r], m) for r, m in ((b, 1), (x, sc)) if r]
        base = d + sum(self.num(p) * m for p, m in parts if self.num(p) is not None)
        sym = [(p, m) for p, m in parts if self.num(p) is None]
        if len(sym) != 1: raise Unsupported(f"双符号地址 @{self.pc - BASE:#x}")
        v = self.rd(sym[0][0]); self.demand(v)
        idx = v.args[0] if v.op in ("zext", "sext") else v
        if v.op == "phi" and v.attr["w"] == 8: idx = v
        hi = self.bound(idx)
        if hi is None or hi > 4096: raise Unsupported(f"无界符号表 {v} @{self.pc - BASE:#x}")
        entries = [self.num(self.load((base + i * sym[0][1]) & 0xFFFFFFFFFFFFFFFF, n)) for i in range(hi + 1)]
        return self.by(self.pure("table", "J" if n == 8 else "I", idx, entries=entries, n=n), n)

    def bound(self, v):
        for (k, w), h in self.st.bounds.items():
            if k is v or (v.op == "phi" and k.op == "phi" and v.key[1:3] == k.key[1:3]): return h
        return None

    def put(self, o, bs, zext=True):
        if o[0] == "m":
            a = self.addr(o)
            if a is None: raise Unsupported(f"符号写地址 @{self.pc - BASE:#x}")
            return self.store(a, bs)
        r = self.st.regs[o[1]]
        r[o[2]:o[2] + len(bs)] = bs
        if o[3] == 4 and zext and o[1][0] == "r": r[4:8] = [0] * 4

    # ---- 特化请求: 索引来自常量 phi / 条件选择时,按常量分裂节点 ----
    def demand(self, v, only_mask=False):
        seen, work, phis, forks, ok, mask = set(), [v], [], [], True, False
        while work and ok:
            x = work.pop()
            if isinstance(x, K) or x in seen: continue
            seen.add(x)
            if x.op == "phi":
                phis.append(x); node = self.nodes.get(x.key[1])
                for args in self.phi_args(x): work.append(args)
            elif x.op in ("bool", "select"):
                forks.append(x.key[1]); mask |= x.attr.get("mask", False)
                if x.op == "select": work += x.args[-2:]
            elif x.op in ("bin", "zext", "sext", "table", "ext") and not only_mask: work += x.args
            else: ok = False
        if not ok or (not phis and not forks) or (only_mask and not mask): return
        new = False
        for p in phis:
            pc, loc = p.key[1][0], p.key[2]
            cells = list(loc[1]) if loc[0] == "pair" else [loc] if p.attr["w"] == 4 else [loc, (loc[0], loc[1] + 4)]
            for c in cells:
                if c not in self.split.setdefault(pc, set()): self.split[pc].add(c); new = True
        for f in forks:
            if f not in self.forks: self.forks.add(f); new = True
        if new: raise Refine()

    def phi_args(self, p):
        _, nk, loc, w = p.key; out = []
        for st in self.instates.get(nk, {}).values():
            if loc == ("exc", 0): out.append(st.exc or K(0, 8)); continue
            keep = self.st; self.st = st
            try: out.append(self.rd(self.cell(st, loc, w)))
            finally: self.st = keep
        return out

    @staticmethod
    def cell(st, loc, w):
        r, off = loc
        if r == "pair": return Machine.cell(st, off[0], 4) + Machine.cell(st, off[1], 4)  # 分放两处的低/高半边
        if r == "m": return [st.mem.get(off + i) for i in range(w)]
        return st.regs[r][off:off + w]

    # ---- 条件 ----
    def cond(self, cc):
        f = self.st.flags; op = CC[cc]
        if f is None: raise Unsupported(f"标志未定义 @{self.pc - BASE:#x}")
        k, a, b, w = f[:4]
        if k == "f":
            s = FSET[op]
            if isinstance(a, K) and isinstance(b, K):
                x, y = (struct.unpack("<f" if w == 4 else "<d", q.v.to_bytes(w, "little"))[0] for q in (a, b))
                return ("un" if x != x or y != y else "lt" if x < y else "gt" if x > y else "eq") in s
            allowed = f[4] if len(f) > 4 else ALL4
            if allowed <= s: return True
            if not allowed & s: return False
            return Cond("f", frozenset(s), a, b, w)
        if op in ("s", "ns"):
            if k == "sub" and b != K(0, w): a = self.alu("sub", a, b, w)
            op, b = ("lt" if op == "s" else "ge"), K(0, w)
        if isinstance(a, K) and isinstance(b, K):
            x, y = a.v, b.v
            if op[0] != "u" and op not in ("eq", "ne"): x, y = sgn(x, w), sgn(y, w)
            return {"eq": x == y, "ne": x != y, "lt": x < y, "ge": x >= y, "le": x <= y, "gt": x > y}[op[1:] if op[0] == "u" else op]
        q = self.simplify(Cond("i", op, a, b, w))
        if isinstance(q, Cond):
            for c, t in self.st.facts:  # 分裂点上已经确定的条件
                if q.same(c) and q.op == c.op: return t
                if q.same(c) and q.neg().op == c.op: return not t
        return q

    def simplify(self, c):
        """与常量比较 布尔/选择 值时还原成原条件"""
        if isinstance(c.a, K) and not isinstance(c.b, K) and c.op in ("eq", "ne"): c = Cond("i", c.op, c.b, c.a, c.w)
        a, b = c.a, c.b
        if isinstance(a, Val) and isinstance(b, K):
            if a.op == "phi": self.demand(a, only_mask=True)
            if a.op == "bin" and a.attr["f"] == "xor" and a.args[1] == K(-1, 4) and b.v == 0 and c.op in ("lt", "ge"):
                return Cond("i", "ge" if c.op == "lt" else "lt", a.args[0], b, c.w)
            if c.op in ("ugt", "ule") and c.w == 4 and b.v == 0x7FF00000 and a.op == "bin" and a.attr["f"] == "or":  # 双精度 isNaN 的位判断
                x, y = a.args if isinstance(a.args[0], Val) and a.args[0].op == "bool" else a.args[::-1]
                if x.op == "bool" and x.attr["cond"].op == "ne" and x.attr["cond"].b == K(0, 4) and y.op == "bin" and y.attr["f"] == "and" and y.args[1] == K(0x7FFFFFFF, 4):
                    d, h = x.attr["cond"].a, y.args[0]
                    if isinstance(h, Val) and h.op == "bin" and h.attr["f"] == "ushr" and h.args == (d, K(32, 4)) and isinstance(d, Val) and d.type == "D":
                        return Cond("f", frozenset(("un",)) if c.op == "ugt" else ALL4 - {"un"}, d, d, 8)
            if a.op == "or64" and b.v == 0 and c.op in ("eq", "ne"): return self.simplify(Cond("i", c.op, a.args[0], K(0, 8), 8))
            if a.op in ("alloc", "chars"): return c.op == "ne"
            x = {"bool": (K(1, 4), K(0, 4)), "select": a.args[-2:]}.get(a.op)
            if x and all(isinstance(q, K) for q in x):
                w = c.w
                def t(p):
                    m, n = p.v & ((1 << 8 * w) - 1), b.v
                    if c.op[0] != "u" and c.op not in ("eq", "ne"): m, n = sgn(m, w), sgn(n, w)
                    return {"eq": m == n, "ne": m != n, "lt": m < n, "ge": m >= n, "le": m <= n, "gt": m > n}[c.op[1:] if c.op[0] == "u" else c.op]
                y, z = t(x[0]), t(x[1])
                if y == z: return y
                q = a.attr["cond"]
                return q if y else q.neg()
            if c.op == "uge" and b.v == 0: return True
            if c.op == "ult" and b.v == 1: return Cond("i", "eq", a, K(0, c.w), c.w)
        if a is b: return c.op in ("eq", "ge", "le", "uge", "ule")
        return c
