"""指令语义、JNI 语义与节点工作表"""
import re, struct
from machine import *

ARG = ("rcx", "rdx", "r8", "r9")
XM = ("xmm0", "xmm1", "xmm2", "xmm3")
TN = {"Object": "A", "Boolean": "Z", "Byte": "B", "Char": "C", "Short": "S", "Int": "I", "Long": "J", "Float": "F", "Double": "D", "Void": "V"}
SZ = {"Z": 1, "B": 1, "C": 2, "S": 2, "I": 4, "F": 4, "J": 8, "D": 8}
NOPS = {"DeleteLocalRef", "DeleteGlobalRef", "PushLocalFrame", "EnsureLocalCapacity", "ReleaseStringChars", "ExceptionDescribe"}


def fl(k): return struct.unpack("<f" if k.w == 4 else "<d", k.v.to_bytes(k.w, "little"))[0]
def kf(x, w):
    try: return K(int.from_bytes(struct.pack("<f" if w == 4 else "<d", x), "little"), w)
    except OverflowError: return K(int.from_bytes(struct.pack("<f", float("inf") if x > 0 else float("-inf")), "little"), 4)


class Runner(Machine):
    def analyze(self):
        for rnd in range(400):
            try: self.once(); self.rounds = rnd + 1; return
            except Refine: continue
        raise Unsupported("特化轮次过多")

    def once(self):
        self.vals, self.nodes, self.instates, self.work = {}, {}, {}, []
        self.queued, self.arrays = set(), []
        if self.headers: self.scanned.clear(); self.joins.clear()
        self.node, self.pc, self.seq, self.infra = None, 0, {}, None
        st = State(); st.regs = {r: [None] * 8 for r in GPR}; st.regs.update({f"xmm{i}": [None] * 16 for i in range(16)})
        st.mem, st.flags, st.pending, st.exc, st.bounds, st.calls = {}, None, False, None, {}, (); st.facts = ()
        st.regs["rsp"] = list((STACK_TOP - 0x1008).to_bytes(8, "little")); sp = STACK_TOP - 0x1008
        m = self.method; args, self.result = descriptor(m["desc"])
        st.regs["rcx"] = list(ENV.to_bytes(8, "little"))
        for i in range(8): st.mem[sp + i] = STOP.to_bytes(8, "little")[i]
        slot = 0; self.params = []
        def param(t):
            nonlocal slot
            v = Val(("param", slot)); v.op, v.type, v.attr = "param", t, {"slot": slot}; slot += 2 if t in "JD" else 1
            self.params.append(v); return v
        if m["access"] & 8: st.regs["rdx"] = self.by(K(self.handle("class", m["owner"]), 8), 8)
        else: st.regs["rdx"] = self.by(param("L" + m["owner"] + ";"), 8)
        for i, t in enumerate(args, 2):
            v = param(t); n = 8 if cat(t) in WIDE else SZ[t]; bs = self.by(v, n) + [None] * (8 - n)
            if i < 4 and t in "FD": st.regs[XM[i]][:8] = bs
            elif i < 4: st.regs[ARG[i]] = bs
            else:
                for j, b in enumerate(bs): st.mem[sp + 8 + 8 * i + j] = b
        self.nslots = slot
        self.scan(m["address"])
        self.start = self.goto(m["address"], st, None, "start")
        n = 0
        while self.work:
            k = self.work.pop(); self.queued.discard(k); n += 1
            if n > 60000: raise Unsupported("节点处理次数超限")
            self.process(self.nodes[k])
        self.nproc = n

    MEMCMP, FMOD = BASE + 0x2A5B20, BASE + 0x2A57D0

    def goto(self, pc, st, tag, edge):
        ex = [(l, self.num(self.cell(st, l, 4))) for l in sorted(self.split.get(pc, ()))]
        key = (pc, st.calls, st.pending, tuple(ex), tag)
        src = (self.node.key if self.node else None, edge)
        self.instates.setdefault(key, {})[src] = st
        if self.node: self.node.succ.append(key)
        nd = self.nodes.get(key)
        if nd is None:
            self.nodes[key] = Node(key, st.copy()); self.enqueue(key)
        elif len(self.instates[key]) == 1 and self.node:  # 唯一前驱: 直接替换入口状态
            e = nd.entry
            if e.regs != st.regs or e.mem != st.mem or e.flags != st.flags or e.exc is not st.exc or e.bounds != st.bounds or e.facts != st.facts:
                nd.entry = st.copy(); self.enqueue(key)
        elif self.merge(nd, st): self.enqueue(key)
        return key

    def enqueue(self, k):
        if k not in self.queued: self.queued.add(k); self.work.append(k)

    def merge(self, nd, st):
        e, ch = nd.entry, False
        for r, a in e.regs.items():
            b = st.regs[r]
            if a == b: continue
            for o in range(0, len(a), 4):
                if a[o:o + 4] != b[o:o + 4]:
                    p = self.phi(nd.key, (r, o), 4)
                    if a[o] != (p, 0): a[o:o + 4] = self.by(p, 4); ch = True
        em, sm = e.mem, st.mem
        cells = {x & ~3 for x in em.keys() | sm.keys() if em.get(x) != sm.get(x)}
        for c in cells:
            p = self.phi(nd.key, ("m", c), 4)
            if em.get(c) != (p, 0):
                for i in range(4): em[c + i] = (p, i)
                ch = True
        if e.exc is not st.exc and e.pending:
            p = self.phi(nd.key, ("exc", 0), 8)
            if e.exc is not p: e.exc = p; ch = True
        if e.flags != st.flags and e.flags is not None: e.flags = None; ch = True
        if e.facts != st.facts and e.facts: e.facts = tuple(f for f in e.facts if f in st.facts); ch = True
        for k in list(e.bounds):
            if st.bounds.get(k) != e.bounds[k]:
                if k not in st.bounds: del e.bounds[k]; ch = True
                elif st.bounds[k] > e.bounds[k]: e.bounds[k] = st.bounds[k]; ch = True
        return ch

    def process(self, nd):
        old = [(k, src) for k in set(nd.succ) for src in self.instates[k] if src[0] == nd.key]
        for k, src in old: del self.instates[k][src]
        while True:
            self.node, self.st, self.seq = nd, nd.entry.copy(), {}
            nd.ops, nd.term, nd.succ = [], None, []
            self.infra = None
            try: self.trace(nd); return
            except Restart:
                for k in set(nd.succ):
                    for src in [s for s in self.instates[k] if s[0] == nd.key]: del self.instates[k][src]

    def store(self, a, bs):
        super().store(a, bs)
        if DATA <= a < DATA_END and self.infra is not None and self.num(bs): raise Restart()

    def leave_infra(self):
        """延迟查表路径里出现了普通语义: 该槽位确实为空,按普通代码重来"""
        if self.infra is not None: self.zero_slots.add(self.infra); raise Restart()

    def trace(self, nd):
        pc, first, steps, seen = nd.key[0], True, 0, {}
        while True:
            self.pc = pc
            if not first and self.infra is None and pc in self.joins:
                nd.term = ("goto", self.goto(pc, self.st, None, 0)); return
            first = False; steps += 1
            if self.infra is None:
                seen[pc] = seen.get(pc, 0) + 1
                if seen[pc] > 3000: self.headers.add(pc); raise Refine()
            if steps > 400000: raise Unsupported(f"单节点步数超限 {pc - BASE:#x}")
            m, o, size = self.insn(pc)
            pc = self.step(m, o, pc + size)
            if pc is None: return

    def branch(self, c, t, f):
        self.leave_infra()
        nd, a, b = self.node, self.st.copy(), self.st
        fl_ = b.flags
        if c.k == "f" and fl_ and fl_[0] == "f" and fl_[1] is c.a and fl_[2] is c.b:
            al = fl_[4] if len(fl_) > 4 else ALL4
            a.flags, b.flags = (*fl_[:4], al & c.op), (*fl_[:4], al - c.op)
        if c.k == "i" and isinstance(c.b, K):
            if c.op == "ugt": b.bounds[c.a, c.w] = c.b.v
            elif c.op == "ule": a.bounds[c.a, c.w] = c.b.v
            elif c.op == "uge" and c.b.v: b.bounds[c.a, c.w] = c.b.v - 1
            elif c.op == "ult" and c.b.v: a.bounds[c.a, c.w] = c.b.v - 1
        kt = self.goto(t[0], a, t[1], "T"); kf_ = self.goto(f[0], b, f[1], "F")
        nd.term = ("br", c, kt, kf_)

    def alu(self, f, a, b, w):
        if isinstance(a, K) and isinstance(b, K):
            x, y = a.v, b.v; n = 8 * w
            r = {"add": x + y, "sub": x - y, "mul": x * y, "and": x & y, "or": x | y, "xor": x ^ y, "shl": x << (y & (63 if w == 8 else 31)),
                 "ushr": x >> (y & (63 if w == 8 else 31)), "shr": sgn(x, w) >> (y & (63 if w == 8 else 31))}[f]
            return K(r, w)
        if f == "and" and w <= 4:
            for p, q in ((a, b), (b, a)):
                if isinstance(q, K) and q.v == 1 and isinstance(p, Val) and p.type == "Z": return p
                if isinstance(q, K) and isinstance(p, Val) and p.op == "select" and all(isinstance(z, K) for z in p.args[-2:]):
                    return self.pure("select", "I", *p.args[:2], *(K(z.v & q.v, 4) for z in p.args[-2:]), cond=p.attr["cond"], mask=p.attr.get("mask"))
        if f == "or" and w <= 4:
            for p, q in ((a, b), (b, a)):
                if isinstance(q, K) and isinstance(p, Val) and p.op == "select" and all(isinstance(z, K) for z in p.args[-2:]):
                    return self.pure("select", "I", *p.args[:2], *(K(z.v | q.v, 4) for z in p.args[-2:]), cond=p.attr["cond"], mask=p.attr.get("mask"))
        if f in ("and", "or", "xor") and w <= 4 and all(isinstance(z, Val) and z.op == "bool" for z in (a, b)):
            c, d = a.attr["cond"], b.attr["cond"]
            if c.k == d.k == "f" and c.same(d):
                s = {"and": c.op & d.op, "or": c.op | d.op, "xor": c.op ^ d.op}[f]
                if not s or s == ALL4: return K(int(bool(s)), w)
                q = Cond("f", frozenset(s), c.a, c.b, c.w); return self.pure("bool", "Z", q.a, q.b, cond=q)
        if f == "xor" and w <= 4 and isinstance(b, K) and b.v == 1 and a.op == "bool":
            q = a.attr["cond"].neg(); return self.pure("bool", "Z", q.a, q.b, cond=q)
        if f == "ushr" and w == 4 and b == K(31, 4):
            q = Cond("i", "lt", a, K(0, 4), 4); return self.pure("bool", "Z", q.a, q.b, cond=q)
        return self.pure("bin", "J" if w == 8 else "I", a, b, f=f)

    def halves(self, a, b):
        """a、b 恰好是同一个 64 位值的低/高半边时返回该值 (用于 lo|hi==0 的空判断)"""
        x, y = a[0], b[0]
        if not (isinstance(x, tuple) and isinstance(y, tuple) and x[1] == 0): return None
        if y == (x[0], 4): return self.rd(a + b)
        if y[1] == 0 and x[0].op == y[0].op == "phi" and x[0].attr["w"] == y[0].attr["w"] == 4 and x[0].key[1] == y[0].key[1]:
            (r, o), (r2, o2) = x[0].key[2], y[0].key[2]
            if r == r2 and o2 == o + 4: return self.phi64(x[0])
            p = self.phi(x[0].key[1], ("pair", (x[0].key[2], y[0].key[2])), 8)
            try: vs = self.phi_args(p)
            except Unsupported: return None
            if vs and all(isinstance(v, K) or v.op != "junk" and v.type is None or cat(v.type or "A") in WIDE for v in vs): return p
        return None

    def bitwise(self, f, x, y):
        """逐字节可判定的位运算;不行返回 None"""
        out = []
        for a, b in zip(x, y):
            if isinstance(a, int) and isinstance(b, int): out.append(a & b if f == "and" else a | b if f == "or" else a ^ b); continue
            if isinstance(a, int): a, b = b, a
            if isinstance(b, int):
                if f == "and" and b in (0, 255): out.append(0 if b == 0 else a); continue
                if f in ("or", "xor") and b == 0: out.append(a); continue
                if f == "or" and b == 255: out.append(255); continue
            if a is None or b is None: out.append(None); continue
            return None
        return out

    def vec(self, f, x, y):
        out = []
        for o in range(0, 16, 8):
            a, b = x[o:o + 8], y[o:o + 8]
            r = self.bitwise(f, a, b)
            if r is None:
                if self.num(a) is not None: a, b = b, a
                c = self.num(b); sm = 1 << 63
                if f == "xor" and c == sm: r = self.by(self.pure("neg", "D", self.rd(a)), 8)
                elif f == "and" and c == sm - 1: r = self.by(self.pure("abs", "D", self.rd(a)), 8)
                else:
                    r = []
                    for q in (0, 4):
                        s = self.bitwise(f, a[q:q + 4], b[q:q + 4]); c = self.num(b[q:q + 4])
                        if s is None:
                            if f == "xor" and c == 1 << 31: s = self.by(self.pure("neg", "F", self.rd(a[q:q + 4])), 4)
                            elif f == "and" and c == (1 << 31) - 1: s = self.by(self.pure("abs", "F", self.rd(a[q:q + 4])), 4)
                            else: raise Unsupported(f"向量位运算 {f} {a} {b} @{self.pc - BASE:#x}")
                        r += s
            out += r
        return out

    def step(self, m, o, nxt):
        s = self.st; g, p = self.get, self.put
        if m in ("mov", "movabs"):
            bs = g(o[1]); n = o[0][3] if o[0][0] == "r" else o[0][5]
            if len(bs) < n: bs = list((sgn(self.num(bs), len(bs)) & ((1 << 8 * n) - 1)).to_bytes(n, "little"))
            p(o[0], bs[:n]); return nxt
        if m == "call": return self.call(o[0], nxt)
        if m in ("test", "cmp"):
            a, b = g(o[0]), g(o[1]); n = len(a)
            if len(b) != n: b = list((sgn(self.num(b), len(b)) & ((1 << 8 * n) - 1)).to_bytes(n, "little"))
            if m == "cmp": s.flags = ("sub", self.rd(a), self.rd(b), n)
            elif a == b: s.flags = ("test", self.rd(a), K(0, n), n)
            else:
                r = self.bitwise("and", a, b)
                s.flags = ("test", self.rd(r) if r else self.alu("and", self.rd(a), self.rd(b), n), K(0, n), n)
            return nxt
        if m[0] == "j":
            if m == "jmp":
                if o[0][0] == "i": return o[0][1] & 0xFFFFFFFFFFFFFFFF
                return self.indirect(self.rd(g(o[0])))
            c = self.cond(m); t = o[0][1] & 0xFFFFFFFFFFFFFFFF
            if c is True: return t
            if c is False: return nxt
            return self.branch(c, (t, None), (nxt, None))
        if m == "lea":
            a = self.addr(o[1]); n = o[0][3]
            if a is not None: p(o[0], list((a & ((1 << 8 * n) - 1)).to_bytes(n, "little"))); return nxt
            _, b, x, sc, d, _ = o[1]; r = K(d, n)
            if n == 8 and bool(b) != bool(x) and (not x or sc == 1):  # 低半边是常量且不进位: 高半边原样保留
                q = s.regs[b or x]; c = self.num(q[:4])
                if c is not None and 0 <= c + d < 1 << 32: p(o[0], list((c + d).to_bytes(4, "little")) + q[4:]); return nxt
            parts = [(self.rd(s.regs[q][:n]), k) for q, k in ((b, 1), (x, sc)) if q]
            acc = None
            for v, k in parts:
                if k != 1: v = self.alu("shl", v, K({2: 1, 4: 2, 8: 3}[k], 4), n) if isinstance(v, Val) else self.alu("mul", v, K(k, n), n)
                acc = v if acc is None else self.alu("add", acc, v, n)
            if r.v: acc = self.alu("add", acc, r, n)
            p(o[0], self.by(acc, n)); return nxt
        if m in ("add", "sub", "and", "or", "xor", "imul", "shl", "shr", "sar", "inc", "dec", "sal"):
            f = {"imul": "mul", "shr": "ushr", "sar": "shr", "inc": "add", "dec": "sub", "sal": "shl"}.get(m, m)
            x, y = (o[1], o[2]) if len(o) == 3 else (o[0], o[1]) if len(o) == 2 else (o[0], ("i", 1, 1))
            a, b = g(x), g(y); n = len(a)
            if x == y and f in ("xor", "sub"): r = [0] * n
            else:
                if f in ("shl", "shr", "ushr"): b = b[:1] + [0] * 3
                elif len(b) != n: b = list((sgn(self.num(b), len(b)) & ((1 << 8 * n) - 1)).to_bytes(n, "little"))
                r = self.bitwise(f, a, b) if f in ("and", "or", "xor") else None
                if f == "or" and n == 4 and r is None and (h := self.halves(a, b) or self.halves(b, a)): r = self.by(self.pure("or64", "I", h), 4)
                if f == "ushr" and n == 4 and self.pc in self.forks and self.num(b) == 31 and self.num(a) is None:
                    q = self.simplify(Cond("i", "lt", self.rd(a), K(0, 4), 4))
                    if isinstance(q, Cond):
                        for c, t in s.facts:
                            if q.same(c): q = t if q.op == c.op else not t if q.neg().op == c.op else q; break
                    if isinstance(q, Cond): return self.fork(q, lambda st, t: self.put(o[0], [int(t), 0, 0, 0]), nxt)
                    r = [int(q), 0, 0, 0]
                if r is None and f in ("shl", "ushr") and self.num(a) is None and self.num(b) is not None and self.num(b) % 8 == 0:
                    k = self.num(b) // 8 % n; r = [0] * k + a[:n - k] if f == "shl" else a[k:] + [0] * k
                if r is None: r = self.by(self.alu(f, self.rd(a), self.rd(b), n), n)
            if f == "sub" and self.num(r) is None: s.flags = ("sub", self.rd(a), self.rd(b), n)
            elif f == "shl" and n == 8 and self.num(b) == 32 and self.num(a[:4]) is None: s.flags = ("test", self.rd(a[:4]), K(0, 4), 4)  # 只有低 32 位决定零标志与符号
            else:
                try: s.flags = ("test", self.rd(r), K(0, n), n)
                except Unsupported: s.flags = None
            p(o[0], r); return nxt
        if m in ("movups", "movaps", "movdqu", "movdqa", "movapd", "movupd"): p(o[0], g(o[1])); return nxt
        if m in ("movzx", "movsx", "movsxd"):
            a = g(o[1]); n = o[0][3]; k = len(a); c = self.num(a)
            if m == "movzx": p(o[0], a + [0] * (n - k)); return nxt
            if c is not None: p(o[0], list((sgn(c, k) & ((1 << 8 * n) - 1)).to_bytes(n, "little"))); return nxt
            v = self.rd(a)
            if k < 4 and not (v.type == "B" and k == 1 or v.type == "S" and k == 2 or v.type == "Z"): v = self.pure("i2", "BS"[k - 1], v)
            if n == 8: v = self.pure("sext", "J", v)
            p(o[0], self.by(v, n)); return nxt
        if m == "push":
            v = g(o[0]); sp = self.num(s.regs["rsp"]) - 8; self.store(sp, v); s.regs["rsp"] = list(sp.to_bytes(8, "little")); return nxt
        if m == "pop":
            sp = self.num(s.regs["rsp"]); v = self.load(sp, 8); s.regs["rsp"] = list((sp + 8).to_bytes(8, "little")); p(o[0], v); return nxt
        if m == "nop": return nxt
        if m == "ret":
            sp = self.num(s.regs["rsp"]); a = self.num(self.load(sp, 8)); s.regs["rsp"] = list((sp + 8).to_bytes(8, "little"))
            if a == STOP: return self.finish()
            s.calls = s.calls[:-1]; return a
        if m in ("xorps", "xorpd", "pxor", "andps", "andpd", "pand", "orps", "por"):
            f = {"x": "xor", "a": "and", "o": "or"}[m.lstrip("p")[0]]
            p(o[0], [0] * 16 if f == "xor" and o[0] == o[1] else self.vec(f, g(o[0]), g(o[1]))); return nxt
        if m in ("movss", "movsd"):
            n = 4 if m == "movss" else 8
            if o[1][0] == "m": p(o[0], g(o[1]) + [0] * (16 - n))
            else: p(o[0], g(o[1])[:n]) if o[0][0] == "m" else s.regs[o[0][1]].__setitem__(slice(0, n), g(o[1])[:n])
            return nxt
        if m in ("movd", "movq"):
            n = 4 if m == "movd" else 8; a = g(o[1])[:n]
            if m == "movd" and (o[0][0] == "r" and o[0][3] == 8 or o[1][0] == "r" and o[1][3] == 8): n = 8; a = g(o[1])[:8]
            p(o[0], a + [0] * (16 - n) if o[0][0] == "r" and o[0][3] == 16 else a); return nxt
        if m == "punpcklqdq": p(o[0], g(o[0])[:8] + g(o[1])[:8]); return nxt
        if m[:3] == "set":
            c = self.cond("j" + m[3:])
            if isinstance(c, bool): p(o[0], [int(c)]); return nxt
            if self.pc in self.forks: return self.fork(c, lambda st, t: self.put(o[0], [int(t)]), nxt)
            self.leave_infra(); v = self.pure("bool", "Z", c.a, c.b, cond=c); p(o[0], [(v, 0)]); return nxt
        if m[:4] == "cmov":
            c = self.cond("j" + m[4:]); a, b = g(o[0]), g(o[1]); n = len(a)
            if isinstance(c, bool): p(o[0], b if c else a); return nxt
            if self.pc in self.forks: return self.fork(c, lambda st, t: self.put(o[0], b if t else a), nxt)
            self.leave_infra(); p(o[0], self.by(self.pure("select", None, c.a, c.b, self.rd(b), self.rd(a), cond=c, w=n), n)); return nxt
        if m[2:] in ("dss", "dsd", "bss", "bsd", "lss", "lsd", "vss", "vsd") or m in ("maxsd", "maxss", "minsd", "minss"):
            w = 4 if m[-2:] == "ss" else 8; a, b = self.rd(g(o[0])[:w]), self.rd(g(o[1])[:w]); f = m[:3]; T = "F" if w == 4 else "D"
            if f in ("max", "min"):
                if isinstance(a, K) and isinstance(b, K): r = a if (fl(a) > fl(b)) == (f == "max") else b
                else: c = Cond("f", frozenset(("gt",) if f == "max" else ("lt",)), a, b, w); r = self.pure("select", T, a, b, a, b, cond=c)
            elif isinstance(a, K) and isinstance(b, K) and not (f == "div" and fl(b) == 0):
                x, y = fl(a), fl(b); r = kf({"add": x + y, "sub": x - y, "mul": x * y}.get(f, 0) if f != "div" else x / y, w)
            else: r = self.pure("bin", T, a, b, f=f)
            s.regs[o[0][1]][:w] = self.by(r, w); return nxt
        if m in ("ucomiss", "ucomisd", "comiss", "comisd"):
            w = 4 if m[-2:] == "ss" else 8; s.flags = ("f", self.rd(g(o[0])[:w]), self.rd(g(o[1])[:w]), w); return nxt
        if m in ("cmpneqss", "cmpneqsd", "cmpeqss", "cmpeqsd"):
            w = 4 if m[-2:] == "ss" else 8; a, b = self.rd(g(o[0])[:w]), self.rd(g(o[1])[:w]); ne = "ne" in m
            if isinstance(a, K) and isinstance(b, K): r = [255 if (fl(a) != fl(b)) == ne else 0] * w
            else:
                c = Cond("f", frozenset(("lt", "gt", "un")) if ne else frozenset(("eq",)), a, b, w)
                if self.pc in self.forks: return self.fork(c, lambda st, t: st.regs[o[0][1]].__setitem__(slice(0, w), [255 * t] * w), nxt)
                r = (self.by(self.pure("select", "I", a, b, K(-1, 4), K(0, 4), cond=c, mask=True), 4) * 2)[:w]
            s.regs[o[0][1]][:w] = r; return nxt
        if m in ("cvtss2sd", "cvtsd2ss"):
            w = 4 if m == "cvtss2sd" else 8; a = self.rd(g(o[1])[:w]); n = 12 - w
            r = kf(fl(a), n) if isinstance(a, K) else self.pure("cvt", "D" if n == 8 else "F", a)
            s.regs[o[0][1]][:n] = self.by(r, n); return nxt
        if m in ("cvtsi2sd", "cvtsi2ss"):
            a = self.rd(g(o[1])); n = 8 if m[-1] == "d" else 4
            r = kf(float(sgn(a.v, a.w)), n) if isinstance(a, K) else self.pure("cvt", "D" if n == 8 else "F", a, frm="J" if len(g(o[1])) == 8 else "I")
            s.regs[o[0][1]][:n] = self.by(r, n); return nxt
        if m in ("cvttsd2si", "cvttss2si"):
            w = 8 if "sd2" in m else 4; a = self.rd(g(o[1])[:w]); n = o[0][3]
            if isinstance(a, K): raise Unsupported("常量浮点转整数")
            p(o[0], self.by(self.pure("cvt", "J" if n == 8 else "I", a), n)); return nxt
        if m in ("neg", "not"):
            a = self.rd(g(o[0])); n = len(g(o[0]))
            if isinstance(a, K): r = K(-a.v if m == "neg" else ~a.v, n)
            else: r = self.pure("neg", "J" if n == 8 else "I", a) if m == "neg" else self.alu("xor", a, K(-1, n), n)
            if m == "neg": s.flags = ("test", r, K(0, n), n)
            p(o[0], self.by(r, n)); return nxt
        if m == "lock cmpxchg":
            v = self.num(g(o[1])); a = self.addr(o[0])
            if v is None or not DATA <= a < DATA_END: raise Unsupported("cmpxchg 目标异常")
            if a in self.globals: s.flags = ("sub", K(0, 8), K(1, 8), 8); s.regs["rax"] = self.load(a, 8); return nxt
            self.globals[a] = v; raise Restart()
        raise Unsupported(f"未建模指令 {m} @{self.pc - BASE:#x}")

    def fork(self, c, fix, nxt):
        self.leave_infra(); base = self.st; keys = []
        for t in (True, False):
            self.st = base.copy(); fix(self.st, t)
            f = base.flags
            if c.k == "f" and f and f[0] == "f" and len(f) >= 4 and f[1] is c.a:
                al = f[4] if len(f) > 4 else ALL4; self.st.flags = (*f[:4], al & c.op if t else al - c.op)
            if c.k == "i": self.st.facts = (*self.st.facts, (c, t))
            keys.append(self.goto(nxt, self.st, ("fork", t), "FT"[t]))
        self.node.term = ("br", c, *keys); return None

    def indirect(self, x):
        if isinstance(x, K): self.joins.add(x.v); return x.v
        self.demand(x); self.leave_infra()
        c, t = K(0, 8), x
        if t.op == "bin" and t.attr["f"] == "add": t, c = t.args if isinstance(t.args[1], K) else t.args[::-1]
        if t.op == "sext": t = t.args[0]
        if t.op != "table": raise Unsupported(f"间接跳转目标 {x} {x.args} @{self.pc - BASE:#x}")
        cases, base = [], self.st
        tg = [(sgn(e, t.attr["n"]) + c.v) & 0xFFFFFFFFFFFFFFFF for e in t.attr["entries"]]
        keys = {a: self.goto(a, base.copy(), None, ("sw", a)) for a in dict.fromkeys(tg)}
        self.node.term = ("switch", t.args[0], [(i, keys[a]) for i, a in enumerate(tg)]); return None

    def finish(self):
        s = self.st; self.leave_infra()
        if s.pending: self.node.term = ("throw", s.exc); return None
        r = self.result
        if r == "V": self.node.term = ("return", None)
        elif r in "FD": self.node.term = ("return", self.rd(s.regs["xmm0"][:SZ[r]]))
        else: self.node.term = ("return", self.rd(s.regs["rax"][:8 if cat(r) in WIDE else SZ[r]]))
        return None

    # ---- 调用 ----
    def call(self, o, nxt):
        t = self.num(self.get(o)); s = self.st
        if t is None: raise Unsupported(f"符号调用目标 @{self.pc - BASE:#x}")
        if GATE <= t < GATE + 16 * len(self.names): return self.jni(self.names[(t - GATE) // 16], nxt)
        if not BASE <= t < BASE + 0x2C7000: raise Unsupported(f"调用外部函数 {t:#x} @{self.pc - BASE:#x}")
        if t == self.MEMCMP:
            a, b = self.rd(s.regs["rcx"]), self.rd(s.regs["rdx"])
            if all(isinstance(x, Val) and x.op == "chars" for x in (a, b)):  # 内联的 String.equals
                e = self.pure("streq", "Z", a.args[0], b.args[0]); c = Cond("i", "ne", e, K(0, 1), 1)
                self.ret(self.pure("select", "I", e, K(0, 1), K(0, 4), K(1, 4), cond=c), "I"); return nxt
        if t == self.FMOD: self.ret(self.pure("bin", "D", self.rd(s.regs["xmm0"][:8]), self.rd(s.regs["xmm1"][:8]), f="rem"), "D"); return nxt
        if self.infra is None: self.scan(t)
        sp = self.num(s.regs["rsp"]) - 8; self.store(sp, list(nxt.to_bytes(8, "little"))); s.regs["rsp"] = list(sp.to_bytes(8, "little"))
        s.calls = (*s.calls, nxt); return t

    def carg(self, i, n=8):
        s = self.st
        return (s.regs[ARG[i]] if i < 4 else self.load(self.num(s.regs["rsp"]) + 8 * i, 8))[:n]

    def ret(self, v, t):
        s = self.st
        for r in ("rax", "rcx", "rdx", "r8", "r9", "r10", "r11"): s.regs[r] = [None] * 8
        for i in range(6): s.regs[f"xmm{i}"] = [None] * 16
        if t == "V": return
        n = 8 if cat(t) in WIDE else SZ[t]
        if t in "FD": s.regs["xmm0"][:n] = self.by(v, n)
        else: s.regs["rax"][:n] = self.by(v, n)

    def cinfo(self, i):
        v = self.num(self.carg(i))
        if v is None:
            x = self.rd(self.carg(i))
            if isinstance(x, Val) and x.op == "zext": x = x.args[0]
            self.demand(x)
        if v not in self.hinfo: raise Unsupported(f"未知 JNI 句柄 {v} @{self.pc - BASE:#x}")
        return self.hinfo[v]

    def cstr(self, a):
        out = []
        while True:
            c = self.num(self.load(a + len(out), 1))
            if c is None: raise Unsupported("符号字符串")
            if not c: return bytes(out).decode("utf8")
            out.append(c)

    def effect(self, op, typ, args, nxt, throws=True, **attr):
        """带副作用的 JVM 操作;可能抛出时分成正常/异常两个后继"""
        if self.infra is not None and all(isinstance(a, K) for a in args):
            r = self.const_op(op, typ, args, attr); self.ret(r, typ); return nxt
        self.leave_infra()
        v = self.val(op, typ, *args, **attr); self.node.ops.append(v)
        if not throws: self.ret(v, typ); return nxt
        x = self.val("caught", "Ljava/lang/Throwable;", sub="exc")
        bad = self.st.copy(); self.ret(v, typ)
        good = self.st; a = self.goto(nxt, good, None, "N")
        self.st = bad; self.ret(K(0, 8), typ if typ != "V" else "V"); bad.pending, bad.exc = True, x
        b = self.goto(nxt, bad, None, "X")
        self.node.term = ("op", v, a, b, x); return None

    def const_op(self, op, typ, args, attr):
        """延迟初始化路径(invokedynamic 引导)里的操作: 参数全为常量,结果记成符号常量"""
        def deep(k):
            info = self.hinfo.get(k.v)
            return ("array", info[2], tuple(deep(self.arrays[info[1]][i]) for i in sorted(self.arrays[info[1]]))) if info and info[0] == "newarray" else info or k.v
        if op == "newarray":
            n = len(self.arrays); self.arrays.append({i: K(0, 8) for i in range(args[0].v)}); return K(self.handle("newarray", n, attr["elem"]), 8)
        if op == "astore": self.arrays[self.hinfo[args[0].v][1]][args[1].v] = args[2]; return None
        if op == "aload": return self.arrays[self.hinfo[args[0].v][1]][args[1].v]
        d = ("dyn", op, attr.get("owner"), attr.get("name"), attr.get("desc"), tuple(deep(a) for a in args))
        if typ == "V": return None
        return K(self.handle(*d), 8 if cat(typ) in WIDE else SZ[typ])

    def targ(self, i, t, var=True):
        c = cat(t)
        if c == "F":
            v = self.rd(self.carg(i))
            if isinstance(v, K): return kf(fl(v), 4)
            if v.op == "cvt" and v.type == "D" and v.args[0].type != "J": return v.args[0]
            return self.pure("cvt", "F", v)
        return self.rd(self.carg(i, 8 if c in WIDE else 4))

    def jni(self, name, nxt):
        s = self.st
        if s.pending and name not in ("ExceptionCheck", "ExceptionOccurred", "ExceptionClear") and name not in NOPS and not (name in ("FindClass",)):
            pass
        if name == "ExceptionCheck": self.ret(K(int(s.pending), 1), "Z"); return nxt
        if name == "ExceptionOccurred":
            self.ret(s.exc if s.pending else K(0, 8), "A"); return nxt
        if name == "ExceptionClear": s.pending, s.exc = False, None; self.ret(None, "V"); return nxt
        if name in NOPS: self.ret(K(0, 4), "I"); return nxt
        if name in ("NewGlobalRef", "NewLocalRef", "PopLocalFrame"): v = self.carg(1); self.ret(None, "V"); s.regs["rax"] = list(v); return nxt
        if name == "FindClass": self.ret(K(self.handle("class", self.cstr(self.num(self.carg(1)))), 8), "A"); return nxt
        if name in ("GetFieldID", "GetStaticFieldID", "GetMethodID", "GetStaticMethodID"):
            c = self.cinfo(1); self.ret(K(self.handle("s" if "Static" in name else "v", c[1], self.cstr(self.num(self.carg(2))), self.cstr(self.num(self.carg(3)))), 8), "A"); return nxt
        if name == "NewStringUTF": self.ret(K(self.handle("string", self.cstr(self.num(self.carg(1)))), 8), "A"); return nxt
        if name == "NewString":
            n = self.num(self.carg(2, 4)); a = self.num(self.carg(1))
            if n is None or a is None: raise Unsupported(f"变长 NewString @{self.pc - BASE:#x}")
            b = self.num(self.load(a, n * 2)) if n else 0
            if b is None: raise Unsupported(f"NewString 内容非常量 @{self.pc - BASE:#x}")
            self.ret(K(self.handle("string", b.to_bytes(n * 2, "little").decode("utf-16-le", "surrogatepass")), 8), "A"); return nxt
        if name == "ThrowNew":
            self.leave_infra()
            c = self.cinfo(1)[1]; v = self.val("newexc", "L" + c + ";", cls=c, msg=self.cstr(self.num(self.carg(2)))); self.node.ops.append(v)
            s.pending, s.exc = True, v; self.ret(K(0, 4), "I"); return nxt
        if name == "Throw": self.leave_infra(); s.exc = self.rd(self.carg(1)); s.pending = True; self.ret(K(0, 4), "I"); return nxt
        if name == "IsInstanceOf":
            c = self.cinfo(2)[1]; v = self.rd(self.carg(1))
            if isinstance(v, K):
                if self.hinfo.get(v.v, ("",))[0] != "string" or c not in ("java/lang/String", "java/lang/Object"): raise Unsupported("常量 IsInstanceOf")
                self.ret(K(1, 1), "Z"); return nxt
            if v.type == c and c[0] == "[": self.ret(K(1, 1), "Z"); return nxt  # 静态类型就是该数组类型;JNI 对 null 也返回真
            self.leave_infra(); self.ret(self.pure("instanceof", "Z", v, cls=c), "Z"); return nxt
        if name == "IsSameObject":
            a, b = self.rd(self.carg(1)), self.rd(self.carg(2))
            if isinstance(a, K) and isinstance(b, K): self.ret(K(int(a == b), 1), "Z"); return nxt
            if isinstance(a, K): a, b = b, a
            c = Cond("i", "eq", a, b, 8); self.ret(self.pure("bool", "Z", a, b, cond=c), "Z"); return nxt
        if name == "AllocObject":
            c = self.cinfo(1)[1]; self.leave_infra(); v = self.val("alloc", "L" + c + ";", cls=c); self.node.ops.append(v); self.ret(v, "A"); return nxt
        m = re.fullmatch(r"(Get|Set)(Static)?(\w+)Field", name)
        if m:
            fid = self.cinfo(2); _, owner, fn, t = fid; st = bool(m[2])
            if st and m[1] == "Get" and (owner, fn) in self.flags0: self.ret(K(0, SZ[t]), t); return nxt
            if st and m[1] == "Get" and (owner, fn) in self.strings:  # 解密后的字符串常量
                v = self.strings[owner, fn]; self.ret(K(self.handle(*(("string", v) if isinstance(v, str) else ("strtab", owner, fn))), 8), "A"); return nxt
            obj = [] if st else [self.rd(self.carg(1))]
            at = dict(owner=owner, name=fn, desc=t, static=st)
            if m[1] == "Get": return self.effect("getfield", t, obj, nxt, throws=False, **at)
            v = self.rd(s.regs["xmm3"][:SZ[t]]) if t in "FD" else self.rd(self.carg(3, 8 if cat(t) in WIDE else 4 if t == "I" else SZ[t]))
            if st: self.static_writes = getattr(self, "static_writes", set()) | {(owner, fn, t)}
            return self.effect("putfield", "V", obj + [v], nxt, throws=False, **at)
        m = re.fullmatch(r"Call(Static|Nonvirtual)?(\w+?)Method([VA])?", name)
        if m:
            nv = m[1] == "Nonvirtual"; mid = self.cinfo(3 if nv else 2); _, owner, mn, d = mid; ts, rt = descriptor(d); st = m[1] == "Static"
            if owner == "java/lang/invoke/MethodHandles" and mn == "lookup": self.ret(K(self.handle("lookup"), 8), "A"); return nxt
            if mn == "findClass" and self.num(self.carg(1)) == self.handles.get(("lookup",)):
                a = self.num(self.carg(3)) if not m[3] else self.num(self.load(self.num(self.carg(3)), 8))
                self.ret(K(self.handle("class", self.hinfo[a][1].replace(".", "/")), 8), "A"); return nxt
            if m[3]: raise Unsupported(f"{name} {mid}")
            k = 4 if nv else 3; args = [self.targ(k + i, t) for i, t in enumerate(ts)]
            if not st: args.insert(0, self.rd(self.carg(1)))
            kind = "static" if st else "special" if nv else "virtual"
            return self.effect("invoke", rt, args, nxt, owner=owner, name=mn, desc=d, kind=kind)
        if name in ("GetArrayLength", "GetObjectArrayElement") and (h := self.hinfo.get(self.num(self.carg(1)))) and h[0] == "strtab":
            tab, i = self.strings[h[1:]], self.num(self.carg(2, 4))
            if name == "GetArrayLength": self.ret(K(len(tab), 4), "I"); return nxt
            if i is None: self.demand(self.rd(self.carg(2, 4)))
            if i is None: raise Unsupported("字符串表的下标不是常量")
            self.ret(K(self.handle("string", tab[i]), 8), "A"); return nxt
        if name == "GetArrayLength": return self.effect("arraylen", "I", [self.rd(self.carg(1))], nxt, throws=False)
        if name == "GetObjectArrayElement": return self.effect("aload", "A?", [self.rd(self.carg(1)), self.rd(self.carg(2, 4))], nxt, elem="A")
        if name == "SetObjectArrayElement": return self.effect("astore", "V", [self.rd(self.carg(1)), self.rd(self.carg(2, 4)), self.rd(self.carg(3))], nxt, elem="A")
        m = re.fullmatch(r"(Get|Set)(\w+)ArrayRegion", name)
        if m:
            t = TN[m[2]]; arr, i = self.rd(self.carg(1)), self.rd(self.carg(2, 4)); buf = self.num(self.carg(4))
            if self.num(self.carg(3, 4)) != 1: raise Unsupported("多元素数组区段")
            if m[1] == "Set": return self.effect("astore", "V", [arr, i, self.rd(self.load(buf, SZ[t]))], nxt, elem=t)
            self.leave_infra(); v = self.val("aload", t, arr, i, elem=t); self.node.ops.append(v); x = self.val("caught", "Ljava/lang/Throwable;", sub="exc")
            bad = self.st.copy(); self.ret(None, "V"); self.store(buf, self.by(v, SZ[t])); a = self.goto(nxt, self.st, None, "N")
            self.st = bad; self.ret(None, "V"); bad.pending, bad.exc = True, x; b = self.goto(nxt, bad, None, "X")
            self.node.term = ("op", v, a, b, x); return None
        m = re.fullmatch(r"New(\w+)Array", name)
        if m:
            if m[1] == "Object":
                c = self.cinfo(2)[1]
                if self.num(self.carg(3)) != 0: raise Unsupported("对象数组初值非空")
                e = c if c[0] == "[" else "L" + c + ";"
            else: e = TN[m[1]]
            return self.effect("newarray", "[" + e, [self.rd(self.carg(1, 4))], nxt, elem=e)
        if name == "GetStringChars": self.leave_infra(); self.ret(self.pure("chars", "J", self.rd(self.carg(1))), "J"); return nxt
        if name == "GetStringLength" and (h := self.hinfo.get(self.num(self.carg(1)))): self.ret(K(len(h[1].encode("utf-16-le", "surrogatepass")) // 2, 4), "I"); return nxt
        if name == "GetStringLength": return self.effect("invoke", "I", [self.rd(self.carg(1))], nxt, throws=False, owner="java/lang/String", name="length", desc="()I", kind="virtual")
        raise Unsupported(f"未建模 JNI {name} @{self.pc - BASE:#x}")
