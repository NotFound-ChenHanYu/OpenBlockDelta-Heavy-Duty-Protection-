"""图上的等价折叠: 常量跳转穿透、浮点比较合并、String.equals 内联还原。只处理结构上能逐条核对的形态。"""
import collections
from machine import *

SWAP = {"lt": "gt", "gt": "lt", "eq": "eq", "un": "un"}
def flip(c): return Cond("f", frozenset(SWAP[o] for o in c.op), c.b, c.a, c.w)


class Polish:
    def __init__(self, b, pure): self.b, self.pure, self.uid = b, pure, 0

    def run(self):
        b = self.b
        for _ in range(200):
            self.scan(); ch = self.masks() or self.nonnull() or self.expand() or self.thread() or self.floats() or self.equals()
            if not ch: break
            b.prune(); b.live_phis(); b.chain()
        while True:
            self.scan(); n = self.contract(); b.prune(); b.live_phis(); b.chain()
            if not n: break
        self.scan(); self.latch(); b.live_phis()

    # ---- 基础 ----
    def eff(self, x): return [v for v in x.ops if v.op not in self.pure]
    def phis(self, k): return [p for p in self.live if p.op == "phi" and p.key[1] == k]
    def arg(self, p, e): return self.b.R(self.b.phi_args(p)[e[0], e[1]])

    def scan(self):
        """每个仍被需要的值在哪些位置使用"""
        b = self.b; self.live, self.ctx = {}, collections.defaultdict(set); work = []; self.npred = b.preds()
        R = b.R
        def use(v, c):
            v = R(v)
            if isinstance(v, Val):
                self.ctx[v].add(c)
                if (v, c) not in done: done.add((v, c)); work.append((v, c))
        done = set()
        for k, x in b.blocks.items():
            for v in x.ops:
                if v.op not in self.pure:
                    for a in v.args: use(a, ("op", k))
            t = x.term
            if t[0] == "br": use(t[1].a, ("term", k)); use(t[1].b, ("term", k))
            elif t[0] in ("return", "throw", "switch"): use(t[1], ("term", k) if t[0] == "switch" else ("op", k))
        while work:
            v, c = work.pop(); self.live[v] = None
            if v.op == "phi":
                for s, a in b.phi_args(v).items(): use(a, ("arg", s))
            elif v.op in self.pure:
                for a in b.operands(v): use(a, c if c[0] in ("op", "term") else ("argx", c[1]))
        self.index = collections.defaultdict(list)
        for p in self.live:
            if p.op == "phi": self.index[p.key[1]].append(p)

    def same_edge(self, e, f):
        return e[2] == f[2] and all(self.arg(p, e) == self.arg(p, f) for p in self.index[e[2]])

    def edges_into(self, k):
        out = []
        for q, x in self.b.blocks.items():
            t = x.term
            for i, e in enumerate(self.b.outs(t)):
                if e[2] == k: out.append((q, x, e))
        return out

    def replace_edge(self, x, e, new):
        t = x.term; sub = lambda y: new if y == e else y
        x.term = ("goto", sub(t[1])) if t[0] == "goto" else ("br", t[1], sub(t[2]), sub(t[3])) if t[0] == "br" else ("switch", t[1], [(i, sub(y)) for i, y in t[2]], sub(t[3]) if t[3] else None)

    def known(self, c):
        """与 0/1 等常量比较的布尔值化成原条件; 返回 Cond 或 bool"""
        b = self.b; a, z = b.R(c.a), b.R(c.b)
        if isinstance(a, K) and isinstance(z, K):
            m, n = a.v & ((1 << 8 * c.w) - 1), z.v & ((1 << 8 * c.w) - 1)
            if c.op[0] != "u" and c.op not in ("eq", "ne"): m, n = sgn(m, c.w), sgn(n, c.w)
            return {"eq": m == n, "ne": m != n, "lt": m < n, "ge": m >= n, "le": m <= n, "gt": m > n}[c.op[1:] if c.op[0] == "u" else c.op]
        if isinstance(a, Val) and isinstance(z, K):
            x = {"bool": (K(1, 4), K(0, 4))}.get(a.op) or (a.args[-2:] if a.op == "select" else None)
            if x and all(isinstance(q, K) for q in x):
                y, n = (self.known(Cond("i", c.op, q, z, c.w)) for q in x); q = b.cond_of(a.attr["cond"])
                return y if y == n else q if y else q.neg()
        return Cond(c.k, c.op, a, z, c.w)

    # ---- 变换 ----
    def masks(self):
        """布尔值上多余的 &255 / &1"""
        b, n = self.b, 0
        def boolean(v, seen):
            v = b.R(v)
            if isinstance(v, K): return v.v in (0, 1)
            if v in seen: return True
            seen.add(v)
            return v.type == "Z" or v.op == "bool" or v.op == "phi" and all(boolean(a, seen) for a in b.phi_args(v).values()) or v.op == "select" and all(boolean(a, seen) for a in v.args[-2:])
        for v in self.live:
            if v.op == "bin" and v.attr["f"] == "and" and isinstance(v.args[1], K) and v.args[1].v in (1, 0xFF) and v not in b.rep and boolean(v.args[0], set()): b.rep[v] = b.R(v.args[0]); n += 1
        return n

    def nonnull(self):
        """新建对象与字符串拼接的结果不会为空"""
        b = self.b
        for x in b.blocks.values():
            t = x.term
            if t[0] == "br" and t[1].k == "i" and t[1].op in ("eq", "ne") and t[1].w == 8 and b.R(t[1].b) == K(0, 8):
                a = b.R(t[1].a)
                if isinstance(a, Val) and (a.op == "alloc" or a.op == "indy"): x.term = ("goto", t[2] if t[1].op == "ne" else t[3]); return 1
        return 0

    def expand(self):
        """goto 边上的 cond?1:0 参数改写成分支,便于后续折叠"""
        b = self.b
        for k, x in b.blocks.items():
            if x.term[0] != "goto": continue
            e = x.term[1]; ps = [p for p in self.index[e[2]] if isinstance(self.arg(p, e), Val) and self.arg(p, e).op in ("bool", "select")]
            if len(ps) != 1: continue
            v = self.arg(ps[0], e); y, n = (K(1, 4), K(0, 4)) if v.op == "bool" else v.args[-2:]
            if not (isinstance(b.R(y), K) and isinstance(b.R(n), K)) or self.ctx[v] != {("arg", (e[0], e[1]))}: continue
            self.split(k, x, b.cond_of(v.attr["cond"]), e, e, {ps[0]: y}, {ps[0]: n}); return 1
        return 0

    def split(self, k, x, c, et, ef, yt={}, yf={}):
        """把 goto 改成按 c 分支到 et/ef 的终点"""
        b = self.b; new = []
        for e, over in ((et, yt), (ef, yf)):
            self.uid += 1; f = (k, ("t", self.uid), e[2]); new.append(f)
            for p in self.index[e[2]]: b.args_cache[p][f[0], f[1]] = over.get(p, b.phi_args(p)[e[0], e[1]])
        x.term = ("br", c, *new)

    def thread(self):
        """无副作用的中转块: 前驱能确定去向时直接跳过去"""
        b = self.b
        for n, x in b.blocks.items():
            if n == b.start or self.eff(x) or x.term[0] not in ("goto", "br"): continue
            outs = b.outs(x.term); keys = {(e[0], e[1]) for e in outs}; ph = self.index[n]
            inner = [v for v in x.ops if v in self.live]
            if any(not (c == ("term", n) or c[0] == "arg" and c[1] in keys) for p in ph for c in self.ctx[p]): continue
            if any(c != ("term", n) for v in inner for c in self.ctx[v]): continue
            if any(e[2] == n for e in outs): continue
            for q, y, e in self.edges_into(n):
                env = {p: self.arg(p, e) for p in ph}; sub = lambda v: env.get(b.R(v), b.R(v))
                if x.term[0] == "goto": go = x.term[1]
                else:
                    c = x.term[1]; c = self.known(Cond(c.k, c.op, sub(c.a), sub(c.b), c.w))
                    if isinstance(c, bool): go = x.term[2 if c else 3]
                    elif y.term[0] == "goto" and isinstance(b.R(x.term[1].a), Val) and b.R(x.term[1].a) in env and c != b.cond_of(x.term[1]) and not any(isinstance(z, Val) and z.op == "phi" and z.key[1] == n for z in (c.a, c.b)):
                        yt, yf = ({p: sub(b.phi_args(p)[g[0], g[1]]) for p in self.index[g[2]]} for g in x.term[2:4])
                        self.split(q, y, c, x.term[2], x.term[3], yt, yf); return 1
                    else: continue
                new = (e[0], e[1], go[2])
                for p in self.index[go[2]]: b.args_cache[p][e[0], e[1]] = sub(b.phi_args(p)[go[0], go[1]])
                self.replace_edge(y, e, new); return 1
        return 0

    def floats(self):
        """同一对操作数上的连续浮点比较合成一个"""
        b = self.b
        for k, x in b.blocks.items():
            t = x.term
            if t[0] != "br" or t[1].k != "f": continue
            if isinstance(b.R(t[1].a), K) and not isinstance(b.R(t[1].b), K): x.term = ("br", flip(t[1]), t[2], t[3]); return 1
            if self.same_edge(t[2], t[3]): x.term = ("goto", t[2]); return 1
            for i in (2, 3):
                n = t[i][2]; y = b.blocks[n]
                if n == k or self.npred[n] != 1 or y.term[0] != "br" or self.eff(y) or y.term[1].k != "f": continue
                c, d = b.cond_of(t[1]), b.cond_of(y.term[1])
                if not d.same(c): d = flip(d)
                if not d.same(c): continue
                dest = {o: t[2] if o in c.op else t[3] for o in ALL4}
                for o in ALL4:
                    if dest[o] is t[i]: dest[o] = y.term[2] if o in d.op else y.term[3]
                g = dest["gt"]; s = {o for o in ALL4 if dest[o] is g or self.same_edge(dest[o], g)}; rest = [dest[o] for o in ALL4 if o not in s]
                if any(not self.same_edge(rest[0], r) for r in rest): continue
                x.ops += y.ops; x.term = ("br", Cond("f", frozenset(s), c.a, c.b, c.w), g, rest[0]) if rest else ("goto", g); return 1
        return 0

    def equals(self):
        b = self.b; pred = {}
        for k, x in b.blocks.items():
            for e in b.outs(x.term): pred.setdefault(e[2], []).append((k, x, e))
        def up(k):
            """唯一前驱: (块键, 块, 走到这里的条件, 另一条边)"""
            q = pred.get(k, [])
            if len(q) != 1 or self.npred[k] != 1 or q[0][1].term[0] != "br": return None
            kk, x, e = q[0]; t = x.term; c = b.cond_of(t[1])
            return (kk, x, c, t[3]) if e == t[2] else (kk, x, c.neg(), t[2])
        for k, x in b.blocks.items():
            t = x.term
            if t[0] != "br" or t[1].k != "i": continue
            v, z = b.R(t[1].a), b.R(t[1].b)
            if any(w.op != "nullcheck" or not isinstance(v, Val) or v.op != "streq" or b.R(w.args[0]) not in [b.R(a) for a in v.args] for w in self.eff(x)): continue
            if not (isinstance(v, Val) and v.op == "streq" and z == K(0, 1) or isinstance(v, Val) and v.op == "streq" and isinstance(z, K) and z.v == 0) or t[1].op not in ("eq", "ne"): continue
            yes, no = (t[2], t[3]) if t[1].op == "ne" else (t[3], t[2]); s, o = (b.R(a) for a in v.args)
            ln = up(k)
            if not ln or ln[2].op != "eq" or not self.same_edge(ln[3], no): continue
            le = self.eff(ln[1]); la, lb = b.R(ln[2].a), b.R(ln[2].b); extra = [w for w in le if w.op == "nullcheck" and b.R(w.args[0]) in (s, o)]; le = [w for w in le if w not in extra]
            var = {x for x in (s, o) if isinstance(x, Val)}; const = [x for x in (s, o) if isinstance(x, K)]
            if not const or self.eff(ln[1]) and ln[1].ops:  # 长度在本块内求出
                if len(le) != len(var) or {x for x in (la, lb) if isinstance(x, Val)} != set(le) or any(w.op != "invoke" or w.attr["name"] != "length" or w.attr["owner"] != "java/lang/String" for w in le) or {b.R(w.args[0]) for w in le} != var: continue
            else: continue
            io = up(ln[0]); arg = None
            if not io: continue
            if not self.eff(io[1]) and io[2].op == "ne" and isinstance(b.R(io[2].a), Val) and b.R(io[2].a).op == "instanceof":
                if b.R(io[2].a).attr["cls"] != "java/lang/String" or not self.same_edge(io[3], no): continue
                arg = b.R(b.R(io[2].a).args[0]); eq = up(io[0])
                if not eq or arg not in (s, o): continue
            elif const: arg, eq = const[0], io
            else: continue
            this = s if arg is o or arg == o else o
            if eq[2].op != "ne" or {b.R(eq[2].a), b.R(eq[2].b)} != {s, o} or not self.same_edge(eq[3], yes): continue
            if isinstance(arg, K): nl = eq
            else:
                nl = up(eq[0])
                if self.eff(eq[1]) or not nl or nl[2].op != "ne" or b.R(nl[2].a) is not arg or b.R(nl[2].b) != K(0, 8) or not self.same_edge(nl[3], no): continue
            head = nl[1]; ops = self.eff(head); ck = ops[-1] if ops and ops[-1].op == "nullcheck" and b.R(ops[-1].args[0]) is this else None
            h = b.hand.get(ck) if ck else b.hand.get(le[0])
            if any(not b.same_hand(b.hand.get(w), h) for w in le): continue
            w = Val(("equals", nl[0], v.key)); w.op, w.type, w.args, w.pos = "invoke", "Z", (this, arg), nl[0]
            w.attr = {"kind": "virtual", "owner": "java/lang/String", "name": "equals", "desc": "(Ljava/lang/Object;)Z"}
            if h: b.hand[w] = h
            if ck: head.ops.remove(ck); b.hand.pop(ck, None)
            head.ops.append(w); head.term = ("br", Cond("i", "ne", w, K(0, 1), 1), yes, no); b.notes["equals"] += 1; return 1
        return 0

    def latch(self):
        """多条边带着相同的赋值进入同一块时共用一个中转块"""
        b = self.b
        for k in list(b.blocks):
            es = [z for z in self.edges_into(k) if z[1].term[0] != "switch"]; groups = []
            for z in es:
                g = next((g for g in groups if self.same_edge(g[0][2], z[2])), None)
                g.append(z) if g else groups.append([z])
            if not self.index[k]: continue
            for g in groups:
                if len(g) < 2 or all(self.arg(p, g[0][2]) is p for p in self.index[k]) or len(groups) == 1: continue
                self.uid += 1; n = ("latch", self.uid, False); y = type(b.blocks[k])(n); y.term = ("goto", (n, 0, k)); b.blocks[n] = y
                for p in self.index[k]: b.args_cache[p][n, 0] = self.arg(p, g[0][2])
                for q, x, e in g: self.replace_edge(x, e, (e[0], e[1], n))

    def contract(self):
        """两条边到同一处、只差一个参数的分支还原成布尔值或三元表达式"""
        b, done = self.b, 0
        for k, x in b.blocks.items():
            t = x.term
            if t[0] != "br" or t[2][2] != t[3][2]: continue
            df = [p for p in self.index[t[2][2]] if self.arg(p, t[2]) != self.arg(p, t[3])]
            if len(df) > 1: continue
            if not df: x.term = ("goto", t[2]); done += 1; continue
            y, n = self.arg(df[0], t[2]), self.arg(df[0], t[3])
            if not (isinstance(y, K) and isinstance(n, K) and {y.v, n.v} == {0, 1} and df[0].attr["w"] <= 4):
                if any(isinstance(z, Val) and (z.op in self.pure and z.op not in ("phi", "param", "caught", "select")) for z in (y, n)): continue
                if any(p is z for p in self.index[t[2][2]] for z in (y, n)) or sum(isinstance(z, Val) and z.op == "select" for z in (y, n)) > 1: continue
                c = b.cond_of(t[1])
                if c.k == "i" and c.op == "ne" or c.k == "f" and "un" in c.op: c, y, n = c.neg(), n, y
                v = Val(("ternary", k, self.uid)); self.uid += 1; v.op, v.type, v.args, v.attr = "select", None, (c.a, c.b, y, n), {"cond": c, "w": df[0].attr["w"]}
                e = t[2]; b.args_cache[df[0]][e[0], e[1]] = v; x.ops.append(v); x.term = ("goto", e); done += 1; continue
            c = b.cond_of(t[1]) if y.v else b.cond_of(t[1]).neg()
            if c.k == "i" and c.op == "ne" and isinstance(c.a, Val) and c.a.type == "Z" and isinstance(c.b, K) and c.b.v == 0: v = c.a
            else: v = Val(("contract", k, c.k, str(c.op), self.uid)); self.uid += 1; v.op, v.type, v.args, v.attr = "bool", "Z", (c.a, c.b), {"cond": c}; x.ops.append(v)
            e = t[2]; b.args_cache[df[0]][e[0], e[1]] = v; x.term = ("goto", e); done += 1
        return done
