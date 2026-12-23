"""SSA 图 -> JVM 指令(JSON)。类型转换用 CAST 伪指令表达,由 Java 侧按类层次决定是否真正发出。"""
import collections, re
from machine import *
from run import Runner, SZ
from polish import Polish
from jnicfucker.native import descriptor

PURE = {"bin", "bool", "select", "zext", "sext", "cvt", "neg", "abs", "i2", "instanceof", "streq", "chars", "junk", "or64", "table", "phi", "param", "caught"}
P = lambda t: {"I": "I", "J": "L", "F": "F", "D": "D", "A": "A"}[cat(t)]


JDK = {"java/lang/Throwable": "java/lang/Object", "java/lang/Exception": "java/lang/Throwable", "java/lang/Error": "java/lang/Throwable",
       "java/lang/RuntimeException": "java/lang/Exception", "java/io/IOException": "java/lang/Exception", "java/lang/NullPointerException": "java/lang/RuntimeException",
       "java/lang/ClassCastException": "java/lang/RuntimeException", "java/lang/IllegalArgumentException": "java/lang/RuntimeException", "java/lang/IllegalStateException": "java/lang/RuntimeException"}
def ancestors(c):
    out = [c]
    while c in JDK: c = JDK[c]; out.append(c)
    return out


class Ins(tuple):
    """带异常分派标签的指令"""
    def tagged(i, tag): x = Ins(i); x.tag = tag; return x


class Block:
    def __init__(self, key): self.key, self.ops, self.term, self.hand = key, [], None, []


class Backend:
    def __init__(self, r):
        self.r, self.notes = r, collections.Counter()
        self.reach()

    def reach(self):
        r = self.r; self.nodes = {}; work = [r.start]
        while work:
            k = work.pop()
            if k in self.nodes: continue
            self.nodes[k] = n = r.nodes[k]; work += [e[1] for e in self.edges(n.term)]
        self.args_cache, self.edge_ops = {}, {}
        self.rep = {}

    @staticmethod
    def edges(t):
        """[(边标签, 目标)]"""
        if t[0] == "goto": return [(t[2] if len(t) > 2 else 0, t[1])]
        if t[0] == "br": return [("T", t[2]), ("F", t[3])]
        if t[0] == "op": return [("N", t[2]), ("X", t[3])]
        if t[0] == "switch": return list({("sw", k): (("sw", k), k) for _, k in t[2]}.values())
        return []

    # ---- phi 参数 ----
    def instates(self, nk):
        out = {}
        for (src, e), st in self.r.instates[nk].items():
            if src is None: out[src, e] = st; continue
            if src not in self.nodes: continue
            for lab, k in self.edges(self.nodes[src].term):
                if k == nk and (lab == e or isinstance(lab, tuple) and isinstance(e, tuple)): out[src, lab] = st
        return out

    def phi_args(self, p):
        if p in self.args_cache: return self.args_cache[p]
        _, nk, loc, w = p.key; r = self.r; res = {}
        for (src, e), st in self.instates(nk).items():
            if loc == ("exc", 0): res[src, e] = st.exc or K(0, 8); continue
            r.st, r.node, r.pc = st, Node(("edge", src, e, nk), None), -1 - len(self.args_cache); r.seq = {}
            res[src, e] = r.rd(r.cell(st, loc, w))
            self.edge_ops.setdefault((src, e), []).extend(r.node.ops)
        self.args_cache[p] = res
        return res

    def R(self, v):
        while isinstance(v, Val) and v in self.rep and self.rep[v] is not v and self.rep[v] is not None: v = self.rep[v]
        return v

    def cond_of(self, c): return Cond(c.k, c.op, self.R(c.a), self.R(c.b), c.w)

    def operands(self, v):
        if v.op == "phi": return list(self.phi_args(v).values())
        if v.op in ("bool", "select"): c = v.attr["cond"]; return [c.a, c.b] + list(v.args[-2:] if v.op == "select" else [])
        return list(v.args)

    def simplify_phis(self, roots):
        """乐观求解: 参数实际相同的 phi 归并到同一个值"""
        seen, work, phis = set(), list(roots), []
        while work:
            v = work.pop()
            if isinstance(v, K) or v is None or v in seen: continue
            seen.add(v)
            if v.op == "phi": phis.append(v)
            work += [self.R(x) for x in self.operands(v)]
        rep = {p: None for p in phis}
        def get(x):
            while isinstance(x, Val) and x in rep:
                if rep[x] is None: return None
                if rep[x] is x: return x
                x = rep[x]
            return x
        changed = True
        while changed:
            changed = False
            for p in phis:
                if rep[p] is p: continue
                vals = []
                for a in self.phi_args(p).values():
                    a = get(a)
                    if a is None or a is p or any(a is x or a == x for x in vals): continue
                    vals.append(a)
                new = None if not vals else vals[0] if len(vals) == 1 else p
                if isinstance(new, K) and p.attr["w"] != new.w: new = K(new.v, p.attr["w"])
                old = rep[p]
                if not (new is old or new == old):
                    rep[p] = p if old is not None else new; changed = True
        changed = True
        while changed:  # 乐观阶段改过主意的 phi 可能仍只有一个来源
            changed = False
            for p in phis:
                if rep[p] is not p: continue
                vals = []
                for a in self.phi_args(p).values():
                    a = get(a)
                    if not (a is None or a is p or any(a is x or a == x for x in vals)): vals.append(a)
                if len(vals) == 1: rep[p] = K(vals[0].v, p.attr["w"]) if isinstance(vals[0], K) else vals[0]; changed = True
        self.rep = {p: (v if v is not None else K(0, 8)) for p, v in rep.items()}

    def root_vals(self):
        out = []
        for n in self.nodes.values():
            for v in n.ops:
                if v.op not in PURE: out += [v] + list(v.args)
            t = n.term
            if t[0] == "br": out += [t[1].a, t[1].b]
            elif t[0] in ("return", "throw"): out.append(t[1])
            elif t[0] == "switch": out.append(t[1])
            for _, d in self.edges(t): out += [st.exc for st in self.instates(d).values() if st.exc is not None]
        return out

    # ---- 图变换 ----
    def phis_at(self, nk):
        if self.phi_index is None:
            self.phi_index = collections.defaultdict(list)
            for p, v in self.rep.items():
                if v is p: self.phi_index[p.key[1]].append(p)
            for l in self.phi_index.values(): l.sort(key=lambda p: str(p.key[2:]))
        return self.phi_index[nk]

    def walk(self, edges, exc, env=None, yes=(), no=()):
        """异常 exc 沿纯检查节点能到达的真正处理位置: [(类|None, 路径号|None=继续抛出, (目标节点, phi 赋值))]"""
        env, out, edges, no = dict(env or {}), [], list(edges), set(no)
        def res(v):
            v = self.R(v)
            while v in env and env[v] is not v: v = self.R(env[v])
            return v
        while True:
            src, lab, nk = edges[-1]; n = self.nodes[nk]; new = {}
            for p in self.phis_at(nk):
                a = self.phi_args(p)
                if (src, lab) in a: new[p] = res(a[src, lab])
            env.update(new); t = n.term
            stop = any(v.op not in PURE for v in n.ops)
            if not stop and t[0] == "goto": edges.append((nk, t[2] if len(t) > 2 else 0, t[1])); continue
            if not stop and t[0] == "throw" and res(t[1]) is exc: out.append((None, None, "rethrow")); break
            if not stop and t[0] == "br" and t[1].op in ("eq", "ne") and res(t[1].b) == K(0, t[1].b.w if isinstance(t[1].b, K) else 0):
                a = res(t[1].a); truth = None; tr, fa = ((nk, "F", t[3]), (nk, "T", t[2])) if t[1].op == "eq" else ((nk, "T", t[2]), (nk, "F", t[3]))
                if a is exc: truth = True
                elif isinstance(a, Val) and a.op == "instanceof" and res(a.args[0]) is exc:
                    c = a.attr["cls"]
                    if c == "java/lang/Throwable" or any(c in ancestors(y) for y in yes): truth = True
                    elif any(y in ancestors(c) for y in no): truth = False
                    else:
                        sub = self.walk(edges + [tr], exc, env, (*yes, c), no)
                        if len(sub) != 1: raise Unsupported("嵌套的异常类型判断")
                        out.append((c, *sub[0][1:])); no.add(c); truth = False
                if truth is not None: edges.append(tr if truth else fa); continue
            if nk[2] and not stop and t[0] == "br":  # 异常待处理时的分支不影响结果: 两边必须到达同一处理
                g, h = (self.walk(edges + [(nk, l, d)], exc, env, yes, no) for l, d in (("T", t[2]), ("F", t[3])))
                if not self.same_hand((None, g), (None, h)): raise Unsupported("异常待处理时两个分支的处理不同")
                out += g; break
            if nk[2]: raise Unsupported(f"异常待处理时进入普通代码 {nk[0] - 0x180000000:#x}")
            pid = len(self.pathenv); self.pathenv.append((env, exc))
            out.append((None, pid, (nk, {p: "EXC" if v is exc else v for p, v in env.items()}))); break
        if not yes:
            while out and out[-1][1] is None: out.pop()
        return out

    def leaves_of(self, v):
        out, seen, work = set(), set(), [v]
        while work:
            x = self.R(work.pop())
            if x in seen: continue
            seen.add(x)
            if isinstance(x, Val) and x.op == "phi": work += self.phi_args(x).values()
            else: out.add(x)
        return out

    def fold_known(self):
        """已捕获/新建的对象不为空,对它们的空判断可以直接定向"""
        n0 = 0
        for n in self.nodes.values():
            t = n.term
            if t[0] != "br" or t[1].k != "i" or t[1].op not in ("eq", "ne"): continue
            a, b = self.R(t[1].a), self.R(t[1].b)
            if not (isinstance(b, K) and b.v == 0 and t[1].w == 8 and isinstance(a, Val) and a.op in ("phi", "caught", "newexc", "alloc")): continue
            if all(isinstance(x, Val) and (x.op in ("caught", "newexc", "alloc") or x.key == ("param", 0) and not self.r.method["access"] & 8) for x in self.leaves_of(a)):
                n.term = ("goto", t[2], "T") if t[1].op == "ne" else ("goto", t[3], "F"); n0 += 1
        return n0

    def build(self):
        while True:
            self.simplify_phis(self.root_vals())
            if not self.fold_known(): break
            self.reach()
        self.phi_index, self.hand, self.pathenv = None, {}, []
        blocks = {}
        exc_at = lambda src, e, dst: self.R(self.r.instates[dst][self.src_key(src, e, dst)].exc)
        bad = {}
        for k, n in self.nodes.items():
            ex = [v for v in n.ops if v.op not in PURE]
            if len(ex) == 1 and ex[0].op == "newexc":
                if n.term[0] == "throw" and self.R(n.term[1]) is ex[0]: bad[k] = (ex[0], [])
                elif n.term[0] == "goto" and n.term[1][2]:
                    e = (k, n.term[2] if len(n.term) > 2 else 0, n.term[1])
                    if exc_at(*e) is ex[0]: bad[k] = (ex[0], self.walk([e], ex[0]))
        ch = True
        while ch:  # 经过空的中转节点
            ch = False
            for k, n in self.nodes.items():
                if k not in bad and not k[2] and n.term[0] == "goto" and n.term[1] in bad and all(v.op in PURE for v in n.ops): bad[k] = bad[n.term[1]]; ch = True
        for k, n in self.nodes.items():
            if k[2]: continue
            b = blocks[k] = Block(k); b.ops = list(n.ops); t = n.term
            if t[0] == "goto":
                e = (k, t[2] if len(t) > 2 else 0, t[1])
                if t[1][2]: x = exc_at(*e); b.term = ("throw", x); b.hand = [(x, self.walk([e], x))]
                else: b.term = ("goto", e)
            elif t[0] == "op":
                x = exc_at(k, "X", t[3]); h = self.walk([(k, "X", t[3])], x); b.term = ("goto", (k, "N", t[2]))
                if h: self.hand[t[1]] = (x, h); self.notes["handler"] += 1
            elif t[0] == "br":
                c = self.cond_of(t[1]); done = False
                for no, ok, lab, cc in ((t[2], t[3], "F", c), (t[3], t[2], "T", c.neg())):
                    if no not in bad: continue
                    x, h = bad[no]; v = Val(("chk", k)); v.type = "V"
                    if x.attr["cls"].endswith("NullPointerException") and cc.k == "i" and cc.op == "eq" and isinstance(cc.b, K) and cc.b.v == 0: v.op, v.args = "nullcheck", (cc.a,)
                    elif x.attr["cls"].endswith("ClassCastException") and isinstance(cc.a, Val) and cc.a.op == "instanceof": v.op, v.args, v.attr = "castcheck", (self.R(cc.a.args[0]),), {"cls": cc.a.attr["cls"]}
                    else: continue
                    if h: self.hand[v] = (x, h)
                    b.ops.append(v); b.term = ("goto", (k, lab, ok)); done = True; break
                if not done: b.term = ("br", c, (k, "T", t[2]), (k, "F", t[3]))
            elif t[0] == "switch": b.term = ("switch", self.R(t[1]), [(i, (k, ("sw", d), d)) for i, d in t[2]], None)
            else: b.term = (t[0], self.R(t[1]))
        self.blocks = blocks; self.start = self.r.start
        self.prune(); self.fold_switch(); self.live_phis(); self.indy(); self.chain()
        Polish(self, PURE).run(); self.chain(); self.drop_checks()

    def paths(self, b):
        """块内所有异常处理路径 [(路径号, 目标)]"""
        return [(p, f[0]) for x, h in [self.hand[v] for v in b.ops if v in self.hand] + b.hand for c, p, f in h if p is not None]

    def succs(self, b): return self.outs(b.term) + [(None, p, d) for p, d in self.paths(b)]

    @staticmethod
    def same_hand(g, h):
        """两条指令的异常分派是否等价"""
        g, h = g[1] if g else [], h[1] if h else []
        if len(g) != len(h): return False
        for (c, _, f), (d, _, e) in zip(g, h):
            if c != d or (f == "rethrow") != (e == "rethrow"): return False
            if f != "rethrow" and (f[0] != e[0] or any(f[1][p] != e[1][p] for p in f[1] if p in e[1])): return False
        return True

    def drop_checks(self):
        """空检查/类型检查紧跟真正使用该对象的指令时,JVM 指令自带同样的检查"""
        for b in self.blocks.values():
            i = 0
            while i < len(b.ops):
                v = b.ops[i]
                if v.op not in ("nullcheck", "castcheck"): i += 1; continue
                x = self.R(v.args[0]); h = self.hand.get(v); j = i + 1
                while j < len(b.ops) and (b.ops[j].op in PURE or b.ops[j].op in ("nullcheck", "castcheck", "alloc")): j += 1
                w = b.ops[j] if j < len(b.ops) else None; ok = False
                if v.op == "nullcheck":
                    if w and w.op in ("getfield", "putfield", "invoke", "aload", "astore", "arraylen") and w.args and self.R(w.args[0]) is x and not w.attr.get("static") and w.attr.get("kind") != "static":
                        if self.same_hand(self.hand.get(w), h): ok = True
                        elif w.op in ("getfield", "putfield", "arraylen") and w not in self.hand: self.hand[w] = self.hand[v]; ok = True
                    elif not w and b.term[0] == "throw" and self.R(b.term[1]) is x: ok = True
                else:
                    q = [u for u in b.ops[:i] if u.op not in PURE and u.op != "nullcheck"]
                    if q and q[-1] is x and self.same_hand(self.hand.get(x), h): x.attr = {**x.attr, "cast": v.attr["cls"]}; ok = True
                    elif w and self.same_hand(self.hand.get(w), h) and any(self.R(a) is x and t in ("L" + v.attr["cls"] + ";", v.attr["cls"]) for a, t in self.optypes(w)): ok = True
                self.notes[v.op + ("-implicit" if ok else "-explicit")] += 1
                if ok: self.hand.pop(v, None); b.ops.pop(i)
                else: i += 1

    def src_key(self, src, e, dst):
        ins = self.r.instates[dst]
        return (src, e) if (src, e) in ins else next(s for s in ins if s[0] == src and isinstance(s[1], tuple))

    @staticmethod
    def outs(t):
        return [t[1]] if t[0] == "goto" else [t[2], t[3]] if t[0] == "br" else [e for _, e in t[2]] + ([t[3]] if t[3] else []) if t[0] == "switch" else []

    def live_phis(self):
        """剪枝后只剩部分前驱的 phi 按现存的边重新化简"""
        live = {(e[0], e[1], e[2]) for b in self.blocks.values() for e in self.outs(b.term)}; paths = list(dict.fromkeys(p for b in self.blocks.values() for p, _ in self.paths(b)))
        old, full = self.rep, self.args_cache; roots = []
        for b in self.blocks.values():
            roots += [a for v in b.ops for a in (v, *v.args)]
            t = b.term; roots += [t[1].a, t[1].b] if t[0] == "br" else [t[1]] if t[0] in ("return", "throw", "switch") else []
        def was(v):
            while isinstance(v, Val) and v in old and old[v] is not v: v = old[v]
            return v
        cut = lambda p, x: {**{s: was(a) for s, a in x.items() if (s[0], s[1], p.key[1]) in live}, **{("path", i): was(self.pathenv[i][0][p]) for i in paths if p in self.pathenv[i][0]}}
        self.args_cache = {p: cut(p, x) for p, x in full.items()}
        def phi_args(p):
            if p not in self.args_cache: self.args_cache[p] = cut(p, Backend.phi_args(self, p))
            return self.args_cache[p]
        self.phi_args = phi_args
        self.simplify_phis([self.R(x) for x in roots if x is not None])
        self.rep = {**old, **self.rep}

    def prune(self):
        seen, work = [], [self.start]; s = set()
        while work:
            k = work.pop()
            if k in s: continue
            s.add(k); work += [e[2] for e in self.succs(self.blocks[k])]
        self.blocks = {k: b for k, b in self.blocks.items() if k in s}

    def preds(self):
        c = collections.Counter({self.start: 1})
        for b in self.blocks.values():
            for e in {(x[0], x[1], x[2]) for x in self.succs(b)}: c[e[2]] += 1
        return c

    def fold_switch(self):
        pc = self.preds()
        for b in self.blocks.values():
            t = b.term
            if t[0] != "br" or t[1].op not in ("ugt", "ule"): continue
            d, s = (t[2], t[3]) if t[1].op == "ugt" else (t[3], t[2])
            n = self.blocks[s[2]]
            if n.term[0] == "switch" and n.term[3] is None and self.R(n.term[1]) is t[1].a and pc[s[2]] == 1 and not any(v.op not in PURE for v in n.ops):
                b.ops += n.ops; b.term = ("switch", n.term[1], [(i, e) for i, e in n.term[2] if e[2] != d[2]], d)
        self.prune()

    def indy(self):
        """CallSite.getTarget().invokeWithArguments(Object[]) -> invokedynamic"""
        allops = [(b, v) for b in self.blocks.values() for v in b.ops]
        for b, v in allops:
            if v.op != "invoke" or v.attr["name"] != "invokeWithArguments": continue
            tgt, arr = self.R(v.args[0]), self.R(v.args[1])
            site = self.r.hinfo[self.R(tgt.args[0]).v]
            items = {}
            for b2, w in allops:
                if w.op == "astore" and self.R(w.args[0]) is arr: items[self.R(w.args[1]).v] = (b2, w)
            if site[3] == "invokeWithArguments":
                mh, arg = site[5]; barg = arg[2]; _, bcls, bname, btype = mh[5]; btype = btype[5][0][1]
            elif site[3] == "metafactory": barg, bcls, bname, btype = site[5], ("class", site[2]), ("string", site[3]), site[4]
            else: raise Unsupported(f"引导形态 {site}")
            desc = barg[2][5][0][1]; ts, rt = descriptor(desc); args = []
            for i, t in enumerate(ts):
                b2, w = items[i]; x = self.R(w.args[2])
                if len(t) == 1:
                    if not (isinstance(x, Val) and x.op == "invoke" and x.attr["name"] == "valueOf"): raise Unsupported("indy 基本类型参数未装箱")
                    next(bb for bb, y in allops if y is x).ops.remove(x); x = self.R(x.args[0])
                args.append(x); b2.ops.remove(w)
            drop = {arr, tgt}
            for b2 in self.blocks.values(): b2.ops = [w for w in b2.ops if w not in drop and not (w.op == "nullcheck" and self.R(w.args[0]) in drop)]
            v.op, v.args, v.type = "indy", tuple(args), rt
            v.attr = {"name": barg[1][1], "desc": desc, "bsm": [bcls[1], bname[1], btype], "bargs": barg[3:]}
            self.notes["indy"] += 1

    def chain(self):
        """合并单前驱直线块"""
        pc = self.preds(); ch = True
        while ch:
            ch = False
            for k in list(self.blocks):
                b = self.blocks.get(k)
                while b and b.term[0] == "goto" and pc[b.term[1][2]] == 1 and b.term[1][2] != k and b.term[1][2] != self.start:
                    n = self.blocks.pop(b.term[1][2]); b.ops += n.ops; b.term, b.hand = n.term, n.hand; ch = True

    # ---- 类型 ----
    def infer(self):
        need, work = {}, []; self.ctor = {}
        for b in self.blocks.values():
            for v in b.ops:
                if v.op == "invoke" and v.attr["name"] == "<init>" and v.attr["kind"] == "special":
                    a = self.R(v.args[0])
                    if isinstance(a, Val) and a.op == "alloc": self.ctor[v] = a
        self.uses = collections.Counter(); self.want = collections.defaultdict(collections.Counter)
        self.usedin = collections.defaultdict(set)
        def use(v, t, where):
            v = self.R(v)
            if isinstance(v, K) or v is None: return
            self.uses[v] += 1; self.usedin[v].add(where)
            if t: self.want[v][t] += 1
            if v not in need: need[v] = None; work.append(v)
        self.use = use; self.where = {}
        self.ret = descriptor(self.r.method["desc"])[1]
        for k, b in self.blocks.items():
            for v in b.ops:
                self.where[v] = k
                if v.op not in PURE:
                    for a, t in self.optypes(v)[1 if v in self.ctor else 0:]: use(a, t, k)
            t = b.term
            if t[0] == "br": use(t[1].a, None, k); use(t[1].b, None, k)
            elif t[0] == "return" and t[1] is not None: use(t[1], self.ret, k)
            elif t[0] == "throw": use(t[1], "Ljava/lang/Throwable;", k)
            elif t[0] == "switch": use(t[1], "I", k)
        self.edge_block = {}
        for k, b in self.blocks.items():
            for e in self.outs(b.term): self.edge_block[e[0], e[1]] = (k, e)
            for p, d in self.paths(b): self.edge_block["path", p] = (k, None)
        while work:
            v = work.pop()
            if v.op == "phi":
                for s, a in self.phi_args(v).items():
                    if s in self.edge_block: use(a, None, ("edge", s))
                    self.where.setdefault(a, None) if isinstance(a, Val) else None
            elif v.op in PURE:
                for a, t in self.optypes(v): use(a, t, self.where.get(v))
        self.need = need; T = self.T = {}
        for v in need:
            if v.op not in ("phi", "select") and v.type not in ("A?", None): T[v] = "L" + v.attr["cast"] + ";" if v.attr and "cast" in v.attr and v.attr["cast"][0] != "[" else v.attr["cast"] if v.attr and "cast" in v.attr else v.type
        for _ in range(60):
            ch = False
            for v in need:
                if v.attr and "cast" in v.attr: T[v] = "L" + v.attr["cast"] + ";" if v.attr["cast"][0] != "[" else v.attr["cast"]; continue
                if v.op == "aload" and v.type == "A?":
                    a = T.get(self.R(v.args[0])); t = a[1:] if a and a[0] == "[" else None
                elif v.op in ("phi", "select"):
                    xs = [self.R(a) for a in (self.live_args(v) if v.op == "phi" else v.args[-2:])]
                    ts = {T[a] for a in xs if isinstance(a, Val) and a in T}
                    w = v.attr.get("w", 8)
                    t = self.join(v, ts, xs, w)
                else: continue
                if t and T.get(v) != t: T[v] = t; ch = True
            if not ch: break
        # 其余全常量的 phi/select: 由使用处决定
        for _ in range(20):
            ch = False
            for v in need:
                if v in T: continue
                t = self.demanded(v)
                if t: T[v] = t; ch = True
            if not ch: break
        for v in need:
            if v not in T:
                xs = [self.R(a) for a in (self.live_args(v) if v.op == "phi" else v.args)]
                w = v.attr.get("w", 8)
                T[v] = "I" if w <= 4 else "Ljava/lang/Object;" if v.op == "aload" or all(not isinstance(a, K) or a.v == 0 or a.v in self.r.hinfo for a in xs) else "J"

    def live_args(self, p): return [a for s, a in self.phi_args(p).items() if s in self.edge_block]

    def join(self, v, ts, xs, w):
        if not ts: return None
        if len(ts) == 1:
            t = next(iter(ts))
            if t == "Z" and any(isinstance(a, K) and a.v not in (0, 1) for a in xs): return "I"
            return "I" if w <= 4 and cat(t) == "J" else t
        cs = {cat(t) for t in ts}
        if cs == {"A"}:
            d = [t for t, _ in self.want[v].most_common() if cat(t) == "A"]
            return d[0] if d else "Ljava/lang/Object;"
        if len(cs) == 1: return "I"
        if w <= 4 and cs == {"I", "J"}: return "I"
        if w == 8 and cs == {"I", "J"}: return "J"
        raise Unsupported(f"类型冲突 {v} {ts}")

    def demanded(self, v):
        if self.want[v]: return self.want[v].most_common(1)[0][0]
        for u in self.need:  # 经由其他 phi 传递的需求
            if u in self.T and u.op in ("phi", "select") and any(self.R(a) is v for a in (self.live_args(u) if u.op == "phi" else u.args[-2:])): return self.T[u]
        return None

    def optypes(self, v):
        a, o = v.args, v.op; at = v.attr
        L = lambda c: c if c[0] == "[" else "L" + c + ";"
        if o in ("invoke", "indy"):
            ts = descriptor(at["desc"])[0]
            if o == "invoke" and at["kind"] != "static": ts = [L(at["owner"])] + ts
            return list(zip(a, ts))
        if o == "getfield": return [(a[0], L(at["owner"]))] if not at["static"] else []
        if o == "putfield": return [(a[0], L(at["owner"])), (a[1], at["desc"])] if not at["static"] else [(a[0], at["desc"])]
        if o == "aload": return [(a[0], None if at["elem"] == "A" else "[" + at["elem"]), (a[1], "I")]
        if o == "astore": return [(a[0], None if at["elem"] == "A" else "[" + at["elem"]), (a[1], "I"), (a[2], None if at["elem"] == "A" else at["elem"])]
        if o == "newarray": return [(a[0], "I")]
        if o in ("bool", "select"):
            c = at["cond"]; return [(c.a, None), (c.b, None)] + ([(x, None) for x in a[-2:]] if o == "select" else [])
        if o == "bin": return [(a[0], v.type), (a[1], "I" if at["f"] in ("shl", "shr", "ushr") else v.type)]
        if o in ("zext", "sext", "i2"): return [(a[0], "I")]
        if o in ("neg", "abs"): return [(a[0], v.type)]
        if o == "cvt": return [(a[0], at.get("frm") or ("F" if v.type == "D" else "D"))]
        if o == "streq": return [(x, "Ljava/lang/String;") for x in a]
        if o == "table": return [(a[0], "I")]
        return [(x, None) for x in a]

    # ---- 发射 ----
    def emit(self):
        self.build(); self.infer()
        self.slots, self.next = {}, self.r.nslots
        for p in self.r.params: self.slots[p] = p.attr["slot"]
        self.code, self.tries, self.nlabel, self.stored = [], [], 0, {}
        order, seen = [], set()
        def dfs(k):
            st = [(k, iter([e[2] for e in reversed(self.succs(self.blocks[k]))]))]; seen.add(k)
            while st:
                x, it = st[-1]
                for d in it:
                    if d not in seen: seen.add(d); st.append((d, iter([e[2] for e in reversed(self.succs(self.blocks[d]))]))); break
                else: order.append(x); st.pop()
        dfs(self.start); order.reverse()
        self.lab = {k: f"B{i}" for i, k in enumerate(order)}
        self.stubs = []; self.handlers = {}; self.fragtag = {}
        for i, k in enumerate(order): self.block(self.blocks[k], order[i + 1] if i + 1 < len(order) else None)
        for l, c, d in self.stubs: self.code += [("LABEL", l)] + c + [("GOTO", d)]
        for c, l in self.handlers.items(): self.code += [("LABEL", l)] + [tuple(x) for x in c]
        self.ranges()
        return {"code": self.code, "tries": self.tries, "locals": self.next}

    def label(self): self.nlabel += 1; return f"L{self.nlabel}"

    def slot(self, v):
        if v not in self.slots: self.slots[v] = self.next; self.next += 2 if cat(self.T[v]) in ("J", "D") else 1
        return self.slots[v]

    def const(self, k, t):
        c = cat(t)
        if c == "A":
            if k.v == 0: return [("NULL",)]
            h = self.r.hinfo.get(k.v)
            if not h or h[0] not in ("string", "class"): raise Unsupported(f"常量不能作引用 {k} {h}")
            return [("LDC", h[0].upper(), h[1])]
        if c == "I": return [("LDC", "I", sgn(k.v & 0xFFFFFFFF, 4))]
        if c == "F": return [("LDC", "F", k.v & 0xFFFFFFFF)]
        return [("LDC", c, str(sgn(k.v, 8)))]

    def push(self, v, t):
        """把值以类型 t 压栈"""
        v = self.R(v)
        if isinstance(v, K):
            return self.const(v, t)
        have = self.T[v]; a, b = cat(have), cat(t or have)
        c = self.frag.pop(v) if v in self.frag else self.inline(v) if self.inlinable(v) else [(P(have) + "LOAD", self.slot(v))]
        if v in self.stackorder: self.stackorder.remove(v)
        if t is None or have == t: return c
        if a != b:
            conv = {("F", "I"): "F2RAW", ("I", "F"): "RAW2F", ("D", "J"): "D2RAW", ("J", "D"): "RAW2D", ("J", "I"): "L2I", ("I", "J"): "I2L"}.get((a, b))
            if not conv: raise Unsupported(f"无法转换 {v} {have}->{t}")
            return c + [(conv,)]
        if a == "A": return c + [("CAST", have, t)]
        return c

    def inlinable(self, v):
        return v.op in PURE and v.op not in ("phi", "param", "caught") and (self.uses[v] == 1 and v not in self.slots or not self.stored.get(v))

    def inline(self, v): return self.pure_code(v)

    def cond_code(self, c, yes, neg=False):
        """条件成立时跳到 yes"""
        a, b = self.R(c.a), self.R(c.b)
        if c.k == "f":
            t = "F" if c.w == 4 else "D"; s = c.op
            code = self.push(a, t)
            if s == {"un"} and a is b or s == {"lt", "eq", "gt"} and a is b:
                code = code + self.push2(b, t); return code + [(t + "CMPL",), ("IFNE" if s == {"un"} else "IFEQ", yes)]
            code += self.push2(b, t)
            tab = {frozenset(("gt",)): ("L", "IFGT"), frozenset(("lt",)): ("G", "IFLT"), frozenset(("eq",)): ("L", "IFEQ"), frozenset(("gt", "eq")): ("L", "IFGE"),
                   frozenset(("lt", "eq")): ("G", "IFLE"), frozenset(("un", "lt", "eq")): ("L", "IFLE"), frozenset(("un", "gt", "eq")): ("G", "IFGE"),
                   frozenset(("un", "lt")): ("L", "IFLT"), frozenset(("un", "gt")): ("G", "IFGT"), frozenset(("un", "lt", "gt")): ("L", "IFNE")}
            if s not in tab:  # 拆成多次比较;操作数必须可重复求值
                if any(v in self.frag for v in (a, b)): raise Unsupported(f"浮点条件 {set(s)}")
                self.notes["fsplit"] += 1; out = []
                for o in sorted(s):
                    if o == "un": out += [i for x in ((a, a), (b, b)) if isinstance(x[0], Val) for i in self.push(x[0], t) + self.push(x[1], t) + [(t + "CMPL",), ("IFNE", yes)]]
                    else: out += self.push(a, t) + self.push(b, t) + [(t + "CMP" + tab[frozenset((o,))][0],), (tab[frozenset((o,))][1], yes)]
                return out
            return code + [(t + "CMP" + tab[s][0],), (tab[s][1], yes)]
        ta = self.T.get(a) if isinstance(a, Val) else None; tb = self.T.get(b) if isinstance(b, Val) else None; t = ta or tb
        k = cat(t); op = c.op.upper()
        if k == "A":
            if isinstance(b, K) and b.v == 0: return self.push(a, None) + [("IFNULL" if op == "EQ" else "IFNONNULL", yes)]
            return self.push(a, t) + self.push2(b, tb or t) + [("IF_ACMP" + op, yes)]
        if k == "J":
            return self.push(a, "J") + self.push2(b, "J") + ([("LCMPU",), ("IF" + op[1:], yes)] if op[0] == "U" else [("LCMP",), ("IF" + op, yes)])
        t = "I"
        if op[0] == "U":
            return self.push(a, t) + self.push2(b, t) + [("ICMPU",), ("IF" + op[1:], yes)]
        if isinstance(b, K) and b.v == 0: return self.push(a, t) + [("IF" + op, yes)]
        if isinstance(b, K) and c.w < 4: b = K(sgn(b.v, c.w) if ta not in ("C", "Z") else b.v, 4)
        return self.push(a, t) + self.push2(b, t) + [("IF_ICMP" + op, yes)]

    push2 = push

    def ternary(self, c, x, y):
        l, e = self.label(), self.label()
        return self.cond_code(c, l) + y + [("GOTO", e), ("LABEL", l)] + x + [("LABEL", e)]

    def pure_code(self, v):
        o, a, T = v.op, v.args, self.T[v]
        if o == "bool": return self.ternary(self.cond_of(v.attr["cond"]), [("LDC", "I", 1)], [("LDC", "I", 0)])
        if o == "select":
            c = self.cond_of(v.attr["cond"]); l, e = self.label(), self.label(); h = self.cond_code(c, l)
            x, y = self.push(a[-2], T), self.push(a[-1], T)
            return h + y + [("GOTO", e), ("LABEL", l)] + x + [("LABEL", e)]
        if o == "bin":
            p = P(T); f = v.attr["f"]
            return self.push(a[0], T) + self.push(a[1], "I" if f in ("shl", "shr", "ushr") else T) + [(p + f.upper(),)]
        if o == "neg": return self.push(a[0], T) + [(P(T) + "NEG",)]
        if o == "abs": return self.push(a[0], T) + [("ABS", T)]
        if o == "sext": return self.push(a[0], "I") + [("I2L",)]
        if o == "zext":
            c = self.push(a[0], "I") + [("I2L",)]; x = self.R(a[0])
            return c if self.T[x] in ("Z", "C") else c + [("LDC", "J", str(0xFFFFFFFF)), ("LAND",)]
        if o == "i2": return self.push(a[0], "I") + [("I2" + v.attr.get("t", v.type),)]
        if o == "cvt":
            f = v.attr.get("frm") or ("F" if T == "D" else "D" if T == "F" else self.T[self.R(a[0])])
            return self.push(a[0], f) + [(f"{P(f)}2{P(T)}",)]
        if o == "instanceof": return self.push(a[0], None) + [("INSTANCEOF", v.attr["cls"])]
        if o == "streq": return self.push(a[0], "Ljava/lang/String;") + self.push(a[1], "Ljava/lang/String;") + [("INVOKE", "virtual", "java/lang/String", "equals", "(Ljava/lang/Object;)Z")]
        raise Unsupported(f"值 {o} 不能出现在 JVM 代码中 {v} {v.args} {v.attr}")

    def effect_code(self, v):
        a, o, at = v.args, v.op, v.attr
        if v in self.ctor:
            return [("NEW", at["owner"]), ("DUP",)] + self.all_args(list(zip(a[1:], descriptor(at["desc"])[0]))) + [("INVOKE", "special", at["owner"], "<init>", at["desc"])]
        if o == "invoke": return self.all_args(self.optypes(v)) + [("INVOKE", at["kind"], at["owner"], at["name"], at["desc"])]
        if o == "indy": return self.all_args(self.optypes(v)) + [("INDY", at["name"], at["desc"], at["bsm"], at["bargs"])]
        if o in ("getfield", "putfield"):
            return self.all_args(self.optypes(v)) + [("FIELD", ("GET" if o[0] == "g" else "PUT") + ("STATIC" if at["static"] else "FIELD"), at["owner"], at["name"], at["desc"])]
        if o in ("aload", "astore"):
            ar = self.R(a[0]); t = self.T[ar]; e = at["elem"]
            if e != "A": t = "[" + (t[1] if e == "Z" and t[1:] in ("Z", "B") else e)
            elif t[0] != "[": t = "[Ljava/lang/Object;"
            want = [(ar, t), (a[1], "I")] + ([(a[2], None if t == "[Ljava/lang/Object;" else t[1:])] if o == "astore" else [])
            if o == "astore" and want[2][1] is None and isinstance(self.R(a[2]), K): want[2] = (a[2], "Ljava/lang/Object;")
            op = {"A": "AA", "Z": "BA", "B": "BA", "C": "CA", "S": "SA", "I": "IA", "J": "LA", "F": "FA", "D": "DA"}[e]
            return self.all_args(want) + [(op + ("LOAD" if o == "aload" else "STORE"),)]
        if o == "arraylen":
            t = self.T[self.R(a[0])]; return self.push(a[0], t if t[0] == "[" else "[Ljava/lang/Object;") + [("ARRAYLENGTH",)]
        if o == "newarray": return self.push(a[0], "I") + [("NEWARRAY", at["elem"])]
        if o == "newexc":
            m = at["msg"]; return [("NEW", at["cls"]), ("DUP",)] + ([("LDC", "STRING", m)] if m else []) + [("INVOKE", "special", at["cls"], "<init>", "(Ljava/lang/String;)V" if m else "()V")]
        if o == "nullcheck": return self.push(a[0], None) + [("INVOKE", "static", "java/util/Objects", "requireNonNull", "(Ljava/lang/Object;)Ljava/lang/Object;"), ("POP",)]
        if o == "castcheck": return self.push(a[0], None) + [("CHECKCAST", at["cls"]), ("POP",)]
        raise Unsupported(f"副作用操作 {o}")

    def all_args(self, pairs):
        c = []
        for v, t in pairs: c += self.push(v, t)
        return c

    def leaves(self, vals):
        """按求值顺序列出会被内联的延迟值"""
        out = []
        def go(v):
            v = self.R(v)
            if isinstance(v, K): return
            if v in self.frag: out.append(v)
            elif v.op in PURE and v.op not in ("phi", "param", "caught") and self.inlinable(v):
                for x, _ in self.optypes(v): go(x)
        for v in vals: go(v)
        return out

    def flush(self, keep=0):
        while len(self.stackorder) > keep:
            v = self.stackorder[0]
            if keep: break
            self.stackorder.pop(0); self.code += self.frag.pop(v) + [(P(self.T[v]) + "STORE", self.slot(v))]

    def prepare(self, vals):
        """操作数里的延迟值若不是栈顶的有序后缀,先全部落到局部变量"""
        lv = self.leaves(vals)
        if len(set(map(id, lv))) == len(lv) and all(self.easy(v) for v in self.stackorder): return [v for v in self.stackorder if v not in lv]
        if lv != self.stackorder[len(self.stackorder) - len(lv):] or len(set(map(id, lv))) != len(lv): self.flush(); return
        rest = self.stackorder[:len(self.stackorder) - len(lv)]
        return rest

    def easy(self, v):
        """彼此间可交换次序的读取: 字段读取、数组长度(其空检查异常类型相同,且中间没有写入或调用)"""
        return v.op in ("getfield", "arraylen") and not v.attr.get("cast") and self.fragtag.get(v, ()) == () and all(i[0].endswith("LOAD") and len(i) > 1 or i[0] in ("FIELD", "ARRAYLENGTH", "CAST") for i in self.frag[v])

    def flush_these(self, rest):
        for v in rest or []:
            self.stackorder.remove(v); self.code += self.frag.pop(v) + [(P(self.T[v]) + "STORE", self.slot(v))]

    def block(self, b, nxt):
        self.code.append(("LABEL", self.lab[b.key])); self.frag, self.stackorder = {}, []
        k = b.key; ops = b.ops
        moves = [(e, self.moves(e)) for e in dict.fromkeys(self.outs(b.term))]
        # 边上的 phi 赋值产生的附加纯值也属于本块
        for e, _ in moves:
            for v in self.edge_ops.get((e[0], e[1]), ()): self.where[v] = k
        local = lambda v: all(w == k or isinstance(w, tuple) and len(w) == 2 and w[0] == "edge" and len(moves) == 1 and w[1] == (moves[0][0][0], moves[0][0][1]) for w in self.usedin[v])
        for v in ops:
            if v.op in PURE and v in self.need: self.stored[v] = not (self.uses[v] == 1 and local(v))
        for i, v in enumerate(ops):
            if v.op in PURE:
                if v in self.need and self.stored[v]:
                    rest = self.prepare([x for x, _ in self.optypes(v)])
                    if v.op in ("chars", "junk", "or64", "table"): raise Unsupported(f"需要不可表示的值 {v} {v.args} {v.attr}")
                    c = self.pure_code(v); self.flush_these(rest); self.code += c + [(P(self.T[v]) + "STORE", self.slot(v))]
                continue
            if v.op == "alloc": continue
            tag = self.tag(self.hand.get(v)); mark = lambda c: [i if isinstance(i, Ins) else Ins.tagged(i, tag) for i in c]
            res = self.ctor.get(v, v); args = [x for x, _ in self.optypes(v)][1 if v in self.ctor else 0:]
            if any(self.fragtag[x] != tag for x in self.leaves(args)): self.flush()
            rest = self.prepare(args); c = self.effect_code(v)
            if v.attr and "cast" in v.attr: c = c + [("CHECKCAST", v.attr["cast"])]
            c = mark(c); has = res.type != "V"; used = has and res in self.need
            if used and self.uses[res] == 1 and local(res): self.frag[res] = c; self.fragtag[res] = tag; self.stackorder.append(res)
            else:
                self.flush_these(rest); self.code += c
                if used: self.code.append((P(self.T[res]) + "STORE", self.slot(res)))
                elif has: self.code.append(("POP2" if cat(res.type) in ("J", "D") else "POP",))
        t = b.term
        if t[0] == "goto":
            e = t[1]
            self.apply(dict(moves)[e])
            if e[2] != nxt: self.code.append(("GOTO", self.lab[e[2]]))
        elif t[0] == "br":
            rest = self.prepare([t[1].a, t[1].b]); T_, F_ = t[2], t[3]
            if rest: self.flush_these(rest)
            m = dict(moves); c = t[1]
            if T_[2] == nxt and not m[T_] : c, T_, F_ = c.neg(), F_, T_
            code = self.cond_code(c, self.edge_label(T_, m[T_])); self.code += code; self.flush()
            self.apply(m[F_])
            if F_[2] != nxt: self.code.append(("GOTO", self.lab[F_[2]]))
        elif t[0] == "switch":
            rest = self.prepare([t[1]]); self.flush_these(rest); m = dict(moves); c = self.push(t[1], "I")
            d = t[3] or t[2][-1][1]
            self.code += c + [("SWITCH", [i for i, _ in t[2]], [self.edge_label(e, m[e]) for _, e in t[2]], self.edge_label(d, m[d]))]
        elif t[0] == "return":
            if t[1] is None: self.flush(); self.code.append(("RETURN",))
            else:
                rest = self.prepare([t[1]]); self.flush_these(rest); self.code += self.push(t[1], self.ret) + [(P(self.ret) + "RETURN",)]
        elif t[0] == "throw":
            tag = self.tag(b.hand[0] if b.hand else None)
            if any(self.fragtag[x] != tag for x in self.leaves([t[1]])): self.flush()
            rest = self.prepare([t[1]]); self.flush_these(rest)
            self.code += [i if isinstance(i, Ins) else Ins.tagged(i, tag) for i in self.push(t[1], "Ljava/lang/Throwable;") + [("ATHROW",)]]
        if self.stackorder: raise Unsupported("块尾仍有未落地的值")

    def moves(self, e):
        """该边需要的 phi 赋值 [(phi, 值)];异常路径见 tag"""
        out = []
        for p in self.phis_of(e[2]):
            a = self.phi_args(p); s = (e[0], e[1])
            if s in a and self.R(a[s]) is not p: out.append((p, a[s]))
        return out

    def phis_of(self, nk):
        if not hasattr(self, "_phis"):
            self._phis = collections.defaultdict(list)
            for v in self.need:
                if v.op == "phi": self._phis[v.key[1]].append(v)
            for l in self._phis.values(): l.sort(key=lambda p: str(p.key[2:]))
        return self._phis[nk]

    def reads(self, v, seen=None):
        v = self.R(v)
        if isinstance(v, K): return set()
        if v.op == "phi": return {v}
        if v in self.frag or not self.inlinable(v): return set()
        return set().union(*[self.reads(x) for x, _ in self.optypes(v)] or [set()])

    def move_code(self, mv):
        out, mv = [], list(mv)
        while mv:
            for i, (p, a) in enumerate(mv):
                if not any(p in self.reads(b) for j, (_, b) in enumerate(mv) if j != i): break
            else:  # 环: 先把目标的旧值存临时变量
                p, a = mv[0]; t = Val(("tmp", p.key, self.next)); t.op, t.type = "caught", self.T[p]; self.T[t] = self.T[p]; self.stored[t] = True
                out += [(P(self.T[p]) + "LOAD", self.slot(p)), (P(self.T[p]) + "STORE", self.slot(t))]
                mv = [(q, t if self.R(b) is p else b) for q, b in mv]
                if any(p in self.reads(b) for q, b in mv[1:]): raise Unsupported("phi 环含表达式")
                i = 0
            p, a = mv.pop(i); out += self.push(a, self.T[p]) + [(P(self.T[p]) + "STORE", self.slot(p))]
        return out

    def apply(self, mv):
        lv = [x for _, a in mv for x in self.leaves([a])]
        if lv != self.stackorder or len(mv) > 1: self.flush()
        self.code += self.move_code(mv); self.flush()

    def edge_label(self, e, mv):
        if not mv: return self.lab[e[2]]
        self.flush() if self.stackorder else None
        l = self.label(); self.stubs.append((l, self.move_code(mv), self.lab[e[2]])); return l

    def tag(self, h):
        """((类, 处理标签), ...)"""
        if not h: return ()
        x, l = h; out = []
        for c, p, f in l:
            if p is None: code = [("ATHROW",)]
            else:
                mv = [(q, a) for q, a in sorted(self.pathenv[p][0].items(), key=lambda z: str(z[0].key[2:])) if self.R(q) is q and q in self.need and self.R(a) is not q]
                code = []; me = [q for q, a in mv if self.R(a) is x]
                if me and all(isinstance(w, tuple) and w[0] == "edge" and w[1][0] == "path" for w in self.usedin[x]):
                    have = "L" + (c or "java/lang/Throwable") + ";"  # 异常对象直接存进目标变量
                    code = [("CAST", have, self.T[me[0]])] if self.T[me[0]][1:-1] not in ancestors(have[1:-1]) else []
                    code.append(("ASTORE", self.slot(me[0]))); mv = [(q, me[0] if self.R(a) is x else a) for q, a in mv if q is not me[0]]
                    if any(me[0] in self.reads(a) for q, a in mv if self.R(a) is not me[0]): raise Unsupported("异常路径上的 phi 互相依赖")
                elif x in self.need:
                    s = ("hslot", f[0])
                    if x not in self.slots:
                        if s not in self.slots: self.slots[s] = self.next; self.next += 1
                        self.slots[x] = self.slots[s]
                    self.stored[x] = True; code.append(("ASTORE", self.slots[x]))
                else: code.append(("POP",))
                code += self.move_code(mv); code.append(("GOTO", self.lab[f[0]]))
            k = tuple(code)
            if k not in self.handlers: self.handlers[k] = f"H{len(self.handlers)}"
            out.append((c, self.handlers[k]))
        return tuple(out)

    def assigned(self):
        """每条指令执行前必然已赋值的槽位"""
        code = self.code; lab = {i[1]: n for n, i in enumerate(code) if i[0] == "LABEL"}
        st = {0: frozenset(p.attr["slot"] for p in self.r.params)}; work = [0]
        while work:
            n = work.pop(); s = st[n]; i = code[n]; o = i[0]
            s2 = s | {i[1]} if o.endswith("STORE") and len(i) > 1 else s
            nx = [lab[i[1]]] if o == "GOTO" else [lab[i[1]], n + 1] if o[:2] == "IF" else [lab[x] for x in (*i[2], i[3])] if o == "SWITCH" else [] if o.endswith("RETURN") or o == "ATHROW" else [n + 1]
            for x, q in [(x, s2) for x in nx] + [(lab[h], s) for _, h in getattr(i, "tag", ())]:
                m = q if x not in st else st[x] & q
                if m != st.get(x): st[x] = m; work.append(x)
        return st

    def ranges(self):
        """由指令标签推导 try 区间: 同一分派的指令连成一段,中间只允许不会抛出的指令"""
        code, st = self.code, self.assigned(); lab = {i[1]: n for n, i in enumerate(code) if i[0] == "LABEL"}
        reads = {}
        for c, l in self.handlers.items():
            w, r = set(), set()
            for i in c:
                if i[0].endswith("LOAD") and len(i) > 1 and i[1] not in w: r.add(i[1])
                if i[0].endswith("STORE") and len(i) > 1: w.add(i[1])
            reads[l] = r
        runs, cur = [], None
        for n, i in enumerate(code):
            tag = getattr(i, "tag", None)
            if tag is None:
                if cur and (n not in st or not all(reads[h] <= st[n] for _, h in cur[2])): cur = None
                continue
            if cur and cur[2] == tag: cur[1] = n + 1
            elif tag: cur = [n, n + 1, tag]; runs.append(cur)
            else: cur = None
        at = collections.defaultdict(list)
        for a, b, tag in runs:
            x, y = self.label(), self.label(); at[a].append(x); at[b].insert(0, y)
            self.tries += [(x, y, h, c) for c, h in tag]
        out = []
        for n in range(len(code) + 1):
            out += [("LABEL", l) for l in at.get(n, ())]
            if n < len(code): out.append(tuple(code[n]))
        self.code = out


def lift(r):
    b = Backend(r); out = b.emit(); out["notes"] = dict(b.notes); return out
