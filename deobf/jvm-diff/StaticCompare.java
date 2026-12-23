import org.objectweb.asm.*;
import org.objectweb.asm.tree.*;
import org.objectweb.asm.tree.analysis.*;
import java.util.*;
import java.util.zip.*;

/**
 * 静态等价比对。用法: StaticCompare 反混淆.jar 重建.jar 结果.tsv [显示首个差异的正则]
 * 每个方法按控制流展开成“副作用序列”：调用、写字段、写数组、分支、返回、抛出按顺序输出，
 * 操作数写成数据流表达式，因此临时变量、槽位编号、catch 表顺序不影响结果。
 * 读字段/读数组带上“此前最后一个副作用编号”，读取被挪到某个副作用之后会判为不同。
 * 不做代数化简；无法证明相同的一律记 DIFF，由动态对照或人工复核处理。
 */
public final class StaticCompare implements Opcodes {
    /** 数据流取值：来源指令 + 该来源进入变量时的位置；多个来源表示汇合。 */
    record Src(AbstractInsnNode insn, AbstractInsnNode pos) { }
    static final class Val implements Value {
        final int size; final Set<Src> src; final Type type;
        Val(int size, Set<Src> src, Type type) { this.size = size; this.src = src; this.type = type; }
        public int getSize() { return size; }
        public boolean equals(Object o) { return o instanceof Val v && v.size == size && v.src.equals(src); }
        public int hashCode() { return src.hashCode(); }
    }

    static final class Flow extends Interpreter<Val> {
        final Map<AbstractInsnNode, Integer> params = new IdentityHashMap<>();
        Flow() { super(ASM9); }
        static Val of(int size, AbstractInsnNode i) { return new Val(size, Set.of(new Src(i, i)), null); }
        public Val newValue(Type t) { return t == Type.VOID_TYPE ? null : new Val(t == null ? 1 : t.getSize(), Set.of(), t); }
        public Val newParameterValue(boolean inst, int local, Type t) { var p = new InsnNode(NOP); params.put(p, local); return of(t.getSize(), p); }
        public Val newExceptionValue(TryCatchBlockNode t, Frame<Val> f, Type e) { return of(1, t.handler); }
        public Val newOperation(AbstractInsnNode i) {
            int o = i.getOpcode();
            return of(o == LCONST_0 || o == LCONST_1 || o == DCONST_0 || o == DCONST_1 || i instanceof LdcInsnNode l && (l.cst instanceof Long || l.cst instanceof Double)
                    || i instanceof FieldInsnNode f && Type.getType(f.desc).getSize() == 2 ? 2 : 1, i);
        }
        public Val copyOperation(AbstractInsnNode i, Val v) {
            if (!(i instanceof VarInsnNode)) return v;
            boolean load = i.getOpcode() <= ALOAD;
            if (v.src.size() == 1) {
                var s = v.src.iterator().next();
                // 读出的汇合值再存入别的变量：保留读取位置，避免循环中新旧值混淆
                return new Val(v.size, Set.of(new Src(s.insn, i)), null);
            }
            return load && !v.src.isEmpty() ? of(v.size, i) : v;
        }
        public Val unaryOperation(AbstractInsnNode i, Val v) {
            int o = i.getOpcode();
            if (o == CHECKCAST) return v;
            if (o == PUTSTATIC || o >= IFEQ && o <= IFLE || o == TABLESWITCH || o == LOOKUPSWITCH || o >= IRETURN && o <= ARETURN || o == ATHROW || o == MONITORENTER || o == MONITOREXIT || o == IFNULL || o == IFNONNULL) return null;
            boolean two = o == LNEG || o == DNEG || o == I2L || o == I2D || o == L2D || o == F2L || o == F2D || o == D2L || o == GETFIELD && Type.getType(((FieldInsnNode) i).desc).getSize() == 2;
            return of(two ? 2 : 1, i);
        }
        public Val binaryOperation(AbstractInsnNode i, Val a, Val b) {
            int o = i.getOpcode();
            if (o >= IF_ICMPEQ && o <= IF_ACMPNE || o == PUTFIELD) return null;
            boolean two = o == LALOAD || o == DALOAD || o >= IADD && o <= DREM && (o - IADD) % 2 == 1 || o == LSHL || o == LSHR || o == LUSHR || o == LAND || o == LOR || o == LXOR;
            return of(two ? 2 : 1, i);
        }
        public Val ternaryOperation(AbstractInsnNode i, Val a, Val b, Val c) { return null; }
        public Val naryOperation(AbstractInsnNode i, List<? extends Val> v) {
            if (i.getOpcode() == MULTIANEWARRAY) return of(1, i);
            var r = Type.getReturnType(i instanceof MethodInsnNode m ? m.desc : ((InvokeDynamicInsnNode) i).desc);
            return r == Type.VOID_TYPE ? null : of(r.getSize(), i);
        }
        public void returnOperation(AbstractInsnNode i, Val v, Val e) { }
        public Val merge(Val a, Val b) {
            if (a.src.isEmpty() || b.src.isEmpty()) return a.src.isEmpty() ? a : b;
            if (a.src.containsAll(b.src)) return a;
            var s = new HashSet<>(a.src); s.addAll(b.src); return new Val(Math.min(a.size, b.size), s, null);
        }
    }

    static Map<String, ClassNode> load(String jar) throws Exception {
        var out = new TreeMap<String, ClassNode>();
        try (var z = new ZipFile(jar)) {
            for (var e : Collections.list(z.entries())) if (e.getName().endsWith(".class")) {
                var n = new ClassNode();
                new ClassReader(z.getInputStream(e).readAllBytes()).accept(n, ClassReader.SKIP_FRAMES | ClassReader.SKIP_DEBUG);
                out.put(n.name, n);
            }
        }
        return out;
    }

    /** record 访问器是否只是直接读字段。 */
    static boolean plainAccessor(Map<String, ClassNode> cs, MethodInsnNode c) {
        var o = cs.get(c.owner);
        if (o == null || !"java/lang/Record".equals(o.superName) || !c.desc.startsWith("()")) return false;
        for (var m : o.methods) if (m.name.equals(c.name) && m.desc.equals(c.desc)) {
            var ops = new ArrayList<Integer>();
            for (var i : m.instructions) if (i.getOpcode() >= 0) ops.add(i.getOpcode());
            return ops.size() == 3 && ops.get(1) == GETFIELD;
        }
        return false;
    }

    static int invert(int op) { return op == IFNULL ? IFNONNULL : op == IFNONNULL ? IFNULL : ((op + 1) ^ 1) - 1; }

    static AbstractInsnNode real(AbstractInsnNode i) {
        for (int g = 0; i != null && g < 100000; g++) {
            if (i.getOpcode() < 0 || i.getOpcode() == NOP) i = i.getNext();
            else if (i.getOpcode() == GOTO) i = ((JumpInsnNode) i).label;
            else return i;
        }
        return i;
    }

    /** 接收者静态类型的写法差异：同一虚方法，按接口名统一。 */
    static final Map<String, String> BASE = Map.of("java/util/ArrayList", "java/util/List", "java/util/HashMap", "java/util/Map", "java/util/LinkedHashMap", "java/util/Map", "java/util/HashSet", "java/util/Set",
            "java/util/LinkedHashSet", "java/util/Set", "java/util/EnumMap", "java/util/Map", "net/minecraft/network/chat/MutableComponent", "net/minecraft/network/chat/Component");

    static String base(String desc) { for (var e : BASE.entrySet()) desc = desc.replace("L" + e.getKey() + ";", "L" + e.getValue() + ";"); return desc; }

    static final class Normalizer {
        final Map<String, ClassNode> cs; final ClassNode owner; final MethodNode m; final Set<String> lambdaStack;
        final List<String> out = new ArrayList<>();
        final Flow flow = new Flow(); Frame<Val>[] frames;
        final Map<AbstractInsnNode, Integer> token = new IdentityHashMap<>();   // 到达该指令时最后的副作用编号
        final Map<AbstractInsnNode, String> arm = new IdentityHashMap<>();      // 到达该指令时所在的分支臂
        final Map<AbstractInsnNode, Integer> effect = new IdentityHashMap<>();
        final Map<AbstractInsnNode, Integer> order = new IdentityHashMap<>();
        final Map<Set<Src>, Integer> phis = new LinkedHashMap<>();
        final Map<AbstractInsnNode, String> memo = new IdentityHashMap<>();

        Normalizer(Map<String, ClassNode> cs, ClassNode owner, MethodNode m, Set<String> lambdaStack) { this.cs = cs; this.owner = owner; this.m = m; this.lambdaStack = lambdaStack; }

        Frame<Val> frame(AbstractInsnNode i) { return frames[m.instructions.indexOf(i)]; }
        Val stack(AbstractInsnNode i, int fromTop) { var f = frame(i); return f.getStack(f.getStackSize() - 1 - fromTop); }

        String value(Val v) {
            if (v.src.isEmpty()) return "undef";
            if (v.src.size() == 1) return expr(v.src.iterator().next().insn);
            return "phi" + phis.computeIfAbsent(v.src, k -> phis.size());
        }

        String args(AbstractInsnNode i, int n) {
            var b = new StringBuilder("(");
            for (int k = n - 1; k >= 0; k--) b.append(value(stack(i, k))).append(k > 0 ? "," : "");
            return b.append(")").toString();
        }

        String expr(AbstractInsnNode i) {
            var done = memo.get(i); if (done != null) return done;
            var s = expr0(i); if (s.length() > 400) s = s.substring(0, 60) + "#" + sha(s); memo.put(i, s); return s;
        }

        static String sha(String s) { try { return HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(s.getBytes("UTF-8")), 0, 12); } catch (Exception e) { throw new RuntimeException(e); } }

        String expr0(AbstractInsnNode i) {
            var p = flow.params.get(i); if (p != null) return "arg" + p;
            if (effect.containsKey(i)) return "E" + effect.get(i);
            int op = i.getOpcode();
            if (i instanceof LabelNode) return "caught by " + arm.get(real(i));
            if (i instanceof VarInsnNode v) return value(frame(i).getLocal(v.var)) + "@" + where(i);
            if (i instanceof IincInsnNode v) { var lv = frame(i).getLocal(v.var); return IADD + "(" + value(lv) + (lv.src.size() > 1 ? "@" + where(i) : "") + "," + con(v.incr) + ")"; }
            if (i instanceof LdcInsnNode l) return con(l.cst);
            if (i instanceof IntInsnNode l && op != NEWARRAY) return con(l.operand);
            if (op == ACONST_NULL) return "null";
            if (op >= ICONST_M1 && op <= ICONST_5) return con(op - ICONST_0);
            if (op == LCONST_0 || op == LCONST_1) return con((long) (op - LCONST_0));
            if (op >= FCONST_0 && op <= FCONST_2) return con((float) (op - FCONST_0));
            if (op == DCONST_0 || op == DCONST_1) return con((double) (op - DCONST_0));
            if (i instanceof FieldInsnNode f) return "get " + f.owner + "." + f.name + (op == GETFIELD ? args(i, 1) : "") + (isFinal(f.owner, f.name) ? "" : "#" + token.get(i));
            if (i instanceof MethodInsnNode c && plainAccessor(cs, c)) return "get " + c.owner + "." + c.name + args(i, 1);
            if (i instanceof TypeInsnNode t) return op + " " + t.desc + args(i, 1);
            if (op == ARRAYLENGTH) return "len" + args(i, 1);
            if (op >= IALOAD && op <= SALOAD) return op + args(i, 2) + "#" + token.get(i);
            if (op >= INEG && op <= DNEG || op >= I2L && op <= I2S) return op + args(i, 1);
            if (op == IADD || op == ISUB || op == IMUL) {
                var x = value(stack(i, 1)); var y = value(stack(i, 0));
                if (x.matches("I:-?\\d+") && y.matches("I:-?\\d+")) { int u = Integer.parseInt(x.substring(2)), w = Integer.parseInt(y.substring(2)); return con(op == IADD ? u + w : op == ISUB ? u - w : u * w); }
                if (op == ISUB && y.matches("I:\\d+")) return IADD + "(" + x + ",I:-" + y.substring(2) + ")";
            }
            return op + args(i, 2);
        }

        /** 枚举 switch 的编号由编译器分配，翻译回枚举常量名。 */
        List<?> keys(AbstractInsnNode i, List<Integer> ks) {
            for (var s : stack(i, 0).src) if (s.insn.getOpcode() == IALOAD) for (var q : stack(s.insn, 1).src) if (q.insn instanceof FieldInsnNode f && f.name.startsWith("$SwitchMap$")) {
                var names = new HashMap<Integer, String>();
                for (var n : cs.get(f.owner).methods) if (n.name.equals("<clinit>")) { String map = null, last = null; for (var x : n.instructions) {
                    if (x instanceof FieldInsnNode g) { if (g.name.startsWith("$SwitchMap$")) map = g.name; else last = g.name; }
                    if (x.getOpcode() == IASTORE && f.name.equals(map)) { var v = x.getPrevious(); names.put(v instanceof IntInsnNode w ? w.operand : v.getOpcode() - ICONST_0, last); } } }
                return ks.stream().map(names::get).toList();
            }
            return ks;
        }

        boolean isFinal(String o, String n) { var c = cs.get(o); if (c != null) for (var f : c.fields) if (f.name.equals(n)) return (f.access & ACC_FINAL) != 0 && !m.name.endsWith("init>"); return c == null && n.equals(n.toUpperCase()); }

        static String con(Object v) { return v.getClass().getSimpleName().charAt(0) + ":" + v; }
        String where(AbstractInsnNode i) { return arm.getOrDefault(i, "?") + "/" + token.getOrDefault(i, -1); }

        boolean isEffect(AbstractInsnNode i) {
            int op = i.getOpcode();
            return i instanceof MethodInsnNode c ? !plainAccessor(cs, c) : i instanceof InvokeDynamicInsnNode || op == PUTFIELD || op == PUTSTATIC || op >= IASTORE && op <= SASTORE
                    || op == NEW || op == NEWARRAY || op == ANEWARRAY || op == MULTIANEWARRAY || op == MONITORENTER || op == MONITOREXIT || op >= IRETURN && op <= RETURN || op == ATHROW
                    || i instanceof JumpInsnNode || i instanceof TableSwitchInsnNode || i instanceof LookupSwitchInsnNode;
        }

        String describe(AbstractInsnNode i) {
            int op = i.getOpcode();
            if (i instanceof MethodInsnNode c) return (op == INVOKEINTERFACE ? INVOKEVIRTUAL : op) + " " + (op == INVOKESPECIAL ? c.owner : BASE.getOrDefault(c.owner, c.owner)) + "." + c.name + c.desc + args(i, Type.getArgumentTypes(c.desc).length + (op == INVOKESTATIC ? 0 : 1));
            if (i instanceof FieldInsnNode f) return "put " + f.owner + "." + f.name + args(i, op == PUTFIELD ? 2 : 1);
            if (i instanceof InvokeDynamicInsnNode d && d.bsm.getOwner().endsWith("StringConcatFactory")) {
                var parts = new ArrayList<String>(); var ts = Type.getArgumentTypes(d.desc); int k = 0, c = 1; var lit = new StringBuilder();
                for (char ch : ((String) d.bsmArgs[0]).toCharArray()) {
                    if (ch == 2) { lit.append(d.bsmArgs[c++]); continue; }
                    if (ch != 1) { lit.append(ch); continue; }
                    var v = value(stack(i, ts.length - 1 - k)); var ty = ts[k++];
                    if (v.startsWith("S:")) { lit.append(v.substring(2)); continue; }
                    if (lit.length() > 0) { parts.add("'" + lit + "'"); lit.setLength(0); }
                    parts.add((ty.getSort() == Type.OBJECT ? "" : ty.getDescriptor() + " ") + v);
                }
                if (lit.length() > 0) parts.add("'" + lit + "'");
                return "concat " + parts;
            }
            if (i instanceof InvokeDynamicInsnNode d) {
                var b = new StringBuilder("indy " + d.name + base(d.desc) + " " + d.bsm.getOwner());
                for (var a : d.bsmArgs) b.append("|").append(a instanceof Handle h ? handle(h) : base("" + a));
                return b + args(i, Type.getArgumentTypes(d.desc).length);
            }
            if (i instanceof JumpInsnNode j) {
                int k = invert(op) < op ? invert(op) : op;
                return "if " + k + args(i, op >= IF_ICMPEQ && op <= IF_ACMPNE ? 2 : 1);
            }
            if (i instanceof TableSwitchInsnNode t) {
                var ks = new ArrayList<Integer>(); for (int k = 0; k < t.labels.size(); k++) if (real(t.labels.get(k)) != real(t.dflt)) ks.add(t.min + k);
                var ns = keys(i, ks); return "switch " + ns + (ns == (Object) ks ? args(i, 1) : "(enum " + value(stack(((stack(i, 0).src.iterator().next()).insn), 0)) + ")");
            }
            if (i instanceof LookupSwitchInsnNode t) {
                var ks = new ArrayList<Integer>(); for (int k = 0; k < t.labels.size(); k++) if (real(t.labels.get(k)) != real(t.dflt)) ks.add(t.keys.get(k));
                var ns = keys(i, ks); return "switch " + ns + (ns == (Object) ks ? args(i, 1) : "(enum " + value(stack(((stack(i, 0).src.iterator().next()).insn), 0)) + ")");
            }
            if (i instanceof TypeInsnNode t) return op + " " + t.desc + (op == NEW ? "" : args(i, 1));
            if (i instanceof MultiANewArrayInsnNode a) return op + a.desc + args(i, a.dims);
            if (op == NEWARRAY) return op + " " + ((IntInsnNode) i).operand + args(i, 1);
            if (op >= IASTORE && op <= SASTORE) return op + args(i, 3);
            return op + (op == RETURN ? "" : args(i, 1));
        }

        /** 合成 lambda 的名字由编译器决定，按方法体内容比较。 */
        String handle(Handle h) {
            if (!h.getOwner().equals(owner.name) || !h.getName().startsWith("lambda$")) return h.getTag() + h.getOwner() + "." + h.getName() + h.getDesc();
            var key = h.getName() + h.getDesc(); if (!lambdaStack.add(key)) return "recursive";
            for (var n : owner.methods) if ((n.name + n.desc).equals(key)) { var s = "lambda" + base(h.getDesc()) + "{" + sha(String.join("\n", normalize(cs, owner, n, lambdaStack))) + "}"; lambdaStack.remove(key); return s; }
            return "missing " + key;
        }

        /** 从该标签起是否只剩“取常量/读局部变量 + return”；是则返回这段指令。 */
        static List<AbstractInsnNode> returnTail(AbstractInsnNode i) {
            var l = new ArrayList<AbstractInsnNode>();
            for (i = real(i); i != null && l.size() < 4; i = real(i.getNext())) {
                int op = i.getOpcode(); l.add(i);
                if (op >= IRETURN && op <= RETURN) return l;
                if (!(op >= ACONST_NULL && op <= ALOAD)) return null;
            }
            return null;
        }

        static void copyTail(InsnList to, List<AbstractInsnNode> tail) { for (var t : tail) to.add(t.clone(Map.of())); }

        /** 编译器写法统一：return 尾部展开到每条到达路径；去掉 requireNonNull+pop；去掉处理体自我保护项。 */
        void prepare() {
            for (var i : m.instructions.toArray()) if (i instanceof MethodInsnNode c && c.owner.equals("java/util/Objects") && c.name.equals("requireNonNull") && c.desc.equals("(Ljava/lang/Object;)Ljava/lang/Object;")
                    && c.getNext() != null && c.getNext().getOpcode() == POP) m.instructions.remove(c);
            m.tryCatchBlocks.removeIf(t -> real(t.start) == real(t.handler));
            for (int round = 0; round < 3; round++) for (var i : m.instructions.toArray()) {
                if (i instanceof JumpInsnNode j) {
                    var tail = returnTail(j.label); if (tail == null) continue;
                    var c = new InsnList();
                    if (i.getOpcode() == GOTO) { copyTail(c, tail); m.instructions.insertBefore(i, c); m.instructions.remove(i); }
                    else if (round == 0) { var l = new LabelNode(); c.add(l); copyTail(c, tail); m.instructions.add(c); j.label = l; }
                } else if (i instanceof LabelNode && i.getPrevious() != null) {
                    var q = i.getPrevious(); while (q != null && q.getOpcode() < 0) q = q.getPrevious();
                    if (q == null || q.getOpcode() == GOTO || q.getOpcode() >= IRETURN && q.getOpcode() <= RETURN || q.getOpcode() == ATHROW || q instanceof TableSwitchInsnNode || q instanceof LookupSwitchInsnNode) continue;
                    var tail = returnTail(i); if (tail == null) continue;
                    var c = new InsnList(); copyTail(c, tail); m.instructions.insertBefore(i, c);
                }
            }
        }

        List<String> run() throws Exception {
            if (m.instructions.size() == 0) return List.of("abstract");
            prepare();
            var analyzer = new Analyzer<>(flow); frames = analyzer.analyzeAndComputeMaxs(owner.name, m);
            // 第一遍：确定访问顺序、副作用编号；第二遍再生成表达式（循环回边的来源此时已有编号）
            var seq = new ArrayList<Object>(); var effects = new ArrayList<AbstractInsnNode>();
            var work = new ArrayDeque<Object[]>(); work.push(new Object[]{m.instructions.getFirst(), "s"});
            var handlers = new ArrayList<TryCatchBlockNode>(m.tryCatchBlocks); int[] last = {-1};
            while (true) {
                while (!work.isEmpty()) {
                    var w = work.pop(); var i = real((AbstractInsnNode) w[0]); var a = (String) w[1]; seq.add("arm " + a);
                    int cur = -1; if (w.length > 2) cur = (Integer) w[2];
                    while (i != null) {
                        if (order.containsKey(i)) { seq.add(new Object[]{"goto", i}); break; }
                        order.put(i, order.size()); arm.put(i, a);
                        int op = i.getOpcode();
                        if (isEffect(i)) { effect.put(i, effects.size()); cur = effects.size(); effects.add(i); seq.add(i); }
                        token.put(i, cur);
                        if (i instanceof JumpInsnNode j) {
                            AbstractInsnNode taken = j.label, next = i.getNext(); if (invert(op) < op) { var t = taken; taken = next; next = t; }
                            work.push(new Object[]{taken, cur + "T", cur}); i = real(next); a = cur + "F"; continue;
                        }
                        if (i instanceof TableSwitchInsnNode || i instanceof LookupSwitchInsnNode) {
                            LabelNode d; List<LabelNode> ls; if (i instanceof TableSwitchInsnNode t) { d = t.dflt; ls = t.labels; } else { var t = (LookupSwitchInsnNode) i; d = t.dflt; ls = t.labels; }
                            work.push(new Object[]{d, cur + "D", cur}); for (int k = ls.size() - 1; k >= 0; k--) if (real(ls.get(k)) != real(d)) work.push(new Object[]{ls.get(k), cur + "S" + k, cur});
                            break;
                        }
                        if (op >= IRETURN && op <= RETURN || op == ATHROW) break;
                        i = real(i.getNext());
                    }
                }
                // 处理体按“保护范围内最早的副作用”排序展开
                TryCatchBlockNode best = null; int bestKey = Integer.MAX_VALUE;
                for (var t : handlers) { int k = cover(t).stream().mapToInt(x -> x).min().orElse(Integer.MAX_VALUE - 1); if (!cover(t).isEmpty() && (k < bestKey || k == bestKey && typeKey(t).compareTo(typeKey(best)) < 0)) { bestKey = k; best = t; } }
                if (best == null) break;
                var h = real(best.handler); var types = new TreeSet<String>();
                for (var t : m.tryCatchBlocks) if (real(t.handler) == h) types.add("" + t.type);
                handlers.removeIf(t -> real(t.handler) == h); work.push(new Object[]{h, "catch " + types + bestKey});
            }
            for (var s : seq) {
                if (s instanceof AbstractInsnNode i) out.add("E" + effect.get(i) + " " + describe(i));
                else if (s instanceof Object[] g) { var i = (AbstractInsnNode) g[1]; out.add("goto " + arm.get(i) + "/" + token.get(i)); }
                else out.add((String) s);
            }
            int done = 0;
            while (done < phis.size()) {
                var e = new ArrayList<>(phis.keySet()).get(done);
                var l = new ArrayList<>(e); l.sort(Comparator.comparingInt((Src q) -> order.getOrDefault(q.pos, -1)).thenComparingInt(q -> order.getOrDefault(q.insn, -1)));
                var parts = new TreeSet<String>(); for (var q : l) parts.add(where(q.pos) + "=" + expr(q.insn));
                out.add("phi" + done + " " + parts); done++;
            }
            var covers = new TreeMap<String, TreeSet<Integer>>();
            for (var t : m.tryCatchBlocks) if (order.containsKey(real(t.handler))) covers.computeIfAbsent(t.type + "->" + arm.get(real(t.handler)), k -> new TreeSet<>()).addAll(cover(t));
            covers.forEach((k, v) -> { v.removeIf(n -> !canThrow(effects.get(n))); out.add("covers " + k + " " + v); });
            return out;
        }

        static boolean canThrow(AbstractInsnNode i) { int op = i.getOpcode(); return !(i instanceof JumpInsnNode || op >= IRETURN && op <= RETURN || i instanceof TableSwitchInsnNode || i instanceof LookupSwitchInsnNode || op == MONITOREXIT); }

        String typeKey(TryCatchBlockNode b) { var s = new TreeSet<String>(); for (var t : m.tryCatchBlocks) if (real(t.handler) == real(b.handler)) s.add("" + t.type); return s.toString(); }

        Set<Integer> cover(TryCatchBlockNode t) {
            var s = new TreeSet<Integer>(); int from = m.instructions.indexOf(t.start), to = m.instructions.indexOf(t.end);
            for (var e : effect.entrySet()) { int k = m.instructions.indexOf(e.getKey()); if (k >= from && k < to) s.add(e.getValue()); }
            return s;
        }
    }

    static List<String> normalize(Map<String, ClassNode> cs, ClassNode owner, MethodNode m, Set<String> stack) {
        try { return new Normalizer(cs, owner, m, stack).run(); } catch (Exception e) { return List.of("ERROR " + e, "" + System.identityHashCode(m)); }
    }

    public static void main(String[] a) throws Exception {
        var x = load(a[0]); var y = load(a[1]);
        var out = new StringBuilder("class\tmethod\tstatus\tdeobfEffects\trebuildEffects\n");
        int same = 0, diff = 0, only = 0, err = 0;
        for (var c : x.values()) {
            var d = y.get(c.name); var other = new LinkedHashMap<String, MethodNode>();
            if (d != null) for (var m : d.methods) other.put(m.name + m.desc, m);
            for (var m : c.methods) {
                if (m.name.startsWith("lambda$")) continue;                     // 随引用处比较
                var n = other.remove(m.name + m.desc); var p = normalize(x, c, m, new HashSet<>());
                if (n == null && m.name.equals("<clinit>") && p.equals(List.of("arm s", "E0 177"))) continue;   // 空静态初始化
                var q = n == null ? null : normalize(y, d, n, new HashSet<>());
                if (p.get(0).startsWith("ERROR") || q != null && q.get(0).startsWith("ERROR")) { err++; System.out.println("分析失败 " + c.name + "." + m.name + " " + p.get(0)); }
                String st = q == null ? "ONLY_DEOBF" : p.equals(q) ? "SAME" : "DIFF";
                if (st.equals("SAME")) same++; else if (q == null) only++; else diff++;
                out.append(c.name.substring(24)).append('\t').append(m.name + m.desc).append('\t').append(st).append('\t').append(p.size()).append('\t').append(q == null ? 0 : q.size()).append('\n');
                if (st.equals("DIFF") && a.length > 3 && (c.name + "." + m.name).matches(a[3])) {
                    int k = 0; while (k < p.size() && k < q.size() && p.get(k).equals(q.get(k))) k++;
                    System.out.println("@ " + c.name.substring(24) + "." + m.name + " " + p.size() + "/" + q.size() + " @" + k);
                    for (int r = k; r < k + (a.length > 4 ? 400 : 3) && r < Math.max(p.size(), q.size()); r++) System.out.println("   - " + (r < p.size() ? p.get(r) : "") + "\n   + " + (r < q.size() ? q.get(r) : ""));
                }
            }
            for (var m : other.values()) if (!m.name.startsWith("lambda$")) out.append(c.name.substring(24)).append('\t').append(m.name + m.desc).append("\tONLY_REBUILD\t0\t").append(m.instructions.size()).append('\n');
        }
        java.nio.file.Files.writeString(java.nio.file.Path.of(a[2]), out);
        System.out.println("same=" + same + " diff=" + diff + " onlyDeobf=" + only + " errors=" + err);
    }
}
