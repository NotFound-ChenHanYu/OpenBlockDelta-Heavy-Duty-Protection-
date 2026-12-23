package deobf;

import java.util.*;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.*;
import org.objectweb.asm.tree.analysis.*;

/**
 * 去掉由"恒为零的全局标志"构造的假分支,以及只会原样重抛的异常处理块。
 *
 * <p>恒零的依据是归纳证明: 静态字段初值为 0;假设全部候选标志为 0 并折叠后,如果代码里不再有任何
 * 可达的写入,则假设成立。仍有写入时 {@link #run} 直接失败。
 */
final class FlowPass implements Opcodes {
    final Map<String, Integer> counts = new TreeMap<>();
    final Set<String> flags = new TreeSet<>();

    private Jar jar;

    void run(Jar jar) {
        this.jar = jar;
        for (var c : jar.classes.values()) {
            for (var f : c.fields) {
                boolean candidate = f.access == (ACC_PUBLIC | ACC_STATIC) && (f.desc.equals("I") || f.desc.equals("Z")) && f.value == null;
                if (candidate) flags.add(c.name + "." + f.name);
            }
        }
        for (var c : jar.classes.values()) {
            for (var m : c.methods) {
                if (m.instructions.size() == 0) continue;
                for (var i : m.instructions.toArray()) {
                    if (i instanceof FieldInsnNode f && f.getOpcode() == GETSTATIC && flags.contains(f.owner + "." + f.name)) {
                        m.instructions.set(i, new InsnNode(ICONST_0));
                        count("flagReads", 1);
                    }
                }
                simplify(c.name, m);
            }
        }
        for (var c : jar.classes.values()) {
            for (var m : c.methods) {
                for (var i : m.instructions) {
                    if (i instanceof FieldInsnNode f && f.getOpcode() == PUTSTATIC && flags.contains(f.owner + "." + f.name)) {
                        throw new IllegalStateException("标志仍有可达写入,不能当作常量: " + f.owner + "." + f.name
                                + " 于 " + c.name + "." + m.name + m.desc);
                    }
                }
            }
        }
        for (var c : jar.classes.values()) c.fields.removeIf(f -> flags.contains(c.name + "." + f.name));
        jar.classes.values().removeIf(c -> c.name.endsWith("/ControlFlowState"));
    }

    private void count(String key, int n) {
        if (n > 0) counts.merge(key, n, Integer::sum);
    }

    void simplify(String owner, MethodNode m) {
        routeTypes = null;
        for (int round = 0; round < 100; round++) {
            int before = counts.values().stream().mapToInt(Integer::intValue).sum();
            count("rethrowHandlers", removeRethrowHandlers(m));
            count("deadInsns", removeUnreachable(m));
            count("branches", foldBranches(owner, m));
            count("deadInsns", removeUnreachable(m));
            count("deadStores", removeDeadIntStores(owner, m));
            count("pops", removePops(m));
            count("gotos", simplifyGotos(m));
            if (counts.values().stream().mapToInt(Integer::intValue).sum() == before) break;
        }
        m.tryCatchBlocks.removeIf(t -> !coversCode(t));
        m.localVariables = null;
    }

    static Frame<SourceValue>[] sources(String owner, MethodNode m) {
        try {
            return new Analyzer<>(new SourceInterpreter()).analyze(owner, m);
        } catch (AnalyzerException e) {
            throw new IllegalStateException(owner + "." + m.name + m.desc, e);
        }
    }

    /** 整数常量传播: 所有来源都是同一个常量才算常量。 */
    private static Integer constantOf(SourceValue v, Map<AbstractInsnNode, Frame<SourceValue>> frames, Set<AbstractInsnNode> active) {
        Integer result = null;
        if (v.insns.isEmpty()) return null;
        for (var s : v.insns) {
            Integer c = Insns.intConst(s);
            if (c == null && s instanceof VarInsnNode n && (n.getOpcode() == ILOAD || n.getOpcode() == ISTORE)) {
                var f = frames.get(s);
                if (f == null || !active.add(s)) return null;
                c = constantOf(n.getOpcode() == ISTORE ? f.getStack(f.getStackSize() - 1) : f.getLocal(n.var), frames, active);
                active.remove(s);
            }
            if (c == null || result != null && !result.equals(c)) return null;
            result = c;
        }
        return result;
    }

    private static int foldBranches(String owner, MethodNode m) {
        var frames = sources(owner, m);
        var insns = m.instructions.toArray();
        var frameOf = new IdentityHashMap<AbstractInsnNode, Frame<SourceValue>>();
        for (int i = 0; i < insns.length; i++) if (frames[i] != null) frameOf.put(insns[i], frames[i]);
        int folded = 0;
        for (var i : insns) {
            var f = frameOf.get(i);
            if (f == null || !(i instanceof JumpInsnNode j) || i.getOpcode() < IFEQ || i.getOpcode() > IFLE) continue;
            Integer v = constantOf(f.getStack(f.getStackSize() - 1), frameOf, Collections.newSetFromMap(new IdentityHashMap<>()));
            if (v == null) continue;
            boolean taken = switch (i.getOpcode()) {
                case IFEQ -> v == 0; case IFNE -> v != 0; case IFLT -> v < 0;
                case IFGE -> v >= 0; case IFGT -> v > 0; default -> v <= 0;
            };
            m.instructions.insertBefore(i, new InsnNode(POP));
            if (taken) m.instructions.set(i, new JumpInsnNode(GOTO, j.label));
            else m.instructions.remove(i);
            folded++;
        }
        return folded;
    }

    /** 删除从不被读取的整数局部变量写入(原先保存标志用)。 */
    private static int removeDeadIntStores(String owner, MethodNode m) {
        var frames = sources(owner, m);
        var insns = m.instructions.toArray();
        var used = new HashSet<AbstractInsnNode>();
        for (int k = 0; k < insns.length; k++) {
            if (frames[k] == null) continue;
            if (insns[k] instanceof VarInsnNode v && v.getOpcode() == ILOAD) used.addAll(frames[k].getLocal(v.var).insns);
            if (insns[k] instanceof IincInsnNode n) used.addAll(frames[k].getLocal(n.var).insns);
        }
        var jumps = new HashSet<AbstractInsnNode>();
        for (var x : insns) switch (x) {
            case JumpInsnNode j -> jumps.add(j.label);
            case TableSwitchInsnNode s -> { jumps.add(s.dflt); jumps.addAll(s.labels); }
            case LookupSwitchInsnNode s -> { jumps.add(s.dflt); jumps.addAll(s.labels); }
            default -> { }
        }
        for (var t : m.tryCatchBlocks) jumps.add(t.handler);
        int n = 0;
        for (int k = 0; k < insns.length; k++) {
            if (insns[k].getOpcode() != ISTORE || used.contains(insns[k]) || frames[k] == null) continue;
            int slot = frames[k].getStackSize() - 1;
            // 向前找到压入该常量的指令: 中间必须是直线代码,且没有指令碰过这个栈槽
            int p = k;
            Set<AbstractInsnNode> source = frames[k].getStack(slot).insns;
            boolean straight = source.size() == 1 && Insns.intConst(source.iterator().next()) != null;
            while (straight && !source.contains(insns[p])) {
                if (jumps.contains(insns[p]) || p < k && insns[p] instanceof JumpInsnNode) straight = false;
                else if (frames[p] == null || frames[p].getStackSize() <= slot || !frames[p].getStack(slot).insns.equals(source)) straight = false;
                p--;
            }
            if (!straight) continue;
            m.instructions.remove(insns[p]);
            m.instructions.remove(insns[k]);
            n++;
        }
        return n;
    }

    static int removePops(MethodNode m) {
        int n = 0;
        boolean changed = true;
        while (changed) {
            changed = false;
            var barriers = Insns.barrierLabels(m);
            for (var i : m.instructions.toArray()) {
                if (i.getOpcode() != POP && i.getOpcode() != POP2) continue;
                var p = Insns.prevReal(i, barriers);
                if (p == null) continue;
                boolean one = pushesOne(p);
                if (i.getOpcode() == POP && one) {
                    m.instructions.remove(i);
                } else if (i.getOpcode() == POP2 && one) {
                    m.instructions.set(i, new InsnNode(POP));
                } else if (i.getOpcode() == POP2 && (Insns.isSimpleConst2(p) || p.getOpcode() == LLOAD || p.getOpcode() == DLOAD)) {
                    m.instructions.remove(i);
                } else {
                    continue;
                }
                m.instructions.remove(p);
                n++;
                changed = true;
            }
        }
        return n;
    }

    private static boolean pushesOne(AbstractInsnNode p) {
        int op = p.getOpcode();
        return Insns.isSimpleConst1(p) || op == ILOAD || op == ALOAD || op == FLOAD || op == DUP
                || op == GETSTATIC && ((FieldInsnNode) p).desc.endsWith("Ljava/lang/String;")
                && ((FieldInsnNode) p).desc.startsWith("[");
    }

    private static int simplifyGotos(MethodNode m) {
        int n = 0;
        for (var i : m.instructions.toArray()) {
            if (!(i instanceof JumpInsnNode j)) continue;
            var target = Insns.resolveJump(j.label);
            if (target != null && target != Insns.nextReal(j.label) && target != i) {
                j.label = Insns.labelBefore(m, target);
                n++;
            }
            if (i.getOpcode() == GOTO && Insns.nextReal(i) == Insns.nextReal(j.label)) {
                m.instructions.remove(i);
                n++;
            }
        }
        return n;
    }

    /**
     * 去掉只会 {@code athrow} 的处理器。那条 athrow 自己可能还被外层处理器覆盖,所以不能直接删表项,
     * 要把它换成 athrow 处的覆盖关系,异常的最终去向由 {@link #routes} 在前后各算一次并比较。
     */
    private int removeRethrowHandlers(MethodNode m) {
        m.tryCatchBlocks.removeIf(t -> !coversCode(t));
        if (m.tryCatchBlocks.isEmpty()) return 0;
        var before = routes(m);
        int removed = 0;
        for (int k = 0; k < m.tryCatchBlocks.size(); ) {
            var t = m.tryCatchBlocks.get(k);
            var h = Insns.resolveJump(t.handler);
            if (h == null || h.getOpcode() != ATHROW) { k++; continue; }
            m.tryCatchBlocks.remove(k);
            removed++;
            var add = new ArrayList<TryCatchBlockNode>();
            for (var u : m.tryCatchBlocks) {
                if (!covers(m, u, h)) continue;
                boolean all = isSubtype(type(t), type(u));
                if (all || isSubtype(type(u), type(t))) add.add(new TryCatchBlockNode(t.start, t.end, u.handler, all ? t.type : u.type));
                if (all) break;
            }
            m.tryCatchBlocks.addAll(k, add);
            if (removed > 20000) throw new IllegalStateException("重抛处理器成环 " + m.name + m.desc);
        }
        mergeHandlers(m);
        checkRoutes(m, before);
        return removed;
    }

    private void checkRoutes(MethodNode m, Map<AbstractInsnNode, List<Object>> before) {
        var after = routes(m);
        var all = new HashSet<AbstractInsnNode>(before.keySet());
        all.addAll(after.keySet());
        for (var i : all) {
            if (!Objects.equals(before.get(i), after.get(i))) throw new IllegalStateException("异常去向改变 " + m.name + m.desc + " 指令 " + m.instructions.indexOf(i));
        }
        routesChecked += all.size() * routeTypes.size();
    }

    int routesChecked;

    private static String type(TryCatchBlockNode t) { return t.type == null ? "java/lang/Throwable" : t.type; }

    private final Map<String, Boolean> subtypes = new HashMap<>();

    private boolean isSubtype(String a, String b) {
        return subtypes.computeIfAbsent(a + ">" + b, k -> {
            for (String c = a; c != null; c = jar.find(c).superName) if (c.equals(b)) return true;
            return false;
        });
    }

    private static boolean covers(MethodNode m, TryCatchBlockNode t, AbstractInsnNode i) {
        int k = m.instructions.indexOf(i);
        return m.instructions.indexOf(t.start) <= k && k < m.instructions.indexOf(t.end);
    }

    /** 每条可能抛异常的指令、每种会被区分的异常类型,最终落到哪个处理器(跳过纯重抛)。 */
    private Map<AbstractInsnNode, List<Object>> routes(MethodNode m) {
        var types = new TreeSet<String>(List.of("java/lang/Throwable"));
        for (var t : m.tryCatchBlocks) types.add(type(t));
        var kinds = routeTypes == null ? types : routeTypes;
        if (routeTypes == null) routeTypes = types;
        var result = new IdentityHashMap<AbstractInsnNode, List<Object>>();
        for (var i : m.instructions) {
            if (!Insns.canThrow(i) || i.getOpcode() == ATHROW && m.tryCatchBlocks.stream().noneMatch(t -> covers(m, t, i))) continue;
            var to = new ArrayList<Object>();
            for (String x : kinds) {
                AbstractInsnNode at = i;
                Object dest = "exit";
                for (int guard = 0; ; guard++) {
                    if (guard > 1000) throw new IllegalStateException("异常循环");
                    AbstractInsnNode next = null;
                    for (var t : m.tryCatchBlocks) if (covers(m, t, at) && isSubtype(x, type(t))) { next = Insns.resolveJump(t.handler); break; }
                    if (next == null) break;
                    if (next.getOpcode() != ATHROW) { dest = next; break; }
                    at = next;
                }
                to.add(dest);
            }
            if (to.stream().anyMatch(d -> d != "exit")) result.put(i, to);
        }
        return result;
    }

    private Set<String> routeTypes;

    /** native 提升出的处理器: 只是把异常搬进某个局部变量再跳走的,按 (变量, 目标) 归并,然后合并相邻区间。 */
    void tidyHandlers(Jar jar, String owner, MethodNode m) {
        this.jar = jar;
        var shared = new HashMap<String, LabelNode>();
        for (var t : m.tryCatchBlocks) {
            var i = Insns.resolveJump(t.handler);
            if (!(i instanceof VarInsnNode s) || s.getOpcode() != ASTORE) continue;
            int slot = s.var;
            var n = Insns.resolveJump(s.getNext());
            while (n instanceof VarInsnNode l && l.getOpcode() == ALOAD && l.var == slot
                    && Insns.resolveJump(l.getNext()) instanceof VarInsnNode d && d.getOpcode() == ASTORE && !isRead(m, d.getNext(), slot)) {
                slot = d.var;
                n = Insns.resolveJump(d.getNext());
            }
            var target = Insns.labelBefore(m, n);
            int to = slot;
            t.handler = shared.computeIfAbsent(slot + ">" + m.instructions.indexOf(n) + ">" + System.identityHashCode(n), k -> {
                var label = new LabelNode();
                m.instructions.add(label);
                m.instructions.add(new VarInsnNode(ASTORE, to));
                m.instructions.add(new JumpInsnNode(GOTO, target));
                return label;
            });
        }
        for (var t : m.tryCatchBlocks) growOverSilent(m, t);
        nativeBody = true;
        mergeHandlers(m);
        nativeBody = false;
        routeTypes = null;
        removeUnreachable(m);
        simplifyGotos(m);
    }

    /** 区间两端吸收不可能抛异常的指令(存储、弹栈、跳转等),不改变任何异常的去向。 */
    private static void growOverSilent(MethodNode m, TryCatchBlockNode t) {
        AbstractInsnNode n = t.end, last = null;
        for (; n != null; n = n.getNext()) {
            int op = n.getOpcode();
            if (op < 0) continue;
            if (!(op >= ISTORE && op <= ASTORE || op == POP || op == POP2 || op == GOTO)) break;
            last = n;
        }
        if (last != null) {
            if (!(last.getNext() instanceof LabelNode)) m.instructions.insert(last, new LabelNode());
            t.end = (LabelNode) last.getNext();
        }
        AbstractInsnNode first = null;
        for (n = t.start.getPrevious(); n != null; n = n.getPrevious()) {
            int op = n.getOpcode();
            if (op < 0) continue;
            if (op > ALOAD) break;
            first = n;
        }
        if (first != null) {
            var l = new LabelNode();
            m.instructions.insertBefore(first, l);
            t.start = l;
        }
    }

    /** 合并拆碎的保护区间,删除被同一处理器的更大表项包含的表项。 */
    private void mergeHandlers(MethodNode m) {
        var list = m.tryCatchBlocks;
        boolean changed = true;
        while (changed) {
            changed = false;
            for (int a = 0; a < list.size() && !changed; a++) for (int b = 0; b < list.size() && !changed; b++) {
                var x = list.get(a);
                var y = list.get(b);
                if (a == b || x.handler != y.handler) continue;
                int xs = m.instructions.indexOf(x.start), xe = m.instructions.indexOf(x.end), ys = m.instructions.indexOf(y.start), ye = m.instructions.indexOf(y.end);
                boolean inside = isSubtype(type(x), type(y)) && ys <= xs && xe <= ye;
                boolean joins = !inside && a < b && type(x).equals(type(y)) && (xe <= ys ? !throwsBetween(m, xe, ys) : ye <= xs ? !throwsBetween(m, ye, xs) : true);
                if (!inside && !joins) continue;
                boolean conflict = false;
                for (int k = Math.min(a, b) + 1; k < Math.max(a, b); k++) {
                    var z = list.get(k);
                    if (z.handler == x.handler || !(isSubtype(type(z), type(y)) || isSubtype(type(y), type(z)))) continue;
                    int zs = m.instructions.indexOf(z.start), ze = m.instructions.indexOf(z.end);
                    if (zs < Math.max(xe, inside ? xe : ye) && ze > Math.min(xs, inside ? xs : ys)) conflict = true;
                }
                if (conflict) continue;
                if (joins) {
                    var n = new TryCatchBlockNode(xs <= ys ? x.start : y.start, xe >= ye ? x.end : y.end, y.handler, y.type);
                    list.set(b, n);
                }
                list.remove(a);
                changed = true;
            }
        }
    }

    /** native 方法体里没有做异常检查的字段读写: 对象已知非空(空引用在原机器码里会直接崩溃),夹在同一保护区间之间时视为区间内。 */
    private boolean nativeBody;

    private boolean throwsBetween(MethodNode m, int from, int to) {
        for (int k = from; k < to; k++) {
            var i = m.instructions.get(k);
            if (Insns.canThrow(i) && !(nativeBody && (i.getOpcode() == GETFIELD || i.getOpcode() == PUTFIELD))) return true;
        }
        return false;
    }

    /** 从 from 开始,局部变量 slot 在被覆盖之前是否还会被读取。 */
    private static boolean isRead(MethodNode m, AbstractInsnNode from, int slot) {
        var seen = java.util.Collections.newSetFromMap(new IdentityHashMap<AbstractInsnNode, Boolean>());
        var work = new java.util.ArrayDeque<AbstractInsnNode>();
        if (from != null) work.add(from);
        while (!work.isEmpty()) {
            for (var n = work.pop(); n != null && seen.add(n); n = n.getNext()) {
                for (var t : m.tryCatchBlocks) if (n == t.start) work.add(t.handler);
                if (n instanceof IincInsnNode c && c.var == slot) return true;
                if (n instanceof VarInsnNode v && v.var == slot) {
                    if (v.getOpcode() >= ISTORE) break;
                    return true;
                }
                if (n instanceof JumpInsnNode j) work.add(j.label);
                else if (n instanceof TableSwitchInsnNode s) { work.add(s.dflt); work.addAll(s.labels); }
                else if (n instanceof LookupSwitchInsnNode s) { work.add(s.dflt); work.addAll(s.labels); }
                int op = n.getOpcode();
                if (op == GOTO || op == ATHROW || op >= IRETURN && op <= RETURN || op == TABLESWITCH || op == LOOKUPSWITCH) break;
            }
        }
        return false;
    }

    private static boolean coversCode(TryCatchBlockNode t) {
        for (AbstractInsnNode i = t.start; i != null && i != t.end; i = i.getNext()) if (Insns.canThrow(i)) return true;
        return false;
    }

    private int removeUnreachable(MethodNode m) {
        var before = routes(m);
        var insns = m.instructions.toArray();
        var index = new IdentityHashMap<AbstractInsnNode, Integer>();
        for (int i = 0; i < insns.length; i++) index.put(insns[i], i);
        var live = new BitSet();
        var work = new ArrayDeque<Integer>(List.of(0));
        while (!work.isEmpty()) {
            while (!work.isEmpty()) {
                int i = work.pop();
                if (i >= insns.length || live.get(i)) continue;
                live.set(i);
                var n = insns[i];
                switch (n) {
                    case JumpInsnNode j -> work.push(index.get(j.label));
                    case TableSwitchInsnNode t -> { work.push(index.get(t.dflt)); t.labels.forEach(l -> work.push(index.get(l))); }
                    case LookupSwitchInsnNode t -> { work.push(index.get(t.dflt)); t.labels.forEach(l -> work.push(index.get(l))); }
                    default -> { }
                }
                int op = n.getOpcode();
                boolean ends = op == GOTO || op == ATHROW || op >= IRETURN && op <= RETURN || op == TABLESWITCH || op == LOOKUPSWITCH;
                if (!ends) work.push(i + 1);
            }
            for (var t : m.tryCatchBlocks) {
                int s = index.get(t.start), e = index.get(t.end), h = index.get(t.handler);
                if (live.get(h)) continue;
                for (int k = live.nextSetBit(s); k >= 0 && k < e; k = live.nextSetBit(k + 1)) {
                    if (Insns.canThrow(insns[k])) { work.push(h); break; }
                }
            }
        }
        m.tryCatchBlocks.removeIf(t -> !live.get(index.get(t.handler)));
        int removed = 0;
        for (int i = 0; i < insns.length; i++) {
            if (!live.get(i) && !Insns.isPseudo(insns[i])) { m.instructions.remove(insns[i]); before.remove(insns[i]); removed++; }
        }
        m.tryCatchBlocks.removeIf(t -> !coversCode(t));
        checkRoutes(m, before);
        return removed;
    }
}
