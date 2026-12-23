package deobf;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.*;
import org.objectweb.asm.tree.analysis.*;

/**
 * 还原 {@code <clinit>} 开头的异或字符串。解密前缀由只认白名单指令的解释器求值,不加载目标类;
 * 之后把对字符串字段 / 字符串数组元素的读取替换成常量。
 */
final class StringPass implements Opcodes {
    final List<String> pool = new ArrayList<>(List.of("class\tfield\tindex\tvalue"));
    private static final String LOCAL_ARRAY = "$strings";
    int classes, strings, reads, unresolved;

    void run(Jar jar) throws AnalyzerException {
        for (var c : jar.classes.values()) {
            var clinit = c.methods.stream().filter(m -> m.name.equals("<clinit>")).findFirst().orElse(null);
            if (clinit == null) continue;
            boolean decoder = false;
            for (var i : clinit.instructions) {
                decoder |= i instanceof MethodInsnNode m && m.name.equals("toCharArray") && m.owner.equals("java/lang/String");
            }
            if (decoder) decrypt(c, clinit);
        }
    }

    /** 由 $jnicClinit 初始化的字符串表 (mappings/native-statics.tsv) 在 Java 方法里的读取。a/f.a 是程序自己的数组,由 static-init.json 初始化。 */
    void inlineNative(Jar jar, List<String> statics) throws AnalyzerException {
        var tables = new HashMap<String, Map<String, Object>>();
        for (String l : statics) {
            var p = l.split("\t");
            if (p.length < 4 || !p[2].endsWith("Ljava/lang/String;") || p[0].endsWith("/a/f") && p[1].equals("a")) continue;
            var values = new Object[p.length - 3];
            for (int i = 0; i < values.length; i++) values[i] = new String(java.util.HexFormat.of().parseHex(p[i + 3].substring(1)), java.nio.charset.StandardCharsets.UTF_16LE);
            tables.computeIfAbsent(p[0], k -> new HashMap<>()).put(p[1], p[2].startsWith("[") ? values : values[0]);
            for (int i = 0; i < values.length; i++) pool.add(p[0] + "\t" + p[1] + "\t" + i + "\t" + Insns.escapeTsv((String) values[i]));
        }
        for (var e : tables.entrySet()) {
            var owner = jar.classes.get(e.getKey());
            var remaining = new HashMap<String, Integer>();
            for (var m : owner.methods) if (m.instructions.size() > 0) inline(owner, m, e.getValue(), remaining);
            if (!remaining.isEmpty()) throw new IllegalStateException("原生字符串表未完全内联: " + owner.name + " " + remaining);
        }
    }

    private void decrypt(ClassNode owner, MethodNode clinit) throws AnalyzerException {
        var vm = new Evaluator(owner.name);
        AbstractInsnNode resume = vm.run(clinit);
        if (resume == null) {
            var at = vm.stoppedAt;
            throw new IllegalStateException("没有解出字符串: " + owner.name + ",停在 opcode " + at.getOpcode()
                    + (at instanceof FieldInsnNode f ? " " + f.owner + "." + f.name + ":" + f.desc : ""));
        }
        classes++;

        // 删除解密前缀: 从头到 resume 的所有指令。前缀之外不得有跳回前缀的分支。
        for (AbstractInsnNode i = clinit.instructions.getFirst(); i != resume; ) {
            var next = i.getNext();
            if (!(i instanceof LabelNode)) clinit.instructions.remove(i);
            i = next;
        }
        // 只存在于局部变量里的字符串数组: 用占位字段引入,随后统一内联
        for (int slot = 0; slot < vm.liveArrays.length; slot++) {
            if (vm.liveArrays[slot] == null) continue;
            String name = LOCAL_ARRAY + slot;
            vm.fields.put(name, vm.liveArrays[slot]);
            clinit.instructions.insertBefore(resume, new FieldInsnNode(GETSTATIC, owner.name, name, "[Ljava/lang/String;"));
            clinit.instructions.insertBefore(resume, new VarInsnNode(ASTORE, slot));
        }
        absorbArrayFields(owner, clinit, vm.fields);
        for (var m : owner.methods) {
            for (var i : m.instructions) {
                if (i instanceof FieldInsnNode f && f.getOpcode() == PUTSTATIC && f.owner.equals(owner.name)
                        && vm.fields.containsKey(f.name)) {
                    throw new IllegalStateException("字符串字段在前缀之外被改写: " + owner.name + "." + f.name);
                }
            }
        }
        for (var e : vm.fields.entrySet()) {
            if (e.getKey().startsWith(LOCAL_ARRAY) && vm.fields.entrySet().stream()
                    .anyMatch(o -> o != e && o.getValue() == e.getValue() && !o.getKey().startsWith(LOCAL_ARRAY))) continue;
            Object v = e.getValue();
            Object[] values = v instanceof Object[] a ? a : new Object[] {v};
            for (int i = 0; i < values.length; i++) {
                strings++;
                pool.add(owner.name + "\t" + e.getKey() + "\t" + i + "\t" + Insns.escapeTsv(String.valueOf(values[i])));
            }
        }
        var remaining = new HashMap<String, Integer>();
        for (var m : owner.methods) if (m.instructions.size() > 0) inline(owner, m, vm.fields, remaining);
        for (var name : vm.fields.keySet()) {
            if (remaining.containsKey(name)) {
                unresolved += remaining.get(name);
                System.out.println("  未内联的字符串字段 " + owner.name + "." + name + " x" + remaining.get(name));
            } else {
                owner.fields.removeIf(f -> f.name.equals(name) && f.desc.endsWith("Ljava/lang/String;"));
            }
        }
    }

    /** {@code FIELD = 局部数组} 形式的赋值: 字段与局部数组是同一份常量,登记后删掉赋值。 */
    private static void absorbArrayFields(ClassNode owner, MethodNode clinit, Map<String, Object> fields) {
        var frames = FlowPass.sources(owner.name, clinit);
        var insns = clinit.instructions.toArray();
        var frameOf = new HashMap<AbstractInsnNode, Frame<SourceValue>>();
        for (int k = 0; k < insns.length; k++) frameOf.put(insns[k], frames[k]);
        for (var i : insns) {
            if (!(i instanceof FieldInsnNode f) || f.getOpcode() != PUTSTATIC || !f.owner.equals(owner.name)
                    || !f.desc.equals("[Ljava/lang/String;") || frameOf.get(i) == null) continue;
            var fr = frameOf.get(i);
            Object array = arrayOf(owner, fr.getStack(fr.getStackSize() - 1), frameOf, fields, 0);
            var load = Insns.prevReal(i, null);
            if (array == null || load.getOpcode() != ALOAD) continue;
            fields.put(f.name, array);
            clinit.instructions.remove(load);
            clinit.instructions.remove(i);
        }
    }

    private void inline(ClassNode owner, MethodNode m, Map<String, Object> fields, Map<String, Integer> remaining)
            throws AnalyzerException {
        for (var i : m.instructions.toArray()) {
            if (i instanceof FieldInsnNode f && f.getOpcode() == GETSTATIC && f.owner.equals(owner.name)
                    && fields.get(f.name) instanceof String s && f.desc.equals("Ljava/lang/String;")) {
                m.instructions.set(i, new LdcInsnNode(s));
                reads++;
            }
        }
        // 数组元素: 数组可能先存进局部变量再用
        var frames = new Analyzer<>(new SourceInterpreter()).analyze(owner.name, m);
        var insns = m.instructions.toArray();
        var frameOf = new HashMap<AbstractInsnNode, Frame<SourceValue>>();
        for (int k = 0; k < insns.length; k++) frameOf.put(insns[k], frames[k]);
        for (var i : insns) {
            if (i.getOpcode() != AALOAD || frameOf.get(i) == null) continue;
            var f = frameOf.get(i);
            Object array = arrayOf(owner, f.getStack(f.getStackSize() - 2), frameOf, fields, 0);
            var index = f.getStack(f.getStackSize() - 1).insns;
            Integer n = index.size() == 1 ? Insns.intConst(index.iterator().next()) : null;
            if (!(array instanceof Object[] values) || n == null) continue;
            m.instructions.insertBefore(i, new InsnNode(POP2));
            m.instructions.set(i, new LdcInsnNode(values[n]));
            reads++;
        }
        dropDeadArrayLoads(owner, m, fields);
        for (var i : m.instructions) {
            if (i instanceof FieldInsnNode f && f.getOpcode() == GETSTATIC && f.owner.equals(owner.name)
                    && fields.containsKey(f.name) && f.desc.endsWith("Ljava/lang/String;")) {
                remaining.merge(f.name, 1, Integer::sum);
            }
        }
    }

    private static Object arrayOf(ClassNode owner, SourceValue value, Map<AbstractInsnNode, Frame<SourceValue>> frames,
                                  Map<String, Object> fields, int depth) {
        Object result = null;
        for (var src : value.insns) {
            Object one = null;
            if (src instanceof FieldInsnNode f && f.getOpcode() == GETSTATIC && f.owner.equals(owner.name)
                    && f.desc.equals("[Ljava/lang/String;")) {
                one = fields.get(f.name);
            } else if (src instanceof VarInsnNode v && depth < 8 && frames.get(src) != null) {
                var fr = frames.get(src);
                one = arrayOf(owner, v.getOpcode() == ASTORE ? fr.getStack(fr.getStackSize() - 1) : fr.getLocal(v.var),
                        frames, fields, depth + 1);
            }
            if (one == null || result != null && result != one) return null;
            result = one;
        }
        return result;
    }

    /** 数组局部变量若已没有读取,连同 GETSTATIC 一起删掉。 */
    private static void dropDeadArrayLoads(ClassNode owner, MethodNode m, Map<String, Object> fields) {
        FlowPass.removePops(m);
        boolean changed = true;
        while (changed) {
            changed = false;
            var frames = FlowPass.sources(owner.name, m);
            var insns = m.instructions.toArray();
            var used = new java.util.HashSet<AbstractInsnNode>();
            for (int k = 0; k < insns.length; k++) {
                if (frames[k] != null && insns[k] instanceof VarInsnNode v && v.getOpcode() == ALOAD) {
                    used.addAll(frames[k].getLocal(v.var).insns);
                }
            }
            for (var i : insns) {
                if (!(i instanceof VarInsnNode v) || v.getOpcode() != ASTORE || used.contains(i)) continue;
                var p = Insns.prevReal(i, null);
                if (p instanceof FieldInsnNode f && f.getOpcode() == GETSTATIC && f.owner.equals(owner.name)
                        && fields.containsKey(f.name)) {
                    m.instructions.remove(p);
                    m.instructions.remove(i);
                    changed = true;
                }
            }
        }
    }

    /**
     * 具体值解释器,遇到不认识的指令即停。解密器代码排在前缀末尾,必须被 GOTO 跳过,
     * 所以前缀的终点就是"最后一次解密之后、栈为空时执行的第一个 GOTO"的目标。
     */
    private static final class Evaluator {
        final Map<String, Object> fields = new java.util.LinkedHashMap<>();
        Object[][] liveArrays = new Object[0][];
        private final Map<String, Object> pending = new java.util.LinkedHashMap<>();
        private final String owner;
        private final Object[] locals = new Object[64];
        private final Deque<Object> stack = new ArrayDeque<>();
        private AbstractInsnNode resume;
        private boolean decoded;
        private AbstractInsnNode stoppedAt;

        Evaluator(String owner) {
            this.owner = owner;
        }

        private int popInt() {
            return ((Number) stack.pop()).intValue();
        }

        AbstractInsnNode run(MethodNode m) {
            AbstractInsnNode i = m.instructions.getFirst();
            for (long steps = 0; i != null && steps < 200_000_000L; steps++) {
                if (i.getOpcode() < 0) {
                    i = i.getNext();
                    continue;
                }
                AbstractInsnNode next = step(i);
                if (next == null) {
                    stoppedAt = i;
                    return resume;
                }
                i = next;
            }
            return resume;
        }

        private AbstractInsnNode step(AbstractInsnNode i) {
            int op = i.getOpcode();
            Integer c = Insns.intConst(i);
            if (c != null) {
                stack.push(c);
                return i.getNext();
            }
            switch (op) {
                case LDC -> {
                    if (!(((LdcInsnNode) i).cst instanceof String s)) return null;
                    stack.push(s);
                }
                case ILOAD, ALOAD -> stack.push(locals[((VarInsnNode) i).var]);
                case ISTORE, ASTORE -> locals[((VarInsnNode) i).var] = stack.pop();
                case IINC -> {
                    var n = (IincInsnNode) i;
                    locals[n.var] = ((Number) locals[n.var]).intValue() + n.incr;
                }
                case POP -> stack.pop();
                case POP2 -> { stack.pop(); stack.pop(); }
                case DUP -> stack.push(stack.peek());
                case SWAP -> { var a = stack.pop(); var b = stack.pop(); stack.push(a); stack.push(b); }
                case DUP_X1 -> { var a = stack.pop(); var b = stack.pop(); stack.push(a); stack.push(b); stack.push(a); }
                case DUP_X2 -> {
                    var a = stack.pop(); var b = stack.pop(); var d = stack.pop();
                    stack.push(a); stack.push(d); stack.push(b); stack.push(a);
                }
                case DUP2 -> { var a = stack.pop(); var b = stack.peek(); stack.push(a); stack.push(b); stack.push(a); }
                case IADD -> { int b = popInt(); stack.push(popInt() + b); }
                case ISUB -> { int b = popInt(); stack.push(popInt() - b); }
                case IREM -> { int b = popInt(); stack.push(popInt() % b); }
                case IXOR -> { int b = popInt(); stack.push(popInt() ^ b); }
                case I2C -> stack.push((int) (char) popInt());
                case ARRAYLENGTH -> stack.push(stack.peek() instanceof char[] a ? pop(a.length) : pop(((Object[]) stack.peek()).length));
                case CALOAD -> { int n = popInt(); stack.push((int) ((char[]) stack.pop())[n]); }
                case CASTORE -> { int v = popInt(); int n = popInt(); ((char[]) stack.pop())[n] = (char) v; }
                case AALOAD -> { int n = popInt(); stack.push(((Object[]) stack.pop())[n]); }
                case GETSTATIC -> {
                    var f = (FieldInsnNode) i;
                    if (!f.owner.equals(owner) || !pending.containsKey(f.name) || resume != null) return null;
                    stack.push(pending.get(f.name));
                }
                case AASTORE -> { var v = stack.pop(); int n = popInt(); ((Object[]) stack.pop())[n] = v; }
                case ANEWARRAY -> {
                    if (!((TypeInsnNode) i).desc.equals("java/lang/String")) return null;
                    stack.push(new Object[popInt()]);
                }
                case NEW -> {
                    if (!((TypeInsnNode) i).desc.equals("java/lang/String")) return null;
                    stack.push(new StringBuilder());
                }
                case GOTO -> {
                    if (decoded && stack.isEmpty() && resume == null) {
                        resume = ((JumpInsnNode) i).label;
                        fields.putAll(pending);
                        liveArrays = new Object[locals.length][];
                        for (int k = 0; k < locals.length; k++) {
                            if (locals[k] instanceof Object[] a) liveArrays[k] = a;
                        }
                    }
                    return ((JumpInsnNode) i).label;
                }
                case IFEQ, IFNE, IFLT, IFGE, IFGT, IFLE -> {
                    int v = popInt();
                    boolean t = switch (op) {
                        case IFEQ -> v == 0; case IFNE -> v != 0; case IFLT -> v < 0;
                        case IFGE -> v >= 0; case IFGT -> v > 0; default -> v <= 0;
                    };
                    return t ? ((JumpInsnNode) i).label : i.getNext();
                }
                case IF_ICMPEQ, IF_ICMPNE, IF_ICMPLT, IF_ICMPGE, IF_ICMPGT, IF_ICMPLE -> {
                    int b = popInt(), a = popInt();
                    boolean t = switch (op) {
                        case IF_ICMPEQ -> a == b; case IF_ICMPNE -> a != b; case IF_ICMPLT -> a < b;
                        case IF_ICMPGE -> a >= b; case IF_ICMPGT -> a > b; default -> a <= b;
                    };
                    return t ? ((JumpInsnNode) i).label : i.getNext();
                }
                case TABLESWITCH -> {
                    var t = (TableSwitchInsnNode) i;
                    int v = popInt();
                    return v < t.min || v > t.max ? t.dflt : t.labels.get(v - t.min);
                }
                case LOOKUPSWITCH -> {
                    var t = (LookupSwitchInsnNode) i;
                    int k = t.keys.indexOf(popInt());
                    return k < 0 ? t.dflt : t.labels.get(k);
                }
                case INVOKEVIRTUAL, INVOKESPECIAL -> {
                    if (!invoke((MethodInsnNode) i)) return null;
                }
                case PUTSTATIC -> {
                    var f = (FieldInsnNode) i;
                    if (!f.owner.equals(owner) || !f.desc.endsWith("Ljava/lang/String;")) return null;
                    pending.put(f.name, stack.pop());
                }
                default -> { return null; }
            }
            return i.getNext();
        }

        private int pop(int value) {
            stack.pop();
            return value;
        }

        private boolean invoke(MethodInsnNode m) {
            if (!m.owner.equals("java/lang/String")) return false;
            switch (m.name + m.desc) {
                case "toCharArray()[C" -> stack.push(((String) stack.pop()).toCharArray());
                case "length()I" -> stack.push(((String) stack.pop()).length());
                case "charAt(I)C" -> { int n = popInt(); stack.push((int) ((String) stack.pop()).charAt(n)); }
                case "substring(II)Ljava/lang/String;" -> {
                    int e = popInt(), b = popInt();
                    stack.push(((String) stack.pop()).substring(b, e));
                }
                case "intern()Ljava/lang/String;" -> {
                    decoded = true;
                    resume = null; // 又解了一条,之前的候选终点作废
                }
                case "<init>([C)V" -> {
                    String s = new String((char[]) stack.pop());
                    Object ref = stack.pop();
                    var rest = new ArrayList<Object>();
                    for (var o : stack) rest.add(o == ref ? s : o);
                    stack.clear();
                    for (int k = rest.size() - 1; k >= 0; k--) stack.push(rest.get(k));
                }
                default -> { return false; }
            }
            return true;
        }
    }
}
