import java.io.*;
import java.lang.reflect.*;
import java.util.*;
import java.util.function.*;
import org.objectweb.asm.*;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.*;

/**
 * 差分用例: 先用还原代码跑真实资源的场景并录制每个原生方法的入参,再按分支覆盖率筛选并变异;
 * 每个用例把同一份入参深拷贝两份,分别交给原生机器码与还原代码,最后逐字段、逐比特比较返回值、异常与对象状态。
 */
public final class Cases {
    static final String MOD = "dev/nachoneko/blockdelta/";
    static final class Method_ { String owner, name, desc; boolean isStatic; int first, blocks, seen; java.lang.reflect.Method m; final List<Object[]> raw = new ArrayList<>(); final List<Object[]> picked = new ArrayList<>(); final BitSet covered = new BitSet(); }

    static final List<Method_> methods = new ArrayList<>();
    static final Map<String, Integer> index = new HashMap<>();
    static boolean[] hits = new boolean[1 << 16];
    static int nextProbe;
    static long steps, stepLimit = Long.MAX_VALUE;
    static boolean recording;
    static Random random = new Random(26_3);

    static void load(java.nio.file.Path bindings) throws IOException {
        for (String l : java.nio.file.Files.readAllLines(bindings)) {
            var p = l.split("\t");
            if (!p[0].startsWith("dev/") || p[1].startsWith("$jnic")) continue;
            var m = new Method_(); m.owner = p[0]; m.name = p[1]; m.desc = p[2];
            index.put(p[0] + "." + p[1] + p[2], methods.size());
            methods.add(m);
        }
    }

    // ---- 插桩 ----
    static byte[] instrument(byte[] b) {
        var node = new ClassNode();
        new ClassReader(b).accept(node, 0);
        var old = JniHost.loader.originalClass(node.name); // 原生代码仍会读写还原时删掉的混淆标志与字符串表字段,只在测试里补回
        if (old != null) for (var f : old.fields) if (node.fields.stream().noneMatch(g -> g.name.equals(f.name) && g.desc.equals(f.desc))) { f.value = null; node.fields.add(f); }
        node.recordComponents = null;
        node.permittedSubclasses = null;
        for (var f : node.fields) f.access &= ~Opcodes.ACC_FINAL;
        if ((node.access & Opcodes.ACC_INTERFACE) == 0) { // 供 invokedynamic 使用的完整权限 Lookup
            var l = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "$lookup", "()Ljava/lang/invoke/MethodHandles$Lookup;", null, null);
            l.instructions.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/invoke/MethodHandles", "lookup", l.desc, false));
            l.instructions.add(new InsnNode(Opcodes.ARETURN));
            node.methods.add(l);
        }
        for (var m : node.methods) {
            if (node.name.equals(MOD + "config/RenderQuality") && m.name.equals("current")) { // 真实现会读配置文件;固定为 HIGH
                m.instructions.clear(); m.tryCatchBlocks.clear();
                m.instructions.add(new FieldInsnNode(Opcodes.GETSTATIC, node.name, "HIGH", "L" + node.name + ";"));
                m.instructions.add(new InsnNode(Opcodes.ARETURN));
            }
            Integer id = index.get(node.name + "." + m.name + m.desc);
            if (id == null) continue;
            var info = methods.get(id);
            info.isStatic = (m.access & Opcodes.ACC_STATIC) != 0;
            info.first = nextProbe;
            boolean start = true;
            for (var i : m.instructions.toArray()) {
                if (i instanceof LabelNode || i instanceof JumpInsnNode) { start = true; continue; }
                if (i.getOpcode() < 0 || !start) continue;
                start = false;
                var l = new InsnList();
                l.add(new LdcInsnNode(nextProbe++));
                l.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "Cases", "hit", "(I)V", false));
                m.instructions.insertBefore(i, l);
            }
            info.blocks = nextProbe - info.first;
            var e = new InsnList();
            var args = Type.getArgumentTypes(m.desc);
            e.add(new LdcInsnNode(id));
            e.add(new LdcInsnNode(args.length + 1));
            e.add(new TypeInsnNode(Opcodes.ANEWARRAY, "java/lang/Object"));
            int local = 0;
            if (!info.isStatic) { e.add(new InsnNode(Opcodes.DUP)); e.add(new InsnNode(Opcodes.ICONST_0)); e.add(new VarInsnNode(Opcodes.ALOAD, local++)); e.add(new InsnNode(Opcodes.AASTORE)); }
            for (int k = 0; k < args.length; k++) {
                e.add(new InsnNode(Opcodes.DUP)); e.add(new LdcInsnNode(k + 1)); e.add(new VarInsnNode(args[k].getOpcode(Opcodes.ILOAD), local));
                String w = switch (args[k].getSort()) { case Type.BOOLEAN -> "java/lang/Boolean"; case Type.INT -> "java/lang/Integer"; case Type.FLOAT -> "java/lang/Float"; case Type.DOUBLE -> "java/lang/Double"; case Type.LONG -> "java/lang/Long"; case Type.OBJECT, Type.ARRAY -> null; default -> throw new IllegalStateException(m.desc); };
                if (w != null) e.add(new MethodInsnNode(Opcodes.INVOKESTATIC, w, "valueOf", "(" + args[k].getDescriptor() + ")L" + w + ";", false));
                e.add(new InsnNode(Opcodes.AASTORE)); local += args[k].getSize();
            }
            e.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "Cases", "enter", "(I[Ljava/lang/Object;)V", false));
            m.instructions.insert(e);
        }
        var w = new FrameWriter();
        node.accept(w);
        return w.toByteArray();
    }

    /**
     * 插入探针会移动 new 指令的位置。若该位置同时是栈帧里的 uninitialized 引用点，只重算 maxs 会留下旧偏移；
     * 因此插桩后用 COMPUTE_FRAMES 重算全部栈帧，类型层级来自待测 jar 与当前类路径。
     */
    static final class FrameWriter extends ClassWriter {
        FrameWriter() { super(ClassWriter.COMPUTE_FRAMES); }
        @Override protected String getCommonSuperClass(String a, String b) {
            try { return commonSuper(a, b); } catch (Throwable e) { return "java/lang/Object"; }
        }
    }

    static String[] supers(String n) {
        byte[] b = JniHost.loader.classes.get(n);
        if (b != null) {
            ClassNode c = new ClassNode();
            new ClassReader(b).accept(c, ClassReader.SKIP_CODE | ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
            var list = new ArrayList<String>();
            if (c.superName != null) list.add(c.superName);
            list.addAll(c.interfaces);
            if ((c.access & Opcodes.ACC_INTERFACE) != 0) list.add("#interface");
            return list.toArray(String[]::new);
        }
        try {
            Class<?> k = Class.forName(n.replace('/', '.'), false, JniHost.class.getClassLoader());
            var list = new ArrayList<String>();
            if (k.getSuperclass() != null) list.add(k.getSuperclass().getName().replace('.', '/'));
            for (Class<?> i : k.getInterfaces()) list.add(i.getName().replace('.', '/'));
            if (k.isInterface()) list.add("#interface");
            return list.toArray(String[]::new);
        } catch (Throwable e) { return null; }
    }

    static boolean isInterface(String n) {
        String[] s = supers(n);
        return s != null && s.length > 0 && s[s.length - 1].equals("#interface");
    }

    static boolean assignable(String sup, String sub) {
        if (sup.equals(sub) || sup.equals("java/lang/Object")) return true;
        var q = new ArrayDeque<String>(); var seen = new HashSet<String>();
        q.add(sub);
        while (!q.isEmpty()) {
            String c = q.poll();
            if (c == null || !seen.add(c)) continue;
            if (c.equals(sup)) return true;
            String[] s = supers(c);
            if (s == null) return false;
            for (String x : s) if (x != null && !x.equals("#interface")) q.add(x);
        }
        return false;
    }

    static String commonSuper(String a, String b) {
        if (a.equals(b)) return a;
        if (isInterface(a) || isInterface(b)) return "java/lang/Object";
        if (assignable(a, b)) return a;
        if (assignable(b, a)) return b;
        String c = a;
        for (int k = 0; k < 64; k++) {
            String[] s = supers(c);
            if (s == null || s.length == 0 || s[0] == null || s[0].equals("#interface")) break;
            c = s[0];
            if (assignable(c, b)) return c;
        }
        return "java/lang/Object";
    }

    public static void hit(int id) { hits[id] = true; if (++steps > stepLimit) throw new StepLimit(); }
    static final class StepLimit extends Error { }

    public static void enter(int id, Object[] args) {
        if (!recording) return;
        var m = methods.get(id);
        int n = m.seen++;
        int slot = n < 80 ? n : random.nextInt(n + 1);
        if (slot >= 80) return;
        recording = false;
        try {
            var c = (Object[]) new Copy().of(args);
            if (slot < m.raw.size()) m.raw.set(slot, c); else m.raw.add(c);
        } catch (Exception e) { throw new IllegalStateException(e); } finally { recording = true; }
    }

    /** 异常文案由 JVM 自动生成(空指针、越界)时只比较类型;原生端抛出的是无文案或固定文案。 */
    static boolean implicit(Throwable a, Throwable b) { return a.getClass() == b.getClass() && (a instanceof NullPointerException || a instanceof ArrayIndexOutOfBoundsException || a instanceof NegativeArraySizeException || a instanceof ClassCastException) && (a.getMessage() == null || b.getMessage() == null); }

    // ---- 对象图 ----
    static boolean shared(Object o) {
        Class<?> c = o.getClass();
        if (o instanceof String || o instanceof Number && c.getName().startsWith("java.lang.") || o instanceof Boolean || o instanceof Character || o instanceof Enum || o instanceof Class || c.isHidden() || c.isSynthetic()) return true;
        if (o instanceof byte[] b && b.length > 1 << 16) return true; // 资源文件的只读缓冲区
        String n = c.getName().replace('.', '/');
        if (n.startsWith("java/util/concurrent/locks") || n.startsWith("java/lang/") && !(o instanceof Throwable) || n.startsWith("java/nio/") || n.startsWith("jdk/internal/")) return true;
        return n.equals(MOD + "a/c") || n.equals(MOD + "g/q") || n.equals(MOD + "g/l") || n.equals(MOD + "g/H") || n.equals(MOD + "g/L") || n.equals(MOD + "j") || n.startsWith("com/google/gson/");
    }

    static final Map<Class<?>, Field[]> fields = new HashMap<>();
    static Field[] fields(Class<?> c) {
        var r = fields.get(c);
        if (r == null) {
            var l = new ArrayList<Field>();
            for (Class<?> k = c; k != null && k != Object.class && k != Throwable.class; k = k.getSuperclass()) for (var f : k.getDeclaredFields()) if (!Modifier.isStatic(f.getModifiers())) { f.setAccessible(true); l.add(f); }
            fields.put(c, r = l.toArray(Field[]::new));
        }
        return r;
    }

    static final sun.misc.Unsafe UNSAFE;
    static { try { var f = sun.misc.Unsafe.class.getDeclaredField("theUnsafe"); f.setAccessible(true); UNSAFE = (sun.misc.Unsafe) f.get(null); } catch (Exception e) { throw new ExceptionInInitializerError(e); } }

    static final class Copy {
        final IdentityHashMap<Object, Object> done = new IdentityHashMap<>();
        Object of(Object o) throws Exception {
            if (o == null || shared(o)) return o;
            Object r = done.get(o);
            if (r != null) return r;
            Class<?> c = o.getClass();
            if (c.isArray()) {
                int n = Array.getLength(o);
                r = Array.newInstance(c.componentType(), n);
                done.put(o, r);
                if (c.componentType().isPrimitive()) System.arraycopy(o, 0, r, 0, n);
                else for (int i = 0; i < n; i++) Array.set(r, i, of(Array.get(o, i)));
                return r;
            }
            if (o instanceof Throwable) return o;
            r = UNSAFE.allocateInstance(c);
            done.put(o, r);
            for (var f : fields(c)) f.set(r, f.getType().isPrimitive() ? f.get(o) : of(f.get(o)));
            return r;
        }
    }

    static final class Diff {
        final IdentityHashMap<Object, Object> pair = new IdentityHashMap<>(), back = new IdentityHashMap<>();
        String of(Object a, Object b, String at) throws Exception {
            var stack = new ArrayDeque<Object[]>();
            stack.push(new Object[]{a, b, at});
            while (!stack.isEmpty()) {
                var t = stack.pop(); a = t[0]; b = t[1]; at = (String) t[2];
                if (a == b) continue;
                if (a == null || b == null) return at + ": 原生=" + show(a) + " 还原=" + show(b);
                if (a instanceof JniHost.Alloc) return at + ": 原生对象未初始化";
                Class<?> c = a.getClass();
                if (c.isHidden() && b.getClass().isHidden()) {
                    if (!Arrays.equals(c.getInterfaces(), b.getClass().getInterfaces())) return at + ": lambda 接口不同";
                } else if (c != b.getClass()) return at + ": 类型 原生=" + c + " 还原=" + b.getClass();
                if (a instanceof String || a instanceof Boolean || a instanceof Number && c.getName().startsWith("java.lang.") || a instanceof Character) {
                    boolean same = a instanceof Float f ? Float.floatToRawIntBits(f) == Float.floatToRawIntBits((Float) b) : a instanceof Double d ? Double.doubleToRawLongBits(d) == Double.doubleToRawLongBits((Double) b) : a.equals(b);
                    if (!same && !(a instanceof Float f && f.isNaN() && ((Float) b).isNaN()) && !(a instanceof Double d && d.isNaN() && ((Double) b).isNaN())) return at + ": 原生=" + show(a) + " 还原=" + show(b);
                    continue;
                }
                if (a instanceof Enum || a instanceof Class) return at + ": 原生=" + a + " 还原=" + b;
                Object p = pair.put(a, b), q = back.put(b, a);
                if (p != null || q != null) { if (p != b || q != a) return at + ": 引用关系不同"; continue; }
                if (a instanceof Throwable x) {
                    var y = (Throwable) b;
                    if (!Objects.equals(x.getMessage(), y.getMessage()) && !implicit(x, y)) return at + ": 异常信息 原生=" + x + " 还原=" + y;
                    stack.push(new Object[]{x.getCause(), y.getCause(), at + ".cause"});
                    stack.push(new Object[]{x.getSuppressed(), y.getSuppressed(), at + ".suppressed"});
                    continue;
                }
                if (c.isArray()) {
                    int n = Array.getLength(a);
                    if (n != Array.getLength(b)) return at + ": 长度 原生=" + n + " 还原=" + Array.getLength(b);
                    if (a instanceof float[] f && Arrays.equals(f, (float[]) b) || a instanceof int[] i && Arrays.equals(i, (int[]) b) || a instanceof byte[] e && Arrays.equals(e, (byte[]) b)) continue;
                    for (int i = n - 1; i >= 0; i--) stack.push(new Object[]{Array.get(a, i), Array.get(b, i), at + "[" + i + "]"});
                    continue;
                }
                if (a instanceof IdentityHashMap || c.getName().startsWith("java.lang.ref")) continue;
                for (var f : fields(c)) stack.push(new Object[]{f.get(a), f.get(b), at + "." + f.getName()});
            }
            return null;
        }
        static String show(Object o) {
            if (o == null) return "null";
            String s = o instanceof Float f ? f + "#" + Integer.toHexString(Float.floatToRawIntBits(f)) : o instanceof Double d ? d + "#" + Long.toHexString(Double.doubleToRawLongBits(d)) : o instanceof String || o instanceof Number || o instanceof Boolean || o instanceof Throwable ? o.toString() : o.getClass().getSimpleName();
            return s.length() > 160 ? s.substring(0, 160) : s;
        }
    }

    // ---- 执行 ----
    static Object call(Method_ m, Object[] a) throws Throwable {
        if (m.m == null) { m.m = (java.lang.reflect.Method) JniHost.find(JniHost.type(m.owner), m.name, m.desc, false); m.m.setAccessible(true); }
        steps = 0; stepLimit = 30_000_000;
        try { return m.m.invoke(a[0], Arrays.copyOfRange(a, 1, a.length)); }
        catch (InvocationTargetException e) { throw e.getCause(); }
        finally { stepLimit = Long.MAX_VALUE; }
    }

    static BitSet cover(Method_ m, Object[] args) throws Exception {
        var a = (Object[]) new Copy().of(args);
        Arrays.fill(hits, m.first, m.first + m.blocks, false);
        try { call(m, a); } catch (StepLimit | OutOfMemoryError e) { return null; } catch (Throwable e) { }
        var r = new BitSet();
        for (int i = 0; i < m.blocks; i++) if (hits[m.first + i]) r.set(i);
        return r;
    }

    static final List<String> words = new ArrayList<>(List.of("", "idle", "walk", "run", "sprint", "equip", "attack1", "attack2", "inspect", "drawn", "sheathed", "normal", "medical_idle", "medical_equip", "inspect_special", "equip_special", "w15", "w06", "m7", "unarmed", "common/walk_f", "jump", "prone_idle", "swim_f", "textures/x", "sounds.json", "common/idle", "root", "none", "f", "../x", "sprint_enter", "sprint_exit", "movement_reference"));

    static Object mutate(Object o, Class<?> type, int depth) throws Exception {
        if (type == boolean.class || o instanceof Boolean) return !(Boolean) o;
        if (type == double.class || o instanceof Double) { double d = (Double) o; double[] c = {0, -0.0, 1, -1, d * 0.5, d + 0.05, d - 0.05, d + 1, d * 4, -d, Double.NaN, Double.POSITIVE_INFINITY, random.nextDouble() * 4 - 1, random.nextGaussian() * 0.05, 1e9}; return c[random.nextInt(c.length)]; }
        if (type == float.class || o instanceof Float) { float d = (Float) o; float[] c = {0, -0.0F, 1, -1, d * 0.5F, d + 0.1F, -d, Float.NaN, Float.NEGATIVE_INFINITY, random.nextFloat() * 4 - 1, random.nextFloat()}; return c[random.nextInt(c.length)]; }
        if (type == int.class || o instanceof Integer) { int[] c = {0, 1, -1, (Integer) o + 1, (Integer) o - 1, random.nextInt(8), 1 << 20, Integer.MAX_VALUE}; return c[random.nextInt(c.length)]; }
        if (type == String.class || o instanceof String) return random.nextInt(12) == 0 ? null : words.get(random.nextInt(words.size()));
        if (o == null || random.nextInt(14) == 0) return null;
        if (o instanceof byte[] b) { if (b.length > 0) b[random.nextInt(Math.min(b.length, 64))] = (byte) random.nextInt(); return o; }
        if (o.getClass().isArray()) {
            int n = Array.getLength(o);
            if (n == 0) return o;
            int i = random.nextInt(n);
            Class<?> ct = o.getClass().componentType();
            Object e = mutate(Array.get(o, i), ct, depth + 1);
            if (e == null ? !ct.isPrimitive() : ct.isPrimitive() || ct.isInstance(e)) Array.set(o, i, e);
            return o;
        }
        if (shared(o)) return o;
        if (o instanceof List<?> l && random.nextInt(3) == 0) { var n = new ArrayList<Object>(l); if (!n.isEmpty()) { if (random.nextBoolean()) n.remove(n.size() - 1); else n.add(n.get(0)); } return random.nextInt(4) == 0 ? new ArrayList<>() : n; }
        if (depth > 4) return o;
        var fs = fields(o.getClass());
        if (fs.length == 0) return o;
        var f = fs[random.nextInt(fs.length)];
        Object v = f.get(o), n = mutate(v, f.getType(), depth + 1);
        if (n == null && f.getType().isPrimitive()) return o;
        if (n != null && !f.getType().isPrimitive() && !f.getType().isInstance(n)) return o;
        boolean jdk = o.getClass().getName().startsWith("java.");
        if (jdk && n != v && !(v != null && n != null && n.getClass() == v.getClass() && n.getClass().getName().startsWith("dev."))) return o;  // 不破坏集合的内部不变式
        f.set(o, n);
        return o;
    }

    static void pick(Method_ m, int budgetMs, int extra) throws Exception {
        long end = System.nanoTime() + budgetMs * 1_000_000L;
        for (var a : m.raw) {
            var c = cover(m, a);
            if (c == null) continue;
            var n = (BitSet) c.clone(); n.andNot(m.covered);
            if (!n.isEmpty()) { m.covered.or(c); m.picked.add(a); }
        }
        for (int i = 0; i < extra && i < m.raw.size(); i++) { var a = m.raw.get(random.nextInt(m.raw.size())); if (!m.picked.contains(a)) m.picked.add(a); }
        var types = Type.getArgumentTypes(m.desc);
        var kept = new ArrayList<Object[]>();
        while (System.nanoTime() < end && !m.raw.isEmpty()) {
            boolean deep = !m.picked.isEmpty() && random.nextInt(3) > 0;
            var a = (Object[]) new Copy().of(deep ? m.picked.get(random.nextInt(m.picked.size())) : m.raw.get(random.nextInt(m.raw.size())));
            for (int k = 1 + random.nextInt(3); k > 0; k--) {
                int i = random.nextInt(a.length);
                if (i == 0 && a[0] == null) i = a.length - 1;
                if (i == 0) { mutate(a[0], Object.class, 0); continue; }
                Class<?> t = JniHost.desc(types[i - 1].getDescriptor());
                Object v = mutate(a[i], t, 0);
                if (v == null && t.isPrimitive() || v != null && !t.isPrimitive() && !t.isInstance(v)) continue;
                a[i] = v;
            }
            var c = cover(m, a);
            if (c == null) continue;
            var n = (BitSet) c.clone(); n.andNot(m.covered);
            if (!n.isEmpty()) { m.covered.or(c); m.picked.add(a); }
            else if (kept.size() < extra) kept.add(a);
            else if (random.nextInt(50) == 0) kept.set(random.nextInt(extra), a);
        }
        m.picked.addAll(kept);
    }

    // ---- 协议 ----
    static Object[] nativeArgs;
    static Object[] sample;
    static Method_ current;

    static String command(String line) throws Exception {
        var p = line.split("\t");
        switch (p[0]) {
            case "statics": return statics(p[1]);
            case "scenario": for (var w : List.of("a/f", "a/c", "a/l", "a/b", "c/a", "g/e", "g/h", "g/j", "g/m", "h/a")) JniHost.type(MOD + w); recording = true; try { Scenario.run(); } finally { recording = false; } return String.join("\n", Scenario.log);
            case "tables": for (String l : java.nio.file.Files.readAllLines(java.nio.file.Path.of(p[1]))) {
                var t = l.split("\t");
                if (t.length < 4 || !t[2].endsWith("Ljava/lang/String;") || t[0].endsWith("/a/f") && t[1].equals("a")) continue;
                var v = new String[t.length - 3];
                for (int i = 0; i < v.length; i++) v[i] = new String(HexFormat.of().parseHex(t[i + 3].substring(1)), java.nio.charset.StandardCharsets.UTF_16LE);
                var f = (Field) JniHost.find(JniHost.type(t[0]), t[1], t[2], true); f.setAccessible(true); f.set(null, t[2].startsWith("[") ? v : v[0]);
            } return "";
            case "seen": { var b = new StringBuilder(); for (var m : methods) b.append(m.owner.substring(MOD.length())).append('.').append(m.name).append(m.desc).append('\t').append(m.seen).append('\n'); return b.toString(); }
            case "pick": { var m = methods.get(Integer.parseInt(p[1])); random = new Random(p[1].hashCode()); if (m.blocks == 0) JniHost.type(m.owner); pick(m, Integer.parseInt(p[2]), Integer.parseInt(p[3])); return m.picked.size() + "\t" + m.covered.cardinality() + "\t" + m.blocks + "\t" + m.seen; }
            case "prep": {
                current = methods.get(Integer.parseInt(p[1])); sample = current.picked.get(Integer.parseInt(p[2]));
                nativeArgs = (Object[]) new Copy().of(sample); JniHost.pending = null; JniHost.sharedWrite = null;
                var b = new StringBuilder(); var t = Type.getArgumentTypes(current.desc);
                b.append(JniHost.ref(current.isStatic ? JniHost.type(current.owner) : nativeArgs[0]));
                for (int i = 0; i < t.length; i++) b.append('\t').append(JniHost.raw(nativeArgs[i + 1], t[i].getDescriptor()));
                return b.toString();
            }
            case "check": {
                Throwable x = JniHost.pending, y = null; JniHost.pending = null;
                Type rt = Type.getReturnType(current.desc);
                Object r = x != null || rt == Type.VOID_TYPE ? null : JniHost.value(Long.parseUnsignedLong(p[1]), rt.getDescriptor()), s = null;
                var a = (Object[]) new Copy().of(sample);
                try { s = call(current, a); } catch (Throwable e) { y = e; }
                String d = new Diff().of(new Object[]{x, r, nativeArgs}, new Object[]{y, s, a}, "");
                if (d == null && JniHost.sharedWrite != null) d = "写入共享对象 " + JniHost.sharedWrite;
                return d == null ? (y == null ? "OK" : "OK-异常") : d + (x != null || y != null ? " | 原生异常=" + Diff.show(x) + " 还原异常=" + Diff.show(y) : "");
            }
            case "show": { var b = new StringBuilder(); for (Object o : sample) { b.append(Diff.show(o)); if (o != null && !shared(o)) for (var f : fields(o.getClass())) b.append(" ").append(f.getName()).append("=").append(Diff.show(f.get(o))); b.append("\n"); } return b.toString(); }
            case "free": JniHost.refs.clear(); return "";
            default: throw new IllegalArgumentException(line);
        }
    }

    /** 某个类里全部非空的 String / String[] / 基本类型静态字段。 */
    static String statics(String cls) throws Exception {
        var sb = new StringBuilder();
        for (var f : JniHost.type(cls).getDeclaredFields()) {
            if (!Modifier.isStatic(f.getModifiers())) continue;
            f.setAccessible(true);
            Object v = f.get(null);
            if (v == null) continue;
            sb.append(f.getName()).append('\t').append(f.getType().descriptorString());
            if (v instanceof String s) sb.append('\t').append(hex(s));
            else if (v instanceof String[] a) for (String s : a) sb.append('\t').append(hex(s));
            else if (v instanceof byte[] a) sb.append('\t').append(HexFormat.of().formatHex(a));
            else if (v instanceof Number || v instanceof Boolean) sb.append('\t').append(v);
            sb.append('\n');
        }
        return sb.toString();
    }

    static String hex(String s) { return s == null ? "-" : "=" + HexFormat.of().formatHex(s.getBytes(java.nio.charset.StandardCharsets.UTF_16LE)); }
}
