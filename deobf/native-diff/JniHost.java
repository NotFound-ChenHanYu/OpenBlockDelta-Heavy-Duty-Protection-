import java.io.*;
import java.lang.invoke.*;
import java.lang.reflect.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import org.objectweb.asm.*;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.*;

/**
 * 模拟器里的原生函数通过 stdin/stdout 使用本进程的对象,充当 JNI 环境。
 * 用法: JniHost 还原后.jar 原始.jar native-bindings.tsv
 */
public final class JniHost {
    static final class Alloc { Class<?> type; Object real; }
    record Member(Class<?> owner, String name, String desc, boolean isStatic, Object target) { }

    static final List<Object> refs = new ArrayList<>();
    static final long BASE = 0x5000_0000_0000L;
    static Throwable pending;
    static Class<?> current;
    static Loader loader;
    static String sharedWrite;

    static long ref(Object o) {
        if (o == null) return 0;
        refs.add(o);
        return BASE + 16L * refs.size();
    }

    static Object obj(long id) {
        if (id == 0) return null;
        Object o = refs.get((int) ((id - BASE) / 16) - 1);
        return o instanceof Alloc a && a.real != null ? a.real : o;
    }

    public static void main(String[] args) throws Exception {
        var in = new DataInputStream(new BufferedInputStream(System.in, 1 << 16));
        var out = new DataOutputStream(new BufferedOutputStream(new FileOutputStream(FileDescriptor.out), 1 << 16));
        System.setOut(System.err);
        loader = new Loader(args);
        Cases.load(Path.of(args[2]));
        while (true) {
            int op;
            try { op = in.readUnsignedByte(); } catch (EOFException e) { return; }
            long r = 0;
            byte[] data = null;
            try {
                switch (op) {
                    case 1 -> r = ref(type(in.readUTF()));
                    case 2 -> r = ref(member((Class<?>) obj(in.readLong()), in.readUTF(), in.readUTF(), in.readUnsignedByte() == 1));
                    case 3 -> {
                        int kind = in.readUnsignedByte();
                        long self = in.readLong();
                        var m = (Member) obj(in.readLong());
                        var a = new long[in.readUnsignedByte()];
                        for (int i = 0; i < a.length; i++) a[i] = in.readLong();
                        r = call(kind, self, m, a);
                    }
                    case 4 -> { long o = in.readLong(); var m = (Member) obj(in.readLong()); r = raw(((Field) m.target).get(m.isStatic ? null : obj(o)), m.desc); }
                    case 5 -> { long o = in.readLong(); var m = (Member) obj(in.readLong()); long v = in.readLong(); setField((Field) m.target, m.isStatic ? null : obj(o), value(v, m.desc)); }
                    case 6 -> { var c = new char[in.readInt()]; for (int i = 0; i < c.length; i++) c[i] = in.readChar(); r = ref(new String(c)); }
                    case 7 -> data = ((String) obj(in.readLong())).getBytes(StandardCharsets.UTF_16LE);
                    case 9 -> r = Array.getLength(obj(in.readLong()));
                    case 10 -> { Object a = obj(in.readLong()); int i = in.readInt(); r = raw(Array.get(a, i), a.getClass().componentType().descriptorString()); }
                    case 11 -> { Object a = obj(in.readLong()); int i = in.readInt(); long v = in.readLong(); Array.set(a, i, value(v, a.getClass().componentType().descriptorString())); }
                    case 12 -> r = ref(Array.newInstance((Class<?>) obj(in.readLong()), in.readInt()));
                    case 13 -> r = ref(Array.newInstance(prim((char) in.readUnsignedByte()), in.readInt()));
                    case 14 -> { Object o = obj(in.readLong()); var c = (Class<?>) obj(in.readLong()); r = o == null || c.isInstance(o) ? 1 : 0; }
                    case 15 -> r = obj(in.readLong()) == obj(in.readLong()) ? 1 : 0;
                    case 16 -> { var a = new Alloc(); a.type = (Class<?>) obj(in.readLong()); r = ref(a); }
                    case 17 -> r = ref(pending);
                    case 18 -> pending = null;
                    case 19 -> pending = (Throwable) obj(in.readLong());
                    case 20 -> { var c = (Class<?>) obj(in.readLong()); String s = in.readUTF(); pending = (Throwable) (s.isEmpty() ? c.getConstructor().newInstance() : c.getConstructor(String.class).newInstance(s)); }
                    case 21 -> { current = type(in.readUTF()); r = ref(lookup()); }
                    case 22 -> data = Cases.command(in.readUTF()).getBytes(StandardCharsets.UTF_8);
                    default -> throw new IllegalStateException("op " + op);
                }
            } catch (InvocationTargetException e) {
                pending = e.getCause();
            } catch (ArrayIndexOutOfBoundsException | ArrayStoreException | NegativeArraySizeException | ClassCastException e) {
                pending = e;
            } catch (NullPointerException e) {
                e.printStackTrace();
                throw new IllegalStateException("原生侧对 null 使用 JNI, op=" + op, e);
            }
            out.writeLong(r);
            out.writeByte(pending != null ? 1 : 0);
            out.writeInt(data == null ? -1 : data.length);
            if (data != null) out.write(data);
            out.flush();
        }
    }

    static Object lookup() throws Exception { var m = current.getDeclaredMethod("$lookup"); m.setAccessible(true); return m.invoke(null); }

    static Class<?> prim(char c) {
        return switch (c) {
            case 'Z' -> boolean.class; case 'B' -> byte.class; case 'C' -> char.class; case 'S' -> short.class;
            case 'I' -> int.class; case 'J' -> long.class; case 'F' -> float.class; case 'D' -> double.class; case 'V' -> void.class;
            default -> throw new IllegalStateException("类型 " + c);
        };
    }

    static Class<?> type(String name) throws ClassNotFoundException {
        return Class.forName(name.replace('/', '.'), true, loader);
    }

    static Class<?> desc(String d) throws ClassNotFoundException {
        return d.length() == 1 ? prim(d.charAt(0)) : d.charAt(0) == '[' ? type(d) : type(d.substring(1, d.length() - 1));
    }

    static List<String> split(String d) {
        var out = new ArrayList<String>();
        for (Type t : Type.getArgumentTypes(d)) out.add(t.getDescriptor());
        return out;
    }

    static Object find(Class<?> c, String name, String desc, boolean st) throws Exception {
        if (desc.charAt(0) != '(') {
            for (Class<?> k = c; k != null; k = k.getSuperclass()) {
                for (var f : k.getDeclaredFields()) if (f.getName().equals(name) && f.getType().descriptorString().equals(desc)) return f;
            }
            throw new NoSuchFieldException(c + "." + name + desc);
        }
        var p = split(desc);
        var types = new Class<?>[p.size()];
        for (int i = 0; i < types.length; i++) types[i] = desc(p.get(i));
        if (name.equals("<init>")) return c.getDeclaredConstructor(types);
        String ret = desc.substring(desc.indexOf(')') + 1);
        var queue = new ArrayDeque<Class<?>>(List.of(c));
        while (!queue.isEmpty()) {
            var k = queue.poll();
            for (var m : k.getDeclaredMethods()) {
                if (m.getName().equals(name) && Arrays.equals(m.getParameterTypes(), types) && m.getReturnType().descriptorString().equals(ret)) return m;
            }
            if (k.getSuperclass() != null) queue.add(k.getSuperclass());
            queue.addAll(List.of(k.getInterfaces()));
        }
        return Object.class.getDeclaredMethod(name, types);
    }

    static Member member(Class<?> c, String name, String desc, boolean st) throws Exception {
        Object t = find(c, name, desc, st);
        var ao = (AccessibleObject) t;
        if (((java.lang.reflect.Member) t).getDeclaringClass().getClassLoader() == loader) ao.setAccessible(true);
        return new Member(c, name, desc, st, t);
    }

    static void setField(Field f, Object o, Object v) throws Exception {
        if (Modifier.isStatic(f.getModifiers()) && Modifier.isFinal(f.getModifiers())) throw new IllegalStateException("写 static final " + f);
        if (o != null && Cases.shared(o)) sharedWrite = f.toString();
        f.set(o, v);
    }

    static Object value(long v, String d) {
        return switch (d.charAt(0)) {
            case 'Z' -> (v & 0xFF) != 0; case 'B' -> (byte) v; case 'C' -> (char) v; case 'S' -> (short) v; case 'I' -> (int) v; case 'J' -> v;
            case 'F' -> Float.intBitsToFloat((int) v); case 'D' -> Double.longBitsToDouble(v);
            default -> obj(v);
        };
    }

    static long raw(Object o, String d) {
        return switch (d.charAt(0)) {
            case 'V' -> 0; case 'Z' -> (Boolean) o ? 1 : 0; case 'B' -> (Byte) o; case 'C' -> (Character) o; case 'S' -> (Short) o; case 'I' -> (Integer) o; case 'J' -> (Long) o;
            case 'F' -> Float.floatToRawIntBits((Float) o) & 0xFFFFFFFFL; case 'D' -> Double.doubleToRawLongBits((Double) o);
            default -> ref(o);
        };
    }

    static long call(int kind, long self, Member m, long[] a) throws Exception {
        var p = split(m.desc);
        var args = new Object[a.length];
        for (int i = 0; i < args.length; i++) args[i] = value(a[i], p.get(i));
        String ret = m.desc.substring(m.desc.indexOf(')') + 1);
        if (m.name.equals("<init>")) {
            var alloc = (Alloc) refs.get((int) ((self - BASE) / 16) - 1);
            alloc.real = ((Constructor<?>) m.target).newInstance(args);
            return 0;
        }
        if (m.owner == MethodHandles.class && m.name.equals("lookup")) return ref(lookup());
        if (m.target instanceof Method q && q.getName().equals("getClass")) return ref(obj(self).getClass());
        if (m.name.equals("clone") && m.owner.isArray()) { Object o = obj(self); int n = Array.getLength(o); Object c = Array.newInstance(o.getClass().componentType(), n); System.arraycopy(o, 0, c, 0, n); return ref(c); }
        var method = (Method) m.target;
        if (kind == 1 && !Modifier.isPrivate(method.getModifiers())) throw new IllegalStateException("非虚调用 " + method);
        return raw(method.invoke(m.isStatic ? null : obj(self), args), ret);
    }

    /** 只允许名单内的类;涉及文件、网络、进程、反射的模组类不加载。 */
    static final class Loader extends ClassLoader {
        static final List<String> FORBIDDEN = List.of("java/net/", "java/nio/file/", "java/lang/Process", "java/lang/Runtime", "java/lang/reflect/", "java/io/File", "java/io/RandomAccessFile", "sun/", "jdk/", "net/minecraft/", "net/fabricmc/");
        static final String MOD = "dev/nachoneko/blockdelta/";
        final Map<String, byte[]> classes = new HashMap<>();
        final java.util.zip.ZipFile original;

        Loader(String[] args) throws IOException {
            super(ClassLoader.getPlatformClassLoader());
            try (var z = new java.util.zip.ZipFile(args[0])) {
                for (var e : Collections.list(z.entries())) if (e.getName().endsWith(".class")) classes.put(e.getName().substring(0, e.getName().length() - 6), z.getInputStream(e).readAllBytes());
            }
            original = new java.util.zip.ZipFile(args[1]);
        }

        @Override protected Class<?> findClass(String name) throws ClassNotFoundException {
            if (name.equals("Cases")) return Cases.class;
            String n = name.replace('.', '/');
            byte[] b = classes.get(n);
            {
                if (b != null) {
                    if (n.equals(MOD + "e/a") || n.equals(MOD + "e/f")) b = stub(b);
                    else {
                        check(n, b);
                        b = Cases.instrument(b);
                    }
                } else {
                    if (n.startsWith("org/joml/") || n.startsWith("com/google/gson/")) return JniHost.class.getClassLoader().loadClass(name);
                    throw new ClassNotFoundException("不在允许名单: " + name);
                }
            }
            return defineClass(name, b, 0, b.length);
        }

        @Override public InputStream getResourceAsStream(String name) {
            var e = original.getEntry(name);
            try { return e == null ? null : new ByteArrayInputStream(original.getInputStream(e).readAllBytes()); } catch (IOException x) { throw new UncheckedIOException(x); }
        }

        ClassNode originalClass(String n) {
            var e = original.getEntry(n + ".class");
            if (e == null) return null;
            var node = new ClassNode();
            try { new ClassReader(original.getInputStream(e).readAllBytes()).accept(node, ClassReader.SKIP_CODE); } catch (IOException x) { throw new UncheckedIOException(x); }
            return node;
        }

        static void check(String n, byte[] b) throws ClassNotFoundException {
            var node = new ClassNode();
            new ClassReader(b).accept(node, 0);
            for (var m : node.methods) for (var i : m.instructions) {
                String o = i instanceof MethodInsnNode c ? c.owner : i instanceof FieldInsnNode f ? f.owner : i instanceof TypeInsnNode t ? t.desc : "";
                for (String f : FORBIDDEN) if (o.startsWith(f)) throw new ClassNotFoundException("禁止加载 " + n + ": 引用 " + o);
                if (i instanceof MethodInsnNode c && c.owner.equals("java/lang/System") && (c.name.startsWith("load") || c.name.equals("exit"))) throw new ClassNotFoundException("禁止加载 " + n);
            }
        }

        /** 诊断类会写文件,测试时只保留签名: 引用返回 null,数值返回 0。 */
        static byte[] stub(byte[] b) {
            var node = new ClassNode();
            new ClassReader(b).accept(node, 0);
            node.methods.removeIf(m -> m.name.equals("<clinit>"));
            for (var m : node.methods) {
                if (m.name.equals("<init>")) continue;
                m.instructions = new InsnList(); m.tryCatchBlocks.clear(); m.localVariables = null; m.access &= ~(Opcodes.ACC_NATIVE | Opcodes.ACC_SYNCHRONIZED);
                Type r = Type.getReturnType(m.desc);
                switch (r.getSort()) {
                    case Type.VOID -> { }
                    case Type.OBJECT, Type.ARRAY -> m.instructions.add(new InsnNode(Opcodes.ACONST_NULL));
                    case Type.LONG -> m.instructions.add(new InsnNode(Opcodes.LCONST_0));
                    case Type.FLOAT -> m.instructions.add(new InsnNode(Opcodes.FCONST_0));
                    case Type.DOUBLE -> m.instructions.add(new InsnNode(Opcodes.DCONST_0));
                    default -> m.instructions.add(new InsnNode(Opcodes.ICONST_0));
                }
                m.instructions.add(new InsnNode(r.getOpcode(Opcodes.IRETURN)));
                m.maxStack = 2;
            }
            var w = new ClassWriter(ClassWriter.COMPUTE_MAXS);
            node.accept(w);
            return w.toByteArray();
        }
    }
}
