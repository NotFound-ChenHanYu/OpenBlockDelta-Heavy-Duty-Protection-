import com.google.gson.*;
import org.joml.*;
import org.objectweb.asm.*;
import org.objectweb.asm.tree.*;
import java.io.*;
import java.lang.reflect.*;
import java.lang.reflect.Type;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.MessageDigest;
import java.util.*;
import java.util.Random;
import java.util.concurrent.Callable;
import java.util.zip.*;

/**
 * JVM 对 JVM 行为对照的单侧驱动。用法: Driver 待测.jar 输出.tsv 用例组 [倍率]
 * 两侧各起一个 JVM，固定种子跑同一组用例，每个用例输出“名称 摘要 预览”，由 compare.py 逐行比较。
 * -Dfull=正则 输出命中用例的完整内容；-Dcov=文件 统计分支覆盖。
 */
public final class Driver {
    static final String P = "dev.nachoneko.blockdelta.";
    static Loader L; static PrintWriter out; static final java.util.regex.Pattern FULL = System.getProperty("full") == null ? null : java.util.regex.Pattern.compile(System.getProperty("full"));
    static double scale = 1; static int cases, threw;

    // ---------------------------------------------------------------- 类加载与覆盖率
    static final class Loader extends ClassLoader {
        final ZipFile zip; final Map<String, byte[]> overlay = new HashMap<>();
        Loader(String jar) throws IOException { super(Driver.class.getClassLoader()); zip = new ZipFile(jar); }
        @Override protected Class<?> loadClass(String n, boolean r) throws ClassNotFoundException {
            if (!n.startsWith(P)) return super.loadClass(n, r);
            synchronized (getClassLoadingLock(n)) {
                var c = findLoadedClass(n); if (c != null) return c;
                try (var in = zip.getInputStream(zip.getEntry(n.replace('.', '/') + ".class"))) {
                    byte[] b = in.readAllBytes(); if (MUTATE != null && n.equals(P + MUTATE[0])) b = negateBranch(b); if (Cov.on) b = Cov.instrument(b);
                    return defineClass(n, b, 0, b.length);
                } catch (IOException | NullPointerException e) { throw new ClassNotFoundException(n, e); }
            }
        }
        @Override public InputStream getResourceAsStream(String n) {
            if (overlay.containsKey(n)) { var b = overlay.get(n); return b == null ? null : new Tracked(new ByteArrayInputStream(b)); }
            try { var e = zip.getEntry(n); return e == null || e.isDirectory() ? null : new Tracked(zip.getInputStream(e)); } catch (IOException e) { throw new UncheckedIOException(e); }
        }
    }

    /** 灵敏度检验：-Dmutate=类|方法描述符|序号，把该方法第 N 个条件跳转取反。 */
    static final String[] MUTATE = System.getProperty("mutate") == null ? null : System.getProperty("mutate").split("\\|");
    static byte[] negateBranch(byte[] b) {
        var n = new ClassNode(); new ClassReader(b).accept(n, 0); int left = Integer.parseInt(MUTATE[2]);
        for (var m : n.methods) if ((m.name + m.desc).equals(MUTATE[1])) for (var i : m.instructions) if (i instanceof JumpInsnNode j && j.getOpcode() != Opcodes.GOTO && left-- == 0) { int o = j.getOpcode(); j.setOpcode(o == Opcodes.IFNULL ? Opcodes.IFNONNULL : o == Opcodes.IFNONNULL ? Opcodes.IFNULL : ((o + 1) ^ 1) - 1); System.out.println("mutated"); }
        var w = new ClassWriter(0); n.accept(w); return w.toByteArray();
    }

    /** 统计模组打开后没有关闭的资源流，关流时机也算行为。 */
    static int open;
    static final class Tracked extends FilterInputStream {
        boolean closed; Tracked(InputStream in) { super(in); open++; }
        @Override public void close() throws IOException { if (!closed) { closed = true; open--; } super.close(); }
    }

    public static final class Cov {
        static final boolean on = System.getProperty("cov") != null;
        static final List<String> names = new ArrayList<>(); static boolean[] hit = new boolean[1 << 18];
        public static void hit(int i) { hit[i] = true; }
        static synchronized byte[] instrument(byte[] b) {
            var n = new ClassNode(); new ClassReader(b).accept(n, 0);
            for (var m : n.methods) {
                var targets = Collections.newSetFromMap(new IdentityHashMap<LabelNode, Boolean>());
                for (var i : m.instructions) { if (i instanceof JumpInsnNode j) targets.add(j.label); if (i instanceof TableSwitchInsnNode t) { targets.add(t.dflt); targets.addAll(t.labels); } if (i instanceof LookupSwitchInsnNode t) { targets.add(t.dflt); targets.addAll(t.labels); } }
                // 栈帧用 new 指令前的标签指代未初始化对象；给它换成紧贴 new 的标签，插入探针后才不会错位
                var fresh = new IdentityHashMap<Object, LabelNode>();
                for (var i : m.instructions.toArray()) if (i instanceof FrameNode f) for (var list : Arrays.asList(f.local, f.stack)) if (list != null) for (int q = 0; q < list.size(); q++) if (list.get(q) instanceof LabelNode u) {
                    var tight = fresh.get(u); if (tight == null) { AbstractInsnNode x = u; while (x.getOpcode() < 0) x = x.getNext(); tight = new LabelNode(); fresh.put(u, tight); m.instructions.insertBefore(x, tight); }
                    ((List<Object>) list).set(q, tight);
                }
                var tights = Collections.newSetFromMap(new IdentityHashMap<AbstractInsnNode, Boolean>()); tights.addAll(fresh.values());
                for (var i : m.instructions.toArray()) {
                    AbstractInsnNode at = null;
                    if (i instanceof JumpInsnNode j && j.getOpcode() != Opcodes.GOTO) at = i;
                    if (i instanceof LabelNode l && targets.contains(l)) { at = i; while (at.getNext() != null && at.getNext().getOpcode() < 0 && !tights.contains(at.getNext())) at = at.getNext(); }
                    if (at == null || at.getNext() == null) continue;
                    int id = names.size(); names.add(n.name.substring(P.length()) + "\t" + m.name + m.desc);
                    var l = new InsnList(); l.add(new LdcInsnNode(id)); l.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "Driver$Cov", "hit", "(I)V", false)); m.instructions.insert(at, l);
                }
            }
            var w = new ClassWriter(ClassWriter.COMPUTE_MAXS); n.accept(w); return w.toByteArray();
        }
        static void dump() throws IOException {
            var t = new TreeMap<String, int[]>(); for (int i = 0; i < names.size(); i++) { var v = t.computeIfAbsent(names.get(i), k -> new int[2]); v[1]++; if (hit[i]) v[0]++; }
            // 逐探针位图，便于多组合并
            var b = new StringBuilder(); var idx = new HashMap<String, Integer>();
            for (int i = 0; i < names.size(); i++) b.append(names.get(i)).append('\t').append(idx.merge(names.get(i), 1, Integer::sum)).append('\t').append(hit[i] ? 1 : 0).append('\n');
            Files.writeString(Path.of(System.getProperty("cov")), b);
        }
    }

    // ---------------------------------------------------------------- 反射与记录
    static Class<?> c(String n) { try { return Class.forName(P + n, true, L); } catch (ClassNotFoundException e) { throw new RuntimeException(e); } }
    static Class<?> box(Class<?> t) { return t.isPrimitive() ? MethodType.wrap(t) : t; }
    static final class MethodType { static Class<?> wrap(Class<?> t) { return java.lang.invoke.MethodType.methodType(t).wrap().returnType(); } }
    static boolean fits(Class<?>[] ts, Object[] a) {
        if (ts.length != a.length) return false;
        for (int i = 0; i < a.length; i++) if (a[i] == null ? ts[i].isPrimitive() : !box(ts[i]).isInstance(a[i])) return false;
        return true;
    }
    static Object call(Object target, String name, Object... a) throws Exception {
        Class<?> k = target instanceof Class<?> x ? x : target.getClass();
        for (Class<?> q = k; q != null; q = q.getSuperclass()) for (var m : q.getDeclaredMethods()) if (m.getName().equals(name) && !m.isBridge() && fits(m.getParameterTypes(), a) && Modifier.isStatic(m.getModifiers()) == (target instanceof Class<?>)) {
            m.setAccessible(true);
            try { return m.invoke(target instanceof Class<?> ? null : target, a); } catch (InvocationTargetException e) { throw unwrap(e); }
        }
        throw new NoSuchMethodError(k + "." + name + Arrays.toString(a));
    }
    static Object make(Class<?> k, Object... a) throws Exception {
        for (var m : k.getDeclaredConstructors()) if (fits(m.getParameterTypes(), a)) { m.setAccessible(true); try { return m.newInstance(a); } catch (InvocationTargetException e) { throw unwrap(e); } }
        throw new NoSuchMethodError(k + "<init>" + Arrays.toString(a));
    }
    static Exception unwrap(InvocationTargetException e) { if (e.getCause() instanceof Exception x) return x; if (e.getCause() instanceof StackOverflowError || e.getCause() instanceof LinkageError || e.getCause() instanceof AssertionError) return new Exception(e.getCause()); throw (Error) e.getCause(); }
    static Object get(Object o, String f) throws Exception { Class<?> k = o instanceof Class<?> x ? x : o.getClass(); var q = k.getDeclaredField(f); q.setAccessible(true); return q.get(o instanceof Class<?> ? null : o); }
    static void set(Object o, String f, Object v) throws Exception { Class<?> k = o instanceof Class<?> x ? x : o.getClass(); var q = k.getDeclaredField(f); q.setAccessible(true); q.set(o instanceof Class<?> ? null : o, v); }

    static boolean brief;
    static String sha(byte[] b) { try { return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(b), 0, 10); } catch (Exception e) { throw new RuntimeException(e); } }
    static String fold(String s) { return FULL != null || s.length() < 3000 ? s : s.substring(0, 80) + "..#" + sha(s.getBytes(StandardCharsets.UTF_8)); }

    static String dump(Object o) { return dump(o, new IdentityHashMap<>()); }
    static String dump(Object o, IdentityHashMap<Object, String> memo) {
        if (o == null) return "null";
        if (o instanceof Float f) return Float.toString(f) + (f.isNaN() ? "" : f == 0 && Float.floatToRawIntBits(f) != 0 ? "-0" : "");
        if (o instanceof String || o instanceof Number || o instanceof Boolean || o instanceof Character) return o.toString();
        if (o instanceof Enum<?> e) return e.name();
        if (o instanceof JsonElement) return "json#" + sha(o.toString().getBytes(StandardCharsets.UTF_8));
        if (o instanceof Class<?> k) return k.getName();
        var done = memo.get(o); if (done != null) return done;
        memo.put(o, "^cycle"); String s;
        if (o instanceof Throwable t) s = t.getClass().getName() + ":" + ("" + t.getMessage()).replaceAll("@[0-9a-f]{5,}", "@") + (t.getCause() == null || t.getCause() == t ? "" : " <- " + dump(t.getCause(), memo)) + (t.getSuppressed().length > 0 ? " suppressed " + dump(t.getSuppressed(), memo) : "");
        else if (o.getClass().isArray()) {
            int n = Array.getLength(o); var b = new StringBuilder(o.getClass().getComponentType().getSimpleName() + n + "[");
            for (int i = 0; i < n; i++) b.append(i > 0 ? "," : "").append(dump(Array.get(o, i), memo)); s = b.append("]").toString();
        } else if (o instanceof Map<?, ?> m) { var l = new ArrayList<String>(); m.forEach((k, v) -> l.add(dump(k, memo) + "=" + dump(v, memo))); Collections.sort(l); s = "map" + l; }
        else if (o instanceof Set<?> m) { var l = new ArrayList<String>(); for (var v : m) l.add(dump(v, memo)); Collections.sort(l); s = "set" + l; }
        else if (o instanceof Collection<?> m) { var l = new ArrayList<String>(); for (var v : m) l.add(dump(v, memo)); s = "list" + l; }
        else if (o instanceof Optional<?> m) s = "optional " + dump(m.orElse(null), memo);
        else {
            Class<?> k = o.getClass(); String n = k.getName();
            if (n.contains("Lambda") || n.contains("$Proxy")) s = "lambda";
            else if (n.endsWith("weapon.WeaponDefinition") && brief) s = "def:" + str(o, "id");
            else if (n.endsWith("model.SkinnedModelAsset") && brief) s = "asset";
            else if (n.endsWith("animation.HumanoidMocapLibrary") && brief) s = "library";
            else if (n.endsWith("client.WeaponClientController")) s = "controller";
            else if (n.startsWith(P) || n.startsWith("org.joml.")) {
                var l = new ArrayList<String>();
                for (Class<?> q = k; q != Object.class && q != Record.class && q != null; q = q.getSuperclass()) for (var f : q.getDeclaredFields()) {
                    if (Modifier.isStatic(f.getModifiers()) || f.isSynthetic() || f.getName().equals("models") || f.getName().equals("properties")) continue;
                    f.setAccessible(true); try { l.add(f.getName() + "=" + dump(f.get(o), memo)); } catch (IllegalAccessException e) { throw new RuntimeException(e); }
                }
                Collections.sort(l); s = k.getSimpleName() + l;
            } else s = n;
        }
        s = fold(s); memo.put(o, s); return s;
    }
    static String str(Object o, String f) { try { return "" + get(o, f); } catch (Exception e) { return "?"; } }

    static Object rec(String name, Callable<?> body) {
        Object r; boolean thrown = false; int before = open;
        try { r = body.call(); } catch (Exception e) { r = e; thrown = true; threw++; } catch (OutOfMemoryError | StackOverflowError e) { r = new Exception(e.toString()); thrown = true; }
        String s = (thrown ? "THROW " : "") + dump(r) + (open == before ? "" : " unclosed=" + (open - before)); cases++;
        if (FULL != null && !FULL.matcher(name).find()) return thrown ? null : r;
        out.println(name + "\t" + sha(s.getBytes(StandardCharsets.UTF_8)) + "\t" + (FULL != null ? s : s.substring(0, java.lang.Math.min(140, s.length()))).replaceAll("[\t\r\n]", " "));
        return thrown ? null : r;
    }

    // ---------------------------------------------------------------- 输入构造
    static byte[] res(String n) { try (var in = L.zip.getInputStream(L.zip.getEntry(n))) { return in.readAllBytes(); } catch (IOException e) { throw new UncheckedIOException(e); } }
    static boolean has(String n) { return L.zip.getEntry(n) != null; }
    static String w(int i) { return String.format("w%02d", i); }
    static String root(String w) { return "assets/blockdelta/weapon/" + w + "/"; }
    static Object def(String w) throws Exception { return make(c("weapon.WeaponDefinition"), w, w, 5); }
    static void quality(int q) throws Exception {
        var st = c("config.ModSettingsStorage"); var cur = call(st, "current"); set(st, "current", call(cur, "withRenderQuality", c("config.RenderQuality").getEnumConstants()[q]));
    }

    static JsonElement mutate(JsonElement e, Random r, int depth) {
        if (e.isJsonObject() && e.getAsJsonObject().size() > 0 && (depth == 0 || r.nextInt(5) > 0)) {
            var o = e.getAsJsonObject(); var keys = new ArrayList<>(o.keySet()); var k = keys.get(r.nextInt(keys.size()));
            switch (r.nextInt(9)) {
                case 0 -> o.remove(k);
                case 1 -> { var v = o.remove(k); o.add(List.of("BAD KEY", "", "default", "attack9", "zz_new").get(r.nextInt(5)), v); }
                case 2 -> o.add(keys.get(r.nextInt(keys.size())), o.get(k).deepCopy());
                default -> o.add(k, mutate(o.get(k), r, depth + 1));
            }
            return o;
        }
        if (e.isJsonArray() && e.getAsJsonArray().size() > 0 && r.nextInt(5) > 0) {
            var a = e.getAsJsonArray(); int i = r.nextInt(a.size());
            switch (r.nextInt(6)) { case 0 -> a.remove(i); case 1 -> a.add(a.get(i).deepCopy()); default -> a.set(i, mutate(a.get(i), r, depth + 1)); }
            return a;
        }
        if (e.isJsonPrimitive() && e.getAsJsonPrimitive().isNumber() && r.nextInt(6) > 0) {
            double d = e.getAsDouble();
            return switch (r.nextInt(10)) { case 0 -> new JsonPrimitive(-d - 1); case 1 -> new JsonPrimitive(0); case 2 -> new JsonPrimitive("NaN"); case 3 -> new JsonPrimitive("Infinity"); case 4 -> new JsonPrimitive(1e9); case 5 -> new JsonPrimitive((int) d + 1); case 6 -> new JsonPrimitive(d * 1.5); case 7 -> new JsonPrimitive(d * .5); case 8 -> new JsonPrimitive(1e-9); default -> new JsonPrimitive((int) d - 1); };
        }
        if (e.isJsonPrimitive() && e.getAsJsonPrimitive().isBoolean() && r.nextInt(4) > 0) return new JsonPrimitive(!e.getAsBoolean());
        return switch (r.nextInt(12)) { case 0 -> JsonNull.INSTANCE; case 1 -> new JsonObject(); case 2 -> new JsonArray(); case 3 -> new JsonPrimitive(""); case 4 -> new JsonPrimitive("BAD VALUE"); case 5 -> new JsonPrimitive("idle"); case 6 -> new JsonPrimitive("attack1"); case 7 -> new JsonPrimitive("hips"); case 8 -> new JsonPrimitive(1); case 9 -> new JsonPrimitive("default"); case 10 -> new JsonPrimitive("blade"); default -> new JsonPrimitive("zz_unknown"); };
    }
    static byte[] mutateJson(byte[] src, Random r) {
        if (r.nextInt(40) == 0) return Arrays.copyOf(src, r.nextInt(src.length));
        JsonElement e = JsonParser.parseString(new String(src, StandardCharsets.UTF_8)); int n = 1 + r.nextInt(2); for (int i = 0; i < n; i++) e = mutate(e, r, 0);
        return e.toString().getBytes(StandardCharsets.UTF_8);
    }
    static final int[] INTS = {0, 1, -1, 2, 3, 4, 255, 256, 65536, Integer.MAX_VALUE, Integer.MIN_VALUE, 0x7fc00000, 0x7f800000, 0x3f800000, 0xbf800000, 0x40490fdb};
    static byte[] mutateBinary(byte[] src, Random r) {
        int k = r.nextInt(12); if (k == 0) return Arrays.copyOf(src, r.nextInt(src.length)); if (k == 1) return Arrays.copyOf(src, src.length + 1 + r.nextInt(8));
        var b = src.clone(); int n = 1 + r.nextInt(2);
        for (int j = 0; j < n; j++) {
            int span = r.nextInt(3) == 0 ? b.length : java.lang.Math.min(b.length, 1 << (4 + r.nextInt(9)));
            int at = r.nextInt(java.lang.Math.max(1, span - 4)); if (r.nextBoolean()) at &= ~3;
            if (r.nextInt(3) == 0) b[at] = (byte) (b[at] + (r.nextBoolean() ? 1 : -1)); else { int v = INTS[r.nextInt(INTS.length)]; for (int i = 0; i < 4 && at + i < b.length; i++) b[at + i] = (byte) (v >>> 24 - 8 * i); }
        }
        return b;
    }
    /** 简化索引文件开头是所属模型的 SHA-256；同步更新后才能测到后面的读取逻辑。 */
    static byte[] rehash(byte[] lod, byte[] model) throws Exception { var b = lod.clone(); System.arraycopy(MessageDigest.getInstance("SHA-256").digest(model), 0, b, 4, 32); return b; }

    static Matrix4f matrix(Random r) {
        var m = new Matrix4f(); if (r.nextInt(12) == 0) return m;
        m.translate(r.nextFloat() * 4 - 2, r.nextFloat() * 4 - 2, r.nextFloat() * 4 - 2).rotateXYZ(r.nextFloat() * 6, r.nextFloat() * 6, r.nextFloat() * 6);
        switch (r.nextInt(8)) { case 0 -> m.scale(0); case 1 -> m.scale(-1, 1, 1); case 2 -> m.scale(1e-6f); case 3 -> m.scale(.5f + r.nextFloat(), .5f + r.nextFloat(), .5f + r.nextFloat()); case 4 -> { if (r.nextInt(6) == 0) m.m30(Float.NaN); } default -> { } }
        return m;
    }
    static final String[] CLIPS = {"idle", "equip", "attack1", "attack2", "attack3", "attack4", "inspect", "inspect_special", "walk", "sprint", "prone_idle", "prone_f", "equip_special", "nope"};
    static Object snapshot(Object def, String form, Random r, int depth) throws Exception {
        var clips = new ArrayList<>(new TreeSet<>(((Map<String, ?>) call(call(def, "playback", form), "clips")).keySet()));
        var clip = r.nextInt(40) == 0 ? CLIPS[r.nextInt(CLIPS.length)] : r.nextInt(3) == 0 ? "attack1" : clips.get(r.nextInt(clips.size())); double t = r.nextInt(8) == 0 ? 0 : r.nextDouble() * (r.nextBoolean() ? .6 : 2.5);
        Object prev = depth > 2 || r.nextInt(3) == 0 ? null : r.nextBoolean() ? make(c("animation.PreviousClip"), clips.get(r.nextInt(clips.size())), r.nextDouble()) : make(c("animation.PreviousClip"), clips.get(r.nextInt(clips.size())), r.nextDouble(), snapshot(def, form, r, depth + 1));
        return make(c("animation.AnimationSnapshot"), clip, t, (long) r.nextInt(9), prev, r.nextInt(3) == 0 ? 1f : r.nextFloat(), r.nextBoolean() ? 1f : r.nextFloat());
    }
    static String form(Object def, Random r) throws Exception { var f = new ArrayList<>(new TreeSet<>((Set<String>) call(def, "forms"))); return f.get(r.nextInt(f.size())); }

    // ---------------------------------------------------------------- 用例组
    static void defs(int from, int to) throws Exception {
        for (int i = from; i <= to; i++) {
            var w = w(i); var d = rec(w + "/def", () -> def(w)); if (d == null) continue;
            rec(w + "/textures", () -> call(d, "preloadTextureNames"));
            rec(w + "/props", () -> call(c("model.WeaponProps"), "of", d)); rec(w + "/attachments", () -> call(c("model.WorldAttachments"), "loadSpecs", d));
            for (var f : new TreeSet<>((Set<String>) call(d, "forms"))) {
                rec(w + "/" + f + "/model", () -> call(d, "model", f)); rec(w + "/" + f + "/playback", () -> call(d, "playback", f)); rec(w + "/" + f + "/world", () -> call(def(w), "worldMeshes", f));
                rec(w + "/" + f + "/display", () -> call(c("model.WeaponDisplayMeshes"), "displayMeshes", d, f));
                for (int q = 0; q < 5; q++) { quality(q); int qq = q; rec(w + "/" + f + "/lod" + q, () -> List.of(call(call(call(d, "model", f), "worldModel"), "subMeshesForQuality"), call(call(call(d, "model", f), "firstPersonModel"), "subMeshesForQuality"))); }
            }
            rec(w + "/camera", () -> make(c("animation.CameraAnimationSet"), new ByteArrayInputStream(res(root(w) + "camera.bin"))));
            for (int k = 0; k < 40 * scale; k++) { var r = new Random(i * 1000L + k); rec(w + "/camera/bad" + k, () -> make(c("animation.CameraAnimationSet"), new ByteArrayInputStream(mutateBinary(res(root(w) + "camera.bin"), r)))); }
        }
    }

    static void json(int seed) throws Exception {
        String[] files = {"playback.json", "effects.json", "sounds-manifest.json", "forms.json", "props.json", "mechanism.json", "playback.json", "effects.json"}; var owners = new HashMap<String, List<String>>();
        for (var f : files) { var l = new ArrayList<String>(); for (int i = 1; i <= 19; i++) if (has(root(w(i)) + f)) l.add(w(i)); owners.put(f, l); }
        var good = new HashMap<String, Object>(); var profiles = "assets/blockdelta/weapon/profiles.json";
        for (int k = 0; k < 700 * scale; k++) {
            var r = new Random(seed * 100000L + k); int pick = r.nextInt(files.length + 1); String id = "json" + seed + "/" + k; L.overlay.clear();
            if (pick == files.length) { L.overlay.put(profiles, mutateJson(res(profiles), r)); rec(id + "/profiles", () -> call(c("combat.WeaponCombatProfiles"), "load")); continue; }
            var f = files[pick]; var l = owners.get(f);
            // 有形态/状态分支/挂件定义的武器权重更高
            var special = new ArrayList<String>(); for (var x : l) { var t = new String(res(root(x) + f), StandardCharsets.UTF_8); if (t.contains("stateBranches") || t.contains("worldAttachments") || t.contains("slashTrail") || t.contains("BoneFallbacks")) special.add(x); }
            var w = !special.isEmpty() && r.nextInt(4) > 0 ? special.get(r.nextInt(special.size())) : l.get(r.nextInt(l.size())); var data = mutateJson(res(root(w) + f), r);
            if (!good.containsKey(w)) good.put(w, def(w));
            if (f.equals("mechanism.json")) {
                var m = call(call(good.get(w), "defaultModel"), "firstPersonModel"); var x = rec(id + "/mechanism", () -> call(c("model.WeaponMechanism"), "load", new ByteArrayInputStream(data), m));
                if (x != null) rec(id + "/loopTime", () -> { var o = new ArrayList<Object>(); for (var cl : List.of("attack1", "prone_attack1", "idle", "equip")) for (double t = -.1; t < 2; t += .13) o.add(call(x, "loopTime", cl, t)); return o; });
                continue;
            }
            L.overlay.put(root(w) + f, data);
            if (f.equals("props.json")) { rec(id + "/props", () -> make(c("model.WeaponProps"), good.get(w))); continue; }
            var d = rec(id + "/" + w + "/" + f, () -> def(w)); if (d == null) continue;
            if (f.equals("effects.json")) { rec(id + "/attachments", () -> call(c("model.WorldAttachments"), "loadSpecs", d)); rec(id + "/trail", () -> call(c("model.SlashTrail"), "loadSpec", d)); }
            if (r.nextInt(6) == 0) { rec(id + "/textures", () -> call(d, "preloadTextureNames")); for (var fm : new TreeSet<>((Set<String>) call(d, "forms"))) rec(id + "/" + fm, () -> List.of(call(d, "playback", fm), call(d, "profile", fm), call(d, "completionForm", fm, "attack1"))); }
        }
        L.overlay.clear();
        // 直接构造触发每条校验分支的武器状态配置
        var r = new Random(seed); var states = owners.get("playback.json").stream().filter(x -> new String(res(root(x) + "playback.json"), StandardCharsets.UTF_8).contains("stateBranches")).toList();
        for (int k = 0; k < 60 * scale && !states.isEmpty(); k++) {
            var w = states.get(r.nextInt(states.size())); var o = JsonParser.parseString(new String(res(root(w) + "playback.json"), StandardCharsets.UTF_8)).getAsJsonObject(); var b = o.getAsJsonObject("stateBranches");
            for (var key : new ArrayList<>(b.keySet())) if (r.nextInt(3) == 0) b.add(key, mutate(b.get(key), r, 1)); L.overlay.put(root(w) + "playback.json", o.toString().getBytes(StandardCharsets.UTF_8)); int kk = k; rec("json" + seed + "/state" + k, () -> def(w)); L.overlay.clear();
        }
    }

    static void binary(int seed) throws Exception {
        // 选体积最小的几把武器和道具模型，单次加载快，能跑更多变异
        var ws = new ArrayList<String>(); for (int i = 1; i <= 19; i++) ws.add(w(i)); ws.sort(Comparator.comparingLong(x -> L.zip.getEntry(root(x) + "first_person.bin").getSize() + L.zip.getEntry(root(x) + "world.bin").getSize() + L.zip.getEntry(root(x) + "hands.bin").getSize()));
        var third = new ArrayList<String>(); for (int i = 1; i <= 19; i++) if (has(root(w(i)) + "third_person_animations.bin")) third.add(w(i));
        String[] fs = {"first_person.bin", "world.bin", "animations.bin", "hands.bin", "camera.bin", "first_person.bin.lod", "world.bin.lod", "third_person_animations.bin"};
        for (int k = 0; k < 160 * scale; k++) {
            var r = new Random(seed * 7919L + k); var f = fs[r.nextInt(fs.length)]; var w = f.startsWith("third") ? third.get(r.nextInt(third.size())) : ws.get(r.nextInt(3)); L.overlay.clear();
            var data = mutateBinary(res(root(w) + f), r); L.overlay.put(root(w) + f, data);
            if (f.endsWith(".lod")) { if (r.nextInt(5) > 0) L.overlay.put(root(w) + f, data.length > 36 ? rehash(data, res(root(w) + f.replace(".lod", ""))) : data); }
            else if (has(root(w) + f + ".lod") && r.nextInt(3) > 0) L.overlay.put(root(w) + f + ".lod", rehash(res(root(w) + f + ".lod"), data));
            var name = "bin" + seed + "/" + k + "/" + w + "/" + f;
            var m = rec(name, () -> make(c("model.SkinnedModelAsset"), "/" + root(w), ""));
            if (m != null) { quality(r.nextInt(5)); rec(name + "/lod", () -> call(call(m, "firstPersonModel"), "subMeshesForQuality")); }
        }
        L.overlay.clear();
        var props = new ArrayList<String>(); L.zip.stream().map(ZipEntry::getName).filter(n -> n.contains("/props/") && n.endsWith("model.bin")).forEach(props::add); Collections.sort(props);
        for (int k = 0; k < 350 * scale; k++) {
            var r = new Random(seed * 104729L + k); var p = props.get(r.nextInt(props.size())); var root = p.substring(0, p.length() - 9); var f = r.nextInt(3) == 0 ? "animations.bin" : "model.bin"; L.overlay.clear();
            var data = mutateBinary(res(root + f), r); L.overlay.put(root + f, data); if (f.equals("model.bin") && r.nextBoolean() && has(p + ".lod")) L.overlay.put(p + ".lod", rehash(res(p + ".lod"), data));
            if (r.nextInt(4) == 0 && has(p + ".lod")) { L.overlay.clear(); L.overlay.put(p + ".lod", rehash(Arrays.copyOf(mutateBinary(res(p + ".lod"), r), java.lang.Math.max(40, res(p + ".lod").length)), res(p))); }
            rec("prop" + seed + "/" + k, () -> call(c("model.SkinnedModelAsset"), "loadProp", "/" + root));
        }
        L.overlay.clear();
    }

    static final String[] ODD = {"0", "-1", "1.5", "1.6", "0.02", "0.25", "3", "33", "65", "601", "1e40", "\"NaN\"", "\"\"", "\"hips\"", "\"head\"", "\"default\"", "\"drawn\"", "\"sheathed\"", "\"attack1\"", "\"BAD CLIP\"", "true", "false", "null", "[]", "[0,1]", "[0,1,2]", "[0,\"NaN\",2]", "[1e40,0,0]", "{}", "[\"attack1\",\"equip\"]", "[\"BAD X\"]", "[\"detail\"]", "[\"zz\"]"};
    /** 只改动一个对象的直接成员，专门逐条触发读取函数里的校验。 */
    static void poke(JsonObject o, String[] optional, Random r) {
        var keys = new ArrayList<>(o.keySet()); for (var x : optional) if (!keys.contains(x)) keys.add(x);
        for (int n = 1 + r.nextInt(2); n > 0; n--) { var k = keys.get(r.nextInt(keys.size())); if (r.nextInt(6) == 0) o.remove(k); else o.add(k, JsonParser.parseString(ODD[r.nextInt(ODD.length)])); }
    }

    static void target(int seed) throws Exception {
        var defs = new TreeMap<String, Object>(); for (int i = 1; i <= 19; i++) defs.put(w(i), def(w(i))); var catalog = c("render.WeaponMaterialCatalog"); var attach = new ArrayList<String>();
        for (var id : defs.keySet()) if (((JsonObject) call(call(defs.get(id), "effects"), "source")).has("worldAttachments")) attach.add(id);
        String[] opt = {"storedMaterials", "storedForm", "scale", "groundClearance", "handForm", "handClips", "bone", "preserveBoneScale", "mirrorWithHand", "upright", "offset", "rotationDegrees", "origin", "anchor"};
        for (int k = 0; k < 1200 * scale; k++) {
            var r = new Random(seed * 15485867L + k); var id = attach.get(r.nextInt(attach.size())); var d = def0(id); var src = JsonParser.parseString(new String(res(root(id) + "effects.json"), StandardCharsets.UTF_8)).getAsJsonObject(); var wa = src.getAsJsonObject("worldAttachments"); var names = new ArrayList<>(wa.keySet());
            poke(wa.getAsJsonObject(names.get(r.nextInt(names.size()))), opt, r); var cat = make(catalog, src); set(d, "effects", cat); rec("attach" + seed + "/" + k, () -> call(c("model.WorldAttachments"), "loadSpecs", d));
        }
        // 道具定义
        var pw = defs.keySet().stream().filter(x -> has(root(x) + "props.json")).toList();
        for (int k = 0; k < 250 * scale; k++) {
            var r = new Random(seed * 32452867L + k); var id = pw.get(r.nextInt(pw.size())); var o = JsonParser.parseString(new String(res(root(id) + "props.json"), StandardCharsets.UTF_8)).getAsJsonObject(); var ps = o.getAsJsonObject("props"); var n = new ArrayList<>(ps.keySet()); var one = n.get(r.nextInt(n.size())); var cl = ps.getAsJsonObject(one).getAsJsonObject("clips"); var cn = new ArrayList<>(cl.keySet());
            switch (r.nextInt(8)) { case 0 -> poke(o, new String[]{"schemaVersion", "coordinateSpace"}, r); case 1 -> poke(ps.getAsJsonObject(one), new String[]{"resourceRoot"}, r); case 2 -> { for (int i = 0; i < 40; i++) ps.add("p" + i, ps.get(one).deepCopy()); } case 3 -> { for (int i = 0; i < 70; i++) cl.add("c" + i, cl.get(cn.get(0)).deepCopy()); } case 4 -> ps.add("BAD ID", ps.get(one)); case 5 -> cl.add(r.nextBoolean() ? "zz" : "BAD C", cl.get(cn.get(0))); default -> poke(cl.getAsJsonObject(cn.get(r.nextInt(cn.size()))), new String[]{"start", "end"}, r); }
            L.overlay.put(root(id) + "props.json", r.nextInt(25) == 0 ? new byte[1100000] : r.nextInt(25) == 0 ? null : o.toString().getBytes(StandardCharsets.UTF_8)); var d = defs.get(id); var old = r.nextInt(12) == 0; var keep = call(d, "effects");
            if (old) set(d, "effects", make(catalog, JsonParser.parseString("{\"materials\":{}}").getAsJsonObject())); rec("props" + seed + "/" + k, () -> make(c("model.WeaponProps"), d)); set(d, "effects", keep); L.overlay.clear();
        }
        // 机械部件表
        for (int k = 0; k < 300 * scale; k++) {
            var r = new Random(seed * 49979693L + k); var id = defs.keySet().stream().filter(x -> has(root(x) + "mechanism.json")).findFirst().get(); var o = JsonParser.parseString(new String(res(root(id) + "mechanism.json"), StandardCharsets.UTF_8)).getAsJsonObject(); var cl = o.getAsJsonObject("clips"); var cn = new ArrayList<>(cl.keySet()); var bones = o.getAsJsonArray("bones"); var tr = cl.getAsJsonObject(cn.get(r.nextInt(cn.size())));
            switch (r.nextInt(8)) { case 0 -> poke(o, new String[0], r); case 1 -> { while (bones.size() > 0) bones.remove(0); } case 2 -> { for (int i = 0; i < 300; i++) bones.add("x" + i); } case 3 -> bones.add(bones.get(0)); case 4 -> bones.add(r.nextBoolean() ? "zz" : (String) callQ(call(call(defs.get(id), "defaultModel"), "firstPersonModel"), "boneName", 0)); case 5 -> { var ph = tr.getAsJsonArray("phase"); ph.set(r.nextInt(ph.size()), JsonParser.parseString(List.of("-1", "0", "4000", "\"NaN\"", "0.5").get(r.nextInt(5)))); } case 6 -> { var ph = tr.getAsJsonArray("phase"); if (r.nextBoolean()) while (ph.size() > 1) ph.remove(0); else for (int i = 0; i < 37000; i++) ph.add(3600); } default -> poke(tr, new String[0], r); }
            var m = call(call(defs.get(id), "defaultModel"), "firstPersonModel"); rec("mech" + seed + "/" + k, () -> call(c("model.WeaponMechanism"), "load", r.nextInt(50) == 0 ? null : new ByteArrayInputStream(o.toString().getBytes(StandardCharsets.UTF_8)), m));
        }
        // 扫描带着色：所有材质 × 随机改动
        var baker = c("render.WeaponEffectBaker"); var ids = new ArrayList<>(defs.keySet());
        for (int k = 0; k < 1500 * scale; k++) {
            var r = new Random(seed * 67867979L + k); var id = ids.get(r.nextInt(ids.size())); var src = JsonParser.parseString(new String(res(root(id) + "effects.json"), StandardCharsets.UTF_8)).getAsJsonObject(); if (r.nextBoolean()) src.add("materials", mutate(src.get("materials"), r, 1));
            Object cat; try { cat = make(catalog, src); } catch (Exception e) { continue; } var ms = new TreeMap<>((Map<String, ?>) call(cat, "materials")); if (ms.isEmpty()) continue; var mn = new ArrayList<>(ms.keySet()).get(r.nextInt(ms.size())); double t = r.nextDouble() * 4, u = r.nextDouble() * 4;
            rec("tint" + seed + "/" + k, () -> Arrays.asList(call(ms.get(mn), "textures"), call(baker, "scanTint", ms.get(mn), r.nextBoolean(), call(cat, "frame", mn, t, u))));
        }
        for (var id : ids) for (var e : new TreeMap<>((Map<String, ?>) call(call(defs.get(id), "effects"), "materials")).entrySet()) for (int i = 0; i < 12; i++) { int ii = i; rec("tint/" + id + "/" + e.getKey() + "/" + i, () -> call(baker, "scanTint", e.getValue(), ii % 2 == 0, call(call(defs.get(id), "effects"), "frame", e.getKey(), ii * .37, ii * .21))); }
    }
    static Object callQ(Object o, String n, int i) throws Exception { return call(o, n, i); }
    static final Map<String, Object> DEFS0 = new HashMap<>();
    static Object def0(String w) throws Exception { var d = DEFS0.get(w); if (d == null) DEFS0.put(w, d = def(w)); return d; }

    /** 模型资源组合：缺文件、附属 JSON 改动、动作别名与骨骼回退。 */
    static void asset(int seed) throws Exception {
        var ws = new ArrayList<String>(); for (int i = 1; i <= 19; i++) ws.add(w(i)); ws.sort(Comparator.comparingLong(x -> L.zip.getEntry(root(x) + "first_person.bin").getSize() + L.zip.getEntry(root(x) + "world.bin").getSize() + L.zip.getEntry(root(x) + "hands.bin").getSize()));
        String[] js = {"grip.json", "first_person_grip.json", "locomotion.json", "mechanism.json"}, all = {"first_person.bin", "world.bin", "animations.bin", "hands.bin", "camera.bin", "grip.json", "first_person_grip.json", "locomotion.json", "third_person_animations.bin", "mechanism.json", "first_person.bin.lod"};
        for (int k = 0; k < 150 * scale; k++) {
            var r = new Random(seed * 86028157L + k); L.overlay.clear(); int mode = r.nextInt(3); var pool = new ArrayList<>(ws.subList(0, 3)); var id = pool.get(r.nextInt(3)); var note = "";
            if (mode == 0) { var f = all[r.nextInt(all.length)]; L.overlay.put(root(id) + f, null); note = "missing-" + f; }
            if (mode == 1) { var f = js[r.nextInt(js.length)]; for (var x : ws) if (has(root(x) + f)) { if (!has(root(id) + f)) id = x; break; } L.overlay.put(root(id) + f, mutateJson(res(root(id) + f), r)); note = f; }
            var al = new HashMap<String, String>(); var fb = new HashMap<String, String>(); if (mode == 2) { for (int i = r.nextInt(3); i >= 0; i--) al.put(CLIPS[r.nextInt(CLIPS.length)], CLIPS[r.nextInt(8)]); if (r.nextBoolean()) fb.put(CLIPS[r.nextInt(CLIPS.length)], CLIPS[r.nextInt(8)]); note = "alias"; }
            var wid = id; var sfx = r.nextInt(12) == 0 ? List.of("_normal", "BAD", "_x").get(r.nextInt(3)) : ""; var rt = r.nextInt(25) == 0 ? List.of("assets/x/", "/assets/../x/", "/assets/x").get(r.nextInt(3)) : "/" + root(id);
            var m = rec("asset" + seed + "/" + k + "/" + id + "/" + note, () -> make(c("model.SkinnedModelAsset"), rt, sfx, al, fb)); if (m == null) continue;
            rec("asset" + seed + "/" + k + "/use", () -> { var o = new ArrayList<Object>(); for (var cl : CLIPS) for (double t : new double[]{0, .13, .7, 3}) { for (var fn : List.of("samplePose", "sampleThirdPerson", "sampleHands", "cameraPose")) try { o.add(call(m, fn, cl, t, r.nextBoolean())); } catch (IllegalArgumentException | IllegalStateException e) { o.add(e); } } return o; });
        }
        L.overlay.clear();
    }

    static void seedThread(long s) throws Exception { var f = Thread.class.getDeclaredField("threadLocalRandomSeed"); f.setAccessible(true); f.setLong(Thread.currentThread(), s); f = Thread.class.getDeclaredField("threadLocalRandomProbe"); f.setAccessible(true); f.setInt(Thread.currentThread(), 1); }

    static void session(int seed) throws Exception {
        brief = true; var bridge = c("bridge.WeaponClientBridge"); String[] odd = {"", "minecraft:stick", "minecraft:diamond_sword", "minecraft:iron_sword", "minecraft:netherite_sword"};
        var reg = c("weapon.WeaponRegistry");
        for (int s = 0; s < 14 * scale; s++) {
            var r = new Random(seed * 1000L + s); seedThread(seed * 31L + s); var log = new ArrayList<String>(); var input = new Object[1]; var forms = new HashMap<String, String>(); int[] n = {0}; var world = new Object[]{"level0"}; var stack = new Object[]{"stack0"}; boolean[] can = {true, true};
            var st = c("config.ModSettingsStorage"); set(st, "current", call(call(st, "current"), "withReplaceSwordSkin", r.nextBoolean()));
            var proxy = Proxy.newProxyInstance(L, new Class<?>[]{bridge}, (p, m, a) -> {
                switch (m.getName()) { case "input": return input[0]; case "hashCode": return 1; case "equals": return p == a[0]; case "toString": return "bridge"; default: }
                var b = new StringBuilder(m.getName()); if (a != null) for (var x : a) b.append(' ').append(dump(x)); log.add(b.toString());
                return switch (m.getName()) { case "worldIdentity" -> world[0]; case "canAttack" -> can[0]; case "isReadyToPreload" -> can[1]; case "currentForm" -> forms.getOrDefault(a[0], "default"); case "supportsTwoHands" -> false; case "stackIdentity" -> stack[0]; case "playSound" -> (++n[0] % 7 == 0) ? null : "sound" + n[0]; default -> null; };
            });
            var ctl = make(c("client.WeaponClientController"), proxy); double t = 0; String item = "blockdelta:" + w(1 + r.nextInt(19)); Object player = "player0"; int slot = 0; boolean screen = false, using = false, spect = false, key = false, active = true, prone = false, sprint = false, swim = false; double speed = 0;
            for (int k = 0; k < 420; k++) {
                t += r.nextInt(6) == 0 ? 0 : r.nextInt(5) == 0 ? r.nextDouble() * 1.5 : r.nextDouble() * .12;
                if (r.nextInt(45) == 0) item = r.nextInt(4) == 0 ? odd[r.nextInt(odd.length)] : "blockdelta:" + w(r.nextInt(3) == 0 ? 6 : 1 + r.nextInt(19));
                if (r.nextInt(60) == 0) slot = r.nextInt(3); if (r.nextInt(150) == 0) player = "player" + r.nextInt(2); if (r.nextInt(150) == 0) world[0] = "level" + r.nextInt(2); if (r.nextInt(70) == 0) stack[0] = r.nextInt(3) == 0 ? null : "stack" + r.nextInt(2);
                screen = r.nextInt(40) == 0 ? !screen && r.nextInt(3) == 0 : screen; using = r.nextInt(30) == 0 && r.nextBoolean(); spect = r.nextInt(60) == 0; key = r.nextInt(8) == 0 != key && r.nextInt(3) == 0; active = r.nextInt(60) > 0; if (r.nextInt(30) == 0) prone = r.nextInt(3) == 0; if (r.nextInt(20) == 0) sprint = r.nextBoolean(); if (r.nextInt(40) == 0) swim = r.nextInt(4) == 0; if (r.nextInt(12) == 0) speed = r.nextInt(3) == 0 ? 0 : r.nextDouble() * 6; can[0] = r.nextInt(12) > 0; can[1] = r.nextInt(4) > 0;
                var weapon = call(reg, "byItemId", item); if (weapon == null) weapon = call(c("client.SwordSkin"), "weaponFor", item);
                if (weapon != null && r.nextInt(18) == 0) forms.put((String) call(weapon, "itemId"), r.nextInt(8) == 0 ? "unknown" : form(weapon, r));
                input[0] = make(c("bridge.ClientInputSnapshot"), r.nextInt(150) == 0 ? null : player, slot, item, "", t, active, screen, using, spect, key, speed, sprint, prone, swim, speed * (r.nextBoolean() ? 1 : -1), r.nextInt(3) == 0 ? speed : 0.0, r.nextInt(9) == 0 ? r.nextDouble() * 2 - 1 : 0.0);
                int op = r.nextInt(14); var held = weapon; var it = weapon == null ? item : (String) call(weapon, "itemId"); var name = "session" + seed + "/" + s + "/" + k + "/" + op; double tt = t; log.clear();
                rec(name, () -> {
                    Object v = switch (op) {
                        case 0, 1, 2, 3 -> call(ctl, "tick"); case 4, 5 -> call(ctl, "tryAttack"); case 6 -> { long id = (Long) get(get(ctl, "mainHand"), "attackId"); yield call(ctl, "onAttackResult", r.nextInt(8) == 0 ? id + 1 : id, r.nextInt(4) > 0, r.nextInt(6) == 0 ? Float.NaN : r.nextFloat() * 2 - .2f); }
                        case 7 -> call(ctl, "bufferAttack"); case 8 -> call(ctl, "inspect"); case 9 -> call(ctl, "cameraPose", tt); case 10 -> call(ctl, "snapshot", false, it, tt); case 11 -> List.of(call(ctl, "weaponFov"), call(ctl, "attackCharge"), call(ctl, "hasModWeapon"), call(ctl, "hasSwordSkin")); case 12 -> call(ctl, "currentForm", r.nextBoolean(), it); default -> call(get(ctl, r.nextBoolean() ? "offHand" : "mainHand"), "setWeapon", held, false, tt);
                    };
                    return Arrays.asList(v, new ArrayList<>(log), get(ctl, "mainHand"), get(ctl, "offHand"));
                });
            }
        }
        // 多形态武器连续攻击并频繁换形态：覆盖“攻击中途换形态”的条件
        var multi = new ArrayList<Object>(); for (var x : (Collection<?>) call(reg, "all")) if (((Set<?>) call(x, "forms")).size() > 1) multi.add(x); multi.sort(Comparator.comparing(x -> str(x, "id")));
        for (int s = 0; s < 40 * scale && !multi.isEmpty(); s++) {
            var r = new Random(seed * 7001L + s); seedThread(s); var x = multi.get(r.nextInt(multi.size())); var id = (String) call(x, "itemId"); var f = new String[]{form(x, r)}; var input = new Object[1]; var log = new ArrayList<String>(); int[] n = {0}; double t = 0;
            var proxy = Proxy.newProxyInstance(L, new Class<?>[]{bridge}, (p, m, a) -> { switch (m.getName()) { case "input": return input[0]; case "hashCode": return 1; case "equals": return p == a[0]; case "toString": return "bridge"; default: } var b = new StringBuilder(m.getName()); if (a != null) for (var q : a) b.append(' ').append(dump(q)); log.add(b.toString()); return switch (m.getName()) { case "canAttack", "isReadyToPreload" -> true; case "currentForm" -> f[0]; case "supportsTwoHands" -> false; case "worldIdentity" -> "w"; case "stackIdentity" -> "s"; case "playSound" -> "sound" + ++n[0]; default -> null; }; });
            var ctl = make(c("client.WeaponClientController"), proxy);
            for (int k = 0; k < 300; k++) {
                t += r.nextDouble() * .09; input[0] = make(c("bridge.ClientInputSnapshot"), "p", 0, id, "", t, true, false, false, false, false, 0.0, false, false, false, 0.0, 0.0, 0.0); if (r.nextInt(5) == 0) f[0] = form(x, r); log.clear(); int kk = k;
                rec("form" + seed + "/" + s + "/" + k, () -> { var a = call(ctl, "tryAttack"); long at = (Long) get(get(ctl, "mainHand"), "attackId"); if (at >= 0 && r.nextInt(3) > 0) call(ctl, "onAttackResult", at, true, 0f); call(ctl, "tick"); return List.of(a, new ArrayList<>(log), get(ctl, "mainHand")); });
            }
        }
        // 检视按键闸门：状态空间小，直接随机走
        for (int s = 0; s < 40 * scale; s++) { var r = new Random(s); var g = make(c("client.InspectInputGate")); int ss = s; rec("gate" + seed + "/" + s, () -> { var o = new ArrayList<Object>(); Object lv = "a", pl = "a", it = "a"; int sl = 0; for (int k = 0; k < 400; k++) { if (r.nextInt(25) == 0) lv = "" + r.nextInt(2); if (r.nextInt(25) == 0) pl = "" + r.nextInt(2); if (r.nextInt(25) == 0) it = "" + r.nextInt(2); if (r.nextInt(25) == 0) sl = r.nextInt(2); if (r.nextInt(40) == 0) call(g, "reset"); o.add(call(g, "update", r.nextInt(3) == 0, r.nextInt(3) == 0, r.nextInt(9) > 0, lv, pl, sl, it)); o.add(get(g, "held")); o.add(get(g, "awaitingRelease")); } return o; }); }
        brief = false;
    }

    static void pose(int seed) throws Exception {
        brief = true; var solverClass = c("animation.ThirdPersonPoseSolver"); var defs = new HashMap<String, Object>(); var attach = new ArrayList<String>(); var trail = new ArrayList<String>(); var props = new ArrayList<String>();
        for (var x : (Collection<?>) call(c("weapon.WeaponRegistry"), "all")) { var id = (String) call(x, "assetId"); defs.put(id, x); var t = new String(res(root(id) + "effects.json"), StandardCharsets.UTF_8); if (t.contains("worldAttachments")) attach.add(id); if (t.contains("slashTrail")) trail.add(id); if (has(root(id) + "props.json")) props.add(id); }
        String[] acts = {"attack1", "attack2", "attack3", "equip", "inspect", "attack4", "equip_special", "nope"}; Collections.sort(attach); Collections.sort(trail); Collections.sort(props);
        for (int s = 0; s < 16 * scale; s++) {
            var r = new Random(seed * 5003L + s); var solver = make(solverClass); double t = r.nextDouble(); String w = w(1 + r.nextInt(19)); if (r.nextBoolean() && !attach.isEmpty()) w = attach.get(r.nextInt(attach.size()));
            Object d = defs.get(w); String f = form(d, r); quality(r.nextInt(5));
            for (int k = 0; k < 60; k++) {
                t += r.nextDouble() * .2; double tt = t; if (r.nextInt(20) == 0) { w = !attach.isEmpty() && r.nextBoolean() ? attach.get(r.nextInt(attach.size())) : w(1 + r.nextInt(19)); d = defs.get(w); f = form(d, r); } var dd = d; var ff = f; var ww = w; var name = "pose" + seed + "/" + s + "/" + k + "/" + w;
                double sp = r.nextInt(3) == 0 ? 0 : r.nextDouble() * 6; var mv = make(c("animation.PlayerMovementInput"), sp * (r.nextBoolean() ? 1 : -1), r.nextInt(3) == 0 ? sp : 0.0, r.nextInt(6) == 0 ? r.nextDouble() * 2 - 1 : 0.0, r.nextInt(6) > 0, r.nextInt(5) == 0, r.nextInt(3) == 0, r.nextInt(6) == 0, r.nextInt(8) == 0);
                rec(name + "/update", () -> { call(solver, "update", mv, ww, ff, tt); return solver; });
                if (r.nextInt(6) == 0) rec(name + "/play", () -> { call(solver, "playAction", ww, ff, acts[r.nextInt(acts.length)], tt); return solver; }); else if (r.nextInt(25) == 0) rec(name + "/cancel", () -> { call(solver, "cancelAction", tt); return solver; });
                var p = rec(name + "/solve", () -> call(solver, "solve", tt)); if (p == null) continue;
                var mir = rec(name + "/mirrored", () -> call(p, "mirrored")); if (r.nextInt(4) > 0) continue;
                rec(name + "/snapshot", () -> call(c("model.WorldAttachments"), "snapshot", p));
                rec(name + "/meshes", () -> { var m = call(dd, "model", ff); var bones = call(m, "sampleThirdPerson", "idle", tt, true); return call(c("model.WorldAttachments"), "meshes", dd, m, bones, r.nextBoolean() || mir == null ? p : mir); });
            }
        }
        for (int k = 0; k < 500 * scale; k++) {
            var r = new Random(seed * 611953L + k); var tl = r.nextInt(6) == 0 ? w(1 + r.nextInt(19)) : trail.get(r.nextInt(trail.size())); var d = defs.get(tl); var f = form(d, r); quality(r.nextInt(5)); var sn = snapshot(d, f, r, 0); var name = "trail" + seed + "/" + k + "/" + tl;
            rec(name, () -> { var h = call(c("model.WeaponPoseSampler"), "firstPersonHands", d, f, sn); return List.of(h, call(c("model.SlashTrail"), "appendTo", d, f, sn, h, List.of())); });
            if (r.nextInt(3) == 0) {
                var d2 = def0(tl); var pbs = new HashMap<String, Object>(); for (var fm : (Set<String>) call(d2, "forms")) { var b = call(d, "playback", fm); var cl = new HashMap<String, Object>(); for (var e : ((Map<String, ?>) call(b, "clips")).entrySet()) { var q = e.getValue(); cl.put(e.getKey(), make(q.getClass(), call(q, "duration"), r.nextInt(4) == 0 ? 0.0 : java.lang.Math.min((Double) call(q, "duration"), .6), call(q, "blendOut"), call(q, "recoveryStart"), call(q, "restartStart"), call(q, "damageDelay"), call(q, "attackInterval"), call(q, "soundMarkers"))); } pbs.put(fm, make(b.getClass(), call(b, "weaponFov"), call(b, "fireInterval"), call(b, "equipTime"), call(b, "inputBufferLifetime"), call(b, "specialEquipProbability"), call(b, "finishBlendDuration"), cl, call(b, "specialInspectProbability"))); }
                set(d2, "playbacks", pbs); var sn2 = make(c("animation.AnimationSnapshot"), "attack1", r.nextDouble() * .5, 1L, make(c("animation.PreviousClip"), "idle", r.nextDouble()), r.nextFloat(), 1f); rec("trailblend" + seed + "/" + k, () -> { var h = call(c("model.WeaponPoseSampler"), "firstPersonHands", d2, f, sn2); return call(c("model.SlashTrail"), "appendTo", d2, f, sn2, h, List.of()); });
            }
            var pw = props.get(r.nextInt(props.size())); var pd = defs.get(pw); var pf = form(pd, r); var ps = snapshot(pd, pf, r, 0);
            rec("propmesh" + seed + "/" + k + "/" + pw, () -> { var wp = call(c("model.WeaponProps"), "of", pd); var o = new ArrayList<Object>(); for (var x : new TreeMap<>((Map<String, ?>) get(wp, "props")).values()) o.add(call(c("model.WeaponProps"), "samplePose", x, pd, pf, ps, r.nextInt(10) == 0 ? 33 : 0)); return o; });
        }
        brief = false;
    }

    static void misc(int seed) throws Exception {
        var arm = c("model.FirstPersonArmSolver");
        for (int k = 0; k < 6000 * scale; k++) { var r = new Random(seed * 15485863L + k); var a = matrix(r); var b = r.nextInt(3) == 0 ? matrix(r) : new Matrix4f(a).translate(r.nextFloat() * .6f - .3f, r.nextFloat() * .6f - .3f, r.nextFloat() * .6f - .3f); rec("arm" + seed + "/" + k, () -> List.of(call(arm, "hasForearm", a, b), Optional.ofNullable(call(arm, "trySolve", a, b, r.nextBoolean(), r.nextBoolean(), r.nextInt(60) == 0 ? 9f : r.nextInt(5) == 0 ? 0f : .02f + r.nextFloat() * .2f, r.nextInt(80) == 0 ? -1f : .5f + r.nextFloat(), r.nextFloat() * 12)), a, b)); }
        var defs = new TreeMap<String, Object>(); for (var x : (Collection<?>) call(c("weapon.WeaponRegistry"), "all")) defs.put((String) call(x, "assetId"), x); var ids = new ArrayList<>(defs.keySet());
        for (int k = 0; k < 200 * scale; k++) {
            var r = new Random(seed * 32452843L + k); var d = defs.get(ids.get(r.nextInt(ids.size()))); var subs = (List<?>) call(call(call(d, "defaultModel"), "firstPersonModel"), "subMeshes"); var sub = subs.get(r.nextInt(subs.size())); int vc = (Integer) call(sub, "vertexCount"); var ix = new int[3 * (1 + r.nextInt(200))]; for (int i = 0; i < ix.length; i++) ix[i] = r.nextInt(r.nextBoolean() ? vc : java.lang.Math.min(vc, 30)); if (r.nextInt(12) == 0) ix[0] = vc + r.nextInt(3); rec("extract" + seed + "/" + k, () -> call(sub, "extract", (Object) ix));
        }
        // 动作状态机：随机增删攻击动作，覆盖编号不连续、缺动作等校验
        var smc = c("animation.WeaponAnimationStateMachine"); var pbc = c("animation.WeaponPlaybackConfig");
        for (int k = 0; k < 500 * scale; k++) {
            var r = new Random(seed * 122949823L + k); var base = call(defs.get(ids.get(r.nextInt(ids.size()))), "defaultPlayback"); var clips = new HashMap<String, Object>((Map<String, Object>) call(base, "clips")); var any = clips.get("attack1");
            for (int i = r.nextInt(4); i > 0; i--) { var n = List.of("attack2", "attack3", "attack4", "attack01", "attack", "attackx", "attack1", "attack5", "extra").get(r.nextInt(9)); if (r.nextBoolean()) clips.put(n, any); else clips.remove(n); }
            var cfg = rec("machine" + seed + "/" + k + "/config", () -> make(pbc, r.nextInt(30) == 0 ? 180.0 : 70.0, .5, .4, .3, r.nextDouble(), r.nextInt(20) == 0 ? -1.0 : .2, clips, r.nextInt(30) == 0 ? 1.5 : .2)); if (cfg == null) continue;
            var sm = rec("machine" + seed + "/" + k + "/new", () -> make(smc, cfg)); if (sm == null) continue;
            rec("machine" + seed + "/" + k + "/run", () -> { var o = new ArrayList<Object>(); double t = 0; for (int i = 0; i < 60; i++) { t += r.nextDouble() * .3; switch (r.nextInt(8)) { case 0, 1, 2 -> o.add(call(sm, "tryAttack", t)); case 3 -> call(sm, "bufferAttack", t); case 4 -> o.add(call(sm, "inspect", t, r.nextBoolean())); case 5 -> o.add(call(sm, "isAttackReady", t)); case 6 -> call(sm, "rejectAttack", t, r.nextDouble()); default -> call(sm, "equip", t, r.nextBoolean()); } o.add(call(sm, "snapshot", t)); o.add(sm); } return o; });
        }
        // 材质曲线
        for (var id : ids) { var cat = call(defs.get(id), "effects"); for (var mat : new TreeMap<>((Map<String, ?>) call(cat, "materials")).entrySet()) for (var fd : mat.getValue().getClass().getDeclaredFields()) { fd.setAccessible(true); if (!(fd.get(mat.getValue()) instanceof Map<?, ?> m)) continue; for (var e : new TreeMap<>((Map<String, ?>) m).entrySet()) if (e.getValue() != null && e.getValue().getClass().getName().endsWith("MaterialCurve")) rec("curve/" + id + "/" + mat.getKey() + "/" + fd.getName() + "/" + e.getKey(), () -> { var o = new ArrayList<Object>(); for (double t = -.5; t < 6; t += .037) o.add(call(e.getValue(), "evaluate", t)); return o; }); } }
        var ck = c("render.MaterialCurveKey"); var cu = c("render.MaterialCurve"); String[] modes = {"linear", "constant", "cubic", "RCIM_Linear", "RCIM_Cubic", "RCIM_Constant", "other"};
        for (int k = 0; k < 400 * scale; k++) { var r = new Random(seed * 49979687L + k); rec("curvefuzz" + seed + "/" + k, () -> { var l = new ArrayList<Object>(); double t = -1; int n = r.nextInt(6); for (int i = 0; i < n; i++) l.add(make(ck, t += r.nextInt(5) == 0 ? 0 : r.nextDouble(), r.nextFloat() * 4 - 2, modes[r.nextInt(modes.length)], r.nextFloat() * 3 - 1, r.nextFloat() * 3 - 1)); var q = make(cu, l, 7f); var o = new ArrayList<Object>(); for (double x = -1.5; x < 5; x += .11) o.add(call(q, "evaluate", x)); return o; }); }
        // 受保护资源路径
        String[] parts = {"textures/", "weapon/", "sounds/", "shaders/", "sounds.json", "a.png", "a.ogg", "../", "", "core/x.fsh", "models/", "player/", "motion.bin", ".mcmeta"};
        for (int k = 0; k < 1500 * scale; k++) { var r = new Random(seed * 67867967L + k); var b = new StringBuilder(); for (int i = r.nextInt(5); i >= 0; i--) b.append(parts[r.nextInt(parts.length)]); rec("path" + seed + "/" + k, () -> call(c("resource.ProtectedResources"), "isProtectedPath", b.toString())); }
        var some = L.zip.stream().map(ZipEntry::getName).filter(n -> n.startsWith("assets/blockdelta/") && !n.endsWith("/")).sorted().toList();
        for (int k = 0; k < 400 * scale; k++) { var r = new Random(seed * 86028121L + k); var n = some.get(r.nextInt(some.size())).substring(18); var body = switch (r.nextInt(5)) { case 0 -> "BDR2REF1".getBytes(); case 1 -> "BDR2REF".getBytes(); case 2 -> new byte[0]; case 3 -> "BDR2REF1x".getBytes(); default -> new byte[]{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}; }; var p = r.nextInt(4) == 0 ? n + "x" : n; rec("open" + seed + "/" + k, () -> { var in = (InputStream) call(c("resource.ProtectedResources"), "open", p, r.nextInt(6) == 0 ? null : new ByteArrayInputStream(body)); return in == null ? null : sha(in.readAllBytes()); }); }
    }

    static void texture(int seed) throws Exception {
        System.setProperty("java.awt.headless", "true"); var tx = c("render.WeaponShaderpackTextures"); var op = c("render.ResourceStreamOpener"); var all = new ArrayList<>((List<String>) call(tx, "allTextures"));
        rec("texture/list", () -> List.of(all, call(tx, "listAll"))); var r0 = new Random(seed); Collections.shuffle(all, r0);
        int n = 0;
        for (var path : all) {
            if (n++ >= 60 * scale) break; var r = new Random(path.hashCode() + seed * 31L); int mode = n % 4;
            var e = rec("texture" + seed + "/" + path + "/entry", () -> call(tx, "parsePath", path)); if (e == null) continue;
            var log = new ArrayList<String>();
            var opener = Proxy.newProxyInstance(L, new Class<?>[]{op}, (p, m, a) -> {
                if (!m.getName().equals("open")) return m.getName().equals("hashCode") ? (Object) 1 : m.getName(); log.add("" + a[0]);
                // 用小尺寸合成图代替原贴图：尺寸互不相同，触发缩放与缺图分支
                if (mode == 3 && r.nextInt(3) == 0) return r.nextBoolean() ? null : new ByteArrayInputStream(new byte[]{1, 2, 3});
                int w = 1 << (2 + r.nextInt(4)), h = r.nextBoolean() ? w : 1 << (2 + r.nextInt(4)); if (mode == 2) { w += r.nextInt(5); h += r.nextInt(5); }
                var img = new java.awt.image.BufferedImage(w, h, java.awt.image.BufferedImage.TYPE_INT_ARGB); for (int y = 0; y < h; y++) for (int x = 0; x < w; x++) img.setRGB(x, y, r.nextInt()); var b = new ByteArrayOutputStream(); javax.imageio.ImageIO.write(img, "png", b); return new ByteArrayInputStream(b.toByteArray());
            });
            rec("texture" + seed + "/" + path + "/generate" + mode, () -> { var in = (InputStream) call(e, "generate", opener); return List.of(sha(in.readAllBytes()), new ArrayList<>(log)); });
            rec("texture" + seed + "/" + path + "/scaled", () -> call(tx, "readScaled", opener, path, 1 + r.nextInt(40), 1 + r.nextInt(40)));
        }
    }

    /** Map.of/Set.of 的遍历顺序由每次启动随机的盐决定（只影响遍历，不影响查找）；固定后两侧顺序才可比。 */
    @SuppressWarnings("removal") static void fixIterationSalt(long salt) throws Exception {
        var uf = sun.misc.Unsafe.class.getDeclaredField("theUnsafe"); uf.setAccessible(true); var u = (sun.misc.Unsafe) uf.get(null); var k = Class.forName("java.util.ImmutableCollections");
        for (var n : List.of("SALT32L", "REVERSE")) { var f = k.getDeclaredField(n); var b = u.staticFieldBase(f); long o = u.staticFieldOffset(f); if (f.getType() == long.class) u.putLong(b, o, salt * 2654435769L & 0xFFFFFFFFL); else u.putBoolean(b, o, (salt & 1) != 0); }
    }

    public static void main(String[] a) throws Exception {
        fixIterationSalt(Long.getLong("salt", 12345L)); Locale.setDefault(Locale.ROOT); L = new Loader(a[0]); out = new PrintWriter(Files.newBufferedWriter(Path.of(a[1]))); if (a.length > 3) scale = Double.parseDouble(a[3]);
        long t = System.nanoTime(); var g = a[2].split(":"); int s = g.length > 1 ? Integer.parseInt(g[1]) : 1;
        switch (g[0]) { case "defs" -> defs(s, java.lang.Math.min(19, s + 4)); case "json" -> json(s); case "binary" -> binary(s); case "session" -> session(s); case "pose" -> pose(s); case "misc" -> misc(s); case "texture" -> texture(s); case "target" -> target(s); case "asset" -> asset(s); default -> throw new IllegalArgumentException(a[2]); }
        out.close(); if (Cov.on) Cov.dump();
        System.out.println(a[2] + " cases=" + cases + " throws=" + threw + " " + (System.nanoTime() - t) / 1000000 + "ms"); System.exit(0);
    }
}
