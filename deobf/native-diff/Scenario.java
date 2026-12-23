import java.io.*;
import java.util.*;
import java.lang.Math;
import java.util.Random;
import org.joml.*;

/** 用 JAR 里的真实资源驱动各入口,产生录制所需的调用。目标类按混淆名反射访问。 */
final class Scenario {
    static final String M = Cases.MOD;
    static final Random r = new Random(1204);
    static final List<String> log = new ArrayList<>();

    static Object inv(Object self, String cls, String name, String desc, Object... a) throws Exception {
        var m = (java.lang.reflect.AccessibleObject) JniHost.find(JniHost.type(M + cls), name, desc.replace("$", "L" + M), false);
        m.setAccessible(true);
        try { return m instanceof java.lang.reflect.Constructor<?> c ? c.newInstance(a) : ((java.lang.reflect.Method) m).invoke(self, a); }
        catch (java.lang.reflect.InvocationTargetException e) {
            Throwable t = e.getCause();
            if (t instanceof Error) { for (var c = t; c != null; c = c.getCause()) System.err.println(cls + "." + name + ": " + c + " @ " + Arrays.toString(Arrays.copyOf(c.getStackTrace(), 4))); throw new IllegalStateException(t); }
            return t;
        }
    }
    static Object field(Object o, String n) throws Exception { for (var f : Cases.fields(o.getClass())) if (f.getName().equals(n)) return f.get(o); throw new NoSuchFieldException(n); }
    static <X> X any(List<X> l) { return l.get(r.nextInt(l.size())); }
    static final String S = "Ljava/lang/String;", MAT = "Lorg/joml/Matrix4f;", SET = "Ljava/util/Set;", LIST = "Ljava/util/List;", MAP = "Ljava/util/Map;";

    @SuppressWarnings("unchecked") static void run() throws Exception {
        var weapons = (List<Object>) inv(null, "i", "a", "()" + LIST);
        var ids = new ArrayList<String>(); var assets = new ArrayList<Object>(); var pairs = new ArrayList<Object[]>();
        inv(null, "c/a", "a", "()" + MAP); inv(null, "c/a", "b", "()$c/d;");
        for (Object w : weapons) {
            String id = (String) field(w, "j"); ids.add(id);
            inv(null, "c/a", "a", "(" + S + ")$c/b;", id);
            for (String form : List.of("normal", "sheathed", "drawn", "scythe", "blade")) inv(null, "c/a", "a", "(" + S + S + ")$c/b;", id, form);
            for (Object form : (Set<Object>) inv(w, "j", "j", "()" + SET)) {
                Object l = inv(w, "j", "i", "(" + S + ")$g/l;", form);
                if (l instanceof Throwable t) { log.add(id + "/" + form + ": " + t); continue; }
                assets.add(l); pairs.add(new Object[]{w, form, l});
            }
        }
        for (String s : Cases.words) { inv(null, "h/a", "a", "(" + S + ")Z", s); inv(null, "c/a", "a", "(" + S + ")$c/b;", s); }
        for (String s : List.of("weapon/w01/world.bin", "weapon/w05/hands.bin", "missing.bin")) for (byte[] b : new byte[][]{"BDR2REF1".getBytes(), "BDR2REF1x".getBytes(), {}, {1, 2, 3}, new byte[40]}) inv(null, "h/a", "a", "(" + S + "Ljava/io/InputStream;)Ljava/io/InputStream;", s, new ByteArrayInputStream(b));

        // 手持武器姿态混合
        for (var p : pairs) {
            Object b = inv(null, "a/l", "<init>", "($j;" + S + ")V", p[0], p[1]);
            if (b instanceof Throwable t) { log.add("a/l " + p[1] + ": " + t); continue; }
            double t = r.nextDouble();
            boolean sprint = false, prone = false, swim = false;
            for (int i = 0; i < 40; i++) {
                t += r.nextInt(4) == 0 ? 0.6 : 0.05;
                if (r.nextInt(4) == 0) sprint = r.nextBoolean(); if (r.nextInt(6) == 0) prone = r.nextInt(3) == 0; if (r.nextInt(6) == 0) swim = r.nextInt(3) == 0;
                double x = r.nextInt(3) == 0 ? 0 : r.nextGaussian() * 0.1, z = r.nextGaussian() * 0.1, y = r.nextGaussian() * 0.1;
                if (r.nextInt(3) == 0) inv(b, "a/l", "a", "(DDZ)$g/K;", t, java.lang.Math.hypot(x, z), sprint);
                else inv(b, "a/l", "a", "(DDZZZDDD)$g/K;", t, r.nextInt(3) == 0 ? 0 : java.lang.Math.hypot(x, z), sprint, prone, swim, x, z, y);
                inv(b, "a/l", "b", "(D)$a/t;", t);
            }
        }

        // 第三人称姿态求解
        Object lib = inv(null, "a/c", "a", "()$a/c;");
        for (String n : List.of("b", "c")) inv(lib, "a/c", n, "()I");
        ids.addAll(List.of("unarmed", "medical_box", ""));
        var states = List.of("normal", "sheathed", "drawn"); var actions = List.of("equip", "attack1", "attack2", "attack3", "inspect", "inspect_special", "equip_special", "medical_equip", "medical_idle", "attack4", "attack_heavy", "medical_start", "medical_loop", "medical_end", "fire", "idle", "walk", "holster");
        for (int k = 0; k < 60; k++) {
            Object f = inv(null, "a/f", "<init>", "()V");
            double t = r.nextDouble() * 3; String w = k < ids.size() ? ids.get(k) : any(ids), st = any(states);
            boolean run = false, crouch = false, prone = false, swim = false, ground = true;
            for (int i = 0; i < 60; i++) {
                t += r.nextInt(5) == 0 ? 0.5 : 0.05;
                if (r.nextInt(25) == 0) w = any(ids); if (r.nextInt(20) == 0) st = any(states);
                if (r.nextInt(6) == 0) run = r.nextBoolean(); if (r.nextInt(8) == 0) crouch = r.nextInt(3) == 0; if (r.nextInt(10) == 0) prone = r.nextInt(3) == 0; if (r.nextInt(12) == 0) swim = r.nextInt(3) == 0; if (r.nextInt(5) == 0) ground = r.nextInt(4) != 0;
                double sp = r.nextInt(4) == 0 ? 0 : run ? 0.28 : 0.1, a = r.nextInt(8) * java.lang.Math.PI / 4;
                Object in = inv(null, "a/o", "<init>", "(DDDZZZZZ)V", java.lang.Math.cos(a) * sp, java.lang.Math.sin(a) * sp, ground ? 0 : r.nextGaussian() * 0.3, run, crouch, swim, ground, prone);
                inv(f, "a/f", "a", "($a/o;" + S + S + "D)V", in, w, st, t);
                if (r.nextInt(7) == 0) inv(f, "a/f", "a", "(" + S + S + S + "DDD)V", w, st, any(actions), t, r.nextInt(3) == 0 ? 0.0 : r.nextDouble() * 2, 0.5 + r.nextDouble());
                if (r.nextInt(15) == 0) inv(f, "a/f", "a", "(" + S + S + S + "D)V", w, st, any(actions), t);
                if (r.nextInt(20) == 0) inv(f, "a/f", "b", "(D)V", t);
                if (r.nextInt(40) == 0) inv(f, "a/f", "a", "()V");
                inv(f, "a/f", "a", "(D)$a/g;", t);
            }
        }
        // 只有特定武器才会进入的分支: 直接设定状态并调用
        var frames = new ArrayList<Object>(); var names = new ArrayList<>(((Map<String, Object>) field(lib, "d")).keySet());
        for (int k = 0; k < 40; k++) frames.add(inv(lib, "a/c", "a", "(" + S + "DZ)$a/e;", any(names), r.nextDouble() * 2, r.nextBoolean()));
        String V = "Lorg/joml/Vector3f;", Q = "Lorg/joml/Quaternionf;";
        for (int k = 0; k < 60; k++) {
            Object f = inv(null, "a/f", "<init>", "()V"), e = any(frames), e2 = any(frames); Object ms = inv(lib, "a/c", "a", "($a/e;)[" + MAT, e);
            Object limb = inv(null, "a/p", "<init>", "(" + V + V + V + Q + Q + ")V", vec(), vec(), vec(), quat(), quat());
            inv(lib, "a/c", "b", "($a/e;$a/e;)$a/e;", e, e2); inv(lib, "a/c", "a", "($a/e;$a/e;)$a/e;", e, e2);
            inv(null, "a/f", "a", "($a/p;" + V + V + V + V + ")$a/p;", limb, k % 6 == 0 ? new Vector3f() : vec().mul(0.2F), vec(), vec(), vec());
            inv(f, "a/f", "a", "(" + MAT + "[" + MAT + V + V + ")V", matrix(false), ms, vec(), vec()); inv(f, "a/f", "a", "([" + MAT + MAT + S + ")" + V, ms, matrix(false), any(List.of("LeftHandMiddle1", "Hips", "Head")));
            String w = any(List.of("w06", "w15", "w01")), st = any(List.of("sheathed", "sheathed", "normal")), act = any(List.of("equip", "attack1", "inspect", "medical_idle", "prone_medical_equip"));
            for (var x : Map.of("h", w, "i", st, "s", act, "t", any(names)).entrySet()) for (var g : Cases.fields(f.getClass())) if (g.getName().equals(x.getKey())) g.set(f, x.getValue());
            inv(f, "a/f", "a", "(" + S + "D)F", act, k % 4 * 0.3); inv(f, "a/f", "a", "($a/e;" + S + "DD)$a/g;", e, act, r.nextDouble(), r.nextDouble()); inv(f, "a/f", "a", "(D)$a/g;", r.nextDouble());
            inv(f, "a/f", "b", "(" + S + S + ")" + S, any(List.of("common/walk_f", "common/idle", "x")), any(List.of("m7", "w01")));
        }
        for (String w : ids) for (String st : states) for (String a : actions) {
            inv(lib, "a/c", "a", "(" + S + S + S + ")Z", w, st, a); inv(lib, "a/c", "b", "(" + S + S + S + ")D", w, st, a); inv(lib, "a/c", "a", "(" + S + S + ")" + MAT, w, st);
        }

        // 蒙皮模型
        var models = new ArrayList<Object>(); var motions = new ArrayList<List<String>>();
        for (int k = 0; k < assets.size(); k += 3) {
            Object l = assets.get(k);
            for (String q : List.of("i", "j")) for (String tracks : List.of("k", "l")) {
                Object m = inv(null, "g/m", "<init>", "($g/q;" + MAP + ")V", small(field(l, q)), field(l, tracks));
                if (m instanceof Throwable t) { log.add("g/m: " + t); continue; }
                models.add(m); motions.add(new ArrayList<>(new TreeSet<>(((Map<String, Object>) field(l, tracks)).keySet())));
            }
        }
        for (int k = 0; k < models.size(); k++) model(models.get(k), motions.get(k), models);
        for (int k = 0; k < 60; k++) model(models.get(models.size() - 1 - r.nextInt(java.lang.Math.min(40, models.size() / 2))), motions.get(0), models);
        for (Object l : assets.subList(0, 8)) {
            Object q = small(field(l, "j")); int n = ((Object[]) field(q, "d")).length;
            var ms = new Matrix4f[n]; for (int i = 0; i < n; i++) ms[i] = matrix(i % 9 == 0);
            inv(null, "g/e", "a", "($g/q;[" + MAT + ")" + LIST, q, ms); inv(null, "g/e", "b", "($g/q;[" + MAT + ")" + LIST, q, ms);
        }
        for (int k = 0; k < 60; k++) {
            Object pose = inv(null, "a/r", "<init>", "(Lorg/joml/Vector3f;Lorg/joml/Quaternionf;Lorg/joml/Vector3f;)V", vec(), quat(), vec());
            inv(null, "a/b", "a", "($a/r;FF)$a/r;", pose, k % 5 == 0 ? 90F : (float) r.nextGaussian() * 90, (float) r.nextGaussian() * 90);
        }
        // 肢体切分
        for (int k = 0; k < 40; k++) {
            var faces = new ArrayList<Object>();
            for (int f = 0; f < 1 + r.nextInt(6); f++) {
                var ring = new ArrayList<Object>(); int n = 3 + r.nextInt(3); float base = r.nextFloat() * 6 - 3;
                for (int v = 0; v < n; v++) ring.add(inv(null, "g/C", "<init>", "(FFFFF)V", (float) java.lang.Math.cos(v * 6.2831855 / n), f % 3 == 0 ? base : base + (float) java.lang.Math.sin(v * 6.2831855 / n) * 4, r.nextFloat(), r.nextFloat(), r.nextFloat()));
                faces.add(inv(null, "g/A", "<init>", "(" + LIST + "FFF)V", ring, r.nextFloat(), r.nextFloat(), r.nextFloat()));
            }
            float lo = -4 + r.nextFloat() * 2, hi = 4 - r.nextFloat() * 2;
            inv(null, "g/j", "a", "(" + LIST + ")$g/B;", faces); inv(null, "g/j", "a", "(" + LIST + "FF)$g/B;", faces, lo, hi);
        }
    }

    /** 每个网格只留前几个三角形: 顶点循环与原来相同,只是次数少,模拟器才能在时限内跑完。 */
    @SuppressWarnings("unchecked") static Object small(Object q) throws Exception {
        var out = new ArrayList<Object>();
        for (Object m : ((List<Object>) field(q, "a")).stream().limit(3).toList()) {
            int[] idx = Arrays.copyOf((int[]) field(m, "c0"), java.lang.Math.min(12, ((int[]) field(m, "c0")).length)); float[] pos = (float[]) field(m, "cV"); int total = pos.length / 3;
            int[] used = Arrays.stream(idx).distinct().toArray(), map = new int[total]; for (int i = 0; i < used.length; i++) map[used[i]] = i;
            for (int i = 0; i < idx.length; i++) idx[i] = map[idx[i]];
            var arrays = new Object[5]; int k = 0;
            for (String f : List.of("cV", "cW", "cX", "cY", "cZ")) {
                Object a = field(m, f); int w = java.lang.reflect.Array.getLength(a) / total; Object b = java.lang.reflect.Array.newInstance(a.getClass().componentType(), used.length * w);
                for (int i = 0; i < used.length; i++) System.arraycopy(a, used[i] * w, b, i * w, w);
                arrays[k++] = b;
            }
            out.add(inv(null, "g/L", "<init>", "(" + S + "[F[F[F[I[F[I)V", field(m, "c3"), arrays[0], arrays[1], arrays[2], arrays[3], arrays[4], idx));
        }
        return inv(null, "g/q", "<init>", "(" + LIST + "Lorg/joml/Vector3f;Lorg/joml/Vector3f;[$g/G;[I$g/i;)V", out, field(q, "b"), field(q, "c"), field(q, "d"), field(q, "e"), null);
    }

    static Vector3f vec() { return new Vector3f((float) r.nextGaussian(), (float) r.nextGaussian(), (float) r.nextGaussian()); }
    static Quaternionf quat() { return new Quaternionf((float) r.nextGaussian(), (float) r.nextGaussian(), (float) r.nextGaussian(), (float) r.nextGaussian()).normalize(); }
    static Matrix4f matrix(boolean singular) { return new Matrix4f().translationRotateScale(vec(), quat(), singular ? new Vector3f(0, 1, 1) : new Vector3f(1, 1 + r.nextFloat(), 1)); }

    @SuppressWarnings("unchecked") static void model(Object m, List<String> names, List<Object> all) throws Exception {
        var ns = new ArrayList<>(names); ns.add("missing"); String c = "g/m", n = any(ns), n2 = any(ns); double t = r.nextDouble() * 2; boolean loop = r.nextBoolean();
        var bones = new ArrayList<String>(); for (Object b : (Object[]) field(field(m, "a"), "d")) bones.add((String) field(b, "cD"));
        Set<String> some = new HashSet<>(); for (int i = 0; i < 3; i++) some.add(any(bones));
        inv(m, c, "d", "()" + SET); inv(m, c, "b", "()$g/q;"); inv(m, c, "b", "(" + S + ")D", n); inv(m, c, "a", "(" + S + ")" + MAT, any(bones)); inv(m, c, "a", "(" + S + ")" + MAT, "missing");
        inv(m, c, "c", "(" + S + "DZ)$g/n;", n, t, loop); inv(m, c, "b", "(" + S + "DZ)" + LIST, n, t, loop); inv(m, c, "b", "(" + S + "DZ" + SET + ")$g/n;", n, t, loop, some); inv(m, c, "a", "(" + S + "DZ" + SET + ")" + LIST, n, t, loop, some);
        inv(m, c, "a", "(" + S + "DZ" + S + "D" + SET + ")$g/n;", n, t, loop, n2, t * 0.5, some);
        Object over = inv(null, "g/E", "<init>", "(" + S + "D" + SET + "F)V", n2, t * 0.7, some, r.nextFloat());
        if (!(over instanceof Throwable)) inv(m, c, "a", "(" + S + "DZ" + LIST + ")$g/n;", n, t, loop, List.of(over));
        inv(m, c, "a", "(Lorg/joml/Matrix4fc;)$g/m;", r.nextInt(3) == 0 ? matrix(r.nextBoolean()) : new Matrix4f().translation(vec()).rotate(quat()));
        inv(m, c, "a", "(" + S + "D)$g/m;", n, t); inv(m, c, "c", "()$g/m;"); inv(m, c, "a", "($g/m;)$g/m;", any(all)); inv(m, c, "a", "($g/m;)$g/m;", m);
        inv(null, c, "a", "(" + LIST + ")$g/m;", List.of(m, r.nextInt(3) == 0 ? any(all) : m));
        inv(m, c, "a", "(" + S + S + ")$g/m;", any(List.of("/assets/blockdelta/weapon/w01/", "/assets/blockdelta/weapon/w06/", "/assets/x/../", "nope")), any(List.of("world.bin", "first_person.bin", "../x", "/a")));
        if (!((Map<?, ?>) field(m, "b")).isEmpty()) inv(m, c, "lambda$sampleFrame$1", "($g/H;" + S + ")$g/n;", any(new ArrayList<>(((Map<String, Object>) field(m, "b")).values())), n);
        Object other = any(all); var on = new ArrayList<>(((Map<String, Object>) field(other, "b")).keySet());
        var map = new HashMap<String, String>(); for (int i = 0; i < 3 && !on.isEmpty(); i++) map.put(any(ns), any(on));
        Object at = inv(m, c, "a", "($g/m;" + S + "Lorg/joml/Matrix4fc;" + S + MAP + ")$g/m;", other, r.nextInt(6) == 0 ? "Bad Name" : "part" + r.nextInt(3), matrix(r.nextInt(8) == 0), any(bones), map);
        if (!(at instanceof Throwable)) {
            if (all.size() < 400) all.add(at);
            var parts = (List<Object>) field(at, "d"); Object pose = inv(null, "g/F", "<init>", "(" + S + "D)V", on.isEmpty() ? "x" : any(on), t);
            for (String q : ns) { inv(at, c, "c", "(" + S + "DZ)$g/n;", q, t, loop); inv(at, c, "a", "(" + S + "DZ" + LIST + MAP + ")$g/n;", q, t, loop, List.of(), Map.of(field(any(parts), "cr"), pose)); if (r.nextInt(4) == 0) break; }
            inv(at, c, "a", "(Lorg/joml/Matrix4fc;)$g/m;", new Matrix4f()); inv(at, c, "c", "()$g/m;");
        }
    }
}
