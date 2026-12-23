package deobf;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import org.objectweb.asm.Handle;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.commons.ClassRemapper;
import org.objectweb.asm.commons.Remapper;
import org.objectweb.asm.tree.*;

/**
 * 语义命名。每个短名符号先得到稳定编号 (C 类 / m 方法 / f 字段),编号到名字的对应由人工阅读后写在 mappings/names.tsv;
 * 没有名字的符号保留编号。覆写关系、record 分量与访问器、函数接口与 lambda 按同一符号处理。
 */
final class RenamePass implements Opcodes {
    private static final String ROOT = "dev/nachoneko/blockdelta/";
    private final Jar jar;
    private final Map<String, String> names = new HashMap<>();
    private final Map<String, String> parent = new TreeMap<>();
    final Map<String, String> classes = new TreeMap<>(), members = new TreeMap<>();
    final List<String> report = new ArrayList<>(List.of("id\tkind\towner\tname\tdesc\tnew_owner\tnew_name"));
    int unnamed;

    RenamePass(Jar jar, Path namesFile) throws IOException {
        this.jar = jar;
        if (Files.exists(namesFile)) for (String l : Files.readAllLines(namesFile)) {
            if (l.isBlank() || l.startsWith("#")) continue;
            var p = l.strip().split("\\s+");
            if (p.length % 2 != 0) throw new IllegalStateException("编号与名称不成对 " + l);
            for (int k = 0; k < p.length; k += 2) if (names.put(p[k], p[k + 1]) != null) throw new IllegalStateException("重复命名 " + p[k]);
        }
    }

    private static boolean isShort(String s) { return s.length() <= 2; }

    private String root(String k) { String r = k; while (!parent.get(r).equals(r)) r = parent.get(r); return r; }

    private void link(String a, String b) { String x = root(a), y = root(b); if (x.compareTo(y) < 0) parent.put(y, x); else parent.put(x, y); }

    private static String f(ClassNode c, FieldNode f) { return "f:" + c.name + "." + f.name + ":" + f.desc; }
    private static String m(String c, String n, String d) { return "m:" + c + "." + n + d; }

    private static String recordMethod(ClassNode c, MethodNode m) {
        if (!"java/lang/Record".equals(c.superName)) return null;
        for (var i : m.instructions) if (i instanceof InvokeDynamicInsnNode d && d.bsm.getOwner().equals("java/lang/runtime/ObjectMethods")) return standardName(d);
        return null;
    }

    /** 有些记录类连 toString/equals/hashCode 都被改名了,按签名还原。 */
    private static String standardName(InvokeDynamicInsnNode d) {
        return switch (Type.getReturnType(d.desc).getSort()) { case Type.INT -> "hashCode"; case Type.BOOLEAN -> "equals"; default -> "toString"; };
    }

    void run(Path mappings, boolean strict) throws IOException {
        var broken = new HashMap<String, String>();
        for (var c : jar.classes.values()) {
            for (var x : c.fields) if (isShort(x.name)) parent.put(f(c, x), f(c, x));
            for (var x : c.methods) {
                String std = recordMethod(c, x);
                if (std != null) { if (!std.equals(x.name)) broken.put(m(c.name, x.name, x.desc), std); continue; }
                if (isShort(x.name)) parent.put(m(c.name, x.name, x.desc), m(c.name, x.name, x.desc));
            }
        }
        for (var c : jar.classes.values()) for (var x : c.methods) {
            String key = m(c.name, x.name, x.desc);
            if (!parent.containsKey(key)) continue;
            for (var f : c.fields) if ("java/lang/Record".equals(c.superName) && (f.access & ACC_STATIC) == 0 && f.name.equals(x.name) && x.desc.equals("()" + f.desc)) link(key, f(c, f));
            if ((x.access & (ACC_STATIC | ACC_PRIVATE)) != 0) continue;
            var queue = new ArrayDeque<>(supers(c));
            while (!queue.isEmpty()) {
                var s = jar.find(queue.poll());
                if (s.methods.stream().anyMatch(y -> y.name.equals(x.name) && y.desc.equals(x.desc) && (y.access & ACC_PRIVATE) == 0)) {
                    if (!jar.classes.containsKey(s.name)) throw new IllegalStateException("短名方法覆写了库方法 " + key + " <- " + s.name);
                    link(key, m(s.name, x.name, x.desc));
                }
                queue.addAll(supers(s));
            }
        }
        int ci = 0, fi = 0, mi = 0;
        for (var c : jar.classes.values()) {
            String simple = c.name.substring(c.name.lastIndexOf('/') + 1);
            if (!isShort(simple)) continue;
            String id = "C%03d".formatted(++ci), n = names.get(id);
            if (n == null) unnamed++;
            classes.put(c.name, n == null ? c.name.substring(0, c.name.lastIndexOf('/') + 1) + id : ROOT + n);
            report.add(id + "\tclass\t" + c.name + "\t\t\t" + classes.get(c.name) + "\t");
        }
        var ids = new HashMap<String, String>();
        for (var c : jar.classes.values()) {
            String owner = classes.getOrDefault(c.name, c.name);
            for (var x : c.fields) if (parent.containsKey(f(c, x))) {
                String r = root(f(c, x));
                if (!ids.containsKey(r)) ids.put(r, "f%03d".formatted(++fi));
                add(ids.get(r), "field", c.name, x.name, x.desc, owner, f(c, x));
            }
            for (var x : c.methods) {
                String key = m(c.name, x.name, x.desc);
                if (broken.containsKey(key)) { members.put(key, broken.get(key)); report.add("-\tmethod\t" + c.name + "\t" + x.name + "\t" + x.desc + "\t" + owner + "\t" + broken.get(key)); }
                if (!parent.containsKey(key)) continue;
                String r = root(key);
                if (!ids.containsKey(r)) ids.put(r, "m%03d".formatted(++mi));
                add(ids.get(r), "method", c.name, x.name, x.desc, owner, key);
            }
        }
        for (String id : names.keySet()) if (report.stream().noneMatch(l -> l.startsWith(id + "\t"))) throw new IllegalStateException("names.tsv 中的编号不存在: " + id);
        var remapper = new Mapper();
        var out = new TreeMap<String, ClassNode>();
        for (var c : jar.classes.values()) {
            var n = new ClassNode();
            c.accept(new ClassRemapper(n, remapper));
            for (var x : n.methods) for (var i : x.instructions) if (i instanceof InvokeDynamicInsnNode d && d.bsm.getOwner().equals("java/lang/runtime/ObjectMethods")) {
                var parts = new ArrayList<String>();
                for (int k = 2; k < d.bsmArgs.length; k++) parts.add(((Handle) d.bsmArgs[k]).getName());
                d.bsmArgs[1] = String.join(";", parts);
                d.name = standardName(d);
            }
            n.sourceFile = null;
            restoreShape(n);
            if (out.put(n.name, n) != null) throw new IllegalStateException("类名冲突 " + n.name);
        }
        for (var c : out.values()) {
            if (c.outerClass != null) out.get(c.outerClass).innerClasses.add(new InnerClassNode(c.name, null, null, ACC_STATIC | ACC_SYNTHETIC));
            var seen = new java.util.HashSet<String>();
            for (var x : c.fields) if (!seen.add(x.name)) throw new IllegalStateException("字段重名 " + c.name + "." + x.name);
            for (var x : c.methods) if ((x.access & ACC_BRIDGE) == 0 && !seen.add(x.name + x.desc.substring(0, x.desc.indexOf(')')))) throw new IllegalStateException("方法重名 " + c.name + "." + x.name + x.desc);
        }
        var folded = new HashMap<String, String>();
        for (String n : out.keySet()) if (folded.put(n.toLowerCase(java.util.Locale.ROOT), n) != null) throw new IllegalStateException("类名只差大小写 " + n);
        jar.classes.clear();
        jar.classes.putAll(out);
        Files.write(mappings.resolve("symbols.tsv"), report);
        if (strict && unnamed > 0) throw new IllegalStateException("还有 " + unnamed + " 个符号没有命名");
    }

    /** 混淆器打乱了成员顺序。枚举常量按序号、静态字段按初始化顺序排回去; lambda 与 switch 辅助类补回合成标记。 */
    private static void restoreShape(ClassNode c) {
        for (var m : c.methods) if (m.name.startsWith("lambda$")) m.access |= ACC_SYNTHETIC;
        int dollar = c.name.lastIndexOf('$');
        if (dollar > 0 && c.name.substring(dollar + 1).chars().allMatch(Character::isDigit)) {
            c.access |= ACC_SYNTHETIC;
            for (var f : c.fields) f.access |= ACC_SYNTHETIC;
            c.outerClass = c.name.substring(0, dollar);
            c.innerClasses.add(new InnerClassNode(c.name, null, null, ACC_STATIC | ACC_SYNTHETIC));
        }
        var order = new HashMap<String, Integer>();
        for (var m : c.methods) if (m.name.equals("<clinit>")) for (var i : m.instructions) {
            if (i instanceof FieldInsnNode f && f.getOpcode() == PUTSTATIC && f.owner.equals(c.name)) order.putIfAbsent(f.name, order.size());
        }
        if ((c.access & ACC_ENUM) != 0) for (var m : c.methods) {
            if (!m.name.equals("$values")) continue;
            m.access |= ACC_SYNTHETIC;
            int n = -1000;
            for (var i : m.instructions) if (i instanceof FieldInsnNode f) order.put(f.name, n++);
            for (var f : c.fields) if (f.name.equals("$VALUES")) f.access |= ACC_SYNTHETIC;
        }
        c.fields.sort(java.util.Comparator.comparingInt((FieldNode f) -> (f.access & ACC_STATIC) == 0 ? 100000 : order.getOrDefault(f.name, -1)));
    }

    private static List<String> supers(ClassNode c) { var l = new ArrayList<>(c.interfaces); if (c.superName != null) l.add(c.superName); return l; }

    private void add(String id, String kind, String owner, String name, String desc, String newOwner, String key) {
        String n = names.get(id);
        if (n == null) { unnamed++; n = id; }
        members.put(key, n);
        report.add(id + "\t" + kind + "\t" + owner + "\t" + name + "\t" + desc + "\t" + newOwner + "\t" + n);
    }

    private final class Mapper extends Remapper {
        Mapper() { super(Opcodes.ASM9); }
        @Override public String map(String n) { return classes.getOrDefault(n, n); }

        private String member(String owner, String key) {
            if (owner.startsWith("[")) return null;
            var queue = new ArrayDeque<>(List.of(owner));
            while (!queue.isEmpty()) {
                String o = queue.poll();
                if (!jar.classes.containsKey(o)) continue;
                String n = members.get(key.substring(0, 2) + o + key.substring(2));
                if (n != null) return n;
                queue.addAll(supers(jar.classes.get(o)));
            }
            return null;
        }
        @Override public String mapMethodName(String o, String n, String d) { String r = member(o, "m:." + n + d); return r == null ? n : r; }
        @Override public String mapFieldName(String o, String n, String d) { String r = member(o, "f:." + n + ":" + d); return r == null ? n : r; }
        @Override public String mapRecordComponentName(String o, String n, String d) { return mapFieldName(o, n, d); }
        @Override public String mapInvokeDynamicMethodName(String n, String d, Handle bsm, Object... args) {
            return bsm.getOwner().equals("java/lang/invoke/LambdaMetafactory") ? mapMethodName(Type.getReturnType(d).getInternalName(), n, ((Type) args[0]).getDescriptor()) : n;
        }
    }
}
