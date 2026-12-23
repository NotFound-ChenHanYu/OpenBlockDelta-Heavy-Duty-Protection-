import org.objectweb.asm.*;
import org.objectweb.asm.commons.*;
import org.objectweb.asm.tree.*;

import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/**
 * 反向改名：把 rebuild 编译产物（语义名）按 mappings/symbols.tsv 映射回原混淆名。
 * 用法: ReverseRename <symbols.tsv> <编译输出class目录> <输出jar> [未匹配成员诊断tsv]
 */
public final class ReverseRename {
    record Row(String id, String kind, String owner, String name, String desc, String newOwner, String newName) { }

    static final class Mapping extends Remapper {
        final Map<String, String> classMap;
        final Map<String, String> memberMap;
        final Map<String, ClassNode> classes;

        Mapping(Map<String, String> classMap, Map<String, String> memberMap, Map<String, ClassNode> classes) {
            this.classMap = classMap; this.memberMap = memberMap; this.classes = classes;
        }

        @Override public String map(String internalName) {
            return classMap.getOrDefault(internalName, internalName);
        }

        String lookupMember(String kind, String owner, String name, String desc) {
            ArrayDeque<String> q = new ArrayDeque<>(List.of(owner));
            Set<String> seen = new HashSet<>();
            while (!q.isEmpty()) {
                String o = q.poll();
                if (!seen.add(o)) continue;
                String r = memberMap.get(kind + "\0" + o + "\0" + name + "\0" + desc);
                if (r != null) return r;
                ClassNode n = classes.get(o);
                if (n == null) continue;
                if (n.superName != null) q.add(n.superName);
                q.addAll(n.interfaces);
            }
            return null;
        }

        @Override public String mapMethodName(String owner, String name, String desc) {
            if (owner.startsWith("[")) return name;
            String r = lookupMember("method", owner, name, desc);
            return r == null ? name : r;
        }

        @Override public String mapFieldName(String owner, String name, String desc) {
            if (owner.startsWith("[")) return name;
            String r = lookupMember("field", owner, name, desc);
            return r == null ? name : r;
        }

        @Override public String mapRecordComponentName(String owner, String name, String desc) {
            return mapFieldName(owner, name, desc);
        }

        @Override public String mapInvokeDynamicMethodName(String name, String desc, Handle bsm, Object... args) {
            if (bsm.getOwner().equals("java/lang/invoke/LambdaMetafactory")) {
                String owner = Type.getReturnType(desc).getInternalName();
                String r = lookupMember("method", owner, name, ((Type) args[0]).getDescriptor());
                return r == null ? name : r;
            }
            return name;
        }
    }

    public static void main(String[] args) throws Exception {
        List<String> lines = Files.readAllLines(Path.of(args[0]), StandardCharsets.UTF_8);
        List<Row> rows = new ArrayList<>();
        for (int i = 1; i < lines.size(); i++) {
            String l = lines.get(i);
            if (l.isBlank()) continue;
            String[] p = l.split("\t", -1);
            rows.add(new Row(p[0], p[1], p[2], p.length > 3 ? p[3] : "", p.length > 4 ? p[4] : "",
                    p.length > 5 ? p[5] : "", p.length > 6 ? p[6] : ""));
        }

        Map<String, String> classMap = new HashMap<>(); // semantic -> obf
        Map<String, String> forward = new HashMap<>(); // obf -> semantic
        for (Row r : rows) if (r.kind.equals("class") && !r.newOwner.isEmpty()) {
            classMap.put(r.newOwner, r.owner);
            forward.put(r.owner, r.newOwner);
        }

        Path in = Path.of(args[1]);
        Map<String, ClassNode> classes = new TreeMap<>();
        try (var walk = Files.walk(in)) {
            for (Path p : walk.filter(x -> x.toString().endsWith(".class")).sorted().toList()) {
                ClassNode n = new ClassNode();
                new ClassReader(Files.readAllBytes(p)).accept(n, 0);
                classes.put(n.name, n);
            }
        }

        // 成员表的 desc 是混淆态，正向 classMap 还原成语义态作为查表键
        Map<String, String> memberMap = new HashMap<>();
        int memberRows = 0;
        for (Row r : rows) {
            if (r.kind.equals("class") || r.name.isEmpty()) continue;
            if (!r.kind.equals("method") && !r.kind.equals("field")) continue;
            String semDesc = mapDesc(r.desc, n -> forward.getOrDefault(n, n));
            String k = r.kind + "\0" + r.newOwner + "\0" + r.newName + "\0" + semDesc;
            String prev = memberMap.put(k, r.name);
            if (prev != null && !prev.equals(r.name)) throw new IllegalStateException("映射冲突 " + k + " -> " + prev + " / " + r.name);
            memberRows++;
        }

        // 手工改写把外层方法改名后，javac 生成的 lambda$ 合成方法名与原混淆 jar 不同；按别名表对回去
        int aliasCount = 0;
        if (args.length > 4 && Files.exists(Path.of(args[4]))) {
            for (String l : Files.readAllLines(Path.of(args[4]), StandardCharsets.UTF_8)) {
                if (l.isBlank() || l.startsWith("#")) continue;
                String[] p = l.split("\t");
                if (p.length < 4) throw new IllegalStateException("别名表格式错误: " + l);
                String semOwner = forward.get(p[0]);
                if (semOwner == null) throw new IllegalStateException("别名表类不存在: " + p[0]);
                String k = "method\0" + semOwner + "\0" + p[1] + "\0" + p[3];
                if (memberMap.put(k, p[2]) != null) throw new IllegalStateException("别名与映射冲突: " + l);
                aliasCount++;
            }
        }

        Mapping mapping = new Mapping(classMap, memberMap, classes);
        Map<String, byte[]> out = new TreeMap<>();
        StringBuilder diag = new StringBuilder("class\tkind\tname\tdesc\n");
        for (ClassNode c : classes.values()) {
            String mapped = classMap.get(c.name);
            if (mapped != null) {
                for (MethodNode m : c.methods) {
                    if (m.name.equals("<init>") || m.name.equals("<clinit>")) continue;
                    if (mapping.lookupMember("method", c.name, m.name, m.desc) == null)
                        diag.append(mapped).append("\tmethod\t").append(m.name).append('\t').append(m.desc).append('\n');
                }
                for (FieldNode f : c.fields) {
                    if (mapping.lookupMember("field", c.name, f.name, f.desc) == null)
                        diag.append(mapped).append("\tfield\t").append(f.name).append('\t').append(f.desc).append('\n');
                }
            }
            ClassNode remapped = new ClassNode();
            c.accept(new ClassRemapper(remapped, mapping));
            // record 的 ObjectMethods bootstrap 参数里是分号分隔的字段名，ASM 不会自动改名，按已映射的 Handle 重建
            for (MethodNode m : remapped.methods) for (var i : m.instructions) {
                if (i instanceof InvokeDynamicInsnNode d && d.bsm.getOwner().equals("java/lang/runtime/ObjectMethods")) {
                    var parts = new ArrayList<String>();
                    for (int k = 2; k < d.bsmArgs.length; k++) parts.add(((Handle) d.bsmArgs[k]).getName());
                    d.bsmArgs[1] = String.join(";", parts);
                }
            }
            ClassWriter w = new ClassWriter(0);
            remapped.accept(w);
            byte[] b = w.toByteArray();
            ClassNode check = new ClassNode();
            new ClassReader(b).accept(check, 0);
            if (out.put(check.name, b) != null) throw new IllegalStateException("输出类名冲突 " + check.name);
        }

        try (ZipOutputStream z = new ZipOutputStream(Files.newOutputStream(Path.of(args[2])))) {
            for (var e : out.entrySet()) {
                z.putNextEntry(new ZipEntry(e.getKey() + ".class"));
                z.write(e.getValue());
                z.closeEntry();
            }
        }
        if (args.length > 3) Files.writeString(Path.of(args[3]), diag.toString(), StandardCharsets.UTF_8);
        System.out.printf("classes=%d mappedClasses=%d memberRows=%d aliases=%d unmappedMembers=%d%n",
                out.size(), classMap.size(), memberRows, aliasCount, diag.toString().split("\n").length - 1);
    }

    interface Fn { String apply(String s); }

    static String mapDesc(String desc, Fn f) {
        StringBuilder b = new StringBuilder();
        int i = 0;
        while (i < desc.length()) {
            char ch = desc.charAt(i);
            if (ch == 'L') {
                int j = desc.indexOf(';', i);
                b.append('L').append(f.apply(desc.substring(i + 1, j))).append(';');
                i = j + 1;
            } else { b.append(ch); i++; }
        }
        return b.toString();
    }
}
