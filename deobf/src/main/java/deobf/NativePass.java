package deobf;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;
import org.objectweb.asm.Handle;
import org.objectweb.asm.Label;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.*;

/** 用 native-lift 从机器码还原出的指令替换 native 方法,并移除 JNIC 的加载入口。 */
final class NativePass implements Opcodes {
    private static final Map<String, Integer> SIMPLE = new HashMap<>();

    static {
        for (int i = 0; i < org.objectweb.asm.util.Printer.OPCODES.length; i++) {
            SIMPLE.put(org.objectweb.asm.util.Printer.OPCODES[i], i);
        }
        SIMPLE.put("NULL", ACONST_NULL);
    }

    private final Jar jar;
    int restored, casts;

    NativePass(Jar jar) {
        this.jar = jar;
    }

    /** 类初始化里解密字符串以外的动作;已内联的字符串表字段随后删除。 */
    private void initializers(Path file) throws IOException {
        for (var e : JsonParser.parseString(Files.readString(file)).getAsJsonObject().entrySet()) {
            if (!e.getValue().isJsonArray()) continue;
            var c = jar.classes.get(e.getKey());
            var clinit = c.methods.stream().filter(m -> m.name.equals("<clinit>")).findFirst().orElseThrow();
            var body = new MethodNode(clinit.access, "<clinit>", "()V", null, null);
            for (JsonElement i : e.getValue().getAsJsonArray()) emit(body, i.getAsJsonArray(), new HashMap<>(), c.name);
            clinit.instructions.insert(body.instructions);
            clinit.maxStack += 8;
        }
    }

    private void dropUnusedStrings(java.util.List<String> statics) {
        var used = new java.util.HashSet<String>();
        for (var c : jar.classes.values()) for (var m : c.methods) for (var i : m.instructions) if (i instanceof FieldInsnNode f) used.add(f.owner + "\t" + f.name);
        for (String l : statics) {
            var p = l.split("\t");
            if (!p[2].endsWith("Ljava/lang/String;") || used.contains(p[0] + "\t" + p[1])) continue;
            jar.classes.get(p[0]).fields.removeIf(f -> f.name.equals(p[1]) && f.desc.equals(p[2]));
        }
    }

    void run(Path dir, Path mappings) throws IOException {
        try (var files = Files.list(dir)) {
            for (Path p : files.filter(f -> f.toString().endsWith(".json")).sorted().toList()) {
                restore(JsonParser.parseString(Files.readString(p)).getAsJsonObject());
            }
        }
        initializers(dir.resolve("../../static-init.json"));
        dropUnusedStrings(Files.readAllLines(mappings.resolve("native-statics.tsv")));
        for (var c : jar.classes.values()) {
            c.methods.removeIf(m -> m.name.startsWith("$jnic"));
            for (var m : c.methods) {
                for (var n : m.instructions.toArray()) {
                    if (n instanceof MethodInsnNode call && (call.name.startsWith("$jnic") || call.owner.startsWith("dev/jnic/"))) m.instructions.remove(n);
                }
                if ((m.access & ACC_NATIVE) != 0) throw new IllegalStateException("未还原 " + c.name + "." + m.name + m.desc);
            }
        }
    }

    private void restore(JsonObject o) {
        String owner = o.get("owner").getAsString(), name = o.get("name").getAsString(), desc = o.get("desc").getAsString();
        if (name.startsWith("$jnic")) return;
        var m = jar.classes.get(owner).methods.stream().filter(x -> x.name.equals(name) && x.desc.equals(desc)).findFirst().orElseThrow();
        if ((m.access & ACC_NATIVE) == 0) throw new IllegalStateException("不是 native: " + owner + "." + name + desc);
        m.access &= ~ACC_NATIVE;
        m.instructions = new InsnList();
        m.tryCatchBlocks.clear();
        var labels = new HashMap<String, LabelNode>();
        for (JsonElement e : o.getAsJsonArray("code")) emit(m, e.getAsJsonArray(), labels, owner);
        for (JsonElement e : o.getAsJsonArray("tries")) {
            var t = e.getAsJsonArray();
            m.tryCatchBlocks.add(new TryCatchBlockNode(label(labels, t.get(0)), label(labels, t.get(1)), label(labels, t.get(2)),
                    t.size() > 3 && !t.get(3).isJsonNull() ? t.get(3).getAsString() : "java/lang/Throwable"));
        }
        m.maxLocals = o.get("locals").getAsInt();
        m.maxStack = 200;
        new FlowPass().tidyHandlers(jar, owner, m);
        restored++;
    }

    private static LabelNode label(Map<String, LabelNode> labels, JsonElement name) {
        return labels.computeIfAbsent(name.getAsString(), k -> new LabelNode(new Label()));
    }

    private void emit(MethodNode m, JsonArray i, Map<String, LabelNode> labels, String owner) {
        var out = m.instructions;
        String op = i.get(0).getAsString();
        switch (op) {
            case "LABEL" -> out.add(label(labels, i.get(1)));
            case "LDC" -> out.add(constant(i.get(1).getAsString(), i.get(2)));
            case "CAST" -> {
                String have = i.get(1).getAsString(), want = i.get(2).getAsString();
                if (!assignable(have, want)) {
                    out.add(new TypeInsnNode(CHECKCAST, internal(want)));
                    casts++;
                }
            }
            case "INVOKE" -> {
                String kind = i.get(1).getAsString(), cls = i.get(2).getAsString();
                boolean itf = cls.charAt(0) != '[' && (jar.find(cls).access & ACC_INTERFACE) != 0;
                int code = switch (kind) {
                    case "static" -> INVOKESTATIC;
                    case "special" -> INVOKESPECIAL;
                    case "virtual" -> itf ? INVOKEINTERFACE : INVOKEVIRTUAL;
                    default -> throw new IllegalStateException(kind);
                };
                out.add(new MethodInsnNode(code, cls, i.get(3).getAsString(), i.get(4).getAsString(), itf));
            }
            case "FIELD" -> out.add(new FieldInsnNode(SIMPLE.get(i.get(1).getAsString()), i.get(2).getAsString(), i.get(3).getAsString(), i.get(4).getAsString()));
            case "NEW", "INSTANCEOF", "CHECKCAST" -> out.add(new TypeInsnNode(SIMPLE.get(op), i.get(1).getAsString()));
            case "NEWARRAY" -> newArray(out, i.get(1).getAsString());
            case "INDY" -> {
                var b = i.get(3).getAsJsonArray();
                var args = i.get(4).getAsJsonArray();
                var bsmArgs = new Object[args.size()];
                for (int k = 0; k < bsmArgs.length; k++) bsmArgs[k] = bootstrapArg(args.get(k).getAsJsonArray(), owner);
                for (var a : bsmArgs) {
                    if (!(a instanceof Handle h) || !h.getOwner().equals(owner) || !h.getName().startsWith("lambda$")) continue;
                    for (var x : jar.classes.get(owner).methods) if (x.name.equals(h.getName()) && x.desc.equals(h.getDesc())) x.access |= ACC_SYNTHETIC;
                }
                out.add(new InvokeDynamicInsnNode(i.get(1).getAsString(), i.get(2).getAsString(),
                        new Handle(H_INVOKESTATIC, b.get(0).getAsString(), b.get(1).getAsString(), b.get(2).getAsString(), false), bsmArgs));
            }
            case "SWITCH" -> {
                var keys = i.get(1).getAsJsonArray();
                var to = i.get(2).getAsJsonArray();
                var k = new int[keys.size()];
                var l = new LabelNode[k.length];
                for (int n = 0; n < k.length; n++) {
                    k[n] = keys.get(n).getAsInt();
                    l[n] = label(labels, to.get(n));
                }
                boolean dense = k.length > 0 && k[k.length - 1] - k[0] == k.length - 1;
                out.add(dense ? new TableSwitchInsnNode(k[0], k[k.length - 1], label(labels, i.get(3)), l)
                        : new LookupSwitchInsnNode(label(labels, i.get(3)), k, l));
            }
            case "ABS" -> {
                String t = i.get(1).getAsString();
                out.add(new MethodInsnNode(INVOKESTATIC, "java/lang/Math", "abs", "(" + t + ")" + t));
            }
            case "F2RAW" -> out.add(new MethodInsnNode(INVOKESTATIC, "java/lang/Float", "floatToRawIntBits", "(F)I"));
            case "RAW2F" -> out.add(new MethodInsnNode(INVOKESTATIC, "java/lang/Float", "intBitsToFloat", "(I)F"));
            case "D2RAW" -> out.add(new MethodInsnNode(INVOKESTATIC, "java/lang/Double", "doubleToRawLongBits", "(D)J"));
            case "RAW2D" -> out.add(new MethodInsnNode(INVOKESTATIC, "java/lang/Double", "longBitsToDouble", "(J)D"));
            case "ICMPU" -> out.add(new MethodInsnNode(INVOKESTATIC, "java/lang/Integer", "compareUnsigned", "(II)I"));
            case "LCMPU" -> out.add(new MethodInsnNode(INVOKESTATIC, "java/lang/Long", "compareUnsigned", "(JJ)I"));
            default -> {
                Integer code = SIMPLE.get(op);
                if (code == null) throw new IllegalStateException("未知指令 " + i);
                if (code >= ILOAD && code <= ALOAD || code >= ISTORE && code <= ASTORE) out.add(new VarInsnNode(code, i.get(1).getAsInt()));
                else if (code >= IFEQ && code <= GOTO || code == IFNULL || code == IFNONNULL) out.add(new JumpInsnNode(code, label(labels, i.get(1))));
                else out.add(new InsnNode(code));
            }
        }
    }

    private static AbstractInsnNode constant(String type, JsonElement v) {
        return switch (type) {
            case "I" -> Insns.pushInt(v.getAsInt());
            case "L", "J" -> Insns.pushLong(Long.parseLong(v.getAsString()));
            case "F" -> number(Float.intBitsToFloat((int) v.getAsLong()));
            case "D" -> number(Double.longBitsToDouble(Long.parseLong(v.getAsString())));
            case "STRING" -> new LdcInsnNode(v.getAsString());
            case "CLASS" -> new LdcInsnNode(Type.getObjectType(v.getAsString()));
            default -> throw new IllegalStateException(type);
        };
    }

    private static AbstractInsnNode number(Object v) {
        if (v.equals(0f)) return new InsnNode(FCONST_0);
        if (v.equals(1f)) return new InsnNode(FCONST_1);
        if (v.equals(2f)) return new InsnNode(FCONST_2);
        if (v.equals(0d)) return new InsnNode(DCONST_0);
        if (v.equals(1d)) return new InsnNode(DCONST_1);
        return new LdcInsnNode(v);
    }

    private static void newArray(InsnList out, String elem) {
        int t = "ZCFDBSIJ".indexOf(elem);
        if (t >= 0) out.add(new IntInsnNode(NEWARRAY, T_BOOLEAN + t));
        else out.add(new TypeInsnNode(ANEWARRAY, elem.charAt(0) == 'L' ? elem.substring(1, elem.length() - 1) : elem));
    }

    /** 引导方法参数在机器码里以 MethodType/MethodHandle 的查找调用出现,这里换回常量。 */
    private Object bootstrapArg(JsonArray a, String owner) {
        String kind = a.get(0).getAsString();
        if (kind.equals("string")) return a.get(1).getAsString();
        if (kind.equals("class")) return Type.getObjectType(a.get(1).getAsString());
        if (!kind.equals("dyn")) throw new IllegalStateException("引导参数 " + a);
        String name = a.get(3).getAsString();
        var args = a.get(5).getAsJsonArray();
        if (name.equals("fromMethodDescriptorString")) return Type.getMethodType(args.get(0).getAsJsonArray().get(1).getAsString());
        int tag = switch (name) {
            case "findStatic" -> H_INVOKESTATIC;
            case "findVirtual" -> H_INVOKEVIRTUAL;
            case "findSpecial" -> H_INVOKESPECIAL;
            default -> throw new IllegalStateException("引导参数 " + a);
        };
        String cls = args.get(1).getAsJsonArray().get(1).getAsString();
        var type = (Type) bootstrapArg(args.get(3).getAsJsonArray(), owner);
        boolean itf = (jar.find(cls).access & ACC_INTERFACE) != 0;
        return new Handle(tag == H_INVOKEVIRTUAL && itf ? H_INVOKEINTERFACE : tag, cls, args.get(2).getAsJsonArray().get(1).getAsString(), type.getDescriptor(), itf);
    }

    private static String internal(String desc) {
        return desc.charAt(0) == 'L' ? desc.substring(1, desc.length() - 1) : desc;
    }

    private boolean assignable(String have, String want) {
        if (have.equals(want) || want.equals("Ljava/lang/Object;")) return true;
        if (have.charAt(0) == '[') {
            if (want.charAt(0) != '[') return want.equals("Ljava/lang/Cloneable;") || want.equals("Ljava/io/Serializable;");
            String a = have.substring(1), b = want.substring(1);
            return a.length() > 1 && b.length() > 1 && assignable(a, b);
        }
        if (want.charAt(0) == '[') return false;
        return subtype(internal(have), internal(want));
    }

    private boolean subtype(String c, String of) {
        for (; c != null; c = jar.find(c).superName) {
            if (c.equals(of)) return true;
            for (String i : jar.find(c).interfaces) if (subtype(i, of)) return true;
        }
        return false;
    }
}
