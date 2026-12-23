package deobf;

import java.nio.file.Files;
import java.nio.file.Path;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.analysis.Analyzer;
import org.objectweb.asm.tree.analysis.BasicVerifier;

/** 用法: DeobfMain 输入.jar 输出.jar mappings目录 类路径清单文件(每行一个 jar) [native-lift/build/ssa] */
public final class DeobfMain {
    public static void main(String[] args) throws Exception {
        Path input = Path.of(args[0]), output = Path.of(args[1]), mappings = Path.of(args[2]);
        boolean resources = !Boolean.getBoolean("deobf.classesOnly");
        var jar = new Jar(input, Files.readAllLines(Path.of(args[3])).stream().map(Path::of).toList());

        jar.classes.keySet().removeIf(n -> n.startsWith("dev/jnic/")); // 加载器运行时

        for (var c : jar.classes.values()) for (var m : c.methods) m.maxStack += 16; // 变换期间留余量,写出时重算
        var strings = new StringPass();
        strings.run(jar);
        System.out.printf("字符串: 类=%d 字符串=%d 内联读取=%d 未内联=%d%n",
                strings.classes, strings.strings, strings.reads, strings.unresolved);
        var flow = new FlowPass();
        flow.run(jar);
        if (args.length > 4) strings.inlineNative(jar, Files.readAllLines(mappings.resolve("native-statics.tsv")));
        Files.write(mappings.resolve("string-pool.tsv"), strings.pool);
        java.nio.file.Files.writeString(Path.of(args[2], "opaque-flags.tsv"), "class\tfield\n" + String.join("\n", flow.flags.stream().map(s -> s.replace(".", "\t")).toList()) + "\n");
        System.out.println("控制流: 标志=" + flow.flags.size() + " 异常去向核对=" + flow.routesChecked + " " + flow.counts);

        if (args.length > 4) {
            var natives = new NativePass(jar);
            natives.run(Path.of(args[4]), mappings);
            System.out.println("native: 还原=" + natives.restored + " 补类型转换=" + natives.casts);
        }

        if (args.length > 5) { // 第 6 个参数: names.tsv
            var rename = new RenamePass(jar, Path.of(args[5]));
            rename.run(mappings, args.length > 6 && args[6].equals("strict"));
            System.out.println("命名: 类=" + rename.classes.size() + " 成员=" + rename.members.size() + " 未命名=" + rename.unnamed);
        }

        int ok = 0, bad = 0;
        for (var c : jar.classes.values()) {
            for (var m : c.methods) {
                if ((m.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0) continue;
                try {
                    m.maxStack = 200;
                    m.maxLocals = Math.max(m.maxLocals, 400);
                    new Analyzer<>(new BasicVerifier()).analyze(c.name, m);
                    ok++;
                } catch (Exception e) {
                    bad++;
                    System.out.println("  校验失败 " + c.name + "." + m.name + m.desc + ": " + e.getMessage());
                }
            }
        }
        System.out.printf("校验: 通过=%d 失败=%d%n", ok, bad);
        if (bad > 0) System.exit(1);
        jar.write(output, n -> !n.startsWith("dev/jnic/") && (resources || n.endsWith(".json") && !n.startsWith("assets/")));
    }
}
