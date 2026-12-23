package deobf;

import java.io.IOException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.TreeMap;
import java.util.zip.ZipFile;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodNode;

/** 只读扫描原始 JAR,输出类清单与 native 方法清单。不加载、不执行目标类。 */
public final class InventoryMain {
    public static void main(String[] args) throws IOException {
        Path inputDir = Path.of(args[0]);
        Path outputDir = Files.createDirectories(Path.of(args[1]));
        var classes = new TreeMap<String, ClassNode>();
        try (var zip = new ZipFile(findInput(inputDir).toFile())) {
            for (var entry : zip.stream().filter(e -> e.getName().endsWith(".class")).toList()) {
                try (var in = zip.getInputStream(entry)) {
                    var node = new ClassNode();
                    new ClassReader(in).accept(node, 0);
                    classes.put(node.name, node);
                }
            }
        }

        List<String> classRows = new ArrayList<>(List.of("class\tmajor\tfields\tmethods\tnative_methods"));
        List<String> nativeRows = new ArrayList<>(List.of("class\tmethod\tdescriptor\tstatic\tkind"));
        int functional = 0;
        for (var node : classes.values()) {
            int natives = 0;
            for (MethodNode method : node.methods) {
                if ((method.access & Opcodes.ACC_NATIVE) == 0) continue;
                natives++;
                boolean bootstrap = method.name.startsWith("$jnic");
                if (!bootstrap) functional++;
                nativeRows.add(String.join("\t", node.name, method.name, method.desc,
                        Boolean.toString((method.access & Opcodes.ACC_STATIC) != 0),
                        bootstrap ? "bootstrap" : "functional"));
            }
            classRows.add(node.name + "\t" + (node.version & 0xffff) + "\t" + node.fields.size()
                    + "\t" + node.methods.size() + "\t" + natives);
        }
        Files.write(outputDir.resolve("classes.tsv"), classRows);
        Files.write(outputDir.resolve("native-methods.tsv"), nativeRows);
        System.out.printf("classes=%d native=%d functional=%d%n",
                classes.size(), nativeRows.size() - 1, functional);
    }

    private static Path findInput(Path dir) throws IOException {
        List<Path> found = new ArrayList<>();
        try (DirectoryStream<Path> jars = Files.newDirectoryStream(dir, "*-obf.jar")) {
            jars.forEach(found::add);
        }
        if (found.size() != 1) throw new IOException("需要恰好一个 *-obf.jar,实际: " + found);
        return found.getFirst();
    }
}
