package deobf;

import java.io.BufferedOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.function.Predicate;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.ClassNode;

/** 内存中的类集合,加上按需从原 JAR 复制的资源。 */
final class Jar {
    private static final long FIXED_TIME = 1735689600000L;

    final Path source;
    final Map<String, ClassNode> classes = new TreeMap<>();
    /** 类层次查询用的依赖(Minecraft、JOML 等),只读类头。 */
    private final Map<String, ClassNode> library = new TreeMap<>();
    private final List<ZipFile> classpath = new ArrayList<>();

    Jar(Path source, List<Path> classpath) throws IOException {
        this.source = source;
        for (Path p : classpath) this.classpath.add(new ZipFile(p.toFile()));
        try (var zip = new ZipFile(source.toFile())) {
            for (var e : zip.stream().filter(e -> e.getName().endsWith(".class")).toList()) {
                var node = new ClassNode();
                new ClassReader(zip.getInputStream(e).readAllBytes()).accept(node, ClassReader.SKIP_FRAMES);
                classes.put(node.name, node);
            }
        }
    }

    void write(Path target, Predicate<String> keepResource) throws IOException {
        try (var in = new ZipFile(source.toFile());
             var out = new ZipOutputStream(new BufferedOutputStream(Files.newOutputStream(target)))) {
            for (var c : classes.values()) {
                var writer = new HierarchyWriter();
                c.accept(writer);
                put(out, c.name + ".class", writer.toByteArray());
            }
            for (var e : in.stream().sorted((a, b) -> a.getName().compareTo(b.getName())).toList()) {
                if (e.isDirectory() || e.getName().endsWith(".class") || !keepResource.test(e.getName())) continue;
                put(out, e.getName(), in.getInputStream(e).readAllBytes());
            }
        }
    }

    private static void put(ZipOutputStream out, String name, byte[] data) throws IOException {
        var e = new ZipEntry(name);
        e.setTime(FIXED_TIME);
        if (!name.endsWith(".class") && !name.endsWith(".json")) { // 资源本身已压缩
            var crc = new CRC32();
            crc.update(data);
            e.setMethod(ZipEntry.STORED);
            e.setSize(data.length);
            e.setCrc(crc.getValue());
        }
        out.putNextEntry(e);
        out.write(data);
        out.closeEntry();
    }

    ClassNode find(String name) {
        var own = classes.get(name);
        if (own != null) return own;
        return library.computeIfAbsent(name, this::readLibrary);
    }

    private ClassNode readLibrary(String name) {
        try {
            for (var zip : classpath) {
                var e = zip.getEntry(name + ".class");
                if (e != null) return header(zip.getInputStream(e).readAllBytes());
            }
            try (var in = ClassLoader.getPlatformClassLoader().getResourceAsStream(name + ".class")) {
                if (in != null) return header(in.readAllBytes());
            }
            try (var in = Object.class.getResourceAsStream("/" + name + ".class")) {
                if (in != null) return header(in.readAllBytes());
            }
        } catch (IOException ex) {
            throw new java.io.UncheckedIOException(ex);
        }
        throw new IllegalStateException("类路径里找不到 " + name);
    }

    private static ClassNode header(byte[] data) {
        var node = new ClassNode();
        new ClassReader(data).accept(node, ClassReader.SKIP_CODE | ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
        return node;
    }

    private final class HierarchyWriter extends ClassWriter {
        HierarchyWriter() {
            super(COMPUTE_FRAMES);
        }

        @Override
        protected String getCommonSuperClass(String a, String b) {
            if ((find(a).access & Opcodes.ACC_INTERFACE) != 0 || (find(b).access & Opcodes.ACC_INTERFACE) != 0) {
                return "java/lang/Object";
            }
            var chain = new ArrayList<String>();
            for (String c = a; c != null; c = find(c).superName) chain.add(c);
            for (String c = b; c != null; c = find(c).superName) if (chain.contains(c)) return c;
            return "java/lang/Object";
        }
    }
}
