package jnicfucker;

import com.google.gson.*;
import org.objectweb.asm.*;
import org.objectweb.asm.tree.*;
import org.objectweb.asm.tree.analysis.*;
import org.objectweb.asm.util.Printer;
import java.io.*;
import java.nio.file.*;
import java.util.*;
import java.util.jar.*;

public final class BytecodeTool implements Opcodes {
    private static final Gson GSON = new GsonBuilder().setPrettyPrinting().create();
    private static final Map<String, Integer> OPS = new HashMap<>();
    static { for (int i = 0; i < Printer.OPCODES.length; i++) if (Printer.OPCODES[i] != null) OPS.put(Printer.OPCODES[i], i); }

    static Map<String, Object> map(Object... a) {
        Map<String, Object> m = new LinkedHashMap<>();
        for (int i = 0; i < a.length; i += 2) m.put((String)a[i], a[i+1]);
        return m;
    }
    static Map<String, ClassNode> read(Path input) throws IOException {
        Map<String, ClassNode> classes = new LinkedHashMap<>();
        try (JarFile jar = new JarFile(input.toFile())) {
            for (JarEntry e : Collections.list(jar.entries())) if (e.getName().endsWith(".class") && !e.getName().startsWith("META-INF/versions/")) {
                ClassNode c = new ClassNode();
                try (InputStream s = jar.getInputStream(e)) { new ClassReader(s).accept(c, 0); }
                classes.put(c.name, c);
            }
        }
        return classes;
    }
    static List<Object> code(MethodNode m) {
        List<Object> result = new ArrayList<>();
        Map<LabelNode,String> labels=new IdentityHashMap<>();
        for(AbstractInsnNode n:m.instructions)if(n instanceof LabelNode l)labels.put(l,"L"+labels.size());
        for (AbstractInsnNode n : m.instructions) {
            if(n instanceof LabelNode l){result.add(map("op","LABEL","label",labels.get(l)));continue;}
            if (n.getOpcode() < 0) continue;
            Map<String,Object> x = map("op", Printer.OPCODES[n.getOpcode()]);
            if (n instanceof LdcInsnNode l && (l.cst instanceof Number || l.cst instanceof String)) {
                if(l.cst instanceof Double d&&!Double.isFinite(d)){x.put("valueType","D");x.put("valueBits",Long.toUnsignedString(Double.doubleToRawLongBits(d)));}
                else if(l.cst instanceof Float f&&!Float.isFinite(f)){x.put("valueType","F");x.put("valueBits",Integer.toUnsignedString(Float.floatToRawIntBits(f)));}
                else x.put("value",l.cst);
            }
            if (n instanceof IntInsnNode i) x.put("value", i.operand);
            if (n instanceof VarInsnNode v) x.put("slot", v.var);
            if (n instanceof MethodInsnNode i) { x.put("owner", i.owner); x.put("name", i.name); x.put("desc", i.desc); }
            if (n instanceof FieldInsnNode i) { x.put("owner", i.owner); x.put("name", i.name); x.put("desc", i.desc); }
            if (n instanceof TypeInsnNode t) x.put("type", t.desc);
            if (n instanceof JumpInsnNode j) x.put("target",labels.get(j.label));
            result.add(x);
        }
        return result;
    }
    static void inventory(Path input, Path output) throws IOException {
        List<Object> result = new ArrayList<>();
        for (ClassNode c : read(input).values()) {
            List<Object> methods = new ArrayList<>(), fields = new ArrayList<>();
            boolean includeCode=c.name.endsWith("/JNICLoader")||c.methods.stream().anyMatch(m->(m.access&ACC_NATIVE)!=0);
            for (MethodNode m : c.methods) methods.add(map("name",m.name,"desc",m.desc,"access",m.access,"code",includeCode?code(m):List.of()));
            for (FieldNode f : c.fields) fields.add(map("name",f.name,"desc",f.desc,"access",f.access));
            result.add(map("name",c.name,"super",c.superName,"interfaces",c.interfaces,"access",c.access,"methods",methods,"fields",fields));
        }
        Files.writeString(output, GSON.toJson(map("classes",result)));
    }
    static String string(JsonObject o, String k) { return o.get(k).getAsString(); }
    static void emit(MethodNode m, JsonArray code) {
        Map<String,Label> labels = new HashMap<>();
        for (JsonElement e : code) {
            JsonObject x = e.getAsJsonObject();
            for (String key : List.of("label","target","start","end","handler")) if (x.has(key)) labels.computeIfAbsent(string(x,key), k -> new Label());
            if(x.has("default"))labels.computeIfAbsent(string(x,"default"),k->new Label());
            if(x.has("targets"))for(JsonElement t:x.getAsJsonArray("targets"))labels.computeIfAbsent(t.getAsString(),k->new Label());
        }
        for (JsonElement e : code) {
            JsonObject x = e.getAsJsonObject(); String op = string(x,"op");
            if (op.equals("LABEL")) { m.visitLabel(labels.get(string(x,"label"))); continue; }
            if(op.equals("TRYCATCH")){m.visitTryCatchBlock(labels.get(string(x,"start")),labels.get(string(x,"end")),labels.get(string(x,"handler")),string(x,"type"));continue;}
            if(op.equals("LOOKUPSWITCH")) {
                int[] keys=new int[x.getAsJsonArray("keys").size()];Label[] targets=new Label[keys.length];
                for(int i=0;i<keys.length;i++){keys[i]=x.getAsJsonArray("keys").get(i).getAsInt();targets[i]=labels.get(x.getAsJsonArray("targets").get(i).getAsString());}
                m.visitLookupSwitchInsn(labels.get(string(x,"default")),keys,targets);continue;
            }
            if (op.equals("LDC")) {
                String type = string(x,"type"); JsonElement v = x.get("value");
                Object value = switch(type) { case "I" -> v.getAsInt(); case "J" -> v.getAsLong(); case "F" -> v.getAsFloat(); case "D" -> v.getAsDouble(); case "CLASS" -> Type.getObjectType(v.getAsString()); default -> v.getAsString(); };
                m.visitLdcInsn(value); continue;
            }
            Integer opcode = OPS.get(op); if (opcode == null) throw new IllegalArgumentException("Unknown opcode " + op);
            if (x.has("target")) m.visitJumpInsn(opcode, labels.get(string(x,"target")));
            else if (x.has("slot")) m.visitVarInsn(opcode,x.get("slot").getAsInt());
            else if (x.has("owner") && op.startsWith("INVOKE")) {
                boolean itf=x.has("itf")&&x.get("itf").getAsBoolean();
                try{itf=Class.forName(string(x,"owner").replace('/','.'),false,BytecodeTool.class.getClassLoader()).isInterface();}catch(ClassNotFoundException ignored){}
                if(itf&&opcode==INVOKEVIRTUAL)opcode=INVOKEINTERFACE;
                m.visitMethodInsn(opcode,string(x,"owner"),string(x,"name"),string(x,"desc"),itf);
            }
            else if (x.has("owner")) m.visitFieldInsn(opcode,string(x,"owner"),string(x,"name"),string(x,"desc"));
            else if (x.has("type")) m.visitTypeInsn(opcode,string(x,"type"));
            else if (x.has("operand")) m.visitIntInsn(opcode,x.get("operand").getAsInt());
            else m.visitInsn(opcode);
        }
        m.visitMaxs(0,0);
    }
    static void rebuild(Path input, Path recovered, Path output) throws Exception {
        if (input.toRealPath().equals(output.toAbsolutePath().normalize())) throw new IOException("Input and output must differ");
        Map<String,ClassNode> classes = read(input);
        JsonObject data = JsonParser.parseString(Files.readString(recovered)).getAsJsonObject();
        Set<String> modified = new HashSet<>();
        for (JsonElement e : data.getAsJsonArray("methods")) {
            JsonObject r = e.getAsJsonObject(); ClassNode c = classes.get(string(r,"owner"));
            if (c == null) throw new IOException("Class missing: " + string(r,"owner"));
            MethodNode original = c.methods.stream().filter(m -> m.name.equals(string(r,"name")) && m.desc.equals(string(r,"desc"))).findFirst().orElseThrow();
            if ((original.access & ACC_NATIVE) == 0) throw new IOException("Method is not native: " + c.name + "." + original.name);
            MethodNode replacement = new MethodNode(original.access & ~ACC_NATIVE,original.name,original.desc,original.signature,original.exceptions.toArray(new String[0]));
            replacement.visibleAnnotations = original.visibleAnnotations;
            replacement.invisibleAnnotations = original.invisibleAnnotations;
            replacement.visibleTypeAnnotations = original.visibleTypeAnnotations;
            replacement.invisibleTypeAnnotations = original.invisibleTypeAnnotations;
            replacement.visibleParameterAnnotations = original.visibleParameterAnnotations;
            replacement.invisibleParameterAnnotations = original.invisibleParameterAnnotations;
            replacement.visibleAnnotableParameterCount = original.visibleAnnotableParameterCount;
            replacement.invisibleAnnotableParameterCount = original.invisibleAnnotableParameterCount;
            replacement.annotationDefault = original.annotationDefault;
            replacement.parameters = original.parameters;
            emit(replacement,r.getAsJsonArray("code"));
            c.methods.set(c.methods.indexOf(original),replacement); modified.add(c.name);
        }
        Set<String> detach = new HashSet<>();
        for (JsonElement e : data.getAsJsonArray("detachClasses")) detach.add(e.getAsString());
        for (String name : detach) {
            ClassNode c = classes.get(name);
            if (c.methods.stream().anyMatch(m -> (m.access & ACC_NATIVE) != 0 && !m.name.equals("$jnicLoader"))) throw new IOException("Cannot detach a class with remaining native methods: " + name);
            c.methods.removeIf(m -> m.name.equals("$jnicLoader") && m.desc.equals("()V"));
            for (MethodNode m : c.methods) for (AbstractInsnNode n : m.instructions.toArray()) if (n instanceof MethodInsnNode call && call.getOpcode() == INVOKESTATIC && call.desc.equals("()V") && ((call.owner.equals(name) && call.name.equals("$jnicLoader")) || (call.owner.endsWith("/JNICLoader") && call.name.equals("init")))) m.instructions.remove(n);
            modified.add(name);
        }
        boolean bridge=data.has("bridgeClasses")&&!data.getAsJsonArray("bridgeClasses").isEmpty();
        if(bridge) {
            String bridgeName="jnicfucker/runtime/RegistrationBridge";
            if(classes.containsKey(bridgeName))throw new IOException("Bridge class name conflicts with input");
            for(JsonElement e:data.getAsJsonArray("bridgeClasses")) {
                JsonObject r=e.getAsJsonObject();String owner=string(r,"owner");ClassNode c=classes.get(owner);
                MethodNode old=c.methods.stream().filter(m->m.name.equals("$jnicLoader")&&m.desc.equals("()V")).findFirst().orElseThrow();
                MethodNode replacement=new MethodNode(old.access&~ACC_NATIVE,old.name,old.desc,null,null);
                replacement.visitLdcInsn(Type.getObjectType(owner));replacement.visitLdcInsn(string(r,"symbol"));
                replacement.visitMethodInsn(INVOKESTATIC,bridgeName,"register","(Ljava/lang/Class;Ljava/lang/String;)V",false);replacement.visitInsn(RETURN);
                c.methods.set(c.methods.indexOf(old),replacement);modified.add(owner);
            }
            for(ClassNode c:classes.values())if(c.name.endsWith("/JNICLoader")) {
                boolean found=false;
                for(MethodNode m:c.methods)for(AbstractInsnNode n:m.instructions.toArray())if(n instanceof MethodInsnNode call&&call.owner.equals("java/lang/System")&&call.name.equals("load")&&call.desc.equals("(Ljava/lang/String;)V")) {
                    InsnList hook=new InsnList();hook.add(new InsnNode(DUP));hook.add(new MethodInsnNode(INVOKESTATIC,bridgeName,"configure","(Ljava/lang/String;)V",false));m.instructions.insertBefore(n,hook);found=true;
                }
                if(!found)throw new IOException("Original library load point not found");modified.add(c.name);
            }
        }
        Set<String> stripped=new HashSet<>();
        if(data.has("stripLoader")&&data.get("stripLoader").getAsBoolean()) {
            if(bridge)throw new IOException("Cannot strip runtime while a registration bridge is needed");
            String prefix=string(data,"loaderPrefix");
            for(ClassNode c:classes.values())if(!c.name.startsWith(prefix)) {
                if(c.superName!=null&&c.superName.startsWith(prefix)||c.interfaces.stream().anyMatch(x->x.startsWith(prefix)))throw new IOException("JNIC runtime inheritance remains");
                for(MethodNode m:c.methods) {
                    if((m.access&ACC_NATIVE)!=0)throw new IOException("Cannot strip runtime while native methods remain");
                    if(m.desc.contains(prefix))throw new IOException("Runtime type appears in method descriptor");
                    for(AbstractInsnNode n:m.instructions) {
                        String owner=n instanceof MethodInsnNode x?x.owner:n instanceof FieldInsnNode x?x.owner:n instanceof TypeInsnNode x?x.desc:null;
                        if(owner!=null&&owner.startsWith(prefix))throw new IOException("JNIC runtime is still referenced by "+c.name+"."+m.name);
                        if(n instanceof LdcInsnNode x&&x.cst instanceof Type t&&t.getDescriptor().contains(prefix))throw new IOException("JNIC runtime class literal remains");
                        if(n instanceof LdcInsnNode x&&x.cst instanceof String s&&(s.contains(prefix)||s.contains(prefix.replace('/','.'))))throw new IOException("JNIC runtime name remains in a string literal; use --keep-loader");
                        if(n instanceof InvokeDynamicInsnNode x) {
                            if(x.bsm.getOwner().startsWith(prefix))throw new IOException("JNIC bootstrap reference remains");
                            for(Object a:x.bsmArgs)if(a instanceof Handle h&&h.getOwner().startsWith(prefix)||a instanceof Type t&&t.getDescriptor().contains(prefix))throw new IOException("JNIC bootstrap argument remains");
                        }
                    }
                }
                for(FieldNode f:c.fields)if(f.desc.contains(prefix))throw new IOException("Runtime type appears in field descriptor");
            }
            for(String name:classes.keySet())if(name.startsWith(prefix))stripped.add(name+".class");
            for(JsonElement e:data.getAsJsonArray("stripResources"))stripped.add(e.getAsString());
        }
        Map<String,byte[]> newBytes = new HashMap<>();
        for (String name : modified) {
            ClassWriter writer = new ClassWriter(ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS) {
                @Override protected String getCommonSuperClass(String a,String b) {
                    if (a.equals(b)) return a;
                    Set<String> parents = new HashSet<>();
                    for (String n=a;n!=null;) { parents.add(n); ClassNode x=classes.get(n); n=x==null?null:x.superName; }
                    for (String n=b;n!=null;) { if (parents.contains(n)) return n; ClassNode x=classes.get(n); n=x==null?null:x.superName; }
                    try {
                        Class<?> ca=Class.forName(a.replace('/','.'),false,BytecodeTool.class.getClassLoader()), cb=Class.forName(b.replace('/','.'),false,BytecodeTool.class.getClassLoader());
                        if(ca.isAssignableFrom(cb))return a;if(cb.isAssignableFrom(ca))return b;
                        if(ca.isInterface()||cb.isInterface())return "java/lang/Object";
                        do{ca=ca.getSuperclass();}while(ca!=null&&!ca.isAssignableFrom(cb));
                        return ca==null?"java/lang/Object":Type.getInternalName(ca);
                    } catch (ClassNotFoundException ex) { return "java/lang/Object"; }
                }
            };
            classes.get(name).accept(writer); byte[] bytes = writer.toByteArray();
            ClassNode checked = new ClassNode(); new ClassReader(bytes).accept(checked,0);
            for (MethodNode m : checked.methods) if ((m.access & (ACC_NATIVE|ACC_ABSTRACT)) == 0) {
                try { new Analyzer<>(new BasicVerifier()).analyze(name,m); }
                catch (AnalyzerException ex) { throw new IOException("Verification failed: "+name+"."+m.name+m.desc+": "+ex.getMessage(),ex); }
            }
            newBytes.put(name+".class",bytes);
        }
        Path temporary = Files.createTempFile(output.toAbsolutePath().getParent(),"jnic-rebuild-",".jar");
        try (JarFile jar = new JarFile(input.toFile()); JarOutputStream out = new JarOutputStream(Files.newOutputStream(temporary))) {
            for (JarEntry e : Collections.list(jar.entries())) {
                String name = e.getName();
                if(stripped.contains(name))continue;
                if (name.toUpperCase(Locale.ROOT).matches("META-INF/[^/]+\\.(SF|RSA|DSA|EC)")) continue;
                out.putNextEntry(new JarEntry(name));
                if (!e.isDirectory()) { if (newBytes.containsKey(name)) out.write(newBytes.get(name)); else try(InputStream s=jar.getInputStream(e)){s.transferTo(out);} }
                out.closeEntry();
            }
            if(bridge) {
                String name="jnicfucker/runtime/RegistrationBridge.class";
                try(InputStream in=BytecodeTool.class.getResourceAsStream("/"+name)) {
                    if(in==null)throw new IOException("Bridge class was not compiled");out.putNextEntry(new JarEntry(name));in.transferTo(out);out.closeEntry();
                }
                name="jnicfucker/runtime/registration.dll";
                if(jar.getEntry(name)!=null)throw new IOException("Bridge resource conflicts with input");
                out.putNextEntry(new JarEntry(name));Files.copy(Path.of(string(data,"bridgeLibrary")),out);out.closeEntry();
            }
        } catch (Throwable ex) { Files.deleteIfExists(temporary); throw ex; }
        Files.move(temporary,output,StandardCopyOption.REPLACE_EXISTING);
        System.out.println("Rebuilt " + newBytes.size() + " classes; ASM BasicVerifier passed.");
        if(!stripped.isEmpty())System.out.println("Removed "+stripped.size()+" unused JNIC runtime entries.");
    }
    public static void main(String[] args) throws Exception {
        if(args.length==3 && args[0].equals("inventory")) inventory(Path.of(args[1]),Path.of(args[2]));
        else if(args.length==4 && args[0].equals("rebuild")) rebuild(Path.of(args[1]),Path.of(args[2]),Path.of(args[3]));
        else throw new IllegalArgumentException("inventory INPUT OUTPUT | rebuild INPUT RECOVERED OUTPUT");
    }
}
