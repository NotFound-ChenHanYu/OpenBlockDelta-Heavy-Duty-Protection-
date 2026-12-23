package jnicfucker;

import com.google.gson.*;
import org.objectweb.asm.*;
import org.objectweb.asm.tree.*;
import java.io.*;
import java.nio.file.*;
import java.util.*;

/** Static declaration resolution; target application classes are never executed. */
public final class LinkageAudit {
    private final Map<String,ClassNode> cache=new HashMap<>();
    private ClassNode read(String name)throws IOException {
        if(cache.containsKey(name))return cache.get(name);
        try(InputStream in=LinkageAudit.class.getClassLoader().getResourceAsStream(name+".class")) {
            if(in==null){cache.put(name,null);return null;}
            ClassNode c=new ClassNode();new ClassReader(in).accept(c,ClassReader.SKIP_CODE|ClassReader.SKIP_DEBUG|ClassReader.SKIP_FRAMES);cache.put(name,c);return c;
        }
    }
    private boolean resolve(String owner,String name,String desc,boolean method,boolean requireStatic,Set<String> visited)throws IOException {
        if(!visited.add(owner))return false;
        ClassNode c=read(owner);if(c==null)return false;
        if(method){for(MethodNode m:c.methods)if(m.name.equals(name)&&m.desc.equals(desc)&&((m.access&Opcodes.ACC_STATIC)!=0)==requireStatic)return true;}
        else {for(FieldNode f:c.fields)if(f.name.equals(name)&&f.desc.equals(desc)&&((f.access&Opcodes.ACC_STATIC)!=0)==requireStatic)return true;}
        if(method&&name.equals("<init>"))return false;
        if(c.superName!=null&&resolve(c.superName,name,desc,method,requireStatic,visited))return true;
        for(String parent:c.interfaces)if(resolve(parent,name,desc,method,requireStatic,visited))return true;
        return false;
    }
    public static void main(String[] args)throws Exception {
        JsonObject payload=JsonParser.parseString(Files.readString(Path.of(args[0]))).getAsJsonObject();
        JsonArray reports=new JsonArray();LinkageAudit audit=new LinkageAudit();
        for(JsonElement item:payload.getAsJsonArray("methods")) {
            JsonObject m=item.getAsJsonObject();Set<String> errors=new LinkedHashSet<>();
            for(JsonElement instruction:m.getAsJsonArray("code")) {
                JsonObject x=instruction.getAsJsonObject();String op=x.get("op").getAsString();
                if(x.has("owner")) {
                    String owner=x.get("owner").getAsString(),name=x.get("name").getAsString(),desc=x.get("desc").getAsString();
                    boolean method=op.startsWith("INVOKE"),staticMember=op.equals("INVOKESTATIC")||op.equals("GETSTATIC")||op.equals("PUTSTATIC");
                    if(!audit.resolve(owner,name,desc,method,staticMember,new HashSet<>()))errors.add("Declaration missing: "+owner+"."+name+desc+" ["+op+"]");
                }
            }
            JsonObject row=new JsonObject();for(String k:List.of("owner","name","desc"))row.add(k,m.get(k));
            row.add("errors",new Gson().toJsonTree(errors));reports.add(row);
        }
        Files.writeString(Path.of(args[1]),new GsonBuilder().setPrettyPrinting().create().toJson(reports));
    }
}
