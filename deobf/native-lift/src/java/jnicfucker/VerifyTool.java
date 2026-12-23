package jnicfucker;

import java.net.*;
import java.nio.file.*;
import java.util.*;
import java.util.jar.*;
import com.google.gson.*;

/** Loads method declarations to trigger verification without class initialization. */
public final class VerifyTool {
    public static void main(String[] args) throws Exception {
        Path jarPath=Path.of(args[0]);List<URL> urls=new ArrayList<>();urls.add(jarPath.toUri().toURL());
        Set<String> selected=null;
        for(int i=1;i<args.length;i++) {
            if(args[i].equals("--selected")){
                JsonObject data=JsonParser.parseString(Files.readString(Path.of(args[++i]))).getAsJsonObject();selected=new HashSet<>();
                for(JsonElement e:data.getAsJsonArray("methods"))selected.add(e.getAsJsonObject().get("owner").getAsString());
                for(JarEntry e:Collections.list(new JarFile(jarPath.toFile()).entries()))if(e.getName().endsWith("/JNICLoader.class")||e.getName().equals("jnicfucker/runtime/RegistrationBridge.class"))selected.add(e.getName().substring(0,e.getName().length()-6));
            }else urls.add(Path.of(args[i]).toUri().toURL());
        }
        int verified=0;
        try(JarFile jar=new JarFile(jarPath.toFile());URLClassLoader loader=new URLClassLoader(urls.toArray(new URL[0]),ClassLoader.getPlatformClassLoader())) {
            for(JarEntry e:Collections.list(jar.entries()))if(e.getName().endsWith(".class")&&!e.getName().startsWith("META-INF/")&&!e.getName().equals("module-info.class")) {
                String name=e.getName().substring(0,e.getName().length()-6).replace('/','.');
                if(selected!=null&&!selected.contains(name.replace('.','/')))continue;
                Class<?> c=Class.forName(name,false,loader);c.getDeclaredMethods();c.getDeclaredConstructors();c.getDeclaredFields();verified++;
            }
        }
        System.out.println("JVM verification passed for "+verified+" "+(selected==null?"all artifact":"selected modified/runtime")+" classes (initializers were not executed).");
    }
}
