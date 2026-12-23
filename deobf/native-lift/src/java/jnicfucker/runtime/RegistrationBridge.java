package jnicfucker.runtime;

import java.io.*;
import java.nio.file.*;

/** Filters registrations when a class contains recovered and native methods. */
public final class RegistrationBridge {
    private static volatile String originalLibrary;
    static {
        try (InputStream input = RegistrationBridge.class.getResourceAsStream("/jnicfucker/runtime/registration.dll")) {
            if (input == null) throw new IOException("Registration bridge resource missing");
            Path file = Files.createTempFile("jnic-registration-", ".dll");
            Files.copy(input,file,StandardCopyOption.REPLACE_EXISTING);
            file.toFile().deleteOnExit();
            System.load(file.toAbsolutePath().toString());
        } catch (IOException ex) { throw new ExceptionInInitializerError(ex); }
    }
    private RegistrationBridge() {}
    public static void configure(String path) { originalLibrary=path; }
    public static void register(Class<?> owner, String symbol) {
        String path=originalLibrary;
        if(path==null)throw new UnsatisfiedLinkError("Original JNIC library was not configured");
        nativeRegister(path,owner,symbol);
    }
    private static native void nativeRegister(String path,Class<?> owner,String symbol);
}
