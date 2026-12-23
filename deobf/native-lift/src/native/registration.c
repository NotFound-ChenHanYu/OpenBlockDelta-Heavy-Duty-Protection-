#include <jni.h>
#include <windows.h>
#include <stdlib.h>
#include <string.h>

static _Thread_local const struct JNINativeInterface_ *original_table;

static void fail(JNIEnv *env, const char *type, const char *message) {
    jclass cls = (*env)->FindClass(env, type);
    if (cls) (*env)->ThrowNew(env, cls, message);
    if (cls) (*env)->DeleteLocalRef(env, cls);
}

static jint JNICALL filtered_register(JNIEnv *env, jclass owner,
                                      const JNINativeMethod *methods, jint count) {
    if ((*env)->ExceptionCheck(env)) return JNI_ERR;
    if (count < 0 || count > 65535) {
        fail(env, "java/lang/IllegalArgumentException", "Invalid native method count");
        return JNI_ERR;
    }
    JNINativeMethod *kept = malloc(sizeof(JNINativeMethod) * (count ? count : 1));
    if (!kept) {
        fail(env, "java/lang/OutOfMemoryError", "Native registration filter allocation failed");
        return JNI_ERR;
    }
    jclass method_class = (*env)->FindClass(env, "java/lang/reflect/Method");
    jmethodID get_modifiers = method_class ? (*env)->GetMethodID(env, method_class, "getModifiers", "()I") : NULL;
    jint n = 0;
    for (jint i = 0; get_modifiers && i < count; i++) {
        jboolean is_static = JNI_FALSE;
        jmethodID id = (*env)->GetMethodID(env, owner, methods[i].name, methods[i].signature);
        if (!id) {
            (*env)->ExceptionClear(env);
            id = (*env)->GetStaticMethodID(env, owner, methods[i].name, methods[i].signature);
            is_static = JNI_TRUE;
        }
        if (!id) break;
        jobject reflected = (*env)->ToReflectedMethod(env, owner, id, is_static);
        if (!reflected) break;
        jint modifiers = (*env)->CallIntMethod(env, reflected, get_modifiers);
        (*env)->DeleteLocalRef(env, reflected);
        if ((*env)->ExceptionCheck(env)) break;
        if (modifiers & 0x0100) kept[n++] = methods[i];
    }
    jint result = (*env)->ExceptionCheck(env) ? JNI_ERR : n ? original_table->RegisterNatives(env, owner, kept, n) : JNI_OK;
    if (method_class) (*env)->DeleteLocalRef(env, method_class);
    free(kept);
    return result;
}

JNIEXPORT void JNICALL Java_jnicfucker_runtime_RegistrationBridge_nativeRegister(
        JNIEnv *env, jclass unused, jstring path, jclass owner, jstring symbol) {
    (void)unused;
    jsize length = (*env)->GetStringLength(env, path);
    const jchar *chars = (*env)->GetStringChars(env, path, NULL);
    if (!chars) return;
    wchar_t *wide = calloc((size_t)length + 1, sizeof(wchar_t));
    if (!wide) {
        (*env)->ReleaseStringChars(env, path, chars);
        fail(env, "java/lang/OutOfMemoryError", "Library path allocation failed");
        return;
    }
    memcpy(wide, chars, (size_t)length * sizeof(jchar));
    (*env)->ReleaseStringChars(env, path, chars);
    HMODULE module = GetModuleHandleW(wide);
    free(wide);
    if (!module) {
        fail(env, "java/lang/UnsatisfiedLinkError", "Original JNIC module is not loaded");
        return;
    }
    const char *name = (*env)->GetStringUTFChars(env, symbol, NULL);
    if (!name) return;
    void (JNICALL *loader)(JNIEnv *, jclass) = (void (JNICALL *)(JNIEnv *, jclass))GetProcAddress(module, name);
    (*env)->ReleaseStringUTFChars(env, symbol, name);
    if (!loader) {
        fail(env, "java/lang/UnsatisfiedLinkError", "Original class registration export missing");
        return;
    }
    const struct JNINativeInterface_ *saved = *env;
    const struct JNINativeInterface_ *previous_original = original_table;
    if (!original_table) original_table = saved;
    struct JNINativeInterface_ proxy = *saved;
    proxy.RegisterNatives = filtered_register;
    *env = &proxy;
    loader(env, owner);
    *env = saved;
    original_table = previous_original;
}
