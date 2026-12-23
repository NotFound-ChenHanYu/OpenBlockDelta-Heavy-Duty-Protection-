// Adapted from the user's GuHuo restore/native-bridge launch-adapter-r3-final.
// Adds native-only registration filtering and avoids eager application initialization.
#define WIN32_LEAN_AND_MEAN
#include <jni.h>
#include <jvmti.h>
#include <windows.h>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <sstream>
#include <cstdio>
#include <cstdint>

namespace {
struct MemberTarget { std::string name; std::string descriptor; };
struct LoaderTarget { std::string targetOwner; std::string exportName; void* function = nullptr; };

JavaVM* g_vm = nullptr;
jvmtiEnv* g_jvmti = nullptr;
jniNativeInterface g_original{};
jniNativeInterface g_wrapped{};
std::unordered_map<std::string, std::string> g_classForward;
std::unordered_map<std::string, std::string> g_classReverse;
std::unordered_map<std::string, MemberTarget> g_methods;
std::unordered_map<std::string, MemberTarget> g_fields;
std::unordered_map<std::string, LoaderTarget> g_loaders;
std::vector<jobject> g_boundClasses;
std::mutex g_stateLock;
std::mutex g_loaderLock;
std::mutex g_logLock;
std::ofstream g_log;
HMODULE g_nativeModule = nullptr;
bool g_loaderFunctionsReady = false;
thread_local bool g_insideBridge = false;

void BindAllRenamedLoaders(JNIEnv* env);

std::string Key(const std::string& owner, const std::string& name, const std::string& descriptor) {
    return owner + '\x1f' + name + '\x1f' + descriptor;
}

std::vector<std::string> SplitTabs(const std::string& value) {
    std::vector<std::string> parts;
    size_t start = 0;
    for (;;) {
        size_t tab = value.find('\t', start);
        if (tab == std::string::npos) {
            parts.emplace_back(value.substr(start));
            return parts;
        }
        parts.emplace_back(value.substr(start, tab - start));
        start = tab + 1;
    }
}

void Log(const std::string& message) {
    std::lock_guard<std::mutex> guard(g_logLock);
    if (g_log.is_open()) {
        g_log << message << "\r\n";
        g_log.flush();
    }
}

std::filesystem::path ModulePath() {
    HMODULE self = nullptr;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                            reinterpret_cast<LPCWSTR>(&ModulePath), &self)) {
        return {};
    }
    wchar_t path[32768]{};
    DWORD length = GetModuleFileNameW(self, path, static_cast<DWORD>(std::size(path)));
    if (length == 0 || length >= std::size(path)) return {};
    return std::filesystem::path(std::wstring(path, length));
}

std::filesystem::path ResolveMapPath(const char* options) {
    if (options != nullptr && *options != '\0') {
        std::string value(options);
        if (value.rfind("map=", 0) == 0) value.erase(0, 4);
        return std::filesystem::path(value);
    }
    std::filesystem::path module = ModulePath();
    return module.empty() ? std::filesystem::path{} : module.parent_path() / L"symbol-map.tsv";
}

bool LoadMap(const std::filesystem::path& path) {
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        Log("ERROR cannot open symbol map: " + path.string());
        return false;
    }
    std::string line;
    size_t lineNo = 0;
    size_t classCount = 0, methodCount = 0, fieldCount = 0, loaderCount = 0;
    while (std::getline(input, line)) {
        ++lineNo;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty() || line[0] == '#') continue;
        auto parts = SplitTabs(line);
        if (parts.empty()) continue;
        if (parts[0] == "C" && parts.size() >= 3) {
            g_classForward[parts[1]] = parts[2];
            g_classReverse.emplace(parts[2], parts[1]);
            ++classCount;
        } else if (parts[0] == "M" && parts.size() == 6) {
            g_methods[Key(parts[1], parts[2], parts[3])] = {parts[4], parts[5]};
            ++methodCount;
        } else if (parts[0] == "F" && parts.size() == 6) {
            g_fields[Key(parts[1], parts[2], parts[3])] = {parts[4], parts[5]};
            ++fieldCount;
        } else if (parts[0] == "L" && parts.size() == 4) {
            g_loaders[parts[1]] = {parts[2], parts[3], nullptr};
            ++loaderCount;
        } else {
            Log("ERROR malformed mapping row " + std::to_string(lineNo));
            return false;
        }
    }
    Log("loaded map: C=" + std::to_string(classCount) + " M=" + std::to_string(methodCount) +
        " F=" + std::to_string(fieldCount) + " L=" + std::to_string(loaderCount));
    return loaderCount > 0 && methodCount > 0;
}

std::string ClassSignature(JNIEnv* env, jclass clazz) {
    if (env == nullptr || clazz == nullptr || g_jvmti == nullptr) return {};
    char* signature = nullptr;
    char* generic = nullptr;
    if (g_jvmti->GetClassSignature(clazz, &signature, &generic) != JVMTI_ERROR_NONE || signature == nullptr) {
        if (signature != nullptr) g_jvmti->Deallocate(reinterpret_cast<unsigned char*>(signature));
        if (generic != nullptr) g_jvmti->Deallocate(reinterpret_cast<unsigned char*>(generic));
        return {};
    }
    std::string result(signature);
    g_jvmti->Deallocate(reinterpret_cast<unsigned char*>(signature));
    if (generic != nullptr) g_jvmti->Deallocate(reinterpret_cast<unsigned char*>(generic));
    return result;
}

std::string InternalFromSignature(const std::string& signature) {
    if (signature.size() >= 2 && signature.front() == 'L' && signature.back() == ';')
        return signature.substr(1, signature.size() - 2);
    return {};
}

std::string MapDescriptor(const std::string& descriptor, bool forward) {
    std::string out;
    out.reserve(descriptor.size() + 16);
    for (size_t i = 0; i < descriptor.size();) {
        if (descriptor[i] != 'L') {
            out.push_back(descriptor[i++]);
            continue;
        }
        size_t end = descriptor.find(';', i + 1);
        if (end == std::string::npos) {
            out.append(descriptor.substr(i));
            break;
        }
        std::string name = descriptor.substr(i + 1, end - i - 1);
        auto& table = forward ? g_classForward : g_classReverse;
        auto found = table.find(name);
        out.push_back('L');
        out.append(found == table.end() ? name : found->second);
        out.push_back(';');
        i = end + 1;
    }
    return out;
}

std::string OriginalOwnerForClass(JNIEnv* env, jclass clazz) {
    std::string signature = ClassSignature(env, clazz);
    std::string internal = InternalFromSignature(signature);
    if (internal.empty()) return {};
    auto it = g_classReverse.find(internal);
    return it == g_classReverse.end() ? internal : it->second;
}

bool FindMemberTarget(JNIEnv* env, jclass clazz, const char* name, const char* descriptor,
                      bool isField, MemberTarget& target) {
    if (name == nullptr || descriptor == nullptr) return false;
    std::string originalDescriptor = descriptor;
    std::string reverseDescriptor = MapDescriptor(originalDescriptor, false);
    jclass current = clazz;
    while (current != nullptr) {
        std::string owner = OriginalOwnerForClass(env, current);
        if (!owner.empty()) {
            const auto& table = isField ? g_fields : g_methods;
            auto it = table.find(Key(owner, name, originalDescriptor));
            if (it == table.end() && reverseDescriptor != originalDescriptor)
                it = table.find(Key(owner, name, reverseDescriptor));
            if (it != table.end()) {
                target = it->second;
                target.descriptor=MapDescriptor(target.descriptor,true);
                return true;
            }
        }
        current = g_original.GetSuperclass(env, current);
    }
    target.name = name;
    target.descriptor = MapDescriptor(originalDescriptor, true);
    return false;
}

jclass JNICALL HookFindClass(JNIEnv* env, const char* name) {
    if (name == nullptr || g_insideBridge) return g_original.FindClass(env, name);
    std::string requested(name);
    std::string mapped = requested;
    if (!requested.empty() && requested.front() == '[') {
        mapped = MapDescriptor(requested, true);
    } else {
        auto it = g_classForward.find(requested);
        if (it != g_classForward.end()) mapped = it->second;
    }
    if (mapped != requested) Log("FindClass " + requested + " -> " + mapped);
    return g_original.FindClass(env, mapped.c_str());
}

jmethodID JNICALL HookGetMethodID(JNIEnv* env, jclass clazz, const char* name, const char* descriptor) {
    if (g_insideBridge || name == nullptr || descriptor == nullptr) return g_original.GetMethodID(env, clazz, name, descriptor);
    MemberTarget target;
    FindMemberTarget(env, clazz, name, descriptor, false, target);
    if (target.name != name || target.descriptor != descriptor)
        Log("GetMethodID " + OriginalOwnerForClass(env, clazz) + "." + name + descriptor + " -> " + target.name + target.descriptor);
    return g_original.GetMethodID(env, clazz, target.name.c_str(), target.descriptor.c_str());
}

jmethodID JNICALL HookGetStaticMethodID(JNIEnv* env, jclass clazz, const char* name, const char* descriptor) {
    if (g_insideBridge || name == nullptr || descriptor == nullptr) return g_original.GetStaticMethodID(env, clazz, name, descriptor);
    MemberTarget target;
    FindMemberTarget(env, clazz, name, descriptor, false, target);
    if (target.name != name || target.descriptor != descriptor)
        Log("GetStaticMethodID " + OriginalOwnerForClass(env, clazz) + "." + name + descriptor + " -> " + target.name + target.descriptor);
    return g_original.GetStaticMethodID(env, clazz, target.name.c_str(), target.descriptor.c_str());
}

jfieldID JNICALL HookGetFieldID(JNIEnv* env, jclass clazz, const char* name, const char* descriptor) {
    if (g_insideBridge || name == nullptr || descriptor == nullptr) return g_original.GetFieldID(env, clazz, name, descriptor);
    MemberTarget target;
    FindMemberTarget(env, clazz, name, descriptor, true, target);
    if (target.name != name || target.descriptor != descriptor)
        Log("GetFieldID " + OriginalOwnerForClass(env, clazz) + "." + name + ":" + descriptor + " -> " + target.name + ":" + target.descriptor);
    return g_original.GetFieldID(env, clazz, target.name.c_str(), target.descriptor.c_str());
}

jfieldID JNICALL HookGetStaticFieldID(JNIEnv* env, jclass clazz, const char* name, const char* descriptor) {
    if (g_insideBridge || name == nullptr || descriptor == nullptr) return g_original.GetStaticFieldID(env, clazz, name, descriptor);
    MemberTarget target;
    FindMemberTarget(env, clazz, name, descriptor, true, target);
    if (target.name != name || target.descriptor != descriptor)
        Log("GetStaticFieldID " + OriginalOwnerForClass(env, clazz) + "." + name + ":" + descriptor + " -> " + target.name + ":" + target.descriptor);
    return g_original.GetStaticFieldID(env, clazz, target.name.c_str(), target.descriptor.c_str());
}

jint JNICALL HookRegisterNatives(JNIEnv* env, jclass clazz, const JNINativeMethod* methods, jint count) {
    if (g_insideBridge || methods == nullptr || count <= 0)
        return g_original.RegisterNatives(env, clazz, methods, count);

    std::string targetOwner = InternalFromSignature(ClassSignature(env, clazz));
    std::string originalOwner = OriginalOwnerForClass(env, clazz);
    std::vector<std::string> names;
    std::vector<std::string> descriptors;
    std::vector<JNINativeMethod> translated;
    names.reserve(static_cast<size_t>(count));
    descriptors.reserve(static_cast<size_t>(count));
    translated.reserve(static_cast<size_t>(count));
    jint translatedCount = 0;

    for (jint i = 0; i < count; ++i) {
        const char* inputName = methods[i].name;
        const char* inputDescriptor = methods[i].signature;
        MemberTarget mapped;
        bool found = FindMemberTarget(env, clazz, inputName, inputDescriptor, false, mapped);
        jmethodID id=g_original.GetMethodID(env,clazz,mapped.name.c_str(),mapped.descriptor.c_str());
        if(!id){g_original.ExceptionClear(env);id=g_original.GetStaticMethodID(env,clazz,mapped.name.c_str(),mapped.descriptor.c_str());}
        if(!id){Log("ERROR mapped registration declaration missing: "+targetOwner+"."+mapped.name+mapped.descriptor);return JNI_ERR;}
        jint modifiers=0;
        if(g_jvmti->GetMethodModifiers(id,&modifiers)!=JVMTI_ERROR_NONE)return JNI_ERR;
        if(!(modifiers&0x0100)){Log("skip recovered Java method "+targetOwner+"."+mapped.name+mapped.descriptor);continue;}
        names.emplace_back(mapped.name);
        descriptors.emplace_back(mapped.descriptor);
        translated.push_back({names.back().data(), descriptors.back().data(), methods[i].fnPtr});
        ++translatedCount;
        if (found || names.back() != inputName || descriptors.back() != inputDescriptor)
            Log("RegisterNatives " + originalOwner + " -> " + targetOwner + ": " + inputName + inputDescriptor +
                " -> " + names.back() + descriptors.back());
        else
            Log("RegisterNatives passthrough " + targetOwner + ": " + inputName + inputDescriptor);
    }
    jint result = translatedCount?g_original.RegisterNatives(env, clazz, translated.data(), translatedCount):JNI_OK;
    Log("RegisterNatives result owner=" + targetOwner + " count=" + std::to_string(translatedCount) + " result=" + std::to_string(result));
    if (false && result == JNI_OK) {
        bool loadersReady = false;
        {
            std::lock_guard<std::mutex> guard(g_loaderLock);
            loadersReady = g_loaderFunctionsReady;
        }
        if (loadersReady) {
            // RegisterNatives runs inside the first original JNIC loader native method,
            // so FindClass here has that application's class-loader context.
            bool prior = g_insideBridge;
            g_insideBridge = true;
            BindAllRenamedLoaders(env);
            g_insideBridge = prior;
        }
    }
    return result;
}

void* FindModuleFromAddress(void* address) {
    HMODULE module = nullptr;
    if (address == nullptr || !GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                                   reinterpret_cast<LPCWSTR>(address), &module)) return nullptr;
    return module;
}

void* FindExport(void* module, const std::string& name) {
    if (module == nullptr) return nullptr;
    return reinterpret_cast<void*>(GetProcAddress(static_cast<HMODULE>(module), name.c_str()));
}

bool SameClass(JNIEnv* env, jobject left, jobject right) {
    return left != nullptr && right != nullptr && env->IsSameObject(left, right) == JNI_TRUE;
}

bool AlreadyBound(JNIEnv* env, jclass clazz) {
    std::lock_guard<std::mutex> guard(g_stateLock);
    for (jobject previous : g_boundClasses) {
        if (SameClass(env, previous, clazz)) return true;
    }
    return false;
}

void MarkBound(JNIEnv* env, jclass clazz) {
    jobject global = env->NewGlobalRef(clazz);
    if (global == nullptr) return;
    std::lock_guard<std::mutex> guard(g_stateLock);
    g_boundClasses.push_back(global);
}

void BindRenamedLoader(JNIEnv* env, jclass clazz, const std::string& targetOwner) {
    if (AlreadyBound(env, clazz)) return;
    auto reverse = g_classReverse.find(targetOwner);
    if (reverse == g_classReverse.end() || reverse->second == targetOwner) return;
    auto loader = g_loaders.find(reverse->second);
    if (loader == g_loaders.end() || loader->second.function == nullptr) return;
    jint methodCount=0;jmethodID* methods=nullptr;bool nativeLoader=false;
    if(g_jvmti->GetClassMethods(clazz,&methodCount,&methods)!=JVMTI_ERROR_NONE)return;
    for(jint i=0;i<methodCount;i++){
        char* name=nullptr;char* descriptor=nullptr;jint modifiers=0;
        g_jvmti->GetMethodName(methods[i],&name,&descriptor,nullptr);g_jvmti->GetMethodModifiers(methods[i],&modifiers);
        if(name&&descriptor&&std::string(name)=="$jnicLoader"&&std::string(descriptor)=="()V"&&(modifiers&0x0100))nativeLoader=true;
        if(name)g_jvmti->Deallocate(reinterpret_cast<unsigned char*>(name));if(descriptor)g_jvmti->Deallocate(reinterpret_cast<unsigned char*>(descriptor));
    }
    g_jvmti->Deallocate(reinterpret_cast<unsigned char*>(methods));
    if(!nativeLoader)return;

    JNINativeMethod nativeMethod{};
    nativeMethod.name = const_cast<char*>("$jnicLoader");
    nativeMethod.signature = const_cast<char*>("()V");
    nativeMethod.fnPtr = loader->second.function;
    bool prior = g_insideBridge;
    g_insideBridge = true;
    jint result = g_original.RegisterNatives(env, clazz, &nativeMethod, 1);
    g_insideBridge = prior;
    if (result == JNI_OK) {
        MarkBound(env, clazz);
        Log("bound loader alias " + reverse->second + " -> " + targetOwner + " export=" + loader->second.exportName);
    } else {
        Log("ERROR failed loader alias " + reverse->second + " -> " + targetOwner + " JNI result=" + std::to_string(result));
        if (env->ExceptionCheck()) {
            env->ExceptionDescribe();
            env->ExceptionClear();
        }
    }
}

void BindAllRenamedLoaders(JNIEnv* env) {
    for (const auto& pair : g_loaders) {
        if (pair.second.targetOwner == pair.first) continue;
        jclass clazz = g_original.FindClass(env, pair.second.targetOwner.c_str());
        if (clazz == nullptr) {
            Log("ERROR cannot FindClass for loader alias " + pair.second.targetOwner);
            if (env->ExceptionCheck()) env->ExceptionClear();
            continue;
        }
        BindRenamedLoader(env, clazz, pair.second.targetOwner);
        env->DeleteLocalRef(clazz);
    }
}

void JNICALL OnClassPrepare(jvmtiEnv*,JNIEnv* env,jthread,jclass clazz){
    if(g_insideBridge||!g_loaderFunctionsReady||env==nullptr)return;
    BindRenamedLoader(env,clazz,InternalFromSignature(ClassSignature(env,clazz)));
}

void BindPreparedLoaders(JNIEnv* env){
    if(!env)return;
    jint count=0;jclass* classes=nullptr;
    if(g_jvmti->GetLoadedClasses(&count,&classes)!=JVMTI_ERROR_NONE)return;
    for(jint i=0;i<count;i++){
        jint status=0;g_jvmti->GetClassStatus(classes[i],&status);
        if(status&JVMTI_CLASS_STATUS_PREPARED)BindRenamedLoader(env,classes[i],InternalFromSignature(ClassSignature(env,classes[i])));
        env->DeleteLocalRef(classes[i]);
    }
    g_jvmti->Deallocate(reinterpret_cast<unsigned char*>(classes));
}

void JNICALL OnNativeMethodBind(jvmtiEnv*, JNIEnv* env, jthread, jmethodID, void* address, void**) {
    if (g_insideBridge || address == nullptr) return;
    std::unique_lock<std::mutex> loaderGuard(g_loaderLock);
    HMODULE nativeModule = static_cast<HMODULE>(FindModuleFromAddress(address));
    if (nativeModule == nullptr) return;

    bool isLoaderExport = false;
    for (const auto& pair : g_loaders) {
        if (FindExport(nativeModule, pair.second.exportName) == address) {
            isLoaderExport = true;
            break;
        }
    }
    if (!isLoaderExport || g_loaderFunctionsReady) return;

    g_nativeModule = nativeModule;
    bool complete = true;
    for (auto& pair : g_loaders) {
        void* function = FindExport(g_nativeModule, pair.second.exportName);
        pair.second.function = function;
        if (function == nullptr) {
            complete = false;
            Log("ERROR missing native loader export " + pair.second.exportName);
        }
    }
    g_loaderFunctionsReady = complete;
    Log("detected original JNIC loader export; exports-ready=" + std::to_string(complete));
    loaderGuard.unlock();
    if(complete)BindPreparedLoaders(env);
}
} // namespace

void JNICALL OnVMInit(jvmtiEnv*,JNIEnv*,jthread){
    jniNativeInterface* table=nullptr;
    jvmtiError error=g_jvmti->GetJNIFunctionTable(&table);
    if(error!=JVMTI_ERROR_NONE||!table){Log("ERROR VMInit GetJNIFunctionTable="+std::to_string(error));return;}
    g_original=*table;g_jvmti->Deallocate(reinterpret_cast<unsigned char*>(table));g_wrapped=g_original;
    g_wrapped.FindClass=HookFindClass;g_wrapped.GetMethodID=HookGetMethodID;g_wrapped.GetStaticMethodID=HookGetStaticMethodID;
    g_wrapped.GetFieldID=HookGetFieldID;g_wrapped.GetStaticFieldID=HookGetStaticFieldID;g_wrapped.RegisterNatives=HookRegisterNatives;
    error=g_jvmti->SetJNIFunctionTable(&g_wrapped);
    Log("VMInit JNI table installed result="+std::to_string(error));
}

extern "C" __declspec(dllexport) jint JNICALL Agent_OnLoad(JavaVM* vm, char* options, void*) {
    g_vm = vm;
    if (vm == nullptr || vm->GetEnv(reinterpret_cast<void**>(&g_jvmti), JVMTI_VERSION_1_2) != JNI_OK || g_jvmti == nullptr) return JNI_ERR;

    std::filesystem::path module = ModulePath();
    if (!module.empty()) {
        std::filesystem::path logPath = module.parent_path() / L"launch-adapter.log";
        g_log.open(logPath, std::ios::out | std::ios::app);
    }
    std::filesystem::path mapPath = ResolveMapPath(options);
    if (mapPath.empty() || !LoadMap(mapPath)) return JNI_ERR;

    jvmtiCapabilities capabilities{};
    capabilities.can_generate_native_method_bind_events = 1;
    jvmtiError error = g_jvmti->AddCapabilities(&capabilities);
    if (error != JVMTI_ERROR_NONE) {
        Log("ERROR AddCapabilities failed=" + std::to_string(error));
        return JNI_ERR;
    }

    /* JNI table interception is installed at VMInit: GetJNIFunctionTable is not
       legal in the OnLoad phase (JVMTI_ERROR_WRONG_PHASE). */
    /* jniNativeInterface* table = nullptr;
    error = g_jvmti->GetJNIFunctionTable(&table);
    if (error != JVMTI_ERROR_NONE || table == nullptr) {
        Log("ERROR GetJNIFunctionTable failed=" + std::to_string(error));
        return JNI_ERR;
    }
    g_original = *table;
    g_jvmti->Deallocate(reinterpret_cast<unsigned char*>(table));
    g_wrapped = g_original;
    g_wrapped.FindClass = HookFindClass;
    g_wrapped.GetMethodID = HookGetMethodID;
    g_wrapped.GetStaticMethodID = HookGetStaticMethodID;
    g_wrapped.GetFieldID = HookGetFieldID;
    g_wrapped.GetStaticFieldID = HookGetStaticFieldID;
    g_wrapped.RegisterNatives = HookRegisterNatives;
    error = g_jvmti->SetJNIFunctionTable(&g_wrapped);
    if (error != JVMTI_ERROR_NONE) {
        Log("ERROR SetJNIFunctionTable failed=" + std::to_string(error));
        return JNI_ERR;
    }

    */
    jvmtiEventCallbacks callbacks{};
    callbacks.VMInit=OnVMInit;
    callbacks.NativeMethodBind = OnNativeMethodBind;
    callbacks.ClassPrepare = OnClassPrepare;
    error = g_jvmti->SetEventCallbacks(&callbacks, sizeof(callbacks));
    if (error != JVMTI_ERROR_NONE) {
        Log("ERROR SetEventCallbacks failed=" + std::to_string(error));
        return JNI_ERR;
    }
    error = g_jvmti->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_NATIVE_METHOD_BIND, nullptr);
    if (error != JVMTI_ERROR_NONE) {
        Log("ERROR enable NativeMethodBind failed=" + std::to_string(error));
        return JNI_ERR;
    }
    error=g_jvmti->SetEventNotificationMode(JVMTI_ENABLE,JVMTI_EVENT_CLASS_PREPARE,nullptr);
    if(error!=JVMTI_ERROR_NONE)return JNI_ERR;
    error=g_jvmti->SetEventNotificationMode(JVMTI_ENABLE,JVMTI_EVENT_VM_INIT,nullptr);
    if(error!=JVMTI_ERROR_NONE)return JNI_ERR;

    Log("agent initialized; map=" + mapPath.string());
    return JNI_OK;
}
