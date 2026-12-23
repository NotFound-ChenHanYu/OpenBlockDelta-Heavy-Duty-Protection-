/* Generic JNI evidence collector. Target names and ABIs are never rewritten. */
#include <jni.h>
#include <jvmti.h>
#include <windows.h>
#include <bcrypt.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <inttypes.h>
#include <stddef.h>

#define CALLER ((uintptr_t)__builtin_return_address(0))
#define EXPORT __declspec(dllexport)
#define NOINLINE __attribute__((noinline))
typedef struct {
    char *data; size_t length,capacity; int failed,logged;
    uint64_t id; const char *op; uintptr_t caller;
} Event;
typedef struct { HMODULE handle; uintptr_t base; uint32_t size,stamp; int selected; char path[4096]; } Module;
typedef struct Binding { jmethodID method; Module *module; uintptr_t address; struct Binding *next; } Binding;
static jvmtiEnv *ti;
static struct JNINativeInterface_ original,wrapped;
static FILE *logfile;
static CRITICAL_SECTION log_lock,module_lock,tag_lock,binding_lock;
static _Thread_local int guard;
static _Thread_local int critical_depth;
static _Thread_local Event critical_events[32];
static _Thread_local const void *critical_pointers[32];
static _Thread_local unsigned critical_count;
static volatile LONG active,limit_reached,io_failed;
static volatile LONG64 next_event,next_tag,written,dropped;
static uint64_t max_events=100000;
static int capture_values=0,tag_objects=0,mode_all=0;
static unsigned max_bytes=64;
static char module_filter[4096];
static Module modules[128]; static unsigned module_count;
static Binding *binding_buckets[4096];static unsigned binding_count;
static HMODULE self_module;
static volatile LONG module_capacity_exceeded;
static int dump_native;
static wchar_t output_path[32768];

static void append(Event *e,const char *format,...) {
    if(e->failed)return;
    va_list ap,copy;va_start(ap,format);va_copy(copy,ap);
    int n=vsnprintf(NULL,0,format,copy);va_end(copy);
    if(n<0 || e->length+(size_t)n+1>262144){e->failed=1;va_end(ap);return;}
    size_t need=e->length+(size_t)n+1;
    if(need>e->capacity){size_t cap=e->capacity?e->capacity:1024;while(cap<need)cap*=2;
        char *p=realloc(e->data,cap);if(!p){e->failed=1;va_end(ap);return;}e->data=p;e->capacity=cap;}
    vsnprintf(e->data+e->length,e->capacity-e->length,format,ap);va_end(ap);e->length+=(size_t)n;
}
static void json_unit(Event *e,unsigned n) {
    if(n=='"'||n=='\\')append(e,"\\%c",(char)n);
    else if(n>=32 && n<127)append(e,"%c",(char)n);
    else append(e,"\\u%04x",n);
}
static void json_text(Event *e,const char *s) {
    append(e,"\"");if(!s){append(e,"\"");return;}
    const unsigned char *p=(const unsigned char*)s;
    for(unsigned k=0;*p && k<8192;k++) {
        unsigned n=*p++;
        if(n>=0xc0 && n<0xe0 && (p[0]&0xc0)==0x80){n=((n&31)<<6)|(p[0]&63);p++;}
        else if(n>=0xe0 && n<0xf0 && p[0] && p[1] && (p[0]&0xc0)==0x80 && (p[1]&0xc0)==0x80){n=((n&15)<<12)|((p[0]&63)<<6)|(p[1]&63);p+=2;}
        else if(n>=0xf0 && n<0xf5 && p[0]&&p[1]&&p[2]&&(p[0]&0xc0)==0x80&&(p[1]&0xc0)==0x80&&(p[2]&0xc0)==0x80){
            n=((n&7)<<18)|((p[0]&63)<<12)|((p[1]&63)<<6)|(p[2]&63);p+=3;
            if(n>=0x10000 && n<=0x10ffff){n-=0x10000;json_unit(e,0xd800+(n>>10));json_unit(e,0xdc00+(n&1023));continue;}}
        json_unit(e,n);
    }append(e,"\"");
}
static void pointer(Event *e,const void *p){append(e,"\"0x%" PRIxPTR "\"",(uintptr_t)p);}
static void release(void *p){if(p)(*ti)->Deallocate(ti,(unsigned char*)p);}
static void write_event(Event *e) {
    if(e->failed){InterlockedIncrement64(&dropped);}
    else {append(e,"}\n");EnterCriticalSection(&log_lock);
        if(!logfile || fwrite(e->data,1,e->length,logfile)!=e->length)InterlockedExchange(&io_failed,1);
        else InterlockedIncrement64(&written);
        LeaveCriticalSection(&log_lock);}
    free(e->data);e->data=NULL;e->capacity=e->length=0;e->failed=0;
}
static void class_name(Event *e,jclass cls) {
    char *sig=NULL;
    if(cls && (*ti)->GetClassSignature(ti,cls,&sig,NULL)==JVMTI_ERROR_NONE)json_text(e,sig);
    else append(e,"null");release(sig);
}
static void object_value(Event *e,JNIEnv *env,jobject obj) {
    append(e,"{\"kind\":\"reference\",\"token\":");pointer(e,obj);
    int safe=obj && !original.ExceptionCheck(env);
    if(safe && original.GetObjectRefType(env,obj)==JNIWeakGlobalRefType)safe=0;
    if(safe && tag_objects){
        jlong tag=0;EnterCriticalSection(&tag_lock);
        jvmtiError error=(*ti)->GetTag(ti,obj,&tag);
        if(error==JVMTI_ERROR_NONE && !tag){tag=InterlockedIncrement64(&next_tag);error=(*ti)->SetTag(ti,obj,tag);}
        LeaveCriticalSection(&tag_lock);
        if(error==JVMTI_ERROR_NONE)append(e,",\"tag\":\"%" PRId64 "\"",(int64_t)tag);
    }
    if(safe && capture_values){jclass cls=original.GetObjectClass(env,obj);
        if(cls){append(e,",\"class\":");class_name(e,cls);original.DeleteLocalRef(env,cls);}}
    append(e,"}");
}
static void typed_value(Event *e,JNIEnv *env,char type,jvalue v) {
    if(type=='L'||type=='['){object_value(e,env,v.l);return;}
    append(e,"{\"type\":\"%c\",",type);
    if(type=='F'){uint32_t bits;memcpy(&bits,&v.f,4);append(e,"\"bits\":\"%08" PRIx32 "\"",bits);}
    else if(type=='D'){uint64_t bits;memcpy(&bits,&v.d,8);append(e,"\"bits\":\"%016" PRIx64 "\"",bits);}
    else if(type=='J')append(e,"\"value\":\"%" PRId64 "\"",(int64_t)v.j);
    else append(e,"\"value\":%d",type=='Z'?v.z:type=='B'?v.b:type=='C'?v.c:type=='S'?v.s:v.i);
    append(e,"}");
}
static void method_symbol(Event *e,JNIEnv *env,jmethodID mid) {
    char *name=NULL,*desc=NULL;jclass cls=NULL;jint mods=0;
    append(e,",\"methodId\":");pointer(e,mid);
    if(!mid || (*ti)->GetMethodName(ti,mid,&name,&desc,NULL)!=JVMTI_ERROR_NONE)return;
    append(e,",\"method\":{\"name\":");json_text(e,name);append(e,",\"desc\":");json_text(e,desc);
    if((*ti)->GetMethodDeclaringClass(ti,mid,&cls)==JVMTI_ERROR_NONE){append(e,",\"owner\":");class_name(e,cls);original.DeleteLocalRef(env,cls);}
    if((*ti)->GetMethodModifiers(ti,mid,&mods)==JVMTI_ERROR_NONE)append(e,",\"access\":%d",mods);
    append(e,"}");release(name);release(desc);
}
static void field_symbol(Event *e,JNIEnv *env,jobject receiver,jclass cls,jfieldID fid) {
    int local=0;
    append(e,",\"fieldId\":");pointer(e,fid);
    if(!cls && receiver && !original.ExceptionCheck(env)){cls=original.GetObjectClass(env,receiver);local=1;}
    char *name=NULL,*desc=NULL;jclass declaring=NULL;
    if(cls && fid && (*ti)->GetFieldName(ti,cls,fid,&name,&desc,NULL)==JVMTI_ERROR_NONE){
        append(e,",\"field\":{\"name\":");json_text(e,name);append(e,",\"desc\":");json_text(e,desc);
        if((*ti)->GetFieldDeclaringClass(ti,cls,fid,&declaring)==JVMTI_ERROR_NONE){append(e,",\"owner\":");class_name(e,declaring);original.DeleteLocalRef(env,declaring);}
        append(e,"}");}
    release(name);release(desc);if(local&&cls)original.DeleteLocalRef(env,cls);
}
static int readable(const void *pointer_value,size_t bytes) {
    MEMORY_BASIC_INFORMATION info;
    if(VirtualQuery(pointer_value,&info,sizeof(info))!=sizeof(info) || info.State!=MEM_COMMIT || (info.Protect&(PAGE_NOACCESS|PAGE_GUARD)))return 0;
    uintptr_t p=(uintptr_t)pointer_value,base=(uintptr_t)info.BaseAddress;
    return p>=base && p-base<=info.RegionSize && bytes<=info.RegionSize-(p-base);
}
static IMAGE_NT_HEADERS *module_header(HMODULE h) {
    if(!readable(h,sizeof(IMAGE_DOS_HEADER)))return NULL;
    IMAGE_DOS_HEADER *dos=(IMAGE_DOS_HEADER*)h;
    if(dos->e_magic!=IMAGE_DOS_SIGNATURE || dos->e_lfanew<0 || dos->e_lfanew>0x1000000)return NULL;
    IMAGE_NT_HEADERS *nt=(IMAGE_NT_HEADERS*)((char*)h+dos->e_lfanew);
    return readable(nt,sizeof(*nt)) && nt->Signature==IMAGE_NT_SIGNATURE?nt:NULL;
}
static int jnic_module(HMODULE h) {
    IMAGE_NT_HEADERS *nt=module_header(h);if(!nt)return 0;
    DWORD rva=nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    if(!rva || rva>=nt->OptionalHeader.SizeOfImage)return 0;IMAGE_EXPORT_DIRECTORY *exp=(IMAGE_EXPORT_DIRECTORY*)((char*)h+rva);
    if(!readable(exp,sizeof(*exp)) || exp->NumberOfNames>100000)return 0;
    DWORD *names=(DWORD*)((char*)h+exp->AddressOfNames);
    if(!readable(names,(size_t)exp->NumberOfNames*4))return 0;
    for(DWORD i=0;i<exp->NumberOfNames;i++){
        if(names[i]>=nt->OptionalHeader.SizeOfImage)continue;const char *name=(char*)h+names[i];
        if(!readable(name,256))continue;
        char text[257];memcpy(text,name,256);text[256]=0;
        if(strstr(text,"_00024jnicLoader"))return 1;}
    return 0;
}
static void module_event(Module *m) {
    Event e={0};append(&e,"{\"event\":\"module\",\"path\":");json_text(&e,m->path);
    append(&e,",\"base\":");pointer(&e,m->handle);append(&e,",\"size\":%u,\"timestamp\":%u",m->size,m->stamp);
    wchar_t wide[4096];DWORD length=GetModuleFileNameW(m->handle,wide,4096);
    FILE *file=length && length<4096?_wfopen(wide,L"rb"):NULL;
    BCRYPT_ALG_HANDLE algorithm=NULL;BCRYPT_HASH_HANDLE hash=NULL;unsigned char digest[32];int ok=0;
    if(file && BCryptOpenAlgorithmProvider(&algorithm,BCRYPT_SHA256_ALGORITHM,NULL,0)>=0 &&
       BCryptCreateHash(algorithm,&hash,NULL,0,NULL,0,0)>=0){unsigned char buffer[16384];size_t n;ok=1;
        while((n=fread(buffer,1,sizeof(buffer),file))!=0)if(BCryptHashData(hash,buffer,(ULONG)n,0)<0){ok=0;break;}
        if(ferror(file)||BCryptFinishHash(hash,digest,sizeof(digest),0)<0)ok=0;}
    if(hash)BCryptDestroyHash(hash);if(algorithm)BCryptCloseAlgorithmProvider(algorithm,0);if(file)fclose(file);
    char hex[65]={0};if(ok)for(unsigned i=0;i<32;i++)snprintf(hex+i*2,3,"%02x",digest[i]);
    append(&e,",\"sha256\":");if(ok)json_text(&e,hex);else append(&e,"null");
    if(ok && dump_native){wchar_t *destination=calloc(32768,sizeof(wchar_t));
        if(destination){wcscpy(destination,output_path);wchar_t *slash=wcsrchr(destination,L'\\'),*other=wcsrchr(destination,L'/');
            if(!slash || (other && other>slash))slash=other;
            if(slash){size_t offset=(size_t)(slash-destination)+1;destination[offset]=0;
                wchar_t filename[96];swprintf(filename,96,L"native-%hs.dll",hex);
                if(offset+wcslen(filename)<32768){wcscat(destination,filename);
                    int copied=CopyFileW(wide,destination,TRUE)!=0;
                    if(copied || GetLastError()==ERROR_FILE_EXISTS){int n=WideCharToMultiByte(CP_UTF8,0,destination,-1,NULL,0,NULL,NULL);
                        char *utf=n>0?calloc((size_t)n,1):NULL;if(utf){WideCharToMultiByte(CP_UTF8,0,destination,-1,utf,n,NULL,NULL);
                            append(&e,",\"dumpPath\":");json_text(&e,utf);append(&e,",\"dumpCopied\":%s",copied?"true":"false");free(utf);}}}}
            free(destination);}}
    write_event(&e);
}
static Module *module_for(uintptr_t pc,int force) {
    HMODULE h=NULL;
    if(!pc || !GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS|GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,(LPCSTR)pc,&h)||h==self_module)return NULL;
    EnterCriticalSection(&module_lock);
    for(unsigned i=0;i<module_count;i++)if(modules[i].handle==h){Module *m=&modules[i];
        if(force && !module_filter[0] && !m->selected){m->selected=1;module_event(m);}int selected=m->selected;
        LeaveCriticalSection(&module_lock);return selected?m:NULL;}
    if(module_count==128){InterlockedExchange(&module_capacity_exceeded,1);LeaveCriticalSection(&module_lock);return NULL;}
    Module *m=&modules[module_count++];memset(m,0,sizeof(*m));m->handle=h;m->base=(uintptr_t)h;
    wchar_t wide[4096];DWORD length=GetModuleFileNameW(h,wide,4096);
    if(!length || length>=4096 || !WideCharToMultiByte(CP_UTF8,0,wide,-1,m->path,sizeof(m->path),NULL,NULL)){
        InterlockedExchange(&module_capacity_exceeded,1);LeaveCriticalSection(&module_lock);return NULL;}
    IMAGE_NT_HEADERS *nt=module_header(h);
    if(nt){m->size=nt->OptionalHeader.SizeOfImage;m->stamp=nt->FileHeader.TimeDateStamp;}
    const char *base=strrchr(m->path,'\\');base=base?base+1:m->path;
    m->selected=module_filter[0]?(_stricmp(module_filter,m->path)==0 || _stricmp(module_filter,base)==0):
        force || (mode_all?_stricmp(base,"jvm.dll")!=0:jnic_module(h));
    if(m->selected)module_event(m);
    LeaveCriticalSection(&module_lock);return m->selected?m:NULL;
}
static void save_binding(jmethodID method,Module *module,uintptr_t address) {
    unsigned bucket=((uintptr_t)method>>3)&4095;EnterCriticalSection(&binding_lock);
    Binding *b=binding_buckets[bucket];while(b && b->method!=method)b=b->next;
    if(!b && binding_count<100000){b=calloc(1,sizeof(*b));if(b){b->method=method;b->next=binding_buckets[bucket];binding_buckets[bucket]=b;binding_count++;}}
    if(b){b->module=module;b->address=address;}else InterlockedIncrement64(&dropped);
    LeaveCriticalSection(&binding_lock);
}
static Module *native_caller(jmethodID *method,uintptr_t *address) {
    jvmtiFrameInfo frames[24];jint count=0;
    if((*ti)->GetStackTrace(ti,NULL,0,24,frames,&count)!=JVMTI_ERROR_NONE)return NULL;
    for(jint i=0;i<count;i++){
        jint modifiers=0;
        if((*ti)->GetMethodModifiers(ti,frames[i].method,&modifiers)!=JVMTI_ERROR_NONE || !(modifiers&0x100))continue;
        unsigned bucket=((uintptr_t)frames[i].method>>3)&4095;EnterCriticalSection(&binding_lock);
        Binding *b=binding_buckets[bucket];while(b && b->method!=frames[i].method)b=b->next;
        Module *m=b?b->module:NULL;uintptr_t entry=b?b->address:0;LeaveCriticalSection(&binding_lock);
        /* The innermost native frame owns this JNI call. Do not attribute a
           JDK/library descendant to an older selected native ancestor. */
        if(m){*method=frames[i].method;*address=entry;return m;}
        return NULL;
    }return NULL;
}
static void native_context(Event *e,JNIEnv *env,jmethodID method,Module *module,uintptr_t entry) {
    char *name=NULL,*desc=NULL;jclass cls=NULL;
    append(e,",\"nativeEntryRva\":%" PRIuPTR ",\"nativeMethod\":{\"id\":",entry-module->base);pointer(e,method);
    if((*ti)->GetMethodName(ti,method,&name,&desc,NULL)==JVMTI_ERROR_NONE){append(e,",\"name\":");json_text(e,name);append(e,",\"desc\":");json_text(e,desc);}
    if((*ti)->GetMethodDeclaringClass(ti,method,&cls)==JVMTI_ERROR_NONE){append(e,",\"owner\":");class_name(e,cls);original.DeleteLocalRef(env,cls);}
    append(e,"}");release(name);release(desc);
}
static int begin(Event *e,JNIEnv *env,const char *op,uintptr_t caller) {
    memset(e,0,sizeof(*e));if(guard||critical_depth||!active||limit_reached)return 0;guard++;
    Module *m=module_for(caller,0);jmethodID context=NULL;uintptr_t entry=0;
    if(!m)m=native_caller(&context,&entry);
    if(!m){guard--;return 0;}
    uint64_t id=(uint64_t)InterlockedIncrement64(&next_event);
    if(id>max_events){InterlockedExchange(&limit_reached,1);guard--;return 0;}
    e->logged=1;e->id=id;e->op=op;e->caller=caller;
    append(e,"{\"event\":\"jni\",\"phase\":\"enter\",\"id\":%" PRIu64 ",\"thread\":%lu,\"op\":",id,(unsigned long)GetCurrentThreadId());json_text(e,op);
    append(e,",\"module\":");json_text(e,m->path);append(e,",\"rva\":");
    if(context){append(e,"null,\"callSiteSource\":\"native-frame-fallback\",\"callerAddress\":");pointer(e,(void*)caller);native_context(e,env,context,m,entry);}
    else {append(e,"%" PRIuPTR ",\"callSiteSource\":\"return-address\"",caller-m->base);}
    append(e,",\"pendingException\":%s",original.ExceptionCheck(env)?"true":"false");return 1;
}
static void enter(Event *e){write_event(e);guard--;}
static int returning(Event *e,JNIEnv *env) {
    if(!e->logged)return 0;guard++;
    append(e,"{\"event\":\"jni\",\"phase\":\"exit\",\"id\":%" PRIu64 ",\"thread\":%lu,\"op\":",e->id,(unsigned long)GetCurrentThreadId());json_text(e,e->op);
    append(e,",\"pendingException\":%s",original.ExceptionCheck(env)?"true":"false");return 1;
}
static void end(Event *e){write_event(e);guard--;}
static void defer_critical(Event *e,const void *pointer_value) {
    if(!e->logged)return;
    if(critical_count==32){InterlockedIncrement64(&dropped);return;}
    critical_events[critical_count]=*e;critical_pointers[critical_count++]=pointer_value;
}
static void flush_critical(JNIEnv *env,const char *release_name) {
    for(unsigned i=0;i<critical_count;i++)if(returning(&critical_events[i],env)){
        append(&critical_events[i],",\"pointer\":");pointer(&critical_events[i],critical_pointers[i]);
        append(&critical_events[i],",\"deferredUntilRelease\":true,\"releasedBy\":");json_text(&critical_events[i],release_name);
        end(&critical_events[i]);}
    critical_count=0;
}
static void bytes_value(Event *e,const void *ptr,size_t bytes) {
    if(!ptr){append(e,"null");return;}size_t n=bytes;if(n>max_bytes)n=max_bytes;
    append(e,"{\"bytes\":%zu,\"captured\":%zu,\"hex\":\"",bytes,n);
    const unsigned char *p=ptr;for(size_t i=0;i<n;i++)append(e,"%02x",p[i]);append(e,"\",\"truncated\":%s}",n<bytes?"true":"false");
}
static void params(Event *e,JNIEnv *env,jmethodID mid,const jvalue *array,va_list *ap) {
    if(!capture_values)return;char *desc=NULL;
    if(!mid||(*ti)->GetMethodName(ti,mid,NULL,&desc,NULL)!=JVMTI_ERROR_NONE)return;
    append(e,",\"args\":[");const char *p=desc;int count=0;
    if(*p=='(')p++;
    while(*p && *p!=')' && count<255){char type=*p++;jvalue v={0};
        if(type=='['){while(*p=='[')p++;if(*p=='L'){while(*p&&*p!=';')p++;if(*p)p++;}else if(*p)p++;}
        else if(type=='L'){while(*p&&*p!=';')p++;if(*p)p++;}
        if(array)v=array[count];
        else if(ap){switch(type){case 'L':case '[':v.l=va_arg(*ap,jobject);break;case 'J':v.j=va_arg(*ap,jlong);break;case 'F':v.f=(jfloat)va_arg(*ap,double);break;case 'D':v.d=va_arg(*ap,double);break;default:v.i=va_arg(*ap,int);break;}}
        else break;
        if(count++)append(e,",");typed_value(e,env,type,v);
    }append(e,"]");release(desc);
}

#include "trace_hooks.generated.h"

static void JNICALL on_bind(jvmtiEnv *jti,JNIEnv *env,jthread thread,jmethodID method,void *address,void **replacement) {
    (void)jti;(void)thread;(void)replacement;if(guard||!active||!env)return;guard++;
    char *name=NULL;(*ti)->GetMethodName(ti,method,&name,NULL,NULL);
    Module *m=module_for((uintptr_t)address,name && strcmp(name,"$jnicLoader")==0);
    if(m){save_binding(method,m,(uintptr_t)address);Event e={0};append(&e,"{\"event\":\"bind\",\"module\":");json_text(&e,m->path);
        append(&e,",\"address\":");pointer(&e,address);append(&e,",\"rva\":%" PRIuPTR,(uintptr_t)address-m->base);
        method_symbol(&e,env,method);write_event(&e);}
    release(name);guard--;
}
static void JNICALL on_init(jvmtiEnv *jti,JNIEnv *env,jthread thread) {
    (void)jti;(void)env;(void)thread;guard++;jniNativeInterface *table=NULL;
    jvmtiError error=(*ti)->GetJNIFunctionTable(ti,&table);
    jint version=(*env)->GetVersion(env);
    if(error==JVMTI_ERROR_NONE && table){
        if(version>JNI_VERSION_21)error=JVMTI_ERROR_NOT_AVAILABLE;
        else {size_t bytes=version<JNI_VERSION_9?offsetof(struct JNINativeInterface_,GetModule):version<JNI_VERSION_21?offsetof(struct JNINativeInterface_,IsVirtualThread):sizeof(original);
            memset(&original,0,sizeof(original));memcpy(&original,table,bytes);wrapped=original;install_hooks();error=(*ti)->SetJNIFunctionTable(ti,&wrapped);}
        release(table);}
    Event e={0};append(&e,"{\"event\":\"ready\",\"error\":%d,\"jniVersion\":%d",error,version);write_event(&e);
    if(error==JVMTI_ERROR_NONE)InterlockedExchange(&active,1);guard--;
}
static void JNICALL on_death(jvmtiEnv *jti,JNIEnv *env) {
    (void)jti;(void)env;InterlockedExchange(&active,0);guard++;
    Event e={0};append(&e,"{\"event\":\"end\",\"calls\":%" PRId64 ",\"records\":%" PRId64 ",\"limitReached\":%s,\"dropped\":%" PRId64 ",\"ioFailed\":%s,\"moduleCapacityExceeded\":%s",
        (int64_t)next_event,(int64_t)written,limit_reached?"true":"false",(int64_t)dropped,io_failed?"true":"false",module_capacity_exceeded?"true":"false");write_event(&e);
    EnterCriticalSection(&log_lock);if(logfile)fflush(logfile);LeaveCriticalSection(&log_lock);guard--;
}
static int options(char *text,char *output,size_t size) {
    if(!text||!*text)return 0;char *copy=_strdup(text);if(!copy)return 0;
    for(char *p=strtok(copy,";");p;p=strtok(NULL,";")){char *equal=strchr(p,'=');if(!equal){free(copy);return 0;}*equal++=0;
        if(!strcmp(p,"out")){if(strlen(equal)>=size){free(copy);return 0;}strcpy(output,equal);}
        else if(!strcmp(p,"outhex")||!strcmp(p,"modulehex")){
            char *destination=!strcmp(p,"outhex")?output:module_filter;size_t capacity=!strcmp(p,"outhex")?size:sizeof(module_filter);
            size_t n=strlen(equal);if(n%2 || n/2>=capacity){free(copy);return 0;}
            for(size_t i=0;i<n/2;i++){char pair[3]={equal[2*i],equal[2*i+1],0};char *tail=NULL;
                unsigned long value=strtoul(pair,&tail,16);if(*tail || !value || value>255){free(copy);return 0;}destination[i]=(char)value;}
            destination[n/2]=0;}
        else if(!strcmp(p,"mode")){if(!strcmp(equal,"all"))mode_all=1;else if(strcmp(equal,"jnic")){free(copy);return 0;}}
        else if(!strcmp(p,"module")){if(strlen(equal)>=sizeof(module_filter)){free(copy);return 0;}strcpy(module_filter,equal);}
        else if(!strcmp(p,"values")){if(strcmp(equal,"0")&&strcmp(equal,"1")){free(copy);return 0;}capture_values=atoi(equal);}
        else if(!strcmp(p,"dump")){if(strcmp(equal,"0")&&strcmp(equal,"1")){free(copy);return 0;}dump_native=atoi(equal);}
        else if(!strcmp(p,"limit")){char *tail=NULL;max_events=strtoull(equal,&tail,10);if(*tail||!max_events||max_events>1000000000){free(copy);return 0;}}
        else if(!strcmp(p,"bytes")){char *tail=NULL;unsigned long n=strtoul(equal,&tail,10);if(*tail||n>4096){free(copy);return 0;}max_bytes=(unsigned)n;}
        else {free(copy);return 0;}}
    free(copy);return output[0]!=0;
}
EXPORT jint JNICALL Agent_OnLoad(JavaVM *vm,char *opts,void *reserved) {
    (void)reserved;char output[32768]={0};if(!options(opts,output,sizeof(output)))return JNI_ERR;
    if((*vm)->GetEnv(vm,(void**)&ti,JVMTI_VERSION_1_2)!=JNI_OK||!ti)return JNI_ERR;
    InitializeCriticalSection(&log_lock);InitializeCriticalSection(&module_lock);InitializeCriticalSection(&tag_lock);InitializeCriticalSection(&binding_lock);
    GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS|GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,(LPCSTR)(uintptr_t)&Agent_OnLoad,&self_module);
    int count=MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,output,-1,NULL,0);if(count<=0)return JNI_ERR;
    wchar_t *wide=calloc((size_t)count,sizeof(wchar_t));if(!wide)return JNI_ERR;
    MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,output,-1,wide,count);
    DWORD path_length=GetFullPathNameW(wide,32768,output_path,NULL);if(!path_length || path_length>=32768){free(wide);return JNI_ERR;}
    logfile=_wfopen(wide,L"wb");free(wide);if(!logfile)return JNI_ERR;
    jvmtiCapabilities cap={0};cap.can_generate_native_method_bind_events=1;cap.can_tag_objects=1;
    jvmtiError error=(*ti)->AddCapabilities(ti,&cap);if(error!=JVMTI_ERROR_NONE){cap.can_tag_objects=0;error=(*ti)->AddCapabilities(ti,&cap);}
    if(error!=JVMTI_ERROR_NONE)return JNI_ERR;jvmtiCapabilities got={0};(*ti)->GetCapabilities(ti,&got);tag_objects=got.can_tag_objects;
    Event e={0};append(&e,"{\"event\":\"header\",\"schema\":\"jnic-runtime-trace\",\"version\":1,\"pointerBits\":%zu,\"values\":%s,\"objectTags\":%s,\"limit\":%" PRIu64 ",\"mode\":",sizeof(void*)*8,capture_values?"true":"false",tag_objects?"true":"false",max_events);
    json_text(&e,module_filter[0]?"module":mode_all?"all":"jnic");write_event(&e);
    jvmtiEventCallbacks cb={0};cb.VMInit=on_init;cb.NativeMethodBind=on_bind;cb.VMDeath=on_death;
    if((*ti)->SetEventCallbacks(ti,&cb,sizeof(cb))!=JVMTI_ERROR_NONE)return JNI_ERR;
    if((*ti)->SetEventNotificationMode(ti,JVMTI_ENABLE,JVMTI_EVENT_VM_INIT,NULL)!=JVMTI_ERROR_NONE ||
       (*ti)->SetEventNotificationMode(ti,JVMTI_ENABLE,JVMTI_EVENT_NATIVE_METHOD_BIND,NULL)!=JVMTI_ERROR_NONE ||
       (*ti)->SetEventNotificationMode(ti,JVMTI_ENABLE,JVMTI_EVENT_VM_DEATH,NULL)!=JVMTI_ERROR_NONE)return JNI_ERR;
    return JNI_OK;
}
EXPORT void JNICALL Agent_OnUnload(JavaVM *vm){(void)vm;InterlockedExchange(&active,0);EnterCriticalSection(&log_lock);if(logfile){fclose(logfile);logfile=NULL;}LeaveCriticalSection(&log_lock);}
