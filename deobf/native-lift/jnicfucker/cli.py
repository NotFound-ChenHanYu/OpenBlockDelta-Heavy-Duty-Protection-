from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from unicorn import UcError
from unicorn.x86_const import UC_X86_REG_RIP

from .native import NativeImage,Unsupported,descriptor,extract,jni_mangle
from .lifter import Lifter
from .bytecode import Emitter
from .symbols import SymbolMap
from .runtime import run_runtime,corroborate

ROOT=Path(__file__).resolve().parent.parent


def java_path():
    candidates=[]
    if os.environ.get('JNICFUCKER_JAVA'):candidates.append(Path(os.environ['JNICFUCKER_JAVA']))
    if os.environ.get('JAVA_HOME'):candidates.append(Path(os.environ['JAVA_HOME'])/'bin/java.exe')
    candidates.extend([Path('C:/Program Files/Java/jdk-22/bin/java.exe')])
    return str(next((p for p in candidates if p.is_file()),'java'))


def java_tool(*args,dependencies=()):
    if not (ROOT/'build/classes/jnicfucker/BytecodeTool.class').is_file():
        raise RuntimeError('Java helper missing; run setup.ps1 first')
    paths=[str(ROOT/'build/classes'),str(ROOT/'lib/*'),*map(str,dependencies)]
    command=[java_path(),'-cp',os.pathsep.join(paths),'jnicfucker.BytecodeTool',*map(str,args)]
    subprocess.run(command,check=True)


def write_json(path,data):
    # Escapes preserve isolated UTF-16 surrogate units observed through JNI.
    Path(path).write_text(json.dumps(data,indent=2,ensure_ascii=True),encoding='utf8')


def inventory(jar,work):
    work.mkdir(parents=True,exist_ok=True)
    java_tool('inventory',jar,work/'inventory.json')
    return json.loads((work/'inventory.json').read_text(encoding='utf8'))


def discover(jar,work,inv,symbols=None):
    loader,resource,keys,raw=extract(jar,inv,work/'native.dll')
    names=json.loads((ROOT/'jnicfucker/jni-table.json').read_text())
    image=NativeImage(raw,keys,names)
    original_methods=image.discover(inv,symbols)
    methods=[symbols.destination(m,inv) for m in original_methods] if symbols else original_methods
    declarations={(c['name'],m['name'],m['desc']):m for c in inv['classes'] for m in c['methods']}
    for m in methods:
        entry=declarations.get((m['owner'],m['name'],m['desc']))
        if entry is None or not entry['access']&0x100:raise Unsupported('Registration does not match a declared native method: '+repr(m))
        m['access']=entry['access']
    layout=json.loads((work/'native.layout.json').read_text())
    write_json(work/'manifest.json',{'loader':loader,'resource':resource,'platform':'WINDOWS_X86_64','nativeLayout':layout,'methods':methods,
                                   'evidence':'Offline execution of JNI_OnLoad and exported class loaders; no original Java method bodies used'})
    return image,methods


def run(args):
    if args.command in ('trace','trace-profile','trace-discover'):return run_runtime(args)
    jar=args.input.resolve()
    if not jar.is_file():raise FileNotFoundError(jar)
    work=args.work.resolve() if args.work else ROOT/'work'/jar.stem
    if args.command=='recover' and args.output.resolve()==jar:raise ValueError('Output must differ from input')
    inv=inventory(jar,work)
    targets=[{'owner':c['name'],**{k:m[k] for k in ('name','desc','access')}} for c in inv['classes'] for m in c['methods'] if m['access']&0x100 and not m['name']=='$jnicLoader']
    print('Found %d native method declarations (excluding class registration loaders).'%len(targets),flush=True)
    if args.command=='inspect':
        for m in targets:print('%s.%s%s'%(m['owner'],m['name'],m['desc']))
        return
    symbols=SymbolMap(args.symbol_map) if args.symbol_map else None
    image,methods=discover(jar,work,inv,symbols)
    runtime_evidence=None
    if args.runtime_profile:
        runtime_evidence=corroborate(args.runtime_profile,jar,inv,json.loads((work/'manifest.json').read_text(encoding='utf8')),work/'native.dll')
        write_json(work/'runtime-evidence.json',runtime_evidence)
        print('Runtime evidence corroborated %d/%d native entries.'%(len(runtime_evidence['matched']),len(methods)),flush=True)
    print('Discovered %d JNI registrations.'%len(methods),flush=True)
    if args.command=='discover':return
    baseline=image.snapshot();recovered=[];report=[]
    for method in methods:
        started=time.monotonic()
        image.restore(baseline)
        result={k:method[k] for k in ('owner','name','desc','address')}
        source={**method,'owner':method.get('nativeOwner',method['owner']),'name':method.get('nativeName',method['name']),'desc':method.get('nativeDesc',method['desc'])}
        lifter=Lifter(image,source,symbols.source_view(inv['classes']) if symbols else inv['classes'],max_steps=args.max_steps,max_branches=args.max_branches)
        try:
            evidence=lifter.lift()
            code=Emitter(descriptor(source['desc'])[1]).emit(evidence['tree'])
            if symbols:code=symbols.remap_code(code)
            recovered.append({**method,**evidence,'code':code})
            result.update(status='LIFTED',steps=evidence['steps'],branches=evidence['branches'],jniCalls=sorted(set(evidence['jniCalls'])))
            print('LIFTED %s.%s%s'%(method['owner'],method['name'],method['desc']),flush=True)
        except (Unsupported,UcError,UnicodeError) as ex:
            pc=image.u.reg_read(UC_X86_REG_RIP)
            result.update(status='PRESERVED_NATIVE',reason=str(ex),steps=lifter.steps,branches=lifter.branches,
                          failurePC='0x%x'%pc,lastJniCalls=lifter.jni_calls[-12:])
            try:
                instruction=next(lifter.cs.disasm(bytes(image.u.mem_read(pc,15)),pc,count=1),None)
                if instruction:result['failureInstruction']=instruction.mnemonic+' '+instruction.op_str
            except UcError:pass
            print('KEEP   %s.%s: %s'%(method['owner'],method['name'],ex),flush=True)
        result['elapsedSeconds']=round(time.monotonic()-started,3)
        report.append(result)
        write_json(work/'progress.json',{'input':str(jar),'processed':len(report),'total':len(methods),'methods':report})
    registered={(m['owner'],m['name'],m['desc']) for m in methods}
    write_json(work/'linkage-input.json',{'methods':recovered})
    if (ROOT/'build/classes/jnicfucker/LinkageAudit.class').is_file():
        paths=[str(ROOT/'build/classes'),str(ROOT/'lib/*'),str(jar),*map(str,args.classpath)]
        subprocess.run([java_path(),'-cp',os.pathsep.join(paths),'jnicfucker.LinkageAudit',str(work/'linkage-input.json'),str(work/'linkage-report.json')],check=True)
        bad={(r['owner'],r['name'],r['desc']):r['errors'] for r in json.loads((work/'linkage-report.json').read_text()) if r['errors']}
        recovered=[m for m in recovered if (m['owner'],m['name'],m['desc']) not in bad]
        for r in report:
            key=(r['owner'],r['name'],r['desc'])
            if key in bad:r.update(status='PRESERVED_NATIVE',reason='Static linkage audit: '+'; '.join(bad[key]))
        print('Static linkage audit excluded %d methods.'%len(bad),flush=True)
    for m in targets:
        if (m['owner'],m['name'],m['desc']) not in registered:
            report.append({**m,'status':'PRESERVED_NATIVE','reason':'No matching registration recovered'})
    restored={(m['owner'],m['name'],m['desc']) for m in recovered}
    detach=[];bridge=[]
    for c in inv['classes']:
        functional={(c['name'],m['name'],m['desc']) for m in c['methods'] if m['access']&0x100 and m['name']!='$jnicLoader'}
        if not functional.intersection(restored):continue
        if functional<=restored:detach.append(c['name'])
        elif args.whole_classes_only:
            recovered=[m for m in recovered if m['owner']!=c['name']]
            for r in report:
                if r['owner']==c['name'] and r['status']=='LIFTED':r.update(status='PRESERVED_NATIVE',reason='Class contains unsupported methods; whole-classes-only requested')
        elif not (symbols and args.external_abi_agent):bridge.append({'owner':c['name'],'symbol':symbols.loaders[c['name']] if symbols else 'Java_'+jni_mangle(c['name'])+'__00024jnicLoader'})
    payload={'methods':recovered,'detachClasses':detach,'bridgeClasses':bridge,'bridgeLibrary':str(ROOT/'build/native/registration.dll')}
    manifest=json.loads((work/'manifest.json').read_text(encoding='utf8'))
    complete=len(recovered)==len(targets)
    payload.update(stripLoader=complete and not args.keep_loader,loaderPrefix=manifest['loader'].rsplit('/',1)[0]+'/',stripResources=[manifest['resource']])
    if bridge and not Path(payload['bridgeLibrary']).is_file():raise RuntimeError('Registration bridge missing; build with setup.ps1 or use --whole-classes-only')
    write_json(work/'recovered.json',payload)
    summary={'input':str(jar),'inputSHA256':hashlib.sha256(jar.read_bytes()).hexdigest(),'output':str(args.output.resolve()),
             'restored':len(recovered),'nativeRemaining':len(targets)-len(recovered),'detachedClasses':detach,'registrationBridgeClasses':bridge,
             'validation':{'bytecode':'pending','behavior':'Not automatically proven; run differential tests'},
             'methods':report,'backend':'Windows x64 / bytecode-selected JNIC LZMA2 platform slice','nativeLayout':manifest['nativeLayout']}
    if runtime_evidence:summary['runtimeEvidence']=runtime_evidence
    if symbols:
        summary['symbolMap']={'path':str(symbols.path.resolve()),'sha256':hashlib.sha256(symbols.path.read_bytes()).hexdigest(),'remainingNativeRequiresAbiAdapter':True}
        summary['externalAbiAgentRequired']=bool(args.external_abi_agent)
    write_json(work/'report.json',summary)
    if not recovered:raise Unsupported('No method could be safely lifted; input remains untouched')
    args.output.resolve().parent.mkdir(parents=True,exist_ok=True)
    # Verify a staged artifact before replacing any previous output.
    staged=work/'verified-output.jar'
    java_tool('rebuild',jar,work/'recovered.json',staged,dependencies=[jar,*args.classpath])
    command=[java_path(),'-Xverify:all','-cp',str(ROOT/'build/classes')+os.pathsep+str(ROOT/'lib/*'),'jnicfucker.VerifyTool',str(staged),*map(str,args.classpath)]
    if args.verify_modified_only:command+=['--selected',str(work/'recovered.json')]
    verification=subprocess.run(command,capture_output=True,text=True)
    if verification.returncode:
        (work/'verification-error.txt').write_text(verification.stderr,encoding='utf8')
        raise Unsupported('JVM verification failed (missing dependencies can require --classpath); previous output was preserved. See '+str(work/'verification-error.txt'))
    print(verification.stdout.strip())
    with tempfile.NamedTemporaryFile(prefix='jnic-',suffix='.jar',dir=args.output.resolve().parent,delete=False) as temporary:
        temporary.write(staged.read_bytes());temporary_path=Path(temporary.name)
    os.replace(temporary_path,args.output.resolve())
    summary['outputSHA256']=hashlib.sha256(args.output.resolve().read_bytes()).hexdigest()
    summary['validation']['bytecode']='ASM BasicVerifier and JVM -Xverify:all passed without executing class initializers'
    summary['validation']['scope']='Modified and runtime classes only; preexisting unrelated classes were not verified' if args.verify_modified_only else 'All artifact classes'
    summary['runtimeStripped']=payload['stripLoader']
    for r in report:
        if r['status']=='LIFTED':r['status']='RESTORED_BYTECODE_VERIFIED'
    write_json(work/'report.json',summary)
    print('Restored %d/%d methods; %d remain native. Report: %s'%(len(recovered),len(targets),summary['nativeRemaining'],work/'report.json'))


def main():
    for stream in (sys.stdout,sys.stderr):
        if hasattr(stream,'reconfigure') and not stream.isatty():stream.reconfigure(encoding='utf8',errors='backslashreplace')
    parser=argparse.ArgumentParser(description='JNIC native-to-JVM recovery with per-method evidence and conservative fallback')
    sub=parser.add_subparsers(dest='command',required=True)
    for name in ('inspect','discover','recover'):
        p=sub.add_parser(name);p.add_argument('input',type=Path);p.add_argument('--work',type=Path)
        p.add_argument('--symbol-map',type=Path,help='Explicit native ABI to target C/M/F/L symbol map')
        p.add_argument('--runtime-profile',type=Path,help='Corroborate observed native bindings against this exact DLL; never infer constants from runtime values')
        if name=='recover':
            p.add_argument('-o','--output',type=Path,required=True)
            p.add_argument('--max-steps',type=int,default=100000)
            p.add_argument('--max-branches',type=int,default=128)
            p.add_argument('--whole-classes-only',action='store_true',help='Preserve all methods of a class unless every native body can be recovered')
            p.add_argument('--keep-loader',action='store_true',help='Retain unused JNIC runtime resources even after complete recovery')
            p.add_argument('--classpath',type=Path,action='append',default=[],help='Dependency JAR/directory needed for JVM verification; may be repeated')
            p.add_argument('--verify-modified-only',action='store_true',help='Verify modified/runtime classes only; report explicitly excludes unmodified classes')
            p.add_argument('--external-abi-agent',action='store_true',help='Leave mixed class loaders native; an ABI-remapping agent must handle registration and JNI lookup')
    p=sub.add_parser('trace',help='Execute a target JVM with the generic C JNI collector')
    p.add_argument('input',type=Path);p.add_argument('--work',type=Path);p.add_argument('--main')
    p.add_argument('--cwd',type=Path,help='Target working directory; defaults to the trace work directory')
    p.add_argument('--java',type=Path,help='Target Java executable; independent from the JDK used by offline helper tools')
    p.add_argument('--classpath',type=Path,action='append',default=[])
    p.add_argument('--arg',action='append',default=[],help='Target main argument; repeat, use --arg=-x for options')
    p.add_argument('--jvm-arg',action='append',default=[],help='JVM option; repeat, use --jvm-arg=-Xcheck:jni')
    p.add_argument('--native-module',help='Exact native module basename or path; overrides auto-detection')
    p.add_argument('--mode',choices=('jnic','all'),default='jnic');p.add_argument('--values',action='store_true')
    p.add_argument('--dump-native',action='store_true',help='Preserve selected loaded DLL files by content hash; does not dump the Java heap')
    p.add_argument('--max-events',type=int,default=100000);p.add_argument('--max-bytes',type=int,default=64)
    p.add_argument('--timeout',type=float,default=60)
    p=sub.add_parser('trace-profile',help='Merge independent runtime traces without treating observations as proofs')
    p.add_argument('traces',type=Path,nargs='+');p.add_argument('-o','--output',type=Path,required=True)
    p=sub.add_parser('trace-discover',help='Match captured bindings and hashed DLL dumps to native declarations without offline loader initialization')
    p.add_argument('input',type=Path);p.add_argument('--work',type=Path);p.add_argument('--runtime-profile',type=Path,required=True)
    try:run(parser.parse_args())
    except (Unsupported,ValueError,OSError,subprocess.CalledProcessError) as ex:
        print('ERROR: '+str(ex),file=sys.stderr);return 1
    return 0


if __name__=='__main__':raise SystemExit(main())
