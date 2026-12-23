"""Observed runtime evidence, kept separate from static semantic proofs."""
from __future__ import annotations
import collections
import hashlib
import json
import os
import subprocess
import zipfile
from pathlib import Path
from .native import Unsupported


def owner(signature):
    if not isinstance(signature,str):return None
    return signature[1:-1] if signature.startswith('L') and signature.endswith(';') else signature


def profile_traces(paths):
    modules={};bindings={};sites={};runs=[]
    for source in paths:
        path=Path(source).resolve();header=None;footer=None;ready=False;pending={};local_modules={}
        malformed=[];operations=collections.Counter();threads=set();records=0;seen_ids=set()
        run_id=hashlib.sha256(path.read_bytes()).hexdigest()
        def module_key(name):
            record=local_modules.get(name,{})
            return record.get('sha256') or 'unverified:'+run_id+':'+str(name)
        def binding(record,method,origin):
            if not isinstance(method,dict) or not all(isinstance(method.get(k),str) for k in ('owner','name','desc')):return
            name=record.get('module');rva=record.get('rva')
            if not isinstance(rva,int) or rva<0:return
            key=(owner(method['owner']),method['name'],method['desc'],module_key(name),rva)
            row=bindings.setdefault(key,{'owner':key[0],'name':key[1],'desc':key[2],'module':key[3],'rva':rva,'evidence':set(),'runs':set()})
            row['evidence'].add(origin);row['runs'].add(run_id)
        with path.open(encoding='utf8') as stream:
            for line_number,line in enumerate(stream,1):
                if len(line)>1048576:raise Unsupported('Runtime trace line exceeds 1 MiB')
                try:e=json.loads(line)
                except json.JSONDecodeError:malformed.append(line_number);continue
                if not isinstance(e,dict):raise Unsupported('Runtime event must be an object')
                records+=1;kind=e.get('event')
                if kind=='header':
                    if header is not None:raise Unsupported('Multiple trace headers in one run')
                    if e.get('schema')!='jnic-runtime-trace' or e.get('version')!=1:raise Unsupported('Unsupported runtime trace schema')
                    header=e
                elif kind=='ready':ready=e.get('error')==0
                elif kind=='module':
                    local_modules[e.get('path')]=e
                    key=module_key(e.get('path'));row=modules.setdefault(key,{'id':key,'sha256':e.get('sha256'),'paths':set(),'sizes':set(),'timestamps':set(),'dumpPaths':set()})
                    row['paths'].add(e.get('path'));row['sizes'].add(e.get('size'));row['timestamps'].add(e.get('timestamp'))
                    if e.get('dumpPath'):row['dumpPaths'].add(e['dumpPath'])
                elif kind=='bind':binding(e,e.get('method'),'NativeMethodBind')
                elif kind=='jni':
                    phase=e.get('phase');call_id=e.get('id');thread=e.get('thread');op=e.get('op')
                    if not isinstance(call_id,int) or not isinstance(thread,int) or not isinstance(op,str):raise Unsupported('Invalid JNI event identity')
                    threads.add(thread)
                    if phase=='enter':
                        if call_id in seen_ids:raise Unsupported('Duplicate runtime call ID')
                        seen_ids.add(call_id)
                        pending[call_id]=e;operations[op]+=1
                    elif phase=='exit':
                        start=pending.pop(call_id,None)
                        if not start:malformed.append(line_number);continue
                        if start['thread']!=thread or start['op']!=op:raise Unsupported('Mismatched JNI enter/exit pair')
                        context=start.get('nativeMethod')
                        if isinstance(context,dict):context={'owner':owner(context.get('owner')),'name':context.get('name'),'desc':context.get('desc'),'entryRva':start.get('nativeEntryRva')}
                        context_key=json.dumps(context,sort_keys=True) if start.get('rva') is None else None
                        key=(module_key(start.get('module')),start.get('rva'),op,context_key)
                        row=sites.setdefault(key,{'module':key[0],'rva':key[1],'op':op,'nativeMethod':context,
                                                  'callSiteSource':start.get('callSiteSource','return-address'),'calls':0,'pendingBefore':0,'pendingAfter':0,'deferredExits':0,'symbols':set(),'requestedSymbols':set(),'runs':set()})
                        row['calls']+=1;row['pendingBefore']+=bool(start.get('pendingException'));row['pendingAfter']+=bool(e.get('pendingException'));row['deferredExits']+=bool(e.get('deferredUntilRelease'));row['runs'].add(run_id)
                        for label in ('method','field'):
                            symbol=start.get(label)
                            if isinstance(symbol,dict):row['symbols'].add(json.dumps({'owner':owner(symbol.get('owner')),'name':symbol.get('name'),'desc':symbol.get('desc')},sort_keys=True,ensure_ascii=True))
                        if op in ('GetMethodID','GetStaticMethodID','GetFieldID','GetStaticFieldID'):
                            row['requestedSymbols'].add(json.dumps({'owner':owner(start.get('owner')),'name':start.get('name'),'desc':start.get('desc'),'resolved':e.get('idResult') not in (None,'0x0')},sort_keys=True,ensure_ascii=True))
                        if op=='RegisterNatives' and e.get('result',{}).get('value')==0:
                            for item in start.get('bindings',[]):binding(item,{'owner':start.get('owner'),'name':item.get('name'),'desc':item.get('desc')},'RegisterNatives-success')
                    else:raise Unsupported('Unknown JNI event phase')
                elif kind=='end':footer=e
        if header is None:raise Unsupported('Runtime trace has no header: '+str(path))
        record_count_matches=bool(footer and footer.get('records')==records-1)
        complete=bool(ready and footer and record_count_matches and not footer.get('limitReached') and not footer.get('dropped') and not footer.get('ioFailed') and not footer.get('moduleCapacityExceeded') and not pending and not malformed)
        runs.append({'path':str(path),'sha256':run_id,'records':records,'ready':ready,'completeCapture':complete,
                     'missingExits':len(pending),'malformedLines':malformed,'threads':len(threads),'operations':dict(sorted(operations.items())),
                     'valuesCaptured':bool(header.get('values')),'footer':footer})
        runs[-1]['recordCountMatches']=record_count_matches
    def clean(row):
        return {k:sorted(v) if isinstance(v,set) else v for k,v in row.items()}
    source_bindings=[clean(r) for r in bindings.values()]
    by_method=collections.defaultdict(list)
    for r in source_bindings:by_method[(r['owner'],r['name'],r['desc'])].append((r['module'],r['rva']))
    conflicts=[{'owner':k[0],'name':k[1],'desc':k[2],'destinations':v} for k,v in by_method.items() if len(v)>1]
    call_sites=[]
    for r in sites.values():
        row=clean(r)
        for name in ('symbols','requestedSymbols'):row[name]=[json.loads(v) for v in row[name]]
        call_sites.append(row)
    return {'schema':'jnic-runtime-profile','version':1,'runs':runs,'modules':[clean(r) for r in modules.values()],
            'bindings':sorted(source_bindings,key=lambda r:(r['owner'],r['name'],r['desc'],r['module'],r['rva'])),
            'bindingConflicts':conflicts,'callSites':call_sites,
            'semantics':'Observed bindings, symbols and call sites only. Runtime values never establish constants or prove unexecuted branches.'}


def corroborate(profile_path,jar,inv,manifest,native_file):
    path=Path(profile_path).resolve();p=json.loads(path.read_text(encoding='utf8'))
    if p.get('schema')!='jnic-runtime-profile' or p.get('version')!=1:raise Unsupported('Invalid runtime profile')
    digest=hashlib.sha256(Path(native_file).read_bytes()).hexdigest()
    modules={m['id'] for m in p['modules'] if m.get('sha256')==digest}
    if not modules:raise Unsupported('Runtime profile has no module with the exact extracted native DLL SHA-256')
    candidates=collections.defaultdict(set)
    for b in p['bindings']:
        if b['module'] in modules:candidates[(b['owner'],b['name'],b['desc'])].add(b['rva'])
    import pefile
    image_base=pefile.PE(str(native_file),fast_load=True).OPTIONAL_HEADER.ImageBase
    matched=[];unobserved=[];mismatches=[]
    for m in manifest['methods']:
        key=(m['owner'],m['name'],m['desc']);rv=m['address']-image_base
        values=candidates.get(key,set())
        row={'owner':key[0],'name':key[1],'desc':key[2],'offlineRva':rv,'observedRvas':sorted(values)}
        if values=={rv}:matched.append(row)
        elif not values:unobserved.append(row)
        else:mismatches.append(row)
    if mismatches:raise Unsupported('Runtime/native registration address mismatch: '+repr(mismatches[:3]))
    return {'profile':str(path),'profileSHA256':hashlib.sha256(path.read_bytes()).hexdigest(),
            'inputSHA256':hashlib.sha256(Path(jar).read_bytes()).hexdigest(),'nativeSHA256':digest,
            'matched':matched,'notObserved':unobserved,'observedCallSites':sum(s['module'] in modules for s in p['callSites']),
            'allRunsCapturedWithoutTruncation':all(r['completeCapture'] for r in p['runs']),
            'scope':'Exact native-file identity and observed registration addresses; no inference from runtime return values'}


def launch_trace(args):
    from .cli import ROOT,java_path,write_json
    jar=args.input.resolve();work=args.work.resolve() if args.work else ROOT/'work'/(jar.stem+'-runtime')
    if not jar.is_file():raise FileNotFoundError(jar)
    agent=ROOT/'build/native/trace-agent.dll'
    if not agent.is_file():raise Unsupported('Trace agent missing; run setup.ps1')
    work.mkdir(parents=True,exist_ok=True);trace=work/'runtime.jsonl'
    main=args.main
    if not main:
        with zipfile.ZipFile(jar) as z:
            try:manifest=z.read('META-INF/MANIFEST.MF').decode('utf8').replace('\r\n','\n').replace('\n ','')
            except KeyError:manifest=''
        main=next((s.split(':',1)[1].strip() for s in manifest.splitlines() if s.lower().startswith('main-class:')),None)
    if not main:raise Unsupported('JAR has no Main-Class; specify --main')
    if not 1<=args.max_events<=1000000000 or not 0<=args.max_bytes<=4096 or args.timeout<=0:raise ValueError('Invalid trace limits')
    parts=[f'outhex={str(trace).encode("utf8").hex()}',f'mode={args.mode}',f'values={int(args.values)}',f'limit={args.max_events}',f'bytes={args.max_bytes}',f'dump={int(args.dump_native)}']
    if args.native_module:
        parts.append('modulehex='+args.native_module.encode('utf8').hex())
    command=[str(args.java.resolve()) if args.java else java_path(),'-agentpath:'+str(agent)+'='+';'.join(parts),*args.jvm_arg,'-cp',os.pathsep.join(str(p.resolve()) for p in [jar,*args.classpath]),main,*args.arg]
    timed_out=False
    with (work/'stdout.txt').open('wb') as stdout,(work/'stderr.txt').open('wb') as stderr:
        process=subprocess.Popen(command,cwd=args.cwd.resolve() if args.cwd else work,stdout=stdout,stderr=stderr)
        try:exit_code=process.wait(timeout=args.timeout)
        except subprocess.TimeoutExpired:timed_out=True;process.kill();exit_code=process.wait()
    run={'input':str(jar),'inputSHA256':hashlib.sha256(jar.read_bytes()).hexdigest(),'main':main,
         'exitCode':exit_code,'timedOut':timed_out,'trace':str(trace),'agentSHA256':hashlib.sha256(agent.read_bytes()).hexdigest(),
         'command':command,'scope':'The target program was executed; only reached native bindings/JNI calls were observed'}
    write_json(work/'run.json',run)
    if trace.is_file():
        p=profile_traces([trace]);write_json(work/'runtime-profile.json',p)
        print('Observed %d native bindings and %d JNI call sites; complete capture: %s'%(len(p['bindings']),len(p['callSites']),all(r['completeCapture'] for r in p['runs'])))
    else:raise Unsupported('Agent produced no trace; see '+str(work/'stderr.txt'))
    print('Runtime profile: '+str(work/'runtime-profile.json'))
    if not all(r['ready'] for r in p['runs']):raise Unsupported('Collector could not install its JNI hooks; see the preserved trace')
    if timed_out or exit_code:raise Unsupported('Target did not exit successfully; collected evidence was preserved. See '+str(work/'run.json'))


def run_runtime(args):
    from .cli import write_json
    if args.command=='trace':return launch_trace(args)
    if args.command=='trace-discover':return discover_trace(args)
    if args.output.resolve() in {p.resolve() for p in args.traces}:raise ValueError('Profile output must differ from raw input traces')
    p=profile_traces(args.traces);args.output.resolve().parent.mkdir(parents=True,exist_ok=True);write_json(args.output,p)
    print('Merged %d runs, %d bindings, %d call sites; %d binding conflicts'%(len(p['runs']),len(p['bindings']),len(p['callSites']),len(p['bindingConflicts'])))


def discover_trace(args):
    """Import proven runtime bindings without emulating initialization/loader layout."""
    from .cli import ROOT,inventory,write_json
    jar=args.input.resolve();work=args.work.resolve() if args.work else ROOT/'work'/(jar.stem+'-runtime-discovery')
    inv=inventory(jar,work);p=json.loads(args.runtime_profile.read_text(encoding='utf8'))
    if p.get('schema')!='jnic-runtime-profile' or p.get('version')!=1:raise Unsupported('Invalid runtime profile')
    declarations={(c['name'],m['name'],m['desc']):m for c in inv['classes'] for m in c['methods'] if m['access']&256 and m['name']!='$jnicLoader'}
    verified={}
    import pefile
    for m in p['modules']:
        digest=m.get('sha256')
        if not digest:continue
        for name in m.get('dumpPaths',[]):
            file=Path(name)
            if file.is_file() and hashlib.sha256(file.read_bytes()).hexdigest()==digest:
                pe=pefile.PE(str(file),fast_load=True)
                verified[m['id']]={'sha256':digest,'path':str(file.resolve()),'imageBase':pe.OPTIONAL_HEADER.ImageBase,'imageSize':pe.OPTIONAL_HEADER.SizeOfImage};break
    methods=[];unmatched=[];conflicts=[]
    by_method=collections.defaultdict(set)
    for b in p['bindings']:
        key=(b['owner'],b['name'],b['desc'])
        if key in declarations and b['module'] in verified:by_method[key].add((b['module'],b['rva']))
    for key,m in declarations.items():
        candidates=by_method.get(key,set())
        if len(candidates)!=1:
            row={'owner':key[0],'name':key[1],'desc':key[2],'destinations':sorted(candidates)}
            (conflicts if candidates else unmatched).append(row);continue
        module,rva=next(iter(candidates));info=verified[module]
        if not 0<=rva<info['imageSize']:raise Unsupported('Runtime native entry RVA outside verified module')
        methods.append({'owner':key[0],'name':key[1],'desc':key[2],'access':m['access'],'rva':rva,
                        'address':info['imageBase']+rva,'nativeSHA256':info['sha256'],'nativeFile':info['path']})
    result={'schema':'jnic-runtime-discovery','version':1,'input':str(jar),'inputSHA256':hashlib.sha256(jar.read_bytes()).hexdigest(),
            'methods':methods,'notObservedOrUnverified':unmatched,'conflicts':conflicts,'modules':list(verified.values()),
            'evidence':'Runtime NativeMethodBind/RegisterNatives, exact dumped DLL hash and actual input native declarations; no original Java bodies or offline initialization used',
            'limitations':'Raw DLL identity does not prove that in-memory code remained unchanged; this manifest alone does not reconstruct method bodies'}
    write_json(work/'runtime-manifest.json',result)
    print('Runtime discovery matched %d/%d input native declarations; %d ambiguous entries'%(len(methods),len(declarations),len(conflicts)))
    print('Manifest: '+str(work/'runtime-manifest.json'))
