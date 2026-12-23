from .native import Unsupported


def select_windows(code):
    """Evaluate only the verified platform-selection prefix, never file I/O."""
    labels={x['label']:i for i,x in enumerate(code) if x['op']=='LABEL'}
    stack=[];locals_={};fields={};keys=[];ranges={};pc=0
    for _ in range(10000):
        if pc>=len(code):raise Unsupported('Loader has no native extraction boundary')
        x=code[pc];pc+=1;op=x['op']
        if op=='LABEL':continue
        if op in ('LDC','BIPUSH','SIPUSH'):stack.append(x['value'])
        elif op=='ACONST_NULL':stack.append(None)
        elif op.startswith(('ICONST_','LCONST_')):stack.append(-1 if op.endswith('M1') else int(op[-1]))
        elif op in ('ALOAD','ILOAD','LLOAD'):stack.append(locals_[x['slot']])
        elif op in ('ASTORE','ISTORE','LSTORE'):
            locals_[x['slot']]=stack.pop()
            if op=='LSTORE':ranges[x['slot']]=locals_[x['slot']]
        elif op=='GETSTATIC':
            field=(x['owner'],x['name'],x['desc'])
            stack.append('LITTLE_ENDIAN' if x['owner']=='java/nio/ByteOrder' and x['name']=='LITTLE_ENDIAN' else fields[field])
        elif op=='PUTSTATIC':fields[(x['owner'],x['name'],x['desc'])]=stack.pop()
        elif op=='DUP':stack.append(stack[-1])
        elif op=='POP':stack.pop()
        elif op=='ANEWARRAY':stack.append([None]*stack.pop())
        elif op=='AASTORE':
            value,index,array=stack.pop(),stack.pop(),stack.pop();array[index]=value
        elif op=='INVOKEDYNAMIC':
            # Only the verified startup anti-agent Predicate(List) bootstrap is modeled.
            if stack and isinstance(stack[-1],list) and set(stack[-1])=={'-javaagent','-agentlib'}:
                stack.append(('agent-predicate',tuple(stack.pop())))
            else:raise Unsupported('Unmodeled platform bootstrap')
        elif op=='LCMP':
            b,a=stack.pop(),stack.pop();stack.append((a>b)-(a<b))
        elif op=='GOTO':pc=labels[x['target']]
        elif op.startswith('IF'):
            if op.startswith('IF_ICMP'):
                b,a=stack.pop(),stack.pop();rel=op[7:]
            else:a,b=stack.pop(),0;rel=op[2:]
            if rel not in ('EQ','NE','LT','LE','GT','GE'):raise Unsupported('Unsupported platform predicate '+op)
            if {'EQ':a==b,'NE':a!=b,'LT':a<b,'LE':a<=b,'GT':a>b,'GE':a>=b}[rel]:pc=labels[x['target']]
        elif op in ('INVOKESTATIC','INVOKEVIRTUAL','INVOKEINTERFACE'):
            owner,name=x['owner'],x['name']
            if (owner,name)==('java/io/File','createTempFile'):
                if len(ranges)!=2:raise Unsupported('Expected exactly two platform slice locals')
                begin,end=[ranges[k] for k in sorted(ranges)]
                if not isinstance(begin,int) or not isinstance(end,int) or begin<0 or end<=begin:raise Unsupported('Invalid selected Windows library range')
                return begin,end,keys,pc-1
            if (owner,name)==('java/lang/System','getProperty'):
                prop=stack.pop()
                if prop not in ('os.name','os.arch'):raise Unsupported('Unexpected platform property '+prop)
                stack.append({'os.name':'Windows','os.arch':'amd64'}[prop])
            elif (owner,name)==('java/lang/management/ManagementFactory','getRuntimeMXBean'):stack.append('RUNTIME_MXBEAN')
            elif (owner,name)==('java/lang/management/RuntimeMXBean','getInputArguments'):
                if stack.pop()!='RUNTIME_MXBEAN':raise Unsupported('Unexpected runtime bean')
                stack.append([])
            elif (owner,name)==('java/util/List','stream'):stack.append(('stream',stack.pop()))
            elif (owner,name)==('java/util/Arrays','asList'):stack.append(stack.pop())
            elif (owner,name)==('java/util/Objects','requireNonNull'):
                if stack[-1] is None:raise Unsupported('Null loader prefix value')
            elif (owner,name)==('java/util/stream/Stream','anyMatch'):
                predicate,stream=stack.pop(),stack.pop()
                if stream!=('stream',[]) or predicate[0]!='agent-predicate':raise Unsupported('Unmodeled platform stream predicate')
                stack.append(0)
            elif owner=='java/lang/String' and name=='toLowerCase':stack.append(stack.pop().lower())
            elif owner=='java/lang/String' and name in ('contains','equals'):
                b,a=stack.pop(),stack.pop();stack.append(int(b in a if name=='contains' else a==b))
            elif (owner,name)==('java/nio/ByteBuffer','allocateDirect'):
                size=stack.pop()
                if size!=64:raise Unsupported('Unknown initialization buffer size')
                stack.append('BUFFER')
            elif (owner,name)==('java/nio/ByteBuffer','order'):
                order,buffer=stack.pop(),stack.pop()
                if order!='LITTLE_ENDIAN' or buffer!='BUFFER':raise Unsupported('Unknown initialization buffer byte order')
                stack.append(buffer)
            elif (owner,name)==('java/nio/ByteBuffer','putInt'):
                value,buffer=stack.pop(),stack.pop()
                if buffer!='BUFFER' or not isinstance(value,int):raise Unsupported('Nonconstant platform key')
                keys.append(value&0xffffffff);stack.append(buffer)
            else:raise Unsupported('Unmodeled platform-selection call '+owner+'.'+name)
        else:raise Unsupported('Unmodeled platform-selection opcode '+op)
    raise Unsupported('Platform selection instruction budget exceeded')


def common_keys(code,start):
    """Read only a branch-free, constant key suffix immediately before loading."""
    indexes=[i for i in range(start,len(code)) if code[i].get('owner')=='java/nio/ByteBuffer' and code[i].get('name')=='putInt']
    if not indexes:return []
    first=next(i for i in range(indexes[0]-1,-1,-1) if code[i]['op']=='GETSTATIC')
    load=next((i for i in range(indexes[-1]+1,len(code)) if code[i].get('owner')=='java/lang/System' and code[i].get('name')=='load'),None)
    if load is None or any(x['op'].startswith('IF') or x['op'] in ('GOTO','ATHROW') for x in code[first:load]):raise Unsupported('Initialization key suffix has unknown control flow')
    result=[]
    for i in indexes:
        prev=next(x for x in reversed(code[:i]) if x['op']!='LABEL')
        value=prev.get('value')
        if value is None and prev['op'].startswith('ICONST_'):value=-1 if prev['op'].endswith('M1') else int(prev['op'][-1])
        if not isinstance(value,int):raise Unsupported('Nonconstant common initialization key')
        result.append(value&0xffffffff)
    return result
