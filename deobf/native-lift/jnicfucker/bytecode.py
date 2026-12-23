from .native import Unsupported,category

def prefix(typ):
    cat=category(typ)
    return 'L' if cat=='J' else cat


class Emitter:
    def __init__(self,result):
        self.result=result
        self.code=[]
        self.label_id=0

    def op(self,op,**args):
        self.code.append({'op':op,**args})

    def label(self):
        self.label_id+=1
        return 'L'+str(self.label_id)

    def coerce(self,source,target):
        a,b=category(source),category(target)
        if a!=b:
            if a=='A' or b=='A':raise Unsupported('Reference/primitive conversion '+source+' -> '+target)
            self.op(prefix(source)+'2'+prefix(target))
        if b=='A' and source!=target and target!='Ljava/lang/Object;':
            self.op('CHECKCAST',type=target[1:-1] if target.startswith('L') else target)

    def expr(self,v,expected=None):
        kind=v['kind'];typ=v['type'];cat=category(typ)
        if kind=='const':
            if v['value'] is None:self.op('ACONST_NULL')
            else:self.op('LDC',type=cat if cat!='A' else 'STRING',value=v['value'])
        elif kind=='local':self.op(prefix(typ)+'LOAD',slot=v['slot'])
        elif kind=='pending':self.op('ALOAD',slot=v['slot'])
        elif kind=='class':self.op('LDC',type='CLASS',value=v['name'])
        elif kind=='field':
            if not v['static']:self.expr(v['object'],'L'+v['owner']+';')
            self.op('GETSTATIC' if v['static'] else 'GETFIELD',owner=v['owner'],name=v['name'],desc=typ)
        elif kind=='call':
            if v['mode']!='static':self.expr(v['object'],'L'+v['owner']+';')
            from .native import descriptor
            args,_=descriptor(v['desc'])
            for value,t in zip(v['args'],args):self.expr(value,t)
            self.op({'static':'INVOKESTATIC','special':'INVOKESPECIAL','interface':'INVOKEINTERFACE','virtual':'INVOKEVIRTUAL'}[v['mode']],owner=v['owner'],name=v['name'],desc=v['desc'],itf=v['itf'])
        elif kind in ('new','alloc'):
            self.op('NEW',type=v['owner'])
            if kind=='new':
                self.op('DUP')
                from .native import descriptor
                args,_=descriptor(v['desc'])
                for value,t in zip(v['args'],args):self.expr(value,t)
                self.op('INVOKESPECIAL',owner=v['owner'],name='<init>',desc=v['desc'],itf=False)
        elif kind=='binary':
            self.expr(v['left'],typ)
            self.expr(v['right'],'I' if v['op'] in ('shl','shr','ushr') else typ)
            op={'add':'ADD','sub':'SUB','mul':'MUL','and':'AND','or':'OR','xor':'XOR','shl':'SHL','shr':'SHR','ushr':'USHR','div':'DIV','rem':'REM'}[v['op']]
            self.op(prefix(typ)+op)
        elif kind=='unary':self.expr(v['value'],typ);self.op(prefix(typ)+'NEG')
        elif kind=='convert':
            self.expr(v['value'],'I')
            source=v['source']
            if v.get('unsigned'):
                if source in ('B','S'):self.op('LDC',type='I',value=255 if source=='B' else 65535);self.op('IAND')
            elif source in ('B','S'):self.op('I2'+source)
            if typ=='J':
                self.op('I2L')
                if source=='I' and v.get('unsigned'):self.op('LDC',type='J',value=0xffffffff);self.op('LAND')
        elif kind=='instanceof':self.expr(v['value'],'Ljava/lang/Object;');self.op('INSTANCEOF',type=v['name'])
        elif kind=='numeric_convert':self.expr(v['value'],typ)
        elif kind=='float_to_int':
            value=v['value'];ft=value['type'];bad,end=self.label(),self.label()
            bits=64 if typ=='J' else 32
            self.expr(value,ft);self.op('LDC',type=ft,value=float(-(1<<(bits-1))));self.op(prefix(ft)+'CMPL');self.op('IFLT',target=bad)
            self.expr(value,ft);self.op('LDC',type=ft,value=float(1<<(bits-1)));self.op(prefix(ft)+'CMPG');self.op('IFGE',target=bad)
            self.expr(value,ft);self.op(prefix(ft)+'2'+prefix(typ));self.op('GOTO',target=end)
            self.op('LABEL',label=bad);self.op('LDC',type=typ,value=-(1<<(bits-1)));self.op('LABEL',label=end)
        elif kind=='compare':
            yes,end=self.label(),self.label()
            self.condition(v,yes)
            self.op('ICONST_0');self.op('GOTO',target=end);self.op('LABEL',label=yes);self.op('ICONST_1');self.op('LABEL',label=end)
        elif kind=='select':
            yes,end=self.label(),self.label()
            self.condition(v['condition'],yes);self.expr(v['no'],typ);self.op('GOTO',target=end)
            self.op('LABEL',label=yes);self.expr(v['yes'],typ);self.op('LABEL',label=end)
        elif kind=='table':
            if category(v['index']['type'])!='I':raise Unsupported('Native table selector needs an int-domain backend')
            keys=v.get('keys',list(range(len(v['values']))));labels=[self.label() for _ in keys];default,end=self.label(),self.label()
            self.expr(v['index'],'I');self.op('LOOKUPSWITCH',keys=keys,targets=labels,default=default)
            for label,value in zip(labels,v['values']):self.op('LABEL',label=label);self.op('LDC',type='J',value=value);self.op('GOTO',target=end)
            self.op('LABEL',label=default);self.op('NEW',type='java/lang/AssertionError');self.op('DUP');self.op('INVOKESPECIAL',owner='java/lang/AssertionError',name='<init>',desc='()V',itf=False);self.op('ATHROW');self.op('LABEL',label=end)
        elif kind=='newarray':
            self.expr(v['length'],'I');component=v['component']
            if component.startswith(('L','[')):self.op('ANEWARRAY',type=component[1:-1] if component.startswith('L') else component)
            else:self.op('NEWARRAY',operand={'Z':4,'C':5,'F':6,'D':7,'B':8,'S':9,'I':10,'J':11}[component])
        elif kind=='arraylength':self.expr(v['value'],v['value']['type']);self.op('ARRAYLENGTH')
        elif kind=='arrayget':
            self.expr(v['array'],v['array']['type']);self.expr(v['index'],'I')
            self.op({'C':'CALOAD','B':'BALOAD','Z':'BALOAD','S':'SALOAD','I':'IALOAD','J':'LALOAD','F':'FALOAD','D':'DALOAD'}.get(v.get('component'),'AALOAD'))
        else:raise Unsupported('Unemittable expression '+kind)
        if expected is not None and typ!='V':
            if not v.get('uninitialized'):self.coerce(typ,expected)
            elif category(expected)!='A':raise Unsupported('Uninitialized object used as a primitive')

    def condition(self,v,target):
        if v['kind']!='compare':self.expr(v,'I');self.op('IFNE',target=target);return
        a,b=v['left'],v['right'];rel=v['op'];typ=a['type'];cat=category(typ)
        if cat=='A':
            if rel not in ('eq','ne'):raise Unsupported('Ordering comparison on object')
            self.expr(a,'Ljava/lang/Object;');self.expr(b,'Ljava/lang/Object;');self.op('IF_ACMP'+('EQ' if rel=='eq' else 'NE'),target=target);return
        self.expr(a,typ);self.expr(b,typ)
        if rel.startswith('u'):
            self.op('INVOKESTATIC',owner='java/lang/Long' if cat=='J' else 'java/lang/Integer',name='compareUnsigned',desc='(JJ)I' if cat=='J' else '(II)I',itf=False)
            self.op('IF'+rel[1:].upper(),target=target)
        elif cat=='J':self.op('LCMP');self.op('IF'+rel.upper(),target=target)
        elif cat=='I':self.op('IF_ICMP'+rel.upper(),target=target)
        else:raise Unsupported('Floating point predicate requires exact NaN handling')

    def nodes(self,nodes):
        for n in nodes:
            kind=n['kind']
            if kind=='store':self.expr(n['value'],n['type']);self.op(prefix(n['type'])+'STORE',slot=n['slot'])
            elif kind=='putfield':
                if not n['static']:self.expr(n['object'],'L'+n['owner']+';')
                self.expr(n['value'],n['type']);self.op('PUTSTATIC' if n['static'] else 'PUTFIELD',owner=n['owner'],name=n['name'],desc=n['type'])
            elif kind=='eval':self.expr(n['value'])
            elif kind=='throw':self.expr(n['value'],'Ljava/lang/Throwable;');self.op('ATHROW')
            elif kind=='return':
                if self.result=='V':self.op('RETURN')
                else:self.expr(n['value'],self.result);self.op(prefix(self.result)+'RETURN')
            elif kind=='if':
                yes=self.label()
                self.condition(n['condition'],yes)
                self.nodes(n['else'])
                self.op('LABEL',label=yes)
                self.nodes(n['then'])
            elif kind=='arrayput':
                self.expr(n['array'],n['array']['type']);self.expr(n['index'],'I');component=n.get('component','Ljava/lang/Object;');self.expr(n['value'],component)
                self.op({'C':'CASTORE','B':'BASTORE','Z':'BASTORE','S':'SASTORE','I':'IASTORE','J':'LASTORE','F':'FASTORE','D':'DASTORE'}.get(component,'AASTORE'))
            elif kind=='switch':
                labels=[self.label() for _ in n['cases']];default=self.label()
                self.expr(n['index'],'I')
                self.op('LOOKUPSWITCH',keys=[c['value'] for c in n['cases']],targets=labels,default=default)
                for case,label in zip(n['cases'],labels):self.op('LABEL',label=label);self.nodes(case['body'])
                self.op('LABEL',label=default)
                self.op('NEW',type='java/lang/AssertionError');self.op('DUP');self.op('INVOKESPECIAL',owner='java/lang/AssertionError',name='<init>',desc='()V',itf=False);self.op('ATHROW')
            elif kind=='label':self.op('LABEL',label=n['label'])
            elif kind=='goto':self.op('GOTO',target=n['label'])
            elif kind=='clear_exception':pass
            elif kind=='propagate':self.op('ALOAD',slot=n['slot']);self.op('ATHROW')
            elif kind=='try':
                start,end,handler,join,normal=[self.label() for _ in range(5)]
                self.op('ACONST_NULL');self.op('ASTORE',slot=n['slot'])
                operation=n['operation']
                if operation['kind']=='store':
                    typ=operation['type']
                    if category(typ)=='A':self.op('ACONST_NULL')
                    else:self.op('LDC',type=category(typ),value=0)
                    self.op(prefix(typ)+'STORE',slot=operation['slot'])
                self.op('TRYCATCH',start=start,end=end,handler=handler,type='java/lang/Throwable')
                self.op('LABEL',label=start);self.nodes([operation]);self.op('LABEL',label=end);self.op('GOTO',target=join)
                self.op('LABEL',label=handler);self.op('ASTORE',slot=n['slot']);self.op('LABEL',label=join)
                self.nodes(n['after']);self.op('ALOAD',slot=n['slot']);self.op('IFNULL',target=normal)
                self.nodes(n['handler']);self.op('LABEL',label=normal);self.nodes(n['normal'])
            else:raise Unsupported('Unemittable statement '+kind)

    def emit(self,tree):
        self.nodes(tree)
        return self.code
