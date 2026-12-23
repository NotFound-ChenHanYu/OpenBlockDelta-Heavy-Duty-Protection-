import re
from pathlib import Path
from .native import Unsupported


class SymbolMap:
    """Explicit native ABI to current class-file names, validated at every use."""
    def __init__(self,path):
        self.path=Path(path);self.classes={};self.methods={};self.fields={};self.loaders={}
        for line in self.path.read_text(encoding='utf8').splitlines():
            if not line or line.startswith('#'):continue
            r=line.split('\t')
            if r[0]=='C':self.classes[r[1]]=r[2]
            elif r[0]=='M':self.methods[(r[1],r[2],r[3])]=(r[4],r[5])
            elif r[0]=='F':self.fields[(r[1],r[2],r[3])]=(r[4],r[5])
            elif r[0]=='L':self.loaders[r[2]]=r[3]
        self.inverse={v:k for k,v in self.classes.items()}

    def typ(self,desc):
        return re.sub(r'L([^;]+);',lambda m:'L'+self.classes.get(m[1],m[1])+';',desc)

    def member(self,owner,name,desc,method=True):
        table=self.methods if method else self.fields
        n,d=table.get((owner,name,desc),(name,desc))
        return self.classes.get(owner,owner),n,self.typ(d)

    def source_view(self,classes):
        return [{**c,'name':self.inverse.get(c['name'],c['name'])} for c in classes]

    def destination(self,method,inventory):
        owner,name,desc=self.member(method['owner'],method['name'],method['desc'])
        c=next((c for c in inventory['classes'] if c['name']==owner),None)
        m=next((m for m in c['methods'] if m['name']==name and m['desc']==desc and m['access']&256),None) if c else None
        if m is None:raise Unsupported('Symbol map does not match target native declaration: '+owner+'.'+name+desc)
        return {**method,'owner':owner,'name':name,'desc':desc,'access':m['access'],'nativeOwner':method['owner'],'nativeName':method['name'],'nativeDesc':method['desc']}

    def remap_code(self,code):
        result=[]
        for insn in code:
            x=dict(insn)
            if 'owner' in x:
                x['owner'],x['name'],x['desc']=self.member(x['owner'],x['name'],x['desc'],x['op'].startswith('INVOKE'))
            if 'type' in x and x['op'] in ('NEW','CHECKCAST','INSTANCEOF','ANEWARRAY','TRYCATCH'):
                x['type']=self.typ(x['type']) if x['type'].startswith('[') else self.classes.get(x['type'],x['type'])
            if x['op']=='LDC' and x.get('type')=='CLASS':x['value']=self.classes.get(x['value'],x['value'])
            result.append(x)
        return result
