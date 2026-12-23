"""Native representation fragments that must not escape into JVM expressions.

Compiler-generated jvalue unions can retain unrelated reference bits in their
upper half. A primitive low-half read is valid without converting that reference
to an integer. Unknown fragments remain opaque and reject emission if observed.
"""
from .native import Unsupported,category


def const(n,typ='I'):return {'kind':'const','type':typ,'value':n}


def slice_value(value,offset,size):
    if isinstance(value,int):return (value>>(offset*8))&((1<<(size*8))-1)
    kind=value['kind']
    if kind=='native_bytes':
        parts=value['bytes'][offset:offset+size]
        if len(parts)!=size:raise Unsupported('Native byte read exceeds stored representation')
        if size==1:return parts[0]
        if any(isinstance(v,dict) and v.get('kind') in ('reference_fragment','native_bytes') for v in parts):
            return {'kind':'native_bytes','type':'J' if size>4 else 'I','bytes':parts}
        typ='J' if size>4 else 'I';result=const(0,typ)
        for i,part in enumerate(parts):
            v=const(part,'I') if isinstance(part,int) else part
            v={'kind':'convert','type':'I','source':'B','unsigned':True,'value':v}
            if typ=='J':v={'kind':'numeric_convert','type':'J','value':v}
            if i:v={'kind':'binary','type':typ,'op':'shl','left':v,'right':const(i*8)}
            result={'kind':'binary','type':typ,'op':'or','left':result,'right':v}
        return result
    if kind=='native_lanes':
        if offset+size<=4:return slice_value(value['low'],offset,size)
        if offset>=4:return slice_value(value['high'],offset-4,size)
        if offset==0 and size==8:return value
        raise Unsupported('Native representation read crosses lane boundary')
    if kind=='reference_fragment':
        return {**value,'offset':value['offset']+offset,'size':size}
    if category(value['type'])=='A':
        if offset==0 and size==8:return value
        return {'kind':'reference_fragment','type':'I','reference':value,'offset':offset,'size':size}
    if category(value['type'])=='I' and offset+size>4:
        raise Unsupported('Undefined upper bytes of a primitive native value')
    if offset==0 and (size>=4 or value['type'] not in ('J','D')):
        if size>=4:return value
        return {'kind':'convert','type':'I','value':value,'source':'B' if size==1 else 'S','unsigned':True}
    if value['type'] not in ('I','J','Z','B','S','C'):raise Unsupported('Unmodeled floating-point native bit slice')
    v=value
    if offset:v={'kind':'binary','type':'J' if value['type']=='J' else 'I','op':'ushr','left':v,'right':const(offset*8)}
    if value['type']=='J':v={'kind':'numeric_convert','type':'I','value':v}
    if size<4:v={'kind':'convert','type':'I','value':v,'source':'B' if size==1 else 'S','unsigned':True}
    return v


def combine(low,high):
    if isinstance(low,int) and isinstance(high,int):return (low&0xffffffff)|((high&0xffffffff)<<32)
    if isinstance(low,dict) and isinstance(high,dict) and low.get('kind')==high.get('kind')=='reference_fragment' and low['reference']==high['reference'] and low['offset']==0 and high['offset']==4 and low['size']==high['size']==4:
        return low['reference']
    return {'kind':'native_lanes','type':'J','low':low,'high':high}


def bitop(op,left,right):
    if isinstance(left,int) and isinstance(right,int):return {'and':left&right,'or':left|right,'xor':left^right}[op]
    for symbolic,concrete in ((left,right),(right,left)):
        if isinstance(concrete,int):
            if op=='and' and concrete==0:return 0
            if op=='and' and concrete&0xffffffff==0xffffffff and not concrete>>32:
                return combine(slice_value(symbolic,0,4),0)
            if op=='and' and concrete in (0xff,0xffff):
                return combine(slice_value(symbolic,0,1 if concrete==0xff else 2),0)
            if op=='and' and concrete&0xffffffffffffffff==0xffffffff00000000:
                return combine(0,slice_value(symbolic,4,4))
            if op in ('or','xor') and concrete==0:return symbolic
    if op in ('or','xor'):
        if isinstance(left,dict) and left.get('kind')=='native_lanes' and left['low']==0:
            if isinstance(right,int) and right>>32==0:return combine(right,left['high'])
            if isinstance(right,dict) and category(right['type'])=='I':return combine(right,left['high'])
        if isinstance(right,dict) and right.get('kind')=='native_lanes' and right['low']==0:return bitop(op,right,left)
    raise Unsupported('Unmodeled native reference representation bit operation')


def java_value(value,typ):
    if isinstance(value,dict) and value.get('kind')=='native_bytes' and category(typ)=='I':value=slice_value(value,0,min(4,len(value['bytes'])))
    if isinstance(value,dict) and value.get('kind')=='native_lanes' and category(typ)=='I':return slice_value(value,0,4)
    if isinstance(value,dict) and value.get('kind') in ('native_lanes','reference_fragment','native_bytes'):raise Unsupported('Opaque native representation escapes into Java '+typ)
    return value
