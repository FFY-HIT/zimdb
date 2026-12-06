"""Exact finite-candidate native-v3 rule-selection model and frontier DP.
Static compression only. No claim of universal Zstd optimality or a new generic DP.
"""
from __future__ import annotations
from dataclasses import dataclass
from collections import Counter, defaultdict
from fractions import Fraction
from itertools import product
import hashlib, json, struct, time, math

def vi(n:int)->bytes:
    assert n>=0
    a=bytearray()
    while True:
        v=n&127;n>>=7;a.append(v|(128 if n else 0))
        if not n:return bytes(a)

def ref(n:int)->bytes:
    assert 0<=n<1<<21
    return bytes(((n&127)|128,((n>>7)&127)|128,(n>>14)&127))

def wire_end(data:bytes,start=0):
    p=start
    while True:
        assert p<len(data)
        n=data[p];p+=1
        if not n:return p
        assert n<=63 and p+n<=len(data);p+=n

def expand(relative,encoded):
    if encoded[:1]==b'L':return encoded[1:]
    assert encoded[:1]==b'R'
    p=1;off=0;shift=0
    while True:
        b=encoded[p];p+=1;off|=(b&127)<<shift;shift+=7
        if not b&128:break
    return encoded[p:p+off]+relative+encoded[p+off:]

def templates(relative:bytes,target:bytes,mode="all"):
    literal=b'L'+target
    if mode=="literal" or not relative:return [literal]
    alts=[]
    p=0
    while p<len(target) and target[p]:
        n=target[p];assert n<=63 and p+1+n<=len(target)
        if target[p:p+len(relative)]==relative:
            e=b'R'+vi(p)+target[:p]+target[p+len(relative):]
            if len(e)<len(literal) and e not in alts:
                assert expand(relative,e)==target
                alts.append(e)
        p+=1+n
    if mode=="first":return alts[:1] or [literal]
    return [literal]+alts

@dataclass(frozen=True)
class R:
    typ:int
    cls:int
    ttl:int
    mult:int
    data:bytes

def rr_key(r):return r.typ,r.cls,r.ttl,r.data,r.mult
def definition(rs):
    return vi(len(rs))+b''.join(struct.pack('<HHI',r.typ,r.cls,r.ttl)+vi(r.mult)+vi(len(r.data))+r.data for r in rs)

def local_streams(rs,shared,global_ids,compact=False):
    meta=bytearray(vi(len(rs)));residual=bytearray();opaque=bytearray()
    for i,r in enumerate(rs):
        meta+=struct.pack('<HHI',r.typ,r.cls,r.ttl)+vi(r.mult)+vi(len(r.data))
        if r.typ==2:
            target=b'T'+r.data
            meta+=(vi if compact else ref)(global_ids[target]+1 if i in shared else 0)
            if i not in shared:residual+=r.data
        elif r.typ==46:
            assert len(r.data)>=19
            prefix=wire_end(r.data,18)
            meta+=vi(prefix)+r.data[:prefix];opaque+=r.data[prefix:]
        elif r.typ==43:
            assert len(r.data)>=4
            meta+=r.data[:4];opaque+=r.data[4:]
        elif r.typ==50:
            # Legal native-v3 literal fallback; no page-link benefit is claimed.
            meta+=vi(0);residual+=r.data
        else:residual+=r.data
    return bytes(meta),bytes(residual),bytes(opaque)

@dataclass
class Feature:
    kind:str
    weight:int
    resource:int
    payload:object

@dataclass(frozen=True)
class Plan:
    features:frozenset
    s:int|None
    l:int|None

@dataclass
class Owner:
    page:int
    key:bytes
    records:tuple
    plans:list
    truncated:bool=False

class Model:
    def __init__(self,data,*,groups=True,targets=True,template_mode="all",plan_cap=512,budget=65536):
        assert plan_cap>=1 and 0<=budget<=65536
        if not data['flags']&16:raise ValueError('UNSUPPORTED_WINDOW: source keys must be compact')
        self.data=data;self.features=[];self.lookup={};self.owners=[]
        self.budget=budget;self.block_cost=40;self.plan_cap=plan_cap;self.config=dict(groups=groups,targets=targets,template_mode=template_mode,plan_cap=plan_cap,budget=budget)
        self.names=[];self.constant=0
        self.truncated_owners=0
        t0=time.perf_counter()
        for pg,page in enumerate(data['pages']):
            by={}
            for raw in page['records']:
                key=bytes.fromhex(raw['key'])
                if key not in by:by[key]=(bytes.fromhex(raw['relative']),[])
                by[key][1].append(R(raw['type'],raw['class'],raw['ttl'],raw['multiplicity'],bytes.fromhex(raw['rdata'])))
            previous=b'';names=bytearray()
            for key,(relative,rows) in by.items():
                common=0
                while common<min(len(previous),len(key)) and previous[common]==key[common]:common+=1
                names+=vi(common)+vi(len(key)-common)+key[common:];previous=key
                ns=[r for r in rows if r.typ==2];other=tuple(sorted((r for r in rows if r.typ!=2),key=rr_key))
                variants=[templates(relative,r.data,template_mode) for r in ns]
                plans={};truncated=False
                # Always keep an all-inline, first/short template feasible fallback.
                defaults=tuple(R(r.typ,r.cls,r.ttl,r.mult,templates(relative,r.data,"first" if template_mode!="literal" else "literal")[0]) for r in ns)
                allrows=tuple(sorted(defaults+other,key=rr_key))
                l=self.local(pg,allrows,frozenset())
                plans[(None,l)]=Plan(frozenset([l]),None,l)
                for values in product(*variants):
                    if len(plans)>=plan_cap:
                        truncated=True;break
                    nst=tuple(sorted((R(r.typ,r.cls,r.ttl,r.mult,v) for r,v in zip(ns,values)),key=rr_key))
                    if groups and nst:
                        s=self.global_feature(b'S'+definition(nst))
                        l=self.local(pg,other,frozenset()) if other else None
                        fs=frozenset([s]+([] if l is None else [l]))
                        plans[(s,l)]=Plan(fs,s,l)
                        if len(plans)>=plan_cap:
                            truncated=True;break
                    localrows=tuple(sorted(nst+other,key=rr_key))
                    positions=[i for i,r in enumerate(localrows) if r.typ==2]
                    for mask in range(1<<len(positions)) if targets else [0]:
                        selected=frozenset(positions[j] for j in range(len(positions)) if mask>>j&1)
                        deps=[self.global_feature(b'T'+localrows[i].data) for i in selected]
                        l=self.local(pg,localrows,selected)
                        plans[(None,l)]=Plan(frozenset(deps+[l]),None,l)
                        if len(plans)>=plan_cap:
                            truncated=True;break
                    if truncated:break
                ps=list(plans.values())
                # Defining a never-profitable global rule is allowed; solver chooses it or not.
                self.owners.append(Owner(pg,key,tuple(rows),ps,truncated))
                self.truncated_owners+=int(truncated)
            self.names.append(bytes(names));self.constant+=116+len(names)+6*len(by)
        # Identical option families can choose one common option WLOG (nonnegative
        # union opening costs, fixed references); multiplicities still live in L/S.
        self.classes=[];index={}
        for oi,o in enumerate(self.owners):
            signature=tuple(sorted(tuple(sorted(p.features)) for p in o.plans))
            if signature not in index:
                index[signature]=len(self.classes);self.classes.append({'owners':[],'plans':o.plans})
            self.classes[index[signature]]['owners'].append(oi)
        # A conservative ADMISSION condition, not an extra optimizer claim.
        # Each identical-option class chooses one plan WLOG; the union of local
        # definitions on a page costs <= sum of each class's largest local cost.
        self.page_upper_bounds=[]
        for pg,page in enumerate(data['pages']):
            n=len(page['records']);owners=sum(o.page==pg for o in self.owners)
            if not 0<n<=262144//8 or not 0<owners<=n:
                raise ValueError('UNSUPPORTED_WINDOW: native count bounds')
            upper=116+len(self.names[pg])+6*owners
            for c in self.classes:
                localmax=max((sum(self.features[f].weight for f in p.features
                    if self.features[f].kind=='L' and self.features[f].payload[0]==pg)
                    for p in c['plans']),default=0)
                upper+=localmax
            if upper>262144:raise ValueError('UNSUPPORTED_WINDOW: conservative raw page bound')
            self.page_upper_bounds.append(upper)
        self.model_seconds=time.perf_counter()-t0

    def global_feature(self,body):
        k=('G',body)
        if k not in self.lookup:
            n=len(vi(len(body)))+len(body)
            self.lookup[k]=len(self.features);self.features.append(Feature(chr(body[0]),n,n,body))
        return self.lookup[k]

    def local(self,page,rows,shared):
        k=('L',page,rows,shared)
        if k not in self.lookup:
            placeholder={b'T'+r.data:0 for i,r in enumerate(rows) if i in shared}
            streams=local_streams(rows,shared,placeholder)
            cost=sum(map(len,streams))
            self.lookup[k]=len(self.features);self.features.append(Feature('L',cost,0,(page,rows,shared)))
        return self.lookup[k]

    def cost(self,choices,ignore_open=False):
        ids=set()
        for ci,pi in enumerate(choices):ids.update(self.classes[ci]['plans'][pi].features)
        resource=sum(self.features[f].resource for f in ids)
        assert resource<=self.budget
        real=sum(self.features[f].weight for f in ids)+(self.block_cost if resource else 0)
        return self.constant+real,ids,resource

    def marginal(self,fs,opened,resource,ignore_global=False):
        new=fs-opened;add_resource=sum(self.features[f].resource for f in new)
        if resource+add_resource>self.budget:return None
        cost=sum(0 if ignore_global and self.features[f].resource else self.features[f].weight for f in new)
        if not ignore_global and not resource and add_resource:cost+=self.block_cost
        return cost,add_resource

def ordered_classes(model,order="frontier"):
    # Greedy minimum next frontier; does not claim optimal treewidth order.
    inc=defaultdict(set)
    for ci,c in enumerate(model.classes):
        for p in c['plans']:
            for f in p.features:inc[f].add(ci)
    remaining=set(range(len(model.classes)));active=set();out=[]
    union=[set().union(*(p.features for p in c['plans'])) for c in model.classes]
    if order=="input":return list(range(len(model.classes))),inc
    while remaining:
        def key(ci):
            after={f for f in active|union[ci] if inc[f]& (remaining-{ci})}
            new=len(union[ci]-active)
            return len(after),new,ci
        ci=min(remaining,key=key);remaining.remove(ci);out.append(ci)
        active={f for f in active|union[ci] if inc[f]&remaining}
    return out,inc

def independent(model,ignore_global=False):
    opened=set();resource=0;choices=[]
    for c in model.classes:
        best=None
        for pi,p in enumerate(c['plans']):
            d=model.marginal(p.features,opened,resource,ignore_global)
            if d is not None and (best is None or (d[0],pi)<best[:2]):best=(d[0],pi,d[1])
        assert best is not None
        _,pi,r=best;choices.append(pi);resource+=r;opened.update(c['plans'][pi].features)
    cost,ids,res=model.cost(choices)
    return dict(choices=choices,cost=cost,opened=sorted(ids),resource=res,optimal=False,
                lower_bound=model.constant,method="ignore-opening" if ignore_global else "sequential-marginal")

def uniform_lower_bound(model):
    # A dual feasible cost allocation: split each opening cost among every class
    # that COULD use it; sum of independent class minima never exceeds union cost.
    degree=Counter()
    for c in model.classes:
        for f in set().union(*(p.features for p in c['plans'])):degree[f]+=1
    lower=Fraction(0)
    for c in model.classes:
        lower+=min(sum((Fraction(model.features[f].weight,degree[f]) for f in p.features),Fraction(0)) for p in c['plans'])
    return lower.numerator//lower.denominator

def frontier_dp(model,state_cap=4096,order="frontier"):
    assert isinstance(state_cap,int) and state_cap>=1
    start=time.perf_counter();sequence,inc=ordered_classes(model,order)
    n=len(sequence);last={};first={}
    for pos,ci in enumerate(sequence):
        for p in model.classes[ci]['plans']:
            for f in p.features:
                last[f]=pos;first.setdefault(f,pos)
    # State key=(open definitions still referenced in the future, TOTAL pool bytes).
    # Definition resources are not returned when its last use leaves the frontier.
    states={(0,0):(0,None)}
    discarded_lb=math.inf;peak=1;transitions=0;pruned=0;dominated=0;width=0;active_possible=0
    candidate_lb=uniform_lower_bound(model)
    for pos,ci in enumerate(sequence):
        c=model.classes[ci];options=[]
        for pi,p in enumerate(c['plans']):
            bits=sum(1<<f for f in p.features)
            options.append((pi,bits,p.features))
        keepmask=sum(1<<f for f,end in last.items() if end>pos)
        possiblemask=sum(1<<f for f,end in last.items() if first[f]<=pos<=end)
        width=max(width,possiblemask.bit_count())
        nxt={}
        for (opened,resource),(cost,node) in states.items():
            for pi,bits,fs in options:
                transitions+=1;newbits=bits&~opened
                new=[f for f in fs if newbits>>f&1]
                addres=sum(model.features[f].resource for f in new)
                nr=resource+addres
                if nr>model.budget:continue
                nc=cost+sum(model.features[f].weight for f in new)+(getattr(model,'block_cost',40) if resource==0 and addres else 0)
                key=((opened|bits)&keepmask,nr)
                old=nxt.get(key)
                if old is None or nc<old[0]:
                    nxt[key]=(nc,(node,ci,pi))
        assert nxt,"no feasible extension (each class must have a zero-pool fallback)"
        # Exact Pareto dominance: with the SAME future-open set AND the same
        # already-paid pool-opening status, lower cost/resource dominates.
        # A zero-pool prefix still owes 40 bytes on its first future global use.
        buckets=defaultdict(list)
        for key,value in nxt.items():buckets[(key[0],bool(key[1]))].append((key,value))
        pareto={}
        for items in buckets.values():
            best_cost=math.inf
            for key,value in sorted(items,key=lambda it:it[0][1]):
                if value[0]<best_cost:
                    pareto[key]=value;best_cost=value[0]
                else:dominated+=1
        nxt=pareto
        if len(nxt)>state_cap:
            ranked=sorted(nxt.items(),key=lambda it:(it[1][0],it[0][1],it[0][0]))
            for key,value in ranked[state_cap:]:discarded_lb=min(discarded_lb,value[0])
            pruned+=len(ranked)-state_cap;nxt=dict(ranked[:state_cap])
        states=nxt;peak=max(peak,len(states))
    bestkey,(score,node)=min(states.items(),key=lambda it:it[1][0])
    choices=[None]*n
    while node is not None:
        node,ci,pi=node;choices[ci]=pi
    real,ids,resource=model.cost(choices);assert real==model.constant+score
    lower=max(candidate_lb,min(score,discarded_lb))
    optimal=lower==score
    return dict(choices=choices,cost=real,opened=sorted(ids),resource=resource,
        lower_bound=model.constant+int(lower),optimal=optimal,
        candidate_complete=model.truncated_owners==0,
        method="frontier-dp",pruned_states=pruned,dominated_states=dominated,peak_states=peak,
        transitions=transitions,frontier_width=width,
        seconds=time.perf_counter()-start,order=order)

def plan_binary(model,result,compact=False):
    choices=result['choices'];owner_choices={}
    for ci,pi in enumerate(choices):
        p=model.classes[ci]['plans'][pi]
        for oi in model.classes[ci]['owners']:owner_choices[oi]=p
    usage=Counter()
    for p in owner_choices.values():
        if p.s is not None:usage[p.s]+=1
    for f in result['opened']:
        if model.features[f].kind=='L':
            _,rows,shared=model.features[f].payload
            for i in shared:usage[model.lookup[('G',b'T'+rows[i].data)]]+=1
    global_features=sorted((f for f in result['opened'] if model.features[f].resource),
                           key=(lambda f:(-usage[f],f)) if compact else None)
    entries=[model.features[f].payload for f in global_features]
    global_ids={body:i for i,body in enumerate(entries)}
    assert sum(len(vi(len(x)))+len(x) for x in entries)<=model.budget
    out=bytearray(b'JSEL1\0\0\0'+struct.pack('<II',len(model.data['pages']),len(entries)))
    def frame(b):return struct.pack('<I',len(b))+b
    for e in entries:out+=frame(e)
    cost=0;oi=0
    for pg,page in enumerate(model.data['pages']):
        owners=[];local_features=[]
        while oi<len(model.owners) and model.owners[oi].page==pg:
            p=owner_choices[oi];owners.append((model.owners[oi],p))
            if p.l is not None and p.l not in local_features:local_features.append(p.l)
            oi+=1
        if compact:
            local_usage=Counter(p.l for o,p in owners if p.l is not None)
            local_features.sort(key=lambda f:(-local_usage[f],f))
        local_ids={f:i for i,f in enumerate(local_features)}
        streams=[model.names[pg],bytearray(),bytearray(),bytearray(),bytearray()]
        for o,p in owners:
            sid=global_ids[model.features[p.s].payload]+1 if p.s is not None else 0
            lid=local_ids[p.l]+1 if p.l is not None else 0
            streams[1]+=(vi if compact else ref)(sid)+(vi if compact else ref)(lid)
        for f in local_features:
            p,rows,shared=model.features[f].payload
            assert p==pg
            parts=local_streams(rows,shared,global_ids,compact=compact)
            for i,part in zip([2,3,4],parts):streams[i]+=part
        count=len(page['records']);occ=sum(r['multiplicity'] for r in page['records'])
        out+=struct.pack('<IIIQ',count,len(owners),len(local_features),occ)+frame(owners[0][0].key)
        for s in streams:out+=frame(bytes(s))
        cost+=116+sum(map(len,streams))
    poolbytes=sum(len(vi(len(e)))+len(e) for e in entries)
    cost+=poolbytes+(40 if entries else 0)
    assert cost<=result['cost'] if compact else cost==result['cost'],(cost,result['cost'])
    result['serialized_raw_description_bytes']=cost
    result['reference_compaction']=compact
    return bytes(out)

def summarize(model,result):
    ks=Counter(model.features[f].kind for f in result['opened'])
    return {k:v for k,v in result.items() if k not in ('choices','opened')}|dict(
        owners=len(model.owners),classes=len(model.classes),features=len(model.features),
        plans=sum(len(c['plans']) for c in model.classes),truncated_owners=model.truncated_owners,
        selected=dict(ks),constant_bytes=model.constant,config=model.config,
        model_seconds=model.model_seconds,page_upper_bounds=model.page_upper_bounds)

def coordinate_descent(model,initial=None,max_sweeps=10):
    """Single-class exact replacement; recompute opening AND closing costs."""
    initial=initial or independent(model)
    choices=list(initial['choices']);usage=Counter()
    for ci,pi in enumerate(choices):usage.update(model.classes[ci]['plans'][pi].features)
    resource=sum(model.features[f].resource for f,n in usage.items() if n)
    total=sum(model.features[f].weight for f,n in usage.items() if n)+(40 if resource else 0)
    sweeps=0;moves=0
    for sweep in range(max_sweeps):
        changed=False;sweeps+=1
        for ci,c in enumerate(model.classes):
            old=c['plans'][choices[ci]].features
            removed=[f for f in old if usage[f]==1]
            base_resource=resource-sum(model.features[f].resource for f in removed)
            base_cost=total-sum(model.features[f].weight for f in removed)-(40 if resource and not base_resource else 0)
            best=(total,choices[ci],resource)
            for pi,p in enumerate(c['plans']):
                new=[f for f in p.features if usage[f]-(1 if f in old else 0)==0]
                nr=base_resource+sum(model.features[f].resource for f in new)
                if nr>model.budget:continue
                nc=base_cost+sum(model.features[f].weight for f in new)+(40 if not base_resource and nr else 0)
                if nc<best[0]:best=(nc,pi,nr)
            if best[1]!=choices[ci]:
                for f in old:usage[f]-=1
                usage.update(c['plans'][best[1]].features)
                total,choices[ci],resource=best;changed=True;moves+=1
        if not changed:break
    cost,ids,resource=model.cost(choices);assert cost==model.constant+total
    return dict(choices=choices,cost=cost,opened=sorted(ids),resource=resource,
                lower_bound=model.constant,optimal=False,method='coordinate-descent',
                sweeps=sweeps,moves=moves,converged=not changed)


