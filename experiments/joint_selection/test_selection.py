#!/usr/bin/env python3
from pathlib import Path
from itertools import product
from types import SimpleNamespace
import json, os, random, time
from joint_model import *

class Abstract(Model):
    def __init__(self,features,options,budget=65536):
        self.features=features;self.classes=[{'plans':[Plan(frozenset(p),None,None) for p in ps]} for ps in options]
        self.constant=0;self.budget=budget;self.block_cost=40;self.truncated_owners=0
    def cost(self,choices,ignore_open=False):
        ids=set()
        for ci,pi in enumerate(choices):ids.update(self.classes[ci]['plans'][pi].features)
        b=sum(self.features[f].resource for f in ids)
        if b>self.budget:raise ValueError
        return sum(self.features[f].weight for f in ids)+(40 if b else 0),ids,b

def brute(m):
    best=math.inf;choices=None;count=0
    for ps in product(*(range(len(c['plans'])) for c in m.classes)):
        # Oracle directly enumerates all selections; no frontier, no shared lower-bound code.
        opened=set().union(*(m.classes[i]['plans'][j].features for i,j in enumerate(ps)))
        resource=sum(m.features[f].resource for f in opened)
        if resource>m.budget:continue
        cost=sum(m.features[f].weight for f in opened)+(40 if resource else 0)
        count+=1
        if cost<best:best=cost;choices=ps
    return best,count

def main():
    t=time.perf_counter();rng=random.Random(20261129);checks=0;enumerated=0;pruned=0
    for case in range(250):
        n=rng.randint(1,6);ng=rng.randint(1,8)
        fs=[Feature('T',rng.randint(1,40),rng.randint(1,25),None) for _ in range(ng)]
        ps=[]
        for i in range(n):
            f=len(fs);fs.append(Feature('L',rng.randint(10,100),0,None))
            opts=[{f}]
            for _ in range(rng.randint(1,4)):
                opts.append(set(rng.sample(range(ng),rng.randint(1,min(3,ng)))))
            ps.append(opts)
        m=Abstract(fs,ps,rng.choice([0,20,50,100,65536]))
        optimum,num=brute(m);enumerated+=num
        for order in ['input','frontier']:
            exact=frontier_dp(m,state_cap=100000,order=order)
            assert exact['cost']==optimum and exact['optimal'],(case,order,optimum,exact)
            checks+=1
        for cap in [1,4]:
            approximate=frontier_dp(m,state_cap=cap)
            assert approximate['lower_bound']<=optimum<=approximate['cost'],(case,cap,optimum,approximate)
            if approximate['optimal']:assert approximate['cost']==optimum
            pruned+=approximate['pruned_states']>0;checks+=1
    # Pool bytes stay consumed after a rule is forgotten from the frontier.
    m=Abstract([Feature('S',10,10,None),Feature('T',20,20,None)]+
               [Feature('L',100,0,None) for _ in range(3)],
               [[{0},{2}],[{0},{3}],[{1},{4}]],budget=20)
    assert frontier_dp(m)['cost']==brute(m)[0]==150
    # Individually unprofitable rule, profitable jointly.
    m=Abstract([Feature('L',80,0,None),Feature('L',80,0,None),Feature('S',100,100,None)],
               [[{0},{2}],[{1},{2}]])
    r=frontier_dp(m);g=independent(m)
    assert r['cost']==140 and g['cost']==160
    synergy={'joint':r['cost'],'sequential':g['cost']}
    # Competition: groups-first then targets loses to all-target global plan.
    fs=[Feature('S',150,150,None),Feature('T',20,20,None)]
    opts=[]
    for i in range(3):
        l=len(fs);fs.append(Feature('L',120,0,None))
        lt=len(fs);fs.append(Feature('L',70,0,None))
        if i<2:
            ls=len(fs);fs.append(Feature('L',3,0,None))
            opts.append([{l},{1,lt},{0,ls}])
        else:opts.append([{l},{1,lt}])
    m=Abstract(fs,opts);r=frontier_dp(m);assert r['cost']==270
    # Actual S/T/local feature union for the groups-first alternative.
    alternative={0,1,4,7,9};assert sum(fs[f].weight for f in alternative)+40==286
    competition={'joint':270,'groups_first':286}
    # Strong negative control: no shared rules and each one costs >=local.
    fs=[];opts=[]
    for i in range(12):
        a=len(fs);fs += [Feature('L',10,0,None),Feature('S',20,20,None)]
        opts.append([{a},{a+1}])
    m=Abstract(fs,opts)
    assert frontier_dp(m)['cost']==independent(m)['cost']==120
    negative={'joint':120,'sequential':120}
    # Multi-position template and literal option completeness.
    def wn(text):return b''.join(bytes([len(s)])+s.encode() for s in text.split('.'))+b'\0'
    relative=wn('a.example')[:-1]
    target=wn('a.example.a.example.net')
    ts=templates(relative,target)
    assert len(ts)==3 and all(expand(relative,x)==target for x in ts)
    other=templates(wn('b.example')[:-1],wn('a.example.b.example.net'))
    assert ts[2] in other and ts[1] not in other
    result={'status':'PASS','seed':20261129,'random_instances':250,
      'oracle_feasible_selections':enumerated,'solver_bound_checks':checks,
      'pruning_cases':pruned,'synergy':synergy,'competition':competition,
      'negative_control':negative,'multiple_template_count':len(ts),'forgotten_pool_capacity':'PASS',
      'scope':'abstract integer-cost solver oracle and template tests, not native compression sizes',
      'seconds':time.perf_counter()-t}
    out=Path(os.environ.get('ZIMDB_JOINT_RUN_DIR',str(Path(__file__).resolve().parent/'.run')))/'results'
    out.mkdir(parents=True,exist_ok=True)
    (out/'oracle.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(result))
if __name__=='__main__':main()

