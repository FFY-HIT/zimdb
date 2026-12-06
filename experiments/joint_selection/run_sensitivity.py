#!/usr/bin/env python3
from pathlib import Path
import json,time
from joint_model import *
from run_experiments import pack,validate,save,RESULTS,FIX,ROOT
from test_selection import Abstract
def main():
    rows=[];dest=RESULTS/'sensitivity';dest.mkdir(exist_ok=True)
    sources=[RESULTS/'target_overlap.20261129.24',RESULTS/'templates.20261129.24']
    for source in sources:
        s=json.loads((source/'summary.json').read_text())
        data=json.loads((source/'input_records.json').read_text())
        truth=Counter(json.loads((source/'reference_counter.json').read_text()))
        ds=dict(image=Path(s['source_image']),page_start=0,page_count=len(data['pages']))
        configs=[]
        for cap in [1,16,4096]:configs.append((f'states{cap}',dict(plan_cap=512,budget=65536),cap))
        for budget in [0,128,512,65536]:configs.append((f'budget{budget}',dict(plan_cap=512,budget=budget),4096))
        for pc in [8,32,512]:configs.append((f'plans{pc}',dict(plan_cap=pc,budget=65536),4096))
        for name,config,cap in configs:
            stem=source.name+'.'+name;m=Model(data,**config)
            r=frontier_dp(m,state_cap=cap)
            plan=dest/(stem+'.plan');plan.write_bytes(plan_binary(m,r,compact=True))
            z=dest/(stem+'.zim');p,_=pack(ds,z,'zstd',plan);v=validate(z,truth)
            assert p['raw_description_bytes']==r['serialized_raw_description_bytes']
            rows.append(dict(dataset=source.name,condition=name,solver=summarize(m,r),physical=p,validation=v))
    # Width-controlled abstract models: same N global features; path vs clique
    # incidence. These are solver workload experiments, not native byte sizes.
    width=[]
    for n in [4,8,12]:
        for pattern in ['path','dense']:
            fs=[Feature('T',5+i,5+i,None) for i in range(n)];options=[]
            for i in range(n):
                l=len(fs);fs.append(Feature('L',50,0,None))
                pairs=range(n) if pattern=='dense' else sorted({i,(i+1)%n})
                options.append([{l}]+[{j} for j in pairs])
            m=Abstract(fs,options,budget=65536);r=frontier_dp(m,state_cap=4096,order='input')
            width.append(dict(n=n,pattern=pattern,**{k:v for k,v in r.items() if k not in ('choices','opened')}))
    result=dict(status='PASS',native_conditions=rows,width_simulation=width,
                scope='sensitivity component tests; widths synthetic; no production scale claim')
    save(RESULTS/'sensitivity.json',result)
    print(json.dumps({'status':'PASS','native_conditions':len(rows),'width_cases':len(width),
         'pruned_cases':sum(x['solver'].get('pruned_states',0)>0 for x in rows),
         'truncated_cases':sum(x['solver']['truncated_owners']>0 for x in rows)}))
if __name__=='__main__':main()

