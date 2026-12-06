#!/usr/bin/env python3
"""Reproducible CPU component campaign. Every result retains real commands/outputs.
Synthetic mechanism fixtures and existing fixture samples are labeled separately.
"""
from pathlib import Path
from collections import Counter
from itertools import product
import argparse, copy, hashlib, json, os, random, statistics, struct, subprocess, time
from joint_model import *
ROOT=Path(__file__).resolve().parent
BIN=Path(os.environ.get('ZIMDB_JOINT_BINARY', str(ROOT.parent/'queryable_zone/native_zone'))).resolve()
BASE=Path(os.environ.get('ZIMDB_JOINT_BASELINE', str(BIN))).resolve()
RUN=Path(os.environ.get('ZIMDB_JOINT_RUN_DIR', str(ROOT/'.run'))).resolve()
RESULTS=RUN/'results';LOGS=RUN/'logs';FIX=RUN/'fixtures'
for p in [RESULTS,LOGS,FIX]:p.mkdir(parents=True,exist_ok=True)
COMMANDS=LOGS/'campaign.commands.jsonl'

def run(a,*,allow_fail=False):
    t=time.perf_counter();x=subprocess.run([str(v) for v in a],capture_output=True,text=True)
    record=dict(argv=[str(v) for v in a],stdout=x.stdout,stderr=x.stderr,exit_status=x.returncode,
                wall_seconds=time.perf_counter()-t)
    with COMMANDS.open('a') as f:f.write(json.dumps(record)+'\n')
    if not allow_fail and x.returncode:raise RuntimeError(record)
    return record

def js(a):return json.loads(run(a)['stdout'])
def save(p,obj):p.write_text(json.dumps(obj,indent=2)+'\n')
def hashfile(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def randlabel(r,n=48):return ''.join(r.choice('abcdefghijklmnopqrstuvwxyz') for _ in range(n))

def make_fixture(kind,seed,n):
    r=random.Random(seed);rows=[]
    def rr(owner,typ,body,ttl=3600,cls='IN'):rows.append(f'{owner} {ttl} {cls} {typ} {body}')
    suffix='.fixture.'
    common=[f'ns{i}.{randlabel(r)}.net.' for i in range(6)]
    if kind=='templates':
        for i in range(n//2):
            a='a'+randlabel(r,40);b='b'+randlabel(r,40)
            rr(a+suffix,'NS',f'{a}.{a}.net.')
            rr(b+suffix,'NS',f'{a}.{b}.net.')
            rr(a+suffix,'A',f'192.0.2.{2*i+1}')
            rr(b+suffix,'A',f'192.0.2.{2*i+2}')
    else:
        for i in range(n):
            owner=f'q{i:04d}.{randlabel(r,16)}'+suffix
            if kind=='whole_groups':
                for j in range(3):rr(owner,'NS',f'ns{j}.'+owner)
                rr(owner,'A',f'192.0.2.{i%250+1}')
            elif kind=='target_overlap':
                pair=[common[i%6],common[(i//6+i+1)%6]]
                for j,t in enumerate(sorted(set(pair))):rr(owner,'NS',t,3600 if j==0 else 7200)
                rr(owner,'A',f'192.0.2.{i%250+1}')
            elif kind in ['pollution','unshareable']:
                rr(owner,'NS','ns.'+randlabel(r,56)+'.net.',3600+i)
                if kind=='pollution' or i%2:rr(owner,'A',f'192.0.2.{i%250+1}')
            elif kind=='mixed':
                for j in range(1+i%3):
                    t=f'ns{j}.'+owner if i%3==0 else common[(i+j)%6]
                    rr(owner,'NS',t,3600+60*(i%2))
                rr(owner,'A',f'192.0.2.{i%250+1}')
                if i%4==0:
                    # Exact duplicate multiplicity must survive every representation.
                    rr(owner,'A',f'192.0.2.{i%250+1}')
                if i%7==0:rr(owner,'DS','12345 8 2 '+r.randbytes(32).hex())
            else:raise ValueError(kind)
    r.shuffle(rows)
    return '\n'.join(rows)+'\n'

def ensure_dataset(kind,seed,n):
    stem=f'{kind}.{seed}.{n}';zone=FIX/(stem+'.zone');image=FIX/(stem+'.zim')
    if not zone.exists():zone.write_text(make_fixture(kind,seed,n))
    if not image.exists():
        run([BASE,'build','--zone',zone,'--origin','fixture.','--out',image,
             '--work',FIX/(stem+'.work'),'--loader','legacy','--page-layout','columnar',
             '--ns-templates','1','--nsec3-links','1','--index','cow',
             '--key-codec','compact','--codec','zstd','--pool','none'])
    return dict(name=stem,image=image,zone=zone,page_start=0,page_count=None,
                provenance='seeded synthetic mechanism fixture',seed=seed)

def get_data(ds):
    a=[BIN,'joint-export','--image',ds['image'],'--page-start',str(ds['page_start'])]
    if ds['page_count'] is not None:a+=['--page-count',str(ds['page_count'])]
    rec=run(a);return json.loads(rec['stdout']),rec['wall_seconds']

def reference(ds,data):
    raw=run([BASE,'canonical','--zone',ds['zone'],'--origin','fixture.'])
    # Reference comes from original zone parsed by existing ldns, NOT model output.
    # For an existing source-image page sample, only selected owners are filtered.
    origin=bytes.fromhex(data['origin_hex'])
    names={bytes.fromhex(r['relative'])+origin for p in data['pages'] for r in p['records']}
    counter=Counter()
    for line in raw['stdout'].splitlines():
        w=bytes.fromhex(line);end=wire_end(w)
        if w[:end] in names:counter[line]+=1
    assert sum(counter.values())==sum(r['multiplicity'] for p in data['pages'] for r in p['records'])
    return counter

def validate(image,truth):
    result=run([BASE,'wire','--image',image])
    assert Counter(result['stdout'].splitlines())==truth,str(image)
    inspect=js([BASE,'inspect','--image',image,'--check-index','1'])
    assert inspect['index_check']['status']=='PASS'
    return dict(counter='PASS',index='PASS',occurrences=sum(truth.values()),
                unique_rrs=len(truth),wire_sha256=hashlib.sha256(result['stdout'].encode()).hexdigest())

def variants():
    v=[]
    for s,t,r in product([False,True],repeat=3):
        v.append((f'S{int(s)}T{int(t)}R{int(r)}',dict(groups=s,targets=t,template_mode='all' if r else 'first'),'dp'))
    for name,method in [('sequential','sequential'),('coordinate','coordinate'),('zero_opening','zero_opening')]:
        v.append((name,dict(groups=True,targets=True,template_mode='all'),method))
    return v

def solve(m,method,cap):
    if method=='sequential':return independent(m)
    if method=='coordinate':return coordinate_descent(m)
    if method=='zero_opening':
        fs=m.features;block=m.block_cost
        m.features=[Feature(f.kind,0 if f.resource else f.weight,f.resource,f.payload) for f in fs];m.block_cost=0
        r=frontier_dp(m,state_cap=cap)
        m.features=fs;m.block_cost=block
        c,ids,b=m.cost(r['choices']);r.update(cost=c,opened=sorted(ids),resource=b,
             lower_bound=m.constant,optimal=False,method='zero-opening-surrogate')
        return r
    return frontier_dp(m,state_cap=cap)

def pack(ds,out,codec,plan=None):
    a=[BIN,'joint-pack','--image',ds['image'],'--out',out,'--codec',codec]
    if plan is None:
        a+=['--mode','legacy','--page-start',str(ds['page_start'])]
        if ds['page_count'] is not None:a+=['--page-count',str(ds['page_count'])]
    else:a+=['--mode','planned','--plan',plan]
    rec=run(a);return json.loads(rec['stdout']),rec['wall_seconds']

def campaign(ds,repeats,cap,only=None):
    dest=RESULTS/ds['name'];dest.mkdir(exist_ok=True)
    # Never silently reuse timings from a different source/binary/configuration.
    summary_file=dest/'summary.json'
    if summary_file.exists():
        raise FileExistsError(f'{summary_file} exists; choose a fresh ZIMDB_JOINT_RUN_DIR')
    data,_=get_data(ds);save(dest/'input_records.json',data)
    truth=reference(ds,data);save(dest/'reference_counter.json',dict(truth))
    legacy=[]
    for rep in range(repeats):
        z=dest/f'legacy.r{rep}.zstd.zim'
        p,sec=pack(ds,z,'zstd');v=validate(z,truth)
        if rep==0:
            raw=dest/'legacy.raw.zim';rawinfo,_=pack(ds,raw,'raw');validate(raw,truth)
        legacy.append(dict(zstd=p,wall_seconds=sec,validation=v))
    rows={}
    for name,config,method in variants():
        if only is not None and name not in only:continue
        repetitions=[]
        for rep in range(repeats):
            started=time.perf_counter();data,_=get_data(ds)
            m=Model(data,**config,plan_cap=512)
            t=time.perf_counter();r=solve(m,method,cap);solver_seconds=time.perf_counter()-t
            binary=plan_binary(m,r,compact=True);plan=dest/f'{name}.r{rep}.plan';plan.write_bytes(binary)
            z=dest/f'{name}.r{rep}.zstd.zim'
            zinfo,packsec=pack(ds,z,'zstd',plan)
            pipeline_seconds=time.perf_counter()-started
            assert zinfo['raw_description_bytes']==r['serialized_raw_description_bytes']
            validation=validate(z,truth)
            if rep==0:
                raw=dest/f'{name}.raw.zim';rawinfo,_=pack(ds,raw,'raw',plan);validate(raw,truth)
                assert rawinfo['image_bytes']==512+rawinfo['index_bytes']+r['serialized_raw_description_bytes']
            repetitions.append(dict(solver=summarize(m,r),zstd=zinfo,pack_wall_seconds=packsec,
                pipeline_seconds_not_T_build=pipeline_seconds,solver_seconds=solver_seconds,
                validation=validation,plan_sha256=hashfile(plan),image_sha256=hashfile(z)))
        zsizes=[x['zstd']['image_bytes'] for x in repetitions];assert len(set(zsizes))==1
        rawcosts=[x['solver']['cost'] for x in repetitions];assert len(set(rawcosts))==1
        rows[name]=dict(repetitions=repetitions,raw_description_bytes=rawcosts[0],
          image_bytes=zsizes[0],median_pipeline_seconds=statistics.median(x['pipeline_seconds_not_T_build'] for x in repetitions),
          median_solver_seconds=statistics.median(x['solver_seconds'] for x in repetitions),
          optimum_certified_enumerated=repetitions[0]['solver']['optimal'],
          candidates_complete=repetitions[0]['solver']['truncated_owners']==0)
        save(dest/(name+'.result.json'),rows[name])
        print(ds['name'],name,'raw',rawcosts[0],'zstd',zsizes[0],
              'time',round(rows[name]['median_pipeline_seconds'],4),
              'exact',rows[name]['optimum_certified_enumerated'],flush=True)
    full=rows.get('S1T1R1')
    portfolio=None
    if full:
        baseline=legacy[0]['zstd']['image_bytes'];candidate=full['image_bytes']
        chosen=dest/('S1T1R1.r0.zstd.zim' if candidate<baseline else 'legacy.r0.zstd.zim')
        # The final candidate artifact is an actual complete image, not just min(metric).
        import shutil
        final=dest/'portfolio.zim';shutil.copyfile(chosen,final);validate(final,truth)
        portfolio=dict(legacy_image_bytes=baseline,candidate_image_bytes=candidate,
           chosen='planned' if candidate<baseline else 'legacy',image_bytes=final.stat().st_size,
           nonregression_verified=final.stat().st_size<=baseline,
           median_seconds_not_T_build=statistics.median(x['wall_seconds'] for x in legacy)+full['median_pipeline_seconds'],
           path=str(final),sha256=hashfile(final))
    summary=dict(status='PASS',dataset=ds['name'],provenance=ds['provenance'],
      seed=ds.get('seed'),source_image=str(ds['image']),source_image_sha256=hashfile(ds['image']),
      source_zone=str(ds['zone']),source_zone_sha256=hashfile(ds['zone']),
      pages=len(data['pages']),occurrences=sum(truth.values()),repeats=repeats,
      state_cap=cap,legacy=legacy,rows=rows,portfolio=portfolio,
      scope='static page-window encoding component; source-page decoding included; not T_build or CRUD; source canonical Counter oracle')
    save(summary_file,summary)
    return summary

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--quick',action='store_true');ap.add_argument('--smoke',action='store_true')
    ap.add_argument('--repeats',type=int,default=3);ap.add_argument('--state-cap',type=int,default=256)
    ap.add_argument('--seed',type=int,default=20261129);ap.add_argument('--n',type=int,default=24)
    ap.add_argument('--fixture-image',type=Path,help='Optional synthetic fixture image, origin fixture.')
    ap.add_argument('--fixture-zone',type=Path,help='Matching canonical source for --fixture-image')
    a=ap.parse_args()
    if (a.fixture_image is None) != (a.fixture_zone is None):
        ap.error('--fixture-image and --fixture-zone must be supplied together')
    if a.smoke:
        datasets=[ensure_dataset('target_overlap',a.seed,8)]
        only={'S1T1R1','S0T1R1','S1T0R1','sequential','coordinate','zero_opening'}
    else:
        datasets=[ensure_dataset(k,a.seed,a.n) for k in ['whole_groups','target_overlap','templates','pollution','unshareable','mixed']]
        only=None
        if a.fixture_image is not None:
            datasets.append(dict(name='supplied_fixture_first_page',image=a.fixture_image.resolve(),
              zone=a.fixture_zone.resolve(),page_start=0,page_count=1,
              provenance='explicitly supplied synthetic fixture page; not a production-corpus claim'))
    summaries=[campaign(ds,a.repeats,a.state_cap,only) for ds in datasets]
    save(RESULTS/('smoke_campaign.json' if a.smoke else f'campaign.{a.seed}.json'),summaries)
    print(json.dumps({'status':'PASS','datasets':len(summaries),'completed':sum(len(s['rows']) for s in summaries)}))
if __name__=='__main__':main()

