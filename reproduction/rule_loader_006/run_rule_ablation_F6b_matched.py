"""Fixed native rule-program ablations; never call these full raw-zone loads."""
from pathlib import Path
from collections import Counter
import hashlib,json,os,sys,time,traceback,fcntl,statistics
D=Path('/mnt/zimdb-newhost/czds_four_engine_20261202');V=Path('/var/tmp/zimdb-deep-core-20261202');Q=Path('/mnt/zimdb-newhost/rule-loader-006')
sys.path.insert(0,str(D/'code/adapters'))
import bench_lib as lib
from bench_lib import run,read,put,sha,measure,FIELDS
OLDENV=lib.env
lib.env=lambda:{**OLDENV(),'GOMAXPROCS':'8'}
BIN=Path(sys.argv[1]) if len(sys.argv)>1 else V/'rule_loader_006/NATIVE_F2a'
TAG=sys.argv[2] if len(sys.argv)>2 else 'F2a'
REUSE=Path(sys.argv[3]) if len(sys.argv)>3 else None;ORACLE=V/'candidate_NATIVE_004'
OUT=Q/('rule_ablation_'+TAG);ZONES=['fage','tickets','channel','africa','casa','center','casino','store','net','com']
VARIANTS=['full','no_direct_predicate','no_quotient','expand_all','no_context_family','no_sparse_directory','no_dependency_memo','frozen_F6a_full','frozen_F5_full']
CONTROL=Path(sys.argv[4]);CONTROL_F6A=Path(sys.argv[5]);assert CONTROL.is_file() and CONTROL_F6A.is_file()
def expand(rel,s):
    s=bytes.fromhex(s);rel=bytes.fromhex(rel)
    if s[0]==76:return s[1:].hex()
    assert s[0]==82;p=1;n=shift=0
    while True:
        b=s[p];p+=1;n|=(b&127)<<shift
        if b<128:break
        shift+=7
    return (s[p:p+n]+rel+s[p+n:]).hex()
def concrete(view):
    out=Counter()
    for m in view['members']:out[(m['class'],m['ttl'],expand(view['relative'],m['template']))]+=m['count']
    return out
def prepare(zone):
    s=OUT/'inputs'/zone;s.mkdir(parents=True,exist_ok=False);image=D/f'cases/{zone}.zimdb.native.r1.attempt1/payload/image.zim';assert image.exists()
    before=sha(image);ix=run(s,'inspect',[ORACLE,'inspect','--image',image]);pages=read(ix['stdout'])['page_count']
    g=read(D/'sources'/zone/'GOLD.json')
    f=run(s,'full_fingerprint',['taskset','-c','0-7','/mnt/zimdb-oldroot/root/zimdb-newhost-20261128/pipeline24/tools/fingerprint_parallel22','fingerprint','--image',image,'--workers','8'],timeout=3600)
    actual=read(f['stdout']);assert all(g[k]==actual[k] for k in FIELDS)
    indices=list(range(pages)) if pages<=64 else sorted(set(round(i*(pages-1)/63) for i in range(64)))
    expected={};relative={};all_pages=pages<=64
    for page in indices:
        label=f'page_{page:08d}';r=run(s,label,[ORACLE,'joint-export','--image',image,'--page-start',page,'--page-count','1'])
        data=read(r['stdout'])['pages'][0]['records'];owners={}
        for row in data:owners.setdefault(row['key'],[]).append(row)
        selected=list(owners) if all_pages else list(owners)[1:-1]
        for key in selected:
            for row in owners[key]:
                if row['type']==2:expected.setdefault(key,Counter())[(row['class'],row['ttl'],row['rdata'])]+=row['multiplicity'];relative[key]=row['relative']
    keys=sorted(expected)
    if len(keys)>20000:keys=[keys[round(i*(len(keys)-1)/19999)] for i in range(20000)];expected={k:expected[k] for k in keys}
    keyfile=s/'keys.hex';keyfile.write_text(''.join((k or '@')+'\n' for k in keys));r=run(s,'views',[BIN,'rule-view','--image',image,'--keys-file',keyfile]);views=read(r['stdout'])['views'];assert len(views)==len(expected)
    assert {v['key']:concrete(v) for v in views}==expected
    assert sha(image)==before
    rule_shapes=Counter();relative_bodies=total_bodies=0
    for v in views:
        rule_shapes[tuple((m['class'],m['ttl'],m['template'],m['count']) for m in v['members'])]+=1
        total_bodies+=len(v['members']);relative_bodies+=sum(m['template'].startswith('52') for m in v['members'])
    receipts={'zone':zone,'image':str(image),'image_sha256':before,'image_bytes':image.stat().st_size,'source_records':g['records'],'sampled_pages':indices,'whole_image_NS_scope':all_pages,'owners':len(keys),'logical_bodies':total_bodies,'R_bodies':relative_bodies,'distinct_rule_shapes':len(rule_shapes),'full_source_fingerprint_equal':True,'oracle':'original native full-page decoder; source-validated full image; exclude non-complete page-boundary owners on large zones'}
    put(s/'INPUT.json',receipts)
    for mode in ['insert','delete','merge']:
        lines=[];want={k:v.copy() for k,v in expected.items()}
        for i,key in enumerate(keys):
            c,t,target=next(iter(sorted(expected[key])))
            if mode=='merge':
                src=keys[(i+1)%len(keys)];lines.append('\t'.join(['M',key or '@',src or '@']));want[key].update(expected[src])
            else:
                kind='D'
                if mode=='insert':
                    kind='I'
                    origin=b''.join(bytes([len(x)])+x.encode() for x in zone.split('.'))+b'\0';target=b'\x08ns-new06'+bytes.fromhex(relative[key])+origin
                    if len(target)>255:target=b'\x08ns-new06\x06loader\x07invalid\0'
                    target=target.hex()
                    assert (c,t,target) not in expected[key],'new target fixture collided with source'
                lines.append('\t'.join([kind,key or '@',str(c),str(t),target,'1']));want[key][(c,t,target)]+=1 if kind=='I' else -1;want[key]+=Counter()
        trace=s/(mode+'.tsv');trace.write_text('\n'.join(lines)+'\n')
        put(s/(mode+'_expected.json'),{k:[[c,t,target,n] for (c,t,target),n in sorted(v.items())] for k,v in want.items()})
    return receipts
def main():
    OUT.mkdir(exist_ok=False);lock=(Q/'EXPERIMENT.lock').open('a');fcntl.flock(lock,fcntl.LOCK_EX)
    put(OUT/'STATUS.json',{'status':'PREPARING','pid':os.getpid(),'binary_sha256':sha(BIN)})
    rows=[]
    for zone in ZONES:
        s=(REUSE if REUSE else OUT/'inputs')/zone
        if REUSE:
            info=read(s/'INPUT.json');assert sha(Path(info['image']))==info['image_sha256'];put(OUT/(zone+'_INPUT_REUSE.json'),{'source':str(s),'source_receipt_sha256':sha(s/'INPUT.json'),'traces':{m:sha(s/(m+'.tsv')) for m in ['insert','delete','merge']},'unchanged_base_checked':True})
        else:info=prepare(zone)
        for mode in ['insert','delete','merge']:
            expected={k:Counter({(c,t,target):n for c,t,target,n in v}) for k,v in read(s/(mode+'_expected.json')).items()}
            for rep in [1,2,3]:
                order=VARIANTS[rep-1:]+VARIANTS[:rep-1]
                for variant in order:
                    case=OUT/'cases'/f'{zone}.{mode}.{variant}.r{rep}';case.mkdir(parents=True);program=case/'result.zrule'
                    row={'zone':zone,'operation':mode,'variant':variant,'rep':rep,'owners':info['owners'],'case':str(case),'status':'RUNNING'}
                    try:
                        used_binary=CONTROL if variant=='frozen_F5_full' else CONTROL_F6A if variant=='frozen_F6a_full' else BIN;used_variant='full' if variant in ['frozen_F5_full','frozen_F6a_full'] else variant
                        m=measure(case,['taskset','-c','0-7',used_binary,'rule-load','--image',info['image'],'--trace',s/(mode+'.tsv'),'--variant',used_variant,'--out',program],program,timeout=3600)
                        details=read(case/'build.stdout');r=run(case,'readback',['taskset','-c','0-7',BIN,'rule-read','--program',program]);got=read(r['stdout'])['views'];actual={v['key']:Counter({(x['class'],x['ttl'],x['target']):x['count'] for x in v['members']}) for v in got};assert actual==expected
                        row.update(status='PASS',binary_sha256=sha(used_binary),code_arm='frozen_F5' if variant=='frozen_F5_full' else 'frozen_F6a' if variant=='frozen_F6a_full' else 'F6b',load_seconds=m['T_build_seconds'],native_seconds=details['seconds_including_fsync'],peak_RSS_bytes=m['peak_RSS_estimate_bytes'],program_bytes=program.stat().st_size,program_sha256=sha(program),work=details['work'],read_stats=details['read_stats'],readback_equal=True)
                    except BaseException:row.update(status='ERROR',error=traceback.format_exc());put(case/'ROW.json',row);rows.append(row);put(OUT/'RESULT_ROWS.json',rows);raise
                    put(case/'ROW.json',row);rows.append(row);put(OUT/'RESULT_ROWS.json',rows);put(OUT/'STATUS.json',{'status':'RUNNING','completed':len(rows),'last':str(case)});print(json.dumps({k:v for k,v in row.items() if k in ['zone','operation','variant','rep','load_seconds','status']}),flush=True)
    put(OUT/'STATUS.json',{'status':'COMPLETE','completed':len(rows),'ended_unix':time.time()})
if __name__=='__main__':
    try:main()
    except BaseException:
        if OUT.exists():put(OUT/'ERROR.json',{'error':traceback.format_exc()})
        raise
