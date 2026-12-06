from pathlib import Path
from collections import Counter
import json,os,subprocess,sys,hashlib,random
V=Path('/var/tmp/zimdb-deep-core-20261202');W=V/'rule_loader_006';D=Path('/mnt/zimdb-newhost/czds_four_engine_20261202')
env={**os.environ,'LD_LIBRARY_PATH':'/mnt/zimdb-oldroot/usr/lib/x86_64-linux-gnu'}
BIN=Path(sys.argv[1]) if len(sys.argv)>1 else W/'NATIVE_F2'
TAG=sys.argv[2] if len(sys.argv)>2 else 'F2'
S=Path('/mnt/zimdb-newhost/rule-loader-006/tests')/(TAG+'_kernel');S.mkdir(parents=True,exist_ok=False)
def expand(rel,s):
    s=bytes.fromhex(s);rel=bytes.fromhex(rel)
    if s[0]==76:return s[1:].hex()
    assert s[0]==82;p=1;n=shift=0
    while True:
        b=s[p];p+=1;n|=(b&127)<<shift
        if b<128:break
        shift+=7
    return (s[p:p+n]+rel+s[p+n:]).hex()
def wire(s):return b''.join(bytes([len(x)])+x.encode() for x in s.split('.'))+b'\0'
def run(name,args):
    with (S/(name+'.stdout')).open('wb') as a,(S/(name+'.stderr')).open('wb') as b:p=subprocess.run(list(map(str,args)),env=env,stdout=a,stderr=b)
    (S/(name+'.command.json')).write_text(json.dumps({'argv':list(map(str,args)),'exit_status':p.returncode},indent=2)+'\n')
    return p.returncode
def main():
    image=D/'cases/com.zimdb.native.r1.attempt1/payload/image.zim'
    allviews=json.loads((W/'F1_full64.stdout').read_text())['views'];rng=random.Random(6002);views=rng.sample(allviews,256)
    views={v['key']:v for v in views};keys=list(views);raw={};overlays=[]
    for i,(key,v) in enumerate(views.items()):
        encoded={(m['class'],m['ttl'],m['template']):m['count'] for m in v['members']}
        # Independent latest-value overlay, including tombstone and a semantic alias.
        if i%4==0:
            m=v['members'][0];target=expand(v['relative'],m['template']);literal='4c'+target
            overlays.append('\t'.join([key,str(m['class']),str(m['ttl']),m['template'],'0']))
            encoded[(m['class'],m['ttl'],m['template'])]=0
            # An L alias may equal the removed Body; last value wins by the input contract.
            overlays.append('\t'.join([key,str(m['class']),str(m['ttl']),literal,'7']))
            encoded[(m['class'],m['ttl'],literal)]=7
        elif i%4==1:
            m=v['members'][0];target=expand(v['relative'],m['template']);literal='4c'+target
            overlays.append('\t'.join([key,str(m['class']),str(m['ttl']),literal,'5']))
            encoded[(m['class'],m['ttl'],literal)]=5
        raw[key]=Counter()
        for (c,t,enc),n in encoded.items():raw[key][(c,t,expand(v['relative'],enc))]+=n
        raw[key]+=Counter()
    overlay=S/'overlay.tsv';overlay.write_text('\n'.join(overlays)+'\n')
    trace=[];expected={k:v.copy() for k,v in raw.items()}
    for i,key in enumerate(keys):
        first=next(iter(raw[key]));c,t,target=first
        def update(kind,c,t,target,n):
            trace.append('\t'.join([kind,key or '@',str(c),str(t),target,str(n)]))
            expected[key][(c,t,target)]+=n if kind=='I' else -n
            assert expected[key][(c,t,target)]>=0
        update('D',c,t,target,1);update('I',c,t,target,1);update('I',c,t,target,2);update('D',c,t,target,1)
        source=keys[(i+1)%len(keys)];trace.append('\t'.join(['M',key or '@',source or '@']));expected[key].update(raw[source])
        update('D',c,t,target,1)
        foreign=wire('ns'+str(i)+'.loader-test.invalid').hex();update('I',3,t+1,foreign,2);update('D',3,t+1,foreign,1)
        expected[key]+=Counter()
    tsv=S/'trace.tsv';tsv.write_text('\n'.join(trace)+'\n');results=[]
    for variant in ['full','no_direct_predicate','no_quotient','expand_all']:
        prog=S/(variant+'.zrule');args=[BIN,'rule-load','--image',image,'--trace',tsv,'--overlay',overlay,'--variant',variant,'--out',prog]
        assert run(variant+'_load',args)==0,(S/(variant+'_load.stderr')).read_text()
        assert run(variant+'_read',[BIN,'rule-read','--program',prog])==0
        out=json.loads((S/(variant+'_read.stdout')).read_text());actual={}
        for v in out['views']:actual[v['key']]=Counter({(m['class'],m['ttl'],m['target']):m['count'] for m in v['members']})
        assert actual==expected,(variant,[(k,actual.get(k),v) for k,v in expected.items() if actual.get(k)!=v][:1])
        results.append({'variant':variant,'program_bytes':prog.stat().st_size,'sha256':hashlib.sha256(prog.read_bytes()).hexdigest(),'load':json.loads((S/(variant+'_load.stdout')).read_text()),'readback_equal':True})
    key=keys[0];c,t,target=next(iter(raw[key]));bad=S/'negative.tsv';bad.write_text('\t'.join(['D',key or '@',str(c),str(t),target,str(raw[key][(c,t,target)]+1)])+'\n')
    negatives=[]
    for variant in ['full','no_direct_predicate','no_quotient','expand_all']:
        prog=S/(variant+'_rejected.zrule');code=run(variant+'_negative',[BIN,'rule-load','--image',image,'--trace',bad,'--overlay',overlay,'--variant',variant,'--out',prog]);assert code!=0 and not prog.exists();negatives.append({'variant':variant,'exit_status':code,'published':False,'stderr':(S/(variant+'_negative.stderr')).read_text()})
    result={'status':'PASS_NATIVE_MIXED_KERNEL_AND_READBACK','owners':len(keys),'input_operations':len(trace),'explicit_overlay_rows':len(overlays),'variants':results,'negative_controls':negatives,'oracle':'Python Counter on prior independently validated concrete NS values; merge reads immutable input snapshot','source_image':str(image),'not_materialized_zim_or_online_CRUD':True}
    (S/'RESULT.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result))
if __name__=='__main__':main()
