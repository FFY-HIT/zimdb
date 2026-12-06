from pathlib import Path
from collections import Counter
import json,os,subprocess,sys
V=Path('/var/tmp/zimdb-deep-core-20261202');W=V/'rule_loader_006';D=Path('/mnt/zimdb-newhost/czds_four_engine_20261202')
def wire(s):return b''.join(bytes([len(x)])+x.encode() for x in s.split('.'))+b'\0'
def expand(rel,s):
    s=bytes.fromhex(s);rel=bytes.fromhex(rel)
    if s[0]==76:return s[1:].hex()
    assert s[0]==82;p=1;n=shift=0
    while True:
        b=s[p];p+=1;n|=(b&127)<<shift
        if b<128:break
        shift+=7
    return (s[p:p+n]+rel+s[p+n:]).hex()
BIN=Path(sys.argv[1]);TAG=sys.argv[2];S=Path('/mnt/zimdb-newhost/rule-loader-006/tests')/(TAG+'_alias');S.mkdir(parents=True,exist_ok=False)
env={**os.environ,'LD_LIBRARY_PATH':'/mnt/zimdb-oldroot/usr/lib/x86_64-linux-gnu'}
def vi(n):
    out=bytearray()
    while n>=128:out.append((n&127)|128);n>>=7
    out.append(n);return bytes(out)
def run(name,args):
    with (S/(name+'.stdout')).open('wb') as a,(S/(name+'.stderr')).open('wb') as b:p=subprocess.run(list(map(str,args)),env=env,stdout=a,stderr=b)
    (S/(name+'.command.json')).write_text(json.dumps({'argv':list(map(str,args)),'exit_status':p.returncode},indent=2)+'\n');return p.returncode
def main():
    image=D/'cases/com.zimdb.native.r1.attempt1/payload/image.zim';views=json.loads((W/'F1_full64.stdout').read_text())['views'];views=[v for v in views if 0<len(bytes.fromhex(v['relative']))<50][:64];assert len(views)==64
    raw={};targets={};overlay=[];keys=[v['key'] for v in views]
    for i,v in enumerate(views):
        key=v['key'];c=bytes.fromhex(v['relative']);tail=wire('alias-fixture.invalid');target=c+c+tail;targets[key]=target.hex();ttl=4000000000
        encs=[(b'L'+target,2),(b'R'+vi(0)+c+tail,3),(b'R'+vi(len(c))+c+tail,5)];raw[key]=Counter()
        for m in v['members']:raw[key][(m['class'],m['ttl'],expand(v['relative'],m['template']))]+=m['count']
        for e,n in encs:overlay.append('\t'.join([key,'1',str(ttl),e.hex(),str(n)]));raw[key][(1,ttl,target.hex())]+=n
    overlay_path=S/'overlay.tsv';overlay_path.write_text('\n'.join(overlay)+'\n');trace=[];want={k:v.copy() for k,v in raw.items()}
    for i,key in enumerate(keys):
        for kind,n in [('D',8),('I',2)]:trace.append('\t'.join([kind,key,'1','4000000000',targets[key],str(n)]));want[key][(1,4000000000,targets[key])]+=n if kind=='I' else -n
        new=wire('new.alias-fixture.invalid').hex();trace.append('\t'.join(['I',key,'1','3999999999',new,'3']));want[key][(1,3999999999,new)]+=3
        src=keys[(i+1)%len(keys)];trace.append('\t'.join(['M',key,src]));want[key].update(raw[src])
        trace.append('\t'.join(['D',key,'1','3999999999',new,'2']));want[key][(1,3999999999,new)]-=2
    trace_path=S/'trace.tsv';trace_path.write_text('\n'.join(trace)+'\n');results=[]
    for variant in ['full','no_direct_predicate','no_quotient','expand_all']:
        program=S/(variant+'.zrule');assert run(variant+'_load',[BIN,'rule-load','--image',image,'--trace',trace_path,'--overlay',overlay_path,'--variant',variant,'--out',program])==0,(S/(variant+'_load.stderr')).read_text()
        assert run(variant+'_read',[BIN,'rule-read','--program',program])==0
        out=json.loads((S/(variant+'_read.stdout')).read_text());got={v['key']:Counter({(m['class'],m['ttl'],m['target']):m['count'] for m in v['members']}) for v in out['views']};assert got==want,(variant,[(k,got.get(k),v) for k,v in want.items() if got.get(k)!=v][:1]);results.append(json.loads((S/(variant+'_load.stdout')).read_text()))
    # Conservative total-count guard fails, but distinct concrete counters remain legal.
    key,src=keys[:2];huge=wire('huge.counter-fixture.invalid').hex();large_overlay=S/'large_overlay.tsv';large_overlay.write_text('\t'.join([key,'1','3999999998','4c'+huge,str(2**64-1)])+'\n');merge=S/'large_merge.tsv';merge.write_text('\t'.join(['M',key,src])+'\n');overflow=S/'large_overflow.tsv';overflow.write_text(merge.read_text()+'\t'.join(['I',key,'1','3999999998',huge,'1'])+'\n');fallbacks=[]
    for variant in ['full','no_direct_predicate','no_quotient','expand_all']:
        p=S/(variant+'_large.zrule');assert run(variant+'_large',[BIN,'rule-load','--image',image,'--trace',merge,'--overlay',large_overlay,'--variant',variant,'--out',p])==0,(S/(variant+'_large.stderr')).read_text();assert run(variant+'_large_read',[BIN,'rule-read','--program',p])==0
        out=json.loads((S/(variant+'_large_read.stdout')).read_text());assert next(m['count'] for m in out['views'][0]['members'] if m['target']==huge)==2**64-1
        bad=S/(variant+'_overflow.zrule');code=run(variant+'_overflow',[BIN,'rule-load','--image',image,'--trace',overflow,'--overlay',large_overlay,'--variant',variant,'--out',bad]);assert code==1 and not bad.exists();fallbacks.append({'variant':variant,'valid_large':json.loads((S/(variant+'_large.stdout')).read_text()),'invalid_overflow_exit':code,'published_on_rejection':False})
    result={'status':'PASS_NATIVE_ALIASES_RECONTEXT_AND_OVERFLOW','owners':64,'semantic_aliases_per_fixture_target':3,'trace_events':len(trace),'source_overlay_rows':len(overlay),'variants':results,'fallbacks':fallbacks,'oracle':'independent Python Counter including all native NS and all explicit encoded semantic aliases'}
    (S/'RESULT.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result))
if __name__=='__main__':main()
