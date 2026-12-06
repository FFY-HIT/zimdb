"""Local-only functional gates. Never report these as server COM timing results."""
from pathlib import Path
from collections import Counter
import hashlib,json,os,subprocess
P=Path('/mnt/c/Users/Administrator/Desktop/BOGI_loop/implement-stage/czds-four-engine-20261202/rule_loader_006');S=P/'local_F6b_evidence_run';S.mkdir(exist_ok=False)
OLD=P/'LOCAL_CONTROL_F4';NEW=P/'LOCAL_STAGED_F6b';IMAGE=P/'evidence_preformal006/current/transaction006/BASELINE.zim';U=2**64-1
def wire(s):return b''.join(bytes([len(x)])+x.encode() for x in s.split('.'))+b'\0'
def vi(n):
    out=bytearray()
    while n>=128:out.append((n&127)|128);n>>=7
    out.append(n);return bytes(out)
def run(label,args):
    with (S/(label+'.stdout')).open('wb') as a,(S/(label+'.stderr')).open('wb') as b:p=subprocess.run(list(map(str,args)),stdout=a,stderr=b)
    (S/(label+'.command.json')).write_text(json.dumps({'argv':list(map(str,args)),'exit_status':p.returncode},indent=2)+'\n');return p.returncode
assert run('oracle',[OLD,'joint-export','--image',IMAGE,'--page-count','16'])==0
raw={};rels={}
for page in json.loads((S/'oracle.stdout').read_text())['pages']:
    for r in page['records']:
        k=r['key'];raw.setdefault(k,Counter());rels[k]=bytes.fromhex(r['relative'])
        if r['type']==2:raw[k][(r['class'],r['ttl'],r['rdata'])]+=r['multiplicity']
keys=[k for k in sorted(raw) if raw[k] and len(rels[k])<60][:128];assert len(keys)>10
background=[];with_alias={k:v.copy() for k,v in raw.items()};aliases={}
for key in keys:
    c=rels[key];target=c+c+wire('local-alias.invalid');aliases[key]=target.hex();entries=[(b'L'+target,10)] if not c else [(b'L'+target,2),(b'R\0'+c+wire('local-alias.invalid'),3),(b'R'+vi(len(c))+c+wire('local-alias.invalid'),5)]
    for e,n in entries:background.append('\t'.join([key,'1','4000000000',e.hex(),str(n)]));with_alias[key][(1,4000000000,target.hex())]+=n
receipts=[]
def exercise(label,lines,overlay,want,reject=False):
    tr=S/(label+'.tsv');tr.write_text('\n'.join(lines)+'\n');ov=S/(label+'_overlay.tsv');ov.write_text('\n'.join(overlay)+'\n');outcomes=[]
    for variant in ['full','no_direct_predicate','no_quotient','expand_all','no_context_family','no_sparse_directory','no_dependency_memo']:
        out=S/(label+'_'+variant+'.zrule');tag=label+'_'+variant;code=run(tag+'_load',[NEW,'rule-load','--image',IMAGE,'--trace',tr,'--overlay',ov,'--variant',variant,'--out',out]);assert code==(1 if reject else 0),(label,variant,code,(S/(tag+'_load.stderr')).read_text());assert not out.exists() if reject else out.exists()
        if not reject:
            assert run(tag+'_read',[NEW,'rule-read','--program',out])==0;got=json.loads((S/(tag+'_read.stdout')).read_text());actual={v['key']:Counter({(m['class'],m['ttl'],m['target']):m['count'] for m in v['members']}) for v in got['views']};assert actual==want,(label,variant,[(k,v,actual.get(k)) for k,v in want.items() if actual.get(k)!=v][:1]);outcomes.append(json.loads((S/(tag+'_load.stdout')).read_text()))
    receipts.append({'case':label,'reject':reject,'variants':outcomes,'oracle_equal':True})
for mode in ['insert','delete','merge','mixed']:
    lines=[];want={k:with_alias[k].copy() for k in keys}
    for i,key in enumerate(keys):
        c=rels[key];src=keys[(i+1)%len(keys)]
        if mode in ['insert','delete']:
            kind='I' if mode=='insert' else 'D';n=2 if kind=='I' else 7;target=aliases[key];lines.append('\t'.join([kind,key or '@','1','4000000000',target,str(n)]));want[key][(1,4000000000,target)]+=n if kind=='I' else -n
        elif mode=='merge':lines.append('\t'.join(['M',key or '@',src or '@']));want[key].update(with_alias[src])
        else:
            target=(b'\x03new'+c+wire('local-new.invalid')).hex();lines.append('\t'.join(['I',key or '@','3','3999999999',target,'3']));want[key][(3,3999999999,target)]+=3
            lines.append('\t'.join(['M',key or '@',src or '@']));want[key].update(with_alias[src]);lines.append('\t'.join(['D',key or '@','3','3999999999',target,'2']));want[key][(3,3999999999,target)]-=2
    exercise(mode,lines,background,want)
# Same raw states, different contexts: test shared patch IDs and both merge key modes.
blank=[k for k in sorted(raw) if not raw[k] and 0<len(rels[k])<60][:128];assert len(blank)>10;dst=blank[1:];src=blank[0];tail=wire('context-share.invalid');fixed=(rels[dst[0]]+tail).hex();ov=['\t'.join([src,'1','3999999998','4c'+fixed,'2'])]
for k in dst:ov.append('\t'.join([k,'1','3999999998',(b'R\0'+tail).hex(),'2']))
for mode in ['shared_insert','shared_merge_same_context','shared_merge_literal_source']:
    lines=[];want={}
    for k in dst:
        own=(rels[k]+tail).hex();want[k]=Counter({(1,3999999998,own):2})
        if mode=='shared_insert':lines.append('\t'.join(['I',k,'1','3999999998',own,'1']));want[k][(1,3999999998,own)]+=1
        elif mode=='shared_merge_same_context':lines.append('\t'.join(['M',k,k]));want[k][(1,3999999998,own)]+=2
        else:lines.append('\t'.join(['M',k,src]));want[k][(1,3999999998,fixed)]+=2
    exercise(mode,lines,ov,want);assert receipts[-1]['variants'][0]['work']['reused_classes']==len(dst)-1
# Generic fallback must retain canonical closure and strict prefix rejection.
key=next(k for k in keys if rels[k]);src=next(k for k in keys if k!=key);target=(rels[key]+wire('large-fallback.invalid')).hex();ov=['\t'.join([key,'1','3999999997','4c'+target,str(U)])]
for op in ['D','I']:
    lines=['\t'.join(['M',key,src]),'\t'.join([op,key,'1','3999999997',target,'1'])];want={key:raw[key].copy()};want[key].update(raw[src]);want[key][(1,3999999997,target)]=U-1
    exercise('fallback_'+op,lines,ov,want,reject=op=='I')
# Root-only target and the large-rule inverse branch.
ov=['\t'.join([key,'1','3999999996',(b'L'+wire('d'+str(i)+'.inverse.invalid')).hex(),'1']) for i in range(1000)];want={key:raw[key].copy()}
for i in range(1000):want[key][(1,3999999996,wire('d'+str(i)+'.inverse.invalid').hex())]=1
want[key][(1,3999999996,'00')]=1;exercise('root_large_rule',['\t'.join(['I',key,'1','3999999996','00','1'])],ov,want)
result={'status':'PASS_LOCAL_STAGED_F6b_FUNCTIONAL_GATES','native_source':'staged F6b; accepted candidate remains F5','real_image':str(IMAGE),'source_image_sha256':hashlib.sha256(IMAGE.read_bytes()).hexdigest(),'cases':len(receipts),'case_records':receipts,'not_a_server_performance_result':True}
(S/'RESULT.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps({'status':result['status'],'cases':len(receipts),'path':str(S)}))
