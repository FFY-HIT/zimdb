from pathlib import Path
from collections import Counter
import json,subprocess
P=Path('/mnt/c/Users/Administrator/Desktop/BOGI_loop/implement-stage/czds-four-engine-20261202/rule_loader_006');S=P/'local_F6b_cache_edges';S.mkdir(exist_ok=False);NEW=P/'LOCAL_STAGED_F6b';OLD=P/'LOCAL_CONTROL_F4';IMAGE=P/'evidence_preformal006/current/transaction006/BASELINE.zim'
def wire(s):return b''.join(bytes([len(x)])+x.encode() for x in s.split('.'))+b'\0'
raw={};rels={}
for page in json.loads((P/'local_F5_evidence_run/oracle.stdout').read_text())['pages']:
    for r in page['records']:
        raw.setdefault(r['key'],Counter());rels[r['key']]=bytes.fromhex(r['relative'])
        if r['type']==2:raw[r['key']][(r['class'],r['ttl'],r['rdata'])]+=r['multiplicity']
blank=[k for k in sorted(raw) if not raw[k] and 0<len(rels[k])<60];assert len(blank)>=5;receipts=[]
def run(label,args):
    with (S/(label+'.stdout')).open('wb') as out,(S/(label+'.stderr')).open('wb') as err:p=subprocess.run(list(map(str,args)),stdout=out,stderr=err)
    (S/(label+'.command.json')).write_text(json.dumps({'argv':list(map(str,args)),'exit_status':p.returncode},indent=2)+'\n');assert p.returncode==0,(label,(S/(label+'.stderr')).read_text())
def case(name,lines,ov,want,compiled,reused):
    t=S/(name+'.tsv');t.write_text('\n'.join(lines)+'\n');o=S/(name+'_overlay.tsv');o.write_text('\n'.join(ov)+'\n');programs=[]
    for label,binary,variant in [('full',NEW,'full'),('no_direct_predicate',NEW,'no_direct_predicate'),('no_quotient',NEW,'no_quotient'),('expand_all',NEW,'expand_all'),('no_context_family',NEW,'no_context_family'),('no_sparse_directory',NEW,'no_sparse_directory'),('no_dependency_memo',NEW,'no_dependency_memo'),('control_F4',OLD,'full')]:
        tag=name+'_'+label;p=S/(tag+'.zrule');run(tag+'_load',[binary,'rule-load','--image',IMAGE,'--trace',t,'--overlay',o,'--variant',variant,'--out',p]);run(tag+'_read',[binary,'rule-read','--program',p]);data=json.loads((S/(tag+'_read.stdout')).read_text());got={v['key']:Counter({(m['class'],m['ttl'],m['target']):m['count'] for m in v['members']}) for v in data['views']};assert got==want
        result=json.loads((S/(tag+'_load.stdout')).read_text())
        if label=='full':assert result['work']['compiled_classes']==compiled and result['work']['reused_classes']==reused
        programs.append({'label':label,'load':result,'readback_equal':True})
    receipts.append({'case':name,'results':programs})
ttl=3999999994;tail=wire('d-mode-fixture.invalid');src0,src1=blank[:2];dst=blank[2:5];allkeys=[src0,src1]+dst;ov=['\t'.join([k,'1',str(ttl),(b'R\0'+tail).hex(),'2']) for k in allkeys];lines=[];want={}
for i,k in enumerate(dst):
    src=src0 if i<2 else src1;lines.append('\t'.join(['M',k,src]));want[k]=Counter({(1,ttl,(rels[k]+tail).hex()):2});want[k][(1,ttl,(rels[src]+tail).hex())]+=2
case('D_mode_reuse_and_source_context_separation',lines,ov,want,2,1)
for i in range(100):
    if len(blank)>=100:break
    label='new_owner_key_'+str(i);run(label,[OLD,'rule-view','--image',IMAGE,'--name','f5-fixture'+str(i)+'.tickets.']);v=json.loads((S/(label+'.stdout')).read_text())['views'][0];assert not v['members'] and v['key'] not in blank;blank.append(v['key']);rels[v['key']]=bytes.fromhex(v['relative'])
blank.sort()
keys=blank[:100];ttl=3999999993;anchor=wire('anchor.fixture.invalid').hex();early=wire('early.fixture.invalid').hex();ov=['\t'.join([k,'1',str(ttl),'4c'+anchor,'1']) for k in keys];lines=[];want={}
for i,k in enumerate(keys):
    target=early if i in [0,len(keys)-1] else wire('distinct'+str(i)+'.fixture.invalid').hex();lines.append('\t'.join(['I',k,'1',str(ttl),target,'1']));want[k]=Counter({(1,ttl,anchor):1,(1,ttl,target):1})
case('many_output_classes_then_reuse_earliest_ID',lines,ov,want,99,1)
result={'status':'PASS_LOCAL_F5_DIRECTED_CACHE_GAPS','cases':receipts,'not_server_timing':True,'review_budget_ended':'executor-only targeted native supplement after round3'};(S/'RESULT.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps({'status':result['status'],'cases':2,'path':str(S)}))
