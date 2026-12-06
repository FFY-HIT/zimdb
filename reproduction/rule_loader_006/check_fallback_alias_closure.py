from pathlib import Path
import json,os,subprocess,sys
W=Path('/var/tmp/zimdb-deep-core-20261202/rule_loader_006');BIN=Path(sys.argv[1]);S=Path('/mnt/zimdb-newhost/rule-loader-006/tests')/(sys.argv[2]+'_fallback_alias');S.mkdir(parents=True,exist_ok=False);env={**os.environ,'LD_LIBRARY_PATH':'/mnt/zimdb-oldroot/usr/lib/x86_64-linux-gnu'}
def wire(s):return b''.join(bytes([len(x)])+x.encode() for x in s.split('.'))+b'\0'
views=json.loads((W/'F1_full64.stdout').read_text())['views'];dest=next(v for v in views if 0<len(bytes.fromhex(v['relative']))<60);src=next(v for v in views if v['key']!=dest['key'] and all(m['template'][:2]=='4c' for m in v['members']));target=bytes.fromhex(dest['relative'])+wire('fallback-fixture.invalid');ttl=3999999996;overlay=S/'overlay.tsv';overlay.write_text('\t'.join([dest['key'],'1',str(ttl),(b'L'+target).hex(),str(2**64-1)])+'\n');image='/mnt/zimdb-newhost/czds_four_engine_20261202/cases/com.zimdb.native.r1.attempt1/payload/image.zim'
def run(label,args):
    with (S/(label+'.stdout')).open('wb') as a,(S/(label+'.stderr')).open('wb') as b:p=subprocess.run(list(map(str,args)),env=env,stdout=a,stderr=b)
    (S/(label+'.command.json')).write_text(json.dumps({'argv':list(map(str,args)),'exit_status':p.returncode},indent=2)+'\n');return p.returncode
results=[]
for variant in ['full','no_direct_predicate','no_quotient','expand_all']:
 for op in ['D','I']:
     trace=S/(variant+'_'+op+'.tsv');trace.write_text('\t'.join(['M',dest['key'],src['key']])+'\n'+'\t'.join([op,dest['key'],'1',str(ttl),target.hex(),'1'])+'\n');p=S/(variant+'_'+op+'.zrule');code=run(variant+'_'+op+'_load',[BIN,'rule-load','--image',image,'--trace',trace,'--overlay',overlay,'--variant',variant,'--out',p]);okay=(code==0 if op=='D' else code==1 and not p.exists());value=None
     if code==0:
         assert run(variant+'_'+op+'_read',[BIN,'rule-read','--program',p])==0;out=json.loads((S/(variant+'_'+op+'_read.stdout')).read_text());value=next(m['count'] for m in out['views'][0]['members'] if m['target']==target.hex() and m['ttl']==ttl);okay=okay and op=='D' and value==2**64-2
     results.append({'variant':variant,'operation_after_merge':op,'exit_status':code,'readback_count':value,'matches_concrete_semantics':okay,'stderr':(S/(variant+'_'+op+'_load.stderr')).read_text()})
okay=all(r['matches_concrete_semantics'] for r in results);result={'status':'PASS_FALLBACK_CANONICAL_ALIAS_CLOSURE' if okay else 'DETECTED_FALLBACK_ALIAS_DOMAIN_BUG','results':results};(S/'RESULT.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result));assert okay
