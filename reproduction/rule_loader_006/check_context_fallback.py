from pathlib import Path
from collections import Counter
import json,sys,subprocess,os
W=Path('/var/tmp/zimdb-deep-core-20261202/rule_loader_006');S=Path('/mnt/zimdb-newhost/rule-loader-006/tests')/(sys.argv[2]+'_context_fallback');S.mkdir(parents=True,exist_ok=False);BIN=Path(sys.argv[1]);env={**os.environ,'LD_LIBRARY_PATH':'/mnt/zimdb-oldroot/usr/lib/x86_64-linux-gnu'}
def wire(s):return b''.join(bytes([len(x)])+x.encode() for x in s.split('.'))+b'\0'
views=json.loads((W/'F1_full64.stdout').read_text())['views'];groups={}
for v in views:
    if not v['relative'] or len(bytes.fromhex(v['relative']))>60 or any(m['template'][:2]!='4c' for m in v['members']):continue
    sig=tuple((m['class'],m['ttl'],m['template'],m['count']) for m in v['members']);groups.setdefault(sig,[]).append(v)
pair=next(v[:2] for v in groups.values() if len(v)>2);a,b=pair;source=next(v for v in views if v['key'] not in [a['key'],b['key']] and all(m['template'][:2]=='4c' for m in v['members']))
tail=wire('context-fixture.invalid');literal=bytes.fromhex(a['relative'])+tail;huge=wire('huge.insertion-fixture.invalid');ttl=3999999997;overlay=[];trace=[];want={}
for v in pair:
    key=v['key'];c=bytes.fromhex(v['relative']);want[key]=Counter()
    for m in v['members']:want[key][(m['class'],m['ttl'],m['template'][2:])]+=m['count']
    overlay.extend(['\t'.join([key,'1',str(ttl),(b'R\0'+tail).hex(),'1']),'\t'.join([key,'1',str(ttl),(b'L'+literal).hex(),'1'])]);want[key][(1,ttl,(c+tail).hex())]+=1;want[key][(1,ttl,literal.hex())]+=1
    trace.extend(['\t'.join(['I',key,'1',str(ttl),huge.hex(),str(2**64-2)]),'\t'.join(['M',key,source['key']])]);want[key][(1,ttl,huge.hex())]+=2**64-2
    for m in source['members']:want[key][(m['class'],m['ttl'],m['template'][2:])]+=m['count']
op=S/'overlay.tsv';op.write_text('\n'.join(overlay)+'\n');tr=S/'trace.tsv';tr.write_text('\n'.join(trace)+'\n');image='/mnt/zimdb-newhost/czds_four_engine_20261202/cases/com.zimdb.native.r1.attempt1/payload/image.zim';program=S/'result.zrule'
def run(label,args):
    with (S/(label+'.stdout')).open('wb') as out,(S/(label+'.stderr')).open('wb') as err:p=subprocess.run(list(map(str,args)),env=env,stdout=out,stderr=err)
    (S/(label+'.command.json')).write_text(json.dumps({'argv':list(map(str,args)),'exit_status':p.returncode},indent=2)+'\n');assert p.returncode==0,(label,(S/(label+'.stderr')).read_text())
run('load',[BIN,'rule-load','--image',image,'--trace',tr,'--overlay',op,'--out',program]);run('read',[BIN,'rule-read','--program',program]);out=json.loads((S/'read.stdout').read_text());got={v['key']:Counter({(m['class'],m['ttl'],m['target']):m['count'] for m in v['members']}) for v in out['views']};okay=got==want
result={'status':'PASS_CONTEXT_GUARD_INCLUDES_POSITIVE_INSERTS' if okay else 'DETECTED_CONTEXT_CLASS_UNSOUNDNESS','equal_initial_rule_shapes':True,'owners':2,'same_R_and_L_overlay_bytes':True,'semantics_equal':okay,'load':json.loads((S/'load.stdout').read_text())};(S/'RESULT.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result));assert okay,'context-sensitive fallback incorrectly shared between owners'
