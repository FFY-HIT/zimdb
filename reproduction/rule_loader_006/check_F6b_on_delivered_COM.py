"""Correctness-only composition check; NEVER a substitute native/rule benchmark."""
from pathlib import Path
from collections import Counter
import fcntl,hashlib,json,os,subprocess,tarfile,time

Q=Path('/mnt/zimdb-newhost/rule-loader-006')
S=Q/'rule_ablation_F2a/inputs/com'
OUT=Q/'integration_F6b_delivered_com1'
BIN=Q/'NATIVE_F6b'
IMAGE=Q/'delivery_raw006_com1/com.zim'

def read(p):return json.loads(Path(p).read_text())
def sha(p):
    with Path(p).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def put(p,value):
    with Path(p).open('x') as f:json.dump(value,f,indent=2,sort_keys=True);f.write('\n');f.flush();os.fsync(f.fileno())

lock=(Q/'EXPERIMENT.lock').open('a');fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
assert not list(Path('/sys/fs/cgroup').glob('zimdb006_*'))
assert read(Q/'REMAINING_RAW006_RETRY1_EXIT.json')['exit_status']==0
assert sha(BIN)=='23c38814fa562931e00ebfa251a2ffda17be655ad61ba630c74ac41b18b84c8e'
assert sha(IMAGE)=='d726055f2490c8e646a017d3fe1b6a0b36498cb392d1c1253160e80e3d8cc17e'
assert sha(S/'INPUT.json')=='02642ecb667348091fa2627444506f9f1458a6015e8e59359c422e81256ae4e0'
TRACE={'insert':'72ca71025a6a265136e5209436121fec7a8478449ab8a42c59c2d584ab6076f0','delete':'95b343ac88e1606fd79f25811330f43d0961464c3cb7bb685fd46c38028d0af6','merge':'6f1cd9bf09422f397b48f1d6316a8c700659789d61185719b14e17c3880da8ff'}
OUT.mkdir(exist_ok=False)
info=read(S/'INPUT.json');inputs={}
for mode in TRACE:
    assert sha(S/(mode+'.tsv'))==TRACE[mode]
    inputs[mode]={str(p):sha(p) for p in [S/(mode+'.tsv'),S/(mode+'_expected.json')]}
put(OUT/'INPUT_PINS.json',inputs)
rows=[]
env={**os.environ,'LD_LIBRARY_PATH':'/mnt/zimdb-oldroot/usr/lib/x86_64-linux-gnu','LC_ALL':'C'}
for mode in ['insert','delete','merge']:
    c=OUT/mode;c.mkdir();program=c/'result.zrule';commands=[]
    for label,args in [('compile',[BIN,'rule-load','--image',IMAGE,'--trace',S/(mode+'.tsv'),'--variant','full','--out',program]),('readback',[BIN,'rule-read','--program',program])]:
        argv=['taskset','-c','0-7']+list(map(str,args));out=c/(label+'.stdout');err=c/(label+'.stderr')
        with out.open('wb') as a,err.open('wb') as b:r=subprocess.run(argv,env=env,stdout=a,stderr=b,timeout=3600)
        record=dict(argv=argv,exit_status=r.returncode,stdout=str(out),stderr=str(err));put(c/(label+'.command.json'),record);commands.append(record)
        assert r.returncode==0,record
    expected={k:Counter({(cl,ttl,target):n for cl,ttl,target,n in values}) for k,values in read(S/(mode+'_expected.json')).items()}
    actual={}
    for v in read(c/'readback.stdout')['views']:
        assert v['key'] not in actual
        counter=Counter()
        for m in v['members']:counter[(m['class'],m['ttl'],m['target'])]+=m['count']
        actual[v['key']]=counter
    assert actual==expected and len(actual)==19688
    details=read(c/'compile.stdout')
    row=dict(operation=mode,status='PASS',owners=len(actual),counter_equal=True,commands=commands,work=details['work'],read_stats=details['read_stats'],program_sha256=sha(program),not_used_for_speedup_or_mean=True)
    put(c/'RESULT.json',row);rows.append(row)
assert sha(IMAGE)=='d726055f2490c8e646a017d3fe1b6a0b36498cb392d1c1253160e80e3d8cc17e'
for mode,items in inputs.items():
    for path,pin in items.items():assert sha(path)==pin
result=dict(status='PASS_F6B_I_D_M_ON_DELIVERED_3_177GB_COM',image=str(IMAGE),image_sha256=sha(IMAGE),old_rule_base_bytes=info['image_bytes'],new_rule_base_bytes=IMAGE.stat().st_size,rows=rows,
            scope='Three correctness-only checks over same19688 owner fixture, not whole-owner online CRUD or new matched timing cohort',full_raw_load_retimed=False,ended_unix=time.time())
put(OUT/'RESULT.json',result)
members=[dict(relative=str(p.relative_to(OUT)),bytes=p.stat().st_size,sha256=sha(p)) for p in sorted(OUT.rglob('*')) if p.is_file()]
put(OUT/'EXPORT_MANIFEST.json',dict(files=members))
archive=Q/'INTEGRATION_F6b_DELIVERED_COM1.tar.xz';assert not archive.exists()
with tarfile.open(archive,'w:xz',preset=1) as tar:
    for p in sorted(OUT.rglob('*')):
        if p.is_file():tar.add(p,arcname=str(p.relative_to(OUT)),recursive=False)
receipt=dict(status='PASS_CORRECTNESS_ONLY_INTEGRATION_EXPORT',archive=str(archive),bytes=archive.stat().st_size,sha256=sha(archive),result=result)
put(Q/'INTEGRATION_F6b_DELIVERED_COM1_RESULT.json',receipt);print(json.dumps(receipt),flush=True)
