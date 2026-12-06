from pathlib import Path,PurePosixPath
from collections import Counter
import hashlib,json,os,tarfile

P=Path(__file__).resolve().parent;R=P.parent
def read(p):return json.loads(Path(p).read_text(encoding='utf-8-sig'))
def sha(p):
    with Path(p).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
a=read(R/'remote_action_369.json');assert a['exit_status']==0
x=json.loads(a['stdout']);receipt=x['INTEGRATION_F6b_DELIVERED_COM1_RESULT.json']
put=read(R/'remote_action_367.json');assert sha(P/'check_F6b_on_delivered_COM.py')==put['sha256_local']
archive=P/'INTEGRATION_F6b_DELIVERED_COM1.tar.xz';assert archive.stat().st_size==receipt['bytes'] and sha(archive)==receipt['sha256']
normal=P/'evidence_integration_F6b_delivered_com1'
root=Path('\\\\?\\'+str(normal)) if os.name=='nt' else normal;root.mkdir(exist_ok=False)
with tarfile.open(archive,'r:xz') as tar:
    manifest=json.load(tar.extractfile('EXPORT_MANIFEST.json'));expected={v['relative']:v for v in manifest['files']};seen=set()
    for member in tar:
        rel=PurePosixPath(member.name);assert member.isfile() and not rel.is_absolute() and '..' not in rel.parts and member.name not in seen;seen.add(member.name)
        dst=root.joinpath(*rel.parts);dst.parent.mkdir(parents=True,exist_ok=True)
        with tar.extractfile(member) as inp,dst.open('xb') as out:
            while b:=inp.read(1<<20):out.write(b)
assert seen==set(expected)|{'EXPORT_MANIFEST.json'}
for n,e in expected.items():
    dst=root.joinpath(*PurePosixPath(n).parts);assert dst.stat().st_size==e['bytes'] and sha(dst)==e['sha256']
source=P/'evidence_F6b_complete/rule_ablation_F2a/inputs/com';pins=read(root/'INPUT_PINS.json');rows=[]
for mode in ['insert','delete','merge']:
    for remote,h in pins[mode].items():assert sha(source/PurePosixPath(remote).name)==h
    want={k:Counter({(c,t,target):n for c,t,target,n in v}) for k,v in read(source/(mode+'_expected.json')).items()};got={}
    for v in read(root/mode/'readback.stdout')['views']:
        assert v['key'] not in got;counter=Counter()
        for m in v['members']:counter[(m['class'],m['ttl'],m['target'])]+=m['count']
        got[v['key']]=counter
    assert got==want and len(got)==19688
    for label in ['compile','readback']:assert read(root/mode/(label+'.command.json'))['exit_status']==0
    row=read(root/mode/'RESULT.json');assert sha(root/mode/'result.zrule')==row['program_sha256']
    rows.append(dict(operation=mode,owners=len(got),Counter_equal=True,exit_statuses=[0,0],old_target_evaluations=row['work']['old_NS_target_evaluations'],pool_snapshot_memo_enabled=row['read_stats']['pool_snapshot_memo_enabled'],not_a_formal_timing=True))
result=dict(status='PASS_LOCAL_3_INTEGRATION_COUNTERS_ALL_PAYLOAD_HASHES',rows=rows,files_reopened=len(expected),image=receipt['result']['image'],image_sha256=receipt['result']['image_sha256'],no_native_or_rule_formal_measurements_rerun=True,scope=receipt['result']['scope'])
for name,value in [('INTEGRATION_F6b_DELIVERED_COM1_RESULT.json',receipt),('INTEGRATION_F6b_DELIVERED_COM1_LOCAL_VERIFY.json',result)]:
    with (P/name).open('x',encoding='utf-8') as f:json.dump(value,f,ensure_ascii=False,indent=2);f.write('\n')
print(json.dumps(result,ensure_ascii=False))
