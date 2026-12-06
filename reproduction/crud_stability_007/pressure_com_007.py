"""Constructed hot/threshold stress ON the immutable full COM image.
Not uniformly random natural COM updates, not a replacement for formal_C.
Warmup changes are included in every timed command. Native C source is unchanged.
"""
from pathlib import Path
import collections,fcntl,hashlib,json,os,random,statistics,struct,subprocess,time,traceback
HERE=Path(__file__).resolve().parent
ROOT=HERE/'pressure_com_C'
IMAGE=HERE.parent/'delivery_raw006_com1/com.zim'
BINARY=HERE/'NATIVE_007_C'
ARMS=['set_budgeted','set_no_deferral','set_eager','set_no_hysteresis']
ENV={**os.environ,'LD_LIBRARY_PATH':'/mnt/zimdb-oldroot/usr/lib/x86_64-linux-gnu'}

def read(p):return json.loads(p.read_text())
def put(p,x):
    t=p.with_suffix(p.suffix+'.tmp');t.write_text(json.dumps(x,indent=2)+'\n');t.replace(p)
def sha(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def end(w):
    p=0
    while w[p]:p+=1+w[p]
    return p+1
def key(w):
    p=0;labels=[]
    while w[p]:n=w[p];p+=1;labels.append(w[p:p+n]);p+=n
    assert labels[-1]==b'com'
    return b''.join(b''.join(bytes([c+1]) if c<254 else bytes([255,c-253]) for c in a)+b'\0' for a in reversed(labels[:-1]))
def shard(k):
    h=14695981039346656037
    for b in k:h=((h^b)*1099511628211)&((1<<64)-1)
    return h%64
def typ(w):return struct.unpack('!H',w[end(w):end(w)+2])[0]
def nw(s):return b''.join(bytes([len(a)])+a.encode() for a in s.rstrip('.').split('.'))+b'\0'
def rr(prototype,t,data):
    p=end(prototype);return prototype[:p]+struct.pack('!H',t)+prototype[p+2:p+8]+struct.pack('!H',len(data))+data
def frames(path,magic):
    with path.open('rb') as f:
        assert f.read(8)==magic
        while b:=f.read(4):
            assert len(b)==4;n=struct.unpack('<I',b)[0];w=f.read(n);assert len(w)==n;yield w

def generate():
    root=ROOT/'inputs'
    if (root/'READY.json').exists():
        d=read(root/'READY.json')
        for r in d['files']:assert sha(root/r['name'])==r['sha256']
        return d
    root.mkdir(parents=True,exist_ok=False);picked=collections.defaultdict(dict)
    with (HERE/'traces_A/sample.bin').open('rb') as f:
        assert f.read(8)==b'CZS00701'
        while len(picked)<64 or any(len(v)<2 for v in picked.values()):
            assert len(f.read(8))==8
            n=struct.unpack('<I',f.read(4))[0];w=f.read(n);n=struct.unpack('<I',f.read(4))[0];assert len(f.read(n))==n
            if typ(w)!=2:continue
            k=key(w);s=shard(k)
            if len(picked[s])<2:picked[s].setdefault(k,w)
    prototypes={k:w for s in range(64) for k,w in picked[s].items()}
    originals=collections.defaultdict(list)
    for w in frames(HERE/'traces_A/base_oracle.bin',b'CZO00701'):
        k=key(w)
        if k in prototypes:originals[k].append(w)
    assert len(originals)==128 and all(w in originals[k] for k,w in prototypes.items())
    oracle=root/'oracle.bin'
    with oracle.open('xb') as f:
        f.write(b'CZO00701')
        for k in sorted(originals):
            for w in originals[k]:f.write(struct.pack('<I',len(w))+w)
    cells=[]
    for mode in ['large_rrset','threshold_return']:
        owners=[next(iter(picked[s])) for s in range(64)] if mode=='large_rrset' else [k for s in range(64) for k in picked[s]]
        current={k:collections.Counter(originals[k]) for k in owners};lines=[];logical=0;assignments=0;commits=0
        def op(parts):
            nonlocal logical,assignments,commits
            for add,w in parts:
                c=current[key(w)]
                if add:assert c[w]==0;c[w]=1
                else:assert c[w]==1;del c[w]
                lines.append(('+' if add else '-')+'\t'+w.hex());assignments+=1
            logical+=1
            if logical%100==0:lines.append('C\t'+str(logical));commits+=1
        def modify(k,a,b):op([(False,rr(prototypes[k],2,nw(a))),(True,rr(prototypes[k],2,nw(b)))])
        long0='.'.join(['a'*60,'b'*60,'c'*60,'d'*50,'test'])+'.'
        long1='.'.join(['e'*60,'b'*60,'c'*60,'d'*50,'test'])+'.'
        for i,k in enumerate(owners):
            for w in originals[k]:
                if typ(w)==2:op([(False,w)])
            targets=[f'p{j}.zim-pressure.invalid.' for j in range(512)] if mode=='large_rrset' else [[long0,long1][i%2]]
            for t in targets:op([(True,rr(prototypes[k],2,nw(t)))])
            if mode=='threshold_return':
                warm=[rr(prototypes[k],16,bytes([len('warm'+str(j))])+('warm'+str(j)).encode()) for j in range(64)]
                for w in warm:op([(True,w)])
                for w in warm:op([(False,w)])
        warmup=logical;rng=random.Random(20261204008 if mode=='large_rrset' else 20261204009)
        if mode=='large_rrset':
            state={k:False for k in owners}
            for _ in range(100000):
                k=rng.choice(owners);a='p0.zim-pressure.invalid.';b='alternate.zim-pressure.invalid.'
                modify(k,b if state[k] else a,a if state[k] else b);state[k]=not state[k]
        else:
            for _ in range(5000):
                i=rng.randrange(len(owners));k=owners[i];a=[long0,long1][i%2];b=[long1,long0][i%2]
                modify(k,a,b);modify(k,b,a)
        if logical%100:lines.append('C\t'+str(logical));commits+=1
        trace=root/(mode+'.tsv');trace.write_text('\n'.join(lines)+'\n')
        cells.append(dict(mode=mode,trace=str(trace),trace_sha256=sha(trace),owners=len(owners),warmup_logical_operations=warmup,stress_logical_modifications=logical-warmup,total_logical_operations=logical,assignments=assignments,commits=commits,owner_shards=sorted({shard(k) for k in owners}),mutated_types=[2] if mode=='large_rrset' else [2,16]))
    files=[dict(name=p.name,bytes=p.stat().st_size,sha256=sha(p)) for p in sorted(root.iterdir()) if p.is_file()]
    d=dict(status='FROZEN_CONSTRUCTED_HOT_INPUT_NOT_RANDOM_COM',selection='first two distinct actual NS owners per shard from already frozen uniform COM sample; one per shard in large-RRset case',source_oracle_sha256=sha(HERE/'traces_A/base_oracle.bin'),oracle_sha256=sha(oracle),oracle=str(oracle),source_records=sum(map(len,originals.values())),files=files,cells=cells,scope='full immutable COM base, constructed update distribution; source at chosen owners independently collected from original text. Warmup counted. Not a representative natural COM trace.')
    put(root/'READY.json',d);return d

def measure(folder,trace,arm):
    argv=list(map(str,['taskset','-c','0-7',BINARY,'stable-crud','--image',IMAGE,'--trace',trace,'--out',folder/'overlay','--policy',arm,'--explicit-boundaries','1']))
    start=time.monotonic()
    with (folder/'update.stdout').open('wb') as a,(folder/'update.stderr').open('wb') as b:
        p=subprocess.Popen(argv,stdout=a,stderr=b,env=ENV);pid,status,u=os.wait4(p.pid,0);p.returncode=os.waitstatus_to_exitcode(status)
    result=dict(argv=argv,exit_status=p.returncode,wall_seconds=time.monotonic()-start,peak_rss_bytes=u.ru_maxrss*1024,stdout=(folder/'update.stdout').read_text(),stderr=(folder/'update.stderr').read_text());put(folder/'MEASUREMENT.json',result);return result

def exact(folder,cell,arm,oracle):
    producer=list(map(str,['taskset','-c','0-7',BINARY,'stable-recover','--image',IMAGE,'--overlay',folder/'overlay','--policy',arm,'--state-out','/dev/stdout']))
    consumer=list(map(str,['taskset','-c','0-7',HERE/'com_verify_007','verify',oracle,cell['trace']]))
    start=time.monotonic()
    with (folder/'readback.stderr').open('wb') as a,(folder/'verify.stdout').open('wb') as b,(folder/'verify.stderr').open('wb') as c:
        p1=subprocess.Popen(producer,stdout=subprocess.PIPE,stderr=a,env=ENV);p2=subprocess.Popen(consumer,stdin=p1.stdout,stdout=b,stderr=c,env=ENV);p1.stdout.close();r2=p2.wait(timeout=7200);r1=p1.wait(timeout=60)
    out=dict(producer=producer,consumer=consumer,producer_exit_status=r1,consumer_exit_status=r2,stdout=(folder/'verify.stdout').read_text(),stderr=(folder/'verify.stderr').read_text(),producer_stderr=(folder/'readback.stderr').read_text(),seconds=time.monotonic()-start);put(folder/'VALIDATION_COMMAND.json',out)
    assert r1==r2==0,out;proof=json.loads(out['stdout']);assert proof['owners']==cell['owners'] and proof['committed_batches']==cell['commits'];return proof,out['seconds']

def main():
    put(HERE/'PRESSURE_QUEUE.json',dict(status='WAITING_FOR_ROCKS_CAMPAIGN_EXIT_AND_EXPERIMENT_LOCK',pid=os.getpid()))
    while not (HERE/'ROCKS_CAMPAIGN_EXIT.json').exists():time.sleep(2)
    with (HERE.parent/'EXPERIMENT.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX);ROOT.mkdir(exist_ok=True)
        freeze=dict(binary_sha256=sha(BINARY),image_sha256=sha(IMAGE),driver_sha256=sha(Path(__file__)),source_sha256=read(HERE/'traces_A/VERIFIED_MANIFEST.json')['source_sha256'],cores='0-7',repetitions=3,scope='constructed hot stress on full COM; all warmup included; separate from unchanged uniform-random formal_C')
        if (ROOT/'FREEZE.json').exists():assert read(ROOT/'FREEZE.json')==freeze
        else:put(ROOT/'FREEZE.json',freeze)
        info=generate();todo=[(c,a,r) for c in info['cells'] for a in ARMS for r in [1,2,3]];random.Random(20261204010).shuffle(todo);rows=[]
        put(ROOT/'ORDER.json',[dict(mode=c['mode'],policy=a,repetition=r) for c,a,r in todo])
        for cell,arm,rep in todo:
            folder=ROOT/(cell['mode']+'.'+arm+'.r'+str(rep));folder.mkdir(exist_ok=True)
            put(ROOT/'STATUS.json',dict(status='RUNNING',completed=len(rows),total=24,current=dict(mode=cell['mode'],policy=arm,repetition=rep)))
            if (folder/'RESULT.json').exists():row=read(folder/'RESULT.json');assert row['binary_sha256']==freeze['binary_sha256']
            else:
                put(folder/'INPUT.json',dict(cell=cell,**freeze));assert sha(Path(cell['trace']))==cell['trace_sha256']
                m=read(folder/'MEASUREMENT.json') if (folder/'MEASUREMENT.json').exists() else measure(folder,cell['trace'],arm)
                assert m['exit_status']==0 and m['stderr']=='',m
                doc=json.loads(m['stdout']);stats=doc['metrics'];assert stats['updates']==cell['assignments'] and stats['durable_commits']==cell['commits']
                if arm=='set_budgeted':assert stats['materialization_work_bytes']+stats['rebase_work_bytes']+stats['layout_work_bytes']<=2*stats['materialization_first_base_bytes']+5*stats['assignment_charge_bytes']
                proof,recovery_seconds=exact(folder,cell,arm,info['oracle'])
                row=dict(status='PASS_CONSTRUCTED_STRESS_NOT_RANDOM_COM',mode=cell['mode'],policy=arm,repetition=rep,**freeze,cell=cell,wall_seconds=m['wall_seconds'],native_seconds=doc['seconds'],peak_rss_bytes=m['peak_rss_bytes'],metrics=stats,exact_validation=proof,recovery_exact_check_seconds=recovery_seconds,case=str(folder));put(folder/'RESULT.json',row)
            rows.append(row);put(ROOT/'RESULT_ROWS.json',rows);print(json.dumps(dict(mode=cell['mode'],policy=arm,repetition=rep,wall_seconds=row['wall_seconds'],rebase_work=row['metrics']['rebase_work_bytes'],layout_work=row['metrics']['layout_work_bytes'])),flush=True)
        assert sha(IMAGE)==freeze['image_sha256'] and sha(BINARY)==freeze['binary_sha256']
        put(ROOT/'STATUS.json',dict(status='COMPLETE_24_CONSTRUCTED_STRESS_NOT_RANDOM_COM',completed=24,total=24,original_base_unchanged=True))
if __name__=='__main__':
    try:main()
    except Exception:put(HERE/'PRESSURE_ERROR.json',dict(status='ERROR_RETAIN_OUTPUTS',traceback=traceback.format_exc()));raise
