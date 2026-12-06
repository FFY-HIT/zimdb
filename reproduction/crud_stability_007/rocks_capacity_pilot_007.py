"""Post-review baseline sensitivity. Three SINGLE runs, not new formal means."""
from pathlib import Path
import fcntl,hashlib,json,os,random,shutil,subprocess,time,traceback
import rocks_campaign_007 as c
HERE=Path(__file__).resolve().parent
ROOT=HERE/'native_dnsrocks_cap100_pilot'
MODULE=HERE/'rocks_module_cap100'
BIN=HERE/'rocks007_cap100'
def sha(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def put(p,x):p.write_text(json.dumps(x,indent=2)+'\n')
def build():
    MODULE.mkdir(exist_ok=False)
    for p in (HERE/'rocks_module').iterdir():
        if p.is_dir():shutil.copytree(p,MODULE/p.name)
        else:shutil.copy2(p,MODULE/p.name)
    add=MODULE/'dnsdata/rdb/batchcap007.go';add.write_text('''package rdb
// Capacity-only sensitivity; integration and durability paths remain unchanged.
func (rdb *RDB) CreateSizedBatch007(capacity int) *Batch {
    return &Batch{addedPairs: make(kvList, 0, capacity), deletedPairs: make(kvList, 0, capacity), sorted: true}
}
''')
    main=MODULE/'cmd/bench007/main.go';s=main.read_text();assert s.count('updater.CreateBatch()')==2
    s=s.replace('updater.CreateBatch()','updater.CreateSizedBatch007(100)').replace('"modified_constructor_only":"NewDurableUpdater007"','"durability_constructor":"NewDurableUpdater007","batch_preallocation_capacity":100,"capacity_constructor":"CreateSizedBatch007(100)"')
    main.write_text(s)
    base=json.loads((HERE/'ROCKS_BUILD_RESULT.json').read_text());argv=base['argv'][:];argv[argv.index('-o')+1]=str(BIN)
    env={**c.ENV,**base['environment'],'GOTOOLCHAIN':'local','GOMAXPROCS':'8','PKG_CONFIG':'/mnt/zimdb-oldroot/usr/bin/pkg-config'}
    p=subprocess.run(argv,cwd=MODULE,env=env,capture_output=True)
    result=dict(argv=argv,cwd=str(MODULE),exit_status=p.returncode,stdout=p.stdout.decode(),stderr=p.stderr.decode(),added_constructor=str(add),added_constructor_sha256=sha(add),compiled_main_sha256=sha(main),scope='capacity-only adapter sensitivity; upstream rdb.go byte-identical')
    result['upstream_rdb_unchanged']=sha(MODULE/'dnsdata/rdb/rdb.go')==sha(HERE/'rocks_module/dnsdata/rdb/rdb.go')
    if p.returncode==0:result['binary_sha256']=sha(BIN)
    put(ROOT/'BUILD.json',result);assert p.returncode==0 and result['upstream_rdb_unchanged'],result
    return result
def measure(folder,trace):
    argv=list(map(str,['taskset','-c','0-7',BIN,'update007','--db',folder/'db','--delta',trace]));start=time.monotonic()
    with (folder/'update.stdout').open('wb') as a,(folder/'update.stderr').open('wb') as b:
        p=subprocess.Popen(argv,stdout=a,stderr=b,env=c.ENV);pid,status,u=os.wait4(p.pid,0);p.returncode=os.waitstatus_to_exitcode(status)
    x=dict(argv=argv,exit_status=p.returncode,wall_seconds=time.monotonic()-start,peak_rss_bytes=u.ru_maxrss*1024,stdout=(folder/'update.stdout').read_text(),stderr=(folder/'update.stderr').read_text());put(folder/'MEASUREMENT.json',x);return x
def main():
    ROOT.mkdir(exist_ok=False);put(ROOT/'STATUS.json',dict(status='WAITING_FOR_EXPERIMENT_LOCK',total=3,not_three_repetition_formal=True))
    with (HERE.parent/'EXPERIMENT.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX);build_result=build()
        state=json.loads((c.BASE.parent/'READY.json').read_text());before={r['name']:sha(c.BASE/r['name']) for r in state['files']};assert before=={r['name']:r['sha256'] for r in state['files']}
        freeze=dict(binary_sha256=sha(BIN),driver_sha256=sha(Path(__file__)),preallocation_capacity=100,batch_logical_operations=100,sync_wal=True,source_sha256='c2332fe05a7c6904f72c67c283521535fdadd2e7234d174d0de6c55e3b39a564',scope='single-run 1m capacity sensitivity, not a replacement for 3-rep formal native results')
        put(ROOT/'FREEZE.json',freeze);manifest=json.loads((HERE/'traces_A/VERIFIED_MANIFEST.json').read_text());todo=[x for x in manifest['generator']['cells'] if x['count']==1000000];random.Random(20261204011).shuffle(todo);rows=[]
        c.CHUNKS=ROOT/'new_blobs';c.CHUNKS.mkdir()
        for cell in todo:
            folder=ROOT/(cell['operation']+'.1000000.r1');folder.mkdir();trace=HERE/'traces_A'/cell['trace'];assert sha(trace)==cell['trace_sha256'];put(ROOT/'STATUS.json',dict(status='RUNNING',completed=len(rows),total=3,operation=cell['operation']))
            put(folder/'INPUT.json',dict(cell=cell,**freeze));c.clone_base(folder/'db');m=measure(folder,trace);assert m['exit_status']==0,m
            native=next(json.loads(x) for x in m['stdout'].splitlines() if x.startswith('{') and json.loads(x).get('type')=='SUMMARY')
            assert native['sync_on_write'] and not native['disable_wal'] and native['updates']==1000000*(2 if cell['operation']=='modify' else 1) and native['durable_commits']==10000
            proof,seconds=c.exact(folder,trace);assert proof['owners']==cell['owners'];retained=c.retire_db(folder,state)
            row=dict(status='PASS_SINGLE_PILOT_NOT_FORMAL',engine='dnsrocks',policy='cap100_pilot',operation=cell['operation'],count=1000000,repetition=1,**freeze,wall_seconds=m['wall_seconds'],native_seconds=native['open_parse_update_commit_seconds'],close_extra_sync_seconds=native['close_extra_sync_seconds'],peak_rss_bytes=m['peak_rss_bytes'],recovery_exact_check_seconds=seconds,exact_validation=proof,native_file_bytes=retained['native_logical_bytes'],trace_sha256=cell['trace_sha256'],case=str(folder));put(folder/'RESULT.json',row);rows.append(row);put(ROOT/'RESULT_ROWS.json',rows);print(json.dumps(row),flush=True)
        assert before=={r['name']:sha(c.BASE/r['name']) for r in state['files']} and sha(BIN)==freeze['binary_sha256'];put(ROOT/'STATUS.json',dict(status='COMPLETE_3_SINGLE_RUN_CAPACITY_PILOTS',completed=3,total=3,not_formal_3rep_means=True,base_unchanged=True))
if __name__=='__main__':
    try:main()
    except Exception:
        ROOT.mkdir(exist_ok=True);put(ROOT/'ERROR.json',dict(traceback=traceback.format_exc(),status='ERROR_RETAIN_ALL_OUTPUTS'));raise
