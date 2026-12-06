"""Full native COM DNSrocks runs, matched inputs, three reps, exact point readback.
Only NEW task-owned live DB copies are retired, after exact archival restore.
"""
from pathlib import Path
import ctypes,ctypes.util,fcntl,hashlib,json,os,random,shutil,statistics,subprocess,time,traceback
HERE=Path(__file__).resolve().parent
Q=HERE.parent
ROOT=HERE/'native_dnsrocks_007'
BASE=ROOT/'base/db'
CHUNKS=ROOT/'new_blobs'
ARCHIVE=Q/'raw_campaign_006/cases/com.dnsrocks.r1.attempt1/native_ARCHIVE.json'
ORIGINAL_VALIDATION=ARCHIVE.parent/'validation/RESULTS.json'
OLD_DB=ARCHIVE.parent/'payload/db'
ENV={**os.environ,'LD_LIBRARY_PATH':'/mnt/zimdb-oldroot/usr/lib/x86_64-linux-gnu','LC_ALL':'C','GOMAXPROCS':'8','GOMEMLIMIT':'80GiB'}
def read(p):return json.loads(p.read_text())
def put(p,x):
    t=p.with_suffix(p.suffix+'.tmp');t.write_text(json.dumps(x,indent=2)+'\n');t.replace(p)
def sha(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
z=ctypes.CDLL(ctypes.util.find_library('zstd'))
z.ZSTD_decompress.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_void_p,ctypes.c_size_t];z.ZSTD_decompress.restype=ctypes.c_size_t
z.ZSTD_compressBound.argtypes=[ctypes.c_size_t];z.ZSTD_compressBound.restype=ctypes.c_size_t
z.ZSTD_compress.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int];z.ZSTD_compress.restype=ctypes.c_size_t
z.ZSTD_isError.argtypes=[ctypes.c_size_t];z.ZSTD_isError.restype=ctypes.c_uint
def decode(entry):
    raw=Path(entry['blob']).read_bytes();buf=ctypes.create_string_buffer(entry['raw_bytes']);n=z.ZSTD_decompress(buf,len(buf),raw,len(raw));assert not z.ZSTD_isError(n) and n==entry['raw_bytes'];b=buf.raw[:n];assert hashlib.sha256(b).hexdigest()==entry['raw_sha256'];return b
def blob(b):
    digest=hashlib.sha256(b).hexdigest();p=CHUNKS/(digest+'.zst')
    if not p.exists():
        size=z.ZSTD_compressBound(len(b));buf=ctypes.create_string_buffer(size);n=z.ZSTD_compress(buf,size,b,len(b),3);assert not z.ZSTD_isError(n)
        with p.open('xb') as f:f.write(buf.raw[:n]);f.flush();os.fsync(f.fileno())
    entry=dict(blob=str(p),raw_bytes=len(b),raw_sha256=digest,stored_bytes=p.stat().st_size);assert decode(entry)==b;return entry
def restore_base():
    original=read(ARCHIVE);proof=read(ORIGINAL_VALIDATION)
    assert original['status']=='PASS_FULL_FILESYSTEM_RESTORE_AND_ALL_FILE_HASHES'
    assert proof['status']=='PASS' and proof['source_records']==proof['stored_records']==441290102
    ready=ROOT/'base/READY.json'
    if ready.exists():
        state=read(ready)
        for row in state['files']:assert sha(BASE/row['name'])==row['sha256']
        return state
    BASE.mkdir(parents=True,exist_ok=False)
    need=sum(f['bytes'] for f in original['files']);assert shutil.disk_usage(HERE).free>need+(3<<30)
    rows=[]
    for e in original['files']:
        rel=Path(e['path']).relative_to(OLD_DB);assert len(rel.parts)==1
        dest=BASE/rel
        with dest.open('xb') as f:
            for block in e['chunks']:f.write(decode(block))
            f.flush();os.fsync(f.fileno())
        assert dest.stat().st_size==e['bytes'] and sha(dest)==e['sha256']
        rows.append(dict(name=dest.name,bytes=e['bytes'],sha256=e['sha256']))
    state=dict(status='PASS_EXACT_NATIVE15_FILE_RESTORE',source_archive=str(ARCHIVE),source_archive_sha256=sha(ARCHIVE),reused_full_COM_validation=str(ORIGINAL_VALIDATION),reused_validation_sha256=sha(ORIGINAL_VALIDATION),source_records=441290102,files=rows,bytes=need,not_a_new_load_measurement=True)
    put(ready,state);return state
def clone_base(folder):
    folder.mkdir(exist_ok=False)
    for p in BASE.iterdir():
        if p.suffix in ('.sst','.ldb'):os.link(p,folder/p.name)
        else:shutil.copy2(p,folder/p.name)
def retire_db(folder,base_state):
    database=folder/'db';restored=folder/'archive_restore_check';restored.mkdir(exist_ok=False);rows=[]
    for p in sorted(database.iterdir()):
        assert p.is_file() and not p.is_symlink()
        row=dict(name=p.name,bytes=p.stat().st_size,sha256=sha(p));base=BASE/p.name
        if p.suffix in ('.sst','.ldb') and base.exists() and os.path.samefile(p,base):
            assert row['sha256']==next(x['sha256'] for x in base_state['files'] if x['name']==p.name)
            row.update(kind='IMMUTABLE_BASE_SST',base_file=str(base));os.link(base,restored/p.name)
        else:
            chunks=[]
            with p.open('rb') as f:
                while b:=f.read(4<<20):chunks.append(blob(b))
            row.update(kind='NEW_FILE_CHUNKS',chunks=chunks)
            with (restored/p.name).open('xb') as f:
                for chunk in chunks:f.write(decode(chunk))
                f.flush();os.fsync(f.fileno())
        assert (restored/p.name).stat().st_size==row['bytes'] and sha(restored/p.name)==row['sha256'];rows.append(row)
    receipt=dict(status='PASS_FULL_FILE_RECONSTRUCTION_AND_HASHES',files=rows,native_logical_bytes=sum(x['bytes'] for x in rows),shared_SST_bytes=sum(x['bytes'] for x in rows if x['kind']=='IMMUTABLE_BASE_SST'),native_sizes_not_compressed_archive_sizes=True,cleanup_scope='only this new task-owned case/db and archive_restore_check; baseline and old source archives retained')
    put(folder/'NATIVE_ARCHIVE.json',receipt)
    assert database.resolve()==(folder.resolve()/'db') and restored.resolve()==(folder.resolve()/'archive_restore_check') and HERE.resolve() in database.resolve().parents
    shutil.rmtree(database);shutil.rmtree(restored)
    return receipt
def measure(folder,trace):
    argv=['taskset','-c','0-7',HERE/'rocks007','update007','--db',folder/'db','--delta',trace]
    start=time.monotonic()
    with (folder/'update.stdout').open('wb') as a,(folder/'update.stderr').open('wb') as b:
        p=subprocess.Popen(list(map(str,argv)),stdout=a,stderr=b,env=ENV);pid,status,u=os.wait4(p.pid,0);p.returncode=os.waitstatus_to_exitcode(status)
    result=dict(argv=list(map(str,argv)),exit_status=p.returncode,wall_seconds=time.monotonic()-start,peak_rss_bytes=u.ru_maxrss*1024,user_seconds=u.ru_utime,system_seconds=u.ru_stime,stdout=(folder/'update.stdout').read_text(),stderr=(folder/'update.stderr').read_text())
    put(folder/'MEASUREMENT.json',result);return result
def exact(folder,trace):
    producer=['taskset','-c','0-7',HERE/'rocks007','touched007','--db',folder/'db','--delta',trace]
    consumer=['taskset','-c','0-7',HERE/'com_verify_007','verify',HERE/'traces_A/base_oracle.bin',trace]
    started=time.monotonic()
    with (folder/'readback.stderr').open('wb') as a,(folder/'verify.stdout').open('wb') as b,(folder/'verify.stderr').open('wb') as c:
        p1=subprocess.Popen(list(map(str,producer)),stdout=subprocess.PIPE,stderr=a,env=ENV);p2=subprocess.Popen(list(map(str,consumer)),stdin=p1.stdout,stdout=b,stderr=c,env=ENV);p1.stdout.close();r2=p2.wait(timeout=7200);r1=p1.wait(timeout=60)
    receipt=dict(producer=list(map(str,producer)),consumer=list(map(str,consumer)),producer_exit_status=r1,consumer_exit_status=r2,producer_stderr=(folder/'readback.stderr').read_text(),consumer_stdout=(folder/'verify.stdout').read_text(),consumer_stderr=(folder/'verify.stderr').read_text(),wall_seconds=time.monotonic()-started)
    put(folder/'VALIDATION_COMMAND.json',receipt);assert r1==r2==0,receipt
    proof=json.loads(receipt['consumer_stdout']);assert proof['status']=='PASS_EXACT_TOUCHED_OWNER_MULTISET';return proof,receipt['wall_seconds']
def main():
    put(HERE/'ROCKS_CAMPAIGN_QUEUE.json',dict(status='WAITING_FOR_NATIVE_ADMISSION_AND_EXPERIMENT_LOCK',pid=os.getpid()))
    # Admit the actual interface before any full-COM updates.
    while not (HERE/'NATIVE_PREFLIGHT_EXIT.json').exists():time.sleep(2)
    admission=read(HERE/'NATIVE_PREFLIGHT_STATUS.json');rows=admission['rows'];assert len([r for r in rows if r['engine']=='dnsrocks' and r['status'].startswith('PASS')])==3,'DNSrocks fixture admission incomplete'
    with (Q/'EXPERIMENT.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        ROOT.mkdir(exist_ok=True);CHUNKS.mkdir(exist_ok=True)
        manifest=read(HERE/'traces_A/VERIFIED_MANIFEST.json');binary_sha=sha(HERE/'rocks007')
        freeze=dict(binary_sha256=binary_sha,manifest_sha256=sha(HERE/'traces_A/VERIFIED_MANIFEST.json'),source_sha256=manifest['source_sha256'],driver_sha256=sha(Path(__file__)),constructor_sha256=sha(HERE/'rocks_durable007.go'),cores='0-7',repetitions=3,scope='full native COM DB; cold update command incl parsing, native sync-WAL commits, native close/compaction, all-file sync and exit; restore and validation excluded; inner update window also retained')
        if (ROOT/'FREEZE.json').exists():assert read(ROOT/'FREEZE.json')==freeze
        else:put(ROOT/'FREEZE.json',freeze)
        state=restore_base();put(HERE/'ROCKS_CAMPAIGN_QUEUE.json',dict(status='RUNNING',pid=os.getpid()))
        todo=[(cell,rep) for cell in manifest['generator']['cells'] for rep in [1,2,3]];random.Random(20261204003).shuffle(todo);order=[dict(operation=x['operation'],count=x['count'],repetition=r) for x,r in todo]
        if (ROOT/'ORDER.json').exists():assert read(ROOT/'ORDER.json')==order
        else:put(ROOT/'ORDER.json',order)
        results=[]
        for cell,rep in todo:
            op=cell['operation'];count=cell['count'];folder=ROOT/f'{op}.{count}.r{rep}';folder.mkdir(exist_ok=True);trace=HERE/'traces_A'/cell['trace'];assert sha(trace)==cell['trace_sha256']
            put(ROOT/'STATUS.json',dict(status='RUNNING',completed=len(results),total=36,current=dict(operation=op,count=count,repetition=rep)))
            if (folder/'RESULT.json').exists():row=read(folder/'RESULT.json');assert row['binary_sha256']==binary_sha
            else:
                put(folder/'INPUT.json',dict(cell=cell,repetition=rep,**freeze))
                assert not (folder/'db').exists(),'retain any unmeasured partial case; no automatic destructive retry'
                assert shutil.disk_usage(HERE).free>(2<<30)
                clone_base(folder/'db');measurement=measure(folder,trace);assert measurement['exit_status']==0,measurement
                doc=[json.loads(line) for line in measurement['stdout'].splitlines() if line.startswith('{')];native=next(x for x in doc if x.get('type')=='SUMMARY')
                assert native['updates']==count*(2 if op=='modify' else 1) and native['logical_operations']==count and native['durable_commits']==count//100 and native['sync_on_write'] and not native['disable_wal']
                proof,check_seconds=exact(folder,trace);assert proof['owners']==cell['owners']
                retained=retire_db(folder,state)
                row=dict(status='PASS',engine='dnsrocks',policy='native_durable',operation=op,count=count,repetition=rep,**freeze,trace_sha256=cell['trace_sha256'],wall_seconds=measurement['wall_seconds'],native_seconds=native['open_parse_update_commit_seconds'],close_extra_sync_seconds=native['close_extra_sync_seconds'],peak_rss_bytes=measurement['peak_rss_bytes'],recovery_exact_check_seconds=check_seconds,validation_method='ACTUAL_NATIVE_READONLY_EXACT_ALL_TOUCHED_OWNER_MULTISET',exact_validation=proof,native_file_bytes=retained['native_logical_bytes'],retention_status=retained['status'],case=str(folder));put(folder/'RESULT.json',row)
            results.append(row);put(ROOT/'RESULT_ROWS.json',results);print(json.dumps({k:row[k] for k in ['operation','count','repetition','wall_seconds','native_seconds','status']}),flush=True)
        for entry in state['files']:assert sha(BASE/entry['name'])==entry['sha256']
        assert sha(HERE/'rocks007')==binary_sha
        put(ROOT/'STATUS.json',dict(status='COMPLETE_36_VALID_NATIVE_COM_DNSROCKS',completed=36,total=36,base_native_files_unchanged=True))
if __name__=='__main__':
    try:main()
    except Exception:put(HERE/'ROCKS_CAMPAIGN_ERROR.json',dict(status='ERROR_RETAIN_ALL_OUTPUTS',traceback=traceback.format_exc(),unix=time.time()));raise
