"""Fresh 10-zone/four-native-engine/three-trial cohort. No manufactured cells."""
from pathlib import Path
import ctypes,ctypes.util,fcntl,hashlib,json,os,shutil,signal,subprocess,sys,time,traceback
D=Path('/mnt/zimdb-newhost/czds_four_engine_20261202');Q=Path('/mnt/zimdb-newhost/rule-loader-006');V=Path('/var/tmp/zimdb-deep-core-20261202');O=Path('/mnt/zimdb-oldroot/root/zimdb-newhost-20261128')
sys.path.insert(0,str(D/'code/adapters'))
import bench_lib as lib
from bench_lib import read,put,sha,run,measure
from bench_cases import pdns_config,validate
OLDENV=lib.env;lib.env=lambda:{**OLDENV(),'GOMAXPROCS':'8'}
BIN=Q/'NATIVE_F4';OUT=Q/'raw_campaign_006';ROOT_BLOBS=V/'rule_loader_006_blobs';DATA_BLOBS=Q/'blobs';FLOOR=2*(1<<30);ROOT_BLOB_BUDGET=10_000_000_000
ZONES=['com','fage','tickets','channel','africa','casa','center','casino','store','net'];ENGINES=['zimdb','bind','pdns','dnsrocks']
CHUNK=4<<20
z=ctypes.CDLL(ctypes.util.find_library('zstd'));z.ZSTD_compressBound.argtypes=[ctypes.c_size_t];z.ZSTD_compressBound.restype=ctypes.c_size_t
z.ZSTD_compress.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int];z.ZSTD_compress.restype=ctypes.c_size_t
z.ZSTD_decompress.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_void_p,ctypes.c_size_t];z.ZSTD_decompress.restype=ctypes.c_size_t
z.ZSTD_isError.argtypes=[ctypes.c_size_t];z.ZSTD_isError.restype=ctypes.c_uint
def compressed(b):
    dst=ctypes.create_string_buffer(z.ZSTD_compressBound(len(b)));n=z.ZSTD_compress(dst,len(dst),b,len(b),3);assert not z.ZSTD_isError(n);return dst.raw[:n]
def uncompressed(b,n):
    dst=ctypes.create_string_buffer(n);size=z.ZSTD_decompress(dst,n,b,len(b));assert not z.ZSTD_isError(size) and size==n;return dst.raw[:size]
def owned(path,case):
    p=Path(path).resolve();c=Path(case).resolve();assert c.is_relative_to((OUT/'cases').resolve()) or c.is_relative_to((OUT/'admission').resolve());assert p.is_relative_to(c) and p!=c;return p
def native_paths(payload):return [payload] if payload.is_file() else sorted(p for p in payload.rglob('*') if p.is_file())
def manifest(payload):return [{'path':str(p),'bytes':p.stat().st_size,'allocated_bytes':p.stat().st_blocks*512,'sha256':sha(p)} for p in native_paths(payload)]
def archive_restore(case,payload,label='native'):
    """Keep every byte (including logs), verify blobs, then actually restore/hash all files."""
    paths=native_paths(payload);before=manifest(payload);manifest_path=case/(label+'_FILE_MANIFEST.json');archive_path=case/(label+'_ARCHIVE.json');put(manifest_path,before);entries=[]
    for p,meta in zip(paths,before):
        chunks=[];digest=hashlib.sha256()
        with p.open('rb') as f:
            while b:=f.read(CHUNK):
                digest.update(b);h=hashlib.sha256(b).hexdigest();existing=next((r/(h+'.zst') for r in [ROOT_BLOBS,DATA_BLOBS] if (r/(h+'.zst')).exists()),None)
                if existing is not None:
                    assert uncompressed(existing.read_bytes(),len(b))==b;dst=existing
                else:
                    encoded=compressed(b);assert uncompressed(encoded,len(b))==b
                    root_used=sum(p.stat().st_size for p in ROOT_BLOBS.iterdir() if p.is_file())
                    root=ROOT_BLOBS if root_used+len(encoded)<=ROOT_BLOB_BUDGET and shutil.disk_usage(ROOT_BLOBS).free>len(encoded)+FLOOR+(128<<20) else DATA_BLOBS
                    assert shutil.disk_usage(root).free>len(encoded)+FLOOR,('archive safety floor',root)
                    dst=root/(h+'.zst');fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
                    with os.fdopen(fd,'wb') as out:out.write(encoded);out.flush();os.fsync(out.fileno())
                    assert uncompressed(dst.read_bytes(),len(b))==b
                chunks.append({'blob':str(dst),'raw_bytes':len(b),'raw_sha256':h,'stored_bytes':dst.stat().st_size})
        assert digest.hexdigest()==meta['sha256'];entries.append({**meta,'chunks':chunks})
    archive={'status':'ARCHIVED_EVERY_FILE_BLOB_READBACK_PASS','chunk_bytes':CHUNK,'files':entries,'native_sizes_are_uncompressed_logical_bytes':True,'not_claimed_as_native_compression_gain':True};put(archive_path,archive)
    # Scope is checked before every unlink, never applied to old experiment paths.
    for p in paths:owned(p,case).unlink()
    for entry in entries:
        p=owned(entry['path'],case);p.parent.mkdir(parents=True,exist_ok=True);assert not p.exists();assert shutil.disk_usage(p.parent).free>entry['bytes']+FLOOR,('restore capacity',p)
        with p.open('xb') as f:
            for c in entry['chunks']:
                b=uncompressed(Path(c['blob']).read_bytes(),c['raw_bytes']);assert hashlib.sha256(b).hexdigest()==c['raw_sha256'];f.write(b)
            f.flush();os.fsync(f.fileno())
        assert p.stat().st_size==entry['bytes'] and sha(p)==entry['sha256']
    archive['status']='PASS_FULL_FILESYSTEM_RESTORE_AND_ALL_FILE_HASHES';put(archive_path,archive)
    for p in paths:owned(p,case).unlink()
    put(case/(label+'_RETENTION.json'),{'status':'EXACT_BYTES_RETAINED_IN_VERIFIED_CHUNKS','all_files_including_diagnostics':True,'restored_and_hashed_every_file':True,'removed_only_new_case_files':list(map(str,paths)),'manifest':str(manifest_path),'archive':str(archive_path)})
def group(case):
    cg=Path('/sys/fs/cgroup')/('zimdb006_'+case.name);cg.mkdir(exist_ok=False);(cg/'memory.max').write_text(str(112*(1<<30)));(cg/'memory.swap.max').write_text('0');(cg/'memory.oom.group').write_text('1');return cg
def cleanup_group(cg,case,receipt=None):
    assert cg.parent==Path('/sys/fs/cgroup') and cg.name=='zimdb006_'+case.name
    before=(cg/'cgroup.procs').read_text().split();events=[]
    for pid in before:
        try:os.kill(int(pid),signal.SIGTERM);events.append({'pid':int(pid),'signal':'SIGTERM'})
        except ProcessLookupError:pass
    deadline=time.monotonic()+10
    while (cg/'cgroup.procs').read_text().split() and time.monotonic()<deadline:time.sleep(.05)
    if (cg/'cgroup.procs').read_text().split():
        (cg/'cgroup.kill').write_text('1');events.append({'signal':'CASE_CGROUP_KILL'});deadline=time.monotonic()+10
        while (cg/'cgroup.procs').read_text().split() and time.monotonic()<deadline:time.sleep(.05)
    after=(cg/'cgroup.procs').read_text().split();put(receipt or case/'CHILD_CLEANUP.json',{'owned_cgroup':str(cg),'before_pids':before,'signals':events,'after_pids':after,'empty':not after})
    if not after:cg.rmdir()
    return not after
def preflight_previous_groups():
    """Only called under EXPERIMENT.lock, before any native timing starts."""
    recovery=OUT/'recovery'/str(time.time_ns());recovery.mkdir(parents=True,exist_ok=False)
    records=[]
    try:
        owners={}
        for parent in [OUT/'cases',OUT/'admission']:
            if not parent.exists():continue
            for case in parent.iterdir():
                if not case.is_dir() or case.is_symlink():continue
                assert case.resolve().parent==parent.resolve()
                key='zimdb006_'+case.name
                if key in owners:raise RuntimeError('ambiguous prior case cgroup ownership: '+key)
                owners[key]=case
        live={cg.name:cg for cg in Path('/sys/fs/cgroup').glob('zimdb006_*') if cg.is_dir()}
        # Never signal a cgroup whose task-owned case cannot be identified.
        unknown=sorted(set(live)-set(owners))
        if unknown:raise RuntimeError('unowned prior cgroup(s), no timing admitted: '+repr(unknown))
        fatal=[]
        for ledger in [OUT/'RESULT_ROWS.json',OUT/'ADMISSION_ROWS.json']:
            for row in read(ledger) if ledger.exists() else []:
                if row.get('isolation')=='FATAL_CASE_CHILDREN_NOT_CONFIRMED_EXITED':
                    case=Path(row['case'])
                    key='zimdb006_'+case.name
                    if key not in owners or owners[key].resolve()!=case.resolve():
                        raise RuntimeError('fatal row outside exact task-owned cases')
                    fatal.append(key)
        for key in sorted(set(live)|set(fatal)):
            case=owners[key];cg=Path('/sys/fs/cgroup')/key
            if cg.exists():
                receipt=recovery/(case.name+'.cleanup.json')
                if not cleanup_group(cg,case,receipt):
                    raise RuntimeError('prior children not confirmed exited: '+str(cg))
                records.append({'case':str(case),'cgroup':str(cg),'empty':True,'receipt':str(receipt)})
            else:records.append({'case':str(case),'cgroup':str(cg),'empty':True,'observed_absent':True})
        # Catch late/unmapped groups rather than silently admitting a timer.
        remaining=list(Path('/sys/fs/cgroup').glob('zimdb006_*'))
        if remaining:raise RuntimeError('prior case groups remain: '+repr(list(map(str,remaining))))
        put(recovery/'RESULT.json',{'status':'PASS_NO_PRIOR_CASE_CHILDREN','records':records})
    except BaseException:
        put(recovery/'RESULT.json',{'status':'BLOCKED_BEFORE_TIMING','records':records,'error':traceback.format_exc()})
        raise

def commands(engine,zone,case,gold):
    source=D/'inputs'/(zone+'.zone');p=case/'payload';p.mkdir();config=None
    if engine=='zimdb':
        payload=p/'image.zim';args=[BIN,'build','--zone',source,'--origin',zone+'.','--out',payload,'--work',case/'work','--stats',case/'native_stats.json','--loader','program','--normalize-workers','8','--symbolic-ir','1','--direct-program','1','--borrowed-owner','1','--parallel-exceptions','1','--seed-mib','256','--streaming-assembly','1','--retire-ir','1','--ready-schedule','0','--fused-exceptions','1','--checked-flat-key','1','--program-page-budget','1','--page-expanded-work-limit','131072']
    elif engine=='bind':
        payload=p/'zone.raw';args=['/mnt/zimdb-oldroot/usr/bin/named-compilezone','-i','none','-n','warn','-f','text','-F','raw','-o',payload,zone+'.',source]
    elif engine=='dnsrocks':
        payload=p/'db';args=[D/'code/adapters/tools/rocks-native','build','--zone',source,'--origin',zone+'.','--out',payload,'--codec','snappy','--stats',case/'native_stats.json']
    else:
        payload=p/'db';payload.mkdir();config=pdns_config(case/'config',payload);args=['python3',Q/'pdns_axfr_build_006.py','--config',config,'--source',source,'--origin',zone+'.','--out',case/'import','--expected-records',gold['records'],'--source-port','27253','--server-port','27111','--timeout','14400']
    return list(map(str,args)),payload,config
def one(zone,engine,rep,admission=False):
    parent=OUT/('admission' if admission else 'cases');parent.mkdir(exist_ok=True);name=f'{zone}.{engine}.r{rep}';attempt=1+len(list(parent.glob(name+'.attempt*')));case=parent/(name+f'.attempt{attempt}');case.mkdir(exist_ok=False)
    row={'zone':zone,'engine':engine,'rep':rep,'case':str(case),'status':'RUNNING','host':os.environ.get('ZIMDB_EXPERIMENT_HOST','HOST'),'cohort':'RAW006_F4','admission':admission};put(OUT/'STATUS.json',{'status':'RUNNING','current':row,'pid':os.getpid()});cg=None;isolated=True
    try:
        source=D/'inputs'/(zone+'.zone');gold=read(D/'sources'/zone/'GOLD.json');projection=read(D/'sources'/zone/'PROJECTION.json');h=sha(source);assert h==projection['source_sha256'];row.update(source_sha256=h,source_records=gold['records'],raw_bytes=source.stat().st_size)
        args,payload,config=commands(engine,zone,case,gold);cg=group(case)
        wrapped=['/bin/sh','-ec','echo $$ > "$1/cgroup.procs"; shift; exec "$@"','zimdb006',str(cg),'taskset','-c','0-7']+args
        m=measure(case,wrapped,payload,timeout=15000,source_sha=h);put(case/'CGROUP.json',{'path':str(cg),'memory_max':(cg/'memory.max').read_text(),'memory_peak':(cg/'memory.peak').read_text(),'events':(cg/'memory.events').read_text()})
        size,proof=validate(engine,payload,config,zone+'.',case,gold,projection)
        row.update(status='PASS',load_seconds=m['T_build_seconds'],peak_RSS_bytes=m['peak_RSS_estimate_bytes'],sampled_tree_peak_RSS_bytes=m['sampled_tree_peak_RSS_bytes'],rusage_peak_RSS_bytes=m['rusage_max_descendant_RSS_bytes'],native_bytes=size['native_bytes'],allocated_bytes=size['allocated_bytes'],stored_records=proof['stored_records'],normalization=proof['normalization'],binary_sha256=sha(BIN if engine=='zimdb' else Path(args[0]) if engine!='pdns' else '/mnt/zimdb-oldroot/usr/sbin/pdns_server'))
        put(case/'PRE_RETENTION_ROW.json',row);archive_restore(case,payload)
        # Retain intermediate work exactly, too. Only the new ZimDB case owns this path.
        work=case/'work'
        if work.exists() and any(work.rglob('*')):archive_restore(case,work,'work')
        row['retention']='PASS_FULL_RESTORE_HASHES_ALL_NATIVE_FILES'
    except BaseException:
        row.update(status='ERROR',error=traceback.format_exc())
        if cg is not None and cg.exists():put(case/'CGROUP_ERROR.json',{'events':(cg/'memory.events').read_text(),'memory_peak':(cg/'memory.peak').read_text()})
    finally:
        if cg is not None and cg.exists():
            try:isolated=cleanup_group(cg,case)
            except BaseException:isolated=False;row['cleanup_error']=traceback.format_exc()
            if not isolated:row.update(status='ERROR',isolation='FATAL_CASE_CHILDREN_NOT_CONFIRMED_EXITED')
    put(case/'ROW.json',row);ledger=OUT/('ADMISSION_ROWS.json' if admission else 'RESULT_ROWS.json');rows=read(ledger) if ledger.exists() else [];rows.append(row);put(ledger,rows);print(json.dumps(row),flush=True)
    if not isolated:raise RuntimeError('stop queue: this case may still have live children')
    return row
def main():
    OUT.mkdir(exist_ok=True);ROOT_BLOBS.mkdir(exist_ok=True);DATA_BLOBS.mkdir(exist_ok=True);lock=(Q/'EXPERIMENT.lock').open('a');fcntl.flock(lock,fcntl.LOCK_EX)
    preflight_previous_groups()
    if '--admission' in sys.argv:
        for e in ENGINES:
            row=one('fage',e,0,True);assert row['status']=='PASS',row
        receipt={'status':'PASS_FOUR_NATIVE_ENGINES_AND_ARCHIVE_RESTORE','binary':str(BIN),'binary_sha256':sha(BIN),'time':time.time()};put(OUT/('ADMISSION_PASS_'+BIN.name+'.json'),receipt);put(OUT/'ADMISSION_PASS.json',receipt);return
    assert read(OUT/'ADMISSION_PASS.json')['binary_sha256']==sha(BIN)
    cells=[('com','pdns',r) for r in [1,2,3]] # Large LMDB outputs first, before the blob store consumes data-volume space.
    for zone in ZONES:
        for rep in [1,2,3]:
            order=ENGINES[rep-1:]+ENGINES[:rep-1]
            cells.extend((zone,e,rep) for e in order if not(zone=='com' and e=='pdns'))
    assert len(cells)==120 and len(set(cells))==120
    for zone,e,rep in cells:
        rows=read(OUT/'RESULT_ROWS.json') if (OUT/'RESULT_ROWS.json').exists() else []
        matching=[r for r in rows if r['zone']==zone and r['engine']==e and r['rep']==rep]
        if any(r['status']=='PASS' for r in matching):continue
        if matching and '--retry-errors' not in sys.argv:continue
        one(zone,e,rep)
    rows=read(OUT/'RESULT_ROWS.json');passed={(r['zone'],r['engine'],r['rep']) for r in rows if r['status']=='PASS'};put(OUT/'STATUS.json',{'status':'COMPLETE' if len(passed)==120 else 'FINISHED_WITH_ERRORS','attempt_rows':len(rows),'distinct_cells':len({(r['zone'],r['engine'],r['rep']) for r in rows}),'valid_cells':len(passed),'error_attempts':sum(r['status']=='ERROR' for r in rows),'ended_unix':time.time()})
if __name__=='__main__':
    try:main()
    except BaseException:
        if OUT.exists():put(OUT/'FATAL_ERROR.json',{'error':traceback.format_exc(),'pid':os.getpid()})
        raise
