"""Native PowerDNS full-COM correctness admission; never a formal timing row.

The restored LMDB lives in an explicitly owned reusable workspace. Immutable
source archives and per-case commands, readback, hashes and failures are kept.
"""
from pathlib import Path
import argparse,base64,ctypes,fcntl,hashlib,http.client,importlib.util,json,os,signal,struct,subprocess,sys,time,traceback
import bind_native_009 as bind
p=bind.p;native=bind.native;Q=bind.Q;S=bind.S;ROOT=bind.ROOT
ARCHIVE=Q/'raw_campaign_006/cases/com.pdns.r1.attempt1/native_ARCHIVE.json'
RAW_ROW=ARCHIVE.parent/'ROW.json'
SOURCE_SHA='c2332fe05a7c6904f72c67c283521535fdadd2e7234d174d0de6c55e3b39a564'
def save(path,d):p.save(path,d)
def sha(path):return native.sha(path)

def qualified_archive():
    doc=json.loads(ARCHIVE.read_text());row=json.loads(RAW_ROW.read_text())
    assert doc['status']=='PASS_FULL_FILESYSTEM_RESTORE_AND_ALL_FILE_HASHES'
    assert row['status']=='PASS' and row['source_sha256']==SOURCE_SHA and row['source_records']==441290102
    assert row['stored_records']==433056771 and len(doc['files'])==4
    assert {Path(f['path']).name for f in doc['files']}=={'pdns.lmdb','pdns.lmdb-1','pdns.lmdb-lock','pdns.lmdb-1-lock'}
    return doc,row

def storage_gate(folder=None):
    doc,row=qualified_archive();workspace=ROOT/'pdns_workspace';database=workspace/'db'
    required=sum(f['bytes'] for f in doc['files']);reserve=4*1024**3
    stat=os.statvfs(ROOT);available=stat.f_bavail*stat.f_frsize;owned=0
    if (workspace/'OWNED_WORKSPACE.json').exists():
        owner=json.loads((workspace/'OWNED_WORKSPACE.json').read_text())
        assert owner['archive_sha256']==sha(ARCHIVE) and database.resolve().is_relative_to(ROOT.resolve())
        allowed={Path(f['path']).name for f in doc['files']}
        for f in database.iterdir():
            assert f.name in allowed and not f.is_symlink() and f.is_file()
            owned+=f.stat().st_blocks*512
    result={'status':'PASS_EXACT_NATIVE_BYTES_PLUS_4GiB_RESERVE' if available+owned>=required+reserve else 'BLOCKED_INSUFFICIENT_PERSISTENT_OUTPUT_SPACE',
            'available_bytes':available,'reusable_owned_workspace_allocated_bytes':owned,'native_restore_bytes':required,
            'required_reserve_bytes':reserve,'required_total_bytes':required+reserve,'old_round_50GB_gate_remains_historical':True,
            'reason':'precise native-file budget; pristine compressed archive is retained on the separate root disk, not duplicated on this data volume',
            'formal_measurement':False}
    save(ROOT/'PDNS_FULL_SPACE_GATE_LATEST.json',result)
    if folder:save(folder/'SPACE_GATE.json',result)
    return result

def restore_full(folder):
    gate=storage_gate(folder)
    if not gate['status'].startswith('PASS_'):print(json.dumps(gate),flush=True);raise SystemExit(75)
    doc,row=qualified_archive();workspace=ROOT/'pdns_workspace';workspace.mkdir(exist_ok=True);database=workspace/'db';database.mkdir(exist_ok=True)
    owned=workspace/'OWNED_WORKSPACE.json';expected={'archive_sha256':sha(ARCHIVE),'database':str(database),'purpose':'new reusable native test copy; not original data or an archival result'}
    if owned.exists():
        previous=json.loads(owned.read_text());assert previous['archive_sha256']==expected['archive_sha256']
        previous_case=Path(previous['last_case'])
        assert previous_case.resolve().is_relative_to(ROOT.resolve())
        # No live process is allowed to use the workspace while it is reset.
        for proc in Path('/proc').iterdir():
            if proc.name.isdigit():
                try:cmd=(proc/'cmdline').read_bytes()
                except OSError:continue
                assert not (b'pdns_server' in cmd and str(previous_case/'config').encode() in cmd),str(proc)
        save(previous_case/'PRE_RESET_OWNED_WORKSPACE_HASHES.json',{'files':[{'path':str(f),'bytes':f.stat().st_size,'sha256':sha(f)} for f in sorted(database.iterdir()) if f.is_file()],'scope':'hash ledger before resetting only this generated scratch copy'})
    else:assert not list(database.iterdir()),'refuse to adopt an unknown database'
    save(owned,{**expected,'last_case':str(folder)})
    lib=ctypes.CDLL(str(p.V/'lib/x86_64-linux-gnu/libzstd.so.1'))
    lib.ZSTD_decompress.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_void_p,ctypes.c_size_t];lib.ZSTD_decompress.restype=ctypes.c_size_t
    lib.ZSTD_isError.argtypes=[ctypes.c_size_t];lib.ZSTD_isError.restype=ctypes.c_uint
    checks=[];started=time.monotonic()
    for item in doc['files']:
        target=database/Path(item['path']).name;assert not target.is_symlink() and target.resolve().is_relative_to(database.resolve())
        digest=hashlib.sha256();total=0
        with target.open('wb') as out:
            for chunk in item['chunks']:
                packed=Path(chunk['blob']).read_bytes();assert len(packed)==chunk['stored_bytes']
                buf=ctypes.create_string_buffer(chunk['raw_bytes']);source=ctypes.create_string_buffer(packed)
                n=lib.ZSTD_decompress(buf,len(buf),source,len(packed));assert not lib.ZSTD_isError(n) and n==chunk['raw_bytes']
                raw=buf.raw;assert hashlib.sha256(raw).hexdigest()==chunk['raw_sha256'];out.write(raw);digest.update(raw);total+=n
            out.flush();os.fsync(out.fileno())
        assert total==item['bytes'] and digest.hexdigest()==item['sha256'] and sha(target)==item['sha256']
        checks.append({'path':str(target),'bytes':total,'sha256':item['sha256'],'reopened':True})
    proof={'status':'PASS_ALL_FOUR_NATIVE_BASELINE_FILES_RESTORED_AND_REOPENED','files':checks,'source_archive_sha256':sha(ARCHIVE),'source_COM_sha256':SOURCE_SHA,'seconds':time.monotonic()-started,'not_an_original_zone_loading_measurement':True}
    save(folder/'PRISTINE_NATIVE_RESTORE.json',proof);return database,row['stored_records']

def oracle_for_trace(folder,info,op):
    names={}
    for batch,n in native.trace_batches(info['traces'][op]):
        for sign,w in batch:names[bind.owner_text(w)]=p.key(w)
    keys=set(names.values());out=folder/'touched_ordinary_oracle.bin';count=0;excluded=0
    with out.open('xb') as f:
        f.write(b'CZO00701')
        for w in p.readframes(Path(info['oracle']),b'CZO00701'):
            if p.key(w) not in keys:continue
            if p.typeof(w) in (50,51):excluded+=1;continue
            f.write(struct.pack('<I',len(w))+w);count+=1
    save(folder/'ORDINARY_ORACLE_PROVENANCE.json',{'source':info['oracle'],'derived':str(out),'sha256':sha(out),'retained_records':count,'excluded_NSEC3_NSEC3PARAM':excluded,'projection':'ordinary records/RRSIG; NSEC3 represented in native metadata/index, not silently treated as ordinary rows'})
    return names,out

def native_export(folder,util,names,oracle,trace,expected):
    args=list(map(str,util+['zone','list','com.']));groups={k:[] for k in names.values()};count=0;skipped=0;lines=0;digest=hashlib.sha256();start=time.monotonic()
    errpath=folder/'native_export.stderr'
    with errpath.open('wb') as err:
        proc=subprocess.Popen(['taskset','-c','0-7']+args,stdout=subprocess.PIPE,stderr=err,env=p.ENV)
        try:
            for line in proc.stdout:
                digest.update(line);lines+=1
                if not line.strip() or line.startswith(b';'):continue
                if line.startswith(b'$ORIGIN'):
                    assert line.split()==[b'$ORIGIN',b'.'];continue
                assert not line.startswith(b'$') and not line[:1].isspace(),line[:200]
                fields=line.split(None,4);assert len(fields)==5 and fields[2]==b'IN',line[:200]
                if fields[3] in (b'NSEC3',b'NSEC3PARAM'):skipped+=1;continue
                count+=1;name=fields[0].lower()
                if name in names:
                    w=native.canonical_rr(line.decode(),p);assert p.key(w)==names[name];groups[names[name]].append(w)
            rc=proc.wait(timeout=60);assert rc==0,rc
        finally:
            if proc.poll() is None:proc.kill();proc.wait()
    assert count==expected,{'actual_ordinary_RRs':count,'expected':expected}
    state=''.join('OWNER\t'+k.hex()+'\n'+''.join('RR\t1\t'+w.hex()+'\n' for w in sorted(rows)) for k,rows in sorted(groups.items()))
    (folder/'actual.state').write_text(state)
    check=p.run(folder,'EXACT_VERIFY',[S/'com_verify_007','verify',oracle,trace],input=state.encode())
    proof=json.loads(check['stdout']);assert proof['status']=='PASS_EXACT_TOUCHED_OWNER_MULTISET'
    save(folder/'NATIVE_STREAM_READBACK.json',{'status':'PASS_FULL_NATIVE_EXPORT_COUNT_AND_EXACT_TOUCHED_OWNER_MULTISET','native_argv':args,'producer_exit_status':rc,'ordinary_records':count,'NSEC3_NSEC3PARAM_rows_separately_projected':skipped,'lines':lines,'native_stdout_stream_sha256':digest.hexdigest(),'seconds':time.monotonic()-start,'literal_pipeline_stdout':check['stdout'],'native_stderr':errpath.read_text(),'not_an_all_untouched_owner_exact_scan':True})
    return proof

def run_case(full,op,tag,count):
    folder=ROOT/(tag+'_'+op);folder.mkdir(exist_ok=False);info=p.common()
    if full:
        info={**info,'oracle':str(S/'traces_A/base_oracle.bin'),'traces':{op:str(S/'traces_A'/f'{op}_{count}.tsv')}}
        database,base_records=restore_full(folder)
    else:
        database=folder/'db';database.mkdir()
        rows=p.run(folder,'canonical_source',[S/'NATIVE_007_C','canonical','--zone',info['source'],'--origin','com.'])['stdout'].splitlines()
        base_records=sum(p.typeof(bytes.fromhex(r)) not in (50,51) for r in rows)
    config=folder/'config';config.mkdir();socketdir=ROOT/'run'/hashlib.sha256(str(folder).encode()).hexdigest()[:10];socketdir.mkdir(parents=True)
    token=base64.b64encode(os.urandom(32)).decode()
    conf=f'''launch=lmdb
module-dir={p.V}/lib/x86_64-linux-gnu/pdns
lmdb-filename={database}/pdns.lmdb
lmdb-shards=64
lmdb-map-size=131072
lmdb-sync-mode=sync
disable-syslog=yes
local-address=127.0.0.1
local-port=28553
daemon=no
guardian=no
socket-dir={socketdir}
primary=no
secondary=no
security-poll-suffix=
cache-ttl=0
query-cache-ttl=0
negquery-cache-ttl=0
loglevel=6
api=yes
api-key={token}
webserver=yes
webserver-address=127.0.0.1
webserver-port=28580
webserver-allow-from=127.0.0.1
'''
    (config/'pdns.conf').write_text(conf);(config/'pdns.conf').chmod(0o600);(folder/'CONFIG_PUBLIC.txt').write_text(conf.replace(token,'<generated-local-secret-redacted>'))
    util=[p.V/'bin/pdnsutil','--config-dir='+str(config)]
    if not full:p.run(folder,'native_load',util+['zone','load','com.',info['source']])
    p.run(folder,'presigned',util+['metadata','set','com.','PRESIGNED','1'])
    if info['nsec3param']:p.run(folder,'nsec3param',util+['metadata','set','com.','NSEC3PARAM',info['nsec3param']])
    names,oracle=oracle_for_trace(folder,info,op);args=[p.V/'sbin/pdns_server','--config-dir='+str(config)]
    server=native.NativeProcess(folder,'native_before_crash',args,p,trace=True)
    try:
        p.server_wait(server.proc,28553);client=native.http_update(folder,info,op,token,p);server.finish(crash=True)
    finally:server.cleanup()
    logical=sum(c['logical_operations'] for c in client['commits']);assert logical==(count if full else 5)
    server=native.NativeProcess(folder,'native_recovered',args,p);recovery=time.monotonic()
    try:
        p.server_wait(server.proc,28553);recovery=time.monotonic()-recovery
        p.run(folder,'native_stop',[p.V/'bin/pdns_control','--config-dir='+str(config),'quit']);server.finish()
    finally:server.cleanup()
    expected=base_records+(logical if op=='insert' else -logical if op=='delete' else 0)
    proof=native_export(folder,util,names,oracle,info['traces'][op],expected)
    lines=[line for line in (folder/'native_before_crash.syscalls').read_text().splitlines() if ('MS_SYNC' in line or 'fsync(' in line or 'fdatasync(' in line) and '= 0' in line]
    assert len(lines)>=len(client['commits'])
    save(folder/'SYNC_OBSERVED.json',{'successful_sync_calls':lines,'scope':'literal native synchronous calls plus SIGKILL/reopen exact readback; no new per-intermediate-ack or device power-loss certification'})
    result={'status':'PASS_FULL_COM_NATIVE_PDNS_ADMISSION_NOT_FORMAL_TIMING' if full else 'PASS_NATIVE_PDNS_STREAM_FIXTURE','engine':'pdns','operation':op,'full_COM':full,'logical_operations':logical,'native_commit_batches':len(client['commits']),'instrumented_update_seconds':client['wall_seconds'],'native_recovery_seconds':recovery,'successful_native_sync_calls':len(lines),'proof':proof,'case':str(folder),'ordinary_base_records':base_records,'ordinary_final_records':expected,'original_archive_unchanged':True,'source_COM_sha256':SOURCE_SHA if full else None,'native_binary_sha256':sha(p.V/'sbin/pdns_server'),'not_a_formal_three_repeat_timing_row':True}
    if full:assert sha(ARCHIVE)==json.loads((folder/'PRISTINE_NATIVE_RESTORE.json').read_text())['source_archive_sha256']
    save(folder/'RESULT.json',result);print(json.dumps(result),flush=True)

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--full',action='store_true');ap.add_argument('--op',choices=['insert','delete','modify','all'],default='all');ap.add_argument('--count',type=int,choices=[10000,100000,500000,1000000],default=10000);ap.add_argument('--tag',required=True);ap.add_argument('--check-space',action='store_true');a=ap.parse_args()
    if a.check_space:
        result=storage_gate();print(json.dumps(result));raise SystemExit(0 if result['status'].startswith('PASS_') else 75)
    with (Q/'EXPERIMENT.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        for op in (['insert','delete','modify'] if a.op=='all' else [a.op]):run_case(a.full,op,a.tag,a.count)
if __name__=='__main__':
    try:main()
    except Exception:
        save(ROOT/'PDNS_LAST_EXECUTION_ERROR.json',{'status':'EXECUTION_ERROR_NOT_FORMAL_RESULT','traceback':traceback.format_exc()});raise
