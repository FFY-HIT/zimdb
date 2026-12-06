"""Untraced full-COM native writes, separate cold-command and ready-update clocks.

Original native009 admission workers/binaries are imported, never overwritten.
All full cases use the same CRUD007 trace and independent original-text oracle.
"""
from pathlib import Path
import argparse, base64, ctypes, fcntl, hashlib, http.client, json, os
import signal, struct, subprocess, sys, time, traceback

Q=Path('/mnt/zimdb-newhost/rule-loader-006')
F=Q/'full_native_009'; ROOT=F/'formal_010'; S=Q/'crud_stability_007'
sys.path.insert(0,str(F))
import bind_native_009 as b
import pdns_native_009 as d
p=b.p; native=b.native
SOURCE_SHA='c2332fe05a7c6904f72c67c283521535fdadd2e7234d174d0de6c55e3b39a564'

def save(path,doc):
    path=Path(path);path.write_text(json.dumps(doc,indent=2)+'\n')

def sha(path):
    with Path(path).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()

def phase(name,folder,**kw):
    save(ROOT/'STATE.json',dict(phase=name,case=str(folder),pid=os.getpid(),epoch=time.time(),**kw))

def batches(path):
    """Same marker semantics as native008, streaming instead of whole-file split."""
    pending=[];committed=0
    with Path(path).open() as f:
        for line in f:
            line=line.rstrip('\n')
            if line.startswith('C\t'):
                marker=int(line.split('\t')[1]);n=marker-committed
                assert n>0 and len(pending) in (n,2*n)
                yield pending,n
                pending=[];committed=marker
            else:
                assert line[:2] in ('+\t','-\t')
                pending.append((line[0],bytes.fromhex(line[2:])))
    assert not pending

class LdnsText:
    """Reuse unchanged native ldns formatter; no per-record dlopen or validation."""
    def __init__(self):
        self.lib=ctypes.CDLL(str(p.V/'lib/x86_64-linux-gnu/libldns.so.3'))
        self.lib.ldns_wire2rr.argtypes=[ctypes.POINTER(ctypes.c_void_p),ctypes.c_void_p,ctypes.c_size_t,ctypes.POINTER(ctypes.c_size_t),ctypes.c_int]
        self.lib.ldns_wire2rr.restype=ctypes.c_int
        self.lib.ldns_rr2str.argtypes=[ctypes.c_void_p];self.lib.ldns_rr2str.restype=ctypes.c_void_p
        self.lib.ldns_rr_free.argtypes=[ctypes.c_void_p]
        self.libc=ctypes.CDLL(None);self.libc.free.argtypes=[ctypes.c_void_p]
    def __call__(self,w):
        rr=ctypes.c_void_p();ptr=None;pos=ctypes.c_size_t();buf=ctypes.create_string_buffer(w)
        try:
            assert self.lib.ldns_wire2rr(ctypes.byref(rr),buf,len(w),ctypes.byref(pos),1)==0
            assert pos.value==len(w)
            ptr=self.lib.ldns_rr2str(rr);assert ptr
            return ctypes.string_at(ptr).decode()
        finally:
            if ptr:self.libc.free(ptr)
            if rr.value:self.lib.ldns_rr_free(rr)

def http_update(folder,trace,token):
    commits=[];logical=0;primitive=0
    start=time.monotonic()
    formatter=LdnsText();conn=http.client.HTTPConnection('127.0.0.1',28580,timeout=120)
    try:
        for batch,n in batches(trace):
            rrsets=[]
            for sign,w in batch:
                name,ttl,klass,typ,content=formatter(w).split(None,4);assert klass=='IN'
                rrsets.append(dict(name=name,type=typ,ttl=int(ttl),changetype='PRUNE' if sign=='-' else 'EXTEND',records=[dict(content=content.strip(),disabled=False)]))
            encoded=json.dumps({'rrsets':rrsets},separators=(',',':')).encode()
            conn.request('PATCH','/api/v1/servers/localhost/zones/com.',body=encoded,headers={'X-API-Key':token,'Content-Type':'application/json'})
            response=conn.getresponse();body=response.read(4*1024*1024+1)
            assert len(body)<=4*1024*1024 and response.status==204,(response.status,body[:2000])
            logical+=n;primitive+=len(batch)
            commits.append(dict(logical_operations=n,primitive_rr_operations=len(batch),cumulative_logical=logical,body_bytes=len(encoded),body_sha256=hashlib.sha256(encoded).hexdigest(),status=response.status,response=body.decode(),ack_epoch=time.time()))
        elapsed=time.monotonic()-start
    except BaseException:
        save(folder/'HTTP_CLIENT_FAILURE.json',dict(commits=commits,logical_operations_acknowledged=logical,primitive_rr_operations_acknowledged=primitive,elapsed_before_error=time.monotonic()-start,traceback=traceback.format_exc(),not_a_successful_timing=True))
        raise
    finally:conn.close()
    # Disk evidence formatting is outside the ready-update clock.
    evidence=dict(interface='native atomic PATCH PRUNE/EXTEND',commits=commits,ready_update_seconds=elapsed,logical_operations=logical,primitive_rr_operations=primitive,formatter_gate_reference=str(ROOT/'formatter_gate_v2/RESULT.json'),formatter_gate_scope='five-type fixtures and frozen modify_10000 prefix only; not every large-case primitive')
    return dict(ready_update_seconds=elapsed,logical_operations=logical,native_commit_batches=len(commits),primitive_rr_operations=primitive,evidence=evidence)

def get_info(full,op,count):
    info=p.common()
    if full:
        info={**info,'oracle':str(S/'traces_A/base_oracle.bin'),'traces':{op:str(S/'traces_A'/f'{op}_{count}.tsv')},'source_rrs':441290101}
        manifest=json.loads((S/'traces_A/VERIFIED_MANIFEST.json').read_text())
        cell=next(c for c in manifest['generator']['cells'] if c['operation']==op and c['count']==count)
        assert manifest['source_sha256']==SOURCE_SHA
        assert sha(info['traces'][op])==cell['trace_sha256']
        oracle_entry=next(f for f in manifest['files'] if f['name']=='base_oracle.bin')
        assert Path(info['oracle']).stat().st_size==oracle_entry['bytes']
        assert sha(info['oracle'])==oracle_entry['sha256']
        info['oracle_sha256']=oracle_entry['sha256']
        info['ready_sha256']=sha(S/'native_common/READY.json')
        info['manifest_cell']=cell
    return info

def clean_finish(server,timeout=600):
    rc=server.proc.wait(timeout=timeout);end=time.monotonic()
    assert rc==0,rc
    server.finish();return end

def measure_bind(folder,info,op,full):
    zone=folder/'zone.raw'
    if full:
        gate=json.loads((F/'BIND_FULL_SOURCE_GATE.json').read_text())
        assert gate['status']=='PASS_FULL_RAW_PAYLOAD_IDENTICAL_TO_QUALIFIED_COM_ARCHIVE'
        protected=Path(gate['path']);original_sha=gate['sha256'];assert sha(protected)==original_sha
    else:
        protected=folder/'pristine.raw'
        p.run(folder,'compile_raw',[p.V/'bin/named-compilezone','-i','none','-n','warn','-f','text','-F','raw','-o',protected,'com.',info['source']])
        original_sha=sha(protected)
    os.link(protected,zone)
    apex=p.run(folder,'canonical_apex',[S/'NATIVE_007_C','canonical','--zone',p.common()['source'],'--origin','com.'])['stdout']
    soa=next(bytes.fromhex(line) for line in apex.splitlines() if p.typeof(bytes.fromhex(line))==6)
    primary=native.IxfrPrimary(soa,p);closed=False
    key=folder/'rndc.key';key.write_text('key bench010 { algorithm hmac-sha256; secret "'+base64.b64encode(os.urandom(32)).decode()+'"; };\n');key.chmod(0o600)
    os.mkfifo(folder/'dump.fifo',0o600)
    conf=folder/'named.conf';conf.write_text(f'''include "{key}";
options {{ directory "{folder}"; listen-on port 28453 {{127.0.0.1;}}; listen-on-v6 {{none;}}; recursion no; dnssec-validation no; notify no; pid-file "{folder}/named.pid"; session-keyfile "{folder}/session.key"; managed-keys-directory "{folder}"; statistics-file "{folder}/stats"; dump-file "{folder}/dump.fifo"; }};
controls {{ inet 127.0.0.1 port 28454 allow {{127.0.0.1;}} keys {{bench010;}}; }};
zone "com" {{type secondary; primaries {{127.0.0.1 port 28450;}}; file "{zone}"; masterfile-format raw; journal "{folder}/zone.jnl"; request-ixfr yes; allow-transfer {{127.0.0.1;}}; dnssec-policy none; inline-signing no; notify no; }};
''')
    rndc=[p.V/'sbin/rndc','-s','127.0.0.1','-p','28454','-k',key]
    args=[p.V/'sbin/named','-g','-c',conf,'-u','root','-n','8']
    phase('TIMED_NATIVE_START',folder,engine='bind');start=time.monotonic()
    server=native.NativeProcess(folder,'writer',args,p,trace=False)
    try:
        assert b.wait_ready(server,full)==native.soa_serial(soa);ready=time.monotonic()
        phase('TIMED_NATIVE_UPDATE',folder,engine='bind')
        update_start=time.monotonic();history=[];current=soa;logical=0;commits=0
        for batch,n in batches(info['traces'][op]):
            new=native.new_soa(current,(native.soa_serial(current)+1)&0xffffffff)
            history.append((native.soa_serial(current),current,[w for sign,w in batch if sign=='-'],new,[w for sign,w in batch if sign=='+']))
            current=new;logical+=n;commits+=1
        with primary.lock:primary.history=history;primary.soa=current
        p.run(folder,'native_refresh',rndc+['refresh','com.'])
        deadline=time.monotonic()+3600
        while time.monotonic()<deadline:
            if native.read_soa(28453,p)==native.soa_serial(current):break
            assert server.proc.poll() is None;time.sleep(.01)
        else:raise RuntimeError('native IXFR final commit deadline')
        committed=time.monotonic()
        phase('TIMED_NATIVE_SHUTDOWN',folder,engine='bind')
        p.run(folder,'native_halt',rndc+['halt']);end=clean_finish(server)
        clocks=dict(cold_command_wall_seconds=end-start,startup_seconds=ready-start,ready_update_seconds=committed-update_start,shutdown_seconds=end-committed)
    except BaseException:
        save(folder/'IXFR_CLIENT_FAILURE.json',dict(requests=list(primary.requests),prepared_logical_operations=locals().get('logical',0),prepared_native_transactions=locals().get('commits',0),traceback=traceback.format_exc(),not_a_successful_timing=True,scope='requests/prepared transactions are not per-transaction acknowledgements; durable partial journal retained'))
        raise
    finally:
        server.cleanup();primary.close();closed=True
    assert any(x['query_type']==251 for x in primary.requests) and not any(x['query_type']==252 for x in primary.requests)
    save(folder/'IXFR_CLIENT.json',dict(requests=primary.requests,logical_operations=logical,native_commit_batches=commits,final_serial=native.soa_serial(current),one_transfer=True,**clocks))
    phase('NATIVE_REOPEN_AND_EXACT_READBACK',folder,engine='bind')
    reopen_start=time.monotonic();server=native.NativeProcess(folder,'recovered',args,p)
    try:
        assert b.wait_ready(server,full)==native.soa_serial(current);reopen_seconds=time.monotonic()-reopen_start
        expected=info['source_rrs']+(logical if op=='insert' else -logical if op=='delete' else 0)
        proof=b.stream_dump(folder,info,op,rndc,server,expected)
        p.run(folder,'recovered_halt',rndc+['halt']);clean_finish(server)
    finally:server.cleanup()
    validation_seconds=time.monotonic()-reopen_start
    assert sha(protected)==original_sha and sha(zone)==original_sha
    journal=p.run(folder,'native_journalprint',[p.V/'bin/named-journalprint',folder/'zone.jnl'])
    counts={sign:sum(line.split()[:1]==[sign] and 'SOA' in line.split() for line in journal['stdout'].splitlines()) for sign in ['del','add']}
    assert counts['del']==counts['add']==commits,(counts,commits)
    return dict(**clocks,logical_operations=logical,native_commit_batches=commits,native_reopen_seconds=reopen_seconds,recovery_readback_seconds=validation_seconds,proof=proof,source_raw_sha256=original_sha,protected_original_unchanged=True,full_native_record_count=expected,journal_soa_counts=counts,native_binary_sha256=sha(p.V/'sbin/named'))

def measure_pdns(folder,info,op,full):
    phase('PRISTINE_NATIVE_RESTORE',folder,engine='pdns')
    if full:database,base_records=d.restore_full(folder)
    else:
        database=folder/'db';database.mkdir()
        rows=p.run(folder,'canonical_source',[S/'NATIVE_007_C','canonical','--zone',info['source'],'--origin','com.'])['stdout'].splitlines()
        base_records=sum(p.typeof(bytes.fromhex(r)) not in (50,51) for r in rows)
    config=folder/'config';config.mkdir()
    socketdir=ROOT/'run'/hashlib.sha256(str(folder).encode()).hexdigest()[:10];socketdir.mkdir(parents=True)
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
    (config/'pdns.conf').write_text(conf);(config/'pdns.conf').chmod(0o600)
    (folder/'CONFIG_PUBLIC.txt').write_text(conf.replace(token,'<local-secret-redacted>'))
    util=[p.V/'bin/pdnsutil','--config-dir='+str(config)]
    if not full:p.run(folder,'native_load',util+['zone','load','com.',info['source']])
    p.run(folder,'presigned',util+['metadata','set','com.','PRESIGNED','1'])
    if info['nsec3param']:p.run(folder,'nsec3param',util+['metadata','set','com.','NSEC3PARAM',info['nsec3param']])
    names,oracle=d.oracle_for_trace(folder,info,op)
    args=[p.V/'sbin/pdns_server','--config-dir='+str(config)]
    phase('TIMED_NATIVE_START',folder,engine='pdns');start=time.monotonic()
    server=native.NativeProcess(folder,'writer',args,p,trace=False)
    try:
        p.server_wait(server.proc,28553);ready=time.monotonic()
        phase('TIMED_NATIVE_UPDATE',folder,engine='pdns')
        client=http_update(folder,info['traces'][op],token);committed=time.monotonic()
        phase('TIMED_NATIVE_SHUTDOWN',folder,engine='pdns')
        p.run(folder,'native_halt',[p.V/'bin/pdns_control','--config-dir='+str(config),'quit']);end=clean_finish(server)
    finally:server.cleanup()
    logical=client['logical_operations']
    save(folder/'HTTP_CLIENT.json',client['evidence'])
    clocks=dict(cold_command_wall_seconds=end-start,startup_seconds=ready-start,ready_update_seconds=client['ready_update_seconds'],shutdown_seconds=end-committed)
    phase('NATIVE_REOPEN_AND_EXACT_READBACK',folder,engine='pdns')
    reopen_start=time.monotonic();server=native.NativeProcess(folder,'recovered',args,p)
    try:
        p.server_wait(server.proc,28553);reopen_seconds=time.monotonic()-reopen_start
        p.run(folder,'recovered_halt',[p.V/'bin/pdns_control','--config-dir='+str(config),'quit']);clean_finish(server)
    finally:server.cleanup()
    expected=base_records+(logical if op=='insert' else -logical if op=='delete' else 0)
    proof=d.native_export(folder,util,names,oracle,info['traces'][op],expected)
    validation_seconds=time.monotonic()-reopen_start
    if full:
        assert sha(d.ARCHIVE)==json.loads((folder/'PRISTINE_NATIVE_RESTORE.json').read_text())['source_archive_sha256']
        save(folder/'PRE_RESET_OWNED_WORKSPACE_HASHES.json',{'files':[{'path':str(f),'bytes':f.stat().st_size,'sha256':sha(f)} for f in sorted(database.iterdir()) if f.is_file()],'scope':'hash ledger before resetting only this generated scratch copy'})
    return dict(**clocks,logical_operations=logical,native_commit_batches=client['native_commit_batches'],native_reopen_seconds=reopen_seconds,recovery_readback_seconds=validation_seconds,proof=proof,ordinary_base_records=base_records,ordinary_final_records=expected,native_binary_sha256=sha(p.V/'sbin/pdns_server'),original_archive_unchanged=True)

def formatter_gate():
    folder=ROOT/'formatter_gate_v2';folder.mkdir(exist_ok=False);formatter=LdnsText();n=0;types=set();digest=hashlib.sha256()
    for op,path in p.common()['traces'].items():
        original=list(native.trace_batches(path));streamed=list(batches(path));assert original==streamed
        for batch,count in streamed:
            for sign,w in batch:
                text=formatter(w);assert text==p.ldns_text(w) and native.canonical_rr(text,p)==w
                n+=1;types.add(p.typeof(w));digest.update(text.encode())
    # Includes large random prefix, not only five easy examples. Check all primitive RRs.
    for batch,count in batches(S/'traces_A/modify_10000.tsv'):
        for sign,w in batch:
            text=formatter(w);assert text==p.ldns_text(w) and native.canonical_rr(text,p)==w
            n+=1;types.add(p.typeof(w));digest.update(text.encode())
    assert types=={1,2,28,43,46}
    out=dict(status='PASS_FROZEN_FORMATTER_AND_STREAM_MARKERS_EXACT',records_checked=n,types=sorted(types),formatted_sha256=digest.hexdigest(),not_a_performance_measurement=True)
    save(folder/'RESULT.json',out);print(json.dumps(out),flush=True)

def run_case(a):
    full=not a.fixture
    folder=ROOT/'cases'/a.tag;folder.mkdir(exist_ok=False)
    phase('PREPARATION',folder,engine=a.engine)
    info=get_info(full,a.op,a.count)
    save(folder/'INPUT.json',dict(engine=a.engine,operation=a.op,count=a.count if full else 5,repetition=a.rep,full_COM=full,trace=info['traces'][a.op],trace_sha256=sha(info['traces'][a.op]),oracle=info['oracle'],oracle_sha256=sha(info['oracle']),native_common_ready_sha256=sha(S/'native_common/READY.json'),source_COM_sha256=SOURCE_SHA if full else None,producer_affinity=sorted(os.sched_getaffinity(0)),worker_sha256=sha(__file__)))
    try:
        result=measure_bind(folder,info,a.op,full) if a.engine=='bind' else measure_pdns(folder,info,a.op,full)
        assert result['logical_operations']==(a.count if full else 5)
        assert result['native_commit_batches']==(a.count//100 if full else 1)
        assert not list(folder.glob('*.syscalls'))
        if full:assert sha(info['oracle'])==info['oracle_sha256'] and sha(S/'native_common/READY.json')==info['ready_sha256']
        result.update(method_version='v2',oracle_sha256=sha(info['oracle']),native_common_ready_sha256=sha(S/'native_common/READY.json'),status='PASS_FULL_COM_UNTRACED_FORMAL_NATIVE' if full else 'PASS_UNTRACED_FIXTURE_NOT_FORMAL',engine=a.engine,operation=a.op,count=result['logical_operations'],repetition=a.rep,case=str(folder),full_COM=full,trace_sha256=sha(info['traces'][a.op]),source_COM_sha256=SOURCE_SHA if full else None,worker_sha256=sha(__file__),timing_scope='cold native spawn-ready-update-clean-exit; resident update separately; restore/config/readback excluded',strace=False,validation_method='ACTUAL_NATIVE_REOPEN_FULL_COUNT_EXACT_ALL_TOUCHED_OWNER_MULTISET',crash_test_in_this_case=False,crash_evidence_reused='native009 full COM admissions; do not count as new crash test',producer_affinity=sorted(os.sched_getaffinity(0)))
        save(folder/'RESULT.json',result);phase('CASE_PASS',folder,result=result);print(json.dumps(result),flush=True)
    except BaseException:
        save(folder/'ERROR.json',dict(status='EXECUTION_ERROR_NO_FORMAL_RESULT',traceback=traceback.format_exc(),epoch=time.time()));phase('CASE_ERROR',folder);raise

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--engine',choices=['bind','pdns']);ap.add_argument('--op',choices=['insert','delete','modify']);ap.add_argument('--count',type=int,choices=[10000,100000,500000,1000000],default=10000);ap.add_argument('--rep',type=int,choices=[1,2,3],default=1);ap.add_argument('--tag');ap.add_argument('--fixture',action='store_true');ap.add_argument('--formatter-gate',action='store_true');a=ap.parse_args()
    assert os.sched_getaffinity(0)==set(range(8)),sorted(os.sched_getaffinity(0))
    with (Q/'EXPERIMENT.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        if a.formatter_gate:formatter_gate()
        else:
            assert a.tag and a.engine and a.op and '/' not in a.tag and '..' not in a.tag
            run_case(a)

if __name__=='__main__':
    def terminate(signum,frame):raise SystemExit(128+signum)
    signal.signal(signal.SIGTERM,terminate)
    main()
