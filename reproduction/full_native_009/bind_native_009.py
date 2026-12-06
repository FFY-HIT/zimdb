"""Native BIND whole-COM admission; raw+journal, genuine database dump to FIFO."""
from pathlib import Path
import argparse,base64,fcntl,hashlib,importlib.util,json,os,re,signal,socket,stat,struct,subprocess,sys,threading,time,traceback
Q=Path('/mnt/zimdb-newhost/rule-loader-006');S=Q/'crud_stability_007';ROOT=Q/'full_native_009';N=Q/'native_interface_fix_008'
sys.path.insert(0,str(N))
import native_fixes_008 as native
spec=importlib.util.spec_from_file_location('preflight007',S/'native_preflight_007.py');p=importlib.util.module_from_spec(spec);spec.loader.exec_module(p);p.SOURCE_HERE=S

def save(path,doc):path.write_text(json.dumps(doc,indent=2)+'\n')
def sha(path):
    with Path(path).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def owner_text(w):
    pos=0;labels=[]
    while w[pos]:n=w[pos];pos+=1;labels.append(w[pos:pos+n]);pos+=n
    if all(all(c in b'abcdefghijklmnopqrstuvwxyz0123456789-_*' for c in label) for label in labels):return b'.'.join(labels)+b'.'
    return p.ldns_text(w).split()[0].encode().lower()

def source_info(full,op,info_path=None):
    info=json.loads(Path(info_path).read_text()) if info_path else p.common()
    if full:
        gate=json.loads((ROOT/'BIND_FULL_SOURCE_GATE.json').read_text());assert gate['status']=='PASS_FULL_RAW_PAYLOAD_IDENTICAL_TO_QUALIFIED_COM_ARCHIVE'
        info={**info,'oracle':str(S/'traces_A/base_oracle.bin'),'traces':{op:str(S/'traces_A'/f'{op}_10000.tsv')},'source_rrs':441290101,'full_source_gate':gate,'scope':'FULL qualified COM raw, NOT touched-owner subset'}
    return info

def stream_dump(folder,info,op,rndc,server,expected_records):
    fifo=folder/'dump.fifo';assert stat.S_ISFIFO(fifo.stat().st_mode)
    names={}
    for operations,count in native.trace_batches(info['traces'][op]):
        for sign,w in operations:names[owner_text(w)]=p.key(w)
    groups={key:[] for key in names.values()};errors=[];stats={};start=time.monotonic()
    def reader():
        try:
            total=0;selected=0;incom=False;sections=0;complete=False;lines=0
            with fifo.open('rb',buffering=8*1024*1024) as f:
                for line in f:
                    lines+=1
                    if line.startswith(b'; Zone dump of '):
                        label=line.split(b"'",2)[1].lower();incom=label.split(b'/')[0].rstrip(b'.')==b'com' and label.endswith(b'/in')
                        if incom:sections+=1
                        continue
                    if line.startswith(b'; Dump complete'):complete=True;continue
                    if not line.strip() or line.startswith(b';'):continue
                    if not incom:continue
                    assert not line[:1].isspace() and not line.startswith(b'$'),('full-style invariant',line[:200])
                    total+=1;name=line.split(None,1)[0].lower()
                    if name in names:
                        w=native.canonical_rr(line.decode(),p);key=p.key(w);assert key==names[name];groups[key].append(w);selected+=1
            assert complete and sections==1 and total==expected_records,{'complete':complete,'sections':sections,'records':total,'expected':expected_records}
            stats.update(status='PASS_NATIVE_DATABASE_FULL_STREAM_SELECTED',full_zone_records=total,touched_owners=len(groups),selected_records=selected,lines=lines,seconds=time.monotonic()-start)
        except Exception:errors.append(traceback.format_exc())
    thread=threading.Thread(target=reader,daemon=True);thread.start()
    p.run(folder,'native_dumpdb',rndc+['dumpdb','-zones'])
    deadline=time.monotonic()+2400
    while thread.is_alive() and time.monotonic()<deadline:
        if server.proc.poll() is not None:raise RuntimeError('named exited while streaming database')
        thread.join(timeout=1)
    assert not thread.is_alive(),'native database FIFO dump deadline'
    assert not errors,errors
    state=''.join('OWNER\t'+key.hex()+'\n'+''.join('RR\t1\t'+w.hex()+'\n' for w in sorted(rows)) for key,rows in sorted(groups.items()))
    (folder/'actual.state').write_text(state)
    verify=p.run(folder,'EXACT_VERIFY',[S/'com_verify_007','verify',info['oracle'],info['traces'][op]],input=state.encode())
    proof=json.loads(verify['stdout']);assert proof['status']=='PASS_EXACT_TOUCHED_OWNER_MULTISET';save(folder/'NATIVE_STREAM_READBACK.json',stats);return proof

def wait_ready(server,full):
    deadline=time.monotonic()+(2400 if full else 30)
    while time.monotonic()<deadline:
        assert server.proc.poll() is None,'named exited before ready'
        try:return native.read_soa(28453,p)
        except (OSError,AssertionError,StopIteration):time.sleep(.5)
    raise RuntimeError('native readiness deadline')

def run_case(full,op,tag,info_path=None):
    folder=ROOT/(tag+'_'+op);folder.mkdir(exist_ok=False);info=source_info(full,op,info_path)
    zone=folder/'zone.raw';protected=None
    if full:
        protected=Path(info['full_source_gate']['path']);os.link(protected,zone);original_sha=info['full_source_gate']['sha256']
    else:
        protected=folder/'pristine.raw'
        p.run(folder,'compile_raw',[p.V/'bin/named-compilezone','-i','none','-n','warn','-f','text','-F','raw','-o',protected,'com.',info['source']]);os.link(protected,zone);original_sha=sha(protected)
    apex=p.run(folder,'canonical_apex',[S/'NATIVE_007_C','canonical','--zone',p.common()['source'],'--origin','com.'])['stdout']
    soa=next(bytes.fromhex(line) for line in apex.splitlines() if p.typeof(bytes.fromhex(line))==6)
    primary=native.IxfrPrimary(soa,p);primary_closed=False
    key=folder/'rndc.key';key.write_text('key bench009 { algorithm hmac-sha256; secret "'+base64.b64encode(os.urandom(32)).decode()+'"; };\n');key.chmod(0o600)
    os.mkfifo(folder/'dump.fifo',0o600)
    conf=folder/'named.conf';conf.write_text(f'''include "{key}";
options {{ directory "{folder}"; listen-on port 28453 {{127.0.0.1;}}; listen-on-v6 {{none;}}; recursion no; dnssec-validation no; notify no; pid-file "{folder}/named.pid"; session-keyfile "{folder}/session.key"; managed-keys-directory "{folder}"; statistics-file "{folder}/stats"; dump-file "{folder}/dump.fifo"; }};
controls {{ inet 127.0.0.1 port 28454 allow {{127.0.0.1;}} keys {{bench009;}}; }};
zone "com" {{type secondary; primaries {{127.0.0.1 port 28450;}}; file "{zone}"; masterfile-format raw; journal "{folder}/zone.jnl"; request-ixfr yes; allow-transfer {{127.0.0.1;}}; dnssec-policy none; inline-signing no; notify no; }};
''')
    rndc=[p.V/'sbin/rndc','-s','127.0.0.1','-p','28454','-k',key];args=[p.V/'sbin/named','-g','-c',conf,'-u','root','-n','8']
    save(ROOT/'STATE.json',{'phase':'NATIVE_LOAD','case':str(folder),'scope':info.get('scope'),'instrumented_pilot_not_formal':True})
    server=native.NativeProcess(folder,'native_before_crash',args,p,trace=True);load_start=time.monotonic()
    try:
        assert wait_ready(server,full)==native.soa_serial(soa);load_seconds=time.monotonic()-load_start
        save(ROOT/'STATE.json',{'phase':'NATIVE_UPDATE','case':str(folder),'native_load_seconds':load_seconds,'instrumented_pilot_not_formal':True})
        started=time.monotonic();history=[];current=soa;logical=0;commits=0
        for batch,nlogical in native.trace_batches(info['traces'][op]):
            serial=(native.soa_serial(current)+1)&0xffffffff;next_soa=native.new_soa(current,serial)
            history.append((native.soa_serial(current),current,[w for sign,w in batch if sign=='-'],next_soa,[w for sign,w in batch if sign=='+']))
            current=next_soa;logical+=nlogical;commits+=1
        # Publish the complete transfer atomically; no partial primary version is visible.
        with primary.lock:primary.history=history;primary.soa=current
        p.run(folder,'native_refresh',rndc+['refresh','com.'])
        deadline=time.monotonic()+1800
        while time.monotonic()<deadline:
            if native.read_soa(28453,p)==native.soa_serial(current):break
            assert server.proc.poll() is None;time.sleep(.01)
        else:raise RuntimeError('native IXFR final commit deadline')
        update_seconds=time.monotonic()-started
        primary.close();primary_closed=True
        save(folder/'IXFR_CLIENT.json',{'requests':primary.requests,'logical_operations':logical,'native_commit_batches':commits,'final_serial':native.soa_serial(current),'seconds':update_seconds,'one_refresh_for_all_batches':True,'primary_offline_before_kill':True})
        assert any(r['query_type']==251 for r in primary.requests) and not any(r['query_type']==252 for r in primary.requests)
        assert sha(protected)==original_sha,'protected raw changed before crash'
        server.finish(crash=True)
    finally:
        server.cleanup()
        if not primary_closed:primary.close()
    save(ROOT/'STATE.json',{'phase':'NATIVE_RECOVERY','case':str(folder),'instrumented_pilot_not_formal':True})
    server=native.NativeProcess(folder,'native_recovered',args,p);recover_start=time.monotonic()
    try:
        assert wait_ready(server,full)==native.soa_serial(current);recover_seconds=time.monotonic()-recover_start
        save(ROOT/'STATE.json',{'phase':'NATIVE_FULL_DATABASE_READBACK','case':str(folder),'instrumented_pilot_not_formal':True})
        expected=info['source_rrs']+(logical if op=='insert' else -logical if op=='delete' else 0)
        proof=stream_dump(folder,info,op,rndc,server,expected)
        p.run(folder,'native_halt',rndc+['halt'])
        # Freeing the full COM database can take longer than the fixture helper's
        # 60-second wait. This is outside every update/recovery measurement.
        halt_start=time.monotonic();server.proc.wait(timeout=600 if full else 60);server.finish()
        save(folder/'NATIVE_HALT_WAIT.json',{'status':'PASS_NATIVE_CLEAN_EXIT_AFTER_HALT','seconds':time.monotonic()-halt_start,'deadline_seconds':600 if full else 60,'not_in_update_or_recovery_timing':True})
    finally:server.cleanup()
    assert sha(protected)==original_sha,'protected original raw changed'
    journal=p.run(folder,'native_journalprint',[p.V/'bin/named-journalprint',folder/'zone.jnl'])
    soa_deletes=sum(line.startswith('del ') and '\tSOA\t' in line for line in journal['stdout'].splitlines())
    soa_adds=sum(line.startswith('add ') and '\tSOA\t' in line for line in journal['stdout'].splitlines())
    # Some journalprint versions use whitespace columns rather than tabs.
    if not soa_deletes:soa_deletes=sum(line.split()[:1]==['del'] and 'SOA' in line.split() for line in journal['stdout'].splitlines())
    if not soa_adds:soa_adds=sum(line.split()[:1]==['add'] and 'SOA' in line.split() for line in journal['stdout'].splitlines())
    assert soa_deletes==soa_adds==commits,(soa_deletes,soa_adds,commits)
    sync=[line for line in (folder/'native_before_crash.syscalls').read_text().splitlines() if 'zone.jnl' in line and 'fsync(' in line and '= 0' in line]
    assert len(sync)>=2*commits
    result={'status':'PASS_FULL_COM_NATIVE_BIND_ADMISSION_NOT_FORMAL_TIMING' if full else 'PASS_NATIVE_FIFO_FIXTURE','operation':op,'case':str(folder),'full_COM':full,'logical_operations':logical,'native_commit_batches':commits,'native_load_seconds':load_seconds,'instrumented_update_seconds':update_seconds,'native_recovery_seconds':recover_seconds,'journal_SOA_deletes':soa_deletes,'journal_SOA_adds':soa_adds,'successful_journal_sync_calls':len(sync),'proof':proof,'source_raw_sha256':original_sha,'protected_original_unchanged':True,'new_raw_link_bytes':zone.stat().st_size,'scope':'strace admission only, not formal three-repeat performance; independent touched-owner multiset plus native whole-zone record count'}
    save(folder/'RESULT.json',result);save(ROOT/'STATE.json',{'phase':'CASE_PASS','result':result});print(json.dumps(result),flush=True)

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--full',action='store_true');parser.add_argument('--info');parser.add_argument('--op',choices=['insert','delete','modify','all'],default='all');parser.add_argument('--tag',required=True);a=parser.parse_args()
    with (Q/'EXPERIMENT.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        for op in (['insert','delete','modify'] if a.op=='all' else [a.op]):run_case(a.full,op,a.tag,a.info)
if __name__=='__main__':
    try:main()
    except Exception:
        save(ROOT/'LAST_EXECUTION_ERROR.json',{'status':'EXECUTION_ERROR_NOT_FORMAL_RESULT','traceback':traceback.format_exc()});raise
