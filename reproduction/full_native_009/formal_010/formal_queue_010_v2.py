"""Serialized fixed 72-case native matrix, with lossless D archival barriers."""
from pathlib import Path
import fcntl,hashlib,json,os,signal,subprocess,sys,time,traceback,uuid
ROOT=Path('/mnt/zimdb-newhost/rule-loader-006/full_native_009/formal_010')
Q=ROOT.parents[1];F=ROOT.parent;S=Q/'crud_stability_007'
def sha(p):
    with Path(p).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def save(p,d):
    tmp=p.with_suffix('.tmp');tmp.write_text(json.dumps(d,indent=2)+'\n');os.replace(tmp,p)
def state(phase,**kw):save(ROOT/'QUEUE_STATE_v2.json',dict(phase=phase,pid=os.getpid(),epoch=time.time(),**kw))
def owned(marker):
    found=[]
    token=('ZIMDB_FORMAL010_OWNER='+marker).encode()
    for entry in Path('/proc').iterdir():
        if not entry.name.isdigit():continue
        try:
            environment=(entry/'environ').read_bytes().split(b'\0')
            st=(entry/'stat').read_text();tail=st.rsplit(')',1)[1].split()
            if token in environment and tail[0]!='Z':found.append({'pid':int(entry.name),'start_ticks':tail[19],'cmdline':(entry/'cmdline').read_bytes().replace(b'\0',b' ').decode(errors='replace')})
        except (OSError,ProcessLookupError):pass
    return found

def stop_owned(marker,proc):
    events=[]
    for sig,delay in [(signal.SIGTERM,20),(signal.SIGKILL,5)]:
        for row in owned(marker):
            try:
                current=Path(f"/proc/{row['pid']}/stat").read_text().rsplit(')',1)[1].split()
                if current[19]!=row['start_ticks']:continue
                os.kill(row['pid'],sig);events.append({**row,'signal':int(sig),'epoch':time.time()})
            except (OSError,ProcessLookupError):pass
        deadline=time.monotonic()+delay
        while owned(marker) and time.monotonic()<deadline:time.sleep(.2)
    try:proc.wait(timeout=10)
    except subprocess.TimeoutExpired:proc.kill();proc.wait(timeout=10)
    remaining=owned(marker)
    return {'events':events,'remaining_live_owned_processes':remaining,'all_owned_processes_gone':not remaining}

def run(argv,name,timeout=10800):
    out=ROOT/(name+'.stdout');err=ROOT/(name+'.stderr');start=time.monotonic()
    marker=str(ROOT)+':'+name+':'+uuid.uuid4().hex
    proc=None;cleanup=None;timed_out=False;error=None
    with out.open('wb') as a,err.open('wb') as b:
        proc=subprocess.Popen(list(map(str,argv)),stdout=a,stderr=b,start_new_session=True,env={**os.environ,'ZIMDB_FORMAL010_OWNER':marker})
        try:proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out=True;error=traceback.format_exc();cleanup=stop_owned(marker,proc)
        except BaseException:
            error=traceback.format_exc();cleanup=stop_owned(marker,proc)
        if proc.returncode!=0 and cleanup is None:cleanup=stop_owned(marker,proc)
    result={'argv':list(map(str,argv)),'exit_status':proc.returncode,'timed_out':timed_out,'worker_pid':proc.pid,'ownership_marker':marker,'supervised_cleanup':cleanup,'error':error,'stdout_path':str(out),'stderr_path':str(err),'wall_seconds':time.monotonic()-start}
    save(ROOT/(name+'.COMMAND.json'),result)
    return result

def main():
    lock=(ROOT/'QUEUE_v2.lock').open('a');fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    gate=json.loads((ROOT/'FIXTURE_GATE_RESULT_v2.json').read_text())
    assert gate['status']=='PASS_FORMATTER_AND_SIX_UNTRACED_NATIVE_FIXTURES'
    assert gate['worker_sha256']==sha(ROOT/'native_formal_010_v2.py')
    files=[ROOT/'native_formal_010_v2.py',ROOT/'retention_010_v2.py',ROOT/'formal_queue_010_v2.py',ROOT/'PROTOCOL_v2.md',F/'bind_native_009.py',F/'pdns_native_009.py',Q/'native_interface_fix_008/native_fixes_008.py',S/'native_preflight_007.py',S/'com_verify_007',S/'traces_A/VERIFIED_MANIFEST.json',S/'traces_A/base_oracle.bin',S/'native_common/READY.json',Path('/mnt/zimdb-oldroot/usr/sbin/named'),Path('/mnt/zimdb-oldroot/usr/sbin/pdns_server'),Path('/mnt/zimdb-oldroot/usr/lib/x86_64-linux-gnu/libldns.so.3')]
    freeze={str(p):sha(p) for p in files}
    freeze_path=ROOT/'SOURCE_FREEZE_v2.json'
    if freeze_path.exists():assert json.loads(freeze_path.read_text())==freeze
    else:save(freeze_path,freeze)
    plan=[]
    for count in [10000,100000,500000,1000000]:
        for op in ['insert','delete','modify']:
            for rep in [1,2,3]:
                for engine in (['bind','pdns'] if rep%2 else ['pdns','bind']):
                    plan.append(dict(engine=engine,operation=op,count=count,repetition=rep,tag=f'{engine}.{op}.{count}.r{rep}.v2'))
    assert len(plan)==72
    pp=ROOT/'PLAN_v2.json'
    if pp.exists():assert json.loads(pp.read_text())==plan
    else:save(pp,plan)
    rows=json.loads((ROOT/'RESULT_ROWS_v2.json').read_text()) if (ROOT/'RESULT_ROWS_v2.json').exists() else []
    for index,item in enumerate(plan):
        tag=item['tag'];folder=ROOT/'cases'/tag
        if any(r['case']==str(folder) for r in rows):continue
        assert all(sha(Path(path))==h for path,h in freeze.items()),'source freeze mismatch'
        if not (folder/'RESULT.json').exists():
            assert not folder.exists(),'incomplete case must be investigated, not silently retried'
            state('RUNNING_CASE',index=index,total=72,completed=len(rows),item=item)
            argv=['taskset','-c','0-7',sys.executable,ROOT/'native_formal_010_v2.py','--engine',item['engine'],'--op',item['operation'],'--count',str(item['count']),'--rep',str(item['repetition']),'--tag',tag]
            result=run(argv,tag)
            save(folder/'COMMAND.json',result)
            assert result['exit_status']==0 and not result.get('timed_out'),result
        else:assert json.loads((folder/'COMMAND.json').read_text())['exit_status']==0
        row=json.loads((folder/'RESULT.json').read_text());assert row['status']=='PASS_FULL_COM_UNTRACED_FORMAL_NATIVE'
        packpath=ROOT/'retention'/(tag+'.pack.json')
        if not packpath.exists():
            state('PACKING_EVIDENCE_OUTSIDE_TIMING',completed=len(rows),item=item)
            result=run([sys.executable,ROOT/'retention_010_v2.py','pack',tag],tag+'.pack');assert result['exit_status']==0 and not result.get('timed_out'),result
        packed=json.loads(packpath.read_text())
        cleanup=ROOT/'retention'/(tag+'.cleanup.json')
        state('WAIT_D_ALL_FILES_ACK',completed=len(rows),item=item,pack=packed)
        while not cleanup.exists():time.sleep(10)
        proof=json.loads(cleanup.read_text());assert proof['status']=='PASS_D_VERIFIED_NEW_GENERATED_CASE_MANIFEST_ONLY_CLEANUP'
        row['retention_status']='PASS_D_ARCHIVE_AND_ALL_PAYLOAD_HASHES';row['D_case']=proof['D_case'];row['D_archive']=proof['D_archive']
        rows.append(row);save(ROOT/'RESULT_ROWS_v2.json',rows)
        state('CASE_ACCEPTED',completed=len(rows),total=72,last=row)
    assert len(rows)==72
    state('COMPLETE_72_VALID_FULL_COM_NATIVE_FORMAL',completed=72,total=72)
    print(json.dumps({'status':'COMPLETE_72_VALID_FULL_COM_NATIVE_FORMAL','rows':72}),flush=True)
if __name__=='__main__':
    try:main()
    except BaseException:
        save(ROOT/'QUEUE_ERROR_v2.json',dict(traceback=traceback.format_exc(),epoch=time.time()));state('EXECUTION_ERROR_REQUIRES_INVESTIGATION');raise
