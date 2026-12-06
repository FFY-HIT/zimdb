"""Frozen matched ablation. All valid repetitions retained; exact recovery validation."""
from pathlib import Path
import argparse,fcntl,hashlib,json,os,random,statistics,subprocess,time,traceback
HERE=Path(__file__).resolve().parent
Q=HERE.parent
IMAGE=Q/'delivery_raw006_com1/com.zim'
BINARY=HERE/'NATIVE_007_C'
TRACE=HERE/'traces_A'
POLICIES=['set_budgeted','set_no_deferral','set_eager','set_no_hysteresis']
OPS=['insert','delete','modify']
COUNTS=[10000,100000,500000,1000000]
def put(path,data):
    tmp=path.with_suffix(path.suffix+'.tmp');tmp.write_text(json.dumps(data,indent=2)+'\n');tmp.replace(path)
def read(path):return json.loads(path.read_text())
def sha(path):
    with path.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def timed(argv,folder):
    out=folder/'update.stdout';err=folder/'update.stderr';start=time.monotonic()
    with out.open('wb') as a,err.open('wb') as b:
        p=subprocess.Popen(list(map(str,argv)),stdout=a,stderr=b)
        pid,status,usage=os.wait4(p.pid,0);p.returncode=os.waitstatus_to_exitcode(status)
    seconds=time.monotonic()-start
    receipt=dict(argv=list(map(str,argv)),pid=pid,wall_seconds=seconds,exit_status=p.returncode,stdout=out.read_text(),stderr=err.read_text(),peak_rss_bytes=usage.ru_maxrss*1024,user_seconds=usage.ru_utime,system_seconds=usage.ru_stime)
    put(folder/'MEASUREMENT.json',receipt);return receipt
def verify(folder,trace,policy,count):
    prod=['taskset','-c','0-7',BINARY,'stable-recover','--image',IMAGE,'--overlay',folder/'overlay','--policy',policy,'--state-out','/dev/stdout']
    cons=['taskset','-c','0-7',HERE/'com_verify_007','verify',TRACE/'base_oracle.bin',trace]
    with (folder/'recovery.stderr').open('wb') as e1,(folder/'exact_verify.stdout').open('wb') as out,(folder/'exact_verify.stderr').open('wb') as e2:
        p1=subprocess.Popen(list(map(str,prod)),stdout=subprocess.PIPE,stderr=e1)
        p2=subprocess.Popen(list(map(str,cons)),stdin=p1.stdout,stdout=out,stderr=e2);p1.stdout.close()
        c2=p2.wait(timeout=7200);c1=p1.wait(timeout=60)
    receipt=dict(producer=list(map(str,prod)),consumer=list(map(str,cons)),producer_exit_status=c1,consumer_exit_status=c2,producer_stderr=(folder/'recovery.stderr').read_text(),consumer_stdout=(folder/'exact_verify.stdout').read_text(),consumer_stderr=(folder/'exact_verify.stderr').read_text())
    put(folder/'VALIDATION_COMMAND.json',receipt)
    assert c1==c2==0,receipt
    proof=json.loads(receipt['consumer_stdout']);assert proof['status']=='PASS_EXACT_TOUCHED_OWNER_MULTISET'
    assert proof['committed_batches']==count//100
    native=[json.loads(line) for line in receipt['consumer_stderr'].splitlines() if line.startswith('{')]
    assert len(native)==1 and native[0]['metrics']['durable_commits']==count//100,receipt
    return proof
def identical(a,b):
    compared=0
    with a.open('rb') as x,b.open('rb') as y:
        while True:
            u=x.read(4<<20);v=y.read(4<<20)
            if u!=v:return False,compared
            compared+=len(u)
            if not u:return True,compared

def run_one(cohort,cell,policy,rep,freeze,refs):
    op=cell['operation'];count=cell['count'];trace=TRACE/cell['trace'];folder=cohort/f'{op}.{count}.{policy}.r{rep}'
    folder.mkdir(exist_ok=True)
    if (folder/'RESULT.json').exists():
        row=read(folder/'RESULT.json');assert row['binary_sha256']==freeze['binary_sha256'] and row['trace_sha256']==cell['trace_sha256'];assert sha(folder/'overlay/operations.zlog')==row['journal_sha256'];return row
    assert sha(trace)==cell['trace_sha256']
    put(folder/'INPUT.json',dict(cell=cell,policy=policy,repetition=rep,**freeze))
    if (folder/'MEASUREMENT.json').exists():measurement=read(folder/'MEASUREMENT.json')
    else:
        assert not (folder/'overlay').exists(),'unmeasured partial output; retain and explicitly recover before retry'
        assert os.statvfs(HERE).f_bavail*os.statvfs(HERE).f_frsize>2_000_000_000,'disk headroom'
        measurement=timed(['taskset','-c','0-7',BINARY,'stable-crud','--image',IMAGE,'--trace',trace,'--out',folder/'overlay','--policy',policy,'--explicit-boundaries','1'],folder)
    assert measurement['exit_status']==0 and measurement['stderr']=='',measurement
    native=json.loads(measurement['stdout']);m=native['metrics']
    assert m['updates']==count*(2 if op=='modify' else 1) and m['durable_commits']==count//100
    assert len([n for n in m['owner_shard_counts'] if n])==64
    if policy=='set_budgeted':assert m['rebase_work_bytes']<=4*m['mutation_charge_bytes'] and m['layout_work_bytes']<=m['layout_credit_deposited']
    reference_key=f'{op}:{count}:{policy}'
    reference=refs.get(reference_key) if cohort.name.startswith('formal') else None
    if reference and reference['case']!=str(folder):
        equality_started=time.monotonic();ok,compared=identical(folder/'overlay/operations.zlog',Path(reference['case'])/'overlay/operations.zlog')
        assert ok,'replicate journal differs from exact-recovered reference'
        proof=reference['proof'];recovery_seconds=None;validation_method='EXACT_BYTE_IDENTICAL_TO_RECOVERED_SAME_ARM_REFERENCE'
        put(folder/'VALIDATION_IDENTITY.json',dict(method=validation_method,reference_case=reference['case'],equal=True,bytes_compared=compared,seconds=time.monotonic()-equality_started,not_another_recovery_execution=True))
    else:
        recovery_start=time.monotonic();proof=verify(folder,trace,policy,count);recovery_seconds=time.monotonic()-recovery_start;validation_method='ACTUAL_RECOVERY_EXACT_ALL_TOUCHED_OWNER_MULTISET'
        refs[reference_key]=dict(case=str(folder),proof=proof)
        if cohort.name.startswith('formal'):put(cohort/'REFERENCE_VALIDATIONS.json',refs)
    if policy=='set_budgeted':assert m['materialization_work_bytes']+m['rebase_work_bytes']<=2*m['materialization_first_base_bytes']+4*m['assignment_charge_bytes']
    assert proof['owners']==cell['owners']==m['loaded_owners']
    row=dict(status='PASS',engine='zimdb',operation=op,count=count,policy=policy,repetition=rep,**freeze,trace_sha256=cell['trace_sha256'],wall_seconds=measurement['wall_seconds'],native_seconds=native['seconds'],recovery_exact_check_seconds=recovery_seconds,peak_rss_bytes=measurement['peak_rss_bytes'],metrics=m,exact_validation=proof,validation_method=validation_method,journal_bytes=(folder/'overlay/operations.zlog').stat().st_size,journal_sha256=sha(folder/'overlay/operations.zlog'),case=str(folder))
    put(folder/'RESULT.json',row);return row
def summarize(rows):
    groups={}
    for row in rows:groups.setdefault((row['operation'],row['count'],row['policy']),[]).append(row)
    out=[]
    for (op,n,p),group in sorted(groups.items()):
        a=[r['wall_seconds'] for r in group]
        out.append(dict(operation=op,count=n,policy=p,repetitions=len(a),mean_seconds=statistics.mean(a),sample_sd_seconds=statistics.stdev(a) if len(a)>1 else None,mean_reorganization_bytes=statistics.mean(r['metrics']['materialization_work_bytes']+r['metrics']['rebase_work_bytes']+r['metrics']['layout_work_bytes'] for r in group),recovery_executions=sum(r['recovery_exact_check_seconds'] is not None for r in group),mean_recovery_exact_check_seconds=statistics.mean(r['recovery_exact_check_seconds'] for r in group if r['recovery_exact_check_seconds'] is not None),values=a))
    return out
def main():
    parser=argparse.ArgumentParser();parser.add_argument('--preflight',action='store_true');parser.add_argument('--run',action='store_true');args=parser.parse_args();assert args.preflight!=args.run
    manifest=read(TRACE/'VERIFIED_MANIFEST.json');assert manifest['status']=='PASS_GENERATED_FULL_COM_COMMON_TRACES'
    with (Q/'EXPERIMENT.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        os.environ['LD_LIBRARY_PATH']='/mnt/zimdb-oldroot/usr/lib/x86_64-linux-gnu'
        freeze=dict(binary_sha256=sha(BINARY),image_sha256=sha(IMAGE),source_sha256=manifest['source_sha256'],manifest_sha256=sha(TRACE/'VERIFIED_MANIFEST.json'),cores='0-7',timing_scope='fresh process and pristine overlay from same immutable COM; one whole-image digest before cohort, no per-cell OS cache conditioning/certification; parsing, mutations, sync and teardown included; recovery and exact readback separately timed')
        assert freeze['image_sha256']=='d726055f2490c8e646a017d3fe1b6a0b36498cb392d1c1253160e80e3d8cc17e'
        cohort=HERE/('pilot_C' if args.preflight else 'formal_C');cohort.mkdir(exist_ok=True)
        if (cohort/'FREEZE.json').exists():assert read(cohort/'FREEZE.json')==freeze
        else:put(cohort/'FREEZE.json',freeze)
        if args.run:
            assert read(HERE/'pilot_C/STATUS.json')['status']=='COMPLETE_12_VALID_PILOT_NOT_FORMAL'
            assert read(HERE/'pilot_C/FREEZE.json')==freeze
        todo=[(cell,p,rep) for rep in ([1] if args.preflight else [1,2,3]) for cell in manifest['generator']['cells'] if not args.preflight or cell['count']==10000 for p in POLICIES]
        random.Random(20261204002).shuffle(todo)
        order=[dict(operation=cell['operation'],count=cell['count'],policy=p,repetition=rep) for cell,p,rep in todo]
        if (cohort/'ORDER.json').exists():assert read(cohort/'ORDER.json')==order
        else:put(cohort/'ORDER.json',order)
        if args.run:
            protocol=dict(driver_sha256=sha(Path(__file__)),verifier_sha256=sha(HERE/'com_verify_007'),source_freeze_sha256=sha(HERE/'SOURCE_FREEZE_007_C.json'),update_runs=144,actual_recoveries=48,replicate_byte_identity_checks=96,negative_pilot_B_retained=True)
            if (cohort/'PROTOCOL.json').exists():assert read(cohort/'PROTOCOL.json')==protocol
            else:put(cohort/'PROTOCOL.json',protocol)
        refs=read(cohort/'REFERENCE_VALIDATIONS.json') if (cohort/'REFERENCE_VALIDATIONS.json').exists() else {}
        rows=[]
        for cell,p,rep in todo:
            put(cohort/'STATUS.json',dict(status='RUNNING',completed=len(rows),total=len(todo),current=dict(operation=cell['operation'],count=cell['count'],policy=p,repetition=rep)))
            row=run_one(cohort,cell,p,rep,freeze,refs);rows.append(row)
            put(cohort/'RESULT_ROWS.json',rows);put(cohort/'SUMMARY.json',summarize(rows));print(json.dumps({k:row[k] for k in ['operation','count','policy','repetition','wall_seconds','status']}),flush=True)
        assert sha(IMAGE)==freeze['image_sha256'] and sha(BINARY)==freeze['binary_sha256']
        put(cohort/'STATUS.json',dict(status='COMPLETE_12_VALID_PILOT_NOT_FORMAL' if args.preflight else 'COMPLETE_144_VALID_MATCHED_ABLATIONS',completed=len(rows),total=len(todo),unchanged_base=True))
if __name__=='__main__':
    try:main()
    except Exception:
        text=traceback.format_exc();put(HERE/'CAMPAIGN_ERROR.json',dict(status='ERROR_RETAIN_ALL_OUTPUTS',traceback=text,unix=time.time()));raise
