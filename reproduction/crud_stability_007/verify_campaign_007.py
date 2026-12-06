"""Repeatable local receipt gate. Exit 2 = observed partial scope, NOT full PASS."""
from pathlib import Path
import argparse,hashlib,json,subprocess,sys
HERE=Path(__file__).resolve().parent
def read(p):return json.loads(p.read_text(encoding='utf-8-sig'))
def sha(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def main():
    p=argparse.ArgumentParser();p.add_argument('--admission',action='store_true');args=p.parse_args();ev=HERE/'evidence_current'
    admission=read(ev/'NATIVE_PREFLIGHT_STATUS.json');ar=admission['rows'];assert len(ar)==9
    bad=[dict(engine=r['engine'],operation=r['operation'],status=r['status'],case=r['case']) for r in ar if not r['status'].startswith('PASS')]
    out=dict(status='PASS_NATIVE_INTERFACES' if not bad else 'OBSERVED_NATIVE_INTERFACE_FAILURES_NOT_A_TIMING_WIN',rows=9,failed=bad)
    if not args.admission:
        a=subprocess.run([sys.executable,str(HERE/'analyze_crud_007.py')],capture_output=True,text=True);assert a.returncode==0,a.stderr
        result=read(HERE/'ANALYSIS_007.json');out['analysis_stdout']=a.stdout
        missing=[]
        for engine in ['bind','pdns','dnsrocks']:
            path=ev/('native_'+engine+'_007')/'RESULT_ROWS.json';rows=read(path) if path.exists() else []
            keys={(r.get('operation'),r.get('count'),r.get('repetition')) for r in rows if r.get('status')=='PASS'}
            wanted={(op,n,rep) for op in ['insert','delete','modify'] for n in [10000,100000,500000,1000000] for rep in [1,2,3]}
            if keys!=wanted:missing.append(dict(engine=engine,valid_runs=len(keys),missing_runs=len(wanted-keys)))
        out['missing_full_native_runs']=missing;out['constructed_pressure_complete']=result['pressure_complete']
        r=HERE.parent;paths=[r/'candidate_source/native_zone.cpp',r/'DIFF_FILE.patch',r/'VERIFICATION.txt',r/'ROLLBACK.sh']
        out['four_roles']=[dict(path=str(q.resolve()),sha256=sha(q),bytes=q.stat().st_size) for q in paths]
        tx=read(HERE/'TRANSACTION_C_RESULT.json');assert tx['modified_main_sha256']==sha(paths[0]);assert tx['original_main_sha256']==tx['restored_main_sha256']
        original=r.parents[0]/'joint-selection-20261129/whole-zone-certified-20261129/segmentation-dp-com-20261129/candidate_source/native_zone.cpp'
        assert sha(original)==tx['original_main_sha256'];out['unchanged_original']=dict(path=str(original.resolve()),sha256=sha(original))
        out['transaction_behaviors']=tx['behaviors'];out['status']='PASS_COMPLETE_REQUESTED_CRUD_MATRIX' if not missing and not bad and result['pressure_complete'] else 'PARTIAL_OBSERVED_RESULTS_WITH_CONCRETE_GAPS_NOT_FULL_PASS'
    dest=HERE/('NATIVE_INTERFACE_GATE.json' if args.admission else 'FULL_CONTRACT_GATE.json');dest.write_text(json.dumps(out,indent=2,ensure_ascii=False)+'\n');print(json.dumps(out,ensure_ascii=False))
    return 0 if out['status'].startswith('PASS') else 2
if __name__=='__main__':raise SystemExit(main())
