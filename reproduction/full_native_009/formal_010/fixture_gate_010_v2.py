from pathlib import Path
import hashlib,json,os,subprocess,sys,time,traceback
import formal_queue_010_v2 as supervisor
ROOT=Path('/mnt/zimdb-newhost/rule-loader-006/full_native_009/formal_010')
def save(p,d):p.write_text(json.dumps(d,indent=2)+'\n')
def main():
    worker=ROOT/'native_formal_010_v2.py';rows=[]
    source_sha=hashlib.sha256(worker.read_bytes()).hexdigest()
    jobs=[('formatter_v2',['--formatter-gate'])]+[(f'fixture_{e}_{o}_v2',['--engine',e,'--op',o,'--fixture','--tag',f'fixture_{e}_{o}_v2']) for e in ['pdns','bind'] for o in ['insert','delete','modify']]
    save(ROOT/'FIXTURE_GATE_STATE_v2.json',{'phase':'RUNNING','pid':os.getpid(),'worker_sha256':source_sha})
    for name,args in jobs:
        argv=['taskset','-c','0-7',sys.executable,str(worker)]+args
        record=supervisor.run(argv,name,timeout=3600);record['name']=name
        save(ROOT/(name+'.EXIT.json'),record);rows.append(record)
        assert record['exit_status']==0 and not record['timed_out'],record
        save(ROOT/'FIXTURE_GATE_STATE_v2.json',{'phase':'RUNNING','completed':len(rows),'total':7,'pid':os.getpid()})
    assert hashlib.sha256(worker.read_bytes()).hexdigest()==source_sha
    result={'status':'PASS_FORMATTER_AND_SIX_UNTRACED_NATIVE_FIXTURES','worker_sha256':source_sha,'fixture_gate_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),'rows':rows,'formal_rows_added':0}
    save(ROOT/'FIXTURE_GATE_RESULT_v2.json',result);save(ROOT/'FIXTURE_GATE_STATE_v2.json',{'phase':'COMPLETE','completed':7,'total':7});print(json.dumps(result),flush=True)
if __name__=='__main__':
    try:main()
    except BaseException:
        save(ROOT/'FIXTURE_GATE_ERROR_v2.json',{'traceback':traceback.format_exc()});raise
