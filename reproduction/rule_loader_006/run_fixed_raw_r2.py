"""Resume exactly the first unfinished native repetition, then stop at its boundary.
Producer, limits, measurement, validator and archive functions remain frozen.
"""
from pathlib import Path
import importlib.util,json,os,fcntl,hashlib,shutil,time,traceback
Q=Path('/mnt/zimdb-newhost/rule-loader-006');S=Q/'raw_r2_control';S.mkdir(exist_ok=False)
spec=importlib.util.spec_from_file_location('raw006_resume',Q/'run_raw_campaign_resume_safe.py');m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
lock=(Q/'EXPERIMENT.lock').open('a');fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
def put(name,x):m.put(S/name,x)
put('STARTED.json',{'pid':os.getpid(),'unix':time.time(),'fixed_cell':['com','pdns',2],'native_binary_sha256':m.sha(m.BIN),'harness_sha256':m.sha(Q/'run_raw_campaign_resume_safe.py'),'producer_and_measurement_unchanged':True})
try:
 m.preflight_previous_groups()
 assert m.read(m.OUT/'ADMISSION_PASS.json')['binary_sha256']==m.sha(m.BIN)
 rows=m.read(m.OUT/'RESULT_ROWS.json')
 assert any(r['zone']=='com' and r['engine']=='pdns' and r['rep']==1 and r['status']=='PASS' for r in rows)
 assert not any(r['zone']=='com' and r['engine']=='pdns' and r['rep']==2 for r in rows),'reuse recorded r2 result, do not duplicate'
 prior=next(r for r in rows if r['zone']=='com' and r['engine']=='pdns' and r['rep']==1 and r['status']=='PASS')
 trace=m.read(Path(prior['case'])/'RSS_COMPACTION.json')['original']['bytes']
 need=prior['native_bytes']+trace+m.FLOOR
 assert shutil.disk_usage(Q).free>need,('pre-timing capacity check',shutil.disk_usage(Q).free,need)
 row=m.one('com','pdns',2)
 rows=m.read(m.OUT/'RESULT_ROWS.json');passed={(r['zone'],r['engine'],r['rep']) for r in rows if r['status']=='PASS'}
 result={'status':'COMPLETE_FIXED_CELL' if row['status']=='PASS' else 'STOPPED_WITH_RECORDED_CASE_ERROR','pid':os.getpid(),'fixed_cell':['com','pdns',2],'row':row,'valid_cells':len(passed),'total_cells':120,'next_fixed_cell':['com','pdns',3],'unix':time.time(),'no_new_native_timer_active':True}
 put('RESULT.json',result);m.put(m.OUT/'STATUS.json',result)
 assert row['status']=='PASS','first unfinished retention/error must be corrected before another timer'
except BaseException:
 put('ERROR.json',{'status':'STOPPED_WITH_RECORDED_ERROR','error':traceback.format_exc(),'pid':os.getpid(),'unix':time.time()})
 raise
