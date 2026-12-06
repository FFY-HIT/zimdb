from pathlib import Path
import hashlib,json,os,signal,subprocess,threading,time,traceback
D=Path('/mnt/zimdb-newhost/czds_four_engine_20261202');R=Path('/mnt/zimdb-oldroot/root/zimdb-newhost-20261128');P=D/'code/adapters'
FIELDS=['records','wire_bytes','type_counts','sha256_sum_mod_2_256_le','sha256_domain1_sum_mod_2_256_le']
def sha(p):
 with Path(p).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def read(p):return json.loads(Path(p).read_text())
def put(p,x):
 p=Path(p);p.parent.mkdir(parents=True,exist_ok=True);q=p.with_suffix(p.suffix+'.tmp')
 with q.open('w') as f:json.dump(x,f,indent=2,sort_keys=True);f.write('\n');f.flush();os.fsync(f.fileno())
 os.replace(q,p)
def env():return {**os.environ,'LD_LIBRARY_PATH':'/mnt/zimdb-oldroot/usr/lib/x86_64-linux-gnu','PATH':str(P/'path')+':'+os.environ['PATH'],'GOMAXPROCS':'16','GOMEMLIMIT':'80GiB','LC_ALL':'C'}
def run(folder,label,args,timeout=1800,expected=0):
 folder=Path(folder);folder.mkdir(parents=True,exist_ok=True);a=folder/(label+'.stdout');b=folder/(label+'.stderr');start=time.time();args=list(map(str,args))
 with a.open('wb') as out,b.open('wb') as err:x=subprocess.run(args,env=env(),stdout=out,stderr=err,timeout=timeout)
 z={'argv':args,'exit_status':x.returncode,'stdout':str(a),'stderr':str(b),'started_unix':start,'ended_unix':time.time()};put(folder/(label+'.command.json'),z)
 assert x.returncode==expected,(label,x.returncode,b.read_text(errors='replace')[-3000:]);return z
def sync_tree(path):
 path=Path(path);files=[path] if path.is_file() else [p for p in path.rglob('*') if p.is_file()];dirs=[path.parent] if path.is_file() else [p for p in path.rglob('*') if p.is_dir()]+[path,path.parent]
 for p in files+dirs:
  fd=os.open(p,os.O_RDONLY|(os.O_DIRECTORY if p.is_dir() else 0))
  try:os.fsync(fd)
  finally:os.close(fd)
def tree_pids(pid):
 seen=set();todo=[pid]
 while todo:
  p=todo.pop()
  if p in seen:continue
  seen.add(p)
  try:todo += [int(x) for x in Path(f'/proc/{p}/task/{p}/children').read_text().split()]
  except (FileNotFoundError,ProcessLookupError):pass
 return seen
def measure(folder,args,payload,timeout=10800,source_sha=None):
 folder=Path(folder);folder.mkdir(parents=True,exist_ok=True);args=list(map(str,args));native_args=args;args=['/usr/bin/time','-v','-o',str(folder/'build.rusage')]+args;done=threading.Event();finish={};peak=0;rows=[];start=time.monotonic_ns();wall=time.time()
 with (folder/'build.stdout').open('wb') as out,(folder/'build.stderr').open('wb') as err:
  producer_env=env()
  if source_sha:producer_env['ZONE_SOURCE_SHA256_ATTESTATION']=source_sha
  proc=subprocess.Popen(args,stdout=out,stderr=err,env=producer_env,start_new_session=True)
  put(folder/'BUILD_STARTED.json',{'pid':proc.pid,'proc_start_ticks':Path(f'/proc/{proc.pid}/stat').read_text().split()[21],'argv':args,'started_unix':wall})
  def waiter():
   try:
    finish['exit_status']=proc.wait();finish['exit_ns']=time.monotonic_ns()
    if finish['exit_status']==0:sync_tree(payload)
    finish['durable_ns']=time.monotonic_ns()
   except BaseException:finish['error']=traceback.format_exc()
   finally:done.set()
  t=threading.Thread(target=waiter,daemon=True);t.start()
  try:
   while not done.is_set():
    if (time.monotonic_ns()-start)/1e9>timeout:raise TimeoutError('case deadline')
    if __import__('shutil').disk_usage(Path(payload).parent).free<2*(1<<30):raise RuntimeError('2GiB fresh output filesystem safety floor')
    mem=0;frame=[]
    for pid in tree_pids(proc.pid):
     try:
      text=Path(f'/proc/{pid}/status').read_text();rss=next((int(l.split()[1])*1024 for l in text.splitlines() if l.startswith('VmRSS:')),0);mem+=rss;frame.append([pid,rss])
     except (FileNotFoundError,ProcessLookupError):pass
    peak=max(peak,mem);rows.append({'elapsed_ns':time.monotonic_ns()-start,'RSS_bytes':mem,'processes':frame});done.wait(.002)
  except BaseException:
   try:os.killpg(proc.pid,signal.SIGTERM);proc.wait(timeout=10)
   except BaseException:
    try:os.killpg(proc.pid,signal.SIGKILL)
    except ProcessLookupError:pass
   raise
  finally:t.join(timeout=15)
 result={'argv':args,**finish,'started_unix':wall,'ended_unix':time.time(),'T_build_seconds':(finish['durable_ns']-start)/1e9,'producer_seconds':(finish['exit_ns']-start)/1e9,'extra_fsync_seconds':(finish['durable_ns']-finish['exit_ns'])/1e9,'sampled_tree_peak_RSS_bytes':peak,'RSS_sample_interval_seconds':.002,'RSS_scope':'simultaneous sum of producer and all live descendants, excludes observer; shared mappings may be counted more than once','stdout':str(folder/'build.stdout'),'stderr':str(folder/'build.stderr')}
 valid=finish.get('exit_status')==0 and 'durable_ns' in finish and 'error' not in finish
 result['status']='PASS_MEASUREMENT_PENDING_CONTENT_CHECK' if valid else 'FAILED_NO_VALID_DURABLE_BUILD'
 if not valid:result['failed_elapsed_seconds']=result['T_build_seconds'];result['T_build_seconds']=None
 rusage=(folder/'build.rusage').read_text(errors='replace');import re
 m=re.search(r'Maximum resident set size \(kbytes\): (\d+)',rusage);result['rusage_max_descendant_RSS_bytes']=int(m.group(1))*1024 if m else None
 result['peak_RSS_estimate_bytes']=max(peak,result['rusage_max_descendant_RSS_bytes'] or 0)
 result['peak_RSS_estimate_scope']='max(2ms simultaneous process-tree RSS sample,wait4 maximum descendant RSS); not an exact simultaneous-tree high-water mark'
 result['native_argv']=native_args
 put(folder/'RSS_SAMPLES.json',rows);put(folder/'MEASUREMENT.json',result)
 assert valid,finish
 return result
def subtract(a,b):
 r={k:a[k] for k in FIELDS};r['records']-=b['records'];r['wire_bytes']-=b['wire_bytes'];r['type_counts']={k:v-b.get('type_counts',{}).get(k,0) for k,v in a['type_counts'].items()};r['type_counts']={k:v for k,v in r['type_counts'].items() if v}
 for k in FIELDS[3:]:r[k]=((int.from_bytes(bytes.fromhex(a[k]),'little')-int.from_bytes(bytes.fromhex(b[k]),'little'))%(1<<256)).to_bytes(32,'little').hex()
 return r
def file_accounting(payload):
 payload=Path(payload);paths=[payload] if payload.is_file() else sorted(p for p in payload.rglob('*') if p.is_file());result=[]
 for p in paths:
  n=p.name;diagnostic=n in ['LOG','LOCK'] or n.startswith('LOG.old.') or n.endswith('-lock');s=p.stat()
  result.append({'path':str(p),'bytes':s.st_size,'allocated_bytes':s.st_blocks*512,'sha256':sha(p) if not diagnostic else None,'diagnostic':diagnostic})
 return {'files':result,'native_bytes':sum(x['bytes'] for x in result if not x['diagnostic']),'directory_bytes':sum(x['bytes'] for x in result),'allocated_bytes':sum(x['allocated_bytes'] for x in result)}
