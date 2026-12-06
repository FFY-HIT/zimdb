from pathlib import Path
import hashlib,json,os,re,shutil,subprocess,sys,time
from bench_lib import *

def pdns_config(folder,payload):
 folder=Path(folder);folder.mkdir(parents=True,exist_ok=True);(folder/'run').mkdir(exist_ok=True)
 import tempfile
 short_socket=tempfile.mkdtemp(prefix='zimdb4-pdns-',dir='/run')
 text=f'''launch=lmdb
module-dir=/mnt/zimdb-oldroot/usr/lib/x86_64-linux-gnu/pdns
lmdb-filename={payload}/pdns.lmdb
lmdb-shards=64
lmdb-map-size=131072
lmdb-sync-mode=sync
disable-syslog=yes
local-address=127.0.0.1
local-port=27111
daemon=no
guardian=no
socket-dir={short_socket}
distributor-threads=1
receiver-threads=1
reuseport=no
query-logging=no
cache-ttl=0
query-cache-ttl=0
negquery-cache-ttl=0
zone-cache-refresh-interval=0
security-poll-suffix=
primary=no
allow-axfr-ips=127.0.0.1
loglevel=6
secondary=yes
secondary-do-renotify=no
xfr-cycle-interval=1
xfr-max-received-mbytes=65536
axfr-fetch-timeout=14400
retrieval-threads=1
max-ent-entries=10000000
'''
 (folder/'pdns.conf').write_text(text);return folder
def setup_commands(system,source,origin,scratch,case,occurrences):
 scratch=Path(scratch);case=Path(case);scratch.mkdir(parents=True,exist_ok=False)
 if system=='zimdb':
  payload=scratch/'image.zim';args=[D/'bin/zimdb','build','--zone',source,'--origin',origin,'--out',payload,'--work',scratch/'work','--stats',case/'native_stats.json','--loader','program','--normalize-workers','16','--symbolic-ir','1','--direct-program','1','--borrowed-owner','1','--parallel-exceptions','1','--seed-mib','256','--streaming-assembly','1','--retire-ir','1','--ready-schedule','0','--fused-exceptions','1','--checked-flat-key','1'];config=None
 elif system=='dnsrocks':
  payload=scratch/'db';args=[P/'tools/rocks-native','build','--zone',source,'--origin',origin,'--out',payload,'--codec','snappy','--stats',case/'native_stats.json'];config=None
 elif system=='bind':
  payload=scratch/'zone.raw';args=['/mnt/zimdb-oldroot/usr/bin/named-compilezone','-i','none','-n','warn','-f','text','-F','raw','-o',payload,origin,source];config=None
 elif system=='pdns':
  payload=scratch/'db';payload.mkdir();config=pdns_config(case/'config',payload)
  args=['python3',P/'pdns_axfr_build.py','--config',config,'--source',source,'--origin',origin,'--out',case/'import','--expected-records',str(occurrences),'--source-port','27253','--server-port','27111','--timeout','10800']
 else:raise ValueError(system)
 return list(map(str,args)),payload,config
def source_reference(source,origin,folder,reuse_com=True):
 folder=Path(folder);folder.mkdir(parents=True,exist_ok=True);source=Path(source)
 if not(folder/'GOLD.json').exists():
  if reuse_com and sha(source)=='c2332fe05a7c6904f72c67c283521535fdadd2e7234d174d0de6c55e3b39a564':gold=read(R/'SOURCE_FINGERPRINT.json')
  else:gold=read(run(folder,'source_fingerprint',[P/'tools/volume-fingerprint','--zone',source,'--origin',origin],timeout=3600)['stdout'])
  put(folder/'GOLD.json',gold)
 gold=read(folder/'GOLD.json')
 if not(folder/'PROJECTION.json').exists():
  q=read(run(folder,'source_projection',[P/'tools/source-projection','--source',source],timeout=1800)['stdout']);assert q['source_records']==gold['records'] and q['source_type_counts']==gold['type_counts'] and q['source_sha256']==sha(source);put(folder/'PROJECTION.json',q)
 return gold,read(folder/'PROJECTION.json')
def validate(system,payload,config,origin,case,gold,projection):
 before=file_accounting(payload);v=Path(case)/'validation';v.mkdir(exist_ok=True);expected={k:gold[k] for k in FIELDS}
 if system=='zimdb':
  actual=read(run(v,'record_fingerprint',[R/'pipeline24/tools/fingerprint_parallel22','fingerprint','--image',payload,'--workers','16'],timeout=1800)['stdout'])
  index=read(run(v,'index',[R/'pipeline24/tools/stock16','inspect','--image',payload,'--check-index','1'],timeout=1800)['stdout']);assert index['index_check']['status']=='PASS'
 elif system=='dnsrocks':actual=read(run(v,'record_fingerprint',[P/'tools/rocks-native','fingerprint','--db',payload],timeout=3600)['stdout'])
 else:
  if system=='bind':
   wire=bytes.fromhex(projection['first_SOA_wire_hex']);soa_count=projection['source_type_counts'].get('6',0)
   if soa_count==2:expected=subtract(gold,{'records':1,'wire_bytes':len(wire),'type_counts':{'6':1},'sha256_sum_mod_2_256_le':hashlib.sha256(wire).hexdigest(),'sha256_domain1_sum_mod_2_256_le':hashlib.sha256(b'\1'+wire).hexdigest()})
   elif soa_count!=1:raise AssertionError('explicit single-zone SOA projection needed')
   producer=['/mnt/zimdb-oldroot/usr/bin/named-compilezone','-i','none','-n','warn','-f','raw','-F','text','-s','full','-o','/dev/stdout',origin,str(payload)]
  else:
   expected=subtract(gold,projection['removed_fingerprint']);producer=['/mnt/zimdb-oldroot/usr/bin/pdnsutil','--config-dir='+str(config),'zone','list',origin]
   meta=run(v,'metadata',['/mnt/zimdb-oldroot/usr/bin/pdnsutil','--config-dir='+str(config),'metadata','get',origin]);text=Path(meta['stdout']).read_text();assert ('PRESIGNED' in text and 'NSEC3PARAM' in text) if projection['raw_NSEC3_parameter_counts'] else True
   if projection['raw_NSEC3_parameter_counts']:
    combinations=[p.split() for p in projection['raw_NSEC3_parameter_counts']];params={(p[0],p[2],p[3] if len(p)==4 else '-') for p in combinations};assert len(params)==1
    a,it,salt=next(iter(params));optout=1 if any(int(p[1])&1 for p in combinations) else 0;want=f'{a} {optout} {it} {salt}'.lower();m=re.search(r'^NSEC3PARAM\s*=\s*(.+)$',text,re.M);assert m and ' '.join(m.group(1).lower().split())==want and re.search(r'^PRESIGNED\s*=\s*1\s*$',text,re.M)
  consumer=[str(P/'tools/volume-fingerprint'),'--zone','/dev/stdin','--origin',origin]
  with (v/'producer.stderr').open('wb') as e1,(v/'record_fingerprint.stdout').open('wb') as out,(v/'record_fingerprint.stderr').open('wb') as e2:
   p1=subprocess.Popen(producer,stdout=subprocess.PIPE,stderr=e1,env=env());p2=subprocess.Popen(consumer,stdin=p1.stdout,stdout=out,stderr=e2,env=env());p1.stdout.close();c2=p2.wait(timeout=7200);c1=p1.wait(timeout=15)
  put(v/'record_fingerprint.command.json',{'producer':producer,'consumer':consumer,'producer_exit_status':c1,'consumer_exit_status':c2});assert c1==c2==0;actual=read(v/'record_fingerprint.stdout')
 assert all(actual[k]==expected[k] for k in FIELDS),(system,actual,expected)
 after=file_accounting(payload);assert before['files']==after['files'],'stored data changed during verification'
 proof={'status':'PASS','source_records':gold['records'],'stored_records':actual['records'],'fingerprint':actual,'expected':expected,'normalization':'exact occurrence multiset' if system in ['zimdb','dnsrocks'] else 'duplicate closing SOA coalesced'+('; native presigned NSEC3 represented through metadata/index, ordinary/RRSIG retained' if system=='pdns' else ''),'not_a_full_DNSSEC_protocol_certification':True,'native_files_unchanged_on_readback':True}
 put(v/'RESULTS.json',proof);return before,proof
