"""Independent local receipt/statistics/RSS verification, without DB blob claims."""
from pathlib import Path, PurePosixPath
import collections, gzip, hashlib, io, json, math, os, re, statistics, sys, tarfile, time

P=Path(__file__).resolve().parent
DEST_NORMAL=P/'evidence_raw006_complete1'
# Same directory, Windows extended namespace only. Do not relocate the evidence.
DEST=Path('\\\\?\\'+str(DEST_NORMAL)) if os.name=='nt' else DEST_NORMAL
FIELDS=['records','wire_bytes','type_counts','sha256_sum_mod_2_256_le','sha256_domain1_sum_mod_2_256_le']

def sha(path):
    with Path(path).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()

def read(path):return json.loads(Path(path).read_text(encoding='utf-8-sig'))

def put(path,value):
    with Path(path).open('x',encoding='utf-8') as f:
        json.dump(value,f,ensure_ascii=False,indent=2);f.write('\n')

def local(remote):
    rel=PurePosixPath('remote/'+str(remote).lstrip('/'))
    assert '..' not in rel.parts and not rel.is_absolute()
    return DEST.joinpath(*rel.parts)

def array_items(stream,chunk=1<<18):
    """Bounded incremental decoder for the actual JSON array-of-RSS-frames."""
    decoder=json.JSONDecoder();buf='';pos=0;eof=False
    def refill():
        nonlocal buf,pos,eof
        more=stream.read(chunk)
        buf=buf[pos:]+more;pos=0;eof=not more
    def skip():
        nonlocal pos
        while True:
            while pos<len(buf) and buf[pos].isspace():pos+=1
            if pos<len(buf) or eof:return
            refill()
    refill();skip();assert pos<len(buf) and buf[pos]=='[';pos+=1;first=True
    while True:
        skip()
        assert pos<len(buf),'unterminated RSS array'
        if buf[pos]==']':
            pos+=1;skip();assert pos==len(buf) and eof,'trailing JSON after RSS array';return
        if not first:
            assert buf[pos]==',';pos+=1;skip()
        while True:
            try:value,end=decoder.raw_decode(buf,pos);pos=end;break
            except json.JSONDecodeError:
                assert not eof and len(buf)-pos<8<<20,'malformed/oversize RSS frame'
                refill()
        first=False
        yield value
        if pos>chunk:buf=buf[pos:];pos=0

def self_test():
    values=[{'RSS_bytes':i,'elapsed_ns':i*2000000,'processes':[[7,i]],'text':'上下文'} for i in range(100)]
    for indent in [None,2]:
        for chunk in [7,41,4096]:assert list(array_items(io.StringIO(json.dumps(values,ensure_ascii=False,indent=indent)),chunk))==values
    assert list(array_items(io.StringIO(' [ ] \n'),7))==[]
    print('PASS_INCREMENTAL_JSON_RSS_DECODER_7_UNIT_CASES',flush=True)

def subtract(a,b):
    r={k:a[k] for k in FIELDS};r['records']-=b['records'];r['wire_bytes']-=b['wire_bytes']
    r['type_counts']={k:v-b.get('type_counts',{}).get(k,0) for k,v in a['type_counts'].items()}
    r['type_counts']={k:v for k,v in r['type_counts'].items() if v}
    for k in FIELDS[3:]:r[k]=((int.from_bytes(bytes.fromhex(a[k]),'little')-int.from_bytes(bytes.fromhex(b[k]),'little'))%(1<<256)).to_bytes(32,'little').hex()
    return r

def verify():
    receipt=read(P/'EXPORT_RAW006_COMPLETE1_RESULT.json');archive=P/'EXPORT_RAW006_COMPLETE1.tar.xz'
    assert archive.stat().st_size==receipt['bytes'] and sha(archive)==receipt['sha256']
    with tarfile.open(archive,'r:xz') as tar:
        manifest=json.load(tar.extractfile('EXPORT_MANIFEST.json'))
    expected={e['archive_name']:e for e in manifest['files']}
    assert len(expected)==len(manifest['files'])==receipt['payload_files']
    if '--resume-extraction' in sys.argv:
        assert DEST.is_dir(), 'resume must reuse the retained failed-extraction directory'
    else:DEST.mkdir(exist_ok=False)
    seen=set()
    with tarfile.open(archive,'r:xz') as tar:
        for member in tar:
            assert member.isfile()
            rel=PurePosixPath(member.name);assert not rel.is_absolute() and '..' not in rel.parts
            assert member.name not in seen;seen.add(member.name)
            if member.name!='EXPORT_MANIFEST.json':assert member.name in expected and member.size==expected[member.name]['bytes']
            dst=DEST.joinpath(*rel.parts);dst.parent.mkdir(parents=True,exist_ok=True)
            if '--resume-extraction' in sys.argv and dst.exists():
                if member.name=='EXPORT_MANIFEST.json':assert read(dst)==manifest
                else:assert dst.stat().st_size==expected[member.name]['bytes'] and sha(dst)==expected[member.name]['sha256']
                continue
            with tar.extractfile(member) as inp,dst.open('xb') as out:
                while block:=inp.read(1<<20):out.write(block)
    assert seen==set(expected)|{'EXPORT_MANIFEST.json'}
    for name,e in expected.items():
        dst=DEST.joinpath(*PurePosixPath(name).parts)
        assert dst.stat().st_size==e['bytes'] and sha(dst)==e['sha256']
    assert sha(DEST/'EXPORT_MANIFEST.json')==receipt['manifest_sha256']
    q='/mnt/zimdb-newhost/rule-loader-006';d='/mnt/zimdb-newhost/czds_four_engine_20261202'
    rows=read(local(q+'/raw_campaign_006/RESULT_ROWS.json'));good={}
    for r in rows:
        if r['status']=='PASS' and not r.get('admission'):
            k=(r['zone'],r['engine'],r['rep']);assert k not in good;good[k]=r
    zones=['fage','tickets','channel','africa','casa','center','casino','store','net','com'];engines=['zimdb','bind','pdns','dnsrocks']
    assert set(good)=={(z,e,rep) for z in zones for e in engines for rep in [1,2,3]}
    native_summary=[];rss_checks=[];pressure=[];case_checks=[]
    for key,r in good.items():
        c=str(r['case']);m=read(local(c+'/MEASUREMENT.json'));v=read(local(c+'/validation/RESULTS.json'))
        assert m['exit_status']==0 and m['T_build_seconds']==r['load_seconds'] and m['peak_RSS_estimate_bytes']==r['peak_RSS_bytes']
        assert m['peak_RSS_estimate_bytes']==max(m['sampled_tree_peak_RSS_bytes'],m['rusage_max_descendant_RSS_bytes'] or 0)
        ru=local(c+'/build.rusage').read_text(encoding='utf-8',errors='replace')
        assert int(re.search(r'Maximum resident set size \(kbytes\): (\d+)',ru).group(1))*1024==m['rusage_max_descendant_RSS_bytes']
        assert v['status']=='PASS' and all(v['fingerprint'][f]==v['expected'][f] for f in FIELDS)
        gold=read(local(d+'/sources/'+r['zone']+'/GOLD.json'));projection=read(local(d+'/sources/'+r['zone']+'/PROJECTION.json'))
        assert gold['records']==r['source_records'] and projection['source_sha256']==r['source_sha256']
        expected_sem={k:gold[k] for k in FIELDS}
        if r['engine']=='pdns':expected_sem=subtract(gold,projection['removed_fingerprint'])
        elif r['engine']=='bind' and projection['source_type_counts'].get('6',0)==2:
            wire=bytes.fromhex(projection['first_SOA_wire_hex'])
            expected_sem=subtract(gold,dict(records=1,wire_bytes=len(wire),type_counts={'6':1},sha256_sum_mod_2_256_le=hashlib.sha256(wire).hexdigest(),sha256_domain1_sum_mod_2_256_le=hashlib.sha256(b'\1'+wire).hexdigest()))
        assert all(v['fingerprint'][f]==expected_sem[f] for f in FIELDS)
        files=read(local(c+'/native_FILE_MANIFEST.json'))
        def diagnostic(name):return name in ['LOG','LOCK'] or name.startswith('LOG.old.') or name.endswith('-lock')
        assert sum(f['bytes'] for f in files if not diagnostic(PurePosixPath(f['path']).name))==r['native_bytes']
        if r.get('recovery_event'):
            event=read(local(r['recovery_event']));assert sha(local(r['recovery_event']))==r['recovery_event_sha256']
            assert event['no_new_native_timer'] and event['original_measured_seconds']==r['load_seconds']
            for pin in event['immutable_inputs']:assert sha(local(pin['path']))==pin['sha256']
            a=read(local(event['archive']));assert sha(local(event['archive']))==event['archive_sha256']
        else:
            ret=read(local(c+'/native_RETENTION.json'));assert ret['restored_and_hashed_every_file'] and ret['all_files_including_diagnostics']
            a=read(local(ret['archive']))
        assert a['status']=='PASS_FULL_FILESYSTEM_RESTORE_AND_ALL_FILE_HASHES'
        assert [(f['path'],f['bytes'],f['sha256']) for f in files]==[(f['path'],f['bytes'],f['sha256']) for f in a['files']]
        cleanup=read(local(c+'/CHILD_CLEANUP.json'));assert cleanup['empty'] and not cleanup['after_pids']
        cg=read(local(c+'/CGROUP.json'));assert int(cg['memory_max'])==112*(1<<30)
        events=dict(line.split() for line in cg['events'].splitlines());assert int(events['oom_kill'])==0
        if int(events.get('max',0)):pressure.append(dict(cell=key,events=events,memory_peak=int(cg['memory_peak'])))
        trace=local(c+'/RSS_SAMPLES.json');opener=open
        if not trace.exists():trace=local(c+'/RSS_SAMPLES.json.gz');opener=gzip.open
        assert trace.exists()
        count=0;peak=0;last=None;maximum_gap=0;first=None
        with opener(trace,'rt',encoding='utf-8') as stream:
            for frame in array_items(stream):
                assert frame['RSS_bytes']==sum(x[1] for x in frame['processes'])
                elapsed=frame['elapsed_ns'];assert last is None or elapsed>=last
                if last is not None:maximum_gap=max(maximum_gap,elapsed-last)
                if first is None:first=elapsed
                last=elapsed;peak=max(peak,frame['RSS_bytes']);count+=1
        assert peak==m['sampled_tree_peak_RSS_bytes']
        rss_checks.append(dict(cell=key,frames=count,peak_RSS_bytes=peak,max_gap_ns=maximum_gap,mean_gap_ns=(last-first)/(count-1) if count>1 else None))
        case_checks.append(dict(cell=key,measurement_exit=0,receipt_fingerprints_match_source_projection=True,retention_manifest_matches=True,RSS_samples_reparsed=True,all_native_blobs_independently_local_decoded=False))
        print(json.dumps(dict(case=key,frames=count,verified=True)),flush=True)
    for z in zones:
        for e in engines:
            group=[good[(z,e,i)] for i in [1,2,3]]
            assert len({v['source_sha256'] for v in group})==1
            native_summary.append(dict(zone=z,engine=e,n=3,means={k:statistics.mean(v[k] for v in group) for k in ['load_seconds','peak_RSS_bytes','native_bytes']},sample_sds={k:statistics.stdev(v[k] for v in group) for k in ['load_seconds','peak_RSS_bytes','native_bytes']}))
    write_path=P/'RAW006_COMPLETE_LOCAL_VERIFICATION.json'
    result=dict(status='PASS_ALL_EXPORTED_PAYLOAD_HASHES_120_MEASUREMENTS_PROJECTIONS_RETENTION_RECEIPTS_AND_RSS_REPARSED',valid_cells=120,
                payload_files=len(expected),payload_bytes=sum(e['bytes'] for e in expected.values()),native_summary=native_summary,
                RSS_checks=rss_checks,memory_pressure_cases=pressure,case_checks=case_checks,
                independent_full_zone_regeneration=False,independent_all_native_blob_local_restore=False,
                fingerprint_collision_free_proof=False,ended_unix=time.time())
    put(write_path,result);put(P/'FORMAL_SUMMARY_RAW006_COMPLETE.json',native_summary)
    print(json.dumps(dict(status=result['status'],path=str(write_path),sha256=sha(write_path)),ensure_ascii=False),flush=True)

if __name__=='__main__':
    if '--self-test' in sys.argv:self_test()
    else:verify()
