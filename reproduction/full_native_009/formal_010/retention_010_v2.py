"""Only newly generated formal_010 case evidence; D acknowledgement before unlink."""
from pathlib import Path
import argparse,fcntl,hashlib,json,os,shutil,stat,subprocess,tarfile,time
ROOT=Path('/mnt/zimdb-newhost/rule-loader-006/full_native_009/formal_010')
Q=ROOT.parents[1]
KEEP={'RESULT.json','INPUT.json','COMMAND.json','ERROR.json','PRE_RESET_OWNED_WORKSPACE_HASHES.json','PRISTINE_NATIVE_RESTORE.json','NATIVE_STREAM_READBACK.json','EXACT_VERIFY.json','D_ACK.json','CLEANUP_RECEIPT.json'}
def sha(p):
    with Path(p).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def save(p,d):p.write_text(json.dumps(d,indent=2)+'\n')
def scope(tag):
    assert tag and '/' not in tag and '..' not in tag and tag.startswith(('bind.','pdns.'))
    folder=ROOT/'cases'/tag
    assert folder.resolve().parent==(ROOT/'cases').resolve() and folder.is_dir()
    result=json.loads((folder/'RESULT.json').read_text())
    assert result['status']=='PASS_FULL_COM_UNTRACED_FORMAL_NATIVE' and result['full_COM']
    assert Path(result['case']).resolve()==folder.resolve()
    return folder
def pack(tag):
    folder=scope(tag);rows=[];skipped=[]
    command=json.loads((folder/'COMMAND.json').read_text())
    for key,name,suffix in [('stdout_path','command.stdout','.stdout'),('stderr_path','command.stderr','.stderr')]:
        source=Path(command[key]);assert source.resolve()==(ROOT/(tag+suffix)).resolve()
        destination=folder/name
        if destination.exists():assert sha(destination)==sha(source)
        else:shutil.copyfile(source,destination)
        assert destination.stat().st_size==source.stat().st_size and sha(destination)==sha(source)
    for p in sorted(folder.rglob('*')):
        assert not p.is_symlink(),str(p)
        if p.is_dir():continue
        rel=p.relative_to(folder).as_posix()
        if rel=='zone.raw':
            gate=json.loads((ROOT.parent/'BIND_FULL_SOURCE_GATE.json').read_text())
            assert os.path.samefile(p,gate['path'])
            skipped.append({'path':str(p),'kind':'hardlink_to_preserved_qualified_raw','source':gate['path'],'source_sha256':gate['sha256'],'bytes':p.stat().st_size})
        elif stat.S_ISFIFO(p.stat().st_mode):skipped.append({'path':str(p),'kind':'FIFO_no_payload'})
        else:
            assert p.is_file()
            rows.append({'relative_path':rel,'source_path':str(p),'bytes':p.stat().st_size,'sha256':sha(p),'mode':stat.S_IMODE(p.stat().st_mode),'keep_on_server':p.name in KEEP})
    meta=ROOT/'retention';meta.mkdir(exist_ok=True);spool=ROOT/'spool';spool.mkdir(exist_ok=True)
    manifest=meta/(tag+'.manifest.json')
    doc={'status':'FROZEN_GENERATED_CASE_EVIDENCE_MANIFEST','case':str(folder),'files':rows,'excluded_reproducible_or_special':skipped,'native_PDNS_workspace':'ephemeral reusable generated copy; pristine four-file archive + trace + post-state hashes retained, not a full per-case DB backup'}
    if manifest.exists():assert json.loads(manifest.read_text())==doc
    else:save(manifest,doc)
    archive=spool/(tag+'.tar.zst');assert not archive.exists()
    tmp=archive.with_suffix('.part');assert not tmp.exists()
    with tmp.open('xb') as out,(meta/(tag+'.zstd.stderr')).open('wb') as err:
        proc=subprocess.Popen(['taskset','-c','12-15','zstd','-T2','-3','-c'],stdin=subprocess.PIPE,stdout=out,stderr=err)
        try:
            with tarfile.open(fileobj=proc.stdin,mode='w|') as tar:
                for row in rows:tar.add(row['source_path'],arcname=row['relative_path'],recursive=False)
            proc.stdin.close();assert proc.wait(timeout=1800)==0
            out.flush();os.fsync(out.fileno())
        finally:
            if proc.poll() is None:proc.kill();proc.wait()
    os.replace(tmp,archive)
    result={'status':'PACKED_WAITING_D_ALL_FILE_VERIFICATION','tag':tag,'archive':str(archive),'archive_bytes':archive.stat().st_size,'archive_sha256':sha(archive),'manifest':str(manifest),'manifest_sha256':sha(manifest),'source_file_count':len(rows),'source_bytes':sum(r['bytes'] for r in rows)}
    save(meta/(tag+'.pack.json'),result);return result
def clean(tag):
    folder=scope(tag);meta=ROOT/'retention';receipt=meta/(tag+'.cleanup.json')
    if receipt.exists():return json.loads(receipt.read_text())
    pack=json.loads((meta/(tag+'.pack.json')).read_text());manifest=Path(pack['manifest']);doc=json.loads(manifest.read_text())
    ack=json.loads((meta/(tag+'.D_ACK.json')).read_text())
    assert ack['status']=='PASS_D_ARCHIVE_ALL_FILES_REOPENED_AND_FSYNCED'
    assert ack['tag']==tag and ack['manifest_sha256']==sha(manifest)==pack['manifest_sha256']
    assert ack['archive_sha256']==pack['archive_sha256'] and ack['verified_files']==len(doc['files'])
    assert ack['verified_payloads']==[{k:r[k] for k in ['relative_path','bytes','sha256']} for r in doc['files']]
    assert json.loads((folder/'COMMAND.json').read_text())['exit_status']==0
    intentpath=meta/(tag+'.cleanup_intent.json')
    binding={'case':str(folder),'manifest_sha256':sha(manifest),'archive_sha256':pack['archive_sha256'],'D_ack_sha256':sha(meta/(tag+'.D_ACK.json'))}
    resuming=intentpath.exists()
    if resuming:assert json.loads(intentpath.read_text())==binding
    missing=[]
    for row in doc['files']:
        p=Path(row['source_path'])
        assert p.resolve().is_relative_to(folder.resolve()) and not p.is_symlink()
        if not p.exists():
            assert resuming and not row['keep_on_server'],'unexplained missing payload before cleanup intent'
            missing.append(row);continue
        assert p.is_file() and p.stat().st_size==row['bytes'] and sha(p)==row['sha256']
    archive=Path(pack['archive']);assert archive.parent.resolve()==(ROOT/'spool').resolve()
    if archive.exists():assert sha(archive)==ack['archive_sha256']
    else:assert resuming
    if not resuming:
        with intentpath.open('x') as out:json.dump(binding,out,indent=2);out.write('\n');out.flush();os.fsync(out.fileno())
        descriptor=os.open(meta,os.O_DIRECTORY);os.fsync(descriptor);os.close(descriptor)
    deleted=[]
    for row in doc['files']:
        p=Path(row['source_path'])
        if not row['keep_on_server'] and p.exists():p.unlink();deleted.append(row)
    for row in doc['excluded_reproducible_or_special']:
        p=Path(row['path']);assert p.parent.resolve()==folder.resolve()
        if not p.exists():assert resuming;continue
        if row['kind']=='hardlink_to_preserved_qualified_raw':assert os.path.samefile(p,row['source'])
        else:assert stat.S_ISFIFO(p.stat().st_mode)
        p.unlink()
    if archive.exists():archive.unlink()
    result={'status':'PASS_D_VERIFIED_NEW_GENERATED_CASE_MANIFEST_ONLY_CLEANUP','tag':tag,'deleted':deleted,'already_absent_after_recorded_intent':missing,'resumed_intent':resuming,'retained_metadata':sum(r['keep_on_server'] for r in doc['files']),'D_archive':ack['local_archive'],'D_case':ack['local_case'],'old_admissions_raw_source_external_archives_untouched':True}
    tmp=receipt.with_suffix('.tmp')
    with tmp.open('w') as out:json.dump(result,out,indent=2);out.write('\n');out.flush();os.fsync(out.fileno())
    os.replace(tmp,receipt)
    descriptor=os.open(meta,os.O_DIRECTORY);os.fsync(descriptor);os.close(descriptor)
    save(folder/'CLEANUP_RECEIPT.json',result);return result
if __name__=='__main__':
    a=argparse.ArgumentParser();a.add_argument('action',choices=['pack','clean']);a.add_argument('tag');args=a.parse_args()
    with (Q/'EXPERIMENT.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        print(json.dumps(pack(args.tag) if args.action=='pack' else clean(args.tag)),flush=True)
