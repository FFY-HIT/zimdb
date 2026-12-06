"""Source text to genuine PowerDNS/LMDB using its production AXFR receiver.

All children remain descendants of this measured wrapper. No direct LMDB writes.
Native NSEC3/ENT generation and insertion are one interleaved storage stage.
"""
from pathlib import Path
import argparse,json,os,queue,signal,subprocess,threading,time,traceback,uuid,hashlib

ROOT=Path('/mnt/zimdb-newhost/czds_four_engine_20261202/code/adapters')
VENDOR=Path('/mnt/zimdb-oldroot/usr')

def save(path,data):
    temp=path.with_suffix(path.suffix+'.tmp');temp.write_text(json.dumps(data,indent=2)+'\n');temp.replace(path)

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--config',required=True);parser.add_argument('--source',required=True)
    parser.add_argument('--origin',required=True);parser.add_argument('--out',required=True)
    parser.add_argument('--expected-records',type=int,required=True)
    parser.add_argument('--source-port',type=int,default=25253);parser.add_argument('--server-port',type=int,default=25111)
    parser.add_argument('--timeout',type=int,default=14400)
    args=parser.parse_args();out=Path(args.out);out.mkdir(parents=True,exist_ok=False)
    env={**os.environ,'GOMAXPROCS':'8','LC_ALL':'C'}
    started=time.monotonic();events=[];owned=[];handles=[];run_id=uuid.uuid4().hex
    source_sha=os.environ.get('ZONE_SOURCE_SHA256_ATTESTATION','')
    if not source_sha:
        with Path(args.source).open('rb') as file:source_sha=hashlib.file_digest(file,'sha256').hexdigest()
    result={'status':'RUNNING','origin':args.origin,'events':events,'run_id':run_id,'source_sha256_attestation':source_sha}
    filename=next(line.split('=',1)[1] for line in (Path(args.config)/'pdns.conf').read_text().splitlines() if line.startswith('lmdb-filename='))
    payload=Path(filename).parent;payload.mkdir(parents=True,exist_ok=True)
    assert not any(payload.iterdir()),'native build payload must be empty'
    def event(name,**extra):
        item={'type':'STAGE','stage':name,'elapsed_seconds':time.monotonic()-started,**extra};events.append(item)
        print(json.dumps(item),flush=True);save(out/'IMPORT_PROGRESS.json',result)
    def query(port):
        return subprocess.run(['dig','@127.0.0.1','-p',str(port),args.origin,'SOA','+norecurse','+tries=1','+time=1','+noall','+answer'],capture_output=True,text=True,timeout=3)
    stopped=set();server=None
    def stop(proc):
        if proc.pid in stopped:return
        was_running=proc.poll() is None
        if proc.poll() is None:
            if proc is server:
                control=subprocess.run([str(VENDOR/'bin/pdns_control'),'--config-dir='+args.config,'quit'],env=env,capture_output=True,text=True,timeout=10)
                result['native_quit']={'exit_code':control.returncode,'stdout':control.stdout,'stderr':control.stderr}
                assert control.returncode==0,'native quit request failed'
            else:proc.terminate()
            try:proc.wait(timeout=45)
            except subprocess.TimeoutExpired:proc.kill();proc.wait();raise RuntimeError('native process did not cleanly stop')
        allowed=[0,-signal.SIGTERM] if was_running and proc is not server else [0]
        assert proc.returncode in allowed,'native process failed: '+str(proc.returncode)
        stopped.add(proc.pid)
    exit_code=1
    try:
        event('native_create_secondary_start')
        command=[str(VENDOR/'bin/pdnsutil'),'--config-dir='+args.config,'zone','create-secondary',args.origin,'127.0.0.1:'+str(args.source_port)]
        p=subprocess.run(command,env=env,capture_output=True,text=True,timeout=60)
        (out/'create_secondary.stdout').write_text(p.stdout);(out/'create_secondary.stderr').write_text(p.stderr)
        assert p.returncode==0,p.stderr
        event('native_create_secondary_end')
        stats=out/'SOURCE_TRANSFER.json'
        feeder_log=(out/'source_feeder.log').open('w');handles.append(feeder_log)
        feeder=subprocess.Popen([str(ROOT/'tools/axfr-source'),'--source',args.source,'--origin',args.origin,'--listen','127.0.0.1:'+str(args.source_port),'--stats',str(stats),'--run-id',run_id,'--source-sha256',source_sha],stdout=feeder_log,stderr=feeder_log,env=env)
        owned.append(feeder)
        for attempt in range(30):
            assert feeder.poll() is None,'input feeder exited'
            p=query(args.source_port)
            if p.returncode==0 and '\tSOA\t' in p.stdout:
                expected_soa_fields=p.stdout.lower().split();break
            time.sleep(.05)
        else:raise RuntimeError('input feeder SOA readiness failed')
        event('source_feeder_ready')
        logs=queue.Queue()
        server=subprocess.Popen([str(VENDOR/'sbin/pdns_server'),'--config-dir='+args.config],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,bufsize=1,env=env)
        owned.append(server)
        def collect():
            for line in server.stdout:logs.put((time.monotonic(),line))
        reader=threading.Thread(target=collect,daemon=True);reader.start()
        markers={'retrieval started':'native_receive_classify_materialize_start','retrieval finished':'native_receive_classify_materialize_end','storage transaction started':'native_nsec3_ent_index_and_lmdb_insert_commit_start','zone committed with serial':'native_nsec3_ent_index_and_lmdb_insert_commit_end'}
        observed={};committed=False
        with (out/'native_server.log').open('w') as log:
            while time.monotonic()-started<args.timeout:
                try:stamp,line=logs.get(timeout=.2)
                except queue.Empty:
                    if server.poll() is not None:raise RuntimeError('PowerDNS exited before commit: '+str(server.returncode))
                    if feeder.poll() is not None:raise RuntimeError('input feeder exited before commit')
                    continue
                log.write(line);log.flush()
                for text,name in markers.items():
                    if text in line and name not in observed:
                        observed[name]=stamp-started;event(name,log_receipt_elapsed_seconds=stamp-started)
                        if text=='zone committed with serial':committed=True
                if committed:break
            if not committed:raise TimeoutError('native AXFR did not commit within declared deadline')
            deadline=time.monotonic()+5
            while not stats.exists() and time.monotonic()<deadline:time.sleep(.01)
            transfer=json.loads(stats.read_text());result['source_transfer']=transfer
            assert transfer['status']=='PASS' and transfer['rr_occurrences']==args.expected_records and transfer['run_id']==run_id and transfer['source_sha256_attestation']==source_sha,'source transfer incomplete or wrong run'
            p=query(args.server_port);(out/'committed_SOA.txt').write_text(p.stdout+p.stderr)
            assert p.returncode==0 and p.stdout.lower().split()==expected_soa_fields,'committed source SOA mismatch'
            event('source_correct_soa_available')
            stop(server);reader.join(timeout=2)
            while not logs.empty():log.write(logs.get()[1])
        stop(feeder);event('clean_close_end')
        metadata=subprocess.run([str(VENDOR/'bin/pdnsutil'),'--config-dir='+args.config,'metadata','get',args.origin],env=env,capture_output=True,text=True,timeout=60)
        (out/'metadata.stdout').write_text(metadata.stdout);(out/'metadata.stderr').write_text(metadata.stderr)
        assert metadata.returncode==0,metadata.stdout+metadata.stderr
        assert len(observed)==len(markers),'missing native stage markers'
        stages={}
        for prefix in ['native_receive_classify_materialize','native_nsec3_ent_index_and_lmdb_insert_commit']:
            if prefix+'_start' in observed and prefix+'_end' in observed:stages[prefix+'_seconds']=observed[prefix+'_end']-observed[prefix+'_start']
        result.update(status='PASS_NATIVE_PRODUCTION_IMPORT',stages=stages,metadata=metadata.stdout,
            index_cost_scope='NSEC3 hashing/ENT/order generation interleaved with native LMDB insertion and commit; not isolated pure hash CPU time',
            representation='Native presigned AXFR import synthesizes NSEC3/NSEC3PARAM from metadata and hash ordering; original signatures retained; terminal SOA is protocol framing')
        exit_code=0
    except Exception as error:result.update(status='FAILED_NATIVE_PRODUCTION_IMPORT',error=repr(error),traceback=traceback.format_exc())
    finally:
        for proc in reversed(owned):
            try:stop(proc)
            except Exception as error:
                result.setdefault('close_errors',[]).append(repr(error));result['status']='FAILED_NATIVE_PRODUCTION_IMPORT';exit_code=1
        for handle in handles:handle.close()
        result['elapsed_seconds']=time.monotonic()-started;save(out/'IMPORT_SUMMARY.json',result)
        print(json.dumps({'type':'SUMMARY',**result}),flush=True)
    return exit_code

if __name__=='__main__':raise SystemExit(main())
