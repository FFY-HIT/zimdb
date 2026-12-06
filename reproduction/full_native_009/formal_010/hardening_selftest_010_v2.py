"""Explicit synthetic failure-path unit tests, never formal native result rows."""
from pathlib import Path
import hashlib,http.server,json,os,subprocess,sys,threading,traceback
import formal_queue_010_v2 as queue
import native_formal_010_v2 as worker
ROOT=queue.ROOT
def save(path,d):path.write_text(json.dumps(d,indent=2)+'\n')
def main():
    folder=ROOT/'hardening_units_v2';folder.mkdir(exist_ok=False)
    code="import subprocess,sys,time; p=subprocess.Popen([sys.executable,'-c','import time; time.sleep(60)'],start_new_session=True); print('DETACHED_CHILD',p.pid,flush=True); time.sleep(60)"
    result=queue.run([sys.executable,'-c',code],'supervision_timeout_unit_v2',timeout=1)
    assert result['timed_out'] and result['exit_status']!=0
    assert result['supervised_cleanup']['all_owned_processes_gone']
    assert len(result['supervised_cleanup']['events'])>=2
    save(folder/'TIMEOUT_UNIT.json',result)
    # A mock HTTP error tests evidence preservation only; no real storage is updated.
    class Mock(http.server.BaseHTTPRequestHandler):
        protocol_version='HTTP/1.1';requests=0
        def do_PATCH(self):
            self.rfile.read(int(self.headers['Content-Length']));Mock.requests+=1
            self.send_response(204 if Mock.requests==1 else 500);self.send_header('Content-Length','0');self.end_headers()
        def log_message(self,*args):pass
    server=http.server.ThreadingHTTPServer(('127.0.0.1',28580),Mock)
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    original=Path(worker.p.common()['traces']['insert']).read_text()
    assert original.endswith('C\t5\n')
    trace=folder/'synthetic_two_batch_for_error_only.tsv';trace.write_text(original+original.replace('C\t5\n','C\t10\n'))
    rejected=False
    try:worker.http_update(folder,trace,'mock-test-not-a-secret')
    except AssertionError:rejected=True
    finally:server.shutdown();server.server_close();thread.join()
    assert rejected and Mock.requests==2
    failure=json.loads((folder/'HTTP_CLIENT_FAILURE.json').read_text())
    assert failure['logical_operations_acknowledged']==5 and len(failure['commits'])==1
    assert failure['not_a_successful_timing']
    # A private malformed oracle binding must fail before starting any native engine.
    fake=folder/'synthetic_bad_oracle_guard';(fake/'traces_A').mkdir(parents=True)
    one=original.encode();(fake/'traces_A/insert_10000.tsv').write_bytes(one)
    (fake/'traces_A/base_oracle.bin').write_bytes(b'bad')
    manifest={'source_sha256':worker.SOURCE_SHA,'generator':{'cells':[{'operation':'insert','count':10000,'trace_sha256':hashlib.sha256(one).hexdigest()}]},'files':[{'name':'base_oracle.bin','bytes':3,'sha256':'0'*64}]}
    save(fake/'traces_A/VERIFIED_MANIFEST.json',manifest)
    before=worker.S;rejected=False
    try:
        worker.S=fake
        try:worker.get_info(True,'insert',10000)
        except AssertionError:rejected=True
    finally:worker.S=before
    assert rejected
    result={'status':'PASS_THREE_FAILURE_PATH_UNIT_TESTS_NOT_PERFORMANCE','timeout_detached_owned_children_gone':True,'partial_HTTP_ack_preserved_on_expected_500':True,'bad_oracle_hash_rejected_before_native_start':True,'formal_rows_added':0}
    save(folder/'RESULT.json',result);print(json.dumps(result),flush=True)
if __name__=='__main__':
    try:main()
    except BaseException:
        save(ROOT/'HARDENING_UNIT_ERROR_v2.json',{'traceback':traceback.format_exc()});raise
