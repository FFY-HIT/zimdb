"""Native storage-interface fixes. Small admission data are not COM timings."""
from pathlib import Path
import base64, ctypes, hashlib, http.client, json, os, signal, socket, struct
import socketserver, subprocess, threading, time, urllib.parse

def sha(path):
    with Path(path).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()

def canonical_rr(text, p):
    lib=ctypes.CDLL(str(p.V/'lib/x86_64-linux-gnu/libldns.so.3'))
    lib.ldns_rr_new_frm_str.argtypes=[ctypes.POINTER(ctypes.c_void_p),ctypes.c_char_p,ctypes.c_uint32,ctypes.c_void_p,ctypes.c_void_p]
    lib.ldns_rr_new_frm_str.restype=ctypes.c_int
    lib.ldns_rr2canonical.argtypes=[ctypes.c_void_p]
    lib.ldns_rr2wire.argtypes=[ctypes.POINTER(ctypes.c_void_p),ctypes.c_void_p,ctypes.c_int,ctypes.POINTER(ctypes.c_size_t)]
    lib.ldns_rr2wire.restype=ctypes.c_int;lib.ldns_rr_free.argtypes=[ctypes.c_void_p]
    rr=ctypes.c_void_p();out=ctypes.c_void_p();size=ctypes.c_size_t()
    assert lib.ldns_rr_new_frm_str(ctypes.byref(rr),text.encode(),0,None,None)==0,text
    try:
        lib.ldns_rr2canonical(rr)
        assert lib.ldns_rr2wire(ctypes.byref(out),rr,1,ctypes.byref(size))==0
        return ctypes.string_at(out,size.value)
    finally:
        lib.ldns_rr_free(rr)
        if out.value:
            libc=ctypes.CDLL(None);libc.free.argtypes=[ctypes.c_void_p];libc.free(out)

def trace_batches(path):
    pending=[];committed=0
    for line in Path(path).read_text().splitlines():
        if line.startswith('C\t'):
            assert pending
            marker=int(line.split('\t')[1]);nlogical=marker-committed
            assert nlogical>0 and len(pending) in (nlogical,2*nlogical)
            yield pending,nlogical;pending=[];committed=marker
        else:
            assert line[:2] in ('+\t','-\t');pending.append((line[0],bytes.fromhex(line[2:])))
    assert not pending,'trace must end with a commit marker'

class NativeProcess:
    def __init__(self, folder, tag, args, p, trace=False):
        self.folder,self.tag,self.p=folder,tag,p
        self.args=list(map(str,args));self.trace=trace
        if trace:self.args=['strace','-f','-qq','-ttt','-T','-yy','-e','trace=fsync,fdatasync,msync','-o',str(folder/(tag+'.syscalls'))]+self.args
        self.args=['taskset','-c','0-7']+self.args
        self.stdout=(folder/(tag+'.stdout')).open('wb');self.stderr=(folder/(tag+'.stderr')).open('wb')
        self.proc=subprocess.Popen(self.args,stdout=self.stdout,stderr=self.stderr,env=p.ENV,start_new_session=True)
    def finish(self, crash=False):
        child=None
        if crash:
            assert self.proc.poll() is None
            if self.trace:
                children=Path(f'/proc/{self.proc.pid}/task/{self.proc.pid}/children').read_text().split()
                assert len(children)==1,children;child=int(children[0]);os.kill(child,signal.SIGKILL)
            else:self.proc.kill()
        rc=self.proc.wait(timeout=60);self.stdout.close();self.stderr.close()
        doc={'argv':self.args,'pid':self.proc.pid,'killed_native_pid':child,'exit_status':rc,'crash_test':crash,
             'stdout':(self.folder/(self.tag+'.stdout')).read_text(errors='replace'),
             'stderr':(self.folder/(self.tag+'.stderr')).read_text(errors='replace')}
        self.p.save(self.folder/(self.tag+'.json'),doc)
        if crash:assert rc!=0,doc
        else:assert rc==0,doc
        return doc
    def cleanup(self):
        if self.proc.poll() is None:
            os.killpg(self.proc.pid,signal.SIGTERM)
            try:self.proc.wait(timeout=20)
            except subprocess.TimeoutExpired:os.killpg(self.proc.pid,signal.SIGKILL);self.proc.wait()
        self.stdout.close();self.stderr.close()

def http_update(folder, info, op, token, p):
    conn=http.client.HTTPConnection('127.0.0.1',28580,timeout=30)
    evidence=[];start=time.monotonic();acks=[]
    def request(method,path,body=None):
        encoded=json.dumps(body,separators=(',',':')) if body is not None else None
        conn.request(method,path,body=encoded,headers={'X-API-Key':token,'Content-Type':'application/json'})
        resp=conn.getresponse();raw=resp.read(4*1024*1024+1);assert len(raw)<=4*1024*1024,'bounded RRset response exceeded'
        doc={'method':method,'path':path,'body':body,'status':resp.status,'response':raw.decode(),'ack_epoch':time.time()};evidence.append(doc)
        assert resp.status==(200 if method=='GET' else 204),doc
        return json.loads(raw) if raw else None
    try:
        for batch,nlogical in trace_batches(info['traces'][op]):
            byset={}
            for sign,w in batch:
                # Verify wire/text canonicalization before applying the requested operation.
                text=p.ldns_text(w);cw=canonical_rr(text,p);assert cw==w
                name,ttl,klass,typ,content=text.split(None,4);assert klass=='IN'
                ident=(name,typ)
                if ident not in byset:
                    query=urllib.parse.urlencode({'rrset_name':name,'rrset_type':typ,'rrsets':'true','include_disabled':'true'})
                    got=request('GET','/api/v1/servers/localhost/zones/com.?'+query)['rrsets']
                    assert len(got)<=1,got
                    if got:
                        old=got[0];assert old['name'].lower()==name.lower() and old['type']==typ
                        state={}
                        for rec in old['records']:
                            assert not rec['disabled'],'disabled records outside benchmark contract'
                            wire=canonical_rr(f"{name} {old['ttl']} IN {typ} {rec['content']}",p)
                            assert wire not in state;state[wire]=rec
                    else:state={}
                    byset[ident]={'name':name,'type':typ,'ttl':int(ttl),'state':state}
                state=byset[ident]['state']
                if sign=='-':assert cw in state,('delete target absent',text);del state[cw]
                else:assert cw not in state,('insert target exists',text);state[cw]={'content':content.strip(),'disabled':False}
            rrsets=[{'name':r['name'],'type':r['type'],'ttl':r['ttl'],'changetype':'REPLACE','records':[r['state'][w] for w in sorted(r['state'])]} for r in byset.values()]
            request('PATCH','/api/v1/servers/localhost/zones/com.',{'rrsets':rrsets});acks.append({'logical_operations':nlogical,'rrsets':len(rrsets),'ack_epoch':time.time()})
    finally:conn.close();p.save(folder/'HTTP_CLIENT.json',{'interface':'native PowerDNS bounded RRset GET plus atomic PATCH REPLACE','requests':evidence,'commits':acks,'wall_seconds':time.monotonic()-start})
    return {'commits':acks,'request_count':len(evidence),'interface':'PowerDNS native HTTP API GET/PATCH; client RRset read-modify-write'}

def pdns_case(folder,info,op,p):
    config=folder/'config';config.mkdir();database=folder/'db';database.mkdir()
    socketdir=folder.parent.parent/'run'/hashlib.sha256(str(folder).encode()).hexdigest()[:10];socketdir.mkdir(parents=True)
    token=base64.b64encode(os.urandom(32)).decode()
    conf=f'''launch=lmdb
module-dir={p.V}/lib/x86_64-linux-gnu/pdns
lmdb-filename={database}/pdns.lmdb
lmdb-shards=64
lmdb-map-size=131072
lmdb-sync-mode=sync
disable-syslog=yes
local-address=127.0.0.1
local-port=28553
daemon=no
guardian=no
socket-dir={socketdir}
dnsupdate=yes
allow-dnsupdate-from=127.0.0.1
primary=no
secondary=no
security-poll-suffix=
cache-ttl=0
query-cache-ttl=0
negquery-cache-ttl=0
loglevel=6
api=yes
api-key={token}
webserver=yes
webserver-address=127.0.0.1
webserver-port=28580
webserver-allow-from=127.0.0.1
'''
    (config/'pdns.conf').write_text(conf);(config/'pdns.conf').chmod(0o600)
    (folder/'CONFIG_PUBLIC.txt').write_text(conf.replace(token,'<generated-local-secret-redacted>'))
    util=[p.V/'bin/pdnsutil','--config-dir='+str(config)]
    p.run(folder,'native_load',util+['zone','load','com.',info['source']])
    p.run(folder,'presigned',util+['metadata','set','com.','PRESIGNED','1'])
    if info['nsec3param']:p.run(folder,'nsec3param',util+['metadata','set','com.','NSEC3PARAM',info['nsec3param']])
    args=[p.V/'sbin/pdns_server','--config-dir='+str(config)]
    server=NativeProcess(folder,'native_before_crash',args,p,trace=True)
    try:
        p.server_wait(server.proc,28553)
        client=http_update(folder,info,op,token,p)
        before={'path':str(database),'files':[{'path':str(f),'bytes':f.stat().st_size,'sha256':sha(f)} for f in sorted(database.rglob('*')) if f.is_file()]}
        p.save(folder/'PRE_CRASH_STORAGE.json',before)
        killed=server.finish(crash=True)
    finally:server.cleanup()
    # Restart the same native backend. No load, update, or oracle data are replayed here.
    server=NativeProcess(folder,'native_recovered',args,p)
    try:
        p.server_wait(server.proc,28553)
        p.run(folder,'native_stop',[p.V/'bin/pdns_control','--config-dir='+str(config),'quit'])
        recovered=server.finish()
    finally:server.cleanup()
    text=folder/'actual.zone';listed=p.run(folder,'native_export',util+['zone','list','com.']);text.write_text(listed['stdout'])
    wire=p.run(folder,'canonical_export',[p.SOURCE_HERE/'NATIVE_007_C','canonical','--zone',text,'--origin','com.'])['stdout']
    proof=p.export_check(folder,info,wire,True)
    syscalls=(folder/'native_before_crash.syscalls').read_text()
    sync_lines=[line for line in syscalls.splitlines() if ('msync(' in line and 'MS_SYNC' in line or 'fsync(' in line or 'fdatasync(' in line) and '= 0' in line]
    assert sync_lines,'native synchronization not observed'
    p.save(folder/'SYNC_OBSERVED.json',{'sync_calls':sync_lines,'scope':'literal native syscalls; process-crash recovery not power-loss certification'})
    return {'status':'PASS_NATIVE_FIXTURE_NOT_COM_TIMING','proof':proof,'client':client,'sync_mode':'sync','crash_recovery':'SIGKILL then native reopen and independent exact owner multiset PASS','sync_call_count':len(sync_lines),'backend_binary_sha256':sha(p.V/'sbin/pdns_server'),'not_a_full_COM_timing':True}

def dns_name(message, offset, depth=0):
    assert depth<24
    labels=[];end=None
    while True:
        n=message[offset];offset+=1
        if n&0xc0==0xc0:
            ptr=((n&63)<<8)|message[offset];offset+=1
            tail,_=dns_name(message,ptr,depth+1);labels.append(tail[:-1]);break
        assert n<64
        if n==0:break
        labels.append(bytes([n])+message[offset:offset+n]);offset+=n
    return b''.join(labels)+b'\0',offset

def dns_parts(message):
    head=struct.unpack('!6H',message[:12]);pos=12;questions=[];rrs=[]
    for _ in range(head[2]):
        name,pos=dns_name(message,pos);typ,klass=struct.unpack('!HH',message[pos:pos+4]);pos+=4;questions.append((name,typ,klass))
    question_end=pos
    for _ in range(sum(head[3:])):
        name,pos=dns_name(message,pos);typ,klass,ttl,n=struct.unpack('!HHIH',message[pos:pos+10]);pos+=10;start=pos;pos+=n
        if typ==6:
            m,off=dns_name(message,start);r,off=dns_name(message,off);data=m+r+message[off:off+20]
            assert off+20==pos
        else:data=message[start:pos]
        rrs.append((typ,name+struct.pack('!HHIH',typ,klass,ttl,len(data))+data))
    return head,questions,message[12:question_end],rrs

def soa_serial(w):return struct.unpack('!I',w[-20:-16])[0]
def new_soa(w,serial):return w[:-20]+struct.pack('!I',serial)+w[-16:]

def read_soa(port,p):
    q=struct.pack('!6H',11,0,1,0,0,0)+b'\3com\0'+struct.pack('!HH',6,1)
    with socket.create_connection(('127.0.0.1',port),timeout=2) as sock:
        sock.sendall(struct.pack('!H',len(q))+q);n=struct.unpack('!H',p.recv_all(sock,2))[0];reply=p.recv_all(sock,n)
    h,questions,question,rrs=dns_parts(reply);assert h[1]&15==0
    return next(soa_serial(w) for typ,w in rrs if typ==6)

class IxfrPrimary:
    """Fixture primary: SOA + real IXFR only; deliberately no AXFR fallback."""
    def __init__(self, soa, p):
        self.soa=soa;self.p=p;self.history=[];self.requests=[];self.lock=threading.Lock()
        owner=self
        class TCP(socketserver.BaseRequestHandler):
            def handle(self):
                self.request.settimeout(10)
                while True:
                    try:
                        prefix=owner.p.recv_all(self.request,2);n=struct.unpack('!H',prefix)[0];q=owner.p.recv_all(self.request,n)
                    except (OSError,AssertionError):return
                    for reply in owner.answer(q,True):self.request.sendall(struct.pack('!H',len(reply))+reply)
        class UDP(socketserver.BaseRequestHandler):
            def handle(self):
                q,sock=self.request
                for reply in owner.answer(q,False):sock.sendto(reply,self.client_address)
        class TS(socketserver.ThreadingTCPServer):allow_reuse_address=True;daemon_threads=True
        class US(socketserver.ThreadingUDPServer):allow_reuse_address=True;daemon_threads=True
        self.tcp=TS(('127.0.0.1',28450),TCP);self.udp=US(('127.0.0.1',28450),UDP)
        self.threads=[threading.Thread(target=s.serve_forever,daemon=True) for s in [self.tcp,self.udp]]
        for t in self.threads:t.start()
    def stage(self,batch):
        with self.lock:
            old=self.soa;serial=(soa_serial(old)+1)&0xffffffff;self.soa=new_soa(old,serial)
            self.history.append((soa_serial(old),old,[w for sign,w in batch if sign=='-'],self.soa,[w for sign,w in batch if sign=='+']))
            return serial
    def answer(self,q,tcp):
        h,questions,question,rrs=dns_parts(q)
        assert len(questions)==1 and questions[0][0].lower()==b'\3com\0'
        typ=questions[0][1]
        with self.lock:
            row={'query_type':typ,'tcp':tcp,'epoch':time.time(),'primary_serial':soa_serial(self.soa)}
            if typ==6:records=[self.soa]
            elif typ==251 and tcp:
                requested=next(soa_serial(w) for t,w in rrs if t==6);row['requested_serial']=requested
                if requested==soa_serial(self.soa):records=[self.soa]
                else:
                    idx=next(i for i,d in enumerate(self.history) if d[0]==requested)
                    records=[self.soa]
                    for oldserial,old,deleted,new,added in self.history[idx:]:records += [old]+deleted+[new]+added
                    records.append(self.soa)
            else:
                row['error']='unsupported query; no AXFR fallback';self.requests.append(row)
                return [struct.pack('!6H',h[0],0x8405,1,0,0,0)+question]
            row['answer_rrs']=len(records);self.requests.append(row)
            chunks=[];pending=[];size=12+len(question)
            for w in records:
                if size+len(w)>60000:
                    chunks.append(pending);pending=[];size=12+len(question)
                pending.append(w);size+=len(w)
            if pending:chunks.append(pending)
            return [struct.pack('!6H',h[0],0x8400,1,len(rows),0,0)+question+b''.join(rows) for rows in chunks]
    def close(self):
        for s in [self.tcp,self.udp]:s.shutdown();s.server_close()
        for t in self.threads:t.join(timeout=5)

def bind_case(folder,info,op,p):
    zone=folder/'zone.raw'
    p.run(folder,'compile_raw',[p.V/'bin/named-compilezone','-i','none','-n','warn','-f','text','-F','raw','-o',zone,'com.',info['source']])
    initial_sha=sha(zone)
    wires=p.run(folder,'canonical_source',[p.SOURCE_HERE/'NATIVE_007_C','canonical','--zone',info['source'],'--origin','com.'])['stdout']
    soa=next(bytes.fromhex(line) for line in wires.splitlines() if p.typeof(bytes.fromhex(line))==6)
    primary=IxfrPrimary(soa,p);primary_closed=False
    keyfile=folder/'rndc.key';keyfile.write_text('key bench008 { algorithm hmac-sha256; secret "'+base64.b64encode(os.urandom(32)).decode()+'"; };\n');keyfile.chmod(0o600)
    config=folder/'named.conf';config.write_text(f'''include "{keyfile}";
options {{ directory "{folder}"; listen-on port 28453 {{127.0.0.1;}}; listen-on-v6 {{none;}}; recursion no; dnssec-validation no; notify no; pid-file "{folder}/named.pid"; session-keyfile "{folder}/session.key"; managed-keys-directory "{folder}"; statistics-file "{folder}/stats"; dump-file "{folder}/dump"; }};
controls {{ inet 127.0.0.1 port 28454 allow {{127.0.0.1;}} keys {{bench008;}}; }};
zone "com" {{type secondary; primaries {{127.0.0.1 port 28450;}}; file "{zone}"; masterfile-format raw; journal "{folder}/zone.jnl"; request-ixfr yes; allow-transfer {{127.0.0.1;}}; dnssec-policy none; inline-signing no; notify no; }};
''')
    rndc=[p.V/'sbin/rndc','-s','127.0.0.1','-p','28454','-k',keyfile]
    args=[p.V/'sbin/named','-g','-c',config,'-u','root','-n','8']
    server=NativeProcess(folder,'native_before_crash',args,p,trace=True)
    commits=[]
    try:
        p.server_wait(server.proc,28453);assert read_soa(28453,p)==soa_serial(soa)
        for i,(batch,nlogical) in enumerate(trace_batches(info['traces'][op])):
            serial=primary.stage(batch);p.run(folder,'refresh_'+str(i),rndc+['refresh','com.'])
            deadline=time.monotonic()+30
            while time.monotonic()<deadline:
                if read_soa(28453,p)==serial:break
                time.sleep(.02)
            else:raise RuntimeError('IXFR did not commit target serial')
            commits.append({'serial':serial,'logical_operations':nlogical,'ack_epoch':time.time()})
        requests=list(primary.requests)
        assert any(x['query_type']==251 for x in requests),requests
        assert not any(x['query_type']==252 for x in requests),'AXFR fallback must not masquerade as IXFR'
        primary.close();primary_closed=True
        p.save(folder/'IXFR_CLIENT.json',{'interface':'BIND native secondary IXFR; no security-guard patch','requests':requests,'commits':commits,'primary_offline_before_crash_and_recovery':True})
        p.save(folder/'PRE_CRASH_STORAGE.json',{'initial_raw_sha256':initial_sha,'raw_sha256_before_kill':sha(zone),'journal_bytes':(folder/'zone.jnl').stat().st_size,'journal_sha256':sha(folder/'zone.jnl')})
        server.finish(crash=True)
    finally:
        server.cleanup()
        if not primary_closed:primary.close()
    server=NativeProcess(folder,'native_recovered',args,p)
    try:
        p.server_wait(server.proc,28453);assert read_soa(28453,p)==commits[-1]['serial']
        p.run(folder,'native_stop',rndc+['stop']);server.finish()
    finally:server.cleanup()
    text=folder/'actual.zone';p.run(folder,'native_export',[p.V/'bin/named-compilezone','-i','none','-n','warn','-f','raw','-F','text','-o',text,'com.',zone])
    wire=p.run(folder,'canonical_export',[p.SOURCE_HERE/'NATIVE_007_C','canonical','--zone',text,'--origin','com.'])['stdout']
    proof=p.export_check(folder,info,wire)
    syscalls=(folder/'native_before_crash.syscalls').read_text();sync_lines=[line for line in syscalls.splitlines() if 'zone.jnl' in line and ('fsync(' in line or 'fdatasync(' in line) and '= 0' in line]
    assert sync_lines,'native journal synchronization not observed'
    p.save(folder/'SYNC_OBSERVED.json',{'sync_calls':sync_lines,'scope':'successful native journal calls observed; per-batch before-ack ordering requires SYNC_COMMIT_CORRELATION.json; not device power-loss certification'})
    return {'status':'PASS_NATIVE_FIXTURE_NOT_COM_TIMING','proof':proof,'interface':'BIND native secondary IXFR, raw+journal; not RFC2136','crash_recovery':'primary stopped; SIGKILL then local journal recovery and exact owner multiset PASS','sync_call_count':len(sync_lines),'backend_binary_sha256':sha(p.V/'sbin/named'),'not_a_full_COM_timing':True}

def engine_case(engine,folder,info,op,p):
    p.SOURCE_HERE=Path('/mnt/zimdb-newhost/rule-loader-006/crud_stability_007')
    if engine=='pdns':result=pdns_case(folder,info,op,p)
    elif engine=='bind':result=bind_case(folder,info,op,p)
    else:raise ValueError('unknown native engine')
    from certify_native_008 import certify_case
    result['sync_commit_correlation']=certify_case(folder,engine,info['traces'][op])
    return result
