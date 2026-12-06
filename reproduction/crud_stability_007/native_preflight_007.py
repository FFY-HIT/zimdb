"""Small genuine native-engine admission. A small fixture is NEVER full COM timing."""
from pathlib import Path
import argparse,base64,ctypes,fcntl,hashlib,json,os,shutil,socket,struct,subprocess,time,traceback
HERE=Path(__file__).resolve().parent
V=Path('/mnt/zimdb-oldroot/usr')
ENV={**os.environ,'LD_LIBRARY_PATH':str(V/'lib/x86_64-linux-gnu'),'LC_ALL':'C','GOMAXPROCS':'8'}
os.environ.update(ENV)
def save(path,x):path.write_text(json.dumps(x,indent=2)+'\n')
def run(folder,tag,args,expected=0,**kw):
    args=list(map(str,args));p=subprocess.run(args,capture_output=True,env=ENV,**kw)
    x=dict(argv=args,stdout=p.stdout.decode('utf-8','replace'),stderr=p.stderr.decode('utf-8','replace'),exit_status=p.returncode);save(folder/(tag+'.json'),x)
    if expected is not None:assert p.returncode==expected,x
    return x
def readframes(path,magic):
    with path.open('rb') as f:
        assert f.read(8)==magic
        while b:=f.read(4):
            assert len(b)==4;n=struct.unpack('<I',b)[0];w=f.read(n);assert len(w)==n;yield w
def endname(w):
    p=0
    while w[p]:p+=1+w[p]
    return p+1
def key(w):
    p=0;a=[]
    while w[p]:n=w[p];p+=1;a.append(w[p:p+n]);p+=n
    assert a[-1]==b'com';return b''.join(b''.join(bytes([c+1]) if c<254 else bytes([255,c-253]) for c in label)+b'\0' for label in reversed(a[:-1]))
def typeof(w):return struct.unpack('!H',w[endname(w):endname(w)+2])[0]
def ldns_text(w):
    lib=ctypes.CDLL(str(V/'lib/x86_64-linux-gnu/libldns.so.3'));lib.ldns_wire2rr.argtypes=[ctypes.POINTER(ctypes.c_void_p),ctypes.c_void_p,ctypes.c_size_t,ctypes.POINTER(ctypes.c_size_t),ctypes.c_int];lib.ldns_wire2rr.restype=ctypes.c_int;lib.ldns_rr2str.argtypes=[ctypes.c_void_p];lib.ldns_rr2str.restype=ctypes.c_void_p;lib.ldns_rr_free.argtypes=[ctypes.c_void_p]
    rr=ctypes.c_void_p();pos=ctypes.c_size_t();buf=ctypes.create_string_buffer(w);assert lib.ldns_wire2rr(ctypes.byref(rr),buf,len(w),ctypes.byref(pos),1)==0 and pos.value==len(w)
    ptr=lib.ldns_rr2str(rr);text=ctypes.string_at(ptr).decode();libc=ctypes.CDLL(None);libc.free.argtypes=[ctypes.c_void_p];libc.free(ptr);lib.ldns_rr_free(rr);return text
def common():
    out=HERE/'native_common'
    if (out/'READY.json').exists():return json.loads((out/'READY.json').read_text())
    out.mkdir(exist_ok=False);picked={}
    with (HERE/'traces_A/sample.bin').open('rb') as f:
        assert f.read(8)==b'CZS00701'
        while len(picked)<5:
            assert len(f.read(8))==8
            n=struct.unpack('<I',f.read(4))[0];old=f.read(n);n=struct.unpack('<I',f.read(4))[0];new=f.read(n);t=typeof(old)
            if t not in picked:picked[t]=(old,new)
    assert set(picked)=={1,2,28,43,46}
    touched={key(a) for a,b in picked.values()};records=[]
    for w in readframes(HERE/'traces_A/base_oracle.bin',b'CZO00701'):
        if key(w) in touched:records.append(w)
    apex=[]
    for t in ['SOA','NS','DNSKEY','NSEC3PARAM']:
        x=run(out,'source_apex_'+t,[HERE/'NATIVE_007_C','query','--image',HERE.parent/'delivery_raw006_com1/com.zim','--name','com.','--type',t])
        doc=json.loads(x['stdout']);apex.extend(bytes.fromhex(r['wire_hex']) for r in doc['records'])
    source=out/'com.zone';source.write_text(''.join(ldns_text(w) for w in dict.fromkeys(apex+records)))
    for label,filtered in [('oracle.bin',records),('pdns_oracle.bin',[w for w in records if typeof(w) not in (50,51)])]:
        with (out/label).open('xb') as f:
            f.write(b'CZO00701')
            for w in filtered:f.write(struct.pack('<I',len(w))+w)
    traces={}
    for op in ['insert','delete','modify']:
        lines=[]
        for old,new in picked.values():
            if op!='insert':lines.append('-\t'+old.hex())
            if op!='delete':lines.append('+\t'+new.hex())
        lines.append('C\t5');p=out/(op+'.tsv');p.write_text('\n'.join(lines)+'\n');traces[op]=str(p)
    param=next((ldns_text(w).split()[4:] for w in apex if typeof(w)==51),None)
    result=dict(status='READY_NOT_A_COM_PERFORMANCE_RESULT',source=str(source),oracle=str(out/'oracle.bin'),pdns_oracle=str(out/'pdns_oracle.bin'),traces=traces,touched_keys=[k.hex() for k in sorted(touched)],record_types=sorted(picked),nsec3param=' '.join(param) if param else None,source_rrs=len(dict.fromkeys(apex+records)),scope='complete original RRsets at five sampled COM records owners plus real COM apex parameters; native interface admission only')
    save(out/'READY.json',result);return result
def recv_all(sock,n):
    b=b''
    while len(b)<n:
        c=sock.recv(n-len(b));assert c,'short DNS response';b+=c
    return b
def query_soa(port):
    q=struct.pack('!HHHHHH',7,0,1,0,0,0)+b'\3com\0'+struct.pack('!HH',6,1)
    with socket.create_connection(('127.0.0.1',port),timeout=1) as s:s.sendall(struct.pack('!H',len(q))+q);n=struct.unpack('!H',recv_all(s,2))[0];reply=recv_all(s,n)
    return struct.unpack('!6H',reply[:12])
def update_dns(folder,trace,port):
    sent=[];pending=[];seq=1;started=time.monotonic()
    with socket.create_connection(('127.0.0.1',port),timeout=10) as sock:
        sock.settimeout(30)
        def commit():
            nonlocal seq
            if not pending:return
            payload=struct.pack('!HHHHHH',seq,5<<11,1,0,len(pending),0)+b'\3com\0'+struct.pack('!HH',6,1)+b''.join(pending)
            assert len(payload)<=65535
            sock.sendall(struct.pack('!H',len(payload))+payload);n=struct.unpack('!H',recv_all(sock,2))[0];response=recv_all(sock,n);head=struct.unpack('!6H',response[:12]);sent.append(dict(id=seq,operations=len(pending),response_hex=response.hex(),rcode=head[1]&15));assert head[0]==seq and head[1]&0x8000 and ((head[1]>>11)&15)==5 and head[1]&15==0,sent[-1]
            seq+=1;pending.clear()
        for line in Path(trace).read_text().splitlines():
            if line.startswith('C'):commit();continue
            w=bytearray.fromhex(line[2:]);p=endname(w)
            if line[0]=='-':w[p+2:p+4]=struct.pack('!H',254);w[p+4:p+8]=b'\0'*4
            pending.append(bytes(w))
        commit()
    receipt=dict(interface='RFC2136 UPDATE over persistent loopback TCP',trace=str(trace),port=port,wall_seconds=time.monotonic()-started,responses=sent);save(folder/'UPDATE_CLIENT.json',receipt);return receipt
def export_check(folder,info,wire_lines,pdns=False):
    groups={bytes.fromhex(k):[] for k in info['touched_keys']}
    for line in wire_lines.splitlines():
        w=bytes.fromhex(line);k=key(w)
        if k in groups:groups[k].append(w)
    state=''
    for k,rows in sorted(groups.items()):state+='OWNER\t'+k.hex()+'\n'+''.join('RR\t1\t'+w.hex()+'\n' for w in rows)
    (folder/'actual.state').write_text(state)
    x=run(folder,'EXACT_VERIFY',[HERE/'com_verify_007','verify',info['pdns_oracle'] if pdns else info['oracle'],info['traces'][folder.name.rsplit('_',1)[1]]],input=state.encode())
    proof=json.loads(x['stdout']);assert proof['status']=='PASS_EXACT_TOUCHED_OWNER_MULTISET';return proof
def server_wait(proc,port):
    for _ in range(300):
        assert proc.poll() is None,'native server exited during readiness'
        try:
            h=query_soa(port)
            if h[1]&15==0 and h[3]>0:return
        except (OSError,AssertionError):pass
        time.sleep(.1)
    raise RuntimeError('native SOA readiness deadline')
def bind_case(folder,info,op):
    zone=folder/'zone.raw';run(folder,'compile_raw',[V/'bin/named-compilezone','-i','none','-n','warn','-f','text','-F','raw','-o',zone,'com.',info['source']])
    secret=base64.b64encode(os.urandom(32)).decode();keyfile=folder/'rndc.key';keyfile.write_text(f'key bench007 {{ algorithm hmac-sha256; secret "{secret}"; }};\n');keyfile.chmod(0o600)
    config=folder/'named.conf';config.write_text(f'''include "{keyfile}";
options {{ directory "{folder}"; listen-on port 28253 {{127.0.0.1;}}; listen-on-v6 {{none;}}; recursion no; dnssec-validation no; pid-file "{folder}/named.pid"; session-keyfile "{folder}/session.key"; managed-keys-directory "{folder}"; statistics-file "{folder}/stats"; dump-file "{folder}/dump"; }};
controls {{ inet 127.0.0.1 port 28254 allow {{127.0.0.1;}} keys {{bench007;}}; }};
zone "com" {{type primary; file "{zone}"; masterfile-format raw; journal "{folder}/zone.jnl"; allow-update {{127.0.0.1;}}; allow-transfer {{127.0.0.1;}}; check-integrity no; dnssec-policy none; inline-signing no; }};
''')
    log=(folder/'named.log').open('wb');proc=subprocess.Popen(['taskset','-c','0-7',str(V/'sbin/named'),'-g','-c',str(config),'-u','root','-n','8'],stdout=log,stderr=log,env=ENV)
    stopped=False
    try:
        server_wait(proc,28253);client=update_dns(folder,info['traces'][op],28253)
        run(folder,'native_stop',[V/'sbin/rndc','-s','127.0.0.1','-p','28254','-k',keyfile,'stop']);proc.wait(timeout=60);stopped=True;assert proc.returncode==0
        text=folder/'actual.zone';run(folder,'native_export',[V/'bin/named-compilezone','-i','none','-n','warn','-f','raw','-F','text','-o',text,'com.',zone])
        wire=run(folder,'canonical_export',[HERE/'NATIVE_007_C','canonical','--zone',text,'--origin','com.'])['stdout'];proof=export_check(folder,info,wire)
        return dict(status='PASS_NATIVE_FIXTURE_NOT_COM_TIMING',proof=proof,client=client,initial_format='BIND raw',interface='native named dynamic update; clean raw snapshot readback')
    finally:
        if not stopped and proc.poll() is None:proc.terminate();proc.wait(timeout=30)
        log.close()
def pdns_case(folder,info,op):
    config=folder/'config';config.mkdir();database=folder/'db';database.mkdir();socketdir=HERE/('prun_'+op);socketdir.mkdir()
    conf=f'''launch=lmdb
module-dir={V}/lib/x86_64-linux-gnu/pdns
lmdb-filename={database}/pdns.lmdb
lmdb-shards=64
lmdb-map-size=131072
lmdb-sync-mode=sync
disable-syslog=yes
local-address=127.0.0.1
local-port=28353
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
'''
    (config/'pdns.conf').write_text(conf)
    util=[V/'bin/pdnsutil','--config-dir='+str(config)]
    run(folder,'native_load',util+['zone','load','com.',info['source']])
    run(folder,'presigned',util+['metadata','set','com.','PRESIGNED','1'])
    if info['nsec3param']:run(folder,'nsec3param',util+['metadata','set','com.','NSEC3PARAM',info['nsec3param']])
    run(folder,'allow_update',util+['metadata','set','com.','ALLOW-DNSUPDATE-FROM','127.0.0.1'])
    log=(folder/'pdns.log').open('wb');proc=subprocess.Popen(['taskset','-c','0-7',str(V/'sbin/pdns_server'),'--config-dir='+str(config)],stdout=log,stderr=log,env=ENV);stopped=False
    try:
        server_wait(proc,28353);client=update_dns(folder,info['traces'][op],28353)
        run(folder,'native_stop',[V/'bin/pdns_control','--config-dir='+str(config),'quit']);proc.wait(timeout=60);stopped=True;assert proc.returncode==0
        text=folder/'actual.zone';listed=run(folder,'native_export',util+['zone','list','com.']);text.write_text(listed['stdout'])
        wire=run(folder,'canonical_export',[HERE/'NATIVE_007_C','canonical','--zone',text,'--origin','com.'])['stdout'];proof=export_check(folder,info,wire,True)
        return dict(status='PASS_NATIVE_FIXTURE_NOT_COM_TIMING',proof=proof,client=client,sync_mode='sync',ordinary_record_projection='NSEC3/NSEC3PARAM represented via native index/metadata; excluded from ordinary-record oracle')
    finally:
        if not stopped and proc.poll() is None:proc.terminate();proc.wait(timeout=30)
        log.close()
def rocks_case(folder,info,op):
    db=folder/'db';run(folder,'native_build',[HERE/'rocks007','build','--zone',info['source'],'--origin','com.','--out',db,'--codec','snappy'])
    updated=run(folder,'native_update',[HERE/'rocks007','update007','--db',db,'--delta',info['traces'][op]])
    native=run(folder,'native_touched',[HERE/'rocks007','touched007','--db',db,'--delta',info['traces'][op]])
    proof=run(folder,'EXACT_VERIFY',[HERE/'com_verify_007','verify',info['oracle'],info['traces'][op]],input=native['stdout'].encode())
    return dict(status='PASS_NATIVE_FIXTURE_NOT_COM_TIMING',proof=json.loads(proof['stdout']),update_summary=json.loads(updated['stdout'].splitlines()[-1]))
def retry_rocks():
    result=json.loads((HERE/'ROCKS_BUILD_RESULT.json').read_text());env={**ENV,**result['environment'],'GOTOOLCHAIN':'local','GOMAXPROCS':'8','PKG_CONFIG':str(V/'bin/pkg-config')}
    with (HERE/'rocks007_build_retry1.stdout').open('wb') as a,(HERE/'rocks007_build_retry1.stderr').open('wb') as b:p=subprocess.run(result['argv'],cwd=result['cwd'],env=env,stdout=a,stderr=b)
    receipt=dict(argv=result['argv'],cwd=result['cwd'],exit_status=p.returncode,stdout=(HERE/'rocks007_build_retry1.stdout').read_text(),stderr=(HERE/'rocks007_build_retry1.stderr').read_text(),changed_command_environment={'PKG_CONFIG':env['PKG_CONFIG']})
    if p.returncode==0:
        with (HERE/'rocks007').open('rb') as f:receipt['binary_sha256']=hashlib.file_digest(f,'sha256').hexdigest()
    save(HERE/'ROCKS_BUILD_RESULT_retry1.json',receipt);assert p.returncode==0,receipt
def main():
    save(HERE/'NATIVE_PREFLIGHT_QUEUE.json',dict(status='WAITING_FOR_EXPERIMENT_LOCK',pid=os.getpid(),not_a_running_timed_baseline=True))
    with (HERE.parent/'EXPERIMENT.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        save(HERE/'NATIVE_PREFLIGHT_QUEUE.json',dict(status='ADMISSION_RUNNING',pid=os.getpid()))
        if not (HERE/'rocks007').exists():retry_rocks()
        info=common();rows=[]
        for engine,fn in [('bind',bind_case),('pdns',pdns_case),('dnsrocks',rocks_case)]:
            for op in ['insert','delete','modify']:
                folder=HERE/('admission_'+engine+'_'+op);folder.mkdir(exist_ok=False)
                try:row=fn(folder,info,op)
                except Exception:row=dict(status='NATIVE_ADMISSION_ERROR_NOT_A_TIMING_RESULT',traceback=traceback.format_exc())
                row.update(engine=engine,operation=op,case=str(folder));save(folder/'RESULT.json',row);rows.append(row);save(HERE/'NATIVE_PREFLIGHT_ROWS.json',rows);print(json.dumps(row),flush=True)
        result=dict(status='PASS_ALL_NATIVE_FIXTURES' if all(r['status'].startswith('PASS') for r in rows) else 'PARTIAL_NATIVE_FIXTURES',rows=rows,not_full_COM_performance=True);save(HERE/'NATIVE_PREFLIGHT_STATUS.json',result)
        if result['status']!='PASS_ALL_NATIVE_FIXTURES':raise SystemExit(1)
if __name__=='__main__':main()
