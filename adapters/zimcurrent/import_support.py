"""Small fixture import helpers extracted from the repaired differential harness."""
import hashlib,json,subprocess,time
import dns.name,dns.rdata

def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()

def command(directory,label,argv,stdin=None,cwd=None,env=None):
    start=time.monotonic();p=subprocess.run(argv,input=stdin,cwd=cwd,env=env,capture_output=True,timeout=60)
    record=dict(argv=argv,cwd=str(cwd),stdin_sha256=hashlib.sha256(stdin).hexdigest() if stdin is not None else None,stdout=p.stdout.decode('utf-8','replace'),stderr=p.stderr.decode('utf-8','replace'),exit_status=p.returncode,wall_seconds=time.monotonic()-start)
    (directory/(label+'.json')).write_text(json.dumps(record,indent=2)+'\n')
    return record,p.stdout

def source_records(zone,origin):
    # Ferret files are one RR per line. Preserve conflicts/duplicates, unlike
    # dns.zone.from_text which stores RRsets and can replace CNAME-conflicting data.
    records=[];previous=None;default_ttl=None
    for line in zone.read_text().splitlines():
        if not line.strip() or line.lstrip().startswith(';'):continue
        if line.lstrip().startswith('$'):raise ValueError('unsupported master directive in fixture importer')
        fields=line.split();index=0
        if line[0].isspace():
            if previous is None:raise ValueError('implicit owner without previous owner')
            owner=previous
        else:owner=fields[index];index+=1;previous=owner
        ttl=None;klass='IN'
        while index<len(fields) and (fields[index].isdigit() or fields[index] in ['IN','CH','HS']):
            if fields[index].isdigit():ttl=int(fields[index]);default_ttl=ttl
            else:klass=fields[index]
            index+=1
        typ=fields[index];index+=1
        if ttl is None:
            if default_ttl is None:raise ValueError('no explicit or inherited TTL')
            ttl=default_ttl
        # split with a maximum preserves TXT content and quoted spaces.
        content=line.strip().split(None,index)[index] if index<len(fields) else ''
        name=dns.name.from_text(owner,origin=dns.name.from_text(origin)).canonicalize()
        rd=dns.rdata.from_text(klass,typ,content,origin=dns.name.from_text(origin),relativize=False)
        records.append((name,int(ttl),rd))
    return records
