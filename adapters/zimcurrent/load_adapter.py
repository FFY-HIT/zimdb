"""Preserve host import semantics before encoding; queries still read ZIMDNS1.

PowerDNS prototype uses a fresh, transient LMDB staging database to invoke the
unmodified parser/validator and retain its record order. This is NOT a loading
performance optimization, and its cost must not be omitted in a load benchmark.
No native database is used by a candidate query process.
"""
from pathlib import Path
import argparse,collections,json,os,shutil,struct,traceback
import dns.name,dns.rdata,dns.rdatatype
import import_support as p

def parse_flat(text,origin):
    current=dns.name.from_text(origin);previous=None;default=None;records=[]
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith(';'):continue
        fields=raw.split()
        if fields[0].upper()=='$ORIGIN':current=dns.name.from_text(fields[1],origin=current);continue
        if fields[0].upper()=='$TTL':default=int(fields[1]);continue
        index=0
        if raw[0].isspace():
            if previous is None:raise ValueError('implicit owner without previous owner')
            owner=previous
        else:owner=dns.name.from_text(fields[0],origin=current).canonicalize();previous=owner;index=1
        ttl=None;klass='IN'
        while index<len(fields) and (fields[index].isdigit() or fields[index] in ['IN','CH','HS']):
            if fields[index].isdigit():ttl=int(fields[index]);default=ttl
            else:klass=fields[index]
            index+=1
        typ=fields[index];index+=1
        if ttl is None:
            if default is None:raise ValueError('no explicit or inherited TTL')
            ttl=default
        content=raw.strip().split(None,index)[index]
        rd=dns.rdata.from_text(klass,typ,content,origin=current,relativize=False)
        records.append((owner,ttl,rd))
    return records

def rrwire(name,ttl,rd):
    data=rd.to_digestable()
    return name.to_wire()+struct.pack('!HHIH',rd.rdtype,rd.rdclass,ttl,len(data))+data

def load(engine,source,origin,work):
    work.mkdir(parents=True,exist_ok=False)
    report=dict(engine=engine,source=str(source),source_sha256=p.sha(source),origin=origin,work=str(work))
    canonical=work/'native_normalized.zone'
    try:
        if engine=='bind':
            cmd=[shutil.which('named-checkzone'),'-q','-k','fail','-D','-o',str(canonical),origin,str(source)]
            validation,_=p.command(work,'native_validate',cmd);report['validation']=validation
            if validation['exit_status']!=0:report['status']='LOAD_REJECTED';return report
            records=parse_flat(canonical.read_text(),origin)
        elif engine=='pdns':
            d=work/'parser_stage';d.mkdir()
            conf=['launch=lmdb','module-dir='+os.environ.get('PDNS_MODULE_DIR','/usr/lib/x86_64-linux-gnu/pdns'),'lmdb-filename='+str(d/'input.lmdb'),'lmdb-shards=1','lmdb-map-size=64','zone-cache-refresh-interval=0','security-poll-suffix=']
            (d/'pdns.conf').write_text('\n'.join(conf)+'\n')
            validation,_=p.command(work,'native_validate',[os.environ.get('PDNSUTIL','pdnsutil'),'--config-dir='+str(d),'zone','load',origin,str(source)])
            report['validation']=validation
            if validation['exit_status']!=0:report['status']='LOAD_REJECTED';return report
            export,raw=p.command(work,'native_parser_records',[os.environ.get('PDNSUTIL','pdnsutil'),'--config-dir='+str(d),'zone','list',origin])
            if export['exit_status']!=0:report['status']='EXECUTION_ERROR';report['export']=export;return report
            canonical.write_bytes(raw);records=parse_flat(raw.decode(),'.')
        elif engine=='dnsrocks':
            # Same independent fixture parser as the frozen native-v1 loader.
            records=p.source_records(source,origin)
        else:raise ValueError(engine)
        normalized=work/'explicit.zone'
        normalized.write_text(''.join(f'{name} {ttl} IN {dns.rdatatype.to_text(rd.rdtype)} {rd.to_text(origin=None,relativize=False)}\n' for name,ttl,rd in records))
        image=work/'zone.zim';image_origin='.' if engine=='dnsrocks' else origin
        build,_=p.command(work,'zimdb_build',[os.environ.get('ZIMDB_NATIVE','zimdb-native'),'build','--zone',str(normalized),'--origin',image_origin,'--out',str(image),'--work',str(work/'build_work'),'--codec','zstd','--page-layout','columnar','--index','cow','--key-codec','compact','--ns-templates','1','--nsec3-links','1'])
        report['build']=build
        if build['exit_status']!=0:report['status']='ENCODE_REJECTED';return report
        byowner=collections.defaultdict(list)
        for i,(name,ttl,rd) in enumerate(records):byowner[str(name)].append((i,name,ttl,rd))
        selected=[]
        for values in byowner.values():
            types=collections.Counter(rd.rdtype for _,_,_,rd in values)
            duplicates=len({rrwire(name,ttl,rd) for _,name,ttl,rd in values})<len(values)
            if types[5]>1 or types[39]>1 or types[6]>1 or (types[5] and len(types)>1) or (engine=='dnsrocks' and duplicates):selected+=values
        selected.sort(key=lambda x:x[0]);order=Path(str(image)+'.order')
        with order.open('wb') as out:
            for _,name,ttl,rd in selected:
                wire=rrwire(name,ttl,rd);out.write(struct.pack('!I',len(wire))+wire)
        report.update(status='LOADED',image=str(image),image_sha256=p.sha(image),image_origin=image_origin,normalized=str(normalized),normalized_sha256=p.sha(normalized),order_file=str(order),order_sha256=p.sha(order),order_records=len(selected),record_count=len(records),staging_database_used_for_queries=False)
        return report
    except Exception:
        report['status']='FIXTURE_IMPORT_REJECTED' if engine=='dnsrocks' else 'EXECUTION_ERROR';report['exception']=traceback.format_exc();return report
    finally:(work/'LOAD_RESULT.json').write_text(json.dumps(report,indent=2)+'\n')

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--engine',required=True);ap.add_argument('--source',required=True);ap.add_argument('--origin',required=True);ap.add_argument('--work',required=True);a=ap.parse_args()
    result=load(a.engine,Path(a.source),a.origin,Path(a.work));print(json.dumps(result));raise SystemExit(0 if result['status']=='LOADED' else 1)
if __name__=='__main__':main()
