"""Frozen full-COM trace construction. Output isn't a performance result."""
from pathlib import Path
import argparse,hashlib,json,os,subprocess,time
HERE=Path(__file__).resolve().parent
SOURCE=Path('/mnt/zimdb-newhost/inputs/com.zone')
SHA='c2332fe05a7c6904f72c67c283521535fdadd2e7234d174d0de6c55e3b39a564'
def digest(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def command(tag,argv):
    with (HERE/(tag+'.stdout')).open('wb') as out,(HERE/(tag+'.stderr')).open('wb') as err:
        t=time.monotonic();p=subprocess.run(list(map(str,argv)),stdout=out,stderr=err)
    result=dict(argv=list(map(str,argv)),exit_status=p.returncode,stdout=str(HERE/(tag+'.stdout')),stderr=str(HERE/(tag+'.stderr')),seconds=time.monotonic()-t)
    (HERE/(tag+'.command.json')).write_text(json.dumps(result,indent=2)+'\n');assert p.returncode==0,result
def main():
    parser=argparse.ArgumentParser();parser.add_argument('--verify',action='store_true');args=parser.parse_args()
    out=HERE/'traces_A'
    if not out.exists():
        assert SOURCE.stat().st_size==27012952680
        assert digest(SOURCE)==SHA,'source changed before sampling'
        command('compile_trace',['g++','-std=c++17','-O3','-I/mnt/zimdb-oldroot/usr/include','-I/mnt/zimdb-oldroot/usr/include/x86_64-linux-gnu',HERE/'com_trace_007.cpp','-L/mnt/zimdb-oldroot/usr/lib/x86_64-linux-gnu','-lldns','-o',HERE/'com_trace_007'])
        command('generate_trace',[HERE/'com_trace_007','generate',SOURCE,out])
    assert digest(SOURCE)==SHA,'source changed after sampling'
    meta=json.loads((out/'MANIFEST_GENERATOR.json').read_text());assert len(meta['cells'])==12
    for cell in meta['cells']:
        trace=out/cell['trace']; count=cell['count'];assert sum(cell['type_counts'].values())==count
        assert len([x for x in cell['owner_shard_operation_counts'] if x])==64
        assert len(cell['type_counts'])>=3,cell
        if count==1000000:assert len(cell['type_counts'])==5,cell
        adds=deletes=commits=0
        with trace.open() as f:
            for line in f:
                if line[0]=='+':adds+=1
                elif line[0]=='-':deletes+=1
                elif line[0]=='C':commits+=1
                else:raise AssertionError(line)
        assert commits==count//100
        assert adds==(count if cell['operation']!='delete' else 0)
        assert deletes==(count if cell['operation']!='insert' else 0)
        cell.update(trace_sha256=digest(trace),bytes=trace.stat().st_size,adds=adds,deletes=deletes,commits=commits)
    rows=[]
    for p in sorted(out.iterdir()):
        if p.is_file() and p.name!='VERIFIED_MANIFEST.json':
            with p.open('rb') as f:os.fsync(f.fileno())
            rows.append(dict(name=p.name,bytes=p.stat().st_size,sha256=digest(p)))
    result=dict(status='PASS_GENERATED_FULL_COM_COMMON_TRACES',source=str(SOURCE),source_sha256=SHA,source_bytes=SOURCE.stat().st_size,generator=meta,files=rows,semantic_scope='record storage, not DNSSEC re-signing; exact oracle covers every touched owner')
    (out/'VERIFIED_MANIFEST.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps({'status':result['status'],'manifest':str(out/'VERIFIED_MANIFEST.json'),'cells':len(meta['cells']),'files':len(rows)}),flush=True)
if __name__=='__main__':main()
