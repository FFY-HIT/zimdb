#!/usr/bin/env python3
"""Build experiment helpers into a fresh directory without changing upstream trees."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess

HERE=Path(__file__).resolve().parent
ROOT=HERE.parent

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('target',choices=['trace','projection','rocks','all'])
    p.add_argument('--out',type=Path,required=True)
    p.add_argument('--dnsrocks-source',type=Path,help='Pinned upstream dnsrocks module root, not its repository parent')
    p.add_argument('--cxx',default=os.environ.get('CXX','g++'))
    p.add_argument('--include',action='append',default=[],type=Path)
    p.add_argument('--library-dir',action='append',default=[],type=Path)
    a=p.parse_args();out=a.out.resolve()
    if out==ROOT or ROOT in out.parents:p.error('--out must be outside the source checkout')
    if a.target in {'rocks','all'} and not a.dnsrocks_source:p.error('--dnsrocks-source is required')
    out.mkdir(parents=True,exist_ok=True)
    ledger=out/(a.target+'-build.json')
    if ledger.exists():p.error('Target already has a build ledger; choose a fresh output directory')
    rows=[]
    def run(argv,cwd=None,env=None):
        argv=[str(x) for x in argv]
        r=subprocess.run(argv,cwd=cwd,env=env,capture_output=True,text=True)
        rows.append(dict(argv=argv,cwd=str(cwd) if cwd else None,stdout=r.stdout,stderr=r.stderr,exit_status=r.returncode))
        ledger.write_text(json.dumps(rows,indent=2)+'\n')
        if r.returncode:raise SystemExit(r.stderr or str(r.returncode))
    if a.target in {'trace','all'}:
        run([a.cxx,'-O3','-std=c++17',*['-I'+str(x.resolve()) for x in a.include],
             HERE/'crud_stability_007/com_trace_007.cpp',*['-L'+str(x.resolve()) for x in a.library_dir],
             '-lldns','-o',out/'com-trace'])
    if a.target in {'projection','all'}:
        for name in ['axfr_source','source_projection','volume_fingerprint']:
            run(['go','build','-mod=readonly','-o',out/name,HERE/'adapters'/(name+'.go')],cwd=HERE/'go_tools')
    if a.target in {'rocks','all'}:
        host=a.dnsrocks_source.resolve()
        if not (host/'go.mod').is_file() or not (host/'dnsdata/rdb/rdb.go').is_file():
            p.error('--dnsrocks-source is not a supported module root')
        stage=out/'rocks-module'
        if stage.exists():p.error('rocks-module already exists; use a fresh output directory')
        shutil.copytree(host,stage,ignore=shutil.ignore_patterns('.git','build','__pycache__','*.o'))
        shutil.copy2(HERE/'crud_stability_007/rocks_durable007.go',stage/'dnsdata/rdb/durable007.go')
        source=(HERE/'crud_stability_007/rocks_native_parent.go').read_text()
        old='func main(){c:=parseConfiguration();switch c.mode{case "build":runBuild(c);case "wire":runWire(c);case "fingerprint":fingerprint();default:panic("build|wire|fingerprint required")}}'
        if source.count(old)!=1:raise ValueError('Unexpected frozen parent driver entry point')
        source=source.replace('"reflect"','"reflect"\n"sort"',1).replace(old,'')
        source+='\n'+(HERE/'crud_stability_007/rocks_update007.go').read_text()
        source+='\nfunc main(){c:=parseConfiguration();switch c.mode{case "build":runBuild(c);case "wire":runWire(c);case "fingerprint":fingerprint();case "update007":runUpdate007(c);case "touched007":runTouched007(c);default:panic("unknown mode")}}\n'
        driver=stage/'cmd/bench007/main.go';driver.parent.mkdir(parents=True);driver.write_text(source)
        run(['go','build','-mod=readonly','-o',out/'rocks007','./cmd/bench007'],cwd=stage,env={**os.environ,'CGO_ENABLED':'1'})
    print(json.dumps(dict(status='PASS_HELPER_BUILDS',target=a.target,commands=len(rows),output=str(out))))

if __name__=='__main__':main()
