from pathlib import Path
import fcntl,hashlib,json,os,shutil,subprocess,time
HERE=Path(__file__).resolve().parent
EXTERNAL=Path('/mnt/zimdb-newhost/external-cache')
SOURCE=EXTERNAL/'dns-4398be9512711203b8d83f8d79af578f2c46eb3f/dnsrocks'
MODULE=HERE/'rocks_module'
def sha(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
with (HERE.parent/'EXPERIMENT.lock').open('a') as lock:
    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    MODULE.mkdir(exist_ok=False)
    copied=[]
    for p in SOURCE.rglob('*'):
        rel=p.relative_to(SOURCE);dest=MODULE/rel
        if p.is_dir():dest.mkdir(exist_ok=True)
        elif p.is_file():shutil.copy2(p,dest);assert sha(p)==sha(dest);copied.append(dict(path=str(rel),sha256=sha(p)))
    shutil.copy2(HERE/'rocks_durable007.go',MODULE/'dnsdata/rdb/durable007.go')
    for leaf in ['go-mod','go-build']:
        shutil.copytree(EXTERNAL/leaf,HERE/leaf)
    for leaf in ['go-path','go-tmp']:(HERE/leaf).mkdir()
    adapter=(HERE/'rocks_native_parent.go').read_text()
    old='func main(){c:=parseConfiguration();switch c.mode{case "build":runBuild(c);case "wire":runWire(c);case "fingerprint":fingerprint();default:panic("build|wire|fingerprint required")}}'
    assert adapter.count(old)==1
    adapter=adapter.replace('"reflect"','"reflect"\n"sort"',1)
    adapter=adapter.replace(old,'')+'\n'+(HERE/'rocks_update007.go').read_text()+'''\nfunc main(){c:=parseConfiguration();switch c.mode{case "build":runBuild(c);case "wire":runWire(c);case "fingerprint":fingerprint();case "update007":runUpdate007(c);case "touched007":runTouched007(c);default:panic("unknown mode")}}\n'''
    driver=MODULE/'cmd/bench007/main.go';driver.parent.mkdir(parents=True);driver.write_text(adapter)
    (HERE/'ROCKS_MODULE_COPY.json').write_text(json.dumps(dict(upstream_files=copied,added=['dnsdata/rdb/durable007.go','cmd/bench007/main.go'],durability_change='stock constructor WAL off -> sync WAL on; production batch algorithm unchanged'),indent=2)+'\n')
    go=EXTERNAL/'go-mod/golang.org/toolchain@v0.0.1-go1.26.0.linux-amd64/bin/go'
    env={**os.environ,'GOROOT':str(go.parent.parent),'GOTOOLCHAIN':'local','GOCACHE':str(HERE/'go-build'),'GOMODCACHE':str(HERE/'go-mod'),'GOPATH':str(HERE/'go-path'),'GOTMPDIR':str(HERE/'go-tmp'),'GOMAXPROCS':'8','PKG_CONFIG_SYSROOT_DIR':'/mnt/zimdb-oldroot','PKG_CONFIG_LIBDIR':'/mnt/zimdb-oldroot/usr/lib/x86_64-linux-gnu/pkgconfig:/mnt/zimdb-oldroot/usr/share/pkgconfig','CGO_CFLAGS':'-I/mnt/zimdb-oldroot/usr/include -I/mnt/zimdb-oldroot/usr/include/x86_64-linux-gnu','CGO_LDFLAGS':'-L/mnt/zimdb-oldroot/usr/lib/x86_64-linux-gnu -Wl,-rpath,/mnt/zimdb-oldroot/usr/lib/x86_64-linux-gnu','LD_LIBRARY_PATH':'/mnt/zimdb-oldroot/usr/lib/x86_64-linux-gnu'}
    args=['taskset','-c','0-7',str(go),'build','-mod=readonly','-o',str(HERE/'rocks007'),'./cmd/bench007']
    started=time.monotonic()
    with (HERE/'rocks007_build.stdout').open('wb') as a,(HERE/'rocks007_build.stderr').open('wb') as b:p=subprocess.run(args,cwd=MODULE,env=env,stdout=a,stderr=b)
    result=dict(argv=args,cwd=str(MODULE),exit_status=p.returncode,seconds=time.monotonic()-started,stdout=(HERE/'rocks007_build.stdout').read_text(),stderr=(HERE/'rocks007_build.stderr').read_text(),environment={k:env[k] for k in ['GOROOT','GOCACHE','GOMODCACHE','GOPATH','GOTMPDIR','PKG_CONFIG_SYSROOT_DIR','PKG_CONFIG_LIBDIR','CGO_CFLAGS','CGO_LDFLAGS']})
    if p.returncode==0:result['binary_sha256']=sha(HERE/'rocks007')
    (HERE/'ROCKS_BUILD_RESULT.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result),flush=True);assert p.returncode==0
