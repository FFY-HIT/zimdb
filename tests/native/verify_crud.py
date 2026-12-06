"""Native walking-spine / regression checks. No synthetic timing is a COM result."""
from pathlib import Path
import collections,hashlib,json,os,struct,subprocess,sys,random,shutil,tempfile

HERE=Path(__file__).resolve().parent
OUTPUT=Path(os.environ['ZIMDB_TEST_OUTPUT']).resolve() if 'ZIMDB_TEST_OUTPUT' in os.environ else Path(tempfile.mkdtemp(prefix='zimdb-crud-tests-'))
OUTPUT.mkdir(parents=True,exist_ok=True)
BASE=OUTPUT/'spine'
DEFAULT_BINARY=HERE.parents[1]/'experiments/queryable_zone/native_zone'
BIN=Path(os.environ.get('ZIMDB_BINARY',os.environ.get('ZIM007_PARENT',str(DEFAULT_BINARY)))).resolve()
SET_MODE=os.environ.get('ZIM007_SET_MODE','1')=='1'

def name(s):
    return b''.join(bytes([len(a)])+a.encode() for a in s.rstrip('.').split('.'))+b'\0'
def rr(owner,t,rdata):return name(owner)+struct.pack('!HHIH',t,1,3600,len(rdata))+rdata
def state(path):
    result={}; key=None
    for line in path.read_text().splitlines():
        a=line.split('\t')
        if a[0]=='OWNER':key=a[1];result[key]=collections.Counter()
        else:result[key][a[2]]+=int(a[1])
    return result
def execute(tag,args,expected=0):
    p=subprocess.run(list(map(str,args)),capture_output=True)
    row=dict(argv=list(map(str,args)),stdout=p.stdout.decode('utf-8','replace'),stderr=p.stderr.decode('utf-8','replace'),exit_status=p.returncode)
    (BASE/(tag+'.command.json')).write_text(json.dumps(row,indent=2)+'\n')
    assert p.returncode==expected,row
    return row

def spine():
    global BASE
    i=1
    while BASE.exists():BASE=OUTPUT/('spine_rerun_'+str(i));i+=1
    BASE.mkdir(exist_ok=False)
    (BASE/'example.zone').write_text('example. 3600 IN SOA ns.example. hostmaster.example. 1 3600 600 86400 300\nexample. 3600 IN NS ns.example.\na.example. 3600 IN A 192.0.2.1\na.example. 3600 IN NS ns.provider.test.\nb.example. 3600 IN AAAA 2001:db8::1\n')
    execute('build',[BIN,'build','--zone',BASE/'example.zone','--origin','example.','--out',BASE/'base.zim','--work',BASE/'work','--loader','legacy','--codec','zstd','--pool','none','--front-code','1','--index','cow','--key-codec','compact','--page-layout','columnar','--ns-pool-entries','128','--memory-mib','64','--ns-templates','1','--nsec3-links','1'])
    image=BASE/'base.zim'; before=hashlib.sha256(image.read_bytes()).hexdigest()
    old=rr('a.example.',1,bytes([192,0,2,1])).hex(); new=rr('a.example.',1,bytes([192,0,2,2])).hex()
    trace=BASE/'trace.tsv'; trace.write_text('-\t'+old+'\n+\t'+new+'\nC\t1\n')
    execute('apply',[BIN,'stable-crud','--image',image,'--trace',trace,'--out',BASE/'overlay','--explicit-boundaries','1','--state-out',BASE/'state.tsv'])
    execute('recover',[BIN,'stable-recover','--image',image,'--overlay',BASE/'overlay','--state-out',BASE/'replayed.tsv'])
    seen=state(BASE/'state.tsv'); assert seen==state(BASE/'replayed.tsv')
    assert len(seen)==1 and sum(seen['6200'].values())==2
    assert seen['6200'][new]==1 and seen['6200'][old]==0
    assert before==hashlib.sha256(image.read_bytes()).hexdigest()
    result=dict(status='PASS_SYNTHETIC_SPINE_NOT_COM',binary=str(BIN),operation='actual RDATA replacement, same committed frame',owners=1,records=2,base_unchanged=True,restored_state_equal=True)
    (BASE/'RESULT.json').write_text(json.dumps(result,indent=2)+'\n'); print(json.dumps(result))

def key(owner):
    labels=owner.rstrip('.').split('.')[:-1]
    return b''.join(bytes(b+1 for b in a.encode())+b'\0' for a in reversed(labels)).hex()
def unit():
    global BASE,BIN
    BASE=OUTPUT/('unit_C' if SET_MODE else 'unit_B');i=1
    while BASE.exists():BASE=OUTPUT/(('unit_C_rerun_' if SET_MODE else 'unit_B_rerun_')+str(i));i+=1
    BASE.mkdir(exist_ok=False)
    BIN=Path(os.environ.get('ZIMDB_BINARY',os.environ.get('ZIM007_BINARY',str(DEFAULT_BINARY)))).resolve()
    policies=['set_budgeted','set_no_deferral','set_eager','set_no_hysteresis'] if SET_MODE else ['budgeted','budgeted_eager','budgeted_no_hysteresis']
    full=policies[0]
    rng=random.Random(20261204007)
    rows=['example. 3600 IN SOA ns.example. hostmaster.example. 1 3600 600 86400 300','example. 3600 IN NS ns.example.']
    oracle={}; trace=[]; owners=[f'n{i:04}.example.' for i in range(256)]
    for i,o in enumerate(owners):
        wires=[rr(o,1,bytes([192,0,2,i])),rr(o,2,name('ns.provider.test.')),rr(o,28,bytes.fromhex('20010db8')+i.to_bytes(12,'big')),rr(o,16,b'\2ok')]
        rows += [f'{o} 3600 IN A 192.0.2.{i}',f'{o} 3600 IN NS ns.provider.test.',f'{o} 3600 IN AAAA 2001:db8::{i:x}',f'{o} 3600 IN TXT "ok"']
        oracle[o]=collections.Counter(w.hex() for w in wires)
    for i in range(30000):
        o=rng.choice(owners); mode=i%3
        if not oracle[o]:mode=0
        if mode:
            old=rng.choice(list(oracle[o]));trace.append('-\t'+old);oracle[o][old]-=1
            if not oracle[o][old]:del oracle[o][old]
        if mode!=1:
            t=[1,2,28,16][rng.randrange(4)]
            data={1:bytes([198,18,(i>>8)&255,i&255]),2:name(f'u{i}.provider.test.'),28:bytes.fromhex('20010db8')+i.to_bytes(12,'big'),16:bytes([len(str(i))])+str(i).encode()}[t]
            new=rr(o,t,data).hex();assert not oracle[o][new]
            oracle[o][new]+=1;trace.append('+\t'+new)
        if (i+1)%100==0:trace.append('C\t'+str(i+1))
    (BASE/'random.zone').write_text('\n'.join(rows)+'\n');(BASE/'random.trace').write_text('\n'.join(trace)+'\n')
    build=[BIN,'build','--zone',BASE/'random.zone','--origin','example.','--out',BASE/'random.zim','--work',BASE/'build','--loader','legacy','--codec','zstd','--pool','none','--front-code','1','--index','cow','--key-codec','compact','--page-layout','columnar','--ns-pool-entries','128','--memory-mib','64','--ns-templates','1','--nsec3-links','1']
    execute('random_build',build)
    digest=hashlib.sha256((BASE/'random.zim').read_bytes()).hexdigest()
    results={}
    expected={key(o):v for o,v in oracle.items()}
    for p in policies:
        a=execute('random_'+p,[BIN,'stable-crud','--image',BASE/'random.zim','--trace',BASE/'random.trace','--out',BASE/p,'--policy',p,'--explicit-boundaries','1','--state-out',BASE/(p+'.state')])
        assert state(BASE/(p+'.state'))==expected
        b=execute('recover_'+p,[BIN,'stable-recover','--image',BASE/'random.zim','--overlay',BASE/p,'--policy',p,'--state-out',BASE/(p+'.replayed')])
        assert state(BASE/(p+'.replayed'))==expected
        stats=json.loads(a['stdout']);m=stats['metrics']
        if p==full:
            assert m['rebase_work_bytes']<=4*m['mutation_charge_bytes'] and m['layout_work_bytes']<=m['layout_credit_deposited']
            if SET_MODE:assert m['materialization_work_bytes']+m['rebase_work_bytes']<=2*m['materialization_first_base_bytes']+4*m['assignment_charge_bytes']
        assert digest==hashlib.sha256((BASE/'random.zim').read_bytes()).hexdigest()
        results[p]=stats
    # A deliberately adversarial SYNTHETIC threshold-crossing check, not COM.
    long0='.'.join(['a'*60,'b'*60,'c'*60,'d'*50,'test'])+'.'
    long1='.'.join(['e'*60,'b'*60,'c'*60,'d'*50,'test'])+'.'
    rows=rows[:2];trace=[];pressure_owners=[f'p{i:04}.example.' for i in range(128)]
    for i,o in enumerate(pressure_owners):
        rows.append(f'{o} 3600 IN NS '+[long0,long1][i//64])
        if SET_MODE:
            warm=[rr(o,16,bytes([len('warm'+str(j))])+('warm'+str(j)).encode()).hex() for j in range(64)]
            trace += ['+\t'+w for w in warm]+['-\t'+w for w in warm]
        else:
            w=rr(o,16,b'\4warm').hex();trace += ['+\t'+w,'-\t'+w]
    trace.append('C\twarmup')
    for i in range(10000):
        n=rng.randrange(128);o=pressure_owners[n];a=rr(o,2,name([long0,long1][n//64])).hex();b=rr(o,2,name([long1,long0][n//64])).hex()
        trace += ['-\t'+a,'+\t'+b,'-\t'+b,'+\t'+a]
        if (i+1)%50==0:trace.append('C\t'+str(i+1))
    (BASE/'pressure.zone').write_text('\n'.join(rows)+'\n');(BASE/'pressure.trace').write_text('\n'.join(trace)+'\n')
    build[3]=BASE/'pressure.zone';build[7]=BASE/'pressure.zim';build[9]=BASE/'pressure_build';execute('pressure_build',build)
    pressure={}
    for p in policies:
        a=execute('pressure_'+p,[BIN,'stable-crud','--image',BASE/'pressure.zim','--trace',BASE/'pressure.trace','--out',BASE/('pressure_'+p),'--policy',p,'--explicit-boundaries','1','--state-out',BASE/('pressure_'+p+'.state')])
        pressure[p]=json.loads(a['stdout'])
    assert all(state(BASE/('pressure_'+p+'.state'))==state(BASE/('pressure_'+full+'.state')) for p in policies)
    assert pressure[full]['metrics']['layout_work_bytes']<=pressure[full]['metrics']['layout_credit_deposited']
    no_hysteresis='set_no_hysteresis' if SET_MODE else 'budgeted_no_hysteresis'
    assert pressure[no_hysteresis]['metrics']['layout_work_bytes']>pressure[full]['metrics']['layout_work_bytes']
    # A truncated uncommitted tail must not apply either half of a modify.
    shutil.copytree(BASE/full,BASE/'tail')
    with (BASE/'tail/operations.zlog').open('ab') as f:f.write(b'partial-uncommitted')
    execute('recover_tail',[BIN,'stable-recover','--image',BASE/'random.zim','--overlay',BASE/'tail','--policy',full,'--state-out',BASE/'tail.state'])
    assert state(BASE/'tail.state')==expected
    if SET_MODE:
        execute('reject_wrong_log_semantics',[BIN,'stable-recover','--image',BASE/'random.zim','--overlay',BASE/full,'--policy','budgeted'],1)
        o='fresh.example.';existing=rr(owners[0],1,bytes([192,0,2,0])).hex();new=rr(o,16,b'\3new').hex();absent=rr(o,16,b'\6absent').hex()
        (BASE/'idempotent.trace').write_text('+\t'+existing+'\n+\t'+existing+'\n-\t'+absent+'\n+\t'+new+'\n+\t'+new+'\n-\t'+new+'\n-\t'+new+'\nC\tidempotent\n')
        execute('idempotent_apply',[BIN,'stable-crud','--image',BASE/'random.zim','--trace',BASE/'idempotent.trace','--out',BASE/'idempotent','--policy',full,'--explicit-boundaries','1','--state-out',BASE/'idempotent.state'])
        seen=state(BASE/'idempotent.state');assert seen[key(o)]==collections.Counter();assert seen[key(owners[0])][existing]==1
    result=dict(status='PASS_UNIT_NOT_COM',random_logical_operations=30000,random_owners=256,rr_types=[1,2,16,28],exact_state_and_recovery=True,random=results,synthetic_pressure=pressure,truncated_tail_ignored=True)
    (BASE/'RESULT.json').write_text(json.dumps(result,indent=2)+'\n'); print(json.dumps({'status':result['status'],'unit_result':str(BASE/'RESULT.json'),'pressure_work':{p:pressure[p]['metrics']['layout_work_bytes'] for p in policies}}))

if __name__=='__main__':
    if sys.argv[1:]==['spine']:spine()
    elif sys.argv[1:]==['unit']:unit();spine()
    else:raise SystemExit('not implemented rung: '+repr(sys.argv[1:]))
