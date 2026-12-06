"""Post-hoc certification from literal native syscalls and commit acknowledgments."""
from pathlib import Path
import argparse, json, re

def certify_case(folder, engine, trace_path=None):
    folder=Path(folder)
    data=json.loads((folder/('IXFR_CLIENT.json' if engine=='bind' else 'HTTP_CLIENT.json')).read_text())
    acks=data['commits'];assert acks
    raw=(folder/'native_before_crash.syscalls').read_text()
    calls=[]
    for line in raw.splitlines():
        if engine=='bind' and 'zone.jnl' not in line:continue
        if engine=='pdns' and '/pdns.lmdb-' not in line:continue
        if not any(x in line for x in ['fsync(','fdatasync(','msync(']):continue
        m=re.match(r'^\s*\d+\s+(\d+\.\d+)\s+(fsync|fdatasync|msync)\(.*\)\s+= 0\s+<(\d+\.\d+)>$',line)
        if m:calls.append({'start':float(m[1]),'end':float(m[1])+float(m[3]),'call':m[2],'literal':line})
    if trace_path is None:trace_path=json.loads((folder/'RESULT.json').read_text())['input']
    counts=[];last_marker=0;primitives=0
    for line in Path(trace_path).read_text().splitlines():
        if line.startswith('C\t'):
            marker=int(line.split('\t')[1]);n=marker-last_marker
            assert n>0 and primitives in (n,2*n)
            counts.append((n,marker));last_marker=marker;primitives=0
        else:primitives+=1
    assert primitives==0 and len(counts)==len(acks)
    rows=[];previous=0.0;minimum=2 if engine=='bind' else 1
    for i,ack in enumerate(acks):
        epoch=ack['ack_epoch'];assert epoch>previous
        before=[c for c in calls if previous<c['start'] and c['end']<=epoch]
        assert len(before)>=minimum,{'case':str(folder),'batch':i,'previous_ack':previous,'ack':epoch,'completed_sync_calls':before}
        n,marker=counts[i];assert ack['logical_operations'] in (n,marker)
        rows.append({'batch':i,'logical_operations':n,'original_client_value':ack['logical_operations'],'cumulative_trace_marker':marker,'ack_epoch':epoch,'completed_sync_calls_since_previous_ack':before});previous=epoch
    crashed=json.loads((folder/'native_before_crash.json').read_text());recovered=json.loads((folder/'native_recovered.json').read_text())
    assert crashed['crash_test'] and crashed['exit_status']!=0 and recovered['exit_status']==0
    if engine=='bind':
        assert data['primary_offline_before_crash_and_recovery']
        storage=json.loads((folder/'PRE_CRASH_STORAGE.json').read_text())
        assert storage['initial_raw_sha256']==storage['raw_sha256_before_kill'],'journal-only recovery not proven: raw changed'
        assert storage['journal_bytes']>0
        assert not any(r['query_type']==252 for r in data['requests'])
    doc={'status':'PASS_EACH_COMMIT_HAS_NATIVE_SYNC_BEFORE_ACK','case':str(folder),'engine':engine,'batches':len(rows),'logical_operations':sum(x['logical_operations'] for x in rows),'minimum_successful_syncs_per_batch':minimum,'rows':rows,'scope':'same-host wall-clock syscall completion vs client ack; SIGKILL recovery, not device power-loss certification','count_source':'differences of frozen cumulative C markers; original client JSON retained','legacy_correction':'A successful sync observed anywhere alone did not establish per-batch ordering; this file is the ordering check.'}
    (folder/'SYNC_COMMIT_CORRELATION.json').write_text(json.dumps(doc,indent=2)+'\n')
    return {k:v for k,v in doc.items() if k!='rows'}

def main():
    p=argparse.ArgumentParser();p.add_argument('root');p.add_argument('cohorts',nargs='+');a=p.parse_args();rows=[]
    for cohort in a.cohorts:
        for folder in sorted((Path(a.root)/cohort).iterdir()):
            if not folder.is_dir() or not (folder/'RESULT.json').exists():continue
            row=json.loads((folder/'RESULT.json').read_text())
            assert row['status'].startswith('PASS'),row
            proof=certify_case(folder,row['engine']);assert proof['batches']==row['proof']['committed_batches'];rows.append(proof)
    doc={'status':'PASS_ALL_SELECTED_NATIVE_SYNC_CORRELATIONS','rows':rows,'cases':len(rows),'batches':sum(r['batches'] for r in rows)}
    out=Path(a.root)/('SYNC_CORRELATION_'+a.cohorts[-1]+'.json');out.write_text(json.dumps(doc,indent=2)+'\n');print(json.dumps(doc))
if __name__=='__main__':main()
