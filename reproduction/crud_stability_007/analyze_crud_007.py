"""Independent JSON arithmetic and coverage checks. Not an Excel writer."""
from pathlib import Path
import collections,hashlib,json,statistics
HERE=Path(__file__).resolve().parent
ARMS=['set_budgeted','set_no_deferral','set_eager','set_no_hysteresis']
OPS=['insert','delete','modify'];COUNTS=[10000,100000,500000,1000000]

def read(p):return json.loads(p.read_text(encoding='utf-8-sig'))
def stat(a):return dict(n=len(a),mean=statistics.mean(a),sample_sd=statistics.stdev(a) if len(a)>1 else None,values=a)
def main():
    ev=HERE/'evidence_current';rows=read(ev/'formal_C/RESULT_ROWS.json');status=read(ev/'formal_C/STATUS.json')
    assert status['status']=='COMPLETE_144_VALID_MATCHED_ABLATIONS' and len(rows)==144
    manifest=read(ev/'traces_A/VERIFIED_MANIFEST.json');cells={(c['operation'],c['count']):c for c in manifest['generator']['cells']}
    groups=collections.defaultdict(list)
    for r in rows:
        assert r['status']=='PASS' and r['source_sha256']==manifest['source_sha256']
        assert r['binary_sha256']=='0250bfcb3417434dfb0ecf2a039446a2ad7f44e7dc03893a227cde144a9eeb7e'
        assert r['image_sha256']=='d726055f2490c8e646a017d3fe1b6a0b36498cb392d1c1253160e80e3d8cc17e'
        c=cells[r['operation'],r['count']];m=r['metrics'];proof=r['exact_validation']
        folder=ev/'formal_C'/Path(r['case']).name
        command=read(folder/'MEASUREMENT.json')
        assert command['exit_status']==0 and command['stderr']=='' and command['wall_seconds']==r['wall_seconds']
        assert json.loads(command['stdout'])['metrics']==m
        if r['validation_method']=='ACTUAL_RECOVERY_EXACT_ALL_TOUCHED_OWNER_MULTISET':
            v=read(folder/'VALIDATION_COMMAND.json');assert v['producer_exit_status']==v['consumer_exit_status']==0
            assert json.loads(v['consumer_stdout'])==proof
        else:
            v=read(folder/'VALIDATION_IDENTITY.json');assert v['equal'] and v['bytes_compared']==r['journal_bytes']
            ref=ev/'formal_C'/Path(v['reference_case']).name
            vref=read(ref/'VALIDATION_COMMAND.json');assert vref['producer_exit_status']==vref['consumer_exit_status']==0
            assert json.loads(vref['consumer_stdout'])==proof
        assert r['trace_sha256']==c['trace_sha256'] and proof['status']=='PASS_EXACT_TOUCHED_OWNER_MULTISET'
        assert proof['owners']==c['owners']==m['loaded_owners']
        assert m['updates']==r['count']*(2 if r['operation']=='modify' else 1)
        assert m['durable_commits']==r['count']//100 and all(n>0 for n in m['owner_shard_counts'])
        assert sum(m['owner_shard_counts'])==c['owners']
        if r['policy']=='set_budgeted':
            work=m['materialization_work_bytes']+m['rebase_work_bytes']+m['layout_work_bytes']
            assert work<=2*m['materialization_first_base_bytes']+5*m['assignment_charge_bytes']
            assert m['layout_work_bytes']<=m['layout_credit_deposited']
            assert m['rebase_work_bytes']<=4*m['mutation_charge_bytes']
        groups[r['operation'],r['count'],r['policy']].append(r)
    assert len(groups)==48
    methods=collections.Counter(r['validation_method'] for r in rows)
    assert methods=={'ACTUAL_RECOVERY_EXACT_ALL_TOUCHED_OWNER_MULTISET':48,'EXACT_BYTE_IDENTICAL_TO_RECOVERED_SAME_ARM_REFERENCE':96}
    summaries=[]; comparisons=[]
    for op in OPS:
        for count in COUNTS:
            by={}
            for arm in ARMS:
                g=sorted(groups[op,count,arm],key=lambda r:r['repetition'])
                assert [r['repetition'] for r in g]==[1,2,3]
                for key in ['journal_sha256','journal_bytes']:
                    assert len({r[key] for r in g})==1
                actual=[r['recovery_exact_check_seconds'] for r in g if r['recovery_exact_check_seconds'] is not None]
                assert len(actual)==1
                summary=dict(operation=op,count=count,policy=arm,wall=stat([r['wall_seconds'] for r in g]),native=stat([r['native_seconds'] for r in g]),peak_rss=stat([r['peak_rss_bytes'] for r in g]),recovery_exact=stat(actual),metrics={k:stat([r['metrics'][k] for r in g]) for k in ['base_owners_read','materializations','local_rebases','layout_switches','materialization_work_bytes','rebase_work_bytes','layout_work_bytes','consumer_reference_rewrites']})
                summaries.append(summary);by[arm]=summary
            comparisons.append(dict(operation=op,count=count,full_mean_seconds=by[ARMS[0]]['wall']['mean'],no_deferral_over_full=by[ARMS[1]]['wall']['mean']/by[ARMS[0]]['wall']['mean'],eager_over_full=by[ARMS[2]]['wall']['mean']/by[ARMS[0]]['wall']['mean'],no_hysteresis_over_full=by[ARMS[3]]['wall']['mean']/by[ARMS[0]]['wall']['mean'],all_full_rebases_zero=all(r['metrics']['local_rebases']==0 for r in groups[op,count,ARMS[0]]),all_full_layout_work_zero=all(r['metrics']['layout_work_bytes']==0 for r in groups[op,count,ARMS[0]])))
    native_path=ev/'native_dnsrocks_007/RESULT_ROWS.json';native=read(native_path) if native_path.exists() else []
    native_status=read(ev/'native_dnsrocks_007/STATUS.json') if (ev/'native_dnsrocks_007/STATUS.json').exists() else None
    ng=collections.defaultdict(list)
    for r in native:
        assert r['status']=='PASS' and r['exact_validation']['status']=='PASS_EXACT_TOUCHED_OWNER_MULTISET'
        assert r['source_sha256']==manifest['source_sha256'] and r['trace_sha256']==cells[r['operation'],r['count']]['trace_sha256']
        folder=ev/'native_dnsrocks_007'/Path(r['case']).name;cmd=read(folder/'MEASUREMENT.json')
        assert cmd['exit_status']==0 and cmd['wall_seconds']==r['wall_seconds']
        docs=[json.loads(line) for line in cmd['stdout'].splitlines() if line.startswith('{')];doc=next(d for d in docs if d.get('type')=='SUMMARY')
        assert doc['open_parse_update_commit_seconds']==r['native_seconds'] and doc['close_extra_sync_seconds']==r['close_extra_sync_seconds']
        assert doc['updates']==r['count']*(2 if r['operation']=='modify' else 1) and doc['logical_operations']==r['count'] and doc['durable_commits']==r['count']//100
        assert doc['sync_on_write'] and not doc['disable_wal']
        v=read(folder/'VALIDATION_COMMAND.json');assert v['producer_exit_status']==v['consumer_exit_status']==0 and json.loads(v['consumer_stdout'])==r['exact_validation']
        archive=read(folder/'NATIVE_ARCHIVE.json');assert archive['status']=='PASS_FULL_FILE_RECONSTRUCTION_AND_HASHES' and archive['native_logical_bytes']==r['native_file_bytes']==sum(f['bytes'] for f in archive['files'])
        ng[r['operation'],r['count']].append(r)
    ns=[]
    for (op,count),g in sorted(ng.items()):
        assert len({r['repetition'] for r in g})==len(g)
        ns.append(dict(operation=op,count=count,wall=stat([r['wall_seconds'] for r in g]),native=stat([r['native_seconds'] for r in g]),close_extra_sync=stat([r['close_extra_sync_seconds'] for r in g]),peak_rss=stat([r['peak_rss_bytes'] for r in g]),recovery_exact=stat([r['recovery_exact_check_seconds'] for r in g])))
    complete_native=native_status is not None and native_status['status']=='COMPLETE_36_VALID_NATIVE_COM_DNSROCKS' and len(native)==36
    if complete_native:assert len(ng)==12 and all(sorted(r['repetition'] for r in g)==[1,2,3] for g in ng.values())
    pr=ev/'pressure_com_C/RESULT_ROWS.json';pressure=read(pr) if pr.exists() else [];pg=collections.defaultdict(list)
    for r in pressure:
        assert r['status']=='PASS_CONSTRUCTED_STRESS_NOT_RANDOM_COM' and r['exact_validation']['status']=='PASS_EXACT_TOUCHED_OWNER_MULTISET'
        assert r['binary_sha256']==rows[0]['binary_sha256'] and r['image_sha256']==rows[0]['image_sha256']
        assert len(r['cell']['owner_shards'])==64 and r['exact_validation']['owners']==r['cell']['owners']
        folder=ev/'pressure_com_C'/Path(r['case']).name;v=read(folder/'MEASUREMENT.json');assert v['exit_status']==0 and v['wall_seconds']==r['wall_seconds']
        assert json.loads(v['stdout'])['metrics']==r['metrics']
        v=read(folder/'VALIDATION_COMMAND.json');assert v['producer_exit_status']==v['consumer_exit_status']==0 and json.loads(v['stdout'])==r['exact_validation']
        if r['policy']=='set_budgeted':
            m=r['metrics'];assert m['materialization_work_bytes']+m['rebase_work_bytes']+m['layout_work_bytes']<=2*m['materialization_first_base_bytes']+5*m['assignment_charge_bytes']
        pg[r['mode'],r['policy']].append(r)
    ps=[dict(mode=mode,policy=arm,wall=stat([r['wall_seconds'] for r in g]),metrics={k:stat([r['metrics'][k] for r in g]) for k in ['materializations','local_rebases','layout_switches','materialization_work_bytes','rebase_work_bytes','layout_work_bytes','consumer_reference_rewrites']}) for (mode,arm),g in sorted(pg.items())]
    pressure_status=read(ev/'pressure_com_C/STATUS.json') if (ev/'pressure_com_C/STATUS.json').exists() else None
    pressure_complete=pressure_status is not None and pressure_status['status']=='COMPLETE_24_CONSTRUCTED_STRESS_NOT_RANDOM_COM' and len(pressure)==24
    if pressure_complete:assert len(pg)==8 and all(sorted(r['repetition'] for r in g)==[1,2,3] for g in pg.values())
    result=dict(status='PASS_144_FORMAL_ABLATION_CHECKS',formal_rows=len(rows),validation_methods=dict(methods),summaries=summaries,comparisons=comparisons,native_dnsrocks_complete=complete_native,native_dnsrocks_rows=len(native),native_dnsrocks_summaries=ns,pressure_complete=pressure_complete,pressure_rows=len(pressure),pressure_summaries=ps,all_three_baselines_win_claim_supported=False,missing_full_baselines=['bind','pdns'])
    out=HERE/'ANALYSIS_007.json';out.write_text(json.dumps(result,indent=2,ensure_ascii=False)+'\n')
    print(json.dumps({k:v for k,v in result.items() if k not in ['summaries','native_dnsrocks_summaries','pressure_summaries']},ensure_ascii=False))

if __name__=='__main__':main()
