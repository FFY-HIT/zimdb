"""Only complete three-repetition groups receive means; no admission substitution."""
from pathlib import Path
import json,math,statistics,hashlib,datetime
R=Path(r'C:\Users\Administrator\Desktop\BOGI_loop\implement-stage\czds-four-engine-20261202')
D=Path(r'D:\ZimDB_final_results\20261204_verified_final\native_formal_010')
def rd(p):return json.loads(p.read_text(encoding='utf-8-sig'))
def mean_sd(values):return {'n':len(values),'mean':statistics.mean(values),'sample_sd':statistics.stdev(values) if len(values)>1 else None,'values':values}
A=rd(R/'crud_stability_007/ANALYSIS_007.json')
manifest=rd(R/'crud_stability_007/evidence_current/traces_A/VERIFIED_MANIFEST.json')
cells={(c['operation'],c['count']):c for c in manifest['generator']['cells']}
rows=rd(D/'RESULT_ROWS_v2.json') if (D/'RESULT_ROWS_v2.json').exists() else []
assert len({(r['engine'],r['operation'],r['count'],r['repetition']) for r in rows})==len(rows)
for r in rows:
    assert r['status']=='PASS_FULL_COM_UNTRACED_FORMAL_NATIVE' and r['method_version']=='v2'
    assert r['full_COM'] and not r['strace']
    assert r['source_COM_sha256']=='c2332fe05a7c6904f72c67c283521535fdadd2e7234d174d0de6c55e3b39a564'
    assert r['oracle_sha256']=='97a8adacd1cffdec195ff334a173b85f6d7d0435692dd80356b5dc25c95b2eba'
    assert r['trace_sha256']==cells[r['operation'],r['count']]['trace_sha256']
    assert r['proof']['owners']==cells[r['operation'],r['count']]['owners']
    assert r['native_commit_batches']==r['proof']['committed_batches']==r['count']//100
    for k in ['cold_command_wall_seconds','ready_update_seconds','startup_seconds','shutdown_seconds','recovery_readback_seconds']:assert math.isfinite(r[k]) and r[k]>=0
    assert r['proof']['status']=='PASS_EXACT_TOUCHED_OWNER_MULTISET'
    assert r['retention_status']=='PASS_D_ARCHIVE_AND_ALL_PAYLOAD_HASHES'
    case=Path(r['D_case']);assert rd(case/'COMMAND.json')['exit_status']==0
    assert rd(case/'RESULT.json')['worker_sha256']==r['worker_sha256']
    assert rd(case/'writer.json')['exit_status']==rd(case/'recovered.json')['exit_status']==0
    assert json.loads(rd(case/'EXACT_VERIFY.json')['stdout'])==r['proof']
z={(s['operation'],s['count']):s for s in A['summaries'] if s['policy']=='set_budgeted'}
d={(s['operation'],s['count']):s for s in A['native_dnsrocks_summaries']}
def old(s):return f"{s['wall']['mean']:.6f} ± {s['wall']['sample_sd']:.6f}"
def native(engine,op,count,metric):
    g=sorted([r for r in rows if (r['engine'],r['operation'],r['count'])==(engine,op,count)],key=lambda x:x['repetition'])
    if len(g)!=3:return f'待齐全（{len(g)}/3）'
    assert [r['repetition'] for r in g]==[1,2,3]
    s=mean_sd([r[metric] for r in g]);return f"{s['mean']:.6f} ± {s['sample_sd']:.6f}"
lines=['# COM CRUD 四系统对照：原始结果持续补充','',f'已完成并经D盘归档核验的新BIND/PDNS正式执行：{len(rows)}/72。更新时间：{datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=8))).isoformat()}。','',
       '原ZimDB/DNSrocks三轮均值原样保留。新系统只有同一配置三个有效重复齐全才显示均值±样本标准差；没有用5操作fixture、10k带strace准入或v1方法加固前试跑补齐。','',
       '## 新进程完整更新命令时间（秒）','',
       'BIND/PDNS从原生进程启动到原生退出，包含初始化、更新及关闭；原生基底恢复、配置、独立核验不计入。新进程不等于操作系统冷缓存。尤其BIND启动读取完整COM的成本不能冒充更新算法成本，因此下方单列服务就绪后的窗口。','',
       '|操作|次数|ZimDB|BIND raw+IXFR|PowerDNS LMDB|DNSrocks RocksDB|','|---|---:|---:|---:|---:|---:|']
labels={'insert':'新增','delete':'删除','modify':'修改'}
for op in labels:
    for n in [10000,100000,500000,1000000]:lines.append('|'+ '|'.join([labels[op],str(n),old(z[op,n]),native('bind',op,n,'cold_command_wall_seconds'),native('pdns',op,n,'cold_command_wall_seconds'),old(d[op,n])])+'|')
lines+=['','## BIND / PowerDNS 服务就绪后的更新提交时间（秒）','','这两列包含各自原生接口所需的轨迹解析和编码，不是纯后端算法计时；不与ZimDB/DNSrocks已有的整个命令耗时冒充完全一致端点。','','|操作|次数|BIND|PowerDNS|','|---|---:|---:|---:|']
for op in labels:
    for n in [10000,100000,500000,1000000]:lines.append('|'+ '|'.join([labels[op],str(n),native('bind',op,n,'ready_update_seconds'),native('pdns',op,n,'ready_update_seconds')])+'|')
lines+=['','## 单次原始值（不是三轮均值）','','|系统|操作|规模|重复|新进程总秒|就绪后更新秒|启动秒|退出秒|恢复与核验秒|','|---|---|---:|---:|---:|---:|---:|---:|---:|']
for r in rows:lines.append('|'+ '|'.join([r['engine'],labels[r['operation']],str(r['count']),str(r['repetition'])]+[f"{r[k]:.6f}" for k in ['cold_command_wall_seconds','ready_update_seconds','startup_seconds','shutdown_seconds','recovery_readback_seconds']])+'|')
lines+=['','范围：同一COM快照及冻结随机轨迹；一百万前缀跨ZimDB64名字索引分片，外部系统不据此称为64物理分片。形式化测试是干净退出再原生重开，不是每格重新SIGKILL；既有native009进程崩溃证据单独保留。NSEC3原生投影明确，验证全部触达名字及全库计数，不是全部未触达记录逐条核对。','',
       '只有同步持久化后的写入窗口比较；不能据此保证读路径、恢复、完整在线服务或三个baseline全面领先。失败与方法修正前试跑保留，不参与修正版的主均值。']
D.mkdir(parents=True,exist_ok=True);report=D/'COM_CRUD四系统对照_进行中.md';report.write_text('\n'.join(lines)+'\n',encoding='utf-8')
assert 'PowerDNS LMDB' in report.read_text(encoding='utf-8')
receipt={'status':'REOPENED_PROGRESS_TABLE_NO_MISSING_VALUES_FABRICATED','new_rows':len(rows),'missing':72-len(rows),'path':str(report),'bytes':report.stat().st_size,'sha256':hashlib.sha256(report.read_bytes()).hexdigest()}
(D/'TABLE_VERIFICATION.json').write_text(json.dumps(receipt,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
print(json.dumps(receipt,ensure_ascii=True))
