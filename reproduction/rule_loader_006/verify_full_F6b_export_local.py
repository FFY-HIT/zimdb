"""Reopen saved payloads, then re-check every native readback against old Counter fixtures."""
from pathlib import Path
import hashlib, json, tarfile, time

P = Path(__file__).resolve().parent
archive = P / 'EXPORT_F6b_AUDIT_retry1.tar.xz'
sha256 = '80370fdf7a48cf1dae40f144abce1d9d8ab65b8280b4fc84557b5690291eb1f9'
assert hashlib.sha256(archive.read_bytes()).hexdigest() == sha256
out = P / 'evidence_F6b_complete'
if not out.exists():
    out.mkdir()
    with tarfile.open(archive) as tf:
        for member in tf.getmembers():
            assert member.isfile() and not Path(member.name).is_absolute() and '..' not in Path(member.name).parts
        tf.extractall(out, filter='data')
    (P / 'F6b_EXPORT_EXTRACTED.json').write_text(json.dumps({'archive_sha256': sha256, 'directory': str(out)}) + '\n')
else:
    assert json.loads((P / 'F6b_EXPORT_EXTRACTED.json').read_text())['archive_sha256'] == sha256
manifest = json.loads((out / 'EXPORT_FILE_MANIFEST.json').read_text())
assert len(manifest) == 12858
for entry in manifest:
    path = out / entry['path']
    assert path.stat().st_size == entry['bytes']
    with path.open('rb') as f:
        assert hashlib.file_digest(f, 'sha256').hexdigest() == entry['sha256'], str(path)
rows = json.loads((out / 'rule_ablation_F6b_matched1/RESULT_ROWS.json').read_text())
assert rows == json.loads((P / 'RESULT_ROWS_F6b_MATCHED810.json').read_text()) and len(rows) == 810
expected, verified, memo_cases = {}, 0, 0
for row in rows:
    zone, operation = row['zone'], row['operation']
    key = zone, operation
    if key not in expected:
        path = out / 'rule_ablation_F2a/inputs' / zone / (operation + '_expected.json')
        expected[key] = {k: sorted(tuple(x) for x in v) for k, v in json.loads(path.read_text()).items()}
    case = out / 'rule_ablation_F6b_matched1/cases' / Path(row['case']).name
    measurement = json.loads((case / 'MEASUREMENT.json').read_text())
    assert measurement['exit_status'] == 0 and measurement['T_build_seconds'] == row['load_seconds']
    readback = json.loads((case / 'readback.stdout').read_text())
    actual = {v['key']: sorted((x['class'], x['ttl'], x['target'], x['count']) for x in v['members']) for v in readback['views']}
    assert actual == expected[key], row['case']
    stats = row['read_stats']
    if row['code_arm'] == 'F6b' and stats['pool_snapshot_memo_enabled']:
        assert stats['pool_block_misses'] == stats['pool_unique_blocks']
        assert stats['pool_raw_decoded_bytes'] == stats['pool_resident_decoded_bytes'] <= 9 * 1024 * 1024
        memo_cases += 1
    verified += 1
freeze = json.loads((P / 'SOURCE_FREEZE_F6b_STAGED.json').read_text())
assert {f.name: hashlib.sha256(f.read_bytes()).hexdigest() for f in (out / 'source006_F6b').iterdir()} == freeze
transaction = json.loads((out / 'transaction006_F6b/RESULT.json').read_text())
gate = json.loads((out / 'F6b_cloud_gates_stage1/RESULT.json').read_text())
assert transaction['status'] == 'PASS_VERIFIED_TRANSACTION006_F6b'
assert transaction['results']['MODIFIED']['binary_sha256'] == gate['binary_sha256']
assert all(r['binary_sha256'] == gate['binary_sha256'] for r in rows if r['code_arm'] == 'F6b')
assert [transaction['results'][x]['rule_load_exit'] for x in ['BASELINE', 'MODIFIED', 'ROLLBACK']] == [1, 0, 1]
assert transaction['new_NS_insert_readback']
for label, result in transaction['results'].items():
    wire = (out / 'transaction006_F6b' / (label + '_wire.stdout')).read_bytes()
    assert len(wire) == result['wire_bytes'] == 415963 and len(wire.splitlines()) == 3991
    assert hashlib.sha256(wire).hexdigest() == result['wire_sha256']
record = {'status': 'PASS_ALL12858_PAYLOAD_HASHES_AND810_LOCAL_COUNTER_READBACKS',
          'archive_sha256': sha256, 'payload_files': len(manifest),
          'payload_bytes': sum(x['bytes'] for x in manifest), 'case_readbacks_locally_rechecked': verified,
          'memo_cases_unique_block_and_9MiB_bound_rechecked': memo_cases,
          'BMR_wire_literal_bytes_hashes_equal': True, 'source29_equal': True,
          'full_raw_base_images_DB_blobs_not_included': True, 'not_a_new_timing_cohort': True,
          'unix': time.time()}
(P / 'F6b_COMPLETE_EXPORT_LOCAL_VERIFY.json').write_text(json.dumps(record, indent=2) + '\n')
(P / 'CLOUD_F6b_GATE_RESULT.json').write_text(json.dumps(gate, indent=2) + '\n')
(P / 'TRANSACTION_RESULT_F6b.json').write_text(json.dumps(transaction, indent=2) + '\n')
print(json.dumps(record))
