"""Fixed r3 only; frozen producer/measurement, lossless post-timing retention.

The already-measured r2 is never relaunched. Original error rows are preserved.
"""
from pathlib import Path
import fcntl, gzip, hashlib, importlib.util, json, os, shutil, time, traceback

Q = Path('/mnt/zimdb-newhost/rule-loader-006')
S = Q / 'raw_r3_control'
S.mkdir(exist_ok=False)


def load(name, p):
    spec = importlib.util.spec_from_file_location(name, p)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


m = load('raw006_frozen_resume', Q / 'run_raw_campaign_resume_safe.py')
d = load('retention006', Q / 'retention_delta006.py')
lock = (Q / 'EXPERIMENT.lock').open('a')
fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)


def put(name, obj):
    d.put(S / name, obj)


def compact_r2_rss():
    c = m.OUT / 'cases/com.pdns.r2.attempt2'
    src, arc, receipt = c / 'RSS_SAMPLES.json', c / 'RSS_SAMPLES.json.gz', c / 'RSS_COMPACTION.json'
    if receipt.exists():
        r = m.read(receipt)
        assert r['status'] == 'PASS_LOSSLESS_RSS_ARCHIVE_FILESYSTEM_RESTORE_HASH'
        assert m.sha(arc) == r['gzip']['sha256'] and not src.exists()
        return r
    assert src.is_file() and not src.is_symlink() and not arc.exists()
    m.preflight_previous_groups()
    before = {'path': str(src), 'bytes': src.stat().st_size, 'sha256': m.sha(src)}
    with src.open('rb') as f, arc.open('xb') as out:
        with gzip.GzipFile(filename='', mode='wb', compresslevel=1, fileobj=out, mtime=0) as z:
            shutil.copyfileobj(f, z, 8 << 20)
        out.flush()
        os.fsync(out.fileno())
    with gzip.open(arc, 'rb') as f:
        assert hashlib.file_digest(f, 'sha256').hexdigest() == before['sha256']
    restored = S / 'RSS_SAMPLES.restore.json'
    assert shutil.disk_usage(S).free > before['bytes'] + m.FLOOR
    with gzip.open(arc, 'rb') as f, restored.open('xb') as out:
        shutil.copyfileobj(f, out, 8 << 20)
        out.flush()
        os.fsync(out.fileno())
    assert restored.stat().st_size == before['bytes'] and m.sha(restored) == before['sha256']
    assert m.sha(src) == before['sha256']
    r = {'status': 'PASS_LOSSLESS_RSS_ARCHIVE_FILESYSTEM_RESTORE_HASH', 'original': before, 'gzip': {'path': str(arc), 'bytes': arc.stat().st_size, 'sha256': m.sha(arc)}, 'restored_path': str(restored), 'restore_verified': True, 'after_native_timing': True, 'native_database_unmodified': True, 'not_counted_as_native_compression': True, 'restore_command': ['gzip', '-dc', str(arc)], 'restore_stdout_destination': str(src), 'unix': time.time()}
    d.put(receipt, r)
    restored.unlink()
    src.unlink()
    r['original_released_after_verified_restore'] = True
    d.put(receipt, r)
    return r


original_archive = m.archive_restore


def backup_only(case, payload, label='native'):
    assert label == 'native' and case.name.startswith('com.pdns.r3.'), 'fixed native r3 only'
    before = m.manifest(payload)
    m.put(case / 'native_FILE_MANIFEST.json', before)
    archive_path = case / 'native_DELTA_ARCHIVE.json'
    result = d.archive(case, payload, archive_path, before)
    assert result['status'] == 'PASS_FULL_FILESYSTEM_RESTORE_AND_ALL_FILE_HASHES'
    m.put(case / 'native_RETENTION.json', {'status': 'EXACT_BYTES_RETAINED_IN_VERIFIED_CHUNKS', 'all_files_including_diagnostics': True, 'restored_and_hashed_every_file': True, 'removed_only_new_case_files': [x['path'] for x in before], 'manifest': str(case / 'native_FILE_MANIFEST.json'), 'archive': str(archive_path), 'post_timing_codec_only': 'Zstd or XOR+Zstd against exact r1', 'not_a_native_engine_gain': True})


try:
    assert m.sha(Q / 'run_raw_campaign_resume_safe.py') == 'f09199eda0aaa2dd0ab8d30af15f02b365e24dfb3633bed5857e6c7da9ac90dc'
    assert m.sha(m.BIN) == 'a5de61a2f293a32880ee83ce17f0c7375205b89db63d4a9ead0bcc18ecc8bf16'
    assert m.sha(Q / 'retention_delta006.py') == 'f3391d076ab902caf0e20c01537518193a6017aa781adf4d9a7822ac717201b5'
    frozen_support = {
        m.D / 'code/adapters/bench_lib.py': '7d8d13ae2f58de78e947b1e41c315981ca99c33b84a7e676aceb79374c4eafb5',
        m.D / 'code/adapters/bench_cases.py': '91556756de01b24ea83456d6dfb33acc97c98d11e3d995b30bb32891a903c444',
        Q / 'pdns_axfr_build_006.py': '6377eee3518c28b3f8b6719e8a3ab71e0f2b4c6c006c3812789b2473834a2b65',
        Path('/mnt/zimdb-oldroot/usr/sbin/pdns_server'): '30ad8efb69309d02af6757b9ff5841ed9db150f4389f0edf207b3a09e16a5dd1',
    }
    for path, expected in frozen_support.items():
        assert m.sha(path) == expected, ('frozen native support changed', path)
    m.preflight_previous_groups()
    event_path = m.OUT / 'cases/com.pdns.r2.attempt2/retention_recovery01/RECOVERY_EVENT.json'
    event = m.read(event_path)
    assert event['status'] == 'PASS_RECOVERED_POSTTIMING_RETENTION_ONLY'
    assert m.sha(event['archive']) == event['archive_sha256']
    d.check_inputs(event['immutable_inputs'])
    rows = m.read(m.OUT / 'RESULT_ROWS.json')
    for rep in [1, 2]:
        assert any(r['zone'] == 'com' and r['engine'] == 'pdns' and r['rep'] == rep and r['status'] == 'PASS' for r in rows)
    assert not any(r['zone'] == 'com' and r['engine'] == 'pdns' and r['rep'] == 3 for r in rows), 'reuse fixed r3 result, do not duplicate'
    assert m.read(m.OUT / 'ADMISSION_PASS.json')['binary_sha256'] == m.sha(m.BIN)
    rss = compact_r2_rss()
    prior = next(r for r in rows if r['zone'] == 'com' and r['engine'] == 'pdns' and r['rep'] == 1 and r['status'] == 'PASS')
    need = prior['native_bytes'] + rss['original']['bytes'] + m.FLOOR
    assert shutil.disk_usage(Q).free > need, ('pre-timing output plus RSS and floor', shutil.disk_usage(Q).free, need)
    put('STARTED.json', {'pid': os.getpid(), 'unix': time.time(), 'fixed_cell': ['com', 'pdns', 3], 'native_binary_sha256': m.sha(m.BIN), 'harness_sha256': m.sha(Q / 'run_raw_campaign_resume_safe.py'), 'retention_codec_sha256': m.sha(Q / 'retention_delta006.py'), 'frozen_support': {str(p): h for p, h in frozen_support.items()}, 'producer_and_measurement_unchanged': True, 'post_timing_backup_callback_only_changed': True, 'r2_original_error_and_seconds_unchanged': True, 'disk_free': shutil.disk_usage(Q).free, 'minimum_native_and_RSS_and_floor': need})
    m.archive_restore = backup_only
    row = m.one('com', 'pdns', 3)
    rows = m.read(m.OUT / 'RESULT_ROWS.json')
    passed = {(r['zone'], r['engine'], r['rep']) for r in rows if r['status'] == 'PASS'}
    result = {'status': 'COMPLETE_FIXED_CELL' if row['status'] == 'PASS' else 'STOPPED_WITH_RECORDED_CASE_ERROR', 'pid': os.getpid(), 'fixed_cell': ['com', 'pdns', 3], 'row': row, 'valid_cells': len(passed), 'total_cells': 120, 'no_new_native_timer_active': True, 'unix': time.time()}
    put('RESULT.json', result)
    m.put(m.OUT / 'STATUS.json', result)
    assert row['status'] == 'PASS', 'repair first unfinished error before further timers'
except BaseException:
    put('ERROR.json', {'status': 'STOPPED_WITH_RECORDED_ERROR', 'pid': os.getpid(), 'unix': time.time(), 'error': traceback.format_exc()})
    raise
