"""Exact post-timing backup recovery, NOT a native engine or measured algorithm.

All changes are confined to the new task directories. Measured rows and errors
are immutable; a completed recovery appends a separately identified PASS event.
"""
from pathlib import Path
import argparse, ctypes, ctypes.util, fcntl, hashlib, json, os, shutil
import tempfile, time, traceback

Q = Path('/mnt/zimdb-newhost/rule-loader-006')
B = Path('/var/tmp/zimdb-deep-core-20261202/rule_loader_006_blobs')
OUT = Q / 'raw_campaign_006'
CHUNK = 4 << 20
FLOOR = 2 << 30
ROOT_BUDGET = 10_000_000_000
ROOT_USED = None  # Exact starting sum plus writes, protected by the serial lock.
Z = ctypes.CDLL(ctypes.util.find_library('zstd'))
Z.ZSTD_compressBound.argtypes = [ctypes.c_size_t]
Z.ZSTD_compressBound.restype = ctypes.c_size_t
Z.ZSTD_compress.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
Z.ZSTD_compress.restype = ctypes.c_size_t
Z.ZSTD_decompress.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t]
Z.ZSTD_decompress.restype = ctypes.c_size_t
Z.ZSTD_isError.argtypes = [ctypes.c_size_t]
Z.ZSTD_isError.restype = ctypes.c_uint


def digest(b):
    return hashlib.sha256(b).hexdigest()


def sha(p):
    with Path(p).open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def read(p):
    return json.loads(Path(p).read_text(encoding='utf-8'))


def put(p, obj):
    p = Path(p)
    tmp = p.with_name(p.name + '.tmp')
    with tmp.open('x', encoding='utf-8', newline='\n') as f:
        json.dump(obj, f, indent=2, sort_keys=True)
        f.write('\n')
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, p)
    fd = os.open(p.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def pack(b):
    dst = ctypes.create_string_buffer(Z.ZSTD_compressBound(len(b)))
    n = Z.ZSTD_compress(dst, len(dst), b, len(b), 3)
    assert not Z.ZSTD_isError(n), 'Zstd compression error'
    return dst.raw[:n]


def unpack(b, n):
    dst = ctypes.create_string_buffer(n)
    size = Z.ZSTD_decompress(dst, n, b, len(b))
    assert not Z.ZSTD_isError(size) and size == n, 'Zstd decode/length error'
    return dst.raw[:size]


def xor(a, b):
    assert len(a) == len(b), 'base length mismatch'
    return (int.from_bytes(a, 'little') ^ int.from_bytes(b, 'little')).to_bytes(len(a), 'little')


def base_bytes(c):
    b = unpack(Path(c['blob']).read_bytes(), c['raw_bytes'])
    assert digest(b) == c['raw_sha256'], 'base hash mismatch'
    return b


def decode(c):
    if c['codec'] == 'base_ref':
        b = base_bytes(c['base'])
    else:
        encoded = Path(c['blob']).read_bytes()
        assert digest(encoded) == c['encoded_sha256'], 'encoded hash mismatch'
        b = unpack(encoded, c['raw_bytes'])
        if c['codec'] == 'xor_zstd':
            b = xor(b, base_bytes(c['base']))
        else:
            assert c['codec'] == 'raw_zstd', 'unknown codec'
    assert len(b) == c['raw_bytes'] and digest(b) == c['raw_sha256'], 'reconstructed hash mismatch'
    return b


def select_encoding(raw, base):
    common = {'raw_bytes': len(raw), 'raw_sha256': digest(raw)}
    raw_encoded = pack(raw)
    if base is not None and base['raw_bytes'] == len(raw):
        prior = base_bytes(base)
        if prior == raw:
            return {**common, 'codec': 'base_ref', 'base': base}, None
        delta_encoded = pack(xor(raw, prior))
        if len(delta_encoded) < len(raw_encoded):
            return {**common, 'codec': 'xor_zstd', 'base': base}, delta_encoded
    return {**common, 'codec': 'raw_zstd'}, raw_encoded


def exact_child(p, root):
    p, root = Path(p), Path(root)
    assert not p.is_symlink() and p.resolve().is_relative_to(root.resolve()) and p.resolve() != root.resolve(), p
    return p


def quiescent():
    for g in Path('/sys/fs/cgroup').glob('zimdb006_*'):
        assert not (g / 'cgroup.procs').read_text().split(), ('native producer live', str(g))


def error_inputs(case):
    paths = [case / n for n in ['ROW.json', 'MEASUREMENT.json', 'PRE_RETENTION_ROW.json', 'native_FILE_MANIFEST.json']]
    paths += [Q / 'raw_r2_control/RESULT.json', Q / 'raw_r2_control/ERROR.json', Q / 'run_raw_campaign_resume_safe.py']
    return [{'path': str(p), 'bytes': p.stat().st_size, 'sha256': sha(p)} for p in paths]


def check_inputs(saved):
    for e in saved:
        p = Path(e['path'])
        assert p.stat().st_size == e['bytes'] and sha(p) == e['sha256'], ('immutable input changed', p)


def gc_partial_r2(case, receipt_dir):
    """Drop ONLY redundant, unreferenced partial backup blobs, never a DB file."""
    assert case == OUT / 'cases/com.pdns.r2.attempt2'
    manifest = read(case / 'native_FILE_MANIFEST.json')
    refs = set()
    sources = []
    for p in OUT.rglob('*_ARCHIVE.json'):
        d = read(p)
        assert isinstance(d, dict) and 'files' in d, p
        sources.append({'path': str(p), 'sha256': sha(p)})
        for entry in d['files']:
            for c in entry['chunks']:
                refs.add(c['blob'])
    roots = [Q / 'blobs', B]
    candidates = {}
    for root in roots:
        for p in root.glob('*.zst'):
            if str(p) in refs:
                continue
            # This GC never handles delta archives or unknown backup namespaces.
            assert len(p.stem) == 64 and all(x in '0123456789abcdef' for x in p.stem), p
            assert not p.is_symlink() and p.resolve().parent == root.resolve(), p
            candidates.setdefault(p.stem, []).append(p)
    verified = []
    for entry in manifest:
        p = exact_child(entry['path'], case / 'payload')
        assert p.stat().st_size == entry['bytes']
        d = hashlib.sha256()
        with p.open('rb') as f:
            while raw := f.read(CHUNK):
                d.update(raw)
                h = digest(raw)
                for blob in candidates.pop(h, []):
                    encoded = blob.read_bytes()
                    assert unpack(encoded, len(raw)) == raw, ('redundant blob differs from present original', blob)
                    verified.append({'path': str(blob), 'stored_bytes': len(encoded), 'encoded_sha256': digest(encoded), 'raw_sha256': h, 'present_original': str(p)})
        assert d.hexdigest() == entry['sha256'], ('native original hash changed', p)
    assert not candidates, 'unrecognized unreferenced blob; no deletion authorized'
    quiescent()
    plan = {'status': 'ALL_REDUNDANT_BLOBS_AND_PRESENT_NATIVE_ORIGINALS_VERIFIED', 'referenced_archives': sources, 'native_manifest_sha256': sha(case / 'native_FILE_MANIFEST.json'), 'files': verified}
    put(receipt_dir / 'GC_PLANNED.json', plan)
    # Scan was under the same exclusive experiment lock. Validate referents again.
    for e in sources:
        assert sha(e['path']) == e['sha256']
    for e in verified:
        p = Path(e['path'])
        assert p.resolve().parent in [r.resolve() for r in roots]
        assert str(p) not in refs and sha(p) == e['encoded_sha256']
        p.unlink()
    put(receipt_dir / 'GC_DONE.json', {**plan, 'status': 'RELEASED_ONLY_REDUNDANT_PARTIAL_NEW_BLOBS', 'released_bytes': sum(e['stored_bytes'] for e in verified), 'native_files_unmodified': True, 'unix': time.time()})


def store(encoded):
    global ROOT_USED
    data = Q / 'blobs_delta006'
    data.mkdir(exist_ok=True)
    name = 'd006-' + digest(encoded) + '.zst'
    for root in [B, data]:
        p = root / name
        if p.exists():
            assert not p.is_symlink() and p.read_bytes() == encoded
            return p
    if ROOT_USED is None:
        ROOT_USED = sum(p.stat().st_size for p in B.iterdir() if p.is_file())
    root = B if ROOT_USED + len(encoded) <= ROOT_BUDGET and shutil.disk_usage(B).free > len(encoded) + FLOOR + (128 << 20) else data
    assert shutil.disk_usage(root).free > len(encoded) + FLOOR, ('delta archive safety floor', root)
    p = root / name
    with p.open('xb') as f:
        f.write(encoded)
        f.flush()
        os.fsync(f.fileno())
    assert p.read_bytes() == encoded
    if root == B:
        ROOT_USED += len(encoded)
    return p


def archive(case, payload, archive_path, original_manifest):
    """Encode all native files before release, restore every file together, hash."""
    old_path = OUT / 'cases/com.pdns.r1.attempt1/native_ARCHIVE.json'
    old_hash = sha(old_path)
    old = read(old_path)
    assert old['status'] == 'PASS_FULL_FILESYSTEM_RESTORE_AND_ALL_FILE_HASHES'
    base = {Path(e['path']).name: e for e in old['files']}
    entries = []
    for e in original_manifest:
        p = exact_child(e['path'], payload)
        assert p.stat().st_size == e['bytes']
        prior = base.get(p.name)
        chunks = []
        d = hashlib.sha256()
        with p.open('rb') as f:
            i = 0
            while raw := f.read(CHUNK):
                bc = prior['chunks'][i] if prior and i < len(prior['chunks']) else None
                c, encoded = select_encoding(raw, bc)
                if encoded is not None:
                    dst = store(encoded)
                    c.update(blob=str(dst), encoded_sha256=digest(encoded), stored_bytes=len(encoded))
                assert decode(c) == raw
                d.update(raw)
                chunks.append(c)
                i += 1
        assert d.hexdigest() == e['sha256'], ('native file changed', p)
        entries.append({**e, 'chunks': chunks})
    assert sha(old_path) == old_hash
    obj = {'format': 'EXACT_RETENTION_DELTA006_V1', 'status': 'ALL_CHUNKS_DECODED_AND_ORIGINAL_FILE_HASHES_PASS', 'files': entries, 'base_archive': str(old_path), 'base_archive_sha256': old_hash, 'chunk_bytes': CHUNK, 'native_sizes_are_uncompressed_logical_bytes': True, 'not_a_native_engine_or_algorithm_gain': True, 'created_unix': time.time()}
    assert not archive_path.exists()
    put(archive_path, obj)
    # Reopen the completed native manifest/backup before releasing any original.
    assert read(archive_path) == obj
    quiescent()
    for e in entries:
        exact_child(e['path'], payload).unlink()
    put(archive_path.with_name('ORIGINALS_RELEASED_AFTER_ALL_CHUNK_AND_FILE_CHECKS.json'), {'native_files': [{k: v for k, v in e.items() if k != 'chunks'} for e in entries], 'archive_sha256': sha(archive_path), 'unix': time.time()})
    for e in entries:
        p = exact_child(e['path'], payload)
        assert not p.exists() and shutil.disk_usage(p.parent).free > e['bytes'] + FLOOR, ('physical restore capacity', p)
        with p.open('xb') as f:
            for c in e['chunks']:
                f.write(decode(c))
            f.flush()
            os.fsync(f.fileno())
        assert p.stat().st_size == e['bytes'] and sha(p) == e['sha256'], ('physical restored hash mismatch', p)
    # Verify ALL restored files are simultaneously present and unchanged.
    restored = []
    for e in entries:
        p = Path(e['path'])
        assert p.stat().st_size == e['bytes'] and sha(p) == e['sha256']
        restored.append({'path': str(p), 'bytes': p.stat().st_size, 'sha256': sha(p)})
    obj.update(status='PASS_FULL_FILESYSTEM_RESTORE_AND_ALL_FILE_HASHES', restored_files=restored, finished_unix=time.time())
    put(archive_path, obj)
    assert read(archive_path)['restored_files'] == restored
    for e in entries:
        exact_child(e['path'], payload).unlink()
    return obj


def recover():
    lock = (Q / 'EXPERIMENT.lock').open('a')
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    quiescent()
    case = OUT / 'cases/com.pdns.r2.attempt2'
    r = case / 'retention_recovery01'
    r.mkdir(exist_ok=False)
    frozen = error_inputs(case)
    put(r / 'STARTED.json', {'pid': os.getpid(), 'unix': time.time(), 'immutable_inputs': frozen, 'same_measured_case': str(case), 'no_new_native_timer': True})
    try:
        row = read(case / 'ROW.json')
        m = read(case / 'MEASUREMENT.json')
        assert row['status'] == 'ERROR' and 'archive safety floor' in row['error']
        assert m['exit_status'] == 0 and read(case / 'PRE_RETENTION_ROW.json')['status'] == 'PASS'
        assert m['T_build_seconds'] == row['load_seconds']
        gc_partial_r2(case, r)
        check_inputs(frozen)
        result = archive(case, case / 'payload', r / 'native_DELTA_ARCHIVE.json', read(case / 'native_FILE_MANIFEST.json'))
        check_inputs(frozen)
        event = {'status': 'PASS_RECOVERED_POSTTIMING_RETENTION_ONLY', 'case': str(case), 'source_error_row_sha256': frozen[0]['sha256'], 'immutable_inputs': frozen, 'archive': str(r / 'native_DELTA_ARCHIVE.json'), 'archive_sha256': sha(r / 'native_DELTA_ARCHIVE.json'), 'original_measured_seconds': row['load_seconds'], 'original_RSS_estimate_bytes': row['peak_RSS_bytes'], 'native_file_count': len(result['files']), 'no_new_native_timer': True, 'unix': time.time()}
        put(r / 'RECOVERY_EVENT.json', event)
        ledger = OUT / 'RESULT_ROWS.json'
        rows = read(ledger)
        assert any(x == row for x in rows)
        assert not any(x['status'] == 'PASS' and x['zone'] == 'com' and x['engine'] == 'pdns' and x['rep'] == 2 for x in rows)
        recovered = {**read(case / 'PRE_RETENTION_ROW.json'), 'retention': 'PASS_FULL_RESTORE_HASHES_ALL_NATIVE_FILES', 'recovery_event': str(r / 'RECOVERY_EVENT.json'), 'recovery_event_sha256': sha(r / 'RECOVERY_EVENT.json'), 'original_error_preserved': str(case / 'ROW.json'), 'measurement_rerun': False}
        put(case / 'RECOVERY01_PASS.json', recovered)
        rows.append(recovered)
        put(ledger, rows)
        check_inputs(frozen)
        passed = {(x['zone'], x['engine'], x['rep']) for x in rows if x['status'] == 'PASS'}
        put(OUT / 'STATUS.json', {'status': 'FIXED_R2_RETENTION_RECOVERED_NO_NATIVE_TIMER', 'valid_cells': len(passed), 'total_cells': 120, 'recovery_event': str(r / 'RECOVERY_EVENT.json'), 'next_fixed_cell': ['com', 'pdns', 3], 'no_new_native_timer_active': True, 'unix': time.time()})
        print(json.dumps(event), flush=True)
    except BaseException:
        put(r / 'ERROR.json', {'status': 'RETENTION_RECOVERY_ERROR_OR_PARTIAL', 'error': traceback.format_exc(), 'pid': os.getpid(), 'unix': time.time()})
        raise


def self_test(workspace):
    # Fixture exercises every codec, short final chunks, actual file restoration,
    # corrupted encoded data, wrong base bytes, and ownership path rejection.
    workspace.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='retention006-test-', dir=workspace) as name:
        root = Path(name)
        n = 65539
        baseline = os.urandom(n)
        bp = root / 'base.zst'
        bp.write_bytes(pack(baseline))
        bc = {'blob': str(bp), 'raw_bytes': n, 'raw_sha256': digest(baseline)}
        mutated = bytearray(baseline)
        mutated[19:23] = b'abcd'
        variants = [(baseline, bc, 'base_ref'), (bytes(mutated), bc, 'xor_zstd'), (b'Z' * n, bc, 'raw_zstd'), (b'short\x00', None, 'raw_zstd')]
        rows = []
        for i, (raw, base, expected) in enumerate(variants):
            c, encoded = select_encoding(raw, base)
            assert c['codec'] == expected
            if encoded is not None:
                ep = root / ('encoded' + str(i))
                ep.write_bytes(encoded)
                c.update(blob=str(ep), encoded_sha256=digest(encoded), stored_bytes=len(encoded))
            assert decode(c) == raw
            restored = root / ('restored' + str(i))
            with restored.open('xb') as f:
                f.write(decode(c))
                f.flush()
                os.fsync(f.fileno())
            assert sha(restored) == digest(raw)
            rows.append({'codec': expected, 'bytes': len(raw), 'restored_sha256': sha(restored)})
        cc = c.copy()
        cc['encoded_sha256'] = '0' * 64
        try:
            decode(cc)
        except AssertionError:
            pass
        else:
            raise AssertionError('corrupt encoded hash accepted')
        bad = {**bc, 'raw_sha256': '0' * 64}
        try:
            base_bytes(bad)
        except AssertionError:
            pass
        else:
            raise AssertionError('wrong base hash accepted')
        try:
            exact_child(root.parent / 'outside', root)
        except AssertionError:
            pass
        else:
            raise AssertionError('outside ownership path accepted')
        print(json.dumps({'status': 'PASS_CODEC_AND_PHYSICAL_RESTORE_AND_REJECTION_FIXTURES', 'rows': rows, 'negative_tests': 3}), flush=True)


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--self-test', action='store_true')
    ap.add_argument('--workspace', type=Path)
    ap.add_argument('--recover-r2-retention-only', action='store_true')
    args = ap.parse_args()
    assert args.self_test != args.recover_r2_retention_only, 'select exactly one action'
    if args.self_test:
        assert args.workspace is not None
        self_test(args.workspace)
    else:
        recover()
