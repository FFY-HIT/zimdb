#!/usr/bin/env python3
"""Finite current-version NS rule tests; not a COM performance experiment.

Synthetic fixtures exercise the F6b periodic-context/lazy-family regression,
prefix legality, and canonical alias support after an exact merge fallback.
Every arm is checked against explicit Python multiset semantics. No frozen
historical binary or private dataset is needed.
"""
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
BIN = Path(os.environ.get('ZIMDB_BINARY', ROOT / 'experiments/queryable_zone/native_zone')).resolve()
OUT = Path(tempfile.mkdtemp(prefix='zimdb-rule-tests-', dir=os.environ.get('ZIMDB_TEST_OUTPUT')))
ARMS = ['full', 'no_context_family', 'no_sparse_directory', 'no_quotient',
        'no_direct_predicate', 'expand_all', 'no_dependency_memo']
IMAGE = OUT / 'fixture.zim'
U = 2**64 - 1


def wire(name):
    return b''.join(bytes([len(s)]) + s.encode('ascii') for s in name.rstrip('.').split('.')) + b'\0'


def varint(n):
    result = bytearray()
    while n >= 128:
        result.append((n & 127) | 128)
        n >>= 7
    result.append(n)
    return bytes(result)


def run(label, args, expected=0):
    result = subprocess.run(list(map(str, args)), capture_output=True)
    (OUT / (label + '.stdout')).write_bytes(result.stdout)
    (OUT / (label + '.stderr')).write_bytes(result.stderr)
    (OUT / (label + '.command.json')).write_text(json.dumps({
        'argv': list(map(str, args)), 'exit_status': result.returncode}, indent=2) + '\n')
    assert result.returncode == expected, (label, result.returncode, result.stderr.decode(errors='replace'))
    return json.loads(result.stdout) if expected == 0 and result.stdout.strip() else None


def row(key, ttl, encoded, count, cls=1):
    return '\t'.join([key, str(cls), str(ttl), encoded.hex(), str(count)])


def op(kind, key, ttl, target, count, cls=1):
    return '\t'.join([kind, key, str(cls), str(ttl), target.hex(), str(count)])


(OUT / 'fixture.zone').write_text(
    'tickets. 3600 IN SOA ns.tickets. hostmaster.tickets. 1 3600 600 86400 300\n'
    'tickets. 3600 IN NS ns.tickets.\n'
    'ns.tickets. 3600 IN A 192.0.2.53\n')
run('build', [BIN, 'build', '--zone', OUT / 'fixture.zone', '--origin', 'tickets.',
              '--out', IMAGE, '--work', OUT / 'work', '--loader', 'legacy',
              '--codec', 'zstd', '--pool', 'none', '--front-code', '1', '--index', 'cow',
              '--key-codec', 'compact', '--page-layout', 'columnar',
              '--ns-pool-entries', '128', '--memory-mib', '64', '--ns-templates', '1'])
initial_hash = hashlib.sha256(IMAGE.read_bytes()).hexdigest()

label = 'f6context'
names = [label, label + '.' + label, 'f6other', 'f6other2']
owners = []
for i, name in enumerate(names):
    view = run('owner_' + str(i), [BIN, 'rule-view', '--image', IMAGE,
                                  '--name', name + '.tickets.'])['views'][0]
    assert not view['members']
    assert bytes.fromhex(view['relative']) == wire(name)[:-1]
    owners.append((view['key'], bytes.fromhex(view['relative'])))

receipts = []


def exercise(name, lines, overlay, expected=None, reject=False, periodic=False):
    trace = OUT / (name + '.tsv')
    ov = OUT / (name + '.overlay.tsv')
    trace.write_text('\n'.join(lines) + '\n')
    ov.write_text('\n'.join(overlay) + '\n')
    details = []
    for arm in ARMS:
        tag = name + '_' + arm
        program = OUT / (tag + '.zrule')
        loaded = run(tag + '_load', [BIN, 'rule-load', '--image', IMAGE, '--trace', trace,
                                    '--overlay', ov, '--variant', arm, '--out', program],
                     expected=1 if reject else 0)
        if reject:
            assert not program.exists(), 'Rejected batch published an output program'
        else:
            views = run(tag + '_read', [BIN, 'rule-read', '--program', program])['views']
            actual = {v['key']: Counter({(m['class'], m['ttl'], m['target']): m['count']
                                        for m in v['members']}) for v in views}
            assert actual == expected, (name, arm, actual, expected)
            if periodic and arm == 'full':
                assert loaded['work']['context_exception_owners'] == 2
                if name == 'periodic_insert':
                    assert loaded['work']['context_family_reuse'] >= 1
            details.append({'arm': arm, 'exact_multiset_equal': True, 'load': loaded})
    receipts.append({'case': name, 'reject': reject, 'arms': len(ARMS), 'details': details})


a, suffix, ttl = wire(label)[:-1], wire('context-edge.invalid'), 3999999987
first = b'R\0' + a + suffix
second = b'R' + varint(len(a)) + a + suffix
for mode, chosen in [('periodic_insert', owners), ('exception_only_delete', owners[:2])]:
    lines, overlay, expected = [], [], {}
    for key, context in chosen:
        target = context + a + suffix
        values = Counter()
        if mode == 'periodic_insert':
            overlay.extend([row(key, ttl, first, 2), row(key, ttl, second, 3)])
            values[(1, ttl, (context + a + suffix).hex())] += 2
            values[(1, ttl, (a + context + suffix).hex())] += 3
            values[(1, ttl, target.hex())] += 1
            lines.append(op('I', key, ttl, target, 1))
        else:
            assert a + context == context + a
            overlay.append(row(key, ttl, second, 5))
            values[(1, ttl, target.hex())] = 3
            lines.append(op('D', key, ttl, target, 2))
        expected[key] = values
    exercise(mode, lines, overlay, expected, periodic=True)

dest, context = owners[0]
src, _ = owners[2]
target = context + wire('fallback-fixture.invalid')
foreign = wire('independent-source.invalid')
ttl = 3999999996
overlay = [row(dest, ttl, b'L' + target, U), row(src, ttl, b'L' + foreign, 1)]
merge = '\t'.join(['M', dest, src])
exercise('fallback_then_delete', [merge, op('D', dest, ttl, target, 1)], overlay,
         {dest: Counter({(1, ttl, target.hex()): U - 1, (1, ttl, foreign.hex()): 1})})
exercise('fallback_then_overflow', [merge, op('I', dest, ttl, target, 1)], overlay, reject=True)
exercise('invalid_prefix_zero_net', [op('D', dest, ttl, target, 2), op('I', dest, ttl, target, 2)],
         [row(dest, ttl, b'L' + target, 1)], reject=True)
assert hashlib.sha256(IMAGE.read_bytes()).hexdigest() == initial_hash
result = {'status': 'PASS_CURRENT_RULE_LOADER', 'cases': receipts, 'base_unchanged': True,
          'scope': 'Finite synthetic correctness checks, not performance or universal proof.'}
(OUT / 'RESULT.json').write_text(json.dumps(result, indent=2) + '\n')
print(json.dumps({'status': result['status'], 'cases': len(receipts), 'arms_each': len(ARMS),
                  'result': str(OUT / 'RESULT.json')}))
