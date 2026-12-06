"""Native cache integration: periodic aliases and exception-only legal delete."""
from pathlib import Path
from collections import Counter
import json, subprocess

P = Path('/mnt/c/Users/Administrator/Desktop/BOGI_loop/implement-stage/czds-four-engine-20261202/rule_loader_006')
S = P / 'local_F6b_context_edges'
S.mkdir(exist_ok=False)
NEW, OLD, CONTROL = P / 'LOCAL_STAGED_F6b', P / 'LOCAL_CONTROL_F4', P / 'LOCAL_STAGED_F5'
IMAGE = P / 'evidence_preformal006/current/transaction006/BASELINE.zim'


def wire(s):
    return b''.join(bytes([len(x)]) + x.encode() for x in s.split('.')) + b'\0'


def vi(n):
    b = bytearray()
    while n >= 128:
        b.append((n & 127) | 128)
        n >>= 7
    b.append(n)
    return bytes(b)


def run(label, args):
    with (S / (label + '.stdout')).open('xb') as out, (S / (label + '.stderr')).open('xb') as err:
        p = subprocess.run(list(map(str, args)), stdout=out, stderr=err)
    (S / (label + '.command.json')).write_text(json.dumps({'argv': list(map(str, args)), 'exit_status': p.returncode}) + '\n')
    assert p.returncode == 0, (label, (S / (label + '.stderr')).read_text())
    return json.loads((S / (label + '.stdout')).read_text())


label = 'f6context'
names = [label, label + '.' + label, 'f6other', 'f6other2']
owners = []
for i, name in enumerate(names):
    v = run('owner_' + str(i), [OLD, 'rule-view', '--image', IMAGE, '--name', name + '.tickets.'])['views'][0]
    assert not v['members'] and bytes.fromhex(v['relative']) == wire(name)[:-1]
    owners.append((v['key'], bytes.fromhex(v['relative'])))
a, suffix, ttl = wire(label)[:-1], wire('context-edge.invalid'), 3999999987
first = b'R\0' + a + suffix
second = b'R' + vi(len(a)) + a + suffix
receipts = []
for mode, chosen in [('insert', owners), ('exception_only_delete', owners[:2])]:
    lines, overlay, expected = [], [], {}
    for key, c in chosen:
        target = c + a + suffix
        values = Counter()
        if mode == 'insert':
            for body, count in [(first, 2), (second, 3)]:
                overlay.append('\t'.join([key, '1', str(ttl), body.hex(), str(count)]))
            values[(1, ttl, (c + a + suffix).hex())] += 2
            values[(1, ttl, (a + c + suffix).hex())] += 3
            kind, amount = 'I', 1
            values[(1, ttl, target.hex())] += 1
        else:
            overlay.append('\t'.join([key, '1', str(ttl), second.hex(), '5']))
            assert a + c == c + a
            values[(1, ttl, target.hex())] = 3
            kind, amount = 'D', 2
        expected[key] = values
        lines.append('\t'.join([kind, key, '1', str(ttl), target.hex(), str(amount)]))
    trace, ov = S / (mode + '.tsv'), S / (mode + '_overlay.tsv')
    trace.write_text('\n'.join(lines) + '\n')
    ov.write_text('\n'.join(overlay) + '\n')
    results = []
    for arm in ['full', 'no_context_family', 'no_sparse_directory', 'no_quotient', 'no_direct_predicate', 'expand_all', 'no_dependency_memo', 'frozen_F5_full']:
        binary, variant = (CONTROL, 'full') if arm == 'frozen_F5_full' else (NEW, arm)
        tag = mode + '_' + arm
        program = S / (tag + '.zrule')
        detail = run(tag + '_load', [binary, 'rule-load', '--image', IMAGE, '--trace', trace, '--overlay', ov, '--variant', variant, '--out', program])
        got = run(tag + '_independent_read', [CONTROL, 'rule-read', '--program', program])['views']
        actual = {v['key']: Counter({(m['class'], m['ttl'], m['target']): m['count'] for m in v['members']}) for v in got}
        assert actual == expected, (mode, arm, actual, expected)
        if arm == 'full':
            assert detail['work']['context_exception_owners'] == 2
            if mode == 'insert':
                assert detail['work']['context_family_reuse'] >= 1
        results.append({'arm': arm, 'Counter_equal': True, 'detail': detail})
    receipts.append({'case': mode, 'results': results})
result = {'status': 'PASS_F6b_PERIODIC_AND_EXCEPTION_ONLY_INTEGRATION', 'cases': receipts, 'not_CZDS_performance': True, 'executor_only_not_new_proof_review': True}
(S / 'RESULT.json').write_text(json.dumps(result, indent=2) + '\n')
print(json.dumps({'status': result['status'], 'cases': len(receipts), 'arms_each': 7}))
