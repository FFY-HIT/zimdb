"""Finite checks of the document's abstract lemmas, NOT ZimDB benchmarks."""
import hashlib
import itertools as it
import json
import os
import random
from pathlib import Path

OUT = Path(os.environ.get('ZIMDB_THEORY_OUT_DIR', str(Path(__file__).resolve().parent / '.run'))).resolve()
OUT.mkdir(parents=True, exist_ok=True)
rng = random.Random(20261206)


def summary(ds):
    total = low = high = 0
    for d in ds:
        total += d
        low = min(low, total)
        high = max(high, total)
    return total, low, high


def compose(a, b):
    return a[0] + b[0], min(a[1], a[0] + b[1]), max(a[2], a[0] + b[2])


counts = {}
checked = 0
for length in range(6):
    for ds in it.product(range(-2, 3), repeat=length):
        delta, low, high = summary(ds)
        for initial in range(6):
            value = initial
            accepted = True
            for d in ds:
                value += d
                accepted &= 0 <= value <= 5
            assert accepted == (initial + low >= 0 and initial + high <= 5)
            checked += 1
        for split in range(length + 1):
            assert compose(summary(ds[:split]), summary(ds[split:])) == summary(ds)
counts['prefix_guard_cases'] = checked
for _ in range(10000):
    a, b, c = [summary([rng.randint(-5, 5) for _ in range(rng.randrange(9))]) for _ in range(3)]
    assert compose(compose(a, b), c) == compose(a, compose(b, c))
counts['summary_associativity_cases'] = 10000


def words(n):
    return [''.join(x) for x in it.product('ab', repeat=n)]


checked = 0
contexts = [c for n in range(1, 9) for c in words(n)]
for n in range(1, 5):
    for d in words(n):
        for e in words(n):
            for c in contexts:
                k = len(c) % len(d)
                predicted = (c == (d * (len(c) // len(d) + 1))[:len(c)] and e == d[k:] + d[:k])
                assert (d + c == c + e) == predicted
                checked += 1
counts['word_equation_cases'] = checked


def brute(plans, costs, sizes, budget, header):
    best = float('inf')
    for choice in it.product(*plans):
        defs = set().union(*(p[0] for p in choice))
        size = sum(sizes[d] for d in defs)
        if size <= budget:
            cost = sum(p[1] for p in choice) + sum(costs[d] for d in defs) + (header if size else 0)
            best = min(best, cost)
    return best


def frontier(plans, costs, sizes, budget, header):
    last = {}
    for i, ps in enumerate(plans):
        for defs, _ in ps:
            for d in defs:
                last[d] = i
    states = {(frozenset(), 0): 0}
    for i, ps in enumerate(plans):
        nxt = {}
        for (active, used), cost in states.items():
            for defs, local in ps:
                fresh = defs - active
                used2 = used + sum(sizes[d] for d in fresh)
                if used2 > budget:
                    continue
                active2 = frozenset(d for d in active | defs if last[d] > i)
                value = cost + local + sum(costs[d] for d in fresh) + (header if used == 0 < used2 else 0)
                key = active2, used2
                nxt[key] = min(nxt.get(key, float('inf')), value)
        # Optional cross-capacity dominance is deliberately not required.
        states = nxt
    return min(states.values(), default=float('inf'))


for _ in range(1000):
    nd = rng.randint(1, 7)
    costs = [rng.randrange(10) for _ in range(nd)]
    sizes = [rng.randrange(6) for _ in range(nd)]
    plans = []
    for _ in range(rng.randint(1, 6)):
        ps = [(frozenset(), rng.randint(1, 15))]
        for _ in range(rng.randint(1, 3)):
            ps.append((frozenset(d for d in range(nd) if rng.random() < 0.4), rng.randrange(5)))
        plans.append(ps)
    budget, header = rng.randrange(16), rng.randrange(10)
    assert frontier(plans, costs, sizes, budget, header) == brute(plans, costs, sizes, budget, header)
counts['frontier_vs_exhaustive_instances'] = 1000

for _ in range(1000):
    initial = {x: rng.randrange(4) for x in range(20)}
    concrete, assignments = initial.copy(), {}
    for _ in range(100):
        x, bit = rng.randrange(20), rng.randrange(2)
        concrete[x] = bit
        assignments[x] = bit
        assert concrete == {k: assignments.get(k, v) for k, v in initial.items()}
counts['last_assignment_prefixes'] = 100000

result = {
    'status': 'PASS',
    'scope': 'Finite abstract-lemma checks; not proof, native code validation, or performance experiment.',
    'seed': 20261206,
    'counts': counts,
    'script_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
}
text = json.dumps(result, indent=2, ensure_ascii=False)
(OUT / 'THEORY_SANITY_RESULTS.json').write_text(text + '\n', encoding='utf-8')
print(text)
