# Initial source publication checks — 2026-12-06

Historical checks for the first publication (through `4de0bd3`). Some legacy
paths below were subsequently removed; this is not the current cleanup gate.

These checks were executed locally against the packaged source tree before
publication. They are not a rerun of the full CZDS/COM performance campaign.
Raw local command ledgers retain stdout, stderr, exit status and failed attempts;
private machine paths and bulk evidence are not published here.

## Observed results

| Check | Result |
|---|---|
| Native C++17 build with ldns/LZ4/Zstd/OpenSSL/pthreads | exit 0 |
| `make -C experiments/queryable_zone check` | exit 0 |
| Native rule fixture self-test | pass; 4,098 physical members and exact alias/prefix/overflow checks |
| Rule compiler regression | pass; 5 cases, 7 current-version variants each |
| Stable set-assignment CRUD | pass; 30,000 synthetic logical operations, 256 owners, 4 RR types, 4 policies; recovery and base-image checks |
| CURRENT publication assertion | pass; 2 valid representations and 3 invalid alias cases |
| Native bounded word-equation classifier | pass; 3,136 body pairs and 395,185 concrete-context comparisons |
| Existing source/query semantics fixture | pass |
| Existing COW splice/generation suite with a >32-page synthetic input | pass |
| Existing compact-key and NSEC3 codec suites | pass |
| Existing DNSrocks native C++ bridge against the new core | compiled, exit 0 |
| Current C ABI shared bridge | compiled, exit 0 |
| Current BIND, PowerDNS and DNSrocks adapters | all compiled, exit 0 |
| Joint-choice solver versus exhaustive oracle | pass; 250 random instances, 64,094 feasible selections, 1,000 bound checks |
| Joint-choice admission regressions | pass |
| Native joint-pack smoke campaign | pass; 1 synthetic dataset, 6 choices, 1 repetition; image readback and nonregression portfolio checked |
| Finite abstract-lemma script | pass; prefix guard, associative summary, word equation, small DP and last-assignment checks |

The first compatibility invocation supplied a too-small COW source, and the old
update-validator assertion assumed CURRENT was always a text pointer. The rerun
used a correctly sized synthetic fixture and updated only the validator to
recognize the current registered generation-inode alias. The core source bytes
were not changed. An earlier new-test wrapper also tried to parse empty successful
build stdout as JSON; that wrapper was corrected before the passing rerun.

## Reproduce the source-level tests

```sh
make -C experiments/queryable_zone
make -C experiments/queryable_zone check
python3 experiments/joint_selection/test_selection.py
python3 experiments/joint_selection/test_admission.py
python3 tests/theory/theory_sanity_checks.py

g++ -O2 -std=c++17 -pthread tests/native/test_word_equations.cpp \
  -lldns -llz4 -lzstd -lcrypto -o /tmp/zimdb-word-equations
/tmp/zimdb-word-equations

ZIMDB_JOINT_RUN_DIR="$(mktemp -d)" \
  python3 experiments/joint_selection/run_experiments.py --smoke --repeats 1
```

Host build parameters and ABI versions are documented in
[`adapters/zimcurrent/README.md`](../adapters/zimcurrent/README.md). The host build
checks above are compilation checks, not a new full differential-response run.
The previously retained eight weighted-random response differences remain a
limitation; no universal equivalence or runtime superiority is asserted.

The publication gate also checks the source include closure and exact snapshot
hashes, parses Python entry points, checks the staged patch, and scans additions
for common credential patterns and known private-server endpoints. Such scanning
does not constitute a complete security audit. No dataset, generated database,
bulk experiment log or private operational configuration is included.
