# Joint shared-definition selection prototype

This is the finite-candidate compression-selection prototype: whole-group and
target definitions, owner-relative templates, exact union costs, bounded pool
capacity, frontier dynamic programming, and lower/upper certificates when state
search is truncated. `joint_model.py` is preserved byte-for-byte from the latest
local model. This is a separate experiment, not an automatic step in `build`.

The optimized objective is a fixed-reference raw description. It is **not** a
global optimum over all encodings or the final Zstd image. Candidate truncation
and state truncation have different scopes. The physical portfolio compares two
actual images and retains the legacy image if the planned image is not smaller.

## Pure Python checks

Python 3.10+ with the standard library is sufficient:

```sh
python3 experiments/joint_selection/test_selection.py
python3 experiments/joint_selection/test_admission.py
```

`fixtures/spine.json` and `spine.zone` are small synthetic inputs, not CZDS data.
The selection test compares the solver and its bounds against exhaustive search.

## Native component campaign

Build the current native executable first:

```sh
make -C experiments/queryable_zone
export ZIMDB_JOINT_RUN_DIR="$(mktemp -d)"
python3 experiments/joint_selection/run_experiments.py --smoke --repeats 3
python3 experiments/joint_selection/summarize_results.py
```

By default the executable is `../queryable_zone/native_zone`. Set
`ZIMDB_JOINT_BINARY` to override it. `ZIMDB_JOINT_BASELINE` may independently
select the source builder/canonical reader; by default it is the same current
executable. The campaign's legacy/planned comparison uses `joint-pack` modes,
not an implicit comparison to an older source revision.

Without `--smoke`, six seeded synthetic families are generated. Optional
`--fixture-image IMAGE --fixture-zone ZONE` adds the first page of an explicitly
supplied synthetic fixture with origin `fixture.`. No private local path is
searched automatically. `run_format_checks.py` adds format/multi-page cases;
`run_guard_check.py` checks the strict fallback witness. `run_sensitivity.py`
requires the default-seed, 24-owner target-overlap and template campaigns first.

Results, command logs, generated zones, images, and plans live under the run
directory (default: ignored `.run/`). Use a **fresh** run directory after source,
binary, or configuration changes: completed summaries are not silently reused.
These are component timings including Python/subprocess work, not complete
zone-loading or CRUD measurements. Opaque signature fixtures do not certify
DNSSEC validity. No historical experimental results are bundled or injected by
the summarizer.
