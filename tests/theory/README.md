# Finite theory sanity checks

Run `python3 tests/theory/theory_sanity_checks.py` from the repository root.
Only Python's standard library is required. Outputs go to ignored `.run/`,
or to `ZIMDB_THEORY_OUT_DIR` when supplied.

The script checks finite instances of the prefix-summary guard and associative
composition, periodic word-equation solutions, frontier DP versus exhaustive
enumeration, and last-assignment normal form. These checks are not a formal
proof, native-code validation, or a performance experiment.
