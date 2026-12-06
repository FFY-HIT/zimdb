# Native core regression tests

These tests use synthetic DNS records and a local executable. They do not need
CZDS files, SSH credentials, cloud services, or historical experiment directories.
Their timings are **not** COM benchmark measurements.

From Linux or WSL, install a C++17 compiler, `make`, Python 3, and development
packages for ldns, LZ4, Zstandard, and OpenSSL. Then run:

```sh
make -C experiments/queryable_zone
make -C experiments/queryable_zone check
```

To select an existing executable:

```sh
export ZIMDB_BINARY="$(pwd)/experiments/queryable_zone/native_zone"
python3 tests/native/test_rule_loader.py
python3 tests/native/verify_crud.py unit
```

Outputs are written to a fresh temporary directory, with the result path printed
on success. Set `ZIMDB_TEST_OUTPUT` to an existing writable parent directory to
retain outputs in a selected location. Command records contain literal stdout,
stderr and exit status. Do not set it to a directory already containing results
you intend to replace; these tests create new result subdirectories instead.

## Coverage and limits

- `test_current_publication.py`: legacy text pointers and the current registered
  generation-inode alias; malformed, unregistered and copied-byte aliases reject.
- `test_rule_loader.py`: periodic template aliases; exception-only legal
  deletion; canonical alias closure after an exact merge fallback; overflow and
  invalid-prefix rejection. Seven current-version variants are checked against
  explicit Python multisets. Historical F4/F5 binary comparisons are not
  represented by these portable tests.
- `verify_crud.py unit`: 30,000 deterministic logical operations over 256 owners
  and A, NS, AAAA, TXT; current set-assignment policies; exact state/recovery;
  unchanged base image; charged reconstruction inequalities; synthetic threshold
  pressure; incomplete journal tail; idempotent assignments.
- `verify_crud.py spine`: a small committed RDATA replacement and recovery.
- `test_word_equations.cpp`: bounded exhaustive native word-equation classifier
  comparison, plus long nonprimitive periodic contexts. Optional build/run:

```sh
g++ -O2 -std=c++17 -pthread tests/native/test_word_equations.cpp \
  -lldns -llz4 -lzstd -lcrypto -o /tmp/zimdb-word-equations
/tmp/zimdb-word-equations
```

Set `ZIM007_SET_MODE=0` only to exercise the older counter-update policy family;
the default is the current set-assignment family. The two APIs have different
semantics. None of these finite checks proves unrestricted DNS correctness,
concurrent service safety, or a universal performance advantage.
