# Current ZIMDNS1 host adapters

This directory packages the **2026-12-06 repaired, read-only adapters** for
BIND, PowerDNS Authoritative, and DNSrocks. It is separate from the older BOGIP1
adapters elsewhere in this repository. Query handling remains in the host;
`bridge/zr_bridge.cpp` embeds the current `experiments/queryable_zone` reader.
There is no second, frozen copy of the core here.

## Contents and semantics

- `bridge/`: C ABI exposing image lookup, owner state, and RR wire records.
- `bind/`: repaired dyndb source, including negative answers, wildcard/delegation
  handling and RRSIG covered-type handling; dynamic updates are disabled.
- `powerdns/`: record backend, preserving host negative-answer and source-order
  behavior. It does not fall back to a native database during queries.
- `dnsrocks/`: current `db.DBI` driver with wildcard key, long-name boundary,
  record-order and duplicate-multiplicity handling.
- `load_adapter.py`: explicit **fixture import compatibility** stage, not a
  fast bulk loader. BIND uses `named-checkzone`; PowerDNS uses a fresh temporary
  LMDB database and `pdnsutil` to preserve native import decisions and order.
  DNSrocks uses the line-oriented fixture parser of the differential protocol.

The importer produces `zone.zim` plus a `zone.zim.order` sidecar. Keep both.
The sidecar preserves ordering/duplicates for ambiguous fixture records, rather
than pretending the core image alone determines every host-specific answer.
The PowerDNS staging database is not used by the serving process; its import
cost must nevertheless be included if measuring loading performance.

These adapters do not establish universal DNS correctness, full DNSSEC
validation, or native dynamic-update support. The repaired finite-corpus study
retained eight strict weighted-random answer differences; do not describe it
as unconditional bit-for-bit equivalence.

## Dependencies

Linux/WSL, Python 3, C++17, C11, ldns, Zstd, LZ4, OpenSSL and pthreads. Host builds
also need the host's own development headers and dependencies. Tested source
interfaces are:

| Host | Pinned interface used by the repair |
|---|---|
| BIND | 9.20.24; matching configured DNS/ISC headers, liburcu headers/library |
| PowerDNS Authoritative | 5.0.2; matching configured build and source headers |
| DNSrocks | `facebook/dns` commit `4398be9512711203b8d83f8d79af578f2c46eb3f`, `dnsrocks/` module; Go 1.26, RocksDB via pkg-config |

`build.py` does not download dependencies, edit supplied upstream trees, or
start services. It copies DNSrocks into a new output staging directory and
adds only the new driver registration. Use a fresh output directory for a
repeat build; commands and literal outputs are recorded there.

```sh
# Run from the repository root. Choose absolute paths for host source trees.
OUT=/tmp/zimdb-current-build
python3 adapters/zimcurrent/build.py bridge --out "$OUT"

python3 adapters/zimcurrent/build.py bind --out "$OUT" \
  --bind-source "$BIND_SOURCE" \
  --include "$BIND_CONFIGURED_INCLUDE" --include "$URCU_INCLUDE" \
  --library-dir "$URCU_LIBRARY_DIR"

python3 adapters/zimcurrent/build.py pdns --out "$OUT" \
  --pdns-source "$PDNS_SOURCE" --pdns-build "$PDNS_BUILD" \
  --include "$PDNS_DEPENDENCY_INCLUDE"

python3 adapters/zimcurrent/build.py dnsrocks --out "$OUT" \
  --dnsrocks-source "$DNSROCKS_SOURCE"
```

Repeat `--include` and `--library-dir` for additional dependency prefixes.
Do not mix headers from one host release with a different serving binary.
The DNSrocks output path must not contain whitespace or quotes. Generated Go
sources, libraries, binaries and command ledgers stay outside this directory.

## Import and serving examples

Install `dnspython` in your own environment for the fixture importer. Select
the newly built native CLI through `ZIMDB_NATIVE`; optional `PDNSUTIL` and
`PDNS_MODULE_DIR` select the PowerDNS parser executable and stock module path.

```sh
ZIMDB_NATIVE="$PWD/experiments/queryable_zone/native_zone" \
  python3 adapters/zimcurrent/load_adapter.py \
  --engine bind --source /path/to/example.zone --origin example. \
  --work /tmp/new-bind-import
```

Use `--engine pdns` or `--engine dnsrocks` for that host's input normalization.
The work directory must not already exist. The importer is limited to the
declared fixture grammar; it is not a general replacement for native master
file parsing. DNSrocks fixture images use root origin to retain out-of-zone
records as in the native KV control.

BIND configuration:

```text
dyndb "zimcurrent" "/absolute/output/bind_current_dyndb.so" {
    example. /absolute/import/zone.zim
};
```

PowerDNS configuration:

```text
launch=zimcurrent
module-dir=/absolute/output
zimcurrent-image=/absolute/import/zone.zim
zimcurrent-presigned=no
```

DNSrocks command:

```sh
"$OUT/dnsrocks-zimcurrent" -dbdriver zimcurrent \
  -dbpath /absolute/import/zone.zim -ip 127.0.0.1 -port 5300
```

Keep `libzimcurrent.so` beside the BIND/PowerDNS modules. Their rpath uses
`$ORIGIN`; DNSrocks embeds the configured output directory as its library
search path. Rebuild or configure the dynamic loader if relocating it.

## Provenance and licensing

`SOURCE_PROVENANCE.json` records hashes of the preserved repaired source and
the few packaging-only transformations (relative core include, portable CGO
flags, configurable importer executable paths). No performance results,
private server configuration, zone dataset, or credentials are included.

Existing upstream notices are retained. BIND and PowerDNS interfaces and
upstream source trees remain governed by their respective upstream licenses;
DNSrocks upstream retains its Apache-2.0 notices. This packaging does not
assign a new blanket license to code without an explicit original grant.
