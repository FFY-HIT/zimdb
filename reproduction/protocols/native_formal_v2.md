# Full COM native CRUD formal 010

Fixed source and trace hashes from CRUD007; 4 sizes x I/D/M x 3 repeats x 2 native systems = 72.

Main cold command: native process spawn through initialization, all trace parsing and native durable commits, then clean native shutdown. Baseline restore, config generation, full input hashes, independent validation, archival and transmission are outside timing. Report initialized-server update duration separately: do not attribute BIND full-base startup to update algorithm work. Existing ZimDB/DNSrocks figures include process/open/close; these endpoint differences remain explicit.

BIND: native secondary IXFR, full qualified raw + one journal, 100 logical operations per SOA transaction, one transfer, no RFC2136 security bypass. Native halt retains durable journal without rewriting the immutable source raw. PowerDNS: existing full native LMDB restored from qualified chunks, 64 configured shards, synchronous LMDB, native PRUNE/EXTEND PATCH per 100 logical operations. Single COM has one native zone shard, not 64 physical shards.

Formal windows have no strace. Prior instrumented native009 cases certify synchronous native operations and SIGKILL recovery; formal cases do a clean measured exit and independent native reopen/readback. Do not claim a new SIGKILL test in every formal case. Every case checks all records at touched names with independent original-text oracle and native full-zone record count, not exact untouched-owner scanning. Ordinary NSEC3 projection stays explicit.

Producer and client share CPUs 0-7. No concurrent benchmark, compression, or transfer. Frozen sequence interleaves engines/repetitions within each operation/size. Three valid repetitions, no fastest-only selection. Preserve errors; corrected harness gets new attempt/version. No silent update of installed binaries or old scripts.

The current PDNS scratch copy is explicitly owned/reusable; resetting it is not deleting original input/archive/old reports. New case evidence is losslessly packed, fully SHA-checked on D, then only its recorded generated files may be removed. Keep native raw source and all existing native009 cases. No second 45GB database is made.

## V2 hardening before primary measurements

The first v1 full-COM trial is retained as prevalidation, excluded from v2 means before its times were examined. V2 verifies independent oracle SHA and READY identity before/after cases; an owned-process timeout supervisor writes command receipts and terminates detached owned native children. HTTP/BIND exception paths persist partial known client progress without calling prepared transactions acknowledgements. Formatter equivalence gate covers exactly its recorded fixture/10k prefix, not every later record.

Fresh process does not mean cold OS page cache. Control metadata polling is permitted; bulk evidence transfer/compression is restricted to the archival barrier. Separate duration components are not an exhaustive partition of the independent total wall clock. No pure algorithm-time or exact-interface equivalence claim.
