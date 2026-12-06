# Current code snapshot — 2026-12-06

This source-only publication now contains the active ZIMDNS1 implementation and
its necessary reproduction sources. Superseded BOGIP1/UI/adapter code is removed
from the active tree but remains available in Git history. History is not rewritten.

## Source selection

- The native core is the current `candidate_source` snapshot: the recursive
  local-include closure consists of 20 source files. Versioned column includes
  are still dependencies, not obsolete duplicates.
- The rule compiler is the adopted F6b implementation, and the stable update
  store includes the set-assignment / budgeted reconstruction implementation.
- The three current adapters come from the repaired backend snapshot 014;
  the shared C ABI implementation comes from snapshot 013 and is still required.
- The joint-selection Python model is a separate research prototype. Its model
  bytes are preserved; packaging and runner paths are adapted for this checkout.
- Build files, local regression entry points, and this documentation are packaging
  additions. They do not constitute a new compression or runtime optimization.
- The existing update-validator assertion now recognizes both supported CURRENT
  representations: a text pointer or a registered hard-link generation alias.
  This updates the test harness to the current core without changing core bytes.

The source manifest supplied with this snapshot records hashes and distinguishes
unchanged source copies from packaging adaptations.

## Important scope limits

1. The joint-choice model optimizes its declared finite candidate space and raw
   description objective, not arbitrary globally optimal compressed files.
2. The rule compiler operates on immutable compressed NS-rule views with
   single-slot relative templates and snapshot-source merge semantics. Its rule
   overlay output is not a newly materialized complete `.zim` file.
3. The stable CRUD path uses unconditional record-presence assignment. Dynamic
   interning shares NS templates; other RR types retain owner-local bases.
   Its amortized canonical-byte ledger is not a wall-clock, RSS, or total-I/O bound.
4. The adapters require the documented host source/header versions and external
   dependencies. The legacy adapters elsewhere in this repository are not silently
   replaced by these modules.
5. The latest retained backend comparison had 382,277 equal responses out of
   382,285 paired responses. Eight weighted-random address-choice differences
   remain in the private raw evidence. This is a historical finite-corpus result,
   not a new test run, and not a claim of universal DNS equivalence.

## Publication checks

The publication report records commands actually executed against this checkout.
Native fixture checks, small exhaustive-model checks, and host compilation checks
must not be interpreted as rerunning the full COM/CZDS benchmark campaign.

See [initial publication checks](PUBLICATION_CHECKS_initial_20261206.md) and the
[source manifest](SOURCE_MANIFEST_20261206.json).

## Deliberately excluded

- Raw CZDS files and COM images.
- Baseline databases, build outputs, raw timing logs and bulk archives.
- SSH passwords, private cloud addresses and operational reconnect scripts.
- Historical source trees, generated workbook previews and paper drafts.

Raw benchmark provenance and the complete project backup remain in the local
research workspace. They are not required to compile the source publication.

The first-publication checks are historical evidence for the unchanged core.
See [current source completeness](SOURCE_COMPLETENESS.md) for the subsequent
full-source collection, removed legacy paths, and new build verification.
