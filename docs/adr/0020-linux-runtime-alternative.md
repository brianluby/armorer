# ADR 0020: a two-host runtime alternative for Linux 0.1.0

Status: **Accepted for implementation**, 2026-12-27. The owner commissioned
`native-v4` for Linux. The three-host reader remains in force until the new
edition is implemented and independently qualified. This decision grants no
trust approval or release authority.

## Context

[Armorer's release intent](../../armorer.toml) selects `armorer-cli`, baseline,
for Linux x86-64 and ARM64. [Deferring Apple delivery](../v01-acceptance.md)
removes signing and notarization from this release, not the Mac member from
[the common runtime](../runtime-native-v2.md). These are different sets:
what users download and what the release process is approved to run.

- [Rust catalog validation](../../src/trust/native.rs) requires all three
  identities. The [runtime loader](../../src/verification/runtime.rs) checks
  the whole archive and every member, including `aarch64-apple-darwin`, even
  on Linux. `verify-release` checks the approved context and release evidence;
  it does not load or qualify that executable for the producer.
- [Development CI](../../.github/workflows/development.yml) runs three native
  jobs. [The staging script](../../scripts/stage-runtime-candidate.py) retains
  `armorer` and `runtime-build.json` per host, not an approved distribution.
  The [failed development attempt](https://github.com/brianluby/armorer/actions/runs/52211623610/attempts/1)
  with two Linux candidates and a cancelled Mac job qualifies for neither
  option. Never fill a gap from another commit, run or attempt.
- In `armorer-workflows`, [policy helper inputs](https://github.com/brianluby/armorer-workflows/blob/0fb186b812b533992b16a632f63c34736d126aae/armorer_runtime/policy_v1.py)
  identify committed workflow files, not the native archive.
  [Final payload assembly](https://github.com/brianluby/armorer-workflows/blob/0fb186b812b533992b16a632f63c34736d126aae/armorer_runtime/final_payload_v1.py)
  checks a supplied byte identity and exact `runtime_version` `0.1.0`, matches
  evidence to expectations and copies inputs into inventory. It does not
  authenticate the runtime. Neither a helper commit, a Node pin nor a fixture
  tarball supplies that missing approval.

## Options

**Retain three hosts.** Least change: independently qualify one complete,
currently approved three-host build and keep the existing readers. This still
ships only two Linux deliverables, but Mac build availability and review of
Mac executable bytes gate the common input.

**Selected alternative.** Qualify a distinct Linux-only edition so Linux
releases do not depend on a Mac build. This removes one binary and one native
qualification job, at the cost of coordinated reader, producer, schema and
approval changes. It cannot provision a Mac host. Making the third member
optional would silently weaken existing approvals; separate archives per
host would lose the single inventory identity. Neither is proposed.

## Exact edition selection

Each row is indivisible. Only the first exists today. Numbers denote document
versions, not the Armorer binary version.

| Context kind | Verification context | Native catalog | Runtime distribution | Release inputs manifest | Required hosts |
| --- | --- | --- | --- | --- | --- |
| `native-v3` | 3 | 2 | 1 | 1 | Linux x86-64, Linux ARM64, macOS ARM64 |
| `native-v4` (commissioned) | 4 | 3 | 2 | 2 | Linux x86-64, Linux ARM64 |

```mermaid
flowchart LR
  A[Independent kind and context digest] --> B[Exact context and catalog]
  B --> C[One approved archive]
  C --> D[Check both members before native use]
  B --> E[Common inputs and per-selection evidence]
  E --> F[Authenticate inventory and complete release]
```

The reviewed controller and consumer must require the same explicit kind and
independently approved context SHA-256, via flags or an independently hashed
[inputs manifest](../../src/verification/manifest.rs). For `native-v4`, open
only `armorer-verification-context-v4.json`, authenticate before parsing and
require catalog v3 by exact digest and size. Preserve the inner v1 release
expectations, independent `runtime_source`, resolved `root_features`, signer,
review, policy and adapter checks. Restrict this release to exactly the two
configured baseline selections. Reject unknown fields, duplicate keys, mixed
versions and mismatched selections. Never infer an edition from targets, host,
archive contents or missing files; never retry another reader on failure.

Distribution v2 would use the same canonical uncompressed USTAR rules, with
exactly these flat members in this order:

```text
armorer--x86_64-unknown-linux-gnu
armorer--aarch64-unknown-linux-gnu
```

Keep the manifest outside the archive in the catalog. Require exactly those
two target keys, fixed names, SHA-256 and size for each member and the whole
archive. Bound each member to 64 bytes through 128 MiB and the archive to
256 MiB plus 20 KiB. Snapshot privately, rehash before decoding, validate both
ELF architectures, headers, padding and exact end, then expose only the native
member. Reject unsupported execution hosts, timeouts and changed retained
bytes; recheck approval and executable identity before use. Never execute a
release asset or let a candidate approve itself.

## Approval and inventory

1. Start with an independently trusted loader. Qualify an explicitly reviewed
   two-host build workflow, not a subset salvaged from a failed matrix. Verify
   provider repository, checkout and ancestry, workflow path at the same
   source commit, successful run and attempt, exact artifact set, IDs, sizes,
   digests and extracted bytes. Bind the runtime repository, commit and ref,
   compiler `1.95.0`, runtime `Cargo.lock` and retained authentication record.
   Review the assembled archive and catalog independently of the release
   source and its run. A successful `--version` probe is not provenance.
2. Keep [bootstrap](../bootstrap-catalog.md) separate. The lock's `0.1.0`
   is a [compatibility contract](../upgrades.md), not an edition selector or
   archive approval. The current `e5e9c0d3…` workflow pin is not a qualified
   release producer. Review a compatible immutable producer pin and regenerate
   the lock and callers under a reviewed catalog successor; pin the controller
   separately. Keep every locked tool distribution covered, including Mac
   pins if present. Do not repurpose a bootstrap catalog as a production root.
3. Supply Python with the approved archive identity, not the selected member.
   Require observed use of the approved native bytes. Both targets must share
   identical `inputs.runtime` (archive SHA-256 and size), `runtime_version`
   (`0.1.0` here), release source, config and lock hashes, run and attempt.
   Preserve inventory and evidence v1: the approved context selects the
   edition, each evidence record binds the exact catalog and inputs, and the
   inventory binds those inputs and the evidence bytes. Neither the runtime
   nor its catalog becomes a release asset. Freeze all 26 assets first; keep
   the inventory and its detached provenance outside that list.
4. A changed archive requires fresh evidence, bundles, inventory, context and
   publication policy bindings. Require a new plan and stage approval, then
   separate publish approval bound to the actual draft ID and served-byte
   receipt. Never transfer approvals or resume a journal under another edition.

## Migration and acceptance tests

Before any switch, review both repositories together, including generated
schemas, examples, library and CLI readers, manifest routing, controller and
production pins. Under [ADR 0012](0012-pre-release-contract-consolidation.md),
qualify the selected `native-v4` row before the first tag. This decision does
not retire `native-v3`. Preserve historical evidence under its original
meaning. If qualification fails, stop. Returning to three hosts requires a
complete independently approved three-host package, not automatic fallback.

- Extend [release-context tests](../../tests/release_context.rs) with independent
  two- and three-member fixtures. Reject both cross-edition directions, a
  missing, extra, duplicate or reordered member, wrong architecture, damaged
  non-host bytes, oversize, links, noncanonical padding and trailing data.
  Exercise retained-file mutation, expired review and Mac refusal for v2.
- Test CLI and manifest disagreement, wrong catalog/source/compiler/lock,
  mixed attempts, failed jobs and substituted helper or member identities.
  Confirm no executable or publication permit escapes on failure.
- On both Linux hosts, qualify real candidate bytes separately, then rehearse
  the complete protected, nonpublishing Python-to-Rust path. Require detached
  inventory authentication and all asset, SBOM, graph and evidence checks;
  reject a changed target record, missing bundle or reused approval. Keep
  Apple regression coverage separate. Production roots, provider controls
  and release authorization remain independent gates; no SLSA level is claimed.
