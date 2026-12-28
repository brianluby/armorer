# ADR 0016: the library is a supported public API

Status: proposed for owner review, 2026-11-19. The decision that the library is
supported is accepted by the owner; the compatibility rule and the check below
are proposals. This ADR authorizes no release, tag or publication.

## Context

Armorer is a library crate and a binary. Until now the library's `pub` surface
grew for the convenience of `src/main.rs` and the integration tests in `tests/`,
and no one treated it as a contract. ADR 0012 freezes document IDs and versions
at the 0.1.0 tag and says nothing about crate exports. The owner decided on
2026-11-19 that the library is a supported public API
([architecture review](../architecture-review-2026-11-16.md#owner-decisions-2026-11-19)).

[The inventory](../public-api-inventory.md) records what is exported at `8d6a4f18`:
29 modules and 221 items (110 structs, 38 enums, 48 functions, 24 constants, one
type alias), with 118 public methods, 548 public fields on 93 structs and 167 enum
variants beneath them. Features add 10 more items. Only 66 items are named by the
binary and 75 by tests alone; 80 are named by neither. No enum and no struct is
`#[non_exhaustive]`, and `Error` is an exhaustive 11-variant enum. Several
constants pin third-party tool versions and digests whose values move with a
reviewed bump. A changed value still compiles for every caller, so it is a
behavioral change for the maintainer to judge, not an incompatible change under
Cargo's rules.

There is no tagged release, no known external caller and no check that notices a
change to the surface. Cargo treats a removed or changed public item as an
incompatible change, so each export is a promise once 0.1.0 is tagged.

## Decision (accepted)

**From 0.1.0 the Rust library is a supported public API**, not only the binary.

## Proposed rule

1. **Incompatible changes need a signalling version.** From the 0.1.0 tag, an
   incompatible change to an exported item (removing or renaming it, changing a
   signature, adding a field to a struct with public fields, adding a variant to
   an exhaustive enum, or changing a public trait implementation) requires a
   version that signals it under Cargo's semantic-versioning rules. While the
   major version is 0, that is a minor version bump.
2. **Release notes list the surface.** The 0.1.0 release notes list the supported
   library surface next to the supported document versions that ADR 0012 rule 5
   requires. A release reviewer following ADR 0012 then sees both.
3. **Reduce before the tag.** The surface is reduced to what is intended before
   0.1.0, because removing an export afterwards is itself an incompatible change.
   The owner can retain the full surface or approve or amend the narrower
   proposal below. Until a code change lands, all exports remain visible.

## Proposed narrower surface (owner review only)

Start with the inventory's `keep` rows, including types reachable through retained
signatures and fields. Remove `restrict` rows from the public surface before the
first tag unless needed by that retained API. Resolve the open choices as follows:

- Keep versioned documents exhaustive for literal construction and matching.
  Keep verifier proofs opaque. For `Error`, prefer `#[non_exhaustive]` before the
  tag over freezing the variant set. Preserve existing variants and `code()`
  categories, but not diagnostic wording. Callers would need a wildcard arm.
- Keep `reviewed_v2` (default), `reviewed_v3` and `reviewed_v4` (explicit upgrades),
  not arbitrary-byte `authenticate`, upgrade authority selection, raw pins,
  filenames or freshness policy. Keep the documented `config::repository_name`
  example; leave discovery internals and `safe_path` private.
- Keep offline verification, not GitHub publication. Move `NativeGithub`,
  `OwnedDraftController` and publication-only helpers into the binary rather
  than promising a library interface that can publish. Retain shared document
  types and the private-field protections on approvals.
- Move test-only access into in-crate tests and isolate fuzz entry points from
  the supported crate rather than promising `test-predecessor` or `fuzzing`.
  Migrate their callers before removing features. If any feature stays public,
  include its exports in compatibility review; hiding documentation is not enough.

## Proposed check (not implemented)

No option is implemented by this ADR. Each needs a decision from the owner.

- **(a) `cargo-semver-checks` in CI against a baseline revision.** It detects
  removed and renamed items, added fields and variants, and many signature and
  trait changes, not only names. It does not detect every incompatible change:
  its documentation has listed a changed parameter type or field type as not
  yet covered, so changing a public parameter from `u32` to `u64` can pass.
  A passing check is therefore not evidence that such a change is safe; review
  stays required, and the limits must be read for the pinned version. Cost: a third-party
  tool joins a supply chain this project is strict about. Every tool is pinned by
  version, URL and SHA-256 in `catalogs/bootstrap-tools-v1.json`, authenticated
  through `catalog::TOOLS_SHA256` in `src/catalog.rs`, and reviewed on a window.
  Adding the tool means a new catalog entry and a reviewed digest, and its
  reliance on rustdoc JSON ties it to a toolchain version, which must be checked
  against the pinned 1.95.0 (`rust-toolchain.toml`); that has not been verified.
  Needs from the owner: approval of the tool as a pinned dependency, and the
  baseline. Before 0.1.0 there is nothing to compare with. After it, each
  release is checked against a previously released version that the owner
  selects, normally the latest; a baseline fixed at 0.1.0 would miss an export
  added in one later release and removed in the next.
- **(b) A committed, generated snapshot of the surface that a test compares
  against.** Cheap to run and reviewable in a diff. A complete snapshot needs
  rustdoc JSON, which needs a nightly toolchain (`-Z unstable-options`) and whose
  format changes between nightlies; the repository pins stable 1.95.0, so CI
  would need a second pinned toolchain. A source-level approximation (a test that
  scans `src/` for `pub` items, as `src/filesystem.rs` already does for another
  rule) needs no nightly, but sees names only: it misses signature changes,
  re-exports and trait implementations. Needs from the owner: a choice between
  a pinned nightly and the weaker source-level check, and who regenerates the
  snapshot.
- **(c) Review plus the existing automated review comments.** The status quo. No
  tooling, no new supply-chain entry, and no enforcement: an incompatible change
  passes unless a reviewer notices. Needs from the owner: acceptance of that risk
  and a pull-request checklist line.

**Recommendation.** Use (c) and the inventory until the tag, because the surface
is being reduced on purpose and a baseline would only record churn. Adopt (a) at
the tag, with the 0.1.0 tag as the first baseline, the previous release as the
baseline from then on, and the tool pinned in the catalog like the others.
Prefer (a) over (b): it checks more than names and needs no committed snapshot
to keep in step. Keep review beside it for the changes it does not detect. If the owner will not add a tool, take (b) with a
pinned nightly. This recommendation depends on the unverified toolchain
compatibility above.

## Consequences

- The reduction work comes first: the 75 test-only and 16 binary-only
  exports need a decision, and narrowing those that tests or the binary use needs
  a mechanism (moving code into the binary, a feature, or in-crate tests), not
  only `pub(crate)`. That is a code change for a separate pull request.
- After the tag, every exported field and variant has a cost. Marking types
  `#[non_exhaustive]` is itself an incompatible change if done later, so it is a
  before-the-tag decision.
- Security guarantees that rest on private fields in the verifier's proof types
  become part of the supported contract; making such a field public is a security
  change.
- ADR 0012 is unchanged. Document IDs and versions stay frozen on their own rule;
  this ADR adds the Rust surface beside them.

## Out of scope

- Publishing the crate to crates.io. `Cargo.toml` carries `include`, `readme` and
  no `publish = false`, but whether to publish is a separate, undecided question;
  this ADR concerns the contract whether or not it is published.
- The A5 workspace split and a standalone verifier crate, which would change which
  crate owns which exports.
- Compatibility of the command line, the JSON output and the schemas, which
  are governed elsewhere (see `docs/compatibility.md`).
- The deprecation and support window, which the support-policy draft leaves open.
