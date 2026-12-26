# ADR 0017: require independent evidence for secret-scan classification

Status: owner approved implementation of a gated registry and synthetic tests,
then independent Rust declaration verification and synthetic-only external
artifact verification. Published bootstrap-v3 remains
file-checksum-only. No reviewer, individual finding, protection
change, activation or successor catalog is authorized by this decision.

**Owner decision, 2026-12-26 (F-01 option C):** synthetic qualification is
C2's terminal outcome for the current architecture, not a pending rollout.
Keep its tests and empty inventory on the experimental branch. Promote C1
separately with repository checksums, without an artifact inventory or a
review registry. Synthetic identifiers (C3) still require an independent
proof; neither a frozen corpus nor a human judgment is such a proof.
See the [decision and reopening criteria](0019-scan-artifact-promotion.md#production-disposition).

## Decision and threat model

In production a scanner finding blocks unless the trusted runtime independently
recomputes the reported value as the SHA-256 of an unambiguous repository
file. This establishes a byte relationship, not the origin or safety of the
file. Require the exact value, a single detection and occurrence on the line,
a quoted path and a regular non-symlink source and target within the checkout.
Keep verification offline. Never run a consumer parser, generator or build to
justify a finding. Invalid reports, partial scans and timeouts fail the gate;
they are not a count of zero.

A contributor can edit source, paths, fixtures, metadata, policy, generated
callers, locks and ownership state together. Treat each as untrusted. Neither
an advisory exception nor a managed file proves independent approval. Reject
caller scanner controls. Keep raw reports private and transient. Share counts,
rules and sanitized locations, never matches, source lines or report files.

The reusable job checks its own repository and full `job.workflow_sha` and
loads helpers and pinned tool distributions from that revision. It compares
intent to GitHub's caller repository, not the reverse. The reviewed Armorer
binary authenticates embedded catalog bytes before parsing and renders exact
pins. These checks do **not** force a PR to invoke a particular revision, or
even run the job. Require independent protection of the workflow and its pin;
a successful check name alone does not prove which workflow ran. A compromised
trusted runtime or runner is outside the classifier's protection.

## Approaches

| Approach | Benefit | Limit and cost |
| --- | --- | --- |
| Recompute locally (selected) | Reproducible across consumers; no review data to distribute or revoke. Changed bytes invalidate the proof. | Conservative false positives. New canonical formats need independently specified and reviewed verifiers. |
| Embed a reviewed registry in the runtime (gated) | Offline, exact, auditable records could cover otherwise unverifiable cases. | Central review and pin upgrades for every change and renewal. Old pins replay withdrawn decisions. A signed manifest adds key operations but does not establish freshness. |
| Require manual review while blocking (selected) | A reviewer can investigate context without making a PR its own authority. | Review work scales with findings. A comment or dismissal cannot turn the gate green. |
| Correct the consumer | Fix a real leak or incorrect metadata at its source. No new trust or upgrade required. | Do not rewrite valid historical evidence, frozen fixtures or generated contracts to change scanner output. |

### Independent Rust item verification (C1)

The candidate workflow adds `rust-item-sha256-v1`, not an approval. A unique
literal TOML `wire` map entry selects an exact root-relative `.rs` file and a
single top-level struct or enum by name. Require a single `generic-api-key`
detection on its line and bind the entire reported lowercase digest to that
literal and parsed field. Duplicate values, links, ambiguous declarations,
conditional targets and unsupported inputs cannot prove a claim. No consumer
configuration, compilation, macro expansion or generator is involved.

The independent parser removes `doc` attributes from declarations, variants
and fields. Preserve all other supported attributes and order. Hash the UTF-8
bytes of the selected item's `ToTokens` stream display, without a final newline
or selector. Treat the locked parser/printer versions and golden vectors as
part of this profile. A printer change requires requalification, not automatic
acceptance of another output. The helper is built from the trusted workflow
revision outside caller source. It reads bounded bytes and returns only match
bits. Failure cannot fall through to approval. This establishes an exact token
relationship, not source authenticity, type resolution or wire compatibility.

### External artifact checksums (C2, synthetic only)

Missing external artifacts need [independent byte evidence](../scan-artifact-evidence.md),
not another digest in the same PR. The experimental workflow pins an **empty**
evidence inventory. A source binding cannot be supplied by the caller. Tests
use generated public-like bytes, never real model assets. A valid local proof
wins; only complete local absence can lead to an external proof. Contradictory
claims remain blocking. No new publisher authority, short-name mapping or
exception is approved. Do not fetch artifacts during classification.
Synthetic identifiers have no inherent proof. No class qualifies by shape,
location, field name or file extension.

## Trusted registry, inactive in production

The experimental runtime pins the exact empty v1 registry and has no reviewer
roster. Missing or substituted data fails even on a clean scan. Synthetic tests
exercise matching; production cannot opt in. No source file, environment
variable or CLI option can promote a record. An unavailable checksum is not
the same as a mismatch, ambiguous lookup or failed read: never override the
latter three. A reviewed classification is not an independent recomputation.

Before activation the owner must designate a security roster by stable provider
IDs, enforce independent upstream review without bypass and establish a separate
promotion authority. Require separate review of each confirmed
non-secret, outside the consumer PR. Bind a versioned record to provider owner
and repository IDs and full name, normalized exact path, tool version, rule,
whole-file bytes and unique field and occurrence, with rationale, evidence,
accountable approver, approval date and mandatory expiry. A line number alone
is insufficient. Reject moves, substitutions, duplicate matches, ambiguous
context and additional same-line detections. Never authorize a path pattern,
file, rule or repository as a unit.

A digest can bind public high-entropy metadata. Do not publish a fingerprint
of a possible credential: even a contextual hash can support offline guessing
when the rest is known. Establish non-secret status first or leave it blocked.
Do not persist raw matches. Use the trusted UTC day and at most 90 days from
adjudication, with an exclusive expiry. Require fresh review on renewal.
Reject missing or unverifiable authority, unknown formats or rules,
malformed dates, duplicate, conflicting, stale, unused or expired records.
Report review outcomes separately from verified metadata and scanner errors.

An adjudication precedes and is distinct from the review of the registry
change. Neither an evidence digest nor a reviewer ID proves that review.
Authenticate both decisions at promotion, re-review any intervening change
and bind authorization to the final immutable workflow commit externally.
The consumer administrator must require an independent gate that verifies
the exact current call chain, repository, scanned tree, event, run, attempt
and successful result at merge, including current expiry and revocation.
Reject skipped, stale or substituted results. Prove effective protections
before promotion. Revoke by disallowing old revisions first, then retiring
the record upstream. An offline snapshot cannot observe later revocation.

[ADR 0018](0018-reviewed-scan-deployment.md) defines the deployment prerequisites.
It grants no merge authority. The registry remains inactive.

## Adoption and reversal

No consumer file or schema changes. Preserve `bootstrap-v2` and `bootstrap-v3`.
New runtime behavior requires a reviewed workflows merge and a separate
[authenticated catalog successor](../bootstrap-catalog.md). Check the builder's
nested CI pin separately: moving the outer pin does not update it. Merge
scanner revision A first; a subsequent builder revision B pins A and retains
the identical scanner, verifier, lockfile and tool pins. Neither C1 revision
should include experimental authorities. Catalog B needs separate authorization
of direct CI at B and nested CI at A through B. Revoke both paths together.
Do not infer a pass for independent policy observations, builds or release provenance.
Review the [upgrade and rollback packets](../upgrades.md); reversal restores
exact prior ownership and behavior, not current security authorization. Do not
roll back to bypass a required check.

See [ADR 0004](0004-parallel-contracts.md), [ADR 0010](0010-reviewed-upgrades-and-reversal.md)
and the [exception policy](../supply-chain-assessment.md#exception-and-maintenance-policy).
