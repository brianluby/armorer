# ADR 0017: require independent evidence for secret-scan classification

Status: retain checksum-only enforcement. No scanner exception authority,
review policy, individual exemption or successor catalog is authorized.

## Decision and threat model

A positive scanner result is blocking unless the trusted runtime independently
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
| Embed a reviewed registry in the runtime (not authorized) | Offline, exact, auditable records could cover otherwise unverifiable cases. | Central review and pin upgrades for every change and renewal. Old pins replay withdrawn decisions. A signed manifest adds key operations but does not establish freshness. |
| Require manual review while blocking (selected) | A reviewer can investigate context without making a PR its own authority. | Review work scales with findings. A comment or dismissal cannot turn the gate green. |
| Correct the consumer | Fix a real leak or incorrect metadata at its source. No new trust or upgrade required. | Do not rewrite valid historical evidence, frozen fixtures or generated contracts to change scanner output. |

A semantic fingerprint can cover selected parsed Rust items, remove docs and
test-only items and hash reprinted tokens. Hashing the whole source cannot
check that claim. A missing external artifact needs independent authenticated
provenance, not another digest in the same PR. Do not fetch it or require its
inclusion. A synthetic identifier has no inherent proof. None of these three
classes qualifies by shape, location, field name or file extension.

## If the owner reopens the decision

This is a review checklist, **not** a supported record format. First establish
an independently enforced current workflow revision and an upstream authority
with verifiable reviewer identity. Require separate review of each confirmed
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
Do not persist raw matches. Decide a maximum lifetime before rollout; the
90-day advisory limit is a comparison, not scanner policy. Require fresh review
on renewal. Reject missing or unverifiable authority, unknown formats or rules,
malformed dates, duplicate, conflicting, stale, unused or expired records.
Report review outcomes separately from verified metadata and scanner errors.
Revoke by removing the decision **and** disallowing the old runtime outside
consumer control. An offline snapshot cannot observe later revocation.

## Adoption and reversal

No consumer file or schema changes. Preserve `bootstrap-v2` and `bootstrap-v3`.
New runtime behavior requires a reviewed workflows merge and a separate
[authenticated catalog successor](../bootstrap-catalog.md). Check the builder's
nested CI pin separately: moving the outer pin does not update it. Do not
infer a pass for independent policy observations, builds or release provenance.
Review the [upgrade and rollback packets](../upgrades.md); reversal restores
exact prior ownership and behavior, not current security authorization. Do not
roll back to bypass a required check.

See [ADR 0004](0004-parallel-contracts.md), [ADR 0010](0010-reviewed-upgrades-and-reversal.md)
and the [exception policy](../supply-chain-assessment.md#exception-and-maintenance-policy).
