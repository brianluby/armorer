# Earn the release

An artifact carries its own burden of proof. Bind source, final bytes, policy
and evidence. Hold the gate when required proof is missing.
**This is the way.**

This guide explains planned v0.1 gates and current limitations. It is not an
executable publication runbook. Available commands are in
[the CLI reference](cli-reference.md); pending work is in
[the development map](development-status.md). v0.1 targets SLSA Build L2.
No current Armorer release achievement is asserted. L3 stays future work.

## Keep each state separate

| State | Evidence to retain |
| --- | --- |
| Configuration valid | Valid typed intent/local inspection; every unmet prerequisite |
| Configured | Reviewed pins/policy, exact managed files, resolved manual prerequisites |
| CI verified | Hosted required checks for exact source/config/pins and feature cases |
| Release rehearsed | Complete own build/sign/attest/consumer run; rehearsal identity; no publication |
| Published | Actual release, complete served assets, approval and immutability evidence |
| Provenance verified | Independent per-artifact result with reviewed policy/roots/verifier identity |

Use the [lifecycle contract](trust-contracts-v1.md#capabilities-prerequisites-and-lifecycle)
to bind source, config and policy. Changed config invalidates matching evidence.
An external genuine signature fixture qualifies a scoped verifier behavior; it
does not rehearse Armorer's own producer or close a pilot gate.

## Prepare independent authority

Review repository/ref/commit, caller/signer workflow pins, packages, binaries,
targets, features, expected assets, predicates and evidence requirements. Obtain
catalog, policy, roots and verifier identities through an independently approved
channel. Retain exact bytes and current review/expiry records. Synthetic fixtures
are training material.

Authenticate inventory against independent intent, then verify every required
asset and relationship. The [trust contracts](trust-contracts-v1.md) define
hash order, final-byte proof and historical limits. The
[offline verifier](offline-verifier.md) defines the current individual-slot API.
Downloaded inventory cannot select its own authority.

Keep authority outside the offered claim. **This is the way.**

## Prepare platform gates

Record repository/account eligibility, protected refs, effective required checks,
signing/publication environments, hosted runners and current immutable settings.
Unavailable observations and HTTP 403 cannot satisfy required capabilities.
Main check/plan do not run GitHub preflight or alter settings. Supported account
combinations need qualified preflight and current platform evidence before adoption.
Use [the platform preparation guide](platform-prerequisites.md) for the current
GitHub eligibility matrix and manual observation steps.

Build jobs execute Cargo/build scripts with read access and no signing, OIDC or
publication credentials. Trusted attestation jobs need `contents: read`,
`attestations: write` and `id-token: write`. Signing/publication have separate
protected boundaries. Immutable-setting inspection needs narrow Administration
read access. Follow [the credential architecture](../ARCHITECTURE.md#trusted-release-controller-and-credentials).

The [credential guide](credential-boundaries.md) records exact current no-secret
CI/build interfaces and prepares protected approval/rotation duties.
Exact signing/preflight/publication bindings and provider commands belong to
reviewed adapters.
The owner provisions values locally. Never collect values or bypass explicit
bindings with inherited secret sets.

### Linux rollout checklist (not authorization)

Run the protected [nonpublishing caller](../.github/workflows/armorer-linux-rehearsal.yml)
only after adopting the exact `bootstrap-v5` family through a reviewed plan,
qualifying the independent [two-host runtime](runtime-native-v2.md), provisioning
`release-signing` with independent review and preparing the approved trust
artifact outside the run. This caller has no inputs, inherits no secrets and
creates no release. **Attestations are public and not reversible.** Never
start a partial rehearsal as a way to discover missing approvals. The test
repository's single-owner exception does not satisfy this gate.

1. Protect `main` in both the source and workflow repositories. Require PRs,
   independent code-owner review, dismissal of stale approvals and exact checks
   from the expected apps. Disallow bypass, deletion and force pushes. Review
   nested pins as well as each caller. A bootstrap pin is not a release root.
2. On the publishing repository enable immutable releases. Protect tag updates
   and deletions with an active rule including the exact `refs/tags/v0.1.0` or
   `~ALL`, without exclusions or bypass actors. `v*` alone does not satisfy the
   verifier. Restrict creation separately; do not create a tag for rehearsal.
3. Preconfigure `release-publish` with reviewed individual users, self-review
   prevention, no admin bypass, and exactly branch `main` and tag `v*` policies.
   Require a reviewer independent of both initiating and rerun actors. Reject
   untrusted events before granting privileges. Bind production to a stable tag
   push and the exact approved source, workflow, run and current attempt.
4. Provision fixed authenticated executables and inputs before granting tokens.
   Isolate the settings observer; never grant CI administration write to reveal
   hidden ruleset fields. Missing bypass data is unknown, not an empty list.
   Limit the publisher to contents/deployments write and actions read. Recheck
   all gates before mutation, including one active attempt-bound deployment;
   qualify automatic environment deployment behavior, not just concurrency.
5. First require a protected nonpublishing main rehearsal, independent Linux
   verification and separately authorized provider recovery trials. Preserve
   the private journal outside checkouts. Approve staging against the exact
   plan, then obtain **new** publish approval against the returned draft ID and
   served-byte receipt. On drift or ambiguous writes, stop and use
   [release recovery](release-recovery.md); never relax protection to retry.

## Bind Apple finalization to the final archive

For macOS CLI/service deliverables, retain unsigned, signed, notarized and packaged
identities. Verify the exact archived executable, expected Developer ID team,
hardened runtime, timestamp and Apple acceptance. Attest after all mutations.
Library `.crate` source packages need no Developer ID executable chain.

The accepted [native Apple consumer](apple-native-verification-v1.md) verifies bounded standalone Mach-O bytes through Apple APIs
and request an online ticket check. Audit results allow cached or network ticket
evidence. They promise no fresh revocation evidence, offline acceptance, stapled
standalone executable or authenticated producer submission log. Protected
producer finalization remains separate work.

Let final bytes carry final proof. **This is the way.**

The [candidate payload assembler](candidate-final-payloads.md) measures Linux
packaging and exact library copying, retains fixed evidence/bundle slots, freezes
the complete inventory and retains detached inventory provenance last. Its
`layout-complete-unverified` result establishes no cryptographic authentication
or permission to publish. Unsigned macOS CLI/service selections still block the
entire set before staging; source-library qualification cannot replace them.

## Rehearse before publication

Use a protected rehearsal source and independently approved rehearsal policy.
Retain the entire chain, source/run/attempt, inventory and limitations. Rehearsals
must not publish or move tags. Hosted evidence must cover supported native
platforms and required feature cases. Pilots need fresh isolated adoption and
independent consumer results.

Draft creation, exact upload, served-byte verification, approval, immutable
publication and post-publication verification use the [owned-draft controller](owned-draft-controller-v1.md).
Its native writes remain blocked until every required gate is Enforced and a
separate publication approval is supplied; the current-attempt approval and runner
serialization gates are now observable through the pinned controller's attempt-bound
deployment (PR32), and actual provider transition/race qualification remains open. Schemas, mocks and one successful target cannot establish those outcomes.
Merging and publication require explicit human authorization.
The [dogfooding guide](dogfooding.md) supplies Armorer's own read-only inspection
exercise and the complete hosted rehearsal evidence still required.

## Preserve evidence on failure

For local writes, retain the original digest/journal and follow
[bootstrap recovery](bootstrap-v2.md#ownership-repeatability-and-recovery). For trust failures, retain
the failed stage and source/policy/byte identities. Review independently approved
replacement inputs before retrying. Expired root policy or failed authenticity
cannot silently downgrade into historical mode.
Use [evidence maintenance](evidence-maintenance.md) for root preparation, clock
boundaries and outage decisions. Use [release recovery](release-recovery.md) and
the [incident record](release-incident-template.md) to prepare draft/conflict/alias
or corrected-version decisions while the publication backend remains incomplete.

Under planned policy, advisory outages or databases outside accepted freshness
block release. Owned identical drafts may resume only missing identical uploads
after fresh verification. Conflicting or published bytes require investigation;
replacement is forbidden. Post-publication failure is an incident requiring a
reviewed corrected version. Alias promotion waits for immutable-release verification.

Publication recovery rules remain design requirements until backend acceptance.
Keep failure visible. Preserve the original record. **This is the way.**
