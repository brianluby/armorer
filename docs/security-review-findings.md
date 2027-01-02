# Security review: scan evidence governance plans

Review of three design documents on `security/scan-evidence` (HEAD `400cfcc`):

- [ADR 0019 — scan artifact promotion](adr/0019-scan-artifact-promotion.md)
- [ADR 0018 — reviewed scan deployment](adr/0018-reviewed-scan-deployment.md)
- [Scan provider feasibility](scan-provider-feasibility.md)

Method: document review, cross-reference against ADR 0017, ADR 0014,
`scan-artifact-evidence.md`, `scan-publisher-inquiry.md` and the runtime code in
`security/scan-runtime` (`scan_bundle.py`, `scan_artifact.py` at `0aef89d` and
`6fa466b`). GitHub REST/GraphQL claims re-verified against current provider
documentation (2026-12-26). Candidate file sizes checked against the Hugging
Face tree API at the pinned revision. No hosted trial, live-settings inspection
or active testing was performed. This is a design review, not a penetration
test.

## Summary

The three documents are internally consistent, mutually consistent, and
accurate about the provider contracts they cite. The fail-closed posture is
sound: nothing is authorized, the registry stays empty, and every gate denies
on uncertainty. The problems are not correctness bugs in the rules. They are
**reachability and decision-forcing gaps**: the design specifies a terminal
state (`unsupported` / `frozen` / `stop`) for several prerequisites without
recording who decides what happens next, and it assumes a staffing and trust
topology that does not exist. Left as written, the plans can park indefinitely
while appearing complete.

| Severity | Count | IDs |
| --- | --- | --- |
| High | 2 | F-01, F-02 |
| Medium | 4 | F-03, F-04, F-05, F-06 |
| Low | 2 | F-07, F-08 |

## Findings

### F-01 — High — The commit-time guarantee is unachievable on GitHub.com, and no decision path is recorded

Location: `adr/0018-reviewed-scan-deployment.md:241-265` (step 5, "Unmet
today"); `scan-provider-feasibility.md:100-119`.

The feasibility study correctly proves that no documented GitHub.com merge
path binds target ref, base, tree, attempt, policy generation and expiry at the
instant the ref advances. Re-verified against current docs: REST merge accepts
only `sha` (head) and returns 409 on head mismatch; `PATCH …/pulls/{n}` can
retarget `base` without changing head; `merge-async` runs in the background,
retries, and exposes `bypass_rules`; GraphQL `updateRefs` atomically compares
`beforeOid` but cannot assert an Actions attempt or UTC validity; pre-receive
hooks are GHES-only. The conclusion `unsupported` is correct.

The gap is what follows. ADR 0018 step 5 says any proposal to accept
request-time instead of commit-time validity "is a separate change to ADR 0017
requiring explicit owner approval," and the feasibility doc's reopen criterion
1 demands a provider contract that compares *every* condition at update. No
such contract exists on GitHub.com, and the doc itself admits even a GHES
pre-receive lookup leaves a hook-return→commit gap. So the stated reopen
criterion is likely unsatisfiable by any provider, while the only realistic
relaxation (request-time validity) is named but never presented as a decision
the owner must actually make. The result is a proof of impossibility with no
recorded fork: (a) amend ADR 0017 to accept request-time validity, (b) migrate
to a platform with pre-update hooks under a separate trust decision, or
(c) accept that C2 production deployment never happens and the synthetic-only
state is terminal.

Impact: indefinite limbo. Governance effort accrues against a deployment that
cannot be admitted, and the absence of a forced decision creates pressure to
silently weaken a gate later ("just this once, the checks were green").

Remediation: record an explicit owner decision item naming options (a)/(b)/(c)
with a date. Treat `unsupported` as decision-forcing, not a parking state. If
(c) is chosen, say so in ADR 0017/0018 so the synthetic-only state is the
documented terminal outcome rather than an unfinished prerequisite.

### F-02 — High — Role separation is unstaffable as written; the trust root is still one account

Location: `adr/0018-reviewed-scan-deployment.md:38-56`;
`adr/0019-scan-artifact-promotion.md:28-46`.

ADR 0019 requires distinct humans for source review, rights review, upstream
change review, promotion approval and deployment approval; separates
promotion-store administrators and merge operators from decision makers and
from each other; and states "The owner cannot supply the independent reviews"
and "If staffing cannot meet this separation, stop." ADR 0018 adds finding
adjudicator, upstream reviewer, promotion approver, merge operator, settings
observer administrator and egress-boundary administrator, and excludes
interested authors/submitters/last-pushers. No roster exists ("Do not nominate
people in this design").

ADR 0018:42-45 also concedes the structural point: "The same personal account
currently owns all three repositories; technical independence from a malicious
account owner is not established." The protected decision store, promotion
store and observer are all "outside the repositories" but no system,
administrator or availability model is named for any of them.

Impact: every downstream gate is unreachable with current staffing, and the
independence the design demands is not technically established even if people
were found. The plans are governance-complete but operationally empty. A
compromised owner account defeats the entire chain regardless of role labels.

Remediation: add a staffing-feasibility note with a minimum viable role map
(which roles may combine, which may not, and the smallest headcount that
satisfies the separation). Either name the protected systems and their
administrators, or record owner acceptance that C2 remains synthetic-only
indefinitely. If owner compromise is in scope, require separate administration
before enrollment, as ADR 0018 already states — and make that a tracked
prerequisite, not a sentence.

### F-03 — Medium — Global short-name binding has unbounded blast radius and an undecidable conflict check

Location: `adr/0019-scan-artifact-promotion.md:11-26` (proof scope) and
decision 2 ("Omitted publisher") within `:28-118`.

A short-name binding (`all-MiniLM-L6-v2` + full revision → qualified Qdrant
source) applies to **every** consumer of the runtime, permanently. The doc
acknowledges this ("A short-name binding would therefore affect every such
consumer") and forbids a repository-specific switch. But the historical BEAM
JSON shape has no publisher field, so the actual motivating case *forces* the
global alias — the full-triplet alternative cannot express it. Approving the
alias is therefore a one-way, all-consumer trust decision, not a scoped
exception.

The conflict check compounds this: "Check all known bindings and prior
decisions for competing claims, including aliases, case variants, transfers
and forks." No enumeration source is named for "all known bindings" across
arbitrary future consumers. The check is unbounded and, as specified,
undecidable — there is no finite registry to check against.

Impact: a wrong or later-compromised binding clears findings across all
consumers simultaneously; the conflict check cannot actually be completed as
written, so it either silently passes (unsafe) or blocks forever (the alias
never qualifies).

Remediation: state explicitly that the historical case requires the global
alias and that its approval is an all-consumer trust decision. Bound the
conflict-check universe to a pinned, reviewed namespace registry, or declare
the check undecidable and default-deny the alias. Do not leave "all known
bindings" as an unbounded obligation.

### F-04 — Medium — Withdrawal accepts permanent freeze with no recovery path or owner pre-acceptance

Location: `adr/0019-scan-artifact-promotion.md:228-233`;
`adr/0018-reviewed-scan-deployment.md:186-188, 23-25`.

ADR 0019: "Upstream retirement is not recovery: if unchanged claims block the
replacement PR, stay frozen, even indefinitely." ADR 0018: "A frozen state
permits no merges," with no fallback to the web UI, admin override or older
pin. The transition requires the candidate tree to pass all ordinary gates,
and editing historical inputs to pass the transition is forbidden.

Combine these: a single withdrawal, expiry or loss of visibility can
permanently brick the protected merge path for a consumer — including the very
PR that would remove the stale evidence. This is a deliberate
availability-for-integrity trade, but it is not surfaced as a risk requiring
owner pre-acceptance, and an operator who hits it in production has no runbook
exit. The design forbids every local recovery action without naming an
out-of-band authority.

Impact: a routine expiry or upstream retirement becomes an unrecoverable
denial of the merge path. The first operator to encounter it will either stall
indefinitely or improvise an unauthorized bypass.

Remediation: name the deadlock explicitly in both ADRs. Require owner
pre-acceptance of indefinite freeze per enrollment. Define the out-of-band
recovery authority and procedure (even if it is "owner restructures repository
history under a separate incident procedure"), so the freeze has a documented
exit that does not weaken the gate.

### F-05 — Medium — Merge writer credential is broader than the operation; the compensating egress boundary is undesigned

Location: `adr/0018-reviewed-scan-deployment.md:86-102, 262-265`;
`scan-provider-feasibility.md:110-112`.

Contents write covers ref and release operations, not just merging (verified
against the GitHub permission table). The design denies those at an "isolated
fixed-route writer" behind an "independently controlled egress boundary" with
"no direct token access by the controller or operator." But that boundary is a
new privileged component with no specification: no proxy design, no allowlist
format, no failure-mode analysis, no administrator named. If it fails open or
is misconfigured, the App key can push refs, delete branches and create
releases.

ADR 0018:262-265 already concedes the harder line: "If the owner requires a
provider credential intrinsically unable to release, Contents write is also
unsupported regardless of egress restrictions." The feasibility doc's reopen
criterion 2 echoes this. So the owner may already have ruled Contents write
out, but the design still carries it as a conditional rather than a blocker.

Impact: the single most privileged credential in the system is guarded by an
unspecified component. A fail-open egress boundary converts a merge-only
intent into full contents write.

Remediation: either specify the egress boundary as a first-class reviewed
component with its own threat model, allowlist and fail-closed behavior, or
record Contents write as a hard blocker now and stop designing around it. Do
not leave the compensating control as a phrase.

### F-06 — Medium — The shipped observer cannot verify the most important integrity property

Location: `adr/0018-reviewed-scan-deployment.md:104-139, 141-166`;
`scan-provider-feasibility.md:78-80`.

Enrollment requires proving "full bypass lists" and "zero bypass actors
including the App" on the integrity ruleset. But GitHub omits `bypass_actors`
without ruleset write access (verified against current docs), and the
read-only observer — the first deliverable, already implemented at `fea620d`
(`src/verification/deployment/`) — structurally cannot see them. The privileged
observer that could is "a different, later decision." ADR 0018:137 states "A
read-only identity may never see bypass lists."

So the shipped deliverable can report a configuration comparison while the
single most important integrity property remains `unknown` forever. The doc's
rule "A conclusive missing control is disabled even if another control is
unknown" does not help: an omitted bypass list is `unknown`, not `missing`.
An operator reading a mostly-`configured` report may believe integrity is
verified when it is not.

Impact: false confidence from the observer's output; enrollment is impossible
without the privileged-observer decision, but that dependency is not surfaced
as a hard blocker in the observer's own report contract.

Remediation: require the observer to label bypass visibility explicitly as
`unknown` and never aggregate to a comparison success while it is unknown.
Document in the observer contract that enrollment is blocked until the
privileged settings observer is separately authorized. The implemented
observer (`platform-prerequisites.md`) should be checked against this rule.

### F-07 — Low — Empty-bundle commitment vector is implicit; member-size headroom is thin

Location: `adr/0019-scan-artifact-promotion.md:139-156`.

The v2 commitment framing is precise (prefix `armorer-scan-artifacts-v2\0`,
ascending path order, u64 BE lengths) and matches the implemented
`scan_bundle.py@6fa466b`. But ADR 0019 does not state the empty-bundle
commitment explicitly. The pinned production inventory is empty (zero
payloads, zero notices), so its commitment is prefix + index only;
`scan-artifact-evidence.md` says "only the exact pinned empty bundle is
accepted," but the ADR leaves implementers to derive the empty-set vector.
Add it to the synthetic qualification list as a named golden vector.

Separately, the retained 1 MiB/member ceiling is compatible with the candidate
set but thin: `tokenizer.json` is 711,661 bytes at the pinned revision
(verified via the HF tree API), ~68% of the cap. A future revision of the same
file could exceed 1 MiB and silently disqualify the source. The three-file
total (~714 KB) is well under 4 MiB. Note the margin so a later revision bump
is a reviewed decision, not a surprise rejection.

Remediation: add the empty-bundle commitment as an explicit golden vector.
Record the candidate member sizes and the headroom against the ceilings in the
candidate-scope section.

### F-08 — Low — ADR 0018 status line contradicts the implemented observer

Location: `adr/0018-reviewed-scan-deployment.md:3-7` vs commit `fea620d`
(2026-12-25); `platform-prerequisites.md:19`.

The ADR header says "Design only; implementation is not authorized." Commit
`fea620d` implements the read-only observer (1,917 insertions across
`src/verification/deployment/` and `tests/deployment_cli.rs`), and
`platform-prerequisites.md` documents running it. The "First deliverable"
section still describes it in the conditional ("would accept"). Either the
status line is stale or the implementation exceeded its authorization.

Remediation: reconcile the status line with the observer's actual approval
state. If the observer was separately authorized (likely, given ADR 0017's
synthetic-test approval and the commit message), say so explicitly and update
the "First deliverable" tense. Keep the merge-writer and enrollment sections
as design-only.

## What holds up

Concede the points that survive scrutiny:

- **Provider claims are accurate.** REST merge `sha`/409, base retarget via
  PATCH, `merge-async` background/retry/`bypass_rules`, `updateRefs` atomic
  `beforeOid`, ruleset `bypass_actors` withheld without write access,
  org-only classic push restrictions, Contents write breadth — all re-verified
  against current GitHub documentation. The feasibility doc is the strongest
  of the three. (GraphQL `mergePullRequest.expectedHeadOid` was cited but not
  independently re-verified here; the REST equivalent was.)
- **v1 ceilings match code.** 128 sources, 256 artifact references, 1 MiB per
  member, 4 MiB total — confirmed in `scan_bundle.py@0aef89d`
  (`MAX_INPUT = 1024*1024`, `4 * MAX_INPUT`, `len(sources) <= 128`,
  `count <= 256`).
- **The v1 leak motivation is real.** `scan_bundle.py@0aef89d` reads blobs
  named by their SHA-256 digest (`_read(runtime, digest)`), and the v1 index
  stores `sha256` per file. Populating v1 with real matches would reproduce
  the matched strings in filenames and index. The v2 neutral-member redesign
  is justified.
- **v2 framing matches the implementation.** `scan_bundle.py@6fa466b` uses the
  `armorer-scan-artifacts-v2\0` prefix, numbered payloads 1–256, notices
  ≤ 256, sources ≤ 128, and the 4 MiB bound — consistent with ADR 0019 C2.1.
- **Candidate scope is real and bounded.** The HF tree at
  `5f1b8cd78bc4fb444dd171e59b18f3a3af89a079` contains the three named files;
  `model.onnx` is an LFS pointer (90 MB) and is correctly excluded. Sizes fit
  the ceilings (F-07 notes the margin).
- **Cross-references resolve.** ADR 0017/0014, `scan-artifact-evidence.md`,
  `scan-publisher-inquiry.md`, `bootstrap-catalog.md`, `upgrades.md` all exist
  and say what the three plans claim they say. The inquiry draft is unsent and
  correctly asks for per-path rights and an explicit short-name designation.
- **Fail-closed defaults are consistent.** Empty registry, no consumer switch,
  no network at classification, no self-approval, deny on unknown — uniform
  across all three documents and ADR 0017.

## Cross-cutting observation

The governance is proportional to a production C2 deployment that does not
exist and, per F-01, may never be admissible on GitHub.com. The near-term risk
(an ordinary contributor PR carrying a secret) is already handled by the
blocking classifier and the empty registry. The elaborate promotion/withdrawal
machinery is justified only if production deployment is actually intended. If
it is not, the synthetic-only state is the correct terminal outcome and the
documents should say so plainly (F-01 option c). If it is, the staffing (F-02),
credential (F-05) and recovery (F-04) gaps must be closed before any enrollment
work begins. Decide which world this is; do not build the second world's
governance while living in the first.

This is the way.
