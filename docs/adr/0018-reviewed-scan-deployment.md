# ADR 0018: operator-invoked merge gate for reviewed scanner findings

Status: owner approved the deployment prerequisite contract under [ADR
0017](0017-secret-scan-evidence.md) and separately authorized the implemented
[public read-only observer](../platform-prerequisites.md#inspect-deployment-prerequisites-without-granting-authority).
The privileged observer, merge writer and enrollment remain design only, not
authorized. No change to the accepted classifier, published catalogs, branch
settings, credentials, CI or merge authority. No record or reviewer approved. No
production merge path has been established.

**Owner disposition, 2026-12-26:** [option C](0019-scan-artifact-promotion.md#production-disposition)
ends production C2 work at synthetic qualification. Do not commission the
privileged observer, controller, promotion store or writer. The following
contract documents why admission is unsupported, not an implementation queue.
C1 recomputes a local proof, so it needs no live exception authority.

## Decision and alternatives

A human requests one exact PR merge from a protected operator host. An independent
controller on that host is the only permitted merge writer for an enrolled
consumer's main branch. It verifies current authorization and evidence, not just
the color of a check. This applies to **every** update of the branch, even a PR
that deletes Armorer. No consumer input selects policy, workflow, reviewer,
executable, token scope or destination. No classification-time network access.
This is not part of offline check, plan, upgrade, build or release approval.

A read-only observer is the first deliverable; useful now, never a permit. A
required check alone can remain green after withdrawal and GitHub accepts
skipped/neutral conclusions. An always-on App would add a service and webhook
handling without solving races. The selected on-demand App adds key custody and
availability cost: no available controller means no merge. No fallback to the web
UI, admin override or older pin. No organization transfer or queue assumed.

```mermaid
flowchart TD
  Review[Independent finding review] --> Upstream[Protected runtime and catalog review]
  Upstream --> Promotion[Separate current promotion decision]
  Promotion --> Gate[Protected operator controller]
  GitHub[Live rules, PR and attempt evidence] --> Gate
  Scan[Isolated scan of verified merge tree] --> Gate
  Request[Human request for one PR] --> Gate
  Gate -->|missing, stale or unsupported| Stop[Deny without writing]
  Gate -->|only if all commit-time guarantees proven| Writer[Single App merge writer]
```

## Authority and custody

* Trust GitHub.com, the protected host, its clock and owner-admin control of
  settings. A PR author or ordinary writer must not be an administrator of the
  gate. The same personal account currently owns all three repositories; technical
  independence from a malicious account owner is not established. If owner
  compromise is in scope, require separate administration before enrollment.
  Monitor policy and settings drift and suspend on loss of evidence.
* Owner designates stable numeric human IDs in protected policy outside all three
  source trees. Separate the finding adjudicator, upstream change reviewer and
  final promotion approver. No self-approval: exclude interested consumer and
  upstream authors, submitters and last pushers from those decisions. A merge
  operator cannot mint or edit promotions, approve their own change or nominate a
  different authority. Automation and CodeRabbit are not adjudicators. Unknown
  identity, conflicting roles or no independent people available means
  unavailable. Do not nominate people in this design.
* Before a registry edit, authenticate a separate adjudication of each exact
  public non-secret, including justification, evidence and exclusive UTC expiry no
  more than 90 days from adjudication. Verify original decisions against
  authenticated external records and stable accounts; compare the evidence digest.
  Neither a digest nor a field in JSON proves review. Authenticate the
  independent, non-dismissed upstream review of the exact proposed bytes and check
  final merged content. Re-review changes. No matched content, snippets,
  credentials, raw reports or reusable suspected-secret digests in records, logs
  or receipts.
* A separately administered, access-controlled promotion store supplies the single
  current version per repository and protected ref. Pin provider, owner/repository
  IDs and canonical names; approved CLI and authenticated catalog, caller byte
  digests, final upstream revisions and paths, runtime/registry/tool digests,
  reviewer policy, evidence references, allowed event, complete expected job set,
  ruleset profile, controller identity and validity interval. Bind decisions to
  these exact bytes. Use monotonically increasing generations and durable
  revocation history outside checkouts; serialize promotions, withdrawal and merge
  decisions. Reject missing, restored, stale or conflicting generations; if
  freshness or rollback resistance cannot be established, deny. File backups and
  previous successful receipts are not a live source. Do not introduce a new
  signing root implicitly.
* No credentials on PR runners. Separate settings observer, evidence reader and
  writer. GitHub may omit bypass actors without ruleset write access. Require an
  independently administered, fixed-GET-only observer with full visibility,
  authentic fresh responses tied to this decision; missing fields are unknown, not
  empty. Its underlying privilege is a separate trust decision; never give the
  merge App administration rights or accept a supplied dump. The reads may reuse
  existing bounded, qualified GitHub transport patterns, not the release
  controller's approval state. Reject redirects, incomplete pagination, permission
  ambiguity, inconsistent snapshots and unsupported shapes.
* On a dedicated host isolate the App key from operators, consumers, scan
  processes and build directories. Scope installation to the enrolled consumer
  only; require the expected App and installation IDs. Request only
  repository-specific permissions proven necessary for a synchronous PR merge
  (Contents write is broader than merging; qualify workflow-file updates
  separately). Prohibit administration, release operations, checks/status writes
  and general-purpose shell access with that token. Keep the App key out of
  repositories and Actions. Operator launches reviewed immutable code with fixed
  destinations, not a supplied checkout. A general token or an operator able to
  extract the key invalidates exclusivity.

Contents write is **not** a merge-only capability: the [permission
table](https://docs.github.com/en/rest/authentication/permissions-required-for-github-apps#repository-permissions-for-contents)
also covers ref and release operations. Deny those at an isolated fixed-route
writer, not by assuming the token cannot do them. Require an independently
controlled egress boundary, no direct token access by the controller or operator,
short-lived installation credentials and a tested compromise shutdown. App key
compromise remains a privileged incident. There is no justification for
provisioning any of these privileges for discovery.

## First deliverable: non-authorizing prerequisite observation

An explicit operator-only inspection, separate from `armorer check` and
bootstrap/upgrade discovery, accepts an optional independently selected expected
profile, not a consumer config. The v1 profile binds provider, repository
role (runtime, catalog or consumer), IDs, full name, exact default ref, expected
integrity rules and required check contexts/source IDs, plus the consumer writer
App ID when designated. An absent profile or missing App ID can show gaps but
cannot yield a match. Reject wildcards, caller-defined endpoints, unknown roles
and unbounded inputs. No new credential provisioning. Static tests need no access
to GitHub.

Use fixed GitHub.com GETs for repository identity and settings, full ref and
branch, effective branch rules, applicable repository and inherited rulesets
including details, and classic protection. Bound transport, redirects, pagination,
field validation and elapsed time. Cross-check source and rule IDs against
enforcement and conditions; reject any unmodeled composition. Bracket and repeat
observations. Record profile digest, observation time, stable public IDs,
sanitized state per control and bounded reason codes only. HTTP 401 means denied;
403/404 or hidden fields mean unknown unless absence is independently established.
A conclusive missing control is disabled even if another control is unknown.
Return a non-success readiness result for incomplete or failed inspection;
technical errors are distinct from missing controls. A complete configuration
comparison may succeed only as a comparison. Enforcement remains not tested;
merge, promotion, publication and exception activation are always unauthorized.
Never turn a serialized report into a permit.

Synthetic cases: exact layered rules versus the App also exempted from integrity;
PR-only versus always or exempt; empty versus omitted actor lists; excluded or
inactive main; no review, stale approval, loose checks or wrong App; parent or
classic protection unknown; transfer/rename; changing results between passes;
pagination truncation; access failure, malformed response and timeout. Require
safe diagnostics, no writes, no shell hooks, no consumer execution and no normal
offline command invoking this observer. A read-only identity may never see bypass
lists. Finding that gap is useful; elevating this reader to make a test pass is
forbidden.

## Rules to demonstrate before enrollment

1. On `armorer-workflows` and `armorer`, protect `refs/heads/main` with active
   enforced PR review, independently verified security ownership of
   trust-sensitive changes, dismissal on change, independent last-push review,
   required CI, and no bypass, deletion or force push. Check effective review, not
   a CODEOWNERS file alone. Verify final revisions A (scanner) and B (builder pins
   A, identical scanner and registry) and the separate reviewed CLI/catalog
   successor. No guessed SHA or mutation of v2/v3. No self-promoting catalog or
   reviewer list.
2. On each consumer protect the exact `main` ref with **two additive rulesets**.
   The integrity ruleset has zero bypass actors including the App: require PR,
   independent fresh reviews, strict up-to-date required checks with expected
   sources, no deletion, recreation or force push. Separately restrict updates;
   the sole exception to **that restriction only** is the designated integration
   ID, PR-only. No other role, deploy key, admin, exempt or always-allowed actor.
   Never add the App to the integrity ruleset. Preserve existing stronger
   requirements. Disable auto-merge, queues and alternate writers. Qualify only
   ordinary PR merge commits. Never remove checks to make the App work.
3. Resolve exact rule sources, target conditions, exclusions, active status, full
   bypass lists and classic protections as well as effective branch rules. Account
   for inherited controls. Report `disabled`, `denied`, `unknown`, `unsupported`,
   `error` or `configured` per prerequisite. Configured is not enforced. Prove the
   combination with independent, separately authorized hosted trials in disposable
   repositories matching account type and plan. If the App cannot merge through
   both layers without bypassing CI, leave disabled.

## Enrollment and evidence dependencies

The initial observer uses public reads only. An owner-approved profile digest
comes from outside the repositories; without one,
report inventory only, never a comparison success. The privileged settings
observer is a hard prerequisite for enrollment, requiring separate authorization
and qualification. Every public report names this blocker even on a complete
comparison match. No current profile, installation, roster or external decision
service is presumed.

To avoid a circular upgrade, rehearse the integrity and writer restrictions with
admission frozen and the trusted registry empty. Before live use prove enforcement
on the actual repositories as well, under separately authorized controlled trials.
Require the same evidence and commit boundary as normal admission; if unavailable,
stop before locking out an existing repository. For first adoption or recovery,
the only current promotion may be a **transition**: bind the reviewed successor,
exact old base, destination, PR number, head and candidate tree, permitting only
that single reviewed change. Require the candidate tree to use the promoted
successor and pass all ordinary gates. Never accept old evidence, even to remove a
stale record. Approve replacement runtime and catalog first. After confirmed merge
freeze admission until the separate steady-state promotion is current. Invalidate
on any change or uncertainty. A frozen state permits no merges. If a safe
transition cannot be qualified, remain unenrolled or frozen, not bypassed.
A withdrawn source may be needed to pass the very PR removing it. This is a
potentially permanent deadlock, not a temporary outage. Before any future
C2 enrollment require explicit per-consumer acceptance of indefinite freeze
and an independently authorized incident procedure. Escalation cannot grant a
merge: restore trustworthy observation and requalify a replacement without the
withdrawn evidence, or remain frozen. No such risk acceptance is recorded.

Two additional contracts are required before deployment, not observer features.
First, authenticate hosted scan evidence from an isolated trusted job before
consumer execution, binding the exact tree and attempt. The existing scanner runs
inside a dynamic matrix alongside consumer commands and does not supply that
independent proof. Second, separately qualify a protected replay identity derived
from authenticated provider and current promotion evidence, never simulated GitHub
environment variables. Do not weaken hosted identity checks to support replay.
Revocation denies acceptance of both paths, not execution of historical
dispatches. Any independent build acceptance gate must check current promotion
itself. Blocking old dispatch execution would require separate controls and is not
claimed here. No build or release credit follows from the merge gate.

## One decision, no transferable green check

1. Authenticate the operator and exact intent (repository ID, target ref, PR
   number, expected head and base, promotion generation). Require one trusted
   controller and one serialized operation per repository; no additional
   installation writers. Fence crash recovery using a durable operation journal.
   No queued merge, background retry or asynchronous submission. Revalidate
   authorization on each request.
2. Read exact GitHub identities and current open, non-draft, mergeable PR. Bind
   head repository, head SHA, base ref/SHA and current synthetic merge commit, its
   ordered parents and Git tree. A fork PR may use the base repository policy only
   for the actual base-hosted test merge. Reject missing, changed or contradictory
   evidence. The public head of #116 is not the private export. Do not confuse
   Actions run head metadata with the checked-out merge tree.
3. Require the exact reviewed direct caller bytes at the tested revision,
   `pull_request` event for that PR and expected direct CI at B. Check immutable
   resolved references and trusted workflow bytes, not a job name or an unordered
   set alone. Validate builder B → CI A separately at promotion and for any
   builder use; the generated builder is dispatch-only, not PR evidence. Never
   accept build, push or dispatch as a substitute. Revoke both paths together.
   Validate the latest unique run and exact attempt, runner identity, all expected
   matrix jobs, check-run associations and scan success. Reject missing, skipped,
   neutral, cancelled, partial reruns, additional ambiguous attempts and
   incomplete enumeration. Require independent authenticated binding of actual
   workflow, run, attempt, job and scanned merge tree; an artifact, log line or
   caller assertion cannot supply it. Existing matrix success alone does not
   establish this. If provider evidence is insufficient, mark unsupported pending
   separately reviewed evidence design.
4. Independently replay the same promoted scanner in an isolated unprivileged
   environment on the authenticated merge tree. Materialize and verify all tracked
   bytes and modes, without building, running filters, following links, fetching
   artifacts or accepting unrepresented entries. Reject unsupported tree shapes.
   No App credentials, consumer code or network during classification. Check
   authenticated repository identity, immutable policy and registry, all active
   record dates, unique use, zero blockers and no scanner/authority errors.
   Discard scratch and private reports. Replay corroborates, never replaces, the
   hosted execution binding.
5. Immediately before a possible write, repeat complete relevant snapshots, verify
   the exact human intent, current generation, authorization, UTC expiry,
   effective rules, PR target, head/base, merge tree, reviews and latest attempt.
   Require an atomic provider guard or demonstrated equivalent that the authorized
   target, tree, decision and validity still hold at the branch update. **Unmet
   today.** The synchronous REST merge accepts expected head but not expected
   base, target ref, tree, attempt, policy generation or expiry. A PR can be
   retargeted. A local lock, two reads, a time buffer, a webhook or a post-merge
   comparison cannot close this gap. Never send a write under the current
   evidence. Any proposal to accept request-time instead of commit-time validity
   is a separate change to ADR 0017 requiring explicit owner approval.
6. Only after separate qualification and authorization could the writer submit one
   head-bound merge under that guard. Journal intent before submission. On
   timeout, ambiguous response, crash or mismatch quarantine the repository and
   reconcile by authenticated reads only. Confirm merged PR, intended ref, parents
   and tree; a mismatch is an incident, never permission to reset. Persist only
   bounded IDs, times, decision generation, identities of public policy/revisions,
   safe counts and reason codes. No reusable permit or secrets.

Neither a passing race rehearsal nor the release controller's prior qualification
proves an atomic guarantee. Require a documented provider contract covering target
ref, parents, tree, attempt, effective protections and live authorization
including withdrawal and expiry at update. Direct ref writes are not a substitute
for a PR-only merge. Without such a contract the writer is unsupported even if
every other prerequisite passes. Broad Contents write is a separate blocker.
No compensating boundary is approved. Reconsider it only with intrinsically
narrower permissions or a separately reviewed and authorized custody and
egress design, never on the strength of the controller's intended operation.

Prove enforcement for each actual enrollment independently of disposable trials.
Bind authenticated, repository-specific challenge outcomes to both active
rulesets, effective inherited and classic controls, full actor lists, review
policy, check sources, App installation, protected ref and policy generation.
Invalidate on changes or loss of visibility. Static matches, a different
repository's successful trial and the initial observer never supply this evidence.

## Proof obligations and rollout

| Qualification | Required evidence before taking credit |
| --- | --- |
| Read-only discovery | Stable identities and complete rules before and after, explicit missing/bypass-unknown/denied states. No calls in normal offline discovery; no mutations or merge-capable tokens. |
| Protected review | Unreviewed upstream changes, stale review, self-approval, changed registry, wrong owner and unauthorized promotion denied. Verify an independently reviewed exact synthetic record through A, B and catalog. |
| Writer isolation | In a separate hosted rehearsal demonstrate rejection of UI/admin, direct push, alternate app, force/delete, and App PR with missing review or failed CI; demonstrate a permitted PR only when every invariant holds. |
| Run and tree | Reject replaced caller, same-name check, skipped matrix entry, fork substitution, wrong tree, rerun, old direct/nested pin, unsupported checkout or credential next to synthetic metadata. |
| Freshness and recovery | Deny retarget, head/base change, rerun, protection drift, UTC expiry or revocation between verification and update. Prove no commit on invalidation. Exercise interrupted writes and duplicate requests without retrying. |

Start with the read-only prerequisite observer and synthetic tests only. Next
qualify independent evidence, protected storage and the provider commit boundary
without enrolling pilots. No installation, secret provisioning, hosted mutation,
promotion, live records, catalog publication or consumer adoption follows from
design approval. Revoke by stopping admission, fencing outstanding operations and
invalidating both call paths before retiring records. Treat uncertain in-flight
writes as incidents. Renewal is new adjudication and promotion. Rollback restores
exact managed bytes only; never restore a revoked generation. If any gate is
unproven, leave the pinned registry empty and unverified findings blocking. **This
is the way.**

## Primary contracts

- [Ruleset layering](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/about-rulesets#about-rule-layering)
- [PR-only actors](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/creating-rulesets-for-a-repository#granting-bypass-permissions-for-your-branch-or-tag-ruleset)
- [rules visibility](https://docs.github.com/en/rest/repos/rules#get-a-repository-ruleset)
- [check outcomes](https://docs.github.com/en/pull-requests/how-tos/merge-and-close-pull-requests/troubleshooting-required-status-checks)
- [PR and merge API](https://docs.github.com/en/rest/pulls/pulls#merge-a-pull-request)
- [attempt jobs](https://docs.github.com/en/rest/actions/workflow-jobs#list-jobs-for-a-workflow-run-attempt)
- [installation scope](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app)
