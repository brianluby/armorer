# Can GitHub guard a reviewed scan at merge?

**Unsupported for the current public, personally owned GitHub.com repositories.**
Documentation review, 2026-12-25. No hosted trial or inspection of live settings.
The published contracts below do not bind the entire decision to the instant
`refs/heads/main` advances. Keep the writer disabled and the reviewed registry
empty. A configuration match grants no merge, exception, promotion, build or
release authority.

[ADR 0017](adr/0017-secret-scan-evidence.md) requires current authorization at
merge. [ADR 0018](adr/0018-reviewed-scan-deployment.md) requires one synchronous,
operator-requested PR merge commit, or no update. This is a finding about the
**documented guarantee**, not a claim about GitHub's internal locking.

## What must remain true at the update

| Required condition | What GitHub documents | Missing guarantee |
| --- | --- | --- |
| Exact provider, owner and repository IDs and names, authorized operator and App installation, one open, non-draft, mergeable PR into the intended default ref | [REST merge] selects owner/name and PR number; [GraphQL merge] selects a PR node. Both can require the expected head commit. | The PR is not an immutable destination. [Updating a PR] can change `base` without changing the head. Neither merge input compares the authorized target ref, full identity set or operator intent. |
| Exact head repository, ordered parents (base, head) and scanned tree | [PR details] can report a synthetic test merge. [Actions PR events] distinguish the merge ref from the head. | Neither PR merge input requires the observed base OID, test commit, parents or resulting tree. A strict up-to-date rule is not equality to a particular observed base. A returned merge SHA arrives too late. |
| Current effective protections, complete bypass lists, independent fresh reviews and sole permitted writer | [Layered rules] apply alongside classic protection. [Branch rules] report active rules across levels. | No expected rule version, actor list or review snapshot on the merge. Enforcing whatever rules apply then does not prove they still match the approved profile. |
| Exact reviewed caller and resolved runtime, `pull_request` event, latest unique run and attempt, complete successful jobs, isolated hosted scan and independent replay of that same tree | [Run attempts] and [attempt jobs] expose evidence for inspection. [Check runs] attach to a commit. | No merge predicate for these identities, job set, scan or replay. A rerun can change the evidence without changing the head. A check name and source App do not authenticate the executed bytes. |
| One live promotion generation, independent approvals, uncompromised custody, no withdrawal, trusted UTC strictly before every expiry | GitHub authenticates a caller; an [installation token] has its own permissions and expiry. | No documented merge condition consults the external decision store or enforces its generation, revocation or deadline at the ref update. Token lifetime is not decision lifetime. |

For example, let the final read see a valid promotion. Its exclusive expiry then
passes before GitHub advances the ref. The PR, parents, tree, rules and all green
checks can remain identical. Even perfect head and base comparisons would not
reject this case. A local lock can serialize cooperating writers, not stop time.
Two reads, a safety margin, a [webhook] or a post-merge check cannot prevent the
update. GitHub's [conditional request guidance] does not extend `If-Match` to
unsafe methods unless the endpoint documents support; neither REST merge does.

## Compare the write paths

* **Synchronous PR merge.** In REST `2026-03-10`, `PUT …/pulls/{number}/merge`
  accepts `merge_method: merge` and optional `sha` (head mismatch: 409).
  GraphQL `mergePullRequest` accepts `mergeMethod: MERGE` and optional
  `expectedHeadOid`. Omission loses even that check. Neither offers the missing
  conditions above. A client mutation ID is not a transaction guard.
* **[Asynchronous REST merge].** `PUT …/pulls/{number}/merge-async` binds
  `sha` or defaults to the request-time head. Even `merge_action: direct_merge`
  runs in the background; processing can retry. A new request returns 202 and
  a UUID, not proof of a merge. Initial validation excludes protection and
  ruleset checks. `bypass_rules` selects permitted bypass, not an expected
  policy. [Stack atomicity] covers merging or queueing a group together, not
  validating external authorization. Neither background work nor a stack is
  the requested single synchronous operation.
* **[Auto-merge] and [merge queue].** GraphQL [auto-merge and enqueue inputs]
  can specify an expected head, not the full decision. Auto-merge waits for
  requirements. [Queue eligibility] requires organization ownership (public,
  or private on GitHub Enterprise Cloud). A queue tests a temporary `merge_group`
  SHA against the latest base and possibly earlier entries. Even a group of one
  changes the event and execution time. An organization transfer would not
  supply the missing guard.
* **Branch merges and direct refs.** [REST branch merge] and [GraphQL branch
  merge] name a base branch and accept a head OID, not an expected old base.
  [REST ref update] and GraphQL `updateRef` offer fast-forward protection, not
  exact old-OID comparison. [GraphQL `updateRefs`] **does** atomically compare
  `beforeOid` and set `afterOid` for named refs in one repository. That can pin
  an exact prepared commit and thus its tree and parents. [Git push] also
  distinguishes an explicit lease from all-or-nothing ref updates where
  supported. [Creating a commit on a branch] accepts an expected branch tip.
  None is a PR merge with the required live predicates. Even a second ref in
  the same transaction cannot assert an Actions attempt or UTC validity. Do
  not grant direct push or relax review to use these paths.

## What protection can establish

[Repository rulesets] are available for public personal repositories. Classic
[push restrictions] for users, teams and Apps are organization-only. Keep those
features distinct. The candidate consumer configuration is two active branch
rulesets on exact `main`: integrity with **no** bypass (PR, stale dismissal,
independent last-push approval, strict source-bound checks, no creation, deletion
or force push), and restricted updates with **only** the selected integration on
[PR-only bypass]. Retain stronger protections. Keep upstream runtime and catalog
review and CI independent and bypass-free.

This describes a configuration to investigate, not a proven writer. [Ruleset
details] withhold `bypass_actors` without ruleset write access. Omission is
unknown, not an empty list. Do not elevate a public observer. The synchronous
merge schema has no explicit bypass selector; do not infer that the App can use
only the update exception while integrity remains enforced. [Contents write]
also covers ref and release operations. It is not a merge-only credential.

* [Required checks] can accept `skipped` and `neutral`; GitHub can use head
  checks when the test merge lacks status. [Required workflows] at organization
  or enterprise scope can constrain workflow selection, not external freshness.
  [Native scan rules] evaluate GitHub's alerts, not Armorer's promotion records.
* [Required deployments] can demand prior environment success. A [custom
  deployment protection rule] can consult an external system before a job
  proceeds. That is a deployment decision, not a callback inside the PR ref
  update. A successful deployment or App check can outlive its authorization.
* [Pre-receive hooks] on **GitHub Enterprise Server** see old/new OIDs and ref
  names before updates, with additional context for PR merges. This is an
  appliance capability, not a documented GitHub.com repository hook. Even on
  that different platform, a pre-update lookup alone would leave a gap between
  hook return and commit. Migration would require a separate trust decision and
  proof of coverage, serialization, time and failure semantics.

## Owner decision and evidence needed to reopen

On 2026-12-26 the owner selected [F-01(c)](adr/0019-scan-artifact-promotion.md#production-disposition):
C2 ends at synthetic qualification on this architecture. Rechecking at request
submission would leave a race; changing providers would require a separate trust
decision. Neither was authorized. No further production qualification is planned.
Only an explicit owner decision on materially new enforcement evidence or a
separately approved change in security goals can reopen C2. The following are
requirements under the unchanged goals, not authorization to begin work.

1. Obtain a versioned provider contract or equivalent proof that **one** PR
   update compares every condition above and writes nothing on any mismatch.
   Require explicit ordering against retargeting, reruns, rule changes,
   withdrawal and expiry, including delayed execution and interrupted requests.
   A passing race rehearsal cannot establish that contract. Accepting validity
   only at submission would change ADR 0017 and requires explicit owner approval.
2. Independently qualify protected decision storage, full settings visibility,
   authenticated hosted evidence, isolated replay and a fenced, fixed-route App
   writer. Prove both direct and nested pins are revoked together. Never give
   the writer administration rights. Contents write remains a separate blocker;
   no compensating isolation boundary has been approved.
3. Only under separate authorization, challenge the two layers in disposable
   repositories of the same ownership and plan, then each proposed enrollment.
   Require rejection of alternate writers, direct updates, missing review,
   failed checks and each invalidation above, plus one exact permitted merge.
   On ambiguous outcome freeze, reconcile by authenticated reads, never retry
   or reset. No trial, installation, setting change or enrollment follows from
   this study. **This is the way.**

[REST merge]: https://docs.github.com/en/rest/pulls/pulls?apiVersion=2026-03-10#merge-a-pull-request
[GraphQL merge]: https://docs.github.com/en/graphql/reference/pulls#input-object-mergepullrequestinput
[Updating a PR]: https://docs.github.com/en/rest/pulls/pulls?apiVersion=2026-03-10#update-a-pull-request
[PR details]: https://docs.github.com/en/rest/pulls/pulls?apiVersion=2026-03-10#get-a-pull-request
[Actions PR events]: https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#pull_request
[Layered rules]: https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/about-rulesets#about-rule-layering
[Branch rules]: https://docs.github.com/en/rest/repos/rules#get-rules-for-a-branch
[Run attempts]: https://docs.github.com/en/rest/actions/workflow-runs#get-a-workflow-run-attempt
[attempt jobs]: https://docs.github.com/en/rest/actions/workflow-jobs#list-jobs-for-a-workflow-run-attempt
[Check runs]: https://docs.github.com/en/rest/checks/runs#create-a-check-run
[installation token]: https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app
[webhook]: https://docs.github.com/en/webhooks/about-webhooks
[conditional request guidance]: https://docs.github.com/en/rest/using-the-rest-api/best-practices-for-using-the-rest-api#use-conditional-requests
[Asynchronous REST merge]: https://docs.github.com/en/rest/pulls/pulls?apiVersion=2026-03-10#merge-a-pull-request-asynchronously
[Stack atomicity]: https://docs.github.com/en/pull-requests/reference/stacked-pull-requests-apis-and-webhooks#merge-api
[Auto-merge]: https://docs.github.com/en/pull-requests/how-tos/merge-and-close-pull-requests/automatically-merging-a-pull-request
[merge queue]: https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/configuring-pull-request-merges/managing-a-merge-queue
[auto-merge and enqueue inputs]: https://docs.github.com/en/graphql/reference/pulls#input-object-enablepullrequestautomergeinput
[Queue eligibility]: https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/managing-a-branch-protection-rule
[REST branch merge]: https://docs.github.com/en/rest/branches/branches#merge-a-branch
[GraphQL branch merge]: https://docs.github.com/en/graphql/reference/branches#input-object-mergebranchinput
[REST ref update]: https://docs.github.com/en/rest/git/refs#update-a-reference
[GraphQL `updateRefs`]: https://docs.github.com/en/graphql/reference/git#mutation-updaterefs
[Git push]: https://git-scm.com/docs/git-push
[Creating a commit on a branch]: https://docs.github.com/en/graphql/reference/commits#input-object-createcommitonbranchinput
[Repository rulesets]: https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/about-rulesets
[push restrictions]: https://docs.github.com/en/rest/branches/branch-protection#update-branch-protection
[PR-only bypass]: https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/creating-rulesets-for-a-repository#granting-bypass-permissions-for-your-branch-or-tag-ruleset
[Ruleset details]: https://docs.github.com/en/rest/repos/rules#get-a-repository-ruleset
[Contents write]: https://docs.github.com/en/rest/authentication/permissions-required-for-github-apps#repository-permissions-for-contents
[Required checks]: https://docs.github.com/en/pull-requests/how-tos/merge-and-close-pull-requests/troubleshooting-required-status-checks
[Required workflows]: https://docs.github.com/en/enterprise-cloud@latest/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets#require-workflows-to-pass-before-merging
[Native scan rules]: https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets#require-secret-scanning-alerts-are-resolved
[Required deployments]: https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets#require-deployments-to-succeed-before-merging
[custom deployment protection rule]: https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments#custom-deployment-protection-rules
[Pre-receive hooks]: https://docs.github.com/en/enterprise-server@3.23/admin/enforcing-policies/enforcing-policy-with-pre-receive-hooks/creating-a-pre-receive-hook-script
