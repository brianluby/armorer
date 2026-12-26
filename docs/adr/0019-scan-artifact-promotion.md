# ADR 0019: govern production evidence for external artifact checksums

Status: **owner-approved design**. Implementation approval is limited to
[synthetic v2 qualification](../scan-artifact-evidence.md) (C2.1) and preparing
an [unsent inquiry and review checklist](../scan-publisher-inquiry.md) (C2.2).
No contact, acquisition, authority, mapping, rights clearance, real evidence,
reviewer, publication or deployment is approved. Keep the production inventory
and [review registry](0017-secret-scan-evidence.md) pinned empty. The
[merge prerequisite](0018-reviewed-scan-deployment.md) is unmet.

## Production disposition

On 2026-12-26 the owner selected **F-01(c): close production C2 at synthetic
qualification for this architecture**. The [provider study](../scan-provider-feasibility.md)
found no supported way to check current authorization at the protected update.
An offline verifier sees identical bytes before and after a withdrawal. Neither
request-time validity nor migration to another provider was accepted.

Retain the synthetic v2 verifier and regression suite. Keep the inquiry unsent,
the experimental inventory and registry empty, and real external claims blocking.
No production acquisition, distribution, privileged infrastructure or enrollment.
The design below is retained for reference, not a backlog of approved work.
The owner must explicitly reopen C2 based on materially new enforcement evidence
or a separately approved security-model change. Reopening alone grants no rights.

* **F-02:** the six distinct roles below are not staffed. Independent administration
  of decisions, recovery, settings visibility and key custody is unproven; one
  account with control over all of them cannot supply that independence.
* **F-03:** the historical claim omits the publisher triplet and would require a
  global alias. No finite authenticated namespace or complete assignment history
  exists. Deny the alias, including for the original consumer.
* **F-04/F-05:** withdrawal can permanently freeze even a corrective PR. Neither
  that risk nor a broad writer credential is accepted. The [deployment contract](0018-reviewed-scan-deployment.md)
  remains unmet. These are blockers, not waived findings.

## What a proof means

For a single reported field, the trusted runtime independently computes the same
SHA-256 from exact public bytes at a qualified source. It proves neither the
historical evaluation's inputs nor the model's safety, license or provenance.
It does not clear other occurrences, approve exceptions or satisfy the separate
zero-raw-findings policy. Identical claims in **any** consumer of the runtime
receive identical treatment. A short-name binding would therefore affect every
such consumer, not just one historical file. If this scope is unacceptable,
leave it disabled; do not add a repository-specific switch.

Retain public bytes rather than a list of approved digests. A publisher-signed
manifest avoids retaining payloads but substitutes a publisher assertion,
requires signer lifecycle governance and still raises disclosure and withdrawal
questions. Neither a checked-in hash list nor two downloads from one provider
establish publisher authority. If any prerequisite fails, retain the blocker.

## Four decisions, none implied by another

Use the protected identities, independent review and anti-rollback requirements
of ADR 0018. The owner first designates accountable source and rights reviewers,
independent upstream reviewers and a separate deployment approver outside the
repositories. Record stable identities and verify original decisions, scope,
times, status and conflicts of interest at each use. Authors, submitters, last
pushers and interested consumer contributors cannot approve their own work.
The owner authorizes acquisition and, separately, public inclusion. The source
reviewer may assess both origin and alias; the rights reviewer may assess both
rights and disclosure. Require different people for those two roles, original
acquisition, reproduction, upstream change review and deployment approval.
The owner cannot supply the independent reviews. Neither promotion-store
administrators nor merge operators may grant decisions; separate them from
one another and from decision makers. Each downstream reviewer must verify the
original upstream records independently, not trust forwarded summaries.
No automation, local receipt, publisher badge or claim in a PR substitutes for
a human decision. If staffing cannot meet this separation, stop.

The decisions below name scopes, **not** a sequence. Before either acquisition
or reproduction require a separate owner mandate, source confirmation, and a
per-path determination of permission to obtain, retain **and redistribute**.
If those cannot be established without first fetching bytes, stop. After
private reproduction require final byte-bound source, rights and disclosure
review. Destroy private scratch on completion or failure; retain only approved
records and any separately authorized, access-controlled staging copy.

1. **Source.** Before any new acquisition, approve the purpose, access and
   retention terms, fixed origin, authenticated publisher channel and exact
   candidate scope. Obtain publisher confirmation through an independently
   established official channel, not contact details supplied by the consumer
   or solely by the artifact host. Authenticate the respondent's authority to
   speak for that publisher and retain a verifiable reference to the exact
   statement. Require confirmation of the provider, publisher, repository,
   qualified upstream model, exact inventory model literal, full revision and
   named regular files. Without this link omit the source entirely. Reconcile the
   immutable commit, tree, file modes and selected blobs with that statement.
   An independent reviewer repeats bounded acquisition and byte comparison
   from scratch under the [acquisition controls](../scan-artifact-evidence.md#acquisition-and-replay).
   Reject changes in ownership, unresolved delegation, inconsistent results or
   unverifiable history. No implicit trust in a new signing key or whole namespace.
2. **Omitted publisher.** Default deny. Require a separate authenticated
   publisher statement explicitly identifying the exact case-sensitive short
   model name and full revision as an unambiguous designation of the qualified
   source for these paths, plus independent owner approval of this mapping in
   Armorer's supported namespace. Require a pinned, independently reviewed finite
   namespace with complete current and historical bindings, reservations and
   tombstones. Reject incomplete history, conflicting paths, aliases, case
   variants, transfers and forks. This cannot establish worldwide exclusivity.
   Do not infer exclusivity from a Git revision, one lookup result, file equality
   or a publisher's general model list. Unresolved conflict denies the binding;
   never silently reassign it. Without it only the complete literal identity
   triplet can qualify, never a partial or contradictory one. Adding a path to
   an unqualified source expands the binding and requires fresh consent.
   Both claim forms use exactly the same inventory model literal and revision.
   The qualified form adds `provider`, `publisher` and `repository`; the other
   omits all three. The slash-qualified upstream model is evidence, not a
   second lookup key. Retain v1's model and origin collision checks.
3. **Redistribution and disclosure.** Before collecting a production bundle,
   require an accountable rights determination for **each path**: creator or
   rights holder, upstream origin and transformations, applicable grants and
   terms, retained notices, exact attribution and permitted channels. Cover
   public Git history and forks, archives, CI checkouts, caching and downstream
   redistribution. Resolve inherited vocabulary and tokenizer terms; do not
   infer coverage from a model card or Armorer's license. Where applicable ship
   the full [Apache-2.0 license and required notices](https://www.apache.org/licenses/LICENSE-2.0#redistribution),
   preserve relevant notices and meet modification requirements; include MIT
   copyright and permission text where applicable. Require evidence for any
   claim that no notice is due. Reject obligations incompatible with unchanged
   bytes or durable public copies. Separately approve disclosure of rehashable
   public bytes after content and secret screening. No upload to review services
   before rights and disclosure clearance. No public staging PR as a trial.
4. **Promotion.** Approve the exact assembled evidence and notices before
   public inclusion. Require distinct protected upstream change review and a
   later, separate current authorization of the final immutable revisions per
   consumer and ref. Source and rights approval alone cannot authorize CI.

Store decision records outside source in the protected decision system, not
in [local review receipts](0014-review-evidence-outside-the-repository.md).
Bind record type/version, stable actor and role, authority basis, reason, exact
scope, evidence references, dependencies, UTC issue time and exclusive deadline,
status, generation and supersession. Bind initial permission to the exact
requested source and paths; bind final decisions to reproduced bytes via the
aggregate commitment below. For v2 this **replaces** the earlier suggestion to
record individual SHA-256 values. Preserve authenticated method, time, source
membership, per-path lengths and comparison outcomes from each acquisition.
Both parties must independently reconstruct the same complete commitment.
No raw findings, individual matched hashes (including reversible encodings),
payloads or credentials in records, attachments, logs or comments. Require a
finite owner-set review interval before enrollment. A promotion ends at the earliest applicable
deadline. Review candidates monthly and recheck origin, rights and capabilities
at every promotion. Renew by fresh decision only. Do not borrow the catalog's
warning window or the exception registry's lifetime as a grant of authority.

## Candidate scope and gaps

The [Qdrant tree](https://huggingface.co/Qdrant/all-MiniLM-L6-v2-onnx/tree/5f1b8cd78bc4fb444dd171e59b18f3a3af89a079)
is a candidate, not a trust root. The proposed identity is provider
`huggingface.co`, publisher `Qdrant`, repository `all-MiniLM-L6-v2-onnx`,
revision `5f1b8cd78bc4fb444dd171e59b18f3a3af89a079`, short name
`all-MiniLM-L6-v2`. Limit the first proposed set to `special_tokens_map.json`,
`tokenizer.json` and `tokenizer_config.json`. No weights or future revisions.
The [FastEmbed mapping](https://github.com/qdrant/fastembed/blob/fca870fd04009b1b618f06a32b51dda06987c272/fastembed/text/pooled_normalized_embedding.py#L12-L25)
corroborates `sentence-transformers/all-MiniLM-L6-v2`, not the short-name and
revision pair. Neither exact publisher confirmation nor file-specific clearance
is established. No historical consumer edit is required or authorized.

At this revision the candidate payloads fit the existing limits:

| Member | Bytes | Remaining under 1 MiB |
| --- | ---: | ---: |
| `special_tokens_map.json` | 695 | 1,047,881 |
| `tokenizer.json` | 711,661 | 336,915 |
| `tokenizer_config.json` | 1,433 | 1,047,143 |

The 713,789 payload bytes leave 3,480,515 bytes under 4 MiB **before** the
index and notices. Recheck each member and the assembled total at every
revision. An oversize member disqualifies the bundle even if the total fits;
never raise a limit as part of a routine revision update.

## C2.1: do not publish scanner matches

V1 writes the individual SHA-256 in both the index and the blob filename.
Populating it would reproduce the matched strings. Do not repurpose v1 or
encode the same values another way. The synthetic v2 implementation must:

* Pin **one** domain-separated SHA-256 commitment in the reviewed runtime. Hash the
  fixed ASCII prefix `armorer-scan-artifacts-v2` followed by a zero byte, then
  all members in ascending ASCII relative-path byte order. For each member
  hash its name length, name bytes, content length and exact bytes. Lengths
  are unsigned 64-bit big-endian byte counts. Include the index, opaque
  numbered payloads and license/notice files. The pin is outside the bundle.
  Authenticate the complete bounded set before trusting index fields.
* Use a strict versioned index retaining v1's source identity, explicit
  qualification mode, scanner and rule bindings. Map each exact path to a
  neutral unique member and length instead of a digest. Bind the exact
  notices for each file. Require a closed, flat set of regular single-link
  files, no aliases, links, extra entries, unused members or ambiguous names.
  Keep v1 ceilings (128 sources, 256 artifact references, 1 MiB per member,
  4 MiB including index and notices); allow at most 256 distinct notice or
  license members in total. Require byte-preserving checkout and archive checks.
* Recompute individual SHA-256 values in memory only. Keep the full reviewed
  scanner distribution binding, local-proof precedence, exact literal JSON
  occurrence checks, redaction and error semantics of v1. No proof by member
  name, hash lookup, stale cache or consumer assertion. Reject invalid bundles
  even on clean scans. No network or policy refresh during classification.
* Screen all publication surfaces, including automatic file inventories,
  SBOMs, archives, checksums, CI annotations and logs. If they expose matches
  or cannot be qualified, block distribution; do not disable required evidence.
  Anyone can rehash public files. This format prevents literal repetition,
  not discovery. If derivability itself is unacceptable, do not publish.

## Promotion and withdrawal

```mermaid
flowchart TD
  S[Source and rights decisions] --> P[Private reproduction and bundle review]
  M[Alias confirmation if required] --> P
  P --> G{Can stale evidence be denied?}
  G -->|No or unknown| D[Remain empty]
  G -->|Proven| I[Private sign-off and owner public inclusion decision]
  I --> A[Reviewed scanner A]
  A --> B[Reviewed builder B pins A]
  B --> C[Reviewed CLI and catalog successor]
  C --> R[Verify final chain and actual enforcement]
  R --> T[One exact upgrade transition]
  T --> F[Freeze until steady-state approval]
  F --> L[Current admission]
  L -->|Withdrawal or doubt| Q[Freeze and revoke both paths]
```

**Before the first public copy**, including a branch, fork, PR, CI artifact or
external submission, keep production empty and use synthetic witnesses to
qualify the [ADR 0018](0018-reviewed-scan-deployment.md) mechanisms. Require a
documented provider guarantee of current authorization **at the protected
update**, protected decision storage, authenticated isolated hosted scan,
independent replay, writer isolation and separately authorized enforcement
trials. Qualify publication surfaces privately. Require an explicit owner
extension of ADR 0017 beyond synthetic tests and independent private review of
the exact candidate, notices and commitment. Obtain separate owner permission
to publish those bytes through those channels. Recheck before exposure; any
change requires renewed review. If proof requires publishing first, stop.
The [provider study](../scan-provider-feasibility.md) found no sufficient
guarantee. A successful observer, short validity window, second read or signed
snapshot cannot replace it. Stay empty today.

**After publication**, independently qualify the actual immutable chain and
repository-specific enforcement. Synthetic trials confer no admission credit.
Public code can run outside the protected system; admission governs acceptance,
not execution. Failure after first exposure, even before B or the catalog exists,
means no promotion. Freeze affected use, investigate and review retirement;
public copies remain.

When qualified, verify protected final scanner A and builder B pinning A;
compare the complete scanner, helper, distribution, empty review registry,
bundle and notices for equality across both. Review an [authenticated catalog
successor](../bootstrap-catalog.md) pinned to B; retain v2/v3 meanings and tool
pins. Bind the external generation to those exact inputs, caller bytes, CLI,
repository/ref, job identities, policy and all decision dependencies. Authorize
direct CI at B and nested CI at A through B together, never substitute one for
the other. Require the [reviewed upgrade](../upgrades.md) and ADR 0018's one-use
transition as the sole current promotion for the exact old base, target,
PR, head and candidate tree. All checks must pass on the successor alone.
Confirm the merge independently and freeze until separately approved steady
state. No new managed inputs, finding exceptions, release authority or automatic
adoption. Build acceptance needs its own current check.

On withdrawal, compromise, ambiguity, expiry or loss of visibility, freeze
all affected admissions first, fence outstanding operations and deny all
dependent generations and both paths. Check shared dependencies at the protected
update so one withdrawal invalidates every affected consumer/ref and pending
transition together, never by sequentially refreshing consumer records. If that
cannot be guaranteed, do not enroll. If scope is unknown freeze all C2 use.
Quarantine uncertain writes and reconcile by authenticated reads only. Retain
tombstones against rollback. Retire the source or mapping in a newly reviewed
successor, restore blocking and require a new transition. Upstream retirement
is not recovery: if unchanged claims block the replacement PR, stay frozen,
even indefinitely. Never reuse withdrawn evidence or edit historical inputs
to get through the transition. A local reversal
restores bytes only; it never revives authority. Removing a file cannot recall
public history. Escalate rights or disclosure incidents separately.

## Evidence required before change

* **Empty v2 golden vector** (`test_empty_v2_golden_vector`): after the
  domain prefix and NUL, frame only `inventory.json` (14 name bytes, 104
  content bytes), with no payload or notice. Use exactly the ASCII below
  with LF line endings and one final LF. The aggregate commitment is
  `38caed3ff10aed1037a908e44d77bfa74b92739a9df159b97f5b27aa060fede1`.

  ```json
  {
    "schema_version": 2,
    "scanner": "gitleaks/8.30.1",
    "rule": "generic-api-key",
    "sources": []
  }
  ```

* Independently reproduce the same commitment from exact members. Reject
  missing or modified notices, relabeling, unlisted files, changed framing,
  altered checkout bytes and any emitted individual digest. Test clean scans
  with corrupt evidence and same-source claims across unrelated consumers.
* Deny wrong authority, ambiguous short name, missing rights, self-review,
  withdrawn or expired dependencies, stale or restored generations, mismatched
  A/B and changed tools. Exercise both routes, adjacent credentials, interrupted
  exposure, promotion and recovery, including a permanently blocked replacement,
  shared withdrawal during concurrent updates and replay of a stale transition.
* Test upgrade from both preserved catalogs, caller and lock images, customization
  conflicts and exact ownership restoration. Use the original runtime version
  and approved journal digest for interrupted recovery; require separate review
  of a completed reversal. Neither restores a withdrawn authorization. Reject
  manual dispatch or dynamic matrix success as isolated PR evidence. Exercise
  the independent zero-raw gate even on a successful C2 classification.
* Require separate owner approval for implementation, acquisition, public
  inclusion and each deployment. Without the required evidence no stage may
  advance by waiver, and no current production pin changes.
