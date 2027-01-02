# Phase C2: offline evidence for external artifact checksums

**Terminal: synthetic only.** The [owner decision](adr/0019-scan-artifact-promotion.md#production-disposition)
closes the production workstream. The experimental runtime pins an empty
inventory. No publisher, alias, public bytes, exception, redistribution or
deployment is approved. [ADR 0017](adr/0017-secret-scan-evidence.md) and
[ADR 0018](adr/0018-reviewed-scan-deployment.md) remain in force.

[ADR 0019](adr/0019-scan-artifact-promotion.md) approves the governance design,
synthetic v2 verification and [preparation of an unsent publisher inquiry](scan-publisher-inquiry.md).
No authority to contact the publisher or acquire files follows. Never populate
v1 with real files: its inventory and filenames would reproduce individual matches.

## What is missing

The [Qdrant/all-MiniLM-L6-v2-onnx tree at revision
`5f1b8cd78bc4fb444dd171e59b18f3a3af89a079`](https://huggingface.co/Qdrant/all-MiniLM-L6-v2-onnx/tree/5f1b8cd78bc4fb444dd171e59b18f3a3af89a079)
lists `special_tokens_map.json`, `tokenizer.json` and `tokenizer_config.json`.
That identifies candidates, not authenticated file contents. Historical BEAM
JSON gives `embedding.model` (`all-MiniLM-L6-v2`), `embedding.revision` and an
`embedding.file_sha256` map, but no publisher. Repeating consumer pins in
another file gives no independent authority. [FastEmbed's source mapping](https://github.com/qdrant/fastembed/blob/fca870fd04009b1b618f06a32b51dda06987c272/fastembed/text/pooled_normalized_embedding.py#L12-L25)
corroborates the qualified model and repository, not an exclusive historical
short-name binding. Private byte comparison is not permission to include those
bytes. Even an exact match does not establish which files a historical run
used, model safety or build provenance.

## Approaches

**Prefer a small, reviewed public-byte bundle** for these three files if origin
and redistribution rights can be established. Keep exact bytes with the trusted
workflow revision, outside the consumer. The scanner can recompute SHA-256
offline; reviewers can reproduce the comparison without a live service. Limit
coverage to the supplied files, not weights, whole repositories or future
revisions. The costs are repository size, license obligations and a new reviewed
revision for each update.

An **independently authenticated publisher manifest** would avoid redistributing
bytes. It must bind the same source, revision, exact paths, sizes and raw-byte
SHA-256 values, with offline-verifiable authority, signer scope, rotation,
expiry and revocation rules. This verifies a publisher assertion, not a local
rehash. No such authority is established today. Do not substitute a copied
checksum list, a tree listing or a signature with a consumer-selected key.
If neither approach qualifies, retain the blocker.

## Acquisition and replay

Proposed flow: independent acquisition and review → immutable workflow bundle
→ offline comparison against one reported field.

* Before acquisition, establish permission to obtain, retain and redistribute
  each file, including upstream licenses, attribution and notices. Public access
  is not permission. Use a separately authorized, isolated process with fixed
  public origins, full revision and exact paths, no credentials or consumer
  input. Bound file count, individual and total bytes and time. Reject redirects
  outside approved origins, partial responses, links, pointers and archives.
  Never execute, deserialize as a model or normalize the payload.
* Authenticate publisher, repository and revision-to-blob membership under an
  explicitly approved source authority. Record that evidence, acquisition
  method, license basis, byte lengths and comparison outcomes. Compute each
  SHA-256 privately; never record individual matched values.
  Require independent reproduction from the same immutable source before
  inclusion. Agreement alone cannot authenticate a compromised source.
* Pin the exact versioned inventory and bundle in the trusted runtime. Validate
  integrity and completeness before use; rehash regular non-symlink bytes.
  Missing, extra, conflicting or changed bundle contents fail verification.
  No downloads during classification, replay, bootstrap or upgrade; no consumer
  evidence directory, cache, configuration switch or new managed file.

## Exact comparison

1. Require pinned Gitleaks 8.30.1 and exactly `generic-api-key`. A scanner
   change requires requalification. Only consider an unavailable local
   artifact. Never override a mismatch,
   ambiguous lookup, read failure, invalid report or incomplete scan. Parse
   bounded UTF-8 JSON from the exact reported regular non-symlink file. Reject
   duplicate keys, ambiguous structures and nonliteral claim fields.
2. Require one exact binding of provider, publisher, repository, model, full
   revision, canonical relative artifact path and SHA-256 algorithm. **Missing
   publisher blocks by default.** A short model name is not a repository ID.
   Supporting this historical shape would require separate approval of an
   independently authenticated, unique binding from the exact model and full
   revision to the qualified source. Never infer it from a sole bundle entry,
   filename, digest or consumer identity. Reject conflicting explicit identity.
3. Bind the report's file, rule, line and unique occurrence to the literal
   lowercase SHA-256 value at `embedding.file_sha256[exact path]` under that
   same `embedding` object. Require a single detection on the line and equality
   to the recomputed digest. No basename search, path aliases, digest lookup,
   repository-specific branches or exemptions for siblings. Count external
   evidence separately; keep reports transient and never log matches or lines.

## Synthetic qualification contract

The **workflow runtime**, not a caller lock or managed file, fixes the v2
inventory path, schema, scanner, rule and [aggregate SHA-256 framing](adr/0019-scan-artifact-promotion.md#c21-do-not-publish-scanner-matches).
The pin authenticates every name and byte, including the inventory and notices,
before parsing. Even on a clean scan only the exact pinned empty bundle is
accepted. There is no v1 fallback. Nonempty synthetic inventories bind each
model/revision to a unique provider, publisher and repository. Each exact path
names one numbered payload, its byte length and one or more notice members.
Notices can be shared; payload members cannot. Compute individual digests only
in memory. Require a literal ASCII inventory without JSON escapes and reject
payload digest literals in any member. This does not prevent rehashing or
replace disclosure review. Notice integrity does not prove legal sufficiency. No URL, credential,
download or consumer-provided evidence is involved.

The consumer document still has a root integer `schema_version` of 1. The `embedding`
object supplies `model`, `revision`, `file_sha256` and either the full
`provider`/`publisher`/`repository` triplet or none. Only an explicit
`allow_unqualified: true` on that trusted inventory source can permit omission.
A partial or conflicting triplet always fails. No such binding exists in the
pinned empty inventory. The flag is not a field consumers can set. This tests
how a future decision could be represented, not who may authorize one.

Count external matches **within** verified metadata, not as reviews. A failed
artifact proof cannot consume a review. Existing successful file proofs and
Rust item proofs keep their meanings. The independent policy-v1 gate still
requires no raw detections.

## Qualification and withdrawal

Use synthetic inputs only. Require identical offline results across consumers
for an exact qualified claim. Independently vary publisher, model, revision,
path, payload byte, report position and scanner rule at the same location.
Reject absent or ambiguous identity,
duplicate keys, traversal, a decoy field, a second same-line detection, forged
inventory and contradictory local proof. A neighboring credential must still
block. Exercise missing evidence, retired pins and sanitized error output.

No production source or alias is authorized. The controls below apply only if
the owner explicitly reopens C2. Keep the review registry empty; no
finding-specific exception follows from synthetic qualification.

Preserve `bootstrap-v2` and `bootstrap-v3`. Deployment would require separately
reviewed scanner A and builder B pinning A with identical scanner and evidence,
then an [authenticated catalog successor](bootstrap-catalog.md) and explicit
[upgrade](upgrades.md). Offline pins cannot observe withdrawal. Require a way
to deny both direct CI at B and nested CI at A through B before activation.
On compromise, stop acceptance of both paths first, then remove the evidence
through a reviewed successor and restore blocking. Reversing managed bytes
never reauthorizes a withdrawn pin.
