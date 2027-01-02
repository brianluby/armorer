# C2.2: Qdrant publisher inquiry

**Archived, unsent.** [Option C](adr/0019-scan-artifact-promotion.md#production-disposition)
closed this inquiry. No contact channel or respondent has been verified. Do not
send it. Reopening the investigation would not itself authorize outreach.

## Message

```text
Subject: Source and redistribution questions for three MiniLM tokenizer files

Hello Qdrant team,

We are assessing whether we can distribute three unchanged files for offline
verification. Could you confirm or correct the following details?

Provider: huggingface.co
Publisher: Qdrant
Repository: all-MiniLM-L6-v2-onnx
Revision: 5f1b8cd78bc4fb444dd171e59b18f3a3af89a079
Upstream model: sentence-transformers/all-MiniLM-L6-v2
Model name: all-MiniLM-L6-v2
Paths: special_tokens_map.json, tokenizer.json, tokenizer_config.json

1. Did Qdrant publish these regular files at this revision for the stated
   upstream model? Is the exact model name above correct when used with
   this provider, publisher, repository and revision?
2. Separately, if provider, publisher and repository are all omitted, does
   the case-sensitive name all-MiniLM-L6-v2 together with this full revision
   unambiguously identify that same source for these three paths?
3. For each path, who created it and holds the rights? Please identify its
   upstream sources, inherited vocabulary or tokenizer data, any changes,
   and the applicable grants and terms at each step.
4. May we obtain, retain and redistribute each file unchanged in public Git
   history and forks, archives, CI checkouts, caches and downstream copies?
   Please specify restrictions and the exact license, attribution, copyright,
   notice and change statements required, or why none are due.

Please cite authoritative references and indicate your authority to confirm
these points. If any point is outside your remit, who can address it?
Please do not send files or checksums. Thank you.
```

## Internal qualification checklist — do not send

Apply [ADR 0019](adr/0019-scan-artifact-promotion.md). All items remain open.

Review each path independently. These are outstanding questions, not approvals.
Keep responses and authenticated decision records outside this template.

| Path | Origin and transformation chain | Rights for every channel | Required notices or basis for none |
| --- | --- | --- | --- |
| `special_tokens_map.json` | Open | Open | Open |
| `tokenizer.json` | Open | Open | Open |
| `tokenizer_config.json` | Open | Open | Open |

- [ ] Establish an official Qdrant channel independently of the artifact host
  and consumer. Verify the respondent's identity, role and delegated scope
  through that channel. Independently verify referrals. Escalate unresolved
  origin questions to Qdrant and rights gaps to the relevant rights holder
  and rights reviewer. Silence or uncertain authority leaves the issue open.
- [ ] Require authenticated confirmation of the entire qualified identity and
  paths. Without it, omit the source. The upstream model is not a lookup key.
  Reject partial or conflicting identities. For omission of all three fields,
  require a separate explicit statement, check aliases, case variants, forks,
  transfers and prior decisions, and obtain independent owner approval across
  all consumers. Otherwise require the full triplet. No weights or other revisions.
- [ ] Record a separate rights determination for each path above, covering
  questions 3–4. Verify the chain against original terms, not a model card.
  Check Apache-2.0 conditions, possible inherited MIT terms and any other
  obligations; confirm notice texts or evidence none are due. Stop if any channel,
  unchanged bytes or durable public copies are incompatible with the terms.
- [ ] Keep verifiable references to original statements and decisions in the
  protected system outside the repository. Record method, UTC time, actors,
  authority, scope, reasons, dependencies, expiry, status and supersession.
  Separate source and rights reviewers must check originals. Never record
  payloads, credentials, raw findings or individual matched values.
- [ ] Keep the inventory empty. A reply neither proves historical use nor
  authorizes acquisition, disclosure, publication or deployment. Require owner
  permission, source and per-path rights clearance before any acquisition;
  then independent private reproduction, review bound to the aggregate
  commitment, disclosure screening and separate [promotion decisions](adr/0019-scan-artifact-promotion.md#promotion-and-withdrawal).
