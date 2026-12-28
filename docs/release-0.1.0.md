# Armorer 0.1.0 release notes (draft)

**First tag: Linux x86_64 and aarch64 only.** This is not a release announcement
or permission to publish. Apple signing, notarization and parity are deferred,
not removed. The wider [v0.1 epic](v01-acceptance.md) remains open, including
both Momus and Rusty Brain pilots. SLSA Build L2 is a target, not a claim.

## Start with a review

Use a separately trusted Armorer binary and the exact installed Rust toolchain.
For a new workspace, run these commands from its root. Set `review` to a private
review directory outside it. Replace the example repository and toolchain.

```sh
armorer init --repo-name owner/name --toolchain 1.95.0 > "$review/init.json"
```

Inspect both proposed files and all findings. Only after approval, set `proposal`
to the reviewed `proposal_sha256` and create the files:

```sh
armorer init --repo-name owner/name --toolchain 1.95.0 --write --expect-proposal-sha256 "$proposal"
```

Keep only intended Linux selections in `armorer.toml`. Review the entire policy
draft, including a nonempty `licenses.allow`. With existing intent, skip `init`
and use your reviewed policy path instead. Preview without running build scripts:

```sh
armorer bootstrap plan --policy armorer-policy.draft.toml > "$review/plan.json"
```

A valid plan can contain conflicts. Resolve them, regenerate and review all diffs
and pins. Set `plan` to the approved `plan_sha256`, not a hash of the JSON file.

```sh
armorer bootstrap apply --plan "$review/plan.json" --expect-plan-sha256 "$plan"
armorer check
armorer bootstrap check --policy .armorer/ci-policy.toml --release-ready
```

Exit 2 on a drift check means inspect the reported blockers. A clean check does
not prove hosted CI or publication. See [onboarding](onboarding.md) and
[bootstrap](bootstrap-v2.md) for prerequisites and ownership rules.

New bootstrap uses `bootstrap-v2`. To review the newer unsigned builder, run
`armorer upgrade plan --policy .armorer/ci-policy.toml --catalog bootstrap-v4`
and follow [reviewed upgrades](upgrades.md). [Catalog v4](bootstrap-catalog.md)
pins builder `70487e32d0fd46c48c6ca2a85a755b1c4b1d3cfb` with nested C1 CI.
It does not authorize signing or qualify hosted artifact transfer.

## Recover without overwriting evidence

For an interrupted bootstrap, preserve the journal and original reviewed plan.
Run `armorer bootstrap recover --expect-plan-sha256 "$plan"`, then inspect the
receipt and rerun `armorer check`. For upgrade or rollback use `armorer upgrade
recover --expect-plan-sha256 "$transaction"` with that transaction's own approved
digest. If intervening edits block recovery, stop and reconcile the files; never
delete the journal to force a retry. For a disputed release, preserve the served
bytes and receipts, suspend promotion and follow [release recovery](release-recovery.md).
Do not replace published bytes under the same version.

## Verify a complete Linux release independently

Keep the downloaded set in `release`, separate from an independently controlled
`trusted` directory containing `armorer.toml`, `armorer.lock`, `Cargo.lock`,
`catalog.json`, `verification-policy.json` and `armorer-verification-context-v4.json`.
Obtain `context_sha` (the approved context SHA-256), qualified executable paths
and the approved root from the independent reviewer, never from the offered set.
Check source, signer pins, run/attempt and both target selections against the review.

```sh
armorer verify-release --directory "$release" --trusted-inputs "$trusted" \
  --context-kind native-v4 --expect-context-sha256 "$context_sha" \
  --gh "$gh_path" --trusted-root "$root_json" --cyclonedx "$cyclonedx_path"
```

Require exit 0 and `status: authenticated-release-files`. Retain the JSON result.
The [verifier](verify-release-cli.md) authenticates inventory first, then the exact
asset set, bundles and SBOMs. Stop on failure; neither a subset nor historical byte
comparison substitutes for verification.

[Source qualification of actions/attest v4.2.0](offline-verifier.md) is not a
producer run. [Final payload assembly](candidate-final-payloads.md) describes a
layout, not a protected signing or publishing service. Require independent runtime,
root and tool approvals, fresh policy evidence, protected producer and reviewer
controls, a complete signed [own rehearsal](dogfooding.md) and provider recovery
trials before release. These notes establish none of those [gates](release-readiness.md).

## Compatibility

`armorer schema NAME` exports these 30 [structural contracts](../schemas/).
Use the literal names below; catalog revisions are not schema versions.

| Version | Names |
| --- | --- |
| v1 | `config`, `lock`, `init-proposal`, `ci-policy`, `upgrade-plan`, `upgrade-rollback` |
| v1 | `artifact-evidence`, `evidence-requirements`, `release-inventory`, `verification-policy`, `release-inputs-manifest` |
| v1 | `capability-config`, `capability-observation`, `catalog`, `runtime-distribution-v1` |
| v1 | `lifecycle-record`, `github-receipt`, `registry-receipt`, `publish-set`, `publication-policy`, `publication-plan`, `publication-approval` |
| v2 | `bootstrap-plan`, `cargo-graph-v2`, `native-catalog-v2`, `runtime-distribution-v2`, `release-inputs-manifest-v2` |
| v3 | `verification-context-v3`, `native-catalog-v3` |
| v4 | `verification-context-v4` |

The Rust library is public. [ADR 0016](adr/0016-library-is-a-supported-public-api.md)
defines the approved reduction; see the [current inventory](public-api-inventory.md).
The [support policy](support-policy-draft.md)
covers only the latest stable patch of each stream's current released minor.
The supported library retains local operations, public documents and offline
proofs. Provider writes are CLI-only. Match `Error` with a wildcard and use
`code()` for stable categories. The [native-v4 reader](adr/0020-linux-runtime-alternative.md)
still needs independent hosted qualification before tagging.
