# Know which armor fits

Keep the runtime, contracts and workflow pins together. Reject a mismatch before
changing the repository. **This is the way.**

This is the compatibility boundary at `8d6a4f18`, not a promise of long-term support.
Contracts remain experimental before the v0.1 release. Cargo's package metadata
currently names Armorer `0.1.0`; that version string establishes no published
release, platform qualification or SLSA achievement.

## Current local contracts

| Input | Accepted boundary |
| --- | --- |
| `armorer.toml` | `schema_version = 1`; unknown fields rejected; workspace-root `Cargo.toml` |
| `armorer.lock` | Version 1, exact config-byte SHA-256, a runtime version on the running binary's major and minor line with a patch no newer than its own, full workflow SHA and exact tool versions/digests |
| Saved bootstrap plan | Version 2 and exact runtime; canonical typed digest and all current preimages must match. Upgrade packets keep their own version-1 contracts |
| Ownership state | Current schema, the same patch-line runtime rule as the lock, and approved plan bindings; incompatible or malformed state blocks mutation |
| Journal | Current schema, exact runtime and approved plan bindings; incompatible or malformed state blocks mutation |
| Release verification | Context/catalog/distribution/manifest v3/2/1/1 or Linux v4/3/2/2; Cargo graph v2; inventory, evidence and policy v1. Mixed editions fail; independent expectations required |

Editing a TOML comment changes the config digest. The lock must bind the reviewed
new bytes. A saved plan must be regenerated and reviewed after relevant input,
ownership or intent changes. Reformatting plan JSON does not alter its typed
digest, but changes to fields do. Duplicate JSON keys are rejected. Editing the
stored digest is not a migration or approval.

All 30 CLI schema names are in [the command reference](cli-reference.md).
Schemas establish structure. Semantic validation, upstream authentication and
hosted execution have separate gates.

## Targets and hosts

The planned **0.1.0 binaries are Linux x86_64 and ARM64 only**. The table covers
adopter targets and verifier hosts, not release artifacts. The macOS row does
not imply a macOS binary ships in 0.1.0.

| Target selection | Current config support | Native evidence-slot verifier host |
| --- | --- | --- |
| `x86_64-unknown-linux-gnu` | Library/CLI/service metadata selection | Linux x86_64 qualified `gh` identity |
| `aarch64-unknown-linux-gnu` | Library/CLI/service metadata selection | Linux ARM64 qualified `gh` identity |
| `aarch64-apple-darwin` | Library/CLI/service metadata selection | macOS ARM64 qualified `gh` identity |

These columns describe different checks. Discovery can inspect a supported target
on another host without cross-compiling. The verifier chooses its native binary
identity from its **host**, not the artifact target. Unsupported hosts are rejected
by that adapter. Initial local transaction validation is on Linux and macOS;
Windows, musl and other release targets have no accepted adapter in this baseline.
Armorer itself supports Linux and macOS hosts. Only non-Unix hosts are refused:
there the binary exits up front, after argument parsing, with the `unsupported-host`
JSON error on stdout and exit status 1, because reads on non-Unix hosts would lack
symlink protection. Other Unix systems are not refused by that check and are not
qualified; Unix reads use the protected path.
Installed target components and a passing native build remain separate evidence.
No minimum glibc/loader/system-library baseline or macOS deployment/OS version is
qualified by this metadata matrix. Before promising executable compatibility,
retain the exact final artifact and native execution evidence on the declared
minimum system; a hosted runner label cannot establish that baseline.

Selected package MSRV must not exceed `toolchain`. The CLI's own development
toolchain is Rust 1.95.0. Check/plan use the consuming config's exact installed
stable `x.y.z` toolchain and do not install a missing one.

Select the target. Prove the build on its own host. **This is the way.**

## Keep both version streams visible

Armorer and `armorer-workflows` are versioned independently. New repositories
use `bootstrap-v2` by default. `bootstrap-v3`, `bootstrap-v4` and `bootstrap-v5` are explicit
upgrades. Each [bootstrap catalog](bootstrap-catalog.md) binds one reviewed workflow commit and
target-qualified tool distributions. Its renderer supplies locks and fixed
unprivileged caller text; the separately approved [bootstrap](bootstrap-v2.md)
transaction provisions those files under its own approval contract.
A syntactically valid lock does not prove that every supplied pin belongs to the
catalog or that its upstream distribution was authenticated.

The release trust catalog is a different document. Independent policy controls
roots, verifier bytes and accepted identities. A downloaded release cannot choose
its own catalog, version or historical exception. The
[offline verifier](offline-verifier.md) accepts only its compiled native `gh`
2.102.0 pins in addition to independent policy binding.

## Review an upgrade deliberately

Main provides [bootstrap](bootstrap-v2.md) and [reviewed upgrade/import/rollback](upgrades.md)
commands. Their independently approved packets do not reinterpret a v1 toolchain
plan as permission for multi-file mutation. Native v3 and v4 are explicitly
selected; verification never retries a weaker context after failure.

Before adopting a future version, review its compatibility/catalog changes,
owned generated bases, exact previews and recovery path. Preserve the original
lock, state, plan and evidence. Do not bypass version rejection by manually
changing `schema_version` or `runtime_version`. Incompatible trust meanings need
explicit versioned reader migration; an optional field cannot silently disable
a required gate. Rehearsal policy cannot authorize publication.

Patch releases within one minor line share a runtime contract. A lock or ownership
state written for an earlier patch stays valid; one written for a newer patch, or
for another minor or major line, is rejected. Plans and journals remain bound to
the exact version that produced them. See the
[runtime version boundary](upgrades.md#runtime-version-boundary).

After release, the [support policy](support-policy-draft.md) maintains the
latest stable patch of the current released minor only, independently for each
repository. A prerelease does not retire a maintained line. Platform support
still requires qualification. [ADR 0020](adr/0020-linux-runtime-alternative.md)
selects a separately versioned Linux runtime; support for the reader is not
approval of a distribution.
Keep the experimental boundary explicit. **This is the way.**
