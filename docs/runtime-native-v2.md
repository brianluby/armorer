# Explicit runtime and native tool identity migration

The `native-catalog-v2`, `runtime-distribution-v1` and `verification-context-v3`
schemas form the three-host authority. Config/lock v1,
inventory/evidence v1 and Cargo graph v2 retain their previous
bytes and meaning. No failure selects another version automatically.

The separate [Linux edition](adr/0020-linux-runtime-alternative.md) uses
`open_native_v4`, catalog v3, distribution v2 and manifest v2. It requires
both GNU Linux CLI targets on `baseline` and runtime `0.1.0`. Build candidates
come from the original successful [two-host dispatch](../.github/workflows/runtime-linux.yml),
not the Linux subset of the development matrix. Check both ELF members in
x86-64 then ARM64 order before exposing the native file. The same USTAR rules
below apply, with a total limit of 256 MiB plus 20 KiB. No Mac execution is
available in this edition. Archive review accepts either approved Linux validator
pin; full verification requires the current host's exact approved validator.
[Issuer preflight](verify-release-cli.md#linux-issuer-preflight) is not release approval.

`TrustedReleaseContext::open_native_v3` reads
`armorer-verification-context-v3.json`; its outer version is 3, its `release`
field contains the frozen v1 expectation shape, its independent
`runtime_source` approves the runtime repository, immutable commit and ref,
and its `root_features` approve exact resolved features per selection.
It checks the independently approved context digest before JSON,
then exact config, lock, Cargo.lock, catalog and policy bytes. The complete
`AuthenticatedReleaseFiles::verify` consumer accepts that private context;
its inventory-first signature, whole SBOM, graph and evidence checks stay active.
The CLI exposes complete verification through `armorer verify-release` with
`--context-kind native-v3`; the removed `legacy-v1`/`native-v2` kinds are
argument errors per ADR 0012. See
[the CLI guide](verify-release-cli.md). Runtime approval and archive loading
remain library operations; the CLI does not provide runtime approval.

A v2 native pin retains the downloaded archive in `distribution`. The v1 lock's
tool digest continues to identify those archive bytes. Its tagged `material`
is either `exact` (raw action/schema/database/policy/helper bytes) or
`native-member` (explicit target, safe flat member name and executable bytes).
Native members require kind `tool`; raw native distributions require member
bytes to equal distribution bytes. Compressed archives may have different
identities. Evidence compares the selected executed member, its kind, version
and authentication record; it rejects foreign targets. Each baseline adapter
must have applicable pins, and every applicable baseline pin is required.
Database observations retain their explicit freshness requirement. V1 keeps
requiring every baseline pin and distribution-byte equality.

The common runtime is one uncompressed canonical USTAR archive with exactly
three members, ordered Linux x86, Linux ARM, macOS ARM:

```
armorer--x86_64-unknown-linux-gnu
armorer--aarch64-unknown-linux-gnu
armorer--aarch64-apple-darwin
```

The manifest is outside the archive, inside the approved catalog. This avoids
a self-hash cycle. It binds the actual archive, every member, runtime version,
independently approved source, exact compiler 1.95.0, runtime Cargo.lock,
same-source build workflow and retained authentication record. Workflow helper
code remains separately bound by the immutable workflow commit.

`ApprovedRuntimeFiles::open` borrows the private v3 context. It snapshots and
rehashes the whole approved archive before decoding. All three members must
match their approved bytes and native header architecture before the selected
host member becomes executable. Members are capped at 128 MiB; total archive
is capped at three such members plus 20 KiB. Streaming uses 64 KiB buffers and
checks a 20-minute stage deadline between regular-file reads. Other host
members remain inert and are never extracted. The loader invokes no command.
`native_executable()` rechecks current context validity and retained bytes;
fixed reviewed invocations belong to a separate adapter.

The accepted USTAR subset uses flat names, mode 0500, numeric uid/gid/mtime zero,
empty owner/link/prefix/device fields, regular type `0`, POSIX magic/version,
canonical octal sizes and checksum, zero member padding, two zero end blocks
and exact 10240-byte record padding. Any alternate header, duplicate/reordered
member, link, directory, PAX/GNU extension, nonzero tail or trailing data fails.
The format subset is tested against an independently created CPython USTAR
fixture; see [the pinned primary implementation](https://github.com/python/cpython/blob/v3.14.8/Lib/tarfile.py).
Native header checks establish architecture compatibility, not that an
unapproved executable is safe. Approved digests and source review remain essential.
Stable private storage and a trusted local account remain assumptions; mode
0500 cannot prevent its owner or a privileged account changing a file.

Development CI retains a release-mode candidate on each of the three native
hosts after existing Rust, genuine signature, complete SBOM, inventory and
schema gates. The fixed artifact contains `armorer` and `runtime-build.json`;
metadata identifies checkout source, compiler, Cargo.lock, target and
run/attempt. Upload uses the immutable reviewed upload-artifact pin, archive
mode, no overwrite and 14-day retention. It requests no OIDC/signing/admin
permissions. These unprivileged observations are producer claims. Independent
provider qualification must bind exact PR head/merge ancestry and source tree,
successful workflow/run/attempt, repository, artifact set/digests/sizes,
member bytes/architectures and compiler/lock observations before assembling
and separately approving a candidate runtime spec.

The explicitly ignored native test accepts a separately approved spec digest
and independent source commit/ref; it loads actual qualified three-host bytes
and invokes only native `--version` in an empty environment. Its selection
authorities remain synthetic test fixtures. This demonstrates candidate
loading, not a signed complete release or production catalog approval.

Production catalog/root acceptance, upstream tool authentication, protected
credential isolation, qualified platform report semantics, final-byte producer,
own signed complete inventory rehearsal, Apple finalization and both pilot
rehearsals remain required. Authentication-record syntax or a CI artifact
cannot satisfy those gates. This migration enables reviewed candidate work;
it does not authorize signing, publication or claim SLSA Build L2.

For complete default/implied-feature verification, separately approve the
[explicit context-v3 successor](resolved-root-features-v3.md). Native catalog
v2 and the common runtime archive retain their original meanings.
