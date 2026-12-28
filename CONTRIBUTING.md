# Contributing

Bring a focused change. Keep it isolated. Show the evidence that makes it ready
for review. **This is the way.**

Use isolated branches and pull requests. Preserve unrelated edits and pilot
repositories. The development toolchain is Rust 1.95.0 with rustfmt and Clippy.
The owner prefixes shell commands with `rtk`; contributors elsewhere can run the
underlying commands directly.

## Prove the change

Before committing or pushing, run:

```sh
cargo fmt --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked
cargo build --locked
```

If workstation configuration sets an unavailable compiler wrapper, set `RUSTC_WRAPPER` to an empty value. Ensure PATH resolves the pinned toolchain rather than a system installation. CI places the toolchain's bin directory first.

On the owner's workstation, an explicit pinned invocation is
`rtk proxy env RUSTC_WRAPPER= rustup run 1.95.0 cargo test --locked`.
Use the same prefix for build, format and lint checks.

Passing local checks earns review evidence. Hosted CI and human acceptance have
their own gates. **This is the way.**

## Review receipts and rehearsal evidence

Receipts, exit codes, checksums and rehearsal output are kept locally in the
git-ignored `code_reviews/` directory. They are not part of the repository, and
you must not commit them. The copies that were tracked under `reviews/` until this
change remain in history at `292e9b6`; read one with
`git show 292e9b6:reviews/<file>`.

A receipt earns credit only for the exact source commit it names. Cite the commit
in your pull request and keep the receipt itself with you. The architecture and
roadmap review stays tracked as [docs/architecture-review-2026-11-16.md](docs/architecture-review-2026-11-16.md);
[ADR 0014](docs/adr/0014-review-evidence-outside-the-repository.md) records the decision.
**This is the way.**

## Fuzz and property tests

Parsers that read untrusted bytes carry property tests (`proptest`, in
`tests/properties.rs` and in `#[cfg(test)]` modules beside the code). They run
inside `cargo test --locked` with default case counts; a failing case is
minimised and saved under `proptest-regressions/`, so commit that file with the
fix.

Fuzz targets live in `fuzz/`, a separate crate with its own lockfile. They reach
the parsers through the hidden `fuzzing` feature, which no default build enables.
To run one (nightly toolchain and `cargo install cargo-fuzz` required):

```sh
cargo +nightly fuzz run <name> -- -max_total_time=60
```

CI only compile-checks them with `cargo check --manifest-path
fuzz/Cargo.toml`. Add a target for each new hand-written parser of untrusted
bytes. **This is the way.**

## Keep the contracts exact

For a Rust API change, update the [public API inventory](docs/public-api-inventory.md)
and describe affected callers, feature exports and the proposed version signal
in the pull request. [ADR 0016](docs/adr/0016-library-is-a-supported-public-api.md)
defines the approved pre-tag reduction and compatibility rule. Check changes
against the inventory during review; new CI tooling requires separate approval.

Regenerate schemas after changing serialized contracts. Build the checkout's
binary in a fixed target directory and stage all 30 outputs before replacing
committed files. Missing binaries or failed generation preserve the old schemas;
an installed `armorer` on PATH is never used. Stage the whole set. Keep the old
schemas if generation fails. **This is the way.**

```sh
(
  set -eu
  cargo build --locked --target-dir target
  armorer_schema_staging="$(mktemp -d schemas/.armorer-schemas.XXXXXX)"
  trap 'rm -rf "$armorer_schema_staging"' 0
  for entry in \
    config:config-v1 lock:lock-v1 \
    release-inventory:release-inventory-v1 verification-policy:verification-policy-v1 \
    artifact-evidence:artifact-evidence-v1 evidence-requirements:evidence-requirements-v1 \
    capability-config:capability-config-v1 catalog:catalog-v1 \
    capability-observation:capability-observation-v1 lifecycle-record:lifecycle-record-v1 \
    github-receipt:github-receipt-v1 publish-set:publish-set-v1 registry-receipt:registry-receipt-v1 \
    ci-policy:ci-policy-v1 bootstrap-plan:bootstrap-plan-v2 init-proposal:init-proposal-v1 \
    upgrade-plan:upgrade-plan-v1 upgrade-rollback:upgrade-rollback-v1 \
    cargo-graph-v2:cargo-graph-v2 \
    native-catalog-v2:native-catalog-v2 runtime-distribution-v1:runtime-distribution-v1 \
    verification-context-v3:verification-context-v3 \
    native-catalog-v3:native-catalog-v3 runtime-distribution-v2:runtime-distribution-v2 \
    verification-context-v4:verification-context-v4 release-inputs-manifest-v2:release-inputs-manifest-v2 \
    publication-policy:publication-policy-v1 publication-plan:publication-plan-v1 \
    publication-approval:publication-approval-v1 \
    release-inputs-manifest:release-inputs-manifest-v1; do
    kind="${entry%%:*}"
    filename="${entry#*:}"
    target/debug/armorer schema "$kind" > "$armorer_schema_staging/$filename.json"
  done
  for staged_schema in "$armorer_schema_staging"/*.json; do
    mv "$staged_schema" "schemas/$(basename "$staged_schema")"
  done
)
```

This procedure covers all 30 current schemas. After regeneration, run
`cargo test --locked` to check committed-schema equality. Run
`scripts/validate-contract-examples.py` with the development dependencies from
`requirements-schema.txt` to independently validate examples; CI installs those
dependencies using their reviewed hashes.

When a change updates the bootstrap catalog pins, update `CATALOG_REVIEWED_ON` in
`src/catalog.rs` in the same reviewed change; see [the catalog guide](docs/bootstrap-catalog.md).

Contracts remain experimental before v0.1 release. Structural schemas do not
replace semantic validation or upstream pin authentication. Keep changes small;
describe the trigger, resulting behavior, tests and limitations. Keep check/plan
discovery free of repository builds and consuming-file changes. Required
capability failures stay explicit. Never request secret values or expose caller
shell/custom-provenance inputs in reusable builders.

A change to anything under `catalogs/templates/` alters the bytes rendered into every
consumer repository, so it requires regenerating the example packets and updating the
golden digests in `src/catalog.rs` deliberately.

Regenerate the committed packets with the built binary, then rerun the tests:

```sh
cargo build --locked
python3 scripts/regenerate-example-packets.py . target/debug/armorer
```

The script (standard library, Python 3.11+) rewrites the bootstrap plans, the literal
example callers and the upgrade and rollback packets, rebuilding each upgrade scenario
from its existing packet in a temporary copy outside the repository. It asserts that the
scenario shape is unchanged, that replay is a no-op, that rollback restores the original
bytes and that no build ran. A second run on the same UTC day changes nothing; the
packets' `policy_review_day` and the digests derived from it move with the review day.

## Write in the creed

Follow [the writing guide](docs/writing-guide.md). Use the Mandalorian voice in
prose and keep technical identifiers exact. Repeat “This is the way” at meaningful
checkpoints. Test copyable instructions in a temporary workspace. Link to shared
contracts, label proposed PR behavior, and preserve dated validation receipts.

Work is tracked in [Veans project 16](https://kanban.luby.us/projects/16/61) under
[epic #1](https://kanban.luby.us/tasks/1304). Distinguish project indexes from
database IDs and read back tracker writes. Merging PRs and publishing releases
require explicit human authorization. v0.1 targets SLSA Build L2; L3 stays future work.

Protect the work. Earn the claim. **This is the way.**
