use armorer::{
    bootstrap, config,
    plan::Disposition,
    upgrade::{self, merge::Decision},
};
use armorer_internal as armorer;
mod support;
use std::{collections::BTreeMap, fs, path::Path, process::Command};
/// Load the fixture lock against the current configuration byte identity.
fn load_lock(root: &Path) -> armorer::Result<Option<(config::Lock, Vec<u8>)>> {
    let (_, bytes) = config::load_config(root)?;
    config::load_lock(root, &support::sha256_hex(bytes))
}
const POLICY: &str = "ci-policy.reviewed.toml";
/// Create an isolated repository fixture with explicit inputs for the surrounding transaction tests.
fn fixture(profile: &str) -> tempfile::TempDir {
    /// Copy profile fixture files into isolated test storage without executing them.
    fn copy(from: &Path, to: &Path) {
        fs::create_dir_all(to).unwrap();
        for e in fs::read_dir(from).unwrap() {
            let e = e.unwrap();
            let dest = to.join(e.file_name());
            if e.path().is_dir() {
                copy(&e.path(), &dest);
            } else {
                fs::copy(e.path(), dest).unwrap();
            }
        }
    }
    let root = tempfile::tempdir().unwrap();
    copy(
        &Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("examples/bootstrap-v2")
            .join(profile),
        root.path(),
    );
    fs::write(
        root.path().join("build.rs"),
        "fn main(){std::fs::write(\"BUILD_EXECUTED\",\"bad\").unwrap();panic!(\"no builds\");}",
    )
    .unwrap();
    root
}
/// Capture every regular fixture file as exact bytes for mutation and recovery comparisons.
fn snapshot(root: &Path) -> BTreeMap<String, Vec<u8>> {
    /// Recursively record relative fixture paths and bytes without running repository code.
    fn walk(root: &Path, dir: &Path, map: &mut BTreeMap<String, Vec<u8>>) {
        for e in fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                walk(root, &p, map);
            } else {
                map.insert(
                    p.strip_prefix(root).unwrap().to_str().unwrap().into(),
                    fs::read(p).unwrap(),
                );
            }
        }
    }
    let mut map = BTreeMap::new();
    walk(root, root, &mut map);
    map
}
/// Derive a fresh fixture plan from its explicit policy and independently selected catalog.
fn preview(root: &Path, imports: &[&str]) -> upgrade::Plan {
    upgrade::inspect(
        root,
        &root.join(POLICY),
        "bootstrap-v2",
        &imports.iter().map(|s| (*s).into()).collect::<Vec<_>>(),
        false,
    )
    .unwrap()
}
/// Provision the isolated fixture through the separately approved bootstrap contract.
fn bootstrap(root: &Path) {
    let p = bootstrap::inspect(root, &root.join(POLICY)).unwrap();
    bootstrap::apply(root, &p, &p.plan_sha256).unwrap();
}
/// Select the exact fixed target from a fixture upgrade plan.
fn change<'a>(plan: &'a upgrade::Plan, path: &str) -> &'a armorer::upgrade::Change {
    plan.changes.iter().find(|c| c.path == path).unwrap()
}
/// Verify that every profile shows full three images with no builds or consuming mutations.
#[test]
fn every_profile_shows_full_three_images_with_no_builds_or_consuming_mutations() {
    for profile in ["library", "cli", "service"] {
        let root = fixture(profile);
        let before = snapshot(root.path());
        let p = preview(root.path(), &[]);
        assert_eq!(snapshot(root.path()), before);
        assert_eq!(p.changes.len(), 5);
        assert!(p.changes.iter().all(|c| c.decision == Decision::Create
            && c.base_content.is_none()
            && c.before_content.is_none()));
        assert_eq!(
            p.target_catalog.workflow_commit,
            armorer::catalog::WORKFLOW_COMMIT_V2
        );
        assert_eq!(p.pin_changes.len(), 18);
        assert_eq!(p.direction, "upgrade");
        assert!(p.source_catalog.is_none());
        assert!(!root.path().join("BUILD_EXECUTED").exists());
        assert!(!root.path().join("target").exists());
        upgrade::validate_fresh(root.path(), &p).unwrap();
        assert_eq!(snapshot(root.path()), before);
    }
}
/// Verify that v2 bases are recorded separately and bespoke jobs and policy are preserved.
#[test]
fn v2_bases_are_recorded_separately_and_bespoke_jobs_and_policy_are_preserved() {
    let root = fixture("library");
    bootstrap(root.path());
    let initial = preview(root.path(), &[]);
    assert!(
        initial
            .changes
            .iter()
            .all(|c| c.decision == Decision::Unchanged && c.base_content == c.before_content)
    );
    let path = ".github/workflows/armorer-ci.yml";
    let current = fs::read_to_string(root.path().join(path)).unwrap()
        + "  bespoke:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo custom\n";
    fs::write(root.path().join(path), &current).unwrap();
    let policy = fs::read_to_string(root.path().join(".armorer/ci-policy.toml")).unwrap()
        + "# owner customization\n";
    fs::write(root.path().join(".armorer/ci-policy.toml"), &policy).unwrap();
    fs::write(
        root.path().join(".github/workflows/custom.yml"),
        "bespoke pipeline",
    )
    .unwrap();
    let before = snapshot(root.path());
    let p = preview(root.path(), &[]);
    assert_eq!(change(&p, path).decision, Decision::PreserveCustomization);
    assert_eq!(
        change(&p, path).proposed_content.as_deref(),
        Some(current.as_str())
    );
    assert_eq!(change(&p, path).proposed_diff.as_deref(), Some(""));
    assert_ne!(
        change(&p, path).base_content,
        change(&p, path).before_content
    );
    assert_eq!(
        change(&p, ".armorer/ci-policy.toml")
            .proposed_content
            .as_deref(),
        Some(policy.as_str())
    );
    assert_eq!(snapshot(root.path()), before);
}
/// Verify that owner edits conflict when new policy also changes and deletions never readopt.
#[test]
fn owner_edits_conflict_when_new_policy_also_changes_and_deletions_never_readopt() {
    let root = fixture("library");
    bootstrap(root.path());
    fs::write(
        root.path().join(".armorer/ci-policy.toml"),
        fs::read_to_string(root.path().join(POLICY)).unwrap() + "# current owner edit\n",
    )
    .unwrap();
    fs::write(
        root.path().join(POLICY),
        fs::read_to_string(root.path().join(POLICY))
            .unwrap()
            .replace("[\"MIT\"]", "[\"MIT\", \"Apache-2.0\"]"),
    )
    .unwrap();
    let before = snapshot(root.path());
    let p = preview(root.path(), &[]);
    assert_eq!(
        change(&p, ".armorer/ci-policy.toml").decision,
        Decision::Conflict
    );
    assert!(
        change(&p, ".armorer/ci-policy.toml")
            .proposed_content
            .is_none()
    );
    assert!(
        p.compatibility
            .iter()
            .any(|c| c.state == "blocked" && c.code == "three-way-conflict")
    );
    assert_eq!(snapshot(root.path()), before);
    fs::remove_file(root.path().join("rust-toolchain.toml")).unwrap();
    let p = preview(root.path(), &[]);
    assert_eq!(
        change(&p, "rust-toolchain.toml").decision,
        Decision::Conflict
    );
}
/// Verify that owned configuration binding updates preserve exact previous lock base.
#[test]
fn owned_configuration_binding_updates_preserve_exact_previous_lock_base() {
    let root = fixture("library");
    bootstrap(root.path());
    let original = fs::read_to_string(root.path().join("armorer.lock")).unwrap();
    fs::write(
        root.path().join("armorer.toml"),
        fs::read_to_string(root.path().join("armorer.toml"))
            .unwrap()
            .replace("example/bootstrap-library", "example/reviewed-renaming"),
    )
    .unwrap();
    let before = snapshot(root.path());
    let p = preview(root.path(), &[]);
    let c = change(&p, "armorer.lock");
    assert_eq!(c.decision, Decision::Update);
    assert_eq!(c.base_content.as_deref(), Some(original.as_str()));
    assert_eq!(c.before_content.as_deref(), Some(original.as_str()));
    assert_ne!(c.proposed_content.as_deref(), Some(original.as_str()));
    assert!(p.pin_changes.is_empty());
    assert_eq!(snapshot(root.path()), before);
}
/// Verify that a declared unqualified lock requires explicit scoped import.
#[test]
fn declared_unqualified_lock_requires_explicit_scoped_import() {
    let root = fixture("library");
    let rendered = armorer::catalog::reviewed()
        .unwrap()
        .render_lock(root.path())
        .unwrap();
    let mut lock: config::Lock = toml::from_str(&rendered).unwrap();
    let old = lock
        .tools
        .iter()
        .find(|(name, _)| name.starts_with("actionlint--x86_64"))
        .unwrap()
        .1
        .clone();
    lock.tools.clear();
    lock.tools.insert("actionlint".into(), old);
    lock.workflows.repository = "example/legacy-declaration".into();
    lock.workflows.commit = "a".repeat(40);
    fs::write(
        root.path().join("armorer.lock"),
        toml::to_string_pretty(&lock).unwrap(),
    )
    .unwrap();
    let before = snapshot(root.path());
    let blocked = preview(root.path(), &[]);
    assert_eq!(
        change(&blocked, "armorer.lock").decision,
        Decision::Conflict
    );
    let imported = preview(root.path(), &["armorer.lock"]);
    assert_eq!(change(&imported, "armorer.lock").decision, Decision::Import);
    assert_eq!(imported.source_format, upgrade::SourceFormat::Unmanaged);
    assert!(imported.source_catalog.is_none());
    assert!(
        imported
            .pin_changes
            .iter()
            .any(|p| p.name == "actionlint" && p.before.is_some() && p.after.is_none())
    );
    assert!(
        imported
            .pin_changes
            .iter()
            .filter(|p| p.after.is_some())
            .count()
            == 18
    );
    assert_eq!(imported.workflow_before.unwrap().commit, "a".repeat(40));
    assert_eq!(
        imported.workflow_after.commit,
        armorer::catalog::WORKFLOW_COMMIT_V2
    );
    assert_eq!(snapshot(root.path()), before);
}
/// Verify that imports never erase bespoke jobs or policies and reject moving declarations.
#[test]
fn imports_never_erase_bespoke_jobs_or_policies_and_reject_moving_declarations() {
    let root = fixture("library");
    let fresh = preview(root.path(), &[]);
    let c = change(&fresh, ".github/workflows/armorer-ci.yml");
    fs::create_dir_all(root.path().join(".github/workflows")).unwrap();
    let custom = c.candidate_content.clone()
        + "  bespoke:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo local\n";
    fs::write(root.path().join(&c.path), &custom).unwrap();
    let p = preview(root.path(), &[".github/workflows/armorer-ci.yml"]);
    assert_eq!(change(&p, &c.path).decision, Decision::Import);
    assert_eq!(
        change(&p, &c.path).proposed_content.as_deref(),
        Some(custom.as_str())
    );
    fs::write(
        root.path().join(&c.path),
        custom.replace(armorer::catalog::WORKFLOW_COMMIT_V2, "main"),
    )
    .unwrap();
    let p = preview(root.path(), &[".github/workflows/armorer-ci.yml"]);
    assert_eq!(change(&p, &c.path).decision, Decision::Conflict);
    let lock = armorer::catalog::reviewed_v2()
        .unwrap()
        .render_lock(root.path())
        .unwrap()
        .replace(armorer::catalog::WORKFLOW_COMMIT_V2, "main");
    fs::write(root.path().join("armorer.lock"), lock).unwrap();
    let p = preview(root.path(), &["armorer.lock"]);
    assert_eq!(change(&p, "armorer.lock").decision, Decision::Conflict);
    fs::create_dir_all(root.path().join(".armorer")).unwrap();
    fs::write(
        root.path().join(".armorer/ci-policy.toml"),
        "bespoke policy",
    )
    .unwrap();
    let before = snapshot(root.path());
    let p = preview(root.path(), &[".armorer/ci-policy.toml"]);
    assert_eq!(
        change(&p, ".armorer/ci-policy.toml").decision,
        Decision::Conflict
    );
    assert_eq!(snapshot(root.path()), before);
}
/// Verify that catalog base substitution never falls back to import even with matching claimed hashes.
#[test]
fn catalog_base_substitution_never_falls_back_to_import_even_with_matching_claimed_hashes() {
    for mutation in 0..4 {
        let root = fixture("library");
        bootstrap(root.path());
        let state = root.path().join(".armorer/bootstrap-state-v2.json");
        let mut value: serde_json::Value =
            serde_json::from_slice(&fs::read(&state).unwrap()).unwrap();
        match mutation {
            0 => value["workflow"]["commit"] = "a".repeat(40).into(),
            1 => value["catalog_sha256"] = "a".repeat(64).into(),
            2 | 3 => {
                let path = if mutation == 2 {
                    ".github/workflows/armorer-ci.yml"
                } else {
                    "armorer.lock"
                };
                let bad = value["managed"][path]["content"]
                    .as_str()
                    .unwrap()
                    .replace(armorer::catalog::WORKFLOW_COMMIT_V2, &"a".repeat(40));
                value["managed"][path]["sha256"] = support::sha256_hex(bad.as_bytes()).into();
                value["managed"][path]["content"] = bad.into();
            }
            _ => unreachable!(),
        }
        fs::write(state, serde_json::to_vec(&value).unwrap()).unwrap();
        let before = snapshot(root.path());
        assert!(
            upgrade::inspect(
                root.path(),
                &root.path().join(POLICY),
                "bootstrap-v1",
                &["armorer.lock".into()],
                true
            )
            .is_err()
        );
        assert_eq!(snapshot(root.path()), before);
    }
}
/// Verify that strict saved packet reconstructs merges and rejects forged import or source context.
#[test]
fn strict_saved_packet_reconstructs_merges_and_rejects_forged_import_or_source_context() {
    let root = fixture("library");
    let p = preview(root.path(), &[]);
    let file = tempfile::NamedTempFile::new().unwrap();
    fs::write(file.path(), serde_json::to_vec(&p).unwrap()).unwrap();
    upgrade::load_plan(file.path(), &p.plan_sha256).unwrap();
    assert!(upgrade::load_plan(file.path(), &"a".repeat(64)).is_err());
    for mutation in 0..8 {
        let mut forged = p.clone();
        match mutation {
            0 => forged.changes[0].path = "LICENSE".into(),
            1 => forged.changes[0].decision = Decision::Import,
            2 => forged.source_catalog = Some(forged.target_catalog.clone()),
            3 => forged.changes[0].base_content = Some("invented base".into()),
            4 => forged.changes[0].proposed_content = Some("unreviewed content".into()),
            5 => forged.pin_changes.clear(),
            6 => forged.workflow_after.commit = "a".repeat(40),
            7 => forged.compatibility.clear(),
            _ => unreachable!(),
        }
        forged.plan_sha256 = forged.digest().unwrap();
        fs::write(file.path(), serde_json::to_vec(&forged).unwrap()).unwrap();
        assert!(upgrade::load_plan(file.path(), &forged.plan_sha256).is_err());
    }
    let mut value = serde_json::to_value(&p).unwrap();
    value["workspace"]["packages"][0]["unknown"] = "DO-NOT-ECHO".into();
    fs::write(file.path(), serde_json::to_vec(&value).unwrap()).unwrap();
    let e = upgrade::load_plan(file.path(), &p.plan_sha256).unwrap_err();
    assert!(!e.to_string().contains("DO-NOT-ECHO"));
    // Decode-valid JSON with an extra preimage key and a recomputed digest: rejection
    // must come from the semantic preimage check, not syntax or the digest gate.
    let mut forged = p.clone();
    forged
        .state_preimages
        .insert(".armorer/unknown-owner.json".into(), None);
    forged.plan_sha256 = forged.digest().unwrap();
    fs::write(file.path(), serde_json::to_vec(&forged).unwrap()).unwrap();
    let error = upgrade::load_plan(file.path(), &forged.plan_sha256).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("upgrade ownership inventory differs from supported versions"),
        "{error}"
    );
}
/// Verify that stale configuration ownership manifest policy and inventory require new review.
#[test]
fn stale_configuration_ownership_manifest_policy_and_inventory_require_new_review() {
    for input in [
        "armorer.toml",
        "Cargo.toml",
        "Cargo.lock",
        "LICENSE",
        "src/bin/new.rs",
        "rust-toolchain.toml",
    ] {
        let root = fixture("library");
        let p = preview(root.path(), &[]);
        let path = root.path().join(input);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let text = fs::read_to_string(&path).unwrap_or_default();
        fs::write(
            &path,
            if input.ends_with(".rs") {
                "fn main() {}\n".into()
            } else {
                format!("{text}\n# changed\n")
            },
        )
        .unwrap();
        let before = snapshot(root.path());
        assert!(upgrade::validate_fresh(root.path(), &p).is_err(), "{input}");
        assert_eq!(snapshot(root.path()), before);
    }
    let root = fixture("library");
    let p = preview(root.path(), &[]);
    bootstrap(root.path());
    let before = snapshot(root.path());
    assert!(upgrade::validate_fresh(root.path(), &p).is_err());
    assert_eq!(snapshot(root.path()), before);
}
/// Verify that old unknown config or ownership versions are explicitly unsupported not downgraded.
#[test]
fn old_unknown_config_or_ownership_versions_are_explicitly_unsupported_not_downgraded() {
    for version in [0, 2] {
        let root = fixture("library");
        fs::write(
            root.path().join("armorer.toml"),
            fs::read_to_string(root.path().join("armorer.toml"))
                .unwrap()
                .replacen(
                    "schema_version = 1",
                    &format!("schema_version = {version}"),
                    1,
                ),
        )
        .unwrap();
        let before = snapshot(root.path());
        assert!(
            upgrade::inspect(
                root.path(),
                &root.path().join(POLICY),
                "bootstrap-v1",
                &[],
                true
            )
            .is_err()
        );
        assert_eq!(snapshot(root.path()), before);
    }
    let root = fixture("library");
    bootstrap(root.path());
    let state = root.path().join(".armorer/bootstrap-state-v2.json");
    let mut value: serde_json::Value = serde_json::from_slice(&fs::read(&state).unwrap()).unwrap();
    value["runtime_version"] = "0.0.9".into();
    fs::write(state, serde_json::to_vec(&value).unwrap()).unwrap();
    let before = snapshot(root.path());
    assert!(
        upgrade::inspect(
            root.path(),
            &root.path().join(POLICY),
            "bootstrap-v2",
            &[],
            true
        )
        .is_err()
    );
    assert_eq!(snapshot(root.path()), before);
}
/// Verify that cli requires catalog import scope and never feeds upgrade packets to old apply.
#[test]
fn cli_requires_catalog_import_scope_and_never_feeds_upgrade_packets_to_old_apply() {
    let root = fixture("library");
    let cli = || {
        let mut c = Command::new(env!("CARGO_BIN_EXE_armorer"));
        c.arg("--repository").arg(root.path());
        c
    };
    assert!(
        !cli()
            .args(["upgrade", "plan", "--policy"])
            .arg(root.path().join(POLICY))
            .output()
            .unwrap()
            .status
            .success()
    );
    let before = snapshot(root.path());
    let output = cli()
        .args(["upgrade", "plan", "--policy"])
        .arg(root.path().join(POLICY))
        .args(["--catalog", "bootstrap-v1"])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(snapshot(root.path()), before);
    let p: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let file = tempfile::NamedTempFile::new().unwrap();
    fs::write(file.path(), &output.stdout).unwrap();
    for prefix in [vec!["apply"], vec!["bootstrap", "apply"]] {
        let result = cli()
            .args(prefix)
            .arg("--plan")
            .arg(file.path())
            .args(["--expect-plan-sha256", p["plan_sha256"].as_str().unwrap()])
            .output()
            .unwrap();
        assert!(!result.status.success());
    }
    for imports in [
        vec!["LICENSE"],
        vec!["../escape"],
        vec!["armorer.lock", "armorer.lock"],
    ] {
        assert!(
            upgrade::inspect(
                root.path(),
                &root.path().join(POLICY),
                "bootstrap-v1",
                &imports.iter().map(|s| (*s).into()).collect::<Vec<_>>(),
                false
            )
            .is_err()
        );
    }
    assert_eq!(snapshot(root.path()), before);
}

/// Verify that all profiles apply repeat migrate ownership and restore exact reviewed previous bytes.
#[test]
fn all_profiles_apply_repeat_migrate_ownership_and_restore_exact_reviewed_previous_bytes() {
    for profile in ["library", "cli", "service"] {
        for owned in [false, true] {
            let root = fixture(profile);
            if owned {
                bootstrap(root.path());
            }
            let before = snapshot(root.path());
            let p = preview(root.path(), &[]);
            let receipt = upgrade::apply(root.path(), &p, &p.plan_sha256).unwrap();
            assert_eq!(receipt.outcome, "applied");
            assert!(receipt.configured);
            assert!(
                !receipt.ci_verified
                    && !receipt.release_rehearsed
                    && !receipt.published
                    && !receipt.provenance_verified
            );
            assert!(
                !root
                    .path()
                    .join(".armorer/bootstrap-state-v2.json")
                    .exists()
            );
            assert!(root.path().join(".armorer/upgrade-state-v1.json").exists());
            let after = snapshot(root.path());
            // Backdate every recorded file to a known past mtime: any rewrite during
            // the no-op replay sets the current time, which differs on every filesystem
            // regardless of timestamp granularity. A sleep could stay inside one bucket.
            let past = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(86400);
            let stamps: BTreeMap<_, _> = after
                .keys()
                .filter(|p| p.as_str() != ".armorer/apply.lock")
                .map(|p| {
                    let file = fs::OpenOptions::new()
                        .write(true)
                        .open(root.path().join(p))
                        .unwrap();
                    file.set_times(fs::FileTimes::new().set_modified(past))
                        .unwrap();
                    (p.clone(), past)
                })
                .collect();
            assert_eq!(
                upgrade::apply(root.path(), &p, &p.plan_sha256)
                    .unwrap()
                    .outcome,
                "unchanged"
            );
            assert_eq!(snapshot(root.path()), after);
            for (path, stamp) in stamps {
                assert_eq!(
                    fs::metadata(root.path().join(path))
                        .unwrap()
                        .modified()
                        .unwrap(),
                    stamp
                );
            }
            let fresh = preview(root.path(), &[]);
            assert_eq!(fresh.source_format, upgrade::SourceFormat::UpgradeV1);
            assert_eq!(fresh.direction, "refresh");
            assert!(
                fresh
                    .changes
                    .iter()
                    .all(|c| c.decision == Decision::Unchanged)
            );
            // Read-only inspection stays usable; bootstrap writers refuse the upgrade owner.
            let stale = bootstrap::inspect(root.path(), &root.path().join(POLICY)).unwrap();
            assert!(bootstrap::apply(root.path(), &stale, &stale.plan_sha256).is_err());
            assert!(upgrade::inspect_rollback(root.path(), &p, &p.plan_sha256, false).is_err());
            assert_eq!(snapshot(root.path()), after);
            let reverse = upgrade::inspect_rollback(root.path(), &p, &p.plan_sha256, true).unwrap();
            assert_eq!(snapshot(root.path()), after);
            assert!(
                reverse
                    .changes
                    .iter()
                    .any(|c| c.path == ".armorer/upgrade-state-v1.json")
            );
            let receipt =
                upgrade::apply_rollback(root.path(), &reverse, &reverse.plan_sha256).unwrap();
            assert_eq!(receipt.outcome, "rolled-back");
            assert!(!receipt.configured && !receipt.ci_verified && !receipt.published);
            let mut restored = snapshot(root.path());
            restored.remove(".armorer/apply.lock");
            let mut expected = before;
            expected.remove(".armorer/apply.lock");
            assert_eq!(restored, expected);
            let restored = snapshot(root.path());
            assert_eq!(
                upgrade::apply_rollback(root.path(), &reverse, &reverse.plan_sha256)
                    .unwrap()
                    .outcome,
                "unchanged"
            );
            assert_eq!(snapshot(root.path()), restored);
            assert!(!root.path().join("BUILD_EXECUTED").exists());
            assert!(!root.path().join("target").exists());
        }
    }
}
/// Verify that upgraded generated bases survive customizations and refreshes then configuration upgrade.
#[test]
fn upgraded_generated_bases_survive_customizations_and_refreshes_then_configuration_upgrade() {
    let root = fixture("cli");
    bootstrap(root.path());
    let ci = ".github/workflows/armorer-ci.yml";
    let customized = fs::read_to_string(root.path().join(ci)).unwrap()
        + "  bespoke:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo custom\n";
    fs::write(root.path().join(ci), &customized).unwrap();
    let policy = fs::read_to_string(root.path().join(".armorer/ci-policy.toml")).unwrap()
        + "# retained policy note\n";
    fs::write(root.path().join(".armorer/ci-policy.toml"), &policy).unwrap();
    let p = preview(root.path(), &[]);
    upgrade::apply(root.path(), &p, &p.plan_sha256).unwrap();
    let next = preview(root.path(), &[]);
    assert_eq!(change(&next, ci).decision, Decision::PreserveCustomization);
    assert_eq!(
        change(&next, ".armorer/ci-policy.toml").decision,
        Decision::PreserveCustomization
    );
    assert_eq!(
        change(&next, ci).base_content,
        change(&p, ci).candidate_content.clone().into()
    );
    upgrade::apply(root.path(), &next, &next.plan_sha256).unwrap();
    assert_eq!(
        fs::read_to_string(root.path().join(ci)).unwrap(),
        customized
    );
    assert_eq!(
        fs::read_to_string(root.path().join(".armorer/ci-policy.toml")).unwrap(),
        policy
    );
    let original = snapshot(root.path());
    let path = root.path().join("armorer.toml");
    fs::write(
        &path,
        format!(
            "{}\n# approved configuration upgrade\n",
            fs::read_to_string(&path).unwrap()
        ),
    )
    .unwrap();
    let before = snapshot(root.path());
    let p = preview(root.path(), &[]);
    assert_eq!(
        change(&p, "rust-toolchain.toml").decision,
        Decision::Unchanged
    );
    assert_eq!(change(&p, "armorer.lock").decision, Decision::Update);
    upgrade::apply(root.path(), &p, &p.plan_sha256).unwrap();
    let reverse = upgrade::inspect_rollback(root.path(), &p, &p.plan_sha256, true).unwrap();
    upgrade::apply_rollback(root.path(), &reverse, &reverse.plan_sha256).unwrap();
    assert_eq!(snapshot(root.path()), before);
    assert_ne!(
        fs::read(root.path().join("armorer.toml")).unwrap(),
        original["armorer.toml"]
    );
    // Reverse never edits caller configuration to conceal restored old lock binding.
    assert!(load_lock(root.path()).is_err());
}
/// Verify that declared import is explicit and reversible without upgrading its claim to authentication.
#[test]
fn declared_import_is_explicit_and_reversible_without_upgrading_its_claim_to_authentication() {
    let root = fixture("library");
    let old = format!(
        "schema_version=1\nruntime_version=\"0.1.0\"\nconfig_sha256=\"{}\"\n[workflows]\nrepository=\"example/old\"\ncommit=\"{}\"\n[tools.cargo-deny]\nversion=\"0.19.0\"\nsha256=\"{}\"\n",
        "a".repeat(64),
        "b".repeat(40),
        "c".repeat(64)
    );
    fs::write(root.path().join("armorer.lock"), &old).unwrap();
    let before = snapshot(root.path());
    let p = preview(root.path(), &["armorer.lock"]);
    assert_eq!(change(&p, "armorer.lock").decision, Decision::Import);
    upgrade::apply(root.path(), &p, &p.plan_sha256).unwrap();
    assert!(load_lock(root.path()).is_ok());
    let reverse = upgrade::inspect_rollback(root.path(), &p, &p.plan_sha256, true).unwrap();
    upgrade::apply_rollback(root.path(), &reverse, &reverse.plan_sha256).unwrap();
    let mut restored = snapshot(root.path());
    // The shared transaction lock file persists by design after the first transaction.
    restored.remove(".armorer/apply.lock");
    assert_eq!(restored, before);
    assert_eq!(
        fs::read_to_string(root.path().join("armorer.lock")).unwrap(),
        old
    );
    assert!(load_lock(root.path()).is_err());
}
/// Verify that edited completed files or state block reviewed rollback and replay without mutations.
#[test]
fn edited_completed_files_or_state_block_reviewed_rollback_and_replay_without_mutations() {
    for path in [
        ".armorer/ci-policy.toml",
        ".github/workflows/armorer-build.yml",
        ".github/workflows/armorer-ci.yml",
        "armorer.lock",
        "rust-toolchain.toml",
    ]
    .into_iter()
    .chain([".armorer/upgrade-state-v1.json"])
    {
        let root = fixture("library");
        let p = preview(root.path(), &[]);
        upgrade::apply(root.path(), &p, &p.plan_sha256).unwrap();
        let reverse = upgrade::inspect_rollback(root.path(), &p, &p.plan_sha256, true).unwrap();
        fs::write(root.path().join(path), "intervening edit").unwrap();
        let before = snapshot(root.path());
        assert!(
            upgrade::inspect_rollback(root.path(), &p, &p.plan_sha256, true).is_err(),
            "{path}"
        );
        assert!(
            upgrade::apply_rollback(root.path(), &reverse, &reverse.plan_sha256).is_err(),
            "{path}"
        );
        assert!(
            upgrade::apply(root.path(), &p, &p.plan_sha256).is_err(),
            "{path}"
        );
        assert_eq!(snapshot(root.path()), before);
    }
}
/// Verify that strict rollback packet requires independent approval and reconstructs every restore.
#[test]
fn strict_rollback_packet_requires_independent_approval_and_reconstructs_every_restore() {
    let root = fixture("service");
    bootstrap(root.path());
    let p = preview(root.path(), &[]);
    upgrade::apply(root.path(), &p, &p.plan_sha256).unwrap();
    let reverse = upgrade::inspect_rollback(root.path(), &p, &p.plan_sha256, true).unwrap();
    let file = tempfile::NamedTempFile::new().unwrap();
    fs::write(file.path(), serde_json::to_vec(&reverse).unwrap()).unwrap();
    upgrade::load_rollback_plan(file.path(), &reverse.plan_sha256).unwrap();
    assert!(upgrade::load_rollback_plan(file.path(), &"a".repeat(64)).is_err());
    assert!(upgrade::load_plan(file.path(), &reverse.plan_sha256).is_err());
    for mutation in 0..6 {
        let mut forged = reverse.clone();
        match mutation {
            0 => forged.allow_downgrade = false,
            1 => forged.changes[0].path = "LICENSE".into(),
            2 => forged.changes[0].proposed_content = Some("foreign bytes".into()),
            3 => forged.changes.reverse(),
            4 => forged.original_upgrade.target_catalog.tools_sha256 = "a".repeat(64),
            5 => forged.limitations.clear(),
            _ => unreachable!(),
        }
        forged.plan_sha256 = forged.digest().unwrap();
        fs::write(file.path(), serde_json::to_vec(&forged).unwrap()).unwrap();
        assert!(
            upgrade::load_rollback_plan(file.path(), &forged.plan_sha256).is_err(),
            "{mutation}"
        );
        let before = snapshot(root.path());
        assert!(upgrade::apply_rollback(root.path(), &forged, &forged.plan_sha256).is_err());
        assert_eq!(snapshot(root.path()), before);
    }
}

/// Verify that identical unowned targets stay unowned until individual explicit supported imports.
#[test]
fn identical_unowned_targets_stay_unowned_until_individual_explicit_supported_imports() {
    let root = fixture("library");
    let initial = preview(root.path(), &[]);
    for c in &initial.changes {
        let p = root.path().join(&c.path);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, &c.candidate_content).unwrap();
    }
    let p = preview(root.path(), &[]);
    assert!(p.changes.iter().all(|c| c.decision == Decision::Unchanged));
    upgrade::apply(root.path(), &p, &p.plan_sha256).unwrap();
    let next = preview(root.path(), &[]);
    assert!(next.changes.iter().all(|c| c.base_content.is_none()));
    let imported = preview(
        root.path(),
        &[
            ".github/workflows/armorer-ci.yml",
            ".armorer/ci-policy.toml",
        ],
    );
    upgrade::apply(root.path(), &imported, &imported.plan_sha256).unwrap();
    let next = preview(root.path(), &[]);
    assert!(
        change(&next, ".github/workflows/armorer-ci.yml")
            .base_content
            .is_some()
    );
    assert!(
        change(&next, ".armorer/ci-policy.toml")
            .base_content
            .is_some()
    );
    assert!(change(&next, "armorer.lock").base_content.is_none());
}
/// Verify that symlinked upgrade controls and targets cannot be read adopted or overwritten.
#[cfg(unix)]
#[test]
fn symlinked_upgrade_controls_and_targets_cannot_be_read_adopted_or_overwritten() {
    use std::os::unix::fs::symlink;
    for path in [
        ".armorer/upgrade-state-v1.json",
        ".armorer/upgrade-journal-v1.json",
        "armorer.lock",
        ".github/workflows/armorer-ci.yml",
    ] {
        let root = fixture("library");
        let p = preview(root.path(), &[]);
        let outside = tempfile::NamedTempFile::new().unwrap();
        fs::write(outside.path(), "outside").unwrap();
        let link = root.path().join(path);
        fs::create_dir_all(link.parent().unwrap()).unwrap();
        symlink(outside.path(), &link).unwrap();
        // Pin the symlink guard itself, not staleness or digest side effects.
        let error = upgrade::inspect(
            root.path(),
            &root.path().join(POLICY),
            "bootstrap-v1",
            &[],
            true,
        )
        .unwrap_err();
        assert!(
            matches!(&error, armorer::Error::Path(message)
                if message.contains("symlink")),
            "{path}: {error}"
        );
        assert!(
            upgrade::apply(root.path(), &p, &p.plan_sha256).is_err(),
            "{path}"
        );
        assert!(
            upgrade::recover(root.path(), &p.plan_sha256).is_err(),
            "{path}"
        );
        assert_eq!(fs::read(outside.path()).unwrap(), b"outside");
        assert!(fs::symlink_metadata(link).unwrap().file_type().is_symlink());
    }
}

/// Verify that committed schemas and all profile review packets match strict runtime contracts.
#[test]
fn committed_schemas_and_all_profile_review_packets_match_strict_runtime_contracts() {
    let source = Path::new(env!("CARGO_MANIFEST_DIR"));
    for kind in ["upgrade-plan", "upgrade-rollback"] {
        let output = Command::new(env!("CARGO_BIN_EXE_armorer"))
            .args(["schema", kind])
            .output()
            .unwrap();
        assert!(output.status.success());
        assert_eq!(
            output.stdout,
            fs::read(source.join(format!("schemas/{kind}-v1.json"))).unwrap()
        );
    }
    for profile in ["library", "cli", "service"] {
        let path = source.join("examples/upgrades").join(profile);
        let p: serde_json::Value =
            serde_json::from_slice(&fs::read(path.join("upgrade-plan.json")).unwrap()).unwrap();
        upgrade::load_plan(
            &path.join("upgrade-plan.json"),
            p["plan_sha256"].as_str().unwrap(),
        )
        .unwrap();
        let r: serde_json::Value =
            serde_json::from_slice(&fs::read(path.join("rollback-plan.json")).unwrap()).unwrap();
        upgrade::load_rollback_plan(
            &path.join("rollback-plan.json"),
            r["plan_sha256"].as_str().unwrap(),
        )
        .unwrap();
    }
}
/// Verify that independent patch reconstructs upgrade and reverse images including deleted ownership.
#[test]
fn independent_patch_reconstructs_upgrade_and_reverse_images_including_deleted_ownership() {
    use std::io::Write;
    use std::process::Stdio;
    if !support::gnu_patch_available() {
        eprintln!("skipping independent patch reconstruction: GNU patch not on PATH");
        return;
    }
    let root = fixture("library");
    let p = preview(root.path(), &[]);
    upgrade::apply(root.path(), &p, &p.plan_sha256).unwrap();
    let reverse = upgrade::inspect_rollback(root.path(), &p, &p.plan_sha256, true).unwrap();
    let cases = p
        .changes
        .iter()
        .map(|c| {
            (
                &c.path,
                &c.before_content,
                &c.proposed_content,
                c.proposed_diff.as_deref().unwrap(),
            )
        })
        .chain(reverse.changes.iter().map(|c| {
            (
                &c.path,
                &c.before_content,
                &c.proposed_content,
                c.unified_diff.as_str(),
            )
        }));
    for (path, before, after, diff) in cases {
        let output = tempfile::tempdir().unwrap();
        let file = output.path().join(path);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        if let Some(before) = before {
            fs::write(&file, before).unwrap();
        }
        if !diff.is_empty() {
            let mut patch = Command::new("patch")
                .current_dir(output.path())
                .args(["-p1", "--batch", "-E"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            patch
                .stdin
                .take()
                .unwrap()
                .write_all(diff.as_bytes())
                .unwrap();
            let result = patch.wait_with_output().unwrap();
            assert!(
                result.status.success(),
                "{path}: {}",
                String::from_utf8_lossy(&result.stdout)
            );
        }
        match after {
            Some(after) => assert_eq!(fs::read(file).unwrap(), after.as_bytes(), "{path}"),
            None => assert!(!file.exists(), "{path}"),
        }
    }
}

/// Verify that a forged generated toolchain base with matching self hash never becomes an import.
#[test]
fn forged_generated_toolchain_base_with_matching_self_hash_never_becomes_an_import() {
    let root = fixture("library");
    bootstrap(root.path());
    let path = root.path().join(".armorer/bootstrap-state-v2.json");
    let mut value: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let forged = "[toolchain]\nchannel=\"1.95.0\"\nprofile=\"default\"\n";
    value["managed"]["rust-toolchain.toml"]["content"] = forged.into();
    value["managed"]["rust-toolchain.toml"]["sha256"] = support::sha256_hex(forged).into();
    fs::write(path, serde_json::to_vec(&value).unwrap()).unwrap();
    fs::write(root.path().join("rust-toolchain.toml"), forged).unwrap();
    let before = snapshot(root.path());
    assert!(
        upgrade::inspect(
            root.path(),
            &root.path().join(POLICY),
            "bootstrap-v2",
            &["armorer.lock".into()],
            true
        )
        .is_err()
    );
    assert_eq!(snapshot(root.path()), before);
}

/// Install a genuine frozen bootstrap-v1 ownership state plus its exact generated targets,
/// so cross-revision tests start from a real existing v1 consumer rather than a fabricated pin.
fn install_v1_bootstrap(root: &Path) {
    let v1 = armorer::catalog::reviewed().unwrap();
    let (intent, _) = config::load_config(root).unwrap();
    let policy = fs::read_to_string(root.join(POLICY)).unwrap();
    let toolchain = format!(
        "[toolchain]\nchannel = \"{}\"\nprofile = \"minimal\"\ncomponents = [\"clippy\", \"rustfmt\"]\n",
        intent.toolchain
    );
    let mut targets = v1.caller_workflows();
    targets.insert("armorer.lock".into(), v1.render_lock(root).unwrap());
    targets.insert("rust-toolchain.toml".into(), toolchain);
    targets.insert(".armorer/ci-policy.toml".into(), policy);
    let mut managed = BTreeMap::new();
    for (path, content) in &targets {
        let full = root.join(path);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        fs::write(&full, content).unwrap();
        managed.insert(
            path.clone(),
            serde_json::json!({
                "content": content,
                "sha256": support::sha256_hex(content.as_bytes()),
            }),
        );
    }
    let state = serde_json::json!({
        "schema_version": 2,
        "runtime_version": env!("CARGO_PKG_VERSION"),
        "catalog_sha256": armorer::catalog::TOOLS_SHA256,
        "workflow": {
            "repository": armorer::catalog::WORKFLOW_REPOSITORY,
            "commit": armorer::catalog::WORKFLOW_COMMIT,
        },
        "last_plan_sha256": "0".repeat(64),
        "managed": managed,
    });
    let state_path = root.join(".armorer/bootstrap-state-v2.json");
    fs::create_dir_all(state_path.parent().unwrap()).unwrap();
    fs::write(state_path, serde_json::to_vec(&state).unwrap()).unwrap();
}

/// Verify that an existing frozen v1 bootstrap state still validates and is honored by both consumers.
#[test]
fn existing_v1_bootstrap_state_still_validates_and_is_honored_by_both_consumers() {
    let root = fixture("library");
    install_v1_bootstrap(root.path());
    let policy = root.path().join(POLICY);
    // Bootstrap re-inspection honors the stored v1 authority instead of defaulting to v2.
    let plan = bootstrap::inspect(root.path(), &policy).unwrap();
    assert_eq!(plan.catalog_id, "bootstrap-v1");
    assert!(
        plan.changes
            .iter()
            .all(|c| c.disposition == Disposition::Unchanged)
    );
    // Upgrade recognizes the same state as a bootstrap-v1 source and refreshes it.
    let p = upgrade::inspect(root.path(), &policy, "bootstrap-v1", &[], false).unwrap();
    assert_eq!(p.source_format, upgrade::SourceFormat::BootstrapV2);
    assert_eq!(p.source_catalog.as_ref().unwrap().id, "bootstrap-v1");
    assert_eq!(p.direction, "refresh");
    assert!(p.changes.iter().all(|c| c.decision == Decision::Unchanged));
}

/// Verify that the v1->v2 cross-revision upgrade succeeds while unknown and unflagged downgrade ids fail.
#[test]
fn cross_revision_upgrade_v1_to_v2_succeeds_and_unknown_or_downgrade_ids_are_rejected() {
    let root = fixture("library");
    install_v1_bootstrap(root.path());
    let policy = root.path().join(POLICY);
    // Unknown ids never fall back, even with an explicit downgrade flag.
    for id in ["bootstrap-v0", "bootstrap-unknown", "main", ""] {
        assert!(upgrade::inspect(root.path(), &policy, id, &[], false).is_err());
        assert!(upgrade::inspect(root.path(), &policy, id, &[], true).is_err());
    }
    // v1 -> v2 is a reviewed upgrade that moves only the workflow pin.
    let p = upgrade::inspect(root.path(), &policy, "bootstrap-v2", &[], false).unwrap();
    assert_eq!(p.source_catalog.as_ref().unwrap().id, "bootstrap-v1");
    assert_eq!(p.target_catalog.id, "bootstrap-v2");
    assert_eq!(
        p.target_catalog.workflow_commit,
        armorer::catalog::WORKFLOW_COMMIT_V2
    );
    assert_eq!(p.direction, "upgrade");
    assert_eq!(change(&p, "armorer.lock").decision, Decision::Update);
    upgrade::apply(root.path(), &p, &p.plan_sha256).unwrap();
    assert!(
        !root
            .path()
            .join(".armorer/bootstrap-state-v2.json")
            .exists()
    );
    let state: serde_json::Value = serde_json::from_slice(
        &fs::read(root.path().join(".armorer/upgrade-state-v1.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(state["authority"]["id"], "bootstrap-v2");
    assert_eq!(
        state["authority"]["workflow_commit"],
        armorer::catalog::WORKFLOW_COMMIT_V2
    );
    assert!(
        fs::read_to_string(root.path().join("armorer.lock"))
            .unwrap()
            .contains(armorer::catalog::WORKFLOW_COMMIT_V2)
    );
    // The upgraded v2 state refreshes; an unflagged v2 -> v1 downgrade is rejected.
    let refresh = upgrade::inspect(root.path(), &policy, "bootstrap-v2", &[], false).unwrap();
    assert_eq!(refresh.direction, "refresh");
    assert!(upgrade::inspect(root.path(), &policy, "bootstrap-v1", &[], false).is_err());
    let down = upgrade::inspect(root.path(), &policy, "bootstrap-v1", &[], true).unwrap();
    assert_eq!(down.direction, "downgrade");
}

/// A bootstrap-v2 consumer upgrades to the reviewed v3 successor by moving the workflow pin.
#[test]
fn upgrade_v2_bootstrap_to_v3_moves_only_the_workflow_pin() {
    let root = fixture("library");
    let policy = root.path().join(POLICY);
    bootstrap(root.path());
    let before = snapshot(root.path());
    let plan = upgrade::inspect(root.path(), &policy, "bootstrap-v3", &[], false).unwrap();
    assert_eq!(snapshot(root.path()), before);
    assert_eq!(plan.source_catalog.as_ref().unwrap().id, "bootstrap-v2");
    assert_eq!(plan.target_catalog.id, "bootstrap-v3");
    assert_eq!(plan.target_catalog.revision, 3);
    assert_eq!(
        plan.target_catalog.workflow_commit,
        armorer::catalog::WORKFLOW_COMMIT_V3
    );
    assert_eq!(plan.direction, "upgrade");
    assert_eq!(change(&plan, "armorer.lock").decision, Decision::Update);
    for path in [
        ".github/workflows/armorer-ci.yml",
        ".github/workflows/armorer-build.yml",
    ] {
        assert_eq!(change(&plan, path).decision, Decision::Update);
    }
    upgrade::apply(root.path(), &plan, &plan.plan_sha256).unwrap();
    let state: serde_json::Value = serde_json::from_slice(
        &fs::read(root.path().join(".armorer/upgrade-state-v1.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(state["authority"]["id"], "bootstrap-v3");
    assert_eq!(
        state["authority"]["workflow_commit"],
        armorer::catalog::WORKFLOW_COMMIT_V3
    );
    assert!(
        fs::read_to_string(root.path().join("armorer.lock"))
            .unwrap()
            .contains(armorer::catalog::WORKFLOW_COMMIT_V3)
    );
    for path in [
        ".github/workflows/armorer-ci.yml",
        ".github/workflows/armorer-build.yml",
    ] {
        assert!(
            fs::read_to_string(root.path().join(path))
                .unwrap()
                .contains(&format!("@{}", armorer::catalog::WORKFLOW_COMMIT_V3))
        );
    }
    let refresh = upgrade::inspect(root.path(), &policy, "bootstrap-v3", &[], false).unwrap();
    assert_eq!(refresh.direction, "refresh");
    assert!(
        refresh
            .changes
            .iter()
            .all(|c| c.decision == Decision::Unchanged)
    );
}

#[test]
fn linux_successor_keeps_the_default_and_moves_both_callers_with_the_lock() {
    let root = fixture("cli");
    bootstrap(root.path());
    let before = snapshot(root.path());
    let plan = upgrade::inspect(
        root.path(),
        &root.path().join(POLICY),
        "bootstrap-v5",
        &[],
        false,
    )
    .unwrap();
    assert_eq!(plan.source_catalog.as_ref().unwrap().id, "bootstrap-v2");
    assert!(plan.pin_changes.is_empty());
    assert_eq!(before, snapshot(root.path()));
    upgrade::apply(root.path(), &plan, &plan.plan_sha256).unwrap();
    for leaf in [
        "armorer.lock",
        ".github/workflows/armorer-build.yml",
        ".github/workflows/armorer-ci.yml",
    ] {
        assert!(
            fs::read_to_string(root.path().join(leaf))
                .unwrap()
                .contains("147abef5adea80650a9fd598610d02dac7d5d77d")
        );
    }
    assert!(
        upgrade::inspect(
            root.path(),
            &root.path().join(POLICY),
            "bootstrap-v4",
            &[],
            false
        )
        .is_err()
    );
}

/// A reviewed v3 owner can move both callers and the lock together, then restore exactly.
#[test]
fn v3_to_v4_preserves_tool_pins_and_rolls_back_ownership() {
    let root = fixture("library");
    let root = root.path();
    let policy = root.join(POLICY);
    bootstrap(root);
    let v3 = upgrade::inspect(root, &policy, "bootstrap-v3", &[], false).unwrap();
    upgrade::apply(root, &v3, &v3.plan_sha256).unwrap();
    let before = snapshot(root);

    let plan = upgrade::inspect(root, &policy, "bootstrap-v4", &[], false).unwrap();
    assert_eq!(snapshot(root), before);
    assert_eq!(plan.source_catalog.as_ref(), Some(&v3.target_catalog));
    assert_eq!(plan.direction, "upgrade");
    assert_eq!(plan.target_catalog.revision, 4);
    assert!(plan.pin_changes.is_empty());
    upgrade::apply(root, &plan, &plan.plan_sha256).unwrap();
    for path in [
        "armorer.lock",
        ".github/workflows/armorer-ci.yml",
        ".github/workflows/armorer-build.yml",
    ] {
        assert_eq!(change(&plan, path).decision, Decision::Update);
        let old = std::str::from_utf8(&before[path]).unwrap();
        assert_eq!(
            fs::read_to_string(root.join(path)).unwrap(),
            old.replace(
                armorer::catalog::WORKFLOW_COMMIT_V3,
                "70487e32d0fd46c48c6ca2a85a755b1c4b1d3cfb"
            )
        );
    }
    let refresh = upgrade::inspect(root, &policy, "bootstrap-v4", &[], false).unwrap();
    assert_eq!(refresh.source_catalog.as_ref(), Some(&plan.target_catalog));
    assert_eq!(refresh.direction, "refresh");
    assert!(
        refresh
            .changes
            .iter()
            .all(|c| c.decision == Decision::Unchanged)
    );
    assert!(upgrade::inspect(root, &policy, "bootstrap-v3", &[], false).is_err());
    assert!(upgrade::inspect_rollback(root, &plan, &plan.plan_sha256, false).is_err());
    let reverse = upgrade::inspect_rollback(root, &plan, &plan.plan_sha256, true).unwrap();
    upgrade::apply_rollback(root, &reverse, &reverse.plan_sha256).unwrap();
    assert_eq!(snapshot(root), before);
}

/// Every persisted ownership format follows the patch-line rule: the running
/// version is accepted, while a newer patch, another minor or major line and
/// prerelease or build-metadata stamps are rejected without any mutation.
#[test]
fn ownership_states_reject_runtime_versions_outside_the_running_patch_line() {
    let running = semver::Version::parse(env!("CARGO_PKG_VERSION")).unwrap();
    let rejected = [
        format!("{}.{}.{}", running.major, running.minor, running.patch + 1),
        format!("{}.{}.0", running.major, running.minor + 1),
        format!("{}.{}.{}", running.major + 1, running.minor, running.patch),
        format!("{running}-rc.1"),
        format!("{running}+local"),
    ];
    type Reader = fn(&Path) -> bool;
    let upgrade_reads: Reader =
        |root| upgrade::inspect(root, &root.join(POLICY), "bootstrap-v2", &[], false).is_ok();
    type Case = (&'static str, fn(&Path), Reader);
    let cases: [Case; 2] = [
        (".armorer/bootstrap-state-v2.json", bootstrap, |root| {
            bootstrap::inspect(root, &root.join(POLICY)).is_ok()
        }),
        (
            ".armorer/upgrade-state-v1.json",
            |root| {
                bootstrap(root);
                let p = preview(root, &[]);
                upgrade::apply(root, &p, &p.plan_sha256).unwrap();
            },
            upgrade_reads,
        ),
    ];
    for (state, provision, reads) in cases {
        let root = fixture("library");
        provision(root.path());
        let path = root.path().join(state);
        let original = fs::read(&path).unwrap();
        let mut value: serde_json::Value = serde_json::from_slice(&original).unwrap();
        assert_eq!(
            value["runtime_version"],
            env!("CARGO_PKG_VERSION"),
            "{state}"
        );
        assert!(reads(root.path()), "{state} at the running version");
        for runtime in &rejected {
            value["runtime_version"] = runtime.as_str().into();
            fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
            let before = snapshot(root.path());
            assert!(!reads(root.path()), "{state} accepted {runtime}");
            assert_eq!(snapshot(root.path()), before, "{state} {runtime}");
        }
        fs::write(&path, &original).unwrap();
        assert!(reads(root.path()), "{state} restored");
    }
}

/// ADR 0012 rule 1: surviving paths refuse leftover version-one ownership
/// explicitly; it is never silently treated as unmanaged or re-adopted.
#[test]
fn leftover_version_one_ownership_is_refused_not_treated_as_unmanaged() {
    for path in [".armorer/state.json", ".armorer/journal.json"] {
        let root = fixture("library");
        let file = root.path().join(path);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, "{}").unwrap();
        let before = snapshot(root.path());
        let b = bootstrap::inspect(root.path(), &root.path().join(POLICY)).unwrap_err();
        assert!(b.to_string().contains("version-one"), "{path}: {b}");
        let u = upgrade::inspect(
            root.path(),
            &root.path().join(POLICY),
            "bootstrap-v2",
            &[],
            false,
        )
        .unwrap_err();
        assert!(u.to_string().contains("version-one"), "{path}: {u}");
        assert_eq!(snapshot(root.path()), before);
    }
}
