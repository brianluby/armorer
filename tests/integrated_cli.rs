use serde_json::Value;
use std::{collections::BTreeMap, fs, path::Path, process::Command};
#[cfg(unix)]
use std::{os::unix::fs::PermissionsExt, path::PathBuf};

/// Copy an inert profile example into isolated storage, without invoking its package.
fn copy(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let destination = to.join(entry.file_name());
        // Non-following dispatch keeps fixture copies inside the isolated tree.
        let kind = entry.file_type().unwrap();
        if kind.is_symlink() {
            #[cfg(unix)]
            std::os::unix::fs::symlink(fs::read_link(entry.path()).unwrap(), destination).unwrap();
            #[cfg(not(unix))]
            panic!("symlink fixtures require unix");
        } else if kind.is_dir() {
            copy(&entry.path(), &destination);
        } else {
            fs::copy(entry.path(), destination).unwrap();
        }
    }
}

/// Capture every consuming file's exact bytes to detect unintended discovery or verification writes.
fn snapshot(root: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut files = BTreeMap::new();
    for entry in fs::read_dir(root).unwrap() {
        let path = entry.unwrap().path();
        let relative = path
            .strip_prefix(root)
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        // Non-following dispatch: a stray symlink is recorded, never traversed.
        let kind = fs::symlink_metadata(&path).unwrap().file_type();
        if kind.is_symlink() {
            files.insert(
                relative,
                format!("symlink:{}", fs::read_link(&path).unwrap().display()).into_bytes(),
            );
        } else if kind.is_dir() {
            files.insert(format!("{relative}/"), b"directory".to_vec());
            for (name, bytes) in snapshot(&path) {
                files.insert(format!("{relative}/{name}"), bytes);
            }
        } else {
            files.insert(relative, fs::read(path).unwrap());
        }
    }
    files
}

/// Execute the compiled checkout CLI and require the documented status and JSON contract.
fn cli(root: &Path, arguments: &[&str], status: i32) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_armorer"))
        .arg("--repository")
        .arg(root)
        .args(arguments)
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(status),
        "stdout: {} stderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

#[cfg(unix)]
/// Restore a deliberately blocked fixture directory even if its assertion panics.
struct RestorePermissions {
    path: PathBuf,
    permissions: fs::Permissions,
}
#[cfg(unix)]
impl Drop for RestorePermissions {
    fn drop(&mut self) {
        let _ = fs::set_permissions(&self.path, self.permissions.clone());
    }
}

/// Exercise preview, bootstrap, upgrade and reversal through one binary while build traps remain inert.
#[test]
fn all_profiles_share_the_integrated_cli_without_building_or_losing_customizations() {
    for profile in ["library", "cli", "service"] {
        let root = tempfile::tempdir().unwrap();
        copy(
            &Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("examples/bootstrap-v2")
                .join(profile),
            root.path(),
        );
        fs::write(root.path().join("build.rs"), "fn main(){std::fs::write(\"BUILD_EXECUTED\",\"bad\").unwrap();panic!(\"must not build\");}").unwrap();
        fs::create_dir_all(root.path().join(".github/workflows")).unwrap();
        fs::write(
            root.path().join(".github/workflows/bespoke.yml"),
            "bespoke bytes\r\n",
        )
        .unwrap();
        let before = snapshot(root.path());
        let policy = root.path().join("ci-policy.reviewed.toml");
        let policy = policy.to_str().unwrap();
        let catalog = cli(root.path(), &["catalog"], 0);
        assert!(catalog.is_object());
        cli(root.path(), &["bootstrap", "check", "--policy", policy], 2);
        let plan = cli(root.path(), &["bootstrap", "plan", "--policy", policy], 0);
        assert_eq!(snapshot(root.path()), before);
        let saved = tempfile::NamedTempFile::new().unwrap();
        fs::write(saved.path(), serde_json::to_vec(&plan).unwrap()).unwrap();
        let digest = plan["plan_sha256"].as_str().unwrap();
        let saved_path = saved.path().to_str().unwrap();
        cli(
            root.path(),
            &[
                "bootstrap",
                "apply",
                "--plan",
                saved_path,
                "--expect-plan-sha256",
                &"a".repeat(64),
            ],
            1,
        );
        assert_eq!(snapshot(root.path()), before);
        let receipt = cli(
            root.path(),
            &[
                "bootstrap",
                "apply",
                "--plan",
                saved_path,
                "--expect-plan-sha256",
                digest,
            ],
            0,
        );
        assert_eq!(receipt["configured"], true);
        for field in [
            "ci_verified",
            "release_rehearsed",
            "published",
            "provenance_verified",
        ] {
            assert_eq!(receipt[field], false);
        }
        let configured = snapshot(root.path());
        cli(
            root.path(),
            &[
                "bootstrap",
                "apply",
                "--plan",
                saved_path,
                "--expect-plan-sha256",
                digest,
            ],
            0,
        );
        assert_eq!(snapshot(root.path()), configured);
        let upgrade = cli(
            root.path(),
            &[
                "upgrade",
                "plan",
                "--policy",
                policy,
                "--catalog",
                "bootstrap-v2",
            ],
            0,
        );
        assert_eq!(snapshot(root.path()), configured);
        let upgrade_file = tempfile::NamedTempFile::new().unwrap();
        fs::write(upgrade_file.path(), serde_json::to_vec(&upgrade).unwrap()).unwrap();
        let upgrade_path = upgrade_file.path().to_str().unwrap();
        let upgrade_digest = upgrade["plan_sha256"].as_str().unwrap();
        cli(
            root.path(),
            &[
                "upgrade",
                "apply",
                "--plan",
                upgrade_path,
                "--expect-plan-sha256",
                upgrade_digest,
            ],
            0,
        );
        let reverse = cli(
            root.path(),
            &[
                "upgrade",
                "rollback-plan",
                "--upgrade-plan",
                upgrade_path,
                "--expect-upgrade-plan-sha256",
                upgrade_digest,
                "--allow-downgrade",
            ],
            0,
        );
        let reverse_file = tempfile::NamedTempFile::new().unwrap();
        fs::write(reverse_file.path(), serde_json::to_vec(&reverse).unwrap()).unwrap();
        cli(
            root.path(),
            &[
                "upgrade",
                "rollback-apply",
                "--plan",
                reverse_file.path().to_str().unwrap(),
                "--expect-plan-sha256",
                reverse["plan_sha256"].as_str().unwrap(),
            ],
            0,
        );
        assert_eq!(snapshot(root.path()), configured);
        assert_eq!(
            fs::read(root.path().join(".github/workflows/bespoke.yml")).unwrap(),
            b"bespoke bytes\r\n"
        );
        assert!(!root.path().join("BUILD_EXECUTED").exists());
        assert!(!root.path().join("target").exists());
        let lock = match fs::read(root.path().join("Cargo.lock")) {
            Ok(bytes) => Some(bytes),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => panic!("Cargo.lock unreadable: {e}"),
        };
        assert_eq!(lock, before.get("Cargo.lock").cloned());
    }
}

/// Exercise an actual CLI replacement failure after the first managed write and verify rollback permits retry.
#[cfg(unix)]
#[test]
fn bootstrap_cli_write_failure_rolls_back_and_retry_succeeds_without_building() {
    let root = tempfile::tempdir().unwrap();
    copy(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/bootstrap-v2/library"),
        root.path(),
    );
    fs::write(root.path().join("build.rs"), "fn main(){std::fs::write(\"BUILD_EXECUTED\",\"bad\").unwrap();panic!(\"must not build\");}").unwrap();
    let workflows = root.path().join(".github/workflows");
    fs::create_dir_all(&workflows).unwrap();
    fs::write(workflows.join("bespoke.yml"), b"bespoke bytes\r\n").unwrap();
    let sentinel = root.path().join("unrelated-sentinel");
    fs::write(&sentinel, b"unrelated bytes\r\n").unwrap();
    let before = snapshot(root.path());
    let policy = root.path().join("ci-policy.reviewed.toml");
    let plan = cli(
        root.path(),
        &["bootstrap", "plan", "--policy", policy.to_str().unwrap()],
        0,
    );
    assert_eq!(snapshot(root.path()), before);
    // The scenario needs a writable first change and the blocked workflow strictly
    // after it; the exact position is incidental ordering, not the contract.
    assert_eq!(plan["changes"][0]["path"], ".armorer/ci-policy.toml");
    let blocked = plan["changes"]
        .as_array()
        .unwrap()
        .iter()
        .position(|c| c["path"] == ".github/workflows/armorer-build.yml")
        .unwrap();
    assert!(
        blocked > 0,
        "blocked workflow must follow a successful write"
    );
    let saved = tempfile::NamedTempFile::new().unwrap();
    fs::write(saved.path(), serde_json::to_vec(&plan).unwrap()).unwrap();
    let digest = plan["plan_sha256"].as_str().unwrap();
    let original_permissions = fs::metadata(&workflows).unwrap().permissions();
    let restore = RestorePermissions {
        path: workflows.clone(),
        permissions: original_permissions,
    };
    fs::set_permissions(&workflows, fs::Permissions::from_mode(0o500)).unwrap();
    // Probe that the mode actually blocks writes: root/ACL-bypassing accounts would
    // make the rejection assertion below vacuous, so skip visibly instead.
    let probe = workflows.join("permission-probe");
    match fs::write(&probe, b"probe") {
        Ok(()) => {
            fs::remove_file(&probe).unwrap();
            drop(restore);
            eprintln!("skipping permission-rejection test: account bypasses directory modes");
            return;
        }
        Err(error) if matches!(error.kind(), std::io::ErrorKind::PermissionDenied) => {}
        Err(error) => panic!("unexpected probe error: {error}"),
    }
    let output = Command::new(env!("CARGO_BIN_EXE_armorer"))
        // Pin strerror language so the message assertion is locale-independent.
        .env("LC_ALL", "C")
        .arg("--repository")
        .arg(root.path())
        .args(["bootstrap", "apply", "--plan"])
        .arg(saved.path())
        .args(["--expect-plan-sha256", digest])
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(1),
        "workflow directory permissions did not reject the later CLI write; the account bypasses permission checks: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let failure: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(failure["error"]["code"], "io");
    assert!(
        failure["error"]["message"].as_str().is_some_and(|message| {
            message.contains("Permission denied") || message.contains("Operation not permitted")
        }),
        "{failure}"
    );
    drop(restore);
    // Full-tree equality proves rollback completeness: no managed file, journal,
    // stray directory or build marker may survive the failed apply.
    let mut after = snapshot(root.path());
    // The advisory lock file and its directory are durable infrastructure, not
    // transaction output; every other byte must match the pre-apply tree.
    after.remove(".armorer/apply.lock");
    after.remove(".armorer/");
    assert_eq!(after, before);
    let receipt = cli(
        root.path(),
        &[
            "bootstrap",
            "apply",
            "--plan",
            saved.path().to_str().unwrap(),
            "--expect-plan-sha256",
            digest,
        ],
        0,
    );
    assert_eq!(receipt["outcome"], "applied");
    assert_eq!(receipt["configured"], true);
    assert_eq!(
        fs::read(workflows.join("bespoke.yml")).unwrap(),
        b"bespoke bytes\r\n"
    );
    assert_eq!(fs::read(&sentinel).unwrap(), b"unrelated bytes\r\n");
    assert!(!root.path().join("BUILD_EXECUTED").exists());
    assert!(!root.path().join("target").exists());
}

/// Reject unapproved release and historical contexts through the same binary before inspecting offered assets.
#[test]
fn integrated_verification_commands_preserve_context_first_rejection() {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("unchanged"), b"consumer bytes").unwrap();
    let before = snapshot(root.path());
    let zero = "0".repeat(64);
    let trusted = tempfile::tempdir().unwrap();
    let unapproved = b"unapproved bytes that are deliberately not JSON";
    for version in [3, 4] {
        fs::write(
            trusted
                .path()
                .join(format!("armorer-verification-context-v{version}.json")),
            unapproved,
        )
        .unwrap();
    }
    let trusted_before = snapshot(trusted.path());
    let policy = tempfile::NamedTempFile::new().unwrap();
    fs::write(policy.path(), unapproved).unwrap();
    // ADR 0012: removed context kinds are argument errors, never a fallback.
    for kind in ["legacy-v1", "native-v2"] {
        let output = Command::new(env!("CARGO_BIN_EXE_armorer"))
            .args([
                "--repository",
                root.path().to_str().unwrap(),
                "verify-release",
                "--directory",
                "/nonexistent/offered-release",
                "--trusted-inputs",
                trusted.path().to_str().unwrap(),
                "--expect-context-sha256",
                &zero,
                "--context-kind",
                kind,
                "--gh",
                "/nonexistent/native-gh",
                "--trusted-root",
                "/nonexistent/root",
                "--cyclonedx",
                "/nonexistent/cyclonedx",
            ])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{kind}");
    }
    for kind in ["native-v3", "native-v4"] {
        let result = cli(
            root.path(),
            &[
                "verify-release",
                "--directory",
                "/nonexistent/offered-release",
                "--trusted-inputs",
                trusted.path().to_str().unwrap(),
                "--expect-context-sha256",
                &zero,
                "--context-kind",
                kind,
                "--gh",
                "/nonexistent/native-gh",
                "--trusted-root",
                "/nonexistent/root",
                "--cyclonedx",
                "/nonexistent/cyclonedx",
            ],
            1,
        );
        assert_eq!(
            result["error"],
            serde_json::json!({
                "code": "invalid-config",
                "message": "invalid configuration: unapproved-release-context"
            })
        );
    }
    let result = cli(
        root.path(),
        &[
            "verify-historical-bytes",
            "--directory",
            "/nonexistent/offered-release",
            "--policy",
            policy.path().to_str().unwrap(),
            "--expect-policy-sha256",
            &zero,
            "--source-repository",
            "example/pilot",
            "--source-commit",
            &"a".repeat(40),
            "--source-tag",
            "v0.1.0",
        ],
        1,
    );
    assert_eq!(
        result["error"],
        serde_json::json!({
            "code": "invalid-config",
            "message": "invalid configuration: unapproved-historical-policy"
        })
    );
    assert_eq!(snapshot(root.path()), before);
    assert_eq!(snapshot(trusted.path()), trusted_before);
    assert_eq!(fs::read(policy.path()).unwrap(), unapproved);
}
