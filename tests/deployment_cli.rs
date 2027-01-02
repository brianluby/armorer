use std::{fs, process::Command};

#[test]
fn bad_operator_inputs_fail_before_reading_the_checkout_or_contacting_github() {
    let root = tempfile::tempdir().unwrap();
    let profile = root.path().join("profile");
    fs::write(&profile, "private-profile-marker").unwrap();
    for repo in [
        "acme/project",
        "acme/../other",
        "acme/project?url=private-marker",
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_armorer"))
            .current_dir(root.path())
            .args([
                "--repository",
                "absent",
                "observe-deployment",
                "--repo-name",
                repo,
                "--profile",
            ])
            .arg(&profile)
            .args(["--expect-profile-sha256", &"0".repeat(64)])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        let diagnostic: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(
            diagnostic["error"]["message"]
                .as_str()
                .unwrap()
                .contains("deployment-")
        );
        assert!(!diagnostic.to_string().contains("private"));
        assert!(output.stderr.is_empty());
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 1);
    }
}
