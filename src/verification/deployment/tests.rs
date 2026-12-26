use super::*;
use std::collections::VecDeque;

fn policy() -> Value {
    json!({"schema_version":1,"provider":"github.com","role":"consumer",
        "repository":"acme/project","repository_id":42,"owner_id":7,
        "default_ref":"refs/heads/main","minimum_reviews":1,
        "required_checks":[{"context":"trusted-ci","integration_id":8}], "writer_app_id":9})
}

#[test]
fn only_exact_independently_pinned_profiles_are_compared() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("policy");
    let load = |data: &[u8]| {
        std::fs::write(&path, data).unwrap();
        load_profile(
            "acme/project",
            &path,
            &ByteIdentity::from_bytes(data).sha256,
        )
    };
    let bytes = policy().to_string();
    assert!(load(bytes.as_bytes()).is_ok());
    assert!(load_profile("acme/project", &path, &"0".repeat(64)).is_err());
    assert!(
        load_profile(
            "acme/other",
            &path,
            &ByteIdentity::from_bytes(bytes.as_bytes()).sha256
        )
        .is_err()
    );
    for (field, value) in [
        ("schema_version", json!(2)),
        ("owner_id", json!(0)),
        ("repository_id", json!(-1)),
        ("writer_app_id", json!(0)),
        ("minimum_reviews", json!(0)),
        ("role", json!("admin")),
        ("role", json!("runtime")),
        ("default_ref", json!("refs/heads/*")),
        ("provider", json!("other")),
        ("url", json!("https://untrusted.invalid")),
        ("required_checks", json!([])),
        (
            "required_checks",
            json!([{"context":"test*","integration_id":1}]),
        ),
        (
            "required_checks",
            json!([{"context":"ci","integration_id":8},{"context":"ci","integration_id":9}]),
        ),
    ] {
        let mut p = policy();
        p[field] = value;
        assert!(load(p.to_string().as_bytes()).is_err(), "{field}");
    }
    assert!(load(bytes.replacen('{', "{\"role\":\"consumer\",", 1).as_bytes()).is_err());
    assert!(load(&vec![b' '; 65537]).is_err());
}

fn inspect(
    repository: &str,
    profile: Option<&Profile>,
    digest: Option<&str>,
    mut get: impl FnMut(&str) -> Read,
) -> Result<(Value, i32)> {
    super::inspect(repository, profile, digest, |route| {
        get(route).map(|v| (v, false))
    })
}

fn fixture(route: &str) -> Read {
    let sha = "a".repeat(40);
    Ok(match route {
        "" => {
            json!({"id":42,"owner":{"id":7},"full_name":"acme/project","default_branch":"main","allow_auto_merge":false,"allow_merge_commit":true})
        }
        "/git/ref/heads/main" => {
            json!({"ref":"refs/heads/main","object":{"type":"commit","sha":sha}})
        }
        "/branches/main" => json!({"name":"main","protected":false,"commit":{"sha":sha}}),
        "/branches/main/protection" => return Err(State::Unknown),
        "/rules/branches/main?per_page=100&page=1"
        | "/rulesets?includes_parents=true&targets=branch&per_page=100&page=1" => json!([]),
        _ => panic!("unexpected route"),
    })
}

#[test]
fn missing_controls_survive_hidden_classic_protection_and_never_grant_authority() {
    for profile in [
        None,
        Some(io::parse::<Profile>(policy().to_string().as_bytes()).unwrap()),
    ] {
        let (report, code) = inspect("acme/project", profile.as_ref(), None, fixture).unwrap();
        assert_eq!(code, 2);
        assert_eq!(report["controls"]["branch"], "disabled");
        assert_eq!(report["controls"]["classic-protection"], "unknown");
        assert_eq!(report["enforcement"], "not-tested");
        for key in [
            "merge_authorized",
            "promotion_authorized",
            "publication_authorized",
            "exception_activation_authorized",
            "configuration_matches",
        ] {
            assert_eq!(report[key], false);
        }
    }
}

#[test]
fn ref_drift_and_owner_substitution_reject_the_observation() {
    let profile = io::parse::<Profile>(policy().to_string().as_bytes()).unwrap();
    for change in ["identity", "ref", "settings", "attempt"] {
        let mut metadata = 0;
        let (report, code) = inspect("acme/project", Some(&profile), None, |route| {
            let mut v = fixture(route)?;
            if route.is_empty() {
                metadata += 1;
                if change == "identity" {
                    v["owner"]["id"] = json!(8);
                }
                if change == "settings" && metadata == 2 {
                    v["allow_auto_merge"] = json!(true);
                }
            } else if route == "/git/ref/heads/main" && change == "ref" {
                v["object"]["sha"] = json!("b".repeat(40));
            } else if route == "/branches/main" && change == "attempt" && metadata > 2 {
                v["protected"] = json!(true);
            }
            Ok(v)
        })
        .unwrap();
        assert_ne!(code, 0);
        assert_eq!(report["configuration_matches"], false);
        assert_eq!(report["controls"]["snapshot"], "error", "{change}");
        assert_eq!(report["controls"]["integrity_bypass"], "unknown");
        assert_eq!(report["controls"]["writer_bypass"], "unknown");
    }
}

#[test]
fn incomplete_upstream_snapshot_has_no_consumer_writer_layer() {
    let mut profile = io::parse::<Profile>(policy().to_string().as_bytes()).unwrap();
    profile.role = Role::Runtime;
    profile.writer_app_id = None;
    let (report, code) = inspect(
        "acme/project",
        Some(&profile),
        Some(&"b".repeat(64)),
        |_| Err(State::Denied),
    )
    .unwrap();
    assert_eq!(code, 2);
    assert_eq!(report["controls"]["snapshot"], "denied");
    assert_eq!(report["controls"]["integrity_bypass"], "unknown");
    assert!(report["controls"].get("writer_bypass").is_none());
    assert_eq!(report["configuration_matches"], false);
}

#[test]
fn access_denials_and_provider_errors_are_not_empty_policy() {
    for (failure, expected, status) in [
        (State::Denied, "denied", 2),
        (State::Error, "error", 1),
        (State::Unknown, "unknown", 2),
        (State::Unsupported, "unsupported", 2),
    ] {
        let (report, code) = inspect("acme/project", None, None, |route| {
            if route.starts_with("/rulesets") {
                Err(failure)
            } else {
                fixture(route)
            }
        })
        .unwrap();
        assert_eq!(code, status);
        assert_eq!(report["controls"]["rulesets"], expected);
        assert_eq!(report["controls"]["pull_request"], "disabled");
        assert_eq!(report["controls"]["writer_restriction"], "disabled");
        assert_eq!(report["controls"]["branch"], "disabled");
    }
}

#[test]
fn classic_settings_retain_visible_failures_alongside_hidden_fields() {
    let (report, status) = inspect("acme/project", None, None, |route| {
        if route == "/branches/main/protection" {
            Ok(json!({"allow_force_pushes":{"enabled":true}}))
        } else {
            fixture(route)
        }
    })
    .unwrap();
    assert_eq!(status, 2);
    assert_eq!(report["controls"]["classic-admins"], "unknown");
    assert_eq!(report["controls"]["classic-no-force-push"], "disabled");
}

#[test]
fn listing_is_bounded_and_details_must_match_their_origin() {
    let mut incomplete = VecDeque::from([Ok((json!(vec![1; 100]), true)), Ok((json!([]), false))]);
    assert_eq!(
        list(
            &mut |_| incomplete.pop_front().unwrap(),
            "/rules/branches/main?"
        ),
        Err(State::Error)
    );
    let mut pages = VecDeque::from([Ok((json!(vec![1; 100]), true)), Err(State::Denied)]);
    assert_eq!(
        list(&mut |_| pages.pop_front().unwrap(), "/rules/branches/main?"),
        Err(State::Denied)
    );
    assert_eq!(
        list(
            &mut |_| Ok((json!(vec![1; 100]), true)),
            "/rules/branches/main?"
        ),
        Err(State::Error)
    );
    let summary = json!({"id":3,"target":"branch","source_type":"Organization","source":"acme","enforcement":"active"});
    for field in ["source_type", "source", "target", "id", "enforcement"] {
        let mut detail = summary.clone();
        detail[field] = json!("private-response-marker");
        let (report, code) = inspect("acme/project", None, None, |route| {
            if route.starts_with("/rulesets?") {
                Ok(json!([summary]))
            } else if route == "/rulesets/3?includes_parents=true" {
                Ok(detail.clone())
            } else {
                fixture(route)
            }
        })
        .unwrap();
        assert_eq!(code, 1);
        assert!(!report.to_string().contains("private-response-marker"));
    }
}
