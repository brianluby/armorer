use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use super::{Controls, Profile, Role, State};
use State::{Configured, Disabled, Error, Unknown, Unsupported};

const MAIN: &str = "refs/heads/main";

fn matches_control(ok: bool) -> State {
    if ok { Configured } else { Disabled }
}

fn flag(value: Option<&Value>, expected: bool) -> State {
    match value {
        Some(Value::Bool(actual)) => matches_control(*actual == expected),
        None => Unknown,
        _ => Error,
    }
}

fn only(object: &Value, fields: &[&str]) -> bool {
    object
        .as_object()
        .is_some_and(|o| o.keys().all(|key| fields.contains(&key.as_str())))
}

fn organization_scope(conditions: &Value, name: &str, profile: Option<&Profile>) -> State {
    if only(conditions, &["ref_name"]) {
        return Unknown;
    }
    if only(conditions, &["ref_name", "repository_id"]) {
        let selector = &conditions["repository_id"];
        if !only(selector, &["repository_ids"]) {
            return Unsupported;
        }
        let Some(ids) = selector["repository_ids"].as_array() else {
            return Unknown;
        };
        if !ids
            .iter()
            .all(|id| id.as_u64().is_some_and(super::valid_id))
        {
            return Error;
        }
        return profile.map_or(Unknown, |p| {
            matches_control(ids.iter().any(|id| *id == p.repository_id))
        });
    }
    let selector = &conditions["repository_name"];
    if !only(conditions, &["ref_name", "repository_name"])
        || !only(selector, &["include", "exclude", "protected"])
    {
        return Unsupported;
    }
    if selector.get("protected").is_some_and(|v| !v.is_boolean()) {
        return Error;
    }
    let (Some(include), Some(exclude)) = (
        selector["include"].as_array(),
        selector["exclude"].as_array(),
    ) else {
        return Unknown;
    };
    if !include.iter().chain(exclude).all(|v| {
        v.as_str().is_some_and(|s| {
            s == "~ALL"
                || (!s.is_empty()
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)))
        })
    }) {
        return Unsupported;
    }
    let matches = |v: &Value| v == name || v == "~ALL";
    matches_control(include.iter().any(matches) && !exclude.iter().any(matches))
}

fn scope(set: &Value, repository: &str, profile: Option<&Profile>) -> State {
    match set["enforcement"].as_str() {
        Some("disabled" | "evaluate") => return Disabled,
        Some("active") => (),
        Some(_) => return Unsupported,
        None => return Unknown,
    }
    if set["target"] != "branch" {
        return Unsupported;
    }
    let conditions = &set["conditions"];
    let refs = &conditions["ref_name"];
    let (Some(include), Some(exclude)) = (refs["include"].as_array(), refs["exclude"].as_array())
    else {
        return Unknown;
    };
    if exclude
        .iter()
        .any(|v| v == MAIN || v == "~ALL" || v == "~DEFAULT_BRANCH")
        || include.is_empty()
    {
        return Disabled;
    }
    if !only(refs, &["include", "exclude"])
        || !exclude.is_empty()
        || include.len() != 1
        || include[0] != MAIN
    {
        return Unsupported;
    }
    match (set["source_type"].as_str(), set["source"].as_str()) {
        (Some("Repository"), Some(name)) if only(conditions, &["ref_name"]) => {
            matches_control(name == repository)
        }
        (Some("Organization"), Some(source)) => match repository.split_once('/') {
            Some((owner, name)) if owner == source => organization_scope(conditions, name, profile),
            _ => Disabled,
        },
        (None, _) | (_, None) => Unknown,
        _ => Unsupported,
    }
}

fn bypass(set: &Value, writer: bool, profile: Option<&Profile>) -> State {
    let actors = match set.get("bypass_actors") {
        None => return Unknown,
        Some(Value::Array(actors)) => actors,
        _ => return Error,
    };
    if !writer {
        return matches_control(actors.is_empty());
    }
    let [actor] = actors.as_slice() else {
        return Disabled;
    };
    if !only(actor, &["actor_type", "actor_id", "bypass_mode"]) {
        return Unsupported;
    }
    if ["actor_type", "bypass_mode", "actor_id"]
        .iter()
        .any(|key| actor.get(*key).is_none())
    {
        return Unknown;
    }
    if actor["actor_type"] != "Integration" || actor["bypass_mode"] != "pull_request" {
        return Disabled;
    }
    let Some(id) = actor["actor_id"].as_u64().filter(|id| *id > 0) else {
        return Error;
    };
    profile
        .and_then(|p| p.writer_app_id)
        .map_or(Unknown, |app| matches_control(app == id))
}

fn review(out: &mut Controls, params: &Value, profile: Option<&Profile>, consumer: bool) {
    out.insert("pull_request", Configured);
    out.insert(
        "reviews",
        match params.get("required_approving_review_count") {
            None => Unknown,
            Some(count) => match count.as_u64() {
                Some(0) => Disabled,
                Some(n @ 1..=10) => {
                    profile.map_or(Unknown, |p| matches_control(n >= p.minimum_reviews))
                }
                _ => Error,
            },
        },
    );
    out.insert(
        "dismiss_stale",
        flag(params.get("dismiss_stale_reviews_on_push"), true),
    );
    out.insert(
        "last_push_review",
        flag(params.get("require_last_push_approval"), true),
    );
    if !consumer {
        out.insert(
            "code_owner_review",
            flag(params.get("require_code_owner_review"), true),
        );
    }
    if consumer {
        out.insert(
            "merge_commit",
            match params.get("allowed_merge_methods") {
                None => Unknown,
                Some(Value::Array(methods)) => {
                    matches_control(methods.len() == 1 && methods[0] == "merge")
                }
                _ => Error,
            },
        );
    }
    if !only(
        params,
        &[
            "required_approving_review_count",
            "require_last_push_approval",
            "dismiss_stale_reviews_on_push",
            "require_code_owner_review",
            "required_review_thread_resolution",
            "allowed_merge_methods",
            "required_reviewers",
        ],
    ) || params
        .get("required_reviewers")
        .is_some_and(|v| !v.as_array().is_some_and(Vec::is_empty))
    {
        out.insert("composition", Unsupported);
    }
    if !consumer && let Some(methods) = params.get("allowed_merge_methods") {
        let valid = methods.as_array().is_some_and(|list| {
            !list.is_empty()
                && list
                    .iter()
                    .all(|method| matches!(method.as_str(), Some("merge" | "squash" | "rebase")))
        });
        if !valid {
            out.insert("review_parameters", Error);
        }
    }
    for key in [
        "require_code_owner_review",
        "required_review_thread_resolution",
    ] {
        if !params[key].is_boolean() {
            // A detected error outranks a later missing field's unknown.
            if params.get(key).is_some() || out.get("review_parameters") != Some(&Error) {
                out.insert(
                    "review_parameters",
                    if params.get(key).is_none() {
                        Unknown
                    } else {
                        Error
                    },
                );
            }
        }
    }
}

fn check_sources(params: &Value, profile: Option<&Profile>) -> State {
    let checks = match params.get("required_status_checks") {
        None => return Unknown,
        Some(Value::Array(checks)) => checks,
        _ => return Error,
    };
    if checks.is_empty() {
        return Disabled;
    }
    let mut actual = BTreeMap::new();
    for check in checks {
        if !only(check, &["context", "integration_id"]) {
            return Unsupported;
        }
        let Some(context) = check["context"].as_str().filter(|s| !s.is_empty()) else {
            return Error;
        };
        let Some(app) = check["integration_id"].as_u64().filter(|id| *id > 0) else {
            return Disabled;
        };
        if actual.insert(context, app).is_some() {
            return Unsupported;
        }
    }
    let Some(profile) = profile else {
        return Unknown;
    };
    matches_control(
        actual.len() == profile.required_checks.len()
            && profile
                .required_checks
                .iter()
                .all(|c| actual.get(c.context.as_str()) == Some(&c.integration_id)),
    )
}

fn integrity_rule(
    out: &mut Controls,
    kind: &str,
    rule: &Value,
    profile: Option<&Profile>,
    consumer: bool,
) {
    let params = &rule["parameters"];
    match kind {
        "pull_request" => review(out, params, profile, consumer),
        "required_status_checks" => {
            out.insert(
                "strict_checks",
                flag(params.get("strict_required_status_checks_policy"), true),
            );
            out.insert("check_sources", check_sources(params, profile));
            if !only(
                params,
                &[
                    "strict_required_status_checks_policy",
                    "required_status_checks",
                    "do_not_enforce_on_create",
                ],
            ) {
                out.insert("composition", Unsupported);
            }
            if params.get("do_not_enforce_on_create").is_some() {
                out.insert(
                    "checks_on_creation",
                    flag(params.get("do_not_enforce_on_create"), false),
                );
            }
        }
        "creation" | "deletion" | "non_fast_forward" if rule.get("parameters").is_none() => {
            out.insert(
                match kind {
                    "creation" => "no_creation",
                    "deletion" => "no_deletion",
                    _ => "no_force_push",
                },
                Configured,
            );
        }
        _ => {
            out.insert("composition", Unsupported);
        }
    }
}

// Match by ruleset and type, not response order. Removing each match also catches duplicates.
fn effective_rules(effective: &[Value], details: &[&Value]) -> State {
    let mut expected = BTreeMap::new();
    let mut ids = BTreeSet::new();
    for &set in details {
        let Some(id) = set["id"].as_u64().filter(|id| *id > 0) else {
            return Error;
        };
        if !ids.insert(id) {
            return Error;
        }
        let Some(rules) = set["rules"].as_array() else {
            return Unknown;
        };
        for rule in rules {
            let Some(kind) = rule["type"].as_str() else {
                return Error;
            };
            if !only(rule, &["type", "parameters"])
                || expected.insert((id, kind), (set, rule)).is_some()
            {
                return Unsupported;
            }
        }
    }
    for rule in effective {
        let (Some(id), Some(kind)) = (rule["ruleset_id"].as_u64(), rule["type"].as_str()) else {
            return Error;
        };
        if !only(
            rule,
            &[
                "ruleset_id",
                "ruleset_source",
                "ruleset_source_type",
                "type",
                "parameters",
            ],
        ) {
            return Unsupported;
        }
        let Some((set, detail)) = expected.remove(&(id, kind)) else {
            return Unsupported;
        };
        if set["source"] != rule["ruleset_source"]
            || set["source_type"] != rule["ruleset_source_type"]
            || detail.get("parameters") != rule.get("parameters")
        {
            return Error;
        }
    }
    if expected.is_empty() {
        Configured
    } else {
        Error
    }
}

// Ignore only demonstrably unrelated refs. Unknown patterns cannot prove absence.
fn unrelated(set: &Value) -> bool {
    let refs = &set["conditions"]["ref_name"];
    refs["exclude"].as_array().is_some_and(|a| {
        a.iter()
            .any(|v| v == MAIN || v == "~ALL" || v == "~DEFAULT_BRANCH")
    }) || refs["include"].as_array().is_some_and(|a| {
        a.iter().all(|v| {
            v.as_str().is_some_and(|s| {
                s.starts_with("refs/heads/")
                    && s != MAIN
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
            })
        })
    })
}

#[cfg(test)]
fn compare(
    repository: &str,
    profile: Option<&Profile>,
    effective: &[Value],
    details: &[Value],
) -> Controls {
    assess_layers(repository, profile, Some(effective), Some(details))
}

pub(super) fn assess_layers(
    repository: &str,
    profile: Option<&Profile>,
    observed: Option<&[Value]>,
    listed: Option<&[Value]>,
) -> Controls {
    let effective = observed.unwrap_or_default();
    let details: Vec<_> = listed
        .unwrap_or_default()
        .iter()
        .filter(|set| !unrelated(set))
        .collect();
    let agreement = if observed.is_none() || listed.is_none() {
        Unknown
    } else {
        effective_rules(effective, &details)
    };
    // Without a role, inventory both layers but never infer an expected identity.
    let consumer = profile.is_none_or(|p| p.role == Role::Consumer);
    let mut out = Controls::from([
        (
            "composition",
            if listed.is_none() {
                Unknown
            } else if details.is_empty() {
                Disabled
            } else {
                Configured
            },
        ),
        (
            "effective_rules",
            if agreement == Configured && effective.is_empty() {
                Disabled
            } else {
                agreement
            },
        ),
        (
            "no_merge_queue",
            observed.map_or(Unknown, |rules| {
                if rules.iter().any(|r| !r["type"].is_string()) {
                    Error
                } else {
                    matches_control(!rules.iter().any(|r| r["type"] == "merge_queue"))
                }
            }),
        ),
        ("integrity_ruleset", Disabled),
        ("integrity_bypass", Disabled),
        ("pull_request", Disabled),
        ("reviews", Disabled),
        ("dismiss_stale", Disabled),
        ("last_push_review", Disabled),
        ("check_sources", Disabled),
        ("strict_checks", Disabled),
        ("no_deletion", Disabled),
        ("no_force_push", Disabled),
    ]);
    if consumer {
        out.extend([
            ("no_creation", Disabled),
            ("merge_commit", Disabled),
            ("writer_restriction", Disabled),
            ("writer_bypass", Disabled),
        ]);
    } else {
        out.insert("code_owner_review", Disabled);
    }
    let mut seen = [false; 2];
    let mut uncertainty = if listed.is_none() {
        Some(Unknown)
    } else {
        None
    };
    for set in details {
        let target = scope(set, repository, profile);
        if matches!(target, Unknown | Unsupported) {
            uncertainty = Some(target);
            out.insert("composition", target);
            continue;
        }
        let Some(rules) = set["rules"].as_array() else {
            uncertainty = Some(Unknown);
            out.insert("composition", Unknown);
            continue;
        };
        let writer = rules.iter().any(|r| r["type"] == "update");
        if rules.is_empty()
            || (writer && (!consumer || rules.len() != 1))
            || std::mem::replace(&mut seen[usize::from(writer)], true)
        {
            uncertainty = Some(Unsupported);
            out.insert("composition", Unsupported);
            continue;
        }
        if writer {
            let params = &rules[0]["parameters"];
            let restriction = if target != Configured {
                target
            } else if !only(params, &["update_allows_fetch_and_merge"]) {
                Unsupported
            } else {
                flag(params.get("update_allows_fetch_and_merge"), false)
            };
            out.insert("writer_restriction", restriction);
            out.insert("writer_bypass", bypass(set, true, profile));
        } else {
            out.insert("integrity_ruleset", target);
            out.insert("integrity_bypass", bypass(set, false, profile));
            if target == Configured {
                for rule in rules {
                    if let Some(kind) = rule["type"].as_str() {
                        integrity_rule(&mut out, kind, rule, profile, consumer);
                    }
                }
            }
        }
    }
    // A missing collection is not an empty one. A complete effective listing
    // can still prove the absence of a required rule when details are hidden.
    for (control, state) in &mut out {
        let kind = match *control {
            "pull_request" | "reviews" | "dismiss_stale" | "last_push_review"
            | "code_owner_review" | "merge_commit" => "pull_request",
            "check_sources" | "strict_checks" | "checks_on_creation" => "required_status_checks",
            "no_creation" => "creation",
            "no_deletion" => "deletion",
            "no_force_push" => "non_fast_forward",
            "writer_restriction" | "writer_bypass" => "update",
            "integrity_ruleset" | "integrity_bypass" => "",
            _ => continue,
        };
        let absent = observed.is_some_and(|rules| {
            rules.iter().all(|r| {
                r["type"].as_str().is_some_and(|name| {
                    if kind.is_empty() {
                        name == "update"
                    } else {
                        name != kind
                    }
                })
            })
        });
        if absent && uncertainty.is_some() {
            *state = Disabled;
        } else if let Some(missing) = uncertainty
            && !seen[usize::from(kind == "update")]
        {
            *state = missing;
        } else if *state == Configured && agreement != Configured {
            *state = agreement;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::super::Check;
    use super::*;
    use serde_json::json;

    const REPO: &str = "org/project";

    fn fixture(role: Role) -> (Profile, Vec<Value>) {
        let consumer = role == Role::Consumer;
        let profile = Profile {
            schema_version: 1,
            provider: "github.com".into(),
            role,
            repository: REPO.into(),
            repository_id: 1,
            owner_id: 2,
            default_ref: "refs/heads/main".into(),
            writer_app_id: consumer.then_some(44),
            minimum_reviews: 2,
            required_checks: vec![Check {
                context: "ci".into(),
                integration_id: 33,
            }],
        };
        let mut integrity = json!({"id":10,"source_type":"Repository","source":REPO,
            "target":"branch","enforcement":"active","bypass_actors":[],
            "conditions":{"ref_name":{"include":["refs/heads/main"],"exclude":[]}},
            "rules":[{"type":"pull_request","parameters":{
                "required_approving_review_count":2,"dismiss_stale_reviews_on_push":true,
                "require_last_push_approval":true,"require_code_owner_review":!consumer,
                "required_review_thread_resolution":false,"allowed_merge_methods":["merge"]}},
                {"type":"required_status_checks","parameters":{
                    "strict_required_status_checks_policy":true,
                    "required_status_checks":[{"context":"ci","integration_id":33}]}},
                {"type":"deletion"},{"type":"non_fast_forward"}]});
        if !consumer {
            return (profile, vec![integrity]);
        }
        integrity["rules"]
            .as_array_mut()
            .unwrap()
            .push(json!({"type":"creation"}));
        let writer = json!({"id":11,"source_type":"Repository","source":REPO,
            "target":"branch","enforcement":"active","conditions":integrity["conditions"],
            "bypass_actors":[{"actor_type":"Integration","actor_id":44,"bypass_mode":"pull_request"}],
            "rules":[{"type":"update","parameters":{"update_allows_fetch_and_merge":false}}]});
        (profile, vec![integrity, writer])
    }

    fn effective(details: &[Value]) -> Vec<Value> {
        let mut result = Vec::new();
        for set in details {
            for mut rule in set["rules"].as_array().unwrap().iter().cloned() {
                rule["ruleset_id"] = set["id"].clone();
                rule["ruleset_source"] = set["source"].clone();
                rule["ruleset_source_type"] = set["source_type"].clone();
                result.push(rule);
            }
        }
        result.reverse();
        result
    }

    #[test]
    /// A detected review-parameter error survives a later missing boolean field.
    fn review_parameter_error_outranks_a_later_missing_field() {
        let mut out = Controls::new();
        let params = json!({
            "required_approving_review_count": 2,
            "dismiss_stale_reviews_on_push": true,
            "require_last_push_approval": true,
            "require_code_owner_review": true,
            "allowed_merge_methods": []
        });
        review(&mut out, &params, None, false);
        assert_eq!(out.get("review_parameters"), Some(&Error));
    }
    #[test]
    fn complete_public_shape_is_a_comparison_not_a_permit() {
        let (profile, sets) = fixture(Role::Consumer);
        let sha = "a".repeat(40);
        let observe = |sets: &[Value]| {
            super::super::inspect(REPO, Some(&profile), Some(&"b".repeat(64)), |route| {
                Ok((match route {
                    "" => json!({"id":1,"owner":{"id":2},"full_name":REPO,"default_branch":"main","allow_auto_merge":false,"allow_merge_commit":true}),
                    "/git/ref/heads/main" => json!({"ref":MAIN,"object":{"type":"commit","sha":sha}}),
                    "/branches/main" => json!({"name":"main","protected":true,"commit":{"sha":sha}}),
                    "/branches/main/protection" => json!({"enforce_admins":{"enabled":true},"allow_deletions":{"enabled":false},"allow_force_pushes":{"enabled":false},"lock_branch":{"enabled":false}}),
                    "/rules/branches/main?per_page=100&page=1" => json!(effective(sets)),
                    "/rulesets?includes_parents=true&targets=branch&per_page=100&page=1" => json!(sets),
                    "/rulesets/10?includes_parents=true" => sets[0].clone(),
                    "/rulesets/11?includes_parents=true" => sets[1].clone(),
                    _ => panic!("unexpected route"),
                },false))
            }).unwrap()
        };
        let (report, code) = observe(&sets);
        assert_eq!(code, 0);
        assert_eq!(report["configuration_matches"], true);
        assert_eq!(report["merge_authorized"], false);
        assert_eq!(report["enforcement"], "not-tested");
        assert_eq!(
            report["enrollment_blocker"],
            "privileged-settings-observer-required"
        );
        for (layer, control) in [(0, "integrity_bypass"), (1, "writer_bypass")] {
            let mut hidden = sets.clone();
            hidden[layer]
                .as_object_mut()
                .unwrap()
                .remove("bypass_actors");
            let (report, code) = observe(&hidden);
            assert_eq!(code, 2);
            assert_eq!(report["controls"][control], "unknown");
            assert_eq!(report["configuration_matches"], false);
            assert_eq!(report["merge_authorized"], false);
            assert_eq!(
                report["enrollment_blocker"],
                "privileged-settings-observer-required"
            );
        }
    }

    fn assess(profile: &Profile, details: &[Value]) -> Controls {
        compare(REPO, Some(profile), &effective(details), details)
    }

    #[test]
    fn exact_layers_and_upstream_are_distinct() {
        for role in [Role::Consumer, Role::Runtime, Role::Catalog] {
            let (profile, mut sets) = fixture(role);
            let controls = assess(&profile, &sets);
            assert_eq!(controls["reviews"], Configured);
            assert!(controls.values().all(|s| *s == Configured), "{controls:?}");
            if role != Role::Consumer {
                sets[0]["rules"][0]["parameters"]["require_code_owner_review"] = json!(false);
                assert_eq!(assess(&profile, &sets)["code_owner_review"], Disabled);
            }
        }
        let (mut profile, sets) = fixture(Role::Consumer);
        assert_eq!(assess(&profile, &sets[..1])["writer_restriction"], Disabled);
        profile.writer_app_id = None;
        assert_eq!(assess(&profile, &sets)["writer_bypass"], Unknown);
        assert_eq!(
            compare(REPO, None, &effective(&sets), &sets)["check_sources"],
            Unknown
        );
        assert_eq!(compare(REPO, None, &[], &[])["pull_request"], Disabled);
    }

    #[test]
    fn drift_is_not_masked_by_hidden_actors() {
        let (profile, mut sets) = fixture(Role::Consumer);
        sets[0].as_object_mut().unwrap().remove("bypass_actors");
        sets[0]["rules"][0]["parameters"]["required_approving_review_count"] = json!(0);
        let controls = assess(&profile, &sets);
        assert_eq!(controls["integrity_bypass"], Unknown);
        assert_eq!(controls["reviews"], Disabled);
        sets[0]["bypass_actors"] = sets[1]["bypass_actors"].clone();
        assert_eq!(assess(&profile, &sets)["integrity_bypass"], Disabled);
        sets[1].as_object_mut().unwrap().remove("bypass_actors");
        assert_eq!(assess(&profile, &sets)["writer_bypass"], Unknown);
        sets[1]["bypass_actors"] = json!([]);
        assert_eq!(assess(&profile, &sets)["writer_bypass"], Disabled);
    }

    #[test]
    fn rejects_weakened_rules_and_alternate_writers() {
        for (path, value, control) in [
            (
                "/0/rules/0/parameters/required_approving_review_count",
                json!(1),
                "reviews",
            ),
            (
                "/0/rules/0/parameters/dismiss_stale_reviews_on_push",
                json!(false),
                "dismiss_stale",
            ),
            (
                "/0/rules/0/parameters/require_last_push_approval",
                json!(false),
                "last_push_review",
            ),
            (
                "/0/rules/0/parameters/allowed_merge_methods",
                json!(["squash"]),
                "merge_commit",
            ),
            (
                "/0/rules/1/parameters/strict_required_status_checks_policy",
                json!(false),
                "strict_checks",
            ),
            (
                "/0/rules/1/parameters/required_status_checks/0/integration_id",
                json!(34),
                "check_sources",
            ),
            (
                "/1/bypass_actors/0/bypass_mode",
                json!("always"),
                "writer_bypass",
            ),
            (
                "/1/bypass_actors/0/bypass_mode",
                json!("exempt"),
                "writer_bypass",
            ),
            ("/1/bypass_actors/0/actor_id", json!(45), "writer_bypass"),
            (
                "/1/bypass_actors/0/actor_type",
                json!("Team"),
                "writer_bypass",
            ),
            (
                "/1/rules/0/parameters/update_allows_fetch_and_merge",
                json!(true),
                "writer_restriction",
            ),
        ] {
            let (profile, sets) = fixture(Role::Consumer);
            let mut data = Value::Array(sets);
            *data.pointer_mut(path).unwrap() = value;
            assert_eq!(
                assess(&profile, data.as_array().unwrap())[control],
                Disabled,
                "{path}"
            );
        }
    }

    #[test]
    fn inherited_scope_must_bind_owner_and_exact_ref() {
        let (profile, mut sets) = fixture(Role::Catalog);
        sets[0]["source_type"] = json!("Organization");
        sets[0]["source"] = json!("org");
        assert_eq!(assess(&profile, &sets)["integrity_ruleset"], Unknown);
        sets[0]["conditions"]["repository_id"] = json!({"repository_ids":[1,2]});
        assert_eq!(assess(&profile, &sets)["integrity_ruleset"], Configured);
        sets[0]["conditions"]["repository_id"] = json!({"repository_ids":[2]});
        assert_eq!(assess(&profile, &sets)["integrity_ruleset"], Disabled);
        sets[0]["conditions"]
            .as_object_mut()
            .unwrap()
            .remove("repository_id");
        sets[0]["conditions"]["repository_name"] =
            json!({"include":["project"],"exclude":["project"]});
        assert_eq!(assess(&profile, &sets)["integrity_ruleset"], Disabled);
        sets[0]["conditions"]["repository_name"] = json!({"include":["project"],"exclude":[]});
        assert_eq!(assess(&profile, &sets)["integrity_ruleset"], Configured);
        sets[0]["source"] = json!("other");
        assert_eq!(assess(&profile, &sets)["integrity_ruleset"], Disabled);
        sets[0]["source"] = json!("org");
        sets[0]["conditions"]["ref_name"]["include"] = json!(["refs/heads/*"]);
        assert_eq!(assess(&profile, &sets)["integrity_ruleset"], Unsupported);
    }

    #[test]
    fn only_credit_applicable_consistent_controls() {
        let (profile, sets) = fixture(Role::Consumer);
        let mut observed = effective(&sets);
        let partial = assess_layers(REPO, Some(&profile), Some(&observed), None);
        assert_eq!(partial["writer_restriction"], Unknown);
        assert_eq!(partial["reviews"], Unknown);
        let partial = assess_layers(REPO, Some(&profile), None, Some(&sets[..1]));
        assert_eq!(partial["writer_restriction"], Disabled);
        assert_eq!(partial["reviews"], Unknown);
        let mut unrelated = sets[0].clone();
        unrelated["id"] = json!(12);
        for (include, exclude) in [
            (json!(["refs/heads/release"]), json!([])),
            (json!([MAIN]), json!([MAIN])),
        ] {
            unrelated["conditions"]["ref_name"] = json!({"include":include,"exclude":exclude});
            let mut extra = sets.clone();
            extra.insert(0, unrelated.clone());
            let result = compare(REPO, Some(&profile), &observed, &extra);
            assert!(result.values().all(|s| *s == Configured), "{result:?}");
        }
        for field in ["rules", "conditions"] {
            let mut hidden = sets.clone();
            hidden[0].as_object_mut().unwrap().remove(field);
            let result = compare(REPO, Some(&profile), &observed, &hidden);
            assert_eq!(result["reviews"], Unknown);
            assert_eq!(result["integrity_bypass"], Unknown);
        }
        observed.retain(|rule| rule["type"] != "pull_request");
        let result = compare(REPO, Some(&profile), &observed, &sets);
        assert_eq!(result["effective_rules"], Error);
        assert_ne!(result["reviews"], Configured);
        assert_ne!(result["pull_request"], Configured);
    }

    #[test]
    fn requires_exact_scope_and_one_to_one_effective_rules() {
        let (profile, mut sets) = fixture(Role::Consumer);
        let rules = effective(&sets);
        for field in [
            "ruleset_id",
            "ruleset_source",
            "ruleset_source_type",
            "type",
            "parameters",
        ] {
            let mut changed = rules.clone();
            changed[0][field] = json!(99);
            assert_ne!(
                compare(REPO, Some(&profile), &changed, &sets)["effective_rules"],
                Configured
            );
        }
        let mut duplicate = rules.clone();
        duplicate[1] = duplicate[0].clone();
        assert_ne!(
            compare(REPO, Some(&profile), &duplicate, &sets)["effective_rules"],
            Configured
        );
        sets[0]["conditions"]["ref_name"]["exclude"] = json!(["refs/heads/main"]);
        assert_eq!(assess(&profile, &sets)["integrity_ruleset"], Disabled);
        sets[0]["conditions"]["ref_name"]["exclude"] = json!([]);
        sets[0]["enforcement"] = json!("evaluate");
        assert_eq!(assess(&profile, &sets)["integrity_ruleset"], Disabled);
        sets[0]["enforcement"] = json!("active");
        sets[0]["rules"]
            .as_array_mut()
            .unwrap()
            .push(json!({"type":"merge_queue"}));
        assert_eq!(assess(&profile, &sets)["no_merge_queue"], Disabled);
        sets[1]["rules"]
            .as_array_mut()
            .unwrap()
            .push(json!({"type":"deletion"}));
        assert_eq!(assess(&profile, &sets)["composition"], Unsupported);
    }
}
