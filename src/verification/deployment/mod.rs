//! Explicit online configuration observation (ADR 0018). Never a merge or publication permit.
use super::io;
use crate::{
    Error, Result,
    config::{hex_digest, repository_name},
    trust::ByteIdentity,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

mod rules;
#[cfg(test)]
mod tests;
mod transport;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
enum State {
    Configured,
    Disabled,
    Unknown,
    Quota,
    Denied,
    Unsupported,
    Error,
}

type Controls = BTreeMap<&'static str, State>;
type Read = std::result::Result<Value, State>;
type Collection = std::result::Result<Vec<Value>, State>;

#[derive(Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd)]
#[serde(deny_unknown_fields)]
struct Check {
    context: String,
    integration_id: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Role {
    Consumer,
    Runtime,
    Catalog,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    schema_version: u8,
    provider: String,
    role: Role,
    repository_id: u64,
    owner_id: u64,
    repository: String,
    default_ref: String,
    minimum_reviews: u64,
    required_checks: Vec<Check>,
    writer_app_id: Option<u64>,
}

fn valid_id(id: u64) -> bool {
    (1..=i64::MAX as u64).contains(&id)
}

fn load_profile(repository: &str, path: &Path, digest: &str) -> Result<Profile> {
    let invalid = || Error::Invalid("deployment-invalid-profile".into());
    let bytes = io::read_bounded(path, 65536).map_err(|_| invalid())?;
    if !hex_digest(digest, 64) || ByteIdentity::from_bytes(&bytes).sha256 != digest {
        return Err(Error::Invalid("deployment-profile-digest-mismatch".into()));
    }
    let profile: Profile = io::parse(&bytes).map_err(|_| invalid())?;
    let mut contexts = BTreeSet::new();
    if profile.schema_version != 1
        || profile.provider != "github.com"
        || profile.repository != repository
        || !valid_id(profile.repository_id)
        || !valid_id(profile.owner_id)
        || profile.default_ref != "refs/heads/main"
        || !(1..=10).contains(&profile.minimum_reviews)
        || profile
            .writer_app_id
            .is_some_and(|id| !valid_id(id) || profile.role != Role::Consumer)
        || !(1..=100).contains(&profile.required_checks.len())
        || !profile.required_checks.iter().all(|c| {
            valid_id(c.integration_id)
                && (1..=255).contains(&c.context.len())
                && c.context == c.context.trim()
                && c.context
                    .bytes()
                    .all(|b| (32..=126).contains(&b) && !b"*?[]\\".contains(&b))
                && contexts.insert(&c.context)
        })
    {
        return Err(invalid());
    }
    Ok(profile)
}

/// Read public GitHub.com configuration twice. The optional profile must be paired
/// with an independently approved digest. Status 0 means a configuration match only.
/// No consumer checkout, credentials, writable adapter or executable input is used.
pub fn observe(
    repository: &str,
    profile: Option<&Path>,
    digest: Option<&str>,
) -> Result<(Value, i32)> {
    if repository.len() > 201 || !repository_name(repository) {
        return Err(Error::Invalid("deployment-invalid-repository".into()));
    }
    let policy = match (profile, digest) {
        (Some(path), Some(hash)) => Some(load_profile(repository, path, hash)?),
        (None, None) => None,
        _ => return Err(Error::Invalid("deployment-incomplete-profile".into())),
    };
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut budget = 8 * 1024 * 1024;
    inspect(repository, policy.as_ref(), digest, |route| {
        transport::get(repository, route, deadline, &mut budget)
    })
}

type Response = std::result::Result<(Value, bool), State>;

fn single(get: &mut impl FnMut(&str) -> Response, route: &str) -> Read {
    let (value, next) = get(route)?;
    if next || !value.is_object() {
        return Err(State::Error);
    }
    Ok(value)
}

fn list(get: &mut impl FnMut(&str) -> Response, prefix: &str) -> Collection {
    let mut rows = Vec::new();
    for number in 1..=4 {
        let (Value::Array(mut page), next) = get(&format!("{prefix}per_page=100&page={number}"))?
        else {
            return Err(State::Error);
        };
        if page.len() > 100 || (next && page.len() != 100) || (number > 1 && page.is_empty()) {
            return Err(State::Error);
        }
        rows.append(&mut page);
        if !next {
            return Ok(rows);
        }
    }
    Err(State::Error)
}

fn rulesets(get: &mut impl FnMut(&str) -> Response) -> Collection {
    let summaries = list(get, "/rulesets?includes_parents=true&targets=branch&")?;
    let mut ids = BTreeSet::new();
    let mut details = Vec::new();
    for row in summaries {
        let id = row["id"]
            .as_u64()
            .filter(|id| valid_id(*id) && ids.insert(*id))
            .ok_or(State::Error)?;
        if row["target"] != "branch"
            || !row["source"].is_string()
            || !row["source_type"].is_string()
        {
            return Err(State::Error);
        }
        match row["enforcement"].as_str() {
            Some("active") => (),
            Some("disabled" | "evaluate") => continue,
            _ => return Err(State::Error),
        }
        if details.len() >= 16 {
            return Err(State::Unsupported);
        }
        let detail = single(get, &format!("/rulesets/{id}?includes_parents=true"))?;
        if ["id", "source", "source_type", "target", "enforcement"]
            .iter()
            .any(|k| row[*k] != detail[*k])
            || ["conditions", "rules", "bypass_actors"]
                .iter()
                .any(|k| row.get(*k).is_some_and(|v| detail.get(*k) != Some(v)))
        {
            return Err(State::Error);
        }
        details.push(detail);
    }
    Ok(details)
}

#[derive(PartialEq)]
struct Snapshot {
    repository_id: u64,
    owner_id: u64,
    settings: Value,
    reference: Read,
    branch: Read,
    classic: Read,
    effective: Collection,
    details: Collection,
}

fn metadata(
    get: &mut impl FnMut(&str) -> Response,
    repository: &str,
    profile: Option<&Profile>,
) -> Read {
    let data = single(get, "")?;
    if data["full_name"] != repository
        || !data["id"].as_u64().is_some_and(valid_id)
        || !data["owner"]["id"].as_u64().is_some_and(valid_id)
        || profile
            .is_some_and(|p| data["id"] != p.repository_id || data["owner"]["id"] != p.owner_id)
    {
        return Err(State::Error);
    }
    if data["default_branch"] != "main" {
        return Err(State::Unsupported);
    }
    // Compare relevant settings, not volatile counters such as stars or open issues.
    Ok(
        json!({"id":data["id"],"owner_id":data["owner"]["id"],"allow_auto_merge":data["allow_auto_merge"],"allow_merge_commit":data["allow_merge_commit"]}),
    )
}

fn snapshot(
    get: &mut impl FnMut(&str) -> Response,
    repository: &str,
    profile: Option<&Profile>,
) -> std::result::Result<Snapshot, State> {
    let settings = metadata(get, repository, profile)?;
    let reference = single(get, "/git/ref/heads/main").and_then(|v| {
        if v["ref"] != "refs/heads/main"
            || v["object"]["type"] != "commit"
            || !v["object"]["sha"]
                .as_str()
                .is_some_and(|sha| hex_digest(sha, 40))
        {
            return Err(State::Error);
        }
        Ok(v["object"]["sha"].clone())
    });
    let branch = single(get, "/branches/main").and_then(|v| {
        if v["name"] != "main"
            || !v["protected"].is_boolean()
            || !v["commit"]["sha"]
                .as_str()
                .is_some_and(|sha| hex_digest(sha, 40))
        {
            return Err(State::Error);
        }
        Ok(json!({"protected":v["protected"],"sha":v["commit"]["sha"]}))
    });
    if let (Ok(sha), Ok(branch)) = (&reference, &branch)
        && *sha != branch["sha"]
    {
        return Err(State::Error);
    }
    let classic = single(get, "/branches/main/protection");
    let effective = list(get, "/rules/branches/main?");
    let details = rulesets(get);
    if settings != metadata(get, repository, profile)? {
        return Err(State::Error);
    }
    Ok(Snapshot {
        repository_id: settings["id"].as_u64().ok_or(State::Error)?,
        owner_id: settings["owner_id"].as_u64().ok_or(State::Error)?,
        settings,
        reference,
        branch,
        classic,
        effective,
        details,
    })
}

fn flag(value: &Value, expected: bool) -> State {
    match value.as_bool() {
        Some(v) if v == expected => State::Configured,
        Some(_) => State::Disabled,
        None if value.is_null() => State::Unknown,
        None => State::Error,
    }
}

fn classic(data: &Value) -> State {
    let Some(fields) = data.as_object() else {
        return State::Error;
    };
    // Do not credit a second, unmodeled policy composition or infer absence from 404.
    if fields.keys().any(|key| {
        !matches!(
            key.as_str(),
            "url" | "enforce_admins" | "allow_force_pushes" | "allow_deletions" | "lock_branch"
        )
    }) {
        return State::Unsupported;
    }
    let states = [
        "enforce_admins",
        "allow_force_pushes",
        "allow_deletions",
        "lock_branch",
    ]
    .map(|key| flag(&data[key]["enabled"], key == "enforce_admins"));
    [State::Error, State::Disabled, State::Unknown]
        .into_iter()
        .find(|s| states.contains(s))
        .unwrap_or(State::Configured)
}

impl Snapshot {
    fn controls(&self, repository: &str, profile: Option<&Profile>) -> Controls {
        let mut controls = Controls::from([
            ("snapshot", State::Configured),
            (
                "profile",
                if profile.is_some_and(|p| p.role != Role::Consumer || p.writer_app_id.is_some()) {
                    State::Configured
                } else {
                    State::Unknown
                },
            ),
            (
                "auto-merge-disabled",
                flag(&self.settings["allow_auto_merge"], false),
            ),
            (
                "merge-commits",
                flag(&self.settings["allow_merge_commit"], true),
            ),
            (
                "ref",
                self.reference
                    .as_ref()
                    .map_or_else(|s| *s, |_| State::Configured),
            ),
            (
                "branch",
                self.branch
                    .as_ref()
                    .map_or_else(|s| *s, |v| flag(&v["protected"], true)),
            ),
            (
                "classic-protection",
                self.classic.as_ref().map_or_else(|s| *s, classic),
            ),
            (
                "branch-rule-list",
                self.effective.as_ref().map_or_else(
                    |s| *s,
                    |v| {
                        if v.is_empty() {
                            State::Disabled
                        } else {
                            State::Configured
                        }
                    },
                ),
            ),
            (
                "rulesets",
                self.details.as_ref().map_or_else(
                    |s| *s,
                    |v| {
                        if v.is_empty() {
                            State::Disabled
                        } else {
                            State::Configured
                        }
                    },
                ),
            ),
        ]);
        if let Ok(data) = &self.classic {
            for (name, key) in [
                ("classic-admins", "enforce_admins"),
                ("classic-no-force-push", "allow_force_pushes"),
                ("classic-no-deletion", "allow_deletions"),
                ("classic-unlocked", "lock_branch"),
            ] {
                controls.insert(name, flag(&data[key]["enabled"], key == "enforce_admins"));
            }
        }
        controls.extend(rules::assess_layers(
            repository,
            profile,
            self.effective.as_deref().ok(),
            self.details.as_deref().ok(),
        ));
        controls
    }
}

fn inspect(
    repository: &str,
    profile: Option<&Profile>,
    digest: Option<&str>,
    mut get: impl FnMut(&str) -> Response,
) -> Result<(Value, i32)> {
    let observed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Invalid("deployment-clock".into()))?
        .as_secs();
    let started = Instant::now();
    let mut exhausted = false;
    let mut read = |route: &str| {
        if exhausted {
            return Err(State::Unknown);
        }
        match get(route) {
            Err(State::Quota) => {
                exhausted = true;
                Err(State::Unknown)
            }
            result => result,
        }
    };
    let stable = snapshot(&mut read, repository, profile).and_then(|first| {
        let second = snapshot(&mut read, repository, profile)?;
        if first != second || started.elapsed() >= Duration::from_secs(120) {
            return Err(State::Error);
        }
        Ok(first)
    });
    let (controls, repository_id, owner_id) = match stable {
        Ok(snapshot) => (
            snapshot.controls(repository, profile),
            Some(snapshot.repository_id),
            Some(snapshot.owner_id),
        ),
        Err(state) => {
            let mut controls =
                Controls::from([("snapshot", state), ("integrity_bypass", State::Unknown)]);
            if profile.is_none_or(|p| p.role == Role::Consumer) {
                controls.insert("writer_bypass", State::Unknown);
            }
            (controls, None, None)
        }
    };
    let matched = profile.is_some()
        && digest.is_some()
        && controls.values().all(|state| *state == State::Configured);
    let code = if matched {
        0
    } else if controls.values().any(|s| *s == State::Error) {
        1
    } else {
        2
    };
    Ok((
        json!({"schema_version":1,"observed_at":observed,"repository_id":repository_id,"owner_id":owner_id,
        "profile_sha256":digest,"controls":controls,"configuration_matches":matched,"enforcement":"not-tested",
        "reason":exhausted.then_some("public-rate-limit"),
        "enrollment_blocker":"privileged-settings-observer-required",
        "merge_authorized":false,"promotion_authorized":false,"publication_authorized":false,"exception_activation_authorized":false}),
        code,
    ))
}
