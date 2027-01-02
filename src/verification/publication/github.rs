//! Fixed-route, hash-qualified native GitHub adapter. No raw commands, URLs or replace/delete/tag APIs.
use super::*;
use crate::verification::sigstore::{self, Limits};
use base64::Engine;
use serde_json::{Value, json};
use std::{
    ffi::OsString,
    process::{Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

pub(super) const REQUIRED_GATES: &[&str] = &[
    "immutable-releases",
    "publish-environment-settings",
    "current-attempt-environment-enforcement",
    "runner-wide-serialization",
    "effective-stable-tag-protection",
    "stable-source-tag",
    "protected-default-branch",
    "source-ancestry",
    "exact-current-attempt",
    "actor-permission",
    "controller-workflow-pin",
];

/// Separate availability and enforcement states; a positive setting is not a credential or approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum GateState {
    Enforced,
    Disabled,
    Denied,
    Unknown,
    Unsupported,
    Error,
}

/// Native observations are informational, with no deserialization or callable mutation permit.
#[derive(Debug, Clone, Serialize)]
pub struct CapabilityReport {
    pub observed_at: u64,
    pub repository_id: u64,
    pub actor_id: Option<u64>,
    pub triggering_actor_id: Option<u64>,
    pub gates: BTreeMap<String, GateState>,
    pub evidence: BTreeMap<String, ByteIdentity>,
    pub limitations: Vec<String>,
}
impl CapabilityReport {
    /// Require every independently selected gate, exact freshness and no silent reporting downgrade.
    pub(super) fn require_ready(&self, current: u64, max_age: u64) -> Result<()> {
        require(
            self.observed_at > 0
                && self.observed_at <= current
                && current - self.observed_at <= max_age
                && REQUIRED_GATES
                    .iter()
                    .all(|name| self.gates.get(*name) == Some(&GateState::Enforced))
                && self.gates.values().all(|v| *v == GateState::Enforced),
            "publication-prerequisites-unproven",
        )
    }
}

// Per-client native invocation ceilings, not estimates of the provider's remaining quota.
const MAX_OBSERVATIONS: u64 = 3_000;
const MAX_MUTATIONS: u64 = 900;

/// Price a fresh draft at the most recent double observation's cost, retaining hard per-call caps.
fn stage_budget(assets: u64, preflight_reads: u64, used: u64) -> Result<()> {
    require(
        assets < MAX_MUTATIONS && preflight_reads > 0 && preflight_reads <= MAX_OBSERVATIONS,
        "publication-stage-budget-exhausted",
    )?;
    // Empty draft listing; initial snapshot, one per upload and two bracketing served bytes.
    let snapshot = 2 + assets / 100;
    let reads = 1 + (assets + 3) * snapshot + assets * (preflight_reads + 1);
    require(
        reads <= MAX_OBSERVATIONS.saturating_sub(used),
        "publication-stage-budget-exhausted",
    )
}

enum Credential {
    Home(PathBuf),
    Token(OsString),
}

struct Writer {
    credential: Credential,
    deployment_id: u64,
    mutations: AtomicU64,
}

/// Qualified native client with fixed GitHub authority and opaque existing authentication.
pub struct NativeGithub {
    workspace: tempfile::TempDir,
    executable: PathBuf,
    root: PathBuf,
    root_identity: ByteIdentity,
    repository: String,
    observer: Credential,
    observations: AtomicU64,
    preflight_reads: u64,
    writer: Option<Writer>,
    repository_id: u64,
    owner_id: u64,
}
impl NativeGithub {
    /// Bind a protected job's mutation token and original deployment to an independently configured observer.
    pub fn open(
        executable: &Path,
        trusted_release_root: &Path,
        policy: &TrustedPublicationPolicy,
        observer_home: &Path,
        deployment_id: u64,
    ) -> Result<Self> {
        require(
            deployment_id > 0 && deployment_id <= i64::MAX as u64,
            "publication-deployment-id",
        )?;
        let mut client =
            Self::open_owner_read_only(executable, trusted_release_root, policy, observer_home)?;
        let token = std::env::var_os("GH_TOKEN")
            .or_else(|| std::env::var_os("GITHUB_TOKEN"))
            .filter(|v| !v.is_empty() && v.len() <= 65536)
            .ok_or_else(|| Error::Invalid("publication-authentication-unavailable".into()))?;
        client.writer = Some(Writer {
            credential: Credential::Token(token),
            deployment_id,
            mutations: AtomicU64::new(0),
        });
        Ok(client)
    }
    /// Use existing owner CLI configuration for GET-only qualification; this client rejects every provider write.
    pub fn open_owner_read_only(
        executable: &Path,
        trusted_release_root: &Path,
        policy: &TrustedPublicationPolicy,
        owner_home: &Path,
    ) -> Result<Self> {
        policy.validate(now()?)?;
        require(
            owner_home.is_absolute() && fs::symlink_metadata(owner_home)?.is_dir(),
            "publication-owner-home-type",
        )?;
        let workspace = private_workspace("armorer-native-publication-")?;
        let native = workspace.path().join("gh");
        require(
            io::snapshot(executable, &native, io::MAX_VERIFIER)?
                == sigstore::qualified_native_verifier()?,
            "publication-native-byte-substitution",
        )?;
        sigstore::native_executable(&native)?;
        io::readonly(&native, true)?;
        let root_copy = workspace.path().join("trusted-root.jsonl");
        require(
            io::snapshot(trusted_release_root, &root_copy, io::MAX_ROOT)?
                == policy.policy.release_attestation_root,
            "publication-root-substitution",
        )?;
        io::readonly(&root_copy, false)?;
        fs::create_dir(workspace.path().join("config"))?;
        Ok(Self {
            workspace,
            executable: native,
            root: root_copy,
            root_identity: policy.policy.release_attestation_root.clone(),
            repository: policy.policy.controller_workflow.repository.clone(),
            observer: Credential::Home(owner_home.to_owned()),
            observations: AtomicU64::new(0),
            preflight_reads: 0,
            writer: None,
            repository_id: policy.policy.repository_id,
            owner_id: policy.policy.owner_id,
        })
    }
    /// Bind the source repository separately from the reusable controller repository, before any request.
    pub fn bind_repository(
        mut self,
        context: &TrustedReleaseContext,
        policy: &TrustedPublicationPolicy,
    ) -> Result<Self> {
        require(
            context.identity() == &policy.policy.context,
            "publication-native-context-binding",
        )?;
        self.repository = context.inputs().source.repository.clone();
        Ok(self)
    }
    /// Borrow the independently selected fixed repository route.
    pub(super) fn repository(&self) -> &str {
        &self.repository
    }
    /// Build a cleared child environment from exactly one credential, never ambient job settings.
    fn child(&self, credential: &Credential) -> Command {
        let mut command = Command::new(&self.executable);
        command
            .env_clear()
            .current_dir(self.workspace.path())
            .stdin(Stdio::null())
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .env("GH_HOST", "github.com")
            .env("GH_PROMPT_DISABLED", "1")
            .env("GH_NO_UPDATE_NOTIFIER", "1")
            .env("GH_NO_EXTENSION_UPDATE_NOTIFIER", "1")
            .env("NO_COLOR", "1")
            .env("LANG", "C.UTF-8");
        match credential {
            Credential::Home(home) => command.env("HOME", home),
            Credential::Token(token) => command
                .env("HOME", self.workspace.path())
                .env("GH_TOKEN", token)
                .env("GH_CONFIG_DIR", self.workspace.path().join("config")),
        };
        command
    }
    /// Every observation, including binary downloads and release verification, uses the observer.
    fn observer_command(&self) -> Result<Command> {
        require(
            self.observations.fetch_add(1, Ordering::Relaxed) < MAX_OBSERVATIONS,
            "publication-observation-budget-exhausted",
        )?;
        Ok(self.child(&self.observer))
    }
    /// Reject read-only clients and non-mutations before preparing any request body.
    fn writer_command(&self, method: &str) -> Result<Command> {
        let writer = self
            .writer
            .as_ref()
            .ok_or_else(|| Error::Invalid("read-only-publication-client".into()))?;
        require(
            matches!(method, "POST" | "PATCH"),
            "publication-mutation-method",
        )?;
        require(
            writer.mutations.fetch_add(1, Ordering::Relaxed) < MAX_MUTATIONS,
            "publication-mutation-budget-exhausted",
        )?;
        Ok(self.child(&writer.credential))
    }
    /// Recheck both independent snapshots after request preparation, before spawning the native child.
    fn check_snapshots(&self) -> Result<()> {
        require(
            io::identity(&self.executable, io::MAX_VERIFIER)?
                == sigstore::qualified_native_verifier()?
                && io::identity(&self.root, io::MAX_ROOT)? == self.root_identity,
            "publication-native-snapshot-changed",
        )
    }
    /// Execute a fixed read-only native operation with bounded redacted streams.
    fn command(&self, args: &[String], stdout: usize) -> Result<(bool, Vec<u8>)> {
        let mut command = self.observer_command()?;
        command.args(args);
        self.check_snapshots()?;
        sigstore::run_process_status(command, Self::limits(stdout))
    }
    /// Native reads and mutations use identical time and diagnostic bounds.
    fn limits(stdout: usize) -> Limits {
        Limits {
            stdout,
            stderr: 65536,
            timeout: Duration::from_secs(120),
        }
    }
    /// Request only a compiled repository route, never a caller URL or a provider-returned upload URL.
    fn response(&self, suffix: &str) -> Result<Response> {
        let endpoint = if suffix.is_empty() {
            format!("repos/{}", self.repository)
        } else {
            format!("repos/{}/{}", self.repository, suffix)
        };
        let args = vec![
            "api".into(),
            endpoint,
            "--method".into(),
            "GET".into(),
            "--include".into(),
            "--hostname".into(),
            "github.com".into(),
            "-H".into(),
            "Accept: application/vnd.github+json".into(),
            "-H".into(),
            "X-GitHub-Api-Version: 2026-03-10".into(),
            "-H".into(),
            "Cache-Control: no-cache".into(),
        ];
        let (success, bytes) = self.command(&args, 4 * 1024 * 1024)?;
        Response::parse(success, &bytes)
    }
    /// Read a successful JSON response under duplicate-key and structural limits.
    fn get(&self, suffix: &str) -> Result<Value> {
        let response = self.response(suffix)?;
        require(
            response.status == 200,
            "publication-provider-read-unavailable",
        )?;
        io::parse(&response.bytes)
    }
    /// Paginate a fixed list endpoint completely within an explicit twenty-page cap.
    fn list(&self, suffix: &str) -> Result<Vec<Value>> {
        let mut all = Vec::new();
        for page in 1..=20 {
            let value = self.get(&format!(
                "{suffix}{}per_page=100&page={page}",
                if suffix.contains('?') { "&" } else { "?" }
            ))?;
            let values = value.as_array().ok_or(Error::Json)?;
            require(values.len() <= 100, "publication-page-size")?;
            all.extend(values.iter().cloned());
            if values.len() < 100 {
                return Ok(all);
            }
        }
        Err(Error::Invalid("publication-pagination-limit".into()))
    }
    /// Observe immutable and protected-environment settings twice while preserving inaccessible states.
    pub fn observe_capabilities(
        &self,
        policy: &TrustedPublicationPolicy,
    ) -> Result<CapabilityReport> {
        policy.validate(now()?)?;
        let before = self.capability_snapshot(policy)?;
        let after = self.capability_snapshot(policy)?;
        require(
            before.gates == after.gates && before.evidence == after.evidence,
            "publication-capabilities-changed",
        )?;
        Ok(after)
    }
    /// Snapshot authenticated fixed authority, settings and stable identity; metadata never proves job enforcement.
    fn capability_snapshot(&self, policy: &TrustedPublicationPolicy) -> Result<CapabilityReport> {
        let repo = self.get("")?;
        require(
            repo["id"].as_u64() == Some(policy.policy.repository_id)
                && repo["owner"]["id"].as_u64() == Some(policy.policy.owner_id)
                && repo["full_name"].as_str() == Some(self.repository.as_str())
                && repo["default_branch"].as_str() == Some(policy.policy.default_branch.as_str())
                && repo["fork"].as_bool() == Some(false),
            "publication-repository-substitution",
        )?;
        let mut report = CapabilityReport { observed_at: now()?, repository_id: policy.policy.repository_id, actor_id: None, triggering_actor_id: None,
            gates: BTreeMap::new(), evidence: BTreeMap::new(), limitations: vec![
                "Repository settings do not authenticate current-attempt environment approval or exclusive controller execution.".into(),
                "Local locks do not serialize independent Actions runners; a separately authenticated runner-wide gate is required.".into()] };
        report.evidence.insert(
            "repository".into(),
            ByteIdentity::from_bytes(&serde_json::to_vec(&repo).map_err(|_| Error::Json)?),
        );
        let immutable = self.response("immutable-releases")?;
        let immutable_state = if immutable.status == 200 {
            match io::parse::<Value>(&immutable.bytes)?["enabled"].as_bool() {
                Some(true) => GateState::Enforced,
                Some(false) => GateState::Disabled,
                None => GateState::Error,
            }
        } else {
            unavailable(immutable.status)
        };
        report
            .gates
            .insert("immutable-releases".into(), immutable_state);
        report.evidence.insert(
            "immutable-releases".into(),
            ByteIdentity::from_bytes(&immutable.bytes),
        );
        let environment = self.response(&format!(
            "environments/{}",
            policy.policy.publish_environment
        ))?;
        let environment_state = if environment.status == 200 {
            let value: Value = io::parse(&environment.bytes)?;
            require(
                value["id"].as_u64() == Some(policy.policy.publish_environment_id)
                    && value["name"].as_str() == Some(policy.policy.publish_environment.as_str()),
                "publication-environment-substitution",
            )?;
            let reviewers = value["protection_rules"]
                .as_array()
                .ok_or(Error::Json)?
                .iter()
                .any(|rule| {
                    rule["type"] == "required_reviewers"
                        && rule["prevent_self_review"] == true
                        && rule["reviewers"].as_array().is_some_and(|entries| {
                            !entries.is_empty()
                                && entries.iter().all(|entry| {
                                    entry["type"] == "User"
                                        && entry["reviewer"]["id"].as_u64().is_some_and(|id| {
                                            policy.policy.allowed_approver_ids.contains(&id)
                                        })
                                })
                        })
                });
            if reviewers && value["can_admins_bypass"] == false {
                GateState::Enforced
            } else {
                GateState::Unknown
            }
        } else {
            unavailable(environment.status)
        };
        report
            .gates
            .insert("publish-environment-settings".into(), environment_state);
        report.evidence.insert(
            "publish-environment".into(),
            ByteIdentity::from_bytes(&environment.bytes),
        );
        report.gates.insert(
            "current-attempt-environment-enforcement".into(),
            GateState::Unsupported,
        );
        report
            .gates
            .insert("runner-wide-serialization".into(), GateState::Unsupported);
        Ok(report)
    }
    /// Resolve an existing stable tag to its independently expected source commit; no tag creation or movement exists.
    fn tag_commit(&self, tag: &str) -> Result<(String, String)> {
        let value = self.get(&format!("git/ref/tags/{tag}"))?;
        require(
            value["ref"] == format!("refs/tags/{tag}"),
            "publication-tag-ref-mismatch",
        )?;
        let raw = text(&value["object"], "sha")?.to_owned();
        let mut object = value["object"].clone();
        for _ in 0..4 {
            let sha = text(&object, "sha")?;
            require(
                crate::config::hex_digest(sha, 40),
                "publication-tag-object-digest",
            )?;
            match text(&object, "type")? {
                "commit" => return Ok((raw, sha.to_owned())),
                "tag" => {
                    object = self.get(&format!("git/tags/{sha}"))?["object"].clone();
                }
                _ => return Err(Error::Invalid("publication-tag-object-type".into())),
            }
        }
        Err(Error::Invalid("publication-tag-peel-limit".into()))
    }
    /// Bind actor permissions, exact current run/attempt, protected default branch and source ancestry.
    fn source_gates(
        &self,
        release: &FrozenRelease,
        policy: &TrustedPublicationPolicy,
        report: &mut CapabilityReport,
    ) -> Result<()> {
        let source = &release.plan.inputs.source;
        let (_, commit) = self.tag_commit(&release.plan.tag)?;
        require(commit == source.commit, "publication-tag-source-mismatch")?;
        let branch = self.get(&format!("branches/{}", policy.policy.default_branch))?;
        require(
            branch["protected"] == true && branch["name"] == policy.policy.default_branch,
            "publication-default-branch-unprotected",
        )?;
        let head = text(&branch["commit"], "sha")?;
        require(
            crate::config::hex_digest(head, 40),
            "publication-default-branch-digest",
        )?;
        let comparison = self.get(&format!("compare/{}...{head}", source.commit))?;
        require(
            matches!(comparison["status"].as_str(), Some("ahead" | "identical"))
                && comparison["merge_base_commit"]["sha"] == source.commit,
            "publication-source-not-default-branch-ancestor",
        )?;
        let run = &release.plan.inputs.run;
        let value = self.get(&format!("actions/runs/{}/attempts/{}", run.id, run.attempt))?;
        require(
            value["id"].as_u64() == Some(run.id)
                && value["run_attempt"].as_u64() == Some(run.attempt)
                && value["head_sha"] == source.commit
                && value["head_branch"] == release.plan.tag
                && value["event"] == "push"
                && value["repository"]["id"].as_u64() == Some(policy.policy.repository_id)
                && value["head_repository"]["id"].as_u64() == Some(policy.policy.repository_id)
                && value["head_repository"]["fork"] == false
                && value["status"] == "in_progress",
            "publication-run-substitution-or-unsafe-trigger",
        )?;
        let latest = self.get(&format!("actions/runs/{}", run.id))?;
        require(
            latest["run_attempt"].as_u64() == Some(run.attempt)
                && latest["head_sha"] == source.commit
                && latest["status"] == "in_progress",
            "publication-attempt-no-longer-current",
        )?;
        for key in ["actor", "triggering_actor"] {
            require(
                value[key]["id"]
                    .as_u64()
                    .is_some_and(|id| policy.policy.allowed_actor_ids.contains(&id)),
                "publication-actor-not-approved",
            )?;
            let login = text(&value[key], "login")?;
            require(asset_name(login), "publication-actor-route")?;
            let permission = self.get(&format!("collaborators/{login}/permission"))?;
            require(
                permission["user"]["id"] == value[key]["id"]
                    && matches!(
                        permission["permission"].as_str(),
                        Some("admin" | "write" | "maintain")
                    ),
                "publication-actor-permission-denied",
            )?;
        }
        let workflow = &policy.policy.controller_workflow;
        report.actor_id = value["actor"]["id"].as_u64();
        report.triggering_actor_id = value["triggering_actor"]["id"].as_u64();
        require(
            value["referenced_workflows"]
                .as_array()
                .is_some_and(|workflows| {
                    workflows.iter().any(|entry| {
                        entry["sha"] == workflow.commit
                            && entry["path"].as_str().is_some_and(|path| {
                                path == format!(
                                    "{}/{}@{}",
                                    workflow.repository, workflow.path, workflow.commit
                                )
                            })
                    })
                }),
            "publication-controller-pin-not-observed",
        )?;
        let mut protected = false;
        for summary in self.list("rulesets?includes_parents=true")? {
            let id = summary["id"]
                .as_u64()
                .filter(|id| *id > 0)
                .ok_or(Error::Json)?;
            let rule = self.get(&format!("rulesets/{id}?includes_parents=true"))?;
            let names = &rule["conditions"]["ref_name"];
            let matches = names["include"]
                .as_array()
                .is_some_and(|values| values.iter().any(|v| v == "~ALL" || v == &source.git_ref));
            let empty_excludes = names["exclude"].as_array().is_some_and(Vec::is_empty);
            let no_bypass = rule["bypass_actors"].as_array().is_some_and(Vec::is_empty);
            let rules = rule["rules"].as_array().ok_or(Error::Json)?;
            protected |= rule["target"] == "tag"
                && rule["enforcement"] == "active"
                && matches
                && empty_excludes
                && no_bypass
                && ["deletion", "update"]
                    .iter()
                    .all(|name| rules.iter().any(|entry| entry["type"] == *name));
        }
        report.gates.insert(
            "effective-stable-tag-protection".into(),
            if protected {
                GateState::Enforced
            } else {
                GateState::Unknown
            },
        );
        for name in [
            "stable-source-tag",
            "protected-default-branch",
            "source-ancestry",
            "exact-current-attempt",
            "actor-permission",
            "controller-workflow-pin",
        ] {
            report.gates.insert(name.into(), GateState::Enforced);
        }
        self.observe_deployment_gates(release, policy, report)?;
        report.evidence.insert(
            "current-run".into(),
            ByteIdentity::from_bytes(&serde_json::to_vec(&value).map_err(|_| Error::Json)?),
        );
        Ok(())
    }
    /// Observe the pinned controller's attempt-bound deployment and its run-scoped approval.
    /// Fixed GET routes only: `deployments?environment=…`, `deployments/{id}/statuses`,
    /// `actions/runs/{id}/approvals`. The settings-only snapshot keeps both gates Unsupported;
    /// genuine enforcement is observable here because the frozen release carries run/attempt identity.
    fn observe_deployment_gates(
        &self,
        release: &FrozenRelease,
        policy: &TrustedPublicationPolicy,
        report: &mut CapabilityReport,
    ) -> Result<()> {
        let env = &policy.policy.publish_environment;
        let run = &release.plan.inputs.run;
        let expected = DeploymentExpectation {
            deployment_id: self.writer.as_ref().map(|writer| writer.deployment_id),
            run_id: run.id,
            run_attempt: run.attempt,
            source_commit: &release.plan.inputs.source.commit,
            environment: env,
            environment_id: policy.policy.publish_environment_id,
            approvers: &policy.policy.allowed_approver_ids,
            actor: report.actor_id,
            triggering_actor: report.triggering_actor_id,
        };
        let listing = self.response(&format!(
            "deployments?environment={env}&per_page=100&page=1"
        ))?;
        report.evidence.insert(
            "deployment-listing".into(),
            ByteIdentity::from_bytes(&listing.bytes),
        );
        let deployments: Vec<Value> = if listing.status == 200 {
            let page: Vec<Value> = io::parse(&listing.bytes)?;
            require(page.len() <= 100, "publication-page-size")?;
            // Fail closed on truncation: a second page may hide a competing active deployment.
            if page.len() == 100 {
                let next = self.response(&format!(
                    "deployments?environment={env}&per_page=100&page=2"
                ))?;
                report.evidence.insert(
                    "deployment-listing-page-2".into(),
                    ByteIdentity::from_bytes(&next.bytes),
                );
                let more: Vec<Value> = if next.status == 200 {
                    io::parse(&next.bytes)?
                } else {
                    Vec::new()
                };
                if !more.is_empty() || next.status != 200 {
                    report.gates.insert(
                        "current-attempt-environment-enforcement".into(),
                        GateState::Unknown,
                    );
                    report
                        .gates
                        .insert("runner-wide-serialization".into(), GateState::Unknown);
                    return Ok(());
                }
            }
            page
        } else {
            let state = unavailable(listing.status);
            report
                .gates
                .insert("current-attempt-environment-enforcement".into(), state);
            report
                .gates
                .insert("runner-wide-serialization".into(), state);
            return Ok(());
        };
        // Fetch every candidate's latest status for both gates' active checks. Status IDs are
        // monotonic, so select the newest by ID rather than relying on provider list ordering.
        let mut latest_status_map: BTreeMap<u64, Value> = BTreeMap::new();
        let mut status_unavailable: Option<u16> = None;
        let mut status_truncated = false;
        for deployment in &deployments {
            if deployment["environment"].as_str() != Some(env.as_str()) {
                continue;
            }
            let id = provider_id(deployment).ok_or(Error::Json)?;
            let response =
                self.response(&format!("deployments/{id}/statuses?per_page=100&page=1"))?;
            report.evidence.insert(
                format!("deployment-status-{id}"),
                ByteIdentity::from_bytes(&response.bytes),
            );
            if response.status == 200 {
                let statuses: Vec<Value> = io::parse(&response.bytes)?;
                require(statuses.len() <= 100, "publication-page-size")?;
                // A full page may hide a newer status; fail closed rather than guess the latest.
                status_truncated |= statuses.len() == 100;
                latest_status_map.insert(id, latest_status(statuses)?);
            } else {
                // Min keeps the aggregate independent of provider iteration order across the two checks.
                status_unavailable =
                    Some(status_unavailable.map_or(response.status, |s| s.min(response.status)));
            }
        }
        let approvals_response = self.response(&format!("actions/runs/{}/approvals", run.id))?;
        report.evidence.insert(
            "run-approvals".into(),
            ByteIdentity::from_bytes(&approvals_response.bytes),
        );
        let approvals: Vec<Value> = if approvals_response.status == 200 {
            io::parse(&approvals_response.bytes)?
        } else {
            Vec::new()
        };
        let (enforcement, serialization) = finalize_deployment_gates(
            deployment_gate_states(&deployments, &latest_status_map, &approvals, &expected),
            status_unavailable,
            status_truncated,
            approvals_response.status,
        );
        report.gates.insert(
            "current-attempt-environment-enforcement".into(),
            enforcement,
        );
        report
            .gates
            .insert("runner-wide-serialization".into(), serialization);
        Ok(())
    }
    /// Issue only compiled create/upload/publish operations, after the controller's private approval/gate boundary.
    fn write(
        &self,
        method: &str,
        endpoint: String,
        body: &[u8],
        binary: bool,
        guard: &WriteGuard<'_>,
    ) -> Result<Vec<u8>> {
        // Refuse a read-only client before staging any body bytes on disk.
        require(self.writer.is_some(), "read-only-publication-client")?;
        let mut input = tempfile::NamedTempFile::new_in(self.workspace.path())?;
        input.write_all(body)?;
        self.write_input(method, endpoint, input, binary, guard)
    }

    fn write_input(
        &self,
        method: &str,
        endpoint: String,
        input: tempfile::NamedTempFile,
        binary: bool,
        guard: &WriteGuard<'_>,
    ) -> Result<Vec<u8>> {
        let mut command = self.writer_command(method)?;
        input.as_file().sync_all()?;
        let args = vec![
            "api".into(),
            endpoint,
            "--method".into(),
            method.into(),
            "--input".into(),
            input.path().to_string_lossy().into_owned(),
            "-H".into(),
            if binary {
                "Content-Type: application/octet-stream".into()
            } else {
                "Content-Type: application/json".into()
            },
            "-H".into(),
            "X-GitHub-Api-Version: 2026-03-10".into(),
        ];
        command.args(args);
        self.check_snapshots()?;
        guard.validate()?;
        let (success, bytes) =
            sigstore::run_process_status(command, Self::limits(4 * 1024 * 1024))?;
        require(success, "publication-write-outcome-ambiguous")?;
        Ok(bytes)
    }
    /// Parse a release and independently list its complete exact asset set by authenticated release ID.
    fn parse_release(&self, value: &Value) -> Result<RemoteRelease> {
        let id = value["id"].as_u64().filter(|v| *v > 0).ok_or(Error::Json)?;
        let assets = self
            .list(&format!("releases/{id}/assets"))?
            .iter()
            .map(parse_asset)
            .collect::<Result<Vec<_>>>()?;
        Ok(RemoteRelease {
            id,
            tag: text(value, "tag_name")?.into(),
            target: text(value, "target_commitish")?.into(),
            author: value["author"]["id"].as_u64().ok_or(Error::Json)?,
            body: text(value, "body")?.into(),
            draft: value["draft"].as_bool().ok_or(Error::Json)?,
            immutable: value["immutable"].as_bool().ok_or(Error::Json)?,
            prerelease: value["prerelease"].as_bool().ok_or(Error::Json)?,
            assets,
        })
    }
}

impl Backend for NativeGithub {
    /// Authenticate mutable prerequisites twice; unsupported current-attempt enforcement always blocks writes.
    fn check(
        &mut self,
        release: &FrozenRelease,
        policy: &TrustedPublicationPolicy,
    ) -> Result<CapabilityReport> {
        let observe = || -> Result<CapabilityReport> {
            policy.validate(now()?)?;
            let mut report = self.capability_snapshot(policy)?;
            self.source_gates(release, policy, &mut report)?;
            Ok(report)
        };
        let before = self.observations.load(Ordering::Relaxed);
        let report = observe()?;
        let after = observe()?;
        require(
            report.gates == after.gates && report.evidence == after.evidence,
            "publication-prerequisites-changed",
        )?;
        self.preflight_reads = self.observations.load(Ordering::Relaxed) - before;
        Ok(after)
    }
    /// Refuse every existing release for a tag unless a matching protected journal already owns its exact ID.
    fn releases_for_tag(&mut self, tag: &str) -> Result<Vec<RemoteRelease>> {
        self.list("releases")?
            .iter()
            .filter(|value| value["tag_name"] == tag)
            .map(|value| self.parse_release(value))
            .collect()
    }
    /// Read an exact journal-owned release ID without falling back to a moving tag or latest release.
    fn release(&mut self, id: u64) -> Result<RemoteRelease> {
        self.parse_release(&self.get(&format!("releases/{id}"))?)
    }
    /// Create a draft for an already existing verified tag with a fixed ownership marker and source commit.
    fn create(
        &mut self,
        release: &FrozenRelease,
        body: &str,
        guard: &WriteGuard<'_>,
    ) -> Result<RemoteRelease> {
        stage_budget(
            release.plan.assets.len() as u64,
            self.preflight_reads,
            self.observations.load(Ordering::Relaxed),
        )?;
        let bytes = self.write("POST", format!("repos/{}/releases", self.repository), &serde_json::to_vec(&json!({"tag_name":release.plan.tag,
            "target_commitish":release.plan.inputs.source.commit, "name":release.plan.tag, "body":body, "draft":true,
            "prerelease":false, "generate_release_notes":false, "make_latest":"false"})).map_err(|_| Error::Json)?, false, guard)?;
        self.parse_release(&io::parse::<Value>(&bytes)?)
    }
    /// Upload a frozen file through the fixed upload authority; never use clobber, provider URLs or deletion.
    fn upload(
        &mut self,
        id: u64,
        name: &str,
        path: &Path,
        guard: &WriteGuard<'_>,
    ) -> Result<RemoteAsset> {
        require(asset_name(name) && id > 0, "publication-upload-route")?;
        let mut input = tempfile::NamedTempFile::new_in(self.workspace.path())?;
        let identity = io::stream_into(path, 1024 * 1024 * 1024, input.as_file_mut())?;
        let result = self.write_input(
            "POST",
            format!(
                "https://uploads.github.com/repos/{}/releases/{id}/assets?name={name}",
                self.repository
            ),
            input,
            true,
            guard,
        )?;
        let asset = parse_asset(&io::parse::<Value>(&result)?)?;
        require(
            asset.name == name && asset.bytes == identity,
            "publication-upload-result-substitution",
        )?;
        Ok(asset)
    }
    /// Download bounded inert bytes by exact asset ID with native authenticated content negotiation.
    fn download(&mut self, id: u64, maximum: u64) -> Result<Vec<u8>> {
        let args = vec![
            "api".into(),
            format!("repos/{}/releases/assets/{id}", self.repository),
            "--method".into(),
            "GET".into(),
            "-H".into(),
            "Accept: application/octet-stream".into(),
            "-H".into(),
            "X-GitHub-Api-Version: 2026-03-10".into(),
        ];
        let (success, bytes) =
            self.command(&args, usize::try_from(maximum).map_err(|_| Error::Json)?)?;
        require(success, "publication-served-byte-download-failed")?;
        Ok(bytes)
    }
    /// Publish only an existing journal-owned ID; never create a tag or replace release assets.
    fn publish(&mut self, id: u64, guard: &WriteGuard<'_>) -> Result<()> {
        self.write(
            "PATCH",
            format!("repos/{}/releases/{id}", self.repository),
            b"{\"draft\":false,\"make_latest\":\"false\"}",
            false,
            guard,
        )?;
        Ok(())
    }
    /// Run pinned genuine cryptographic verification against the separate approved root and exact signed statement.
    fn verify_attestation(
        &mut self,
        release: &FrozenRelease,
        served: &DraftVerification,
    ) -> Result<()> {
        let (raw_ref, commit) = self.tag_commit(&release.plan.tag)?;
        require(
            commit == release.plan.inputs.source.commit,
            "published-tag-source-changed",
        )?;
        let args = vec![
            "release".into(),
            "verify".into(),
            release.plan.tag.clone(),
            "--repo".into(),
            self.repository.clone(),
            "--format".into(),
            "json".into(),
            "--custom-trusted-root".into(),
            self.root.to_string_lossy().into_owned(),
        ];
        let (success, bytes) = self.command(&args, 4 * 1024 * 1024)?;
        require(
            success,
            "published-release-attestation-authentication-failed",
        )?;
        let value: Value = io::parse(&bytes)?;
        validate_attestation_result(
            &value,
            release,
            served,
            &raw_ref,
            self.repository_id,
            self.owner_id,
        )?;
        for name in release.plan.assets.keys() {
            let path = release.asset_path(name)?;
            let args = vec![
                "release".into(),
                "verify-asset".into(),
                release.plan.tag.clone(),
                path.to_string_lossy().into_owned(),
                "--repo".into(),
                self.repository.clone(),
                "--format".into(),
                "json".into(),
                "--custom-trusted-root".into(),
                self.root.to_string_lossy().into_owned(),
            ];
            let (success, bytes) = self.command(&args, 4 * 1024 * 1024)?;
            require(success, "published-release-asset-attestation-failed")?;
            validate_attestation_result(
                &io::parse(&bytes)?,
                release,
                served,
                &raw_ref,
                self.repository_id,
                self.owner_id,
            )?;
        }
        Ok(())
    }
}

struct Response {
    status: u16,
    bytes: Vec<u8>,
}
impl Response {
    /// Parse native CLI included headers without trusting reflected provider error text or redirects.
    fn parse(success: bool, bytes: &[u8]) -> Result<Self> {
        let boundary = bytes
            .windows(4)
            .position(|v| v == b"\r\n\r\n")
            .map(|i| (i, 4))
            .or_else(|| bytes.windows(2).position(|v| v == b"\n\n").map(|i| (i, 2)))
            .ok_or(Error::Json)?;
        require(boundary.0 <= 65536, "publication-http-header-limit")?;
        let headers = std::str::from_utf8(&bytes[..boundary.0]).map_err(|_| Error::Json)?;
        let first = headers.lines().next().ok_or(Error::Json)?;
        require(
            first.starts_with("HTTP/"),
            "publication-http-status-missing",
        )?;
        let status: u16 = first
            .split_whitespace()
            .nth(1)
            .ok_or(Error::Json)?
            .parse()
            .map_err(|_| Error::Json)?;
        require(
            (100..=599).contains(&status) && success == (200..=299).contains(&status),
            "publication-http-exit-status-mismatch",
        )?;
        Ok(Self {
            status,
            bytes: bytes[boundary.0 + boundary.1..].to_vec(),
        })
    }
}
/// Fuzz-only hook: `Response::parse` is private to this module.
#[cfg(feature = "fuzzing")]
pub(crate) fn fuzz_response(success: bool, bytes: &[u8]) -> bool {
    Response::parse(success, bytes).is_ok()
}
/// Preserve ambiguous 403 authorization/throttle semantics instead of reflecting provider messages.
fn unavailable(status: u16) -> GateState {
    match status {
        401 => GateState::Denied,
        403 | 404 => GateState::Unknown,
        410 => GateState::Unsupported,
        _ => GateState::Error,
    }
}

/// Deployment and status IDs must be positive integers in the controller's provider ID range.
fn provider_id(row: &Value) -> Option<u64> {
    row["id"]
        .as_u64()
        .filter(|&id| id > 0 && id <= i64::MAX as u64)
}

/// Invalid or tied status IDs make the newest state ambiguous, even if one entry appears active.
fn latest_status(statuses: Vec<Value>) -> Result<Value> {
    let mut seen = BTreeSet::new();
    let mut latest = Value::Null;
    let mut newest = 0;
    for status in statuses {
        let id = provider_id(&status).ok_or(Error::Json)?;
        require(seen.insert(id), "publication-duplicate-deployment-status")?;
        if id > newest {
            latest = status;
            newest = id;
        }
    }
    Ok(latest)
}

/// Require the pinned controller bot on both the deployment and its current status.
fn actions_bot(row: &Value) -> bool {
    row["creator"]["login"] == "github-actions[bot]" && row["creator"]["type"] == "Bot"
}

/// Deployment status states that no longer hold the environment; anything else is still active.
fn terminal_deployment_status(state: &str) -> bool {
    matches!(state, "error" | "failure" | "inactive" | "success")
}

/// Independent frozen-release and policy expectations; provider records never supply these.
pub(super) struct DeploymentExpectation<'a> {
    pub(super) deployment_id: Option<u64>,
    pub(super) run_id: u64,
    pub(super) run_attempt: u64,
    pub(super) source_commit: &'a str,
    pub(super) environment: &'a str,
    pub(super) environment_id: u64,
    pub(super) approvers: &'a BTreeSet<u64>,
    pub(super) actor: Option<u64>,
    pub(super) triggering_actor: Option<u64>,
}

/// Never upgrade an unavailable observation into a positive gate state.
fn worse_state(current: GateState, observed: GateState) -> GateState {
    if current == GateState::Enforced {
        observed
    } else {
        current
    }
}

/// Compose the pure gate decision with observation availability. A failed or truncated status read
/// can never upgrade a gate; the run-scoped approvals read is the enforcement evidence and its HTTP
/// availability maps directly (401 denied, ambiguous 403/404 unknown, 410 unsupported, other explicit).
/// Deterministic so the controller's two observations compare equal.
pub(super) fn finalize_deployment_gates(
    base: (GateState, GateState),
    status_unavailable: Option<u16>,
    status_truncated: bool,
    approvals_status: u16,
) -> (GateState, GateState) {
    let (mut enforcement, mut serialization) = base;
    if let Some(status) = status_unavailable {
        let state = unavailable(status);
        enforcement = worse_state(enforcement, state);
        serialization = worse_state(serialization, state);
    }
    if status_truncated {
        enforcement = worse_state(enforcement, GateState::Unknown);
        serialization = worse_state(serialization, GateState::Unknown);
    }
    if approvals_status != 200 {
        enforcement = unavailable(approvals_status);
    }
    (enforcement, serialization)
}

/// Other jobs may have reviews on this run. Exactly one review may reference the publish environment.
fn approved_for_environment(approvals: &[Value], expected: &DeploymentExpectation<'_>) -> bool {
    let mut approved = false;
    for entry in approvals {
        let Some(environments) = entry["environments"].as_array() else {
            return false;
        };
        for environment in environments {
            let by_id = environment["id"].as_u64() == Some(expected.environment_id);
            let by_name = environment["name"].as_str() == Some(expected.environment);
            if !by_id && !by_name {
                continue;
            }
            let Some(id) = entry["user"]["id"].as_u64() else {
                return false;
            };
            if approved
                || !by_id
                || !by_name
                || entry["state"] != "approved"
                || !expected.approvers.contains(&id)
                || Some(id) == expected.actor
                || Some(id) == expected.triggering_actor
            {
                return false;
            }
            approved = true;
        }
    }
    approved
}

/// Pure deployment gate decision over already-fetched observations; no I/O. The trusted pinned
/// controller writes one attempt-bound deployment before any publication write; the adapter only
/// confirms it is the sole active deployment for the environment and independently approved by a
/// non-triggering reviewer. Residual trust: a write-access actor inside the protected-workflow
/// boundary could forge a deployment, and the run-scoped approvals API binds the attempt only
/// through the workflow-written payload, not an atomic compare-and-swap.
pub(super) fn deployment_gate_states(
    deployments: &[Value],
    latest_status_map: &BTreeMap<u64, Value>,
    approvals: &[Value],
    expected: &DeploymentExpectation<'_>,
) -> (GateState, GateState) {
    let unknown = (GateState::Unknown, GateState::Unknown);
    // Inspection can confirm an empty second page; mutations require the controller's single partial page.
    if deployments.len() > 100 || (expected.deployment_id.is_some() && deployments.len() == 100) {
        return unknown;
    }
    let mut bound = false;
    let mut seen = BTreeSet::new();
    let mut active_count = 0usize;
    for deployment in deployments {
        let Some(id) = provider_id(deployment) else {
            return unknown;
        };
        if !seen.insert(id) || deployment["environment"].as_str() != Some(expected.environment) {
            return unknown;
        }
        let latest = latest_status_map.get(&id);
        // A deployment without any observed status still holds the environment; absence is active.
        if latest
            .and_then(|row| row["state"].as_str())
            .is_none_or(|state| !terminal_deployment_status(state))
        {
            active_count += 1;
        }
        let payload = &deployment["payload"];
        let Some(fields) = payload.as_object() else {
            return unknown;
        };
        if payload["armorer_run_id"].as_u64() != Some(expected.run_id) {
            continue;
        }
        let Some(latest) = latest else { return unknown };
        // No second binding for this run, even if a previous attempt was marked terminal.
        if bound
            || expected.deployment_id.is_some_and(|owned| owned != id)
            || deployment["sha"].as_str() != Some(expected.source_commit)
            || !actions_bot(deployment)
            || fields.len() != 3
            || payload["armorer_run_attempt"].as_u64() != Some(expected.run_attempt)
            || payload["armorer_source_commit"].as_str() != Some(expected.source_commit)
            || provider_id(latest).is_none()
            || latest["state"] != "in_progress"
            || !actions_bot(latest)
        {
            return unknown;
        }
        bound = true;
    }
    if !bound {
        return unknown;
    }
    let serialization = if active_count == 1 {
        GateState::Enforced
    } else {
        GateState::Unknown
    };
    let enforcement = if approved_for_environment(approvals, expected) {
        GateState::Enforced
    } else {
        GateState::Unknown
    };
    (enforcement, serialization)
}
/// Require a bounded string from an authenticated native response without returning untrusted diagnostics.
fn text<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    value[key]
        .as_str()
        .filter(|v| v.len() <= 8192)
        .ok_or(Error::Json)
}
/// Bind uploaded native metadata to a nonempty bounded exact identity; null digests never receive partial credit.
fn parse_asset(value: &Value) -> Result<RemoteAsset> {
    let name = text(value, "name")?;
    require(
        asset_name(name) && value["state"] == "uploaded",
        "publication-asset-metadata",
    )?;
    let bytes = ByteIdentity {
        sha256: text(value, "digest")?
            .strip_prefix("sha256:")
            .ok_or(Error::Json)?
            .into(),
        size: value["size"].as_u64().ok_or(Error::Json)?,
    };
    bytes.validate()?;
    Ok(RemoteAsset {
        id: value["id"]
            .as_u64()
            .filter(|id| *id > 0)
            .ok_or(Error::Json)?,
        name: name.into(),
        bytes,
        uploader: value["uploader"]["id"]
            .as_u64()
            .filter(|id| *id > 0)
            .ok_or(Error::Json)?,
    })
}
/// Require actual verified v0.2 identity, the exact signed payload and a complete one-to-one subject set.
fn validate_attestation_result(
    value: &Value,
    release: &FrozenRelease,
    served: &DraftVerification,
    tag_object: &str,
    repository_id: u64,
    owner_id: u64,
) -> Result<()> {
    let result = &value["verificationResult"];
    require(
        result["mediaType"] == "application/vnd.dev.sigstore.verificationresult+json;version=0.1"
            && result["signature"]["certificate"]["subjectAlternativeName"]
                == "https://dotcom.releases.github.com"
            && result["verifiedTimestamps"]
                .as_array()
                .is_some_and(|items| !items.is_empty()),
        "release-attestation-verification-result-missing",
    )?;
    let payload = value["attestation"]["bundle"]["dsseEnvelope"]["payload"]
        .as_str()
        .ok_or(Error::Json)?;
    require(
        payload.len() <= 4 * 1024 * 1024,
        "release-attestation-payload-limit",
    )?;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(payload)
        .map_err(|_| Error::Json)?;
    let statement: Value = io::parse(&decoded)?;
    require(
        statement == result["statement"]
            && statement["_type"] == "https://in-toto.io/Statement/v1"
            && statement["predicateType"] == "https://in-toto.io/attestation/release/v0.2",
        "release-attestation-signed-statement-mismatch",
    )?;
    let purl = format!(
        "pkg:github/{}@{}",
        release.plan.inputs.source.repository, release.plan.tag
    );
    let predicate = &statement["predicate"];
    let release_id_text = served.release_id.to_string();
    let repository_id_text = repository_id.to_string();
    let owner_id_text = owner_id.to_string();
    require(
        predicate["tag"] == release.plan.tag
            && predicate["repository"] == release.plan.inputs.source.repository
            && predicate["purl"] == purl
            && predicate["databaseId"].as_str() == Some(release_id_text.as_str())
            && predicate["repositoryId"].as_str() == Some(repository_id_text.as_str())
            && predicate["packageId"].as_str() == Some(repository_id_text.as_str())
            && predicate["ownerId"].as_str() == Some(owner_id_text.as_str()),
        "release-attestation-identity-mismatch",
    )?;
    let subjects = statement["subject"].as_array().ok_or(Error::Json)?;
    require(
        subjects.len() == release.plan.assets.len() + 1,
        "release-attestation-subject-set-mismatch",
    )?;
    let mut names = BTreeSet::new();
    let mut source_count = 0;
    for subject in subjects {
        if subject["uri"] == purl {
            require(
                subject["digest"] == json!({"sha1":tag_object}),
                "release-attestation-tag-object-mismatch",
            )?;
            source_count += 1;
        } else {
            let name = text(subject, "name")?;
            let asset = release.plan.assets.get(name).ok_or(Error::Json)?;
            require(
                names.insert(name) && subject["digest"] == json!({"sha256":asset.sha256}),
                "release-attestation-asset-mismatch",
            )?;
        }
    }
    require(
        source_count == 1 && names.len() == release.plan.assets.len(),
        "release-attestation-incomplete",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Read retained genuine output solely for post-cryptographic consistency tests.
    fn fixture() -> (Value, FrozenRelease, DraftVerification) {
        let value: Value = io::parse(include_bytes!(
            "../../../tests/fixtures/release-attestation-v02/verified-cli-release.json"
        ))
        .unwrap();
        let statement = &value["verificationResult"]["statement"];
        let assets = statement["subject"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|subject| {
                subject["name"].as_str().map(|name| {
                    (
                        name.to_owned(),
                        ByteIdentity {
                            sha256: subject["digest"]["sha256"].as_str().unwrap().into(),
                            size: 1,
                        },
                    )
                })
            })
            .collect::<BTreeMap<_, _>>();
        // The static baseline is independent of a newly verified candidate. Sizes here are synthetic:
        // this parser test does not authenticate asset bytes or construct a production FrozenRelease.
        let inputs: InputIdentity = serde_json::from_value(json!({"source":{"repository":"cli/cli","commit":"fc4b137cdef0a6bd28fd461b7cf9c84a5812a8cd","git_ref":"refs/tags/v2.102.0"},
            "config_sha256":"a".repeat(64),"lock_sha256":"b".repeat(64),"cargo_lock_sha256":"c".repeat(64),"runtime":{"sha256":"d".repeat(64),"size":1},"runtime_version":"0.1.0",
            "run":{"id":1,"attempt":1,"workflow":{"repository":"cli/cli","path":".github/workflows/release.yml","commit":"fc4b137cdef0a6bd28fd461b7cf9c84a5812a8cd"}}})).unwrap();
        let plan = PublicationPlan {
            schema_version: 1,
            context: ByteIdentity::from_bytes(b"test context"),
            policy: ByteIdentity::from_bytes(b"test policy"),
            inputs,
            tag: "v2.102.0".into(),
            assets,
        };
        let frozen = FrozenRelease {
            workspace: private_workspace("armorer-release-statement-test-").unwrap(),
            identity: ByteIdentity::from_bytes(&serde_json::to_vec(&plan).unwrap()),
            plan,
        };
        let served = DraftVerification {
            release_id: 399674740,
            receipt: ByteIdentity::from_bytes(b"test served receipt"),
            assets: BTreeMap::new(),
        };
        (value, frozen, served)
    }
    /// Bind the official static tag, repository, owner and release IDs after actual native cryptography.
    fn check(value: &Value, frozen: &FrozenRelease, served: &DraftVerification) -> Result<()> {
        validate_attestation_result(
            value,
            frozen,
            served,
            "fc4b137cdef0a6bd28fd461b7cf9c84a5812a8cd",
            212613049,
            59704711,
        )
    }
    /// Keep a modified payload and result consistent to exercise the independent identity layer only.
    fn update_payload(value: &mut Value) {
        value["attestation"]["bundle"]["dsseEnvelope"]["payload"] =
            base64::engine::general_purpose::STANDARD
                .encode(serde_json::to_vec(&value["verificationResult"]["statement"]).unwrap())
                .into();
    }
    #[test]
    /// A genuine retained result must bind every exact release and subject identity, with no extra assets.
    fn release_attestation_requires_exact_v02_signed_subject_and_provider_ids() {
        let (original, frozen, served) = fixture();
        assert!(check(&original, &frozen, &served).is_ok());
        for key in [
            "databaseId",
            "ownerId",
            "repositoryId",
            "packageId",
            "repository",
            "purl",
            "tag",
        ] {
            let mut value = original.clone();
            value["verificationResult"]["statement"]["predicate"][key] = "other".into();
            update_payload(&mut value);
            assert!(check(&value, &frozen, &served).is_err(), "{key}");
        }
        for case in 0..6 {
            let mut value = original.clone();
            let s = &mut value["verificationResult"]["statement"];
            match case {
                0 => s["predicateType"] = "https://in-toto.io/attestation/release/v0.1".into(),
                1 => {
                    s["subject"].as_array_mut().unwrap().pop();
                }
                2 => {
                    let extra = s["subject"][1].clone();
                    s["subject"].as_array_mut().unwrap().push(extra);
                }
                3 => s["subject"][1]["digest"]["sha256"] = "f".repeat(64).into(),
                4 => s["subject"][0]["digest"]["sha1"] = "f".repeat(40).into(),
                _ => s["subject"][1]["name"] = "other.tar.gz".into(),
            };
            update_payload(&mut value);
            assert!(check(&value, &frozen, &served).is_err());
        }
    }
    #[cfg(unix)]
    #[test]
    fn streamed_upload_identity_matches_buffered_identity_and_size_gate() {
        let work = private_workspace("armorer-upload-stream-").unwrap();
        let asset = work.path().join("asset.bin");
        let block = 64 * 1024;
        for size in [block, 2 * block, 2 * block + 1] {
            let bytes: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            fs::write(&asset, &bytes).unwrap();
            let mut input = tempfile::NamedTempFile::new_in(work.path()).unwrap();
            let identity = io::stream_into(&asset, size, input.as_file_mut()).unwrap();
            input.as_file().sync_all().unwrap();
            assert_eq!(identity, ByteIdentity::from_bytes(&bytes));
            assert_eq!(fs::read(input.path()).unwrap(), bytes);
            let mut rejected = tempfile::NamedTempFile::new_in(work.path()).unwrap();
            let error = io::stream_into(&asset, size - 1, rejected.as_file_mut()).unwrap_err();
            assert!(
                matches!(error, Error::Invalid(code) if code == "verification-input-type-or-size")
            );
            assert_eq!(rejected.as_file().metadata().unwrap().len(), 0);
        }
    }

    #[test]
    /// Exit status or an unsigned lookalike statement cannot substitute for verified result, SAN and timestamps.
    fn missing_crypto_result_wrong_san_and_unsigned_result_rejected() {
        let (original, frozen, served) = fixture();
        for case in 0..4 {
            let mut v = original.clone();
            match case {
                0 => v["verificationResult"] = Value::Null,
                1 => {
                    v["verificationResult"]["signature"]["certificate"]["subjectAlternativeName"] =
                        "https://other.example".into()
                }
                2 => v["verificationResult"]["verifiedTimestamps"] = json!([]),
                _ => v["verificationResult"]["statement"]["predicate"]["tag"] = "v9.9.9".into(),
            };
            assert!(check(&v, &frozen, &served).is_err());
        }
    }
    #[test]
    /// Inspect the child environments without invoking a provider or reading ambient credentials.
    fn observer_and_mutations_have_disjoint_authentication_and_budgets() {
        let workspace = private_workspace("armorer-offline-auth-").unwrap();
        let home = workspace.path().join("observer");
        let mut client = NativeGithub {
            executable: workspace.path().join("gh"),
            root: workspace.path().join("root"),
            root_identity: ByteIdentity::from_bytes(b"root"),
            repository: "owner/repo".into(),
            observer: Credential::Home(home.clone()),
            observations: AtomicU64::new(MAX_OBSERVATIONS - 1),
            preflight_reads: 0,
            writer: None,
            repository_id: 1,
            owner_id: 2,
            workspace,
        };
        for method in ["POST", "PATCH"] {
            assert!(client.writer_command(method).is_err());
        }
        client.writer = Some(Writer {
            credential: Credential::Token("inert-marker".into()),
            deployment_id: 7,
            mutations: AtomicU64::new(MAX_MUTATIONS - 1),
        });
        let read = client.observer_command().unwrap();
        let env: BTreeMap<_, _> = read.get_envs().collect();
        assert_eq!(env[std::ffi::OsStr::new("HOME")], Some(home.as_os_str()));
        for name in ["GH_TOKEN", "GITHUB_TOKEN", "GH_CONFIG_DIR"] {
            assert!(!env.contains_key(std::ffi::OsStr::new(name)));
        }
        assert!(client.observer_command().is_err());
        assert!(client.writer_command("GET").is_err());
        let write = client.writer_command("PATCH").unwrap();
        let env: BTreeMap<_, _> = write.get_envs().collect();
        assert_eq!(
            env[std::ffi::OsStr::new("HOME")],
            Some(client.workspace.path().as_os_str())
        );
        assert_eq!(
            env[std::ffi::OsStr::new("GH_CONFIG_DIR")],
            Some(client.workspace.path().join("config").as_os_str())
        );
        assert_eq!(
            env[std::ffi::OsStr::new("GH_TOKEN")],
            Some(std::ffi::OsStr::new("inert-marker"))
        );
        assert!(client.writer_command("POST").is_err());
    }

    #[test]
    fn draft_admission_prices_history_and_full_asset_pages_before_writing() {
        assert!(stage_budget(28, 30, 61).is_ok());
        assert!(stage_budget(28, 110, 221).is_err());
        assert!(stage_budget(110, 26, 53).is_err());
        // 100 assets need a second page even when it is empty.
        assert!(stage_budget(100, 24, 190).is_ok());
        assert!(stage_budget(100, 24, 191).is_err());
    }

    #[test]
    /// The newest status wins independently of provider order; malformed and conflicting IDs cannot be ignored.
    fn latest_deployment_status_rejects_ambiguous_order() {
        let active = json!({"id":8,"state":"in_progress"});
        let closed = json!({"id":9,"state":"inactive"});
        assert_eq!(
            latest_status(vec![closed.clone(), active.clone()]).unwrap(),
            closed
        );
        for other in [
            json!({"state":"inactive"}),
            json!({"id":8,"state":"inactive"}),
            json!({"id":0,"state":"inactive"}),
        ] {
            assert!(latest_status(vec![active.clone(), other]).is_err());
        }
    }

    #[test]
    /// A replacement with an identical attempt payload, a pending lease or a forged status is not ownership.
    fn mutations_require_original_deployment_and_bot_in_progress_status() {
        let approvers = BTreeSet::from([9]);
        let expected = DeploymentExpectation {
            deployment_id: Some(11),
            run_id: 1,
            run_attempt: 1,
            source_commit: "a",
            environment: "publish",
            environment_id: 7,
            approvers: &approvers,
            actor: Some(1),
            triggering_actor: Some(1),
        };
        let bot = json!({"login":"github-actions[bot]","type":"Bot"});
        let active = json!({"id":10,"state":"in_progress","creator":bot});
        let approval =
            json!({"state":"approved","environments":[{"id":7,"name":"publish"}],"user":{"id":9}});
        let decide = |id: u64, status: &Value, approvals: &[Value]| {
            let bound = json!({"id":id,"environment":"publish","sha":"a","creator":bot,
                "payload":{"armorer_run_id":1,"armorer_run_attempt":1,"armorer_source_commit":"a"}});
            deployment_gate_states(
                &[bound],
                &BTreeMap::from([(id, status.clone())]),
                approvals,
                &expected,
            )
        };
        let approved = std::slice::from_ref(&approval);
        let blocked = (GateState::Unknown, GateState::Unknown);
        assert_eq!(decide(12, &active, approved), blocked);
        for status in [
            json!({"id":10,"state":"in_progress"}),
            json!({"id":10,"state":"in_progress","creator":{"login":"human","type":"Bot"}}),
            json!({"id":10,"state":"in_progress","creator":{"login":"github-actions[bot]","type":"User"}}),
            json!({"id":10,"state":"queued","creator":bot}),
            json!({"id":10,"state":"pending","creator":bot}),
            json!({"id":10,"state":"unrecognized","creator":bot}),
        ] {
            assert_eq!(decide(11, &status, approved), blocked);
        }
        let signing =
            json!({"state":"approved","environments":[{"id":6,"name":"signing"}],"user":{"id":9}});
        assert_eq!(
            decide(11, &active, &[signing, approval.clone()]),
            (GateState::Enforced, GateState::Enforced)
        );
        for conflict in [
            json!({"state":"rejected","environments":[{"id":7,"name":"publish"}]}),
            json!({"state":"approved","environments":[{"id":6,"name":"publish"}]}),
            json!({"state":"approved","environments":[{"id":7,"name":"other"}]}),
            approval.clone(),
        ] {
            assert_eq!(
                decide(11, &active, &[approval.clone(), conflict]),
                (GateState::Unknown, GateState::Enforced)
            );
        }
    }

    #[test]
    /// A deployment with no observed status still holds the environment; absence never means inactive.
    fn statusless_deployments_count_as_active_for_serialization() {
        let approvers = BTreeSet::from([9]);
        let expected = DeploymentExpectation {
            deployment_id: None,
            run_id: 1,
            run_attempt: 1,
            source_commit: "a",
            environment: "publish",
            environment_id: 7,
            approvers: &approvers,
            actor: Some(1),
            triggering_actor: Some(1),
        };
        let bound = json!({"id":1,"environment":"publish","sha":"a",
            "creator":{"login":"github-actions[bot]","type":"Bot"},
            "payload":{"armorer_run_id":1,"armorer_run_attempt":1,"armorer_source_commit":"a"}});
        let competing =
            json!({"id":2,"environment":"publish","sha":"b","creator":{"login":"x"},"payload":{}});
        let active = json!({"id":10,"state":"in_progress","creator":{"login":"github-actions[bot]","type":"Bot"}});
        let approvals = json!([{"state":"approved","environments":[{"id":7,"name":"publish"}],"user":{"id":9}}]);
        let approvals = approvals.as_array().unwrap();
        // Competing deployment without any status must block serialization, not vanish from the count.
        let statuses = BTreeMap::from([(1, active.clone())]);
        let (enforcement, serialization) = deployment_gate_states(
            &[bound.clone(), competing.clone()],
            &statuses,
            approvals,
            &expected,
        );
        assert_eq!(serialization, GateState::Unknown);
        assert_eq!(enforcement, GateState::Enforced);
    }
    #[test]
    /// Header parsing distinguishes actual denied, ambiguous throttled/denied and provider error states.
    fn native_http_status_and_exit_binding_preserves_unavailable_states() {
        for (status, state) in [
            (401, GateState::Denied),
            (403, GateState::Unknown),
            (404, GateState::Unknown),
            (410, GateState::Unsupported),
            (429, GateState::Error),
        ] {
            let r=Response::parse(false,format!("HTTP/2.0 {status} Error\r\nContent-Type: application/json\r\n\r\n{{\"message\":\"untrusted reflected text\"}}").as_bytes()).unwrap();
            assert_eq!(unavailable(r.status), state);
        }
        assert!(Response::parse(true, b"HTTP/2.0 403 Forbidden\n\n{}").is_err());
        assert!(Response::parse(false, b"HTTP/2.0 200 OK\n\n{}").is_err());
        assert!(Response::parse(true, b"{}\n\nHTTP/2.0 200 OK").is_err());
    }
    #[test]
    #[ignore = "requires independently qualified native gh and existing read-only authentication"]
    /// Verify the real public immutable CLI release against the frozen baseline; this grants no Armorer permit.
    fn real_pinned_gh_release_attestation_matches_frozen_baseline() {
        let executable = PathBuf::from(
            std::env::var_os("ARMORER_TEST_GH").expect("qualified native gh required"),
        );
        assert_eq!(
            io::identity(&executable, io::MAX_VERIFIER).unwrap(),
            sigstore::qualified_native_verifier().unwrap()
        );
        sigstore::native_executable(&executable).unwrap();
        let work = private_workspace("armorer-real-release-fixture-").unwrap();
        let mut command = Command::new(executable);
        command
            .args([
                "release", "verify", "v2.102.0", "--repo", "cli/cli", "--format", "json",
            ])
            .env_clear()
            .stdin(Stdio::null())
            .current_dir(work.path())
            .env("HOME", work.path())
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .env("GH_HOST", "github.com")
            .env("GH_PROMPT_DISABLED", "1")
            .env("GH_NO_UPDATE_NOTIFIER", "1");
        if let Some(token) =
            std::env::var_os("GH_TOKEN").or_else(|| std::env::var_os("GITHUB_TOKEN"))
        {
            command.env("GH_TOKEN", token);
        } else {
            command.env(
                "HOME",
                std::env::var_os("HOME").expect("existing owner configuration required"),
            );
        }
        let bytes = sigstore::run_process(
            command,
            Limits {
                stdout: 4 * 1024 * 1024,
                stderr: 65536,
                timeout: Duration::from_secs(120),
            },
        )
        .unwrap();
        let (_, frozen, served) = fixture();
        check(&io::parse::<Value>(&bytes).unwrap(), &frozen, &served).unwrap();
    }

    const CAPABILITIES_CHANGED: &str = "publication-capabilities-changed";
    const LIVE_OBSERVATION_ATTEMPTS: u32 = 3;
    const LIVE_OBSERVATION_PAUSE: Duration = Duration::from_secs(5);

    /// Run a complete observation, retrying only the exact change error with a fixed pause.
    /// It always observes once, even when `attempts` is 0, and makes at most `attempts`
    /// observations in total when `attempts` is 1 or more. Any other error, or success,
    /// returns immediately.
    fn retry_when_capabilities_change<T>(
        attempts: u32,
        pause: Duration,
        mut sleep: impl FnMut(Duration),
        mut observe: impl FnMut() -> Result<T>,
    ) -> Result<T> {
        let mut attempt = 1;
        loop {
            match observe() {
                Err(Error::Invalid(code)) if code == CAPABILITIES_CHANGED && attempt < attempts => {
                    attempt += 1;
                    sleep(pause);
                }
                other => return other,
            }
        }
    }

    #[test]
    /// A read-only native client refuses a write before staging any body bytes on disk.
    fn read_only_client_write_is_refused_before_staging_a_body() {
        use std::sync::atomic::AtomicU64;
        let (_value, frozen, _served) = fixture();
        let policy_value = PublicationPolicy {
            schema_version: 1,
            context: frozen.plan.context.clone(),
            repository_id: 5,
            owner_id: 6,
            release_attestation_root: ByteIdentity::from_bytes(b"test release root"),
            default_branch: "main".into(),
            controller_workflow: frozen.plan.inputs.run.workflow.clone(),
            allowed_actor_ids: [1].into(),
            allowed_publisher_ids: [1].into(),
            allowed_approver_ids: [3].into(),
            publish_environment: "release-publish".into(),
            publish_environment_id: 9,
            max_observation_age: 30,
            expires_at: now().unwrap() + 3600,
        };
        let policy = TrustedPublicationPolicy {
            identity: frozen.plan.policy.clone(),
            policy: policy_value,
        };
        let approval = ApprovedPublication {
            approval: PublicationApproval {
                schema_version: 1,
                kind: ApprovalKind::StageDraft,
                plan: frozen.identity.clone(),
                approver_id: 3,
                approved_at: now().unwrap(),
                expires_at: now().unwrap() + 1800,
                release_id: None,
                served_bytes: None,
            },
            identity: ByteIdentity::from_bytes(b"independent stage approval"),
        };
        let workspace = private_workspace("armorer-read-only-write-").unwrap();
        let client = NativeGithub {
            observer: Credential::Home(workspace.path().to_owned()),
            workspace,
            executable: PathBuf::from("never-spawned-gh"),
            root: PathBuf::from("never-read-root"),
            root_identity: ByteIdentity::from_bytes(b"test root identity"),
            repository: "brianluby/armorer".into(),
            observations: AtomicU64::new(0),
            preflight_reads: 0,
            writer: None,
            repository_id: 5,
            owner_id: 6,
        };
        let report = CapabilityReport {
            observed_at: now().unwrap(),
            repository_id: 5,
            actor_id: Some(1),
            triggering_actor_id: Some(1),
            gates: REQUIRED_GATES
                .iter()
                .map(|name| ((*name).into(), GateState::Enforced))
                .collect(),
            evidence: BTreeMap::new(),
            limitations: vec![],
        };
        let guard = WriteGuard {
            release: &frozen,
            policy: &policy,
            context: None,
            approval: &approval,
            report,
        };
        assert!(matches!(
            client.write(
                "POST",
                "repos/brianluby/armorer/releases".into(),
                b"{}",
                false,
                &guard
            ),
            Err(Error::Invalid(code)) if code == "read-only-publication-client"
        ));
        assert_eq!(fs::read_dir(client.workspace.path()).unwrap().count(), 0);
    }

    #[test]
    /// The retry helper retries only the exact change error, at most three attempts, with a fixed pause.
    fn live_observation_retry_is_bounded_and_exact() {
        let changed = || Error::Invalid(CAPABILITIES_CHANGED.into());
        let run = |script: Vec<Result<u8>>| {
            let mut script = script.into_iter();
            let mut calls = 0;
            let mut pauses = Vec::new();
            let result = retry_when_capabilities_change(
                3,
                Duration::from_secs(5),
                |d| pauses.push(d),
                || {
                    calls += 1;
                    script.next().expect("no more than the scripted attempts")
                },
            );
            (result, calls, pauses)
        };
        let (result, calls, pauses) = run(vec![Err(changed()), Err(changed()), Ok(7)]);
        assert_eq!(result.unwrap(), 7);
        assert_eq!(calls, 3);
        assert_eq!(pauses, vec![Duration::from_secs(5); 2]);
        let (result, calls, pauses) = run(vec![Err(changed()), Err(changed()), Err(changed())]);
        assert!(matches!(result, Err(Error::Invalid(code)) if code == CAPABILITIES_CHANGED));
        assert_eq!(calls, 3);
        assert_eq!(pauses.len(), 2);
        let (result, calls, pauses) = run(vec![Err(Error::Invalid("other-failure".into()))]);
        assert!(matches!(result, Err(Error::Invalid(code)) if code == "other-failure"));
        assert_eq!(calls, 1);
        assert!(pauses.is_empty());
        let (result, calls, pauses) = run(vec![Ok(1)]);
        assert_eq!(result.unwrap(), 1);
        assert_eq!(calls, 1);
        assert!(pauses.is_empty());
    }

    #[test]
    #[ignore = "requires independently qualified native gh and existing GET-only authentication"]
    /// Exercise real fixed-route settings reads and reject all write methods, native substitution and root substitution.
    fn real_native_publication_observations_never_grant_write_authority() {
        let executable = PathBuf::from(
            std::env::var_os("ARMORER_TEST_GH").expect("qualified native gh required"),
        );
        let work = private_workspace("armorer-real-publication-observation-").unwrap();
        let root = work.path().join("test-only-root.json");
        let root_bytes = include_bytes!("../../../tests/fixtures/sigstore/trusted_root.json");
        io::write_readonly(&root, root_bytes).unwrap();
        // This private test policy selects GET routes only. It is neither an independently
        // approved production policy nor qualification of this fixture as a release-signing root.
        let expires_at = now().unwrap() + 600;
        let value = PublicationPolicy {
            schema_version: 1,
            context: ByteIdentity::from_bytes(b"test-only observation intent"),
            repository_id: 1398918200,
            owner_id: 3779002,
            release_attestation_root: ByteIdentity::from_bytes(root_bytes),
            default_branch: "main".into(),
            controller_workflow: WorkflowIdentity {
                repository: "brianluby/armorer".into(),
                path: ".github/workflows/development.yml".into(),
                commit: "5c5abeebb73b9d76ecc092a1c2d84956739fa587".into(),
            },
            allowed_actor_ids: [3779002].into(),
            allowed_publisher_ids: [3779002].into(),
            allowed_approver_ids: [3779002].into(),
            publish_environment: "armorer-readonly-qualification-v1".into(),
            publish_environment_id: 1,
            max_observation_age: 30,
            expires_at,
        };
        let policy = TrustedPublicationPolicy {
            identity: ByteIdentity::from_bytes(&serde_json::to_vec(&value).unwrap()),
            policy: value,
        };
        let owner = PathBuf::from(std::env::var_os("HOME").expect("existing owner HOME required"));
        let readonly =
            NativeGithub::open_owner_read_only(&executable, &root, &policy, &owner).unwrap();
        // This guard precedes process startup, even when a workflow token exists in
        // the parent. No POST/PATCH reaches GitHub through this read-only client.
        for method in ["POST", "PATCH"] {
            assert!(
                readonly
                    .writer_command(method)
                    .unwrap_err()
                    .to_string()
                    .contains("read-only-publication-client")
            );
        }
        let offered = work.path().join("offered-native");
        fs::write(&offered, b"unqualified executable bytes").unwrap();
        assert!(NativeGithub::open_owner_read_only(&offered, &root, &policy, &owner).is_err());
        let substituted_root = work.path().join("substituted-root.json");
        fs::write(&substituted_root, b"unapproved root bytes").unwrap();
        assert!(
            NativeGithub::open_owner_read_only(&executable, &substituted_root, &policy, &owner)
                .is_err()
        );
        // The production observation reads the live repository twice and deliberately fails
        // closed with `publication-capabilities-changed` when the two reads differ. A merge to
        // the default branch between those reads changes the repository document (push time,
        // update time, issue counts), so this test, which does not control the live repository,
        // retries a bounded number of complete, fresh observations. Only that exact error is
        // retried; the production check is unchanged and still fails closed.
        let report = retry_when_capabilities_change(
            LIVE_OBSERVATION_ATTEMPTS,
            LIVE_OBSERVATION_PAUSE,
            std::thread::sleep,
            || {
                // Validation rejects an expired policy with an error that is deliberately not
                // retried, so name that cause instead of reporting an opaque policy failure.
                assert!(
                    now().unwrap() < expires_at,
                    "the test policy expired before the observation attempts finished"
                );
                // A new client, workspace and observation state for every attempt.
                let mut observer = NativeGithub::open_owner_read_only(&executable, &root, &policy, &owner)?;
                // The qualification job supplies contents:read instead of a configured owner home.
                if let Some(token) = std::env::var_os("GH_TOKEN").or_else(|| std::env::var_os("GITHUB_TOKEN")) {
                    observer.observer = Credential::Token(token);
                }
                // Fixed GETs alone are executed. Their unavailable states are retained,
                // and required attempt/serialization gates remain unproven regardless
                // of the current repository settings or the test policy's claims.
                observer.observe_capabilities(&policy)
            },
        )
        .unwrap_or_else(|error| match error {
            Error::Invalid(code) if code == CAPABILITIES_CHANGED => panic!(
                "the live repository changed during every one of {LIVE_OBSERVATION_ATTEMPTS} observation attempts ({CAPABILITIES_CHANGED})"
            ),
            other => panic!("live publication observation failed: {other:?}"),
        });
        assert_eq!(report.repository_id, 1398918200);
        for name in [
            "current-attempt-environment-enforcement",
            "runner-wide-serialization",
        ] {
            assert_eq!(report.gates.get(name), Some(&GateState::Unsupported));
        }
        assert!(report.require_ready(now().unwrap(), 30).is_err());
        println!("{}", serde_json::to_string(&report).unwrap());
    }
}
