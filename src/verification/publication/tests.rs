//! Private protocol doubles exercise transitions only; they do not establish live publication acceptance.
use super::*;
use serde_json::json;

#[derive(Default)]
struct Fake {
    remote: Option<RemoteRelease>,
    bytes: BTreeMap<u64, Vec<u8>>,
    creates: usize,
    uploads: usize,
    publishes: usize,
    checks: usize,
    fail_check_at: Option<usize>,
    /// Elapsed seconds after a particular preflight, without a sleep or shared clock.
    write_delay: Option<(usize, u64)>,
    actor: Option<Option<u64>>,
    triggering_actor: Option<Option<u64>>,
    triggering_actor_change_at: Option<usize>,
    ambiguous_create: bool,
    ambiguous_upload: bool,
    ambiguous_publish: bool,
    failed_publish: bool,
    bad_download: bool,
    mutate_download: bool,
    bad_immutable: bool,
    bad_attestation: bool,
    /// Override one gate: (name, replacement state) with None removing the gate entirely.
    gate_override: Option<(&'static str, Option<GateState>)>,
}
impl Fake {
    /// Simulate elapsed provider reads and input preparation before the first remote side effect.
    fn authorize_write(&self, guard: &WriteGuard<'_>) -> Result<()> {
        match self.write_delay {
            Some((check, elapsed)) if check == self.checks => {
                guard.validate_at(guard.report.observed_at + elapsed)
            }
            _ => guard.validate(),
        }
    }
}
impl Backend for Fake {
    /// Supply test-only prerequisite observations; no production caller can install this backend.
    fn check(
        &mut self,
        _: &FrozenRelease,
        policy: &TrustedPublicationPolicy,
    ) -> Result<CapabilityReport> {
        self.checks += 1;
        if self.fail_check_at == Some(self.checks) {
            return Err(Error::Invalid("test-mutable-gate-changed".into()));
        }
        if self.triggering_actor_change_at == Some(self.checks) {
            self.triggering_actor = Some(Some(3));
        }
        let mut gates: BTreeMap<String, GateState> = github::REQUIRED_GATES
            .iter()
            .map(|name| ((*name).into(), GateState::Enforced))
            .collect();
        if let Some((name, state)) = self.gate_override {
            match state {
                Some(state) => gates.insert(name.into(), state),
                None => gates.remove(name),
            };
        }
        Ok(CapabilityReport {
            observed_at: now()?,
            repository_id: policy.policy.repository_id,
            actor_id: self.actor.unwrap_or(Some(1)),
            triggering_actor_id: self.triggering_actor.unwrap_or(Some(1)),
            gates,
            evidence: BTreeMap::new(),
            limitations: vec!["Synthetic state-machine observations only".into()],
        })
    }
    /// Return a conflicting pre-existing draft or publication before any new test write.
    fn releases_for_tag(&mut self, tag: &str) -> Result<Vec<RemoteRelease>> {
        Ok(self
            .remote
            .iter()
            .filter(|r| r.tag == tag)
            .cloned()
            .collect())
    }
    /// Require the exact owned ID instead of selecting a current release by tag.
    fn release(&mut self, id: u64) -> Result<RemoteRelease> {
        self.remote
            .as_ref()
            .filter(|r| r.id == id)
            .cloned()
            .ok_or(Error::Json)
    }
    /// Simulate server acceptance followed by an ambiguous client failure to test non-retry ownership.
    fn create(
        &mut self,
        release: &FrozenRelease,
        body: &str,
        guard: &WriteGuard<'_>,
    ) -> Result<RemoteRelease> {
        self.authorize_write(guard)?;
        self.creates += 1;
        // The real provider rejects a duplicate tag (422); never replace an existing release.
        require(self.remote.is_none(), "test-duplicate-tag")?;
        let value = RemoteRelease {
            id: 42,
            tag: release.plan.tag.clone(),
            target: release.plan.inputs.source.commit.clone(),
            author: 2,
            body: body.into(),
            draft: true,
            immutable: false,
            prerelease: false,
            assets: vec![],
        };
        self.remote = Some(value.clone());
        if self.ambiguous_create {
            Err(Error::Json)
        } else {
            Ok(value)
        }
    }
    /// Retain exact uploaded bytes and IDs while counting every test mutation.
    fn upload(
        &mut self,
        id: u64,
        name: &str,
        path: &Path,
        guard: &WriteGuard<'_>,
    ) -> Result<RemoteAsset> {
        let bytes = fs::read(path)?;
        self.authorize_write(guard)?;
        self.uploads += 1;
        let asset = RemoteAsset {
            id: 100 + self.uploads as u64,
            name: name.into(),
            bytes: ByteIdentity::from_bytes(&bytes),
            uploader: 2,
        };
        require(
            self.remote.as_ref().is_some_and(|r| r.id == id && r.draft),
            "test-upload-not-owned",
        )?;
        self.remote
            .as_mut()
            .ok_or(Error::Json)?
            .assets
            .push(asset.clone());
        self.bytes.insert(asset.id, bytes);
        if self.ambiguous_upload {
            Err(Error::Json)
        } else {
            Ok(asset)
        }
    }
    /// Inject wrong served bytes or a during-download release mutation without pretending to sign anything.
    fn download(&mut self, id: u64, max_bytes: u64) -> Result<Vec<u8>> {
        if self.mutate_download {
            self.remote.as_mut().ok_or(Error::Json)?.body.push('x');
        }
        if self.bad_download {
            return Ok(b"tampered".to_vec());
        }
        let bytes = self.bytes.get(&id).cloned().ok_or(Error::Json)?;
        require(bytes.len() as u64 <= max_bytes, "test-download-size-limit")?;
        Ok(bytes)
    }
    /// Simulate one publication and optionally lose its response after immutable server acceptance.
    fn publish(&mut self, id: u64, guard: &WriteGuard<'_>) -> Result<()> {
        self.authorize_write(guard)?;
        self.publishes += 1;
        if self.failed_publish {
            return Err(Error::Invalid("test-publish-denied".into()));
        }
        let value = self
            .remote
            .as_mut()
            .filter(|r| r.id == id)
            .ok_or(Error::Json)?;
        value.draft = false;
        value.immutable = !self.bad_immutable;
        if self.ambiguous_publish {
            Err(Error::Json)
        } else {
            Ok(())
        }
    }
    /// Exercise the post-publication proof gate; genuine native cryptography is separately qualified.
    fn verify_attestation(&mut self, _: &FrozenRelease, _: &DraftVerification) -> Result<()> {
        require(!self.bad_attestation, "test-attestation-failure")
    }
}

/// Construct inert private test state; production FrozenRelease has only the complete authenticated-proof constructor.
fn fixture() -> (Controller<Fake>, ApprovedPublication, tempfile::TempDir) {
    let workspace = tempfile::tempdir().unwrap();
    let inputs: InputIdentity = serde_json::from_value(json!({"source":{"repository":"brianluby/armorer","commit":"a".repeat(40),"git_ref":"refs/tags/v1.2.3"},
        "config_sha256":"b".repeat(64),"lock_sha256":"c".repeat(64),"cargo_lock_sha256":"d".repeat(64),"runtime":{"sha256":"e".repeat(64),"size":1},"runtime_version":"0.1.0",
        "run":{"id":10,"attempt":1,"workflow":{"repository":"brianluby/armorer-workflows","path":".github/workflows/release.yml","commit":"f".repeat(40)}}})).unwrap();
    let context = ByteIdentity::from_bytes(b"independent context");
    let current = now().unwrap();
    let policy_value = PublicationPolicy {
        schema_version: 1,
        context: context.clone(),
        repository_id: 5,
        owner_id: 6,
        release_attestation_root: ByteIdentity::from_bytes(b"independent release root"),
        default_branch: "main".into(),
        controller_workflow: inputs.run.workflow.clone(),
        allowed_actor_ids: [1, 2, 3].into(),
        allowed_publisher_ids: [2].into(),
        allowed_approver_ids: [1, 3].into(),
        publish_environment: "release-publish".into(),
        publish_environment_id: 9,
        max_observation_age: 30,
        expires_at: current + 3600,
    };
    let policy = TrustedPublicationPolicy {
        identity: ByteIdentity::from_bytes(&serde_json::to_vec(&policy_value).unwrap()),
        policy: policy_value,
    };
    let mut assets = BTreeMap::new();
    for (name, bytes) in [
        ("one.tar.gz", b"inert archive".as_slice()),
        ("one.cdx.json", b"inert sbom".as_slice()),
    ] {
        io::write_readonly(&workspace.path().join(name), bytes).unwrap();
        assets.insert(name.into(), ByteIdentity::from_bytes(bytes));
    }
    let plan = PublicationPlan {
        schema_version: 1,
        context,
        policy: policy.identity.clone(),
        inputs,
        tag: "v1.2.3".into(),
        assets,
    };
    let identity = ByteIdentity::from_bytes(&serde_json::to_vec(&plan).unwrap());
    let release = FrozenRelease {
        workspace,
        plan,
        identity: identity.clone(),
    };
    let approval = ApprovedPublication {
        approval: PublicationApproval {
            schema_version: 1,
            kind: ApprovalKind::StageDraft,
            plan: identity,
            approver_id: 3,
            approved_at: current,
            expires_at: current + 1800,
            release_id: None,
            served_bytes: None,
        },
        identity: ByteIdentity::from_bytes(b"independent stage approval"),
    };
    let directory = tempfile::tempdir().unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let state = StateStore::open(directory.path(), policy.policy.repository_id).unwrap();
    (
        Controller {
            backend: Fake::default(),
            release,
            policy,
            state,
            context: None,
        },
        approval,
        directory,
    )
}
/// Bind a fresh test publication approval to the actual served-byte receipt and exact owned ID.
fn publish_approval(
    controller: &Controller<Fake>,
    receipt: &DraftVerification,
) -> ApprovedPublication {
    ApprovedPublication {
        approval: PublicationApproval {
            schema_version: 1,
            kind: ApprovalKind::PublishDraft,
            plan: controller.release.identity.clone(),
            approver_id: 3,
            approved_at: now().unwrap(),
            expires_at: now().unwrap() + 600,
            release_id: Some(receipt.release_id),
            served_bytes: Some(receipt.receipt.clone()),
        },
        identity: ByteIdentity::from_bytes(b"independent publication approval"),
    }
}

#[test]
/// An identical owned retry re-downloads bytes while creating and uploading nothing twice.
fn owned_retry_and_one_time_publication_preserve_exact_ids() {
    let (mut c, stage, _dir) = fixture();
    let receipt = c.stage(&stage).unwrap();
    assert_eq!(c.stage(&stage).unwrap(), receipt);
    assert_eq!(
        (c.backend.creates, c.backend.uploads, c.backend.publishes),
        (1, 2, 0)
    );
    let publish = publish_approval(&c, &receipt);
    assert_eq!(c.publish(&publish).unwrap(), receipt);
    assert!(c.publish(&publish).is_err());
    assert!(c.stage(&stage).is_err());
    assert_eq!(c.recover_published().unwrap(), receipt);
    assert_eq!(c.backend.publishes, 1);
}
#[test]
/// Every unavailable required gate and every omitted gate prevents a mutation permit.
fn required_capability_states_and_missing_gates_fail_closed() {
    let (mut c, approval, _dir) = fixture();
    let original = c.backend.check(&c.release, &c.policy).unwrap();
    for name in github::REQUIRED_GATES {
        for state in [
            GateState::Disabled,
            GateState::Denied,
            GateState::Unknown,
            GateState::Unsupported,
            GateState::Error,
        ] {
            let mut changed = original.clone();
            changed.gates.insert((*name).into(), state);
            assert!(changed.require_ready(now().unwrap(), 30).is_err());
            // Drive the controller, not just the report: degraded gates must block staging writes.
            c.backend.gate_override = Some((name, Some(state)));
            assert!(c.stage(&approval).is_err(), "{name}: {state:?}");
        }
        let mut changed = original.clone();
        changed.gates.remove(*name);
        assert!(changed.require_ready(now().unwrap(), 30).is_err());
        c.backend.gate_override = Some((name, None));
        assert!(c.stage(&approval).is_err(), "{name}: missing");
    }
    assert_eq!(
        (c.backend.creates, c.backend.uploads, c.backend.publishes),
        (0, 0, 0)
    );
}
#[test]
/// Expired, wrong-action, substituted-plan and unauthorized human approvals issue zero writes.
fn approval_scope_identity_and_expiry_block_every_write() {
    for case in 0..5 {
        let (mut c, mut approval, _dir) = fixture();
        match case {
            0 => approval.approval.expires_at = now().unwrap(),
            1 => approval.approval.plan = ByteIdentity::from_bytes(b"other plan"),
            2 => approval.approval.kind = ApprovalKind::PublishDraft,
            3 => approval.approval.approver_id = 99,
            _ => approval.approval.approved_at = now().unwrap() + 100,
        }
        assert!(c.stage(&approval).is_err());
        assert_eq!(
            (c.backend.creates, c.backend.uploads, c.backend.publishes),
            (0, 0, 0)
        );
    }
}
#[test]
/// Losing approval during create or either upload never authorizes that write, including a create retry.
fn stage_approval_expiring_after_preflight_stops_each_write() {
    for (check, expected) in [(2, (0, 0)), (3, (1, 0)), (4, (1, 1))] {
        let (mut c, stage, _dir) = fixture();
        c.backend.write_delay = Some((check, 1800));
        assert!(
            matches!(c.stage(&stage), Err(Error::Invalid(reason)) if reason == "invalid-or-expired-publication-approval")
        );
        assert_eq!((c.backend.creates, c.backend.uploads), expected);
        if check == 2 {
            c.backend.write_delay = Some((c.backend.checks + 2, 1800));
            assert!(
                matches!(c.stage(&stage), Err(Error::Invalid(reason)) if reason == "invalid-or-expired-publication-approval")
            );
            assert_eq!(c.backend.creates, 0);
        }
    }
}
#[test]
/// An existing foreign draft or published release is never adopted, replaced or deleted.
fn foreign_existing_draft_and_published_release_block_creation() {
    for draft in [true, false] {
        for author in [2, 99] {
            let (mut c, approval, _dir) = fixture();
            c.backend.remote = Some(RemoteRelease {
                id: 42,
                tag: c.release.plan.tag.clone(),
                target: c.release.plan.inputs.source.commit.clone(),
                author,
                body: "foreign".into(),
                draft,
                immutable: false,
                prerelease: false,
                assets: vec![],
            });
            assert!(c.stage(&approval).is_err());
            assert_eq!(
                (c.backend.creates, c.backend.uploads, c.backend.publishes),
                (0, 0, 0)
            );
        }
    }
}
#[test]
/// A journal bound to another run, attempt, asset set or policy cannot authorize any retry.
fn cross_run_attempt_asset_and_policy_journals_are_conflicts() {
    for case in 0..4 {
        let (mut c, mut approval, _dir) = fixture();
        c.stage(&approval).unwrap();
        match case {
            0 => c.release.plan.inputs.run.id += 1,
            1 => c.release.plan.inputs.run.attempt += 1,
            2 => {
                c.release
                    .plan
                    .assets
                    .insert("extra".into(), ByteIdentity::from_bytes(b"extra"));
            }
            _ => c.release.plan.policy = ByteIdentity::from_bytes(b"other policy"),
        }
        c.release.identity =
            ByteIdentity::from_bytes(&serde_json::to_vec(&c.release.plan).unwrap());
        approval.approval.plan = c.release.identity.clone();
        assert!(c.stage(&approval).is_err());
        assert_eq!(
            (c.backend.creates, c.backend.uploads, c.backend.publishes),
            (1, 2, 0)
        );
    }
}
#[test]
/// Ambiguous create and upload outcomes recover on retry without repeating the accepted write.
fn ambiguous_draft_and_upload_outcomes_recover_without_duplicate_writes() {
    for create in [true, false] {
        let (mut c, approval, _dir) = fixture();
        c.backend.ambiguous_create = create;
        c.backend.ambiguous_upload = !create;
        assert!(c.stage(&approval).is_err());
        let journal = c.state.load(&c.release.identity).unwrap().unwrap();
        assert_eq!(
            journal.phase,
            if create {
                Phase::Creating
            } else {
                Phase::Uploading
            }
        );
        c.backend.ambiguous_create = false;
        c.backend.ambiguous_upload = false;
        let served = c.stage(&approval).unwrap();
        // The lost create/upload response is reconciled, never re-created or re-uploaded.
        assert_eq!((c.backend.creates, c.backend.uploads), (1, 2));
        assert_eq!(served.release_id, 42);
    }
}
#[test]
/// A lost create response with no remote effect recovers by creating exactly one draft.
fn creating_journal_without_remote_draft_creates_once_on_recovery() {
    let (mut c, approval, _dir) = fixture();
    c.backend.ambiguous_create = true;
    assert!(c.stage(&approval).is_err());
    assert_eq!(
        c.state.load(&c.release.identity).unwrap().unwrap().phase,
        Phase::Creating
    );
    // The create never took effect server-side: no release exists for the tag.
    c.backend.remote = None;
    c.backend.ambiguous_create = false;
    let served = c.stage(&approval).unwrap();
    assert_eq!(c.backend.creates, 2);
    assert_eq!(served.release_id, 42);
}
#[test]
/// A definitively failed publish restores the verified draft so a later approved publish succeeds.
fn definitively_failed_publish_does_not_wedge_the_journal() {
    let (mut c, stage, _dir) = fixture();
    let served = c.stage(&stage).unwrap();
    let publish = publish_approval(&c, &served);
    c.backend.failed_publish = true;
    assert!(c.publish(&publish).is_err());
    let journal = c.state.load(&c.release.identity).unwrap().unwrap();
    assert_eq!(journal.phase, Phase::Publishing);
    // The release is still an owned draft: recovery must not claim publication.
    assert!(c.recover_published().is_err());
    c.backend.failed_publish = false;
    assert_eq!(c.publish(&publish).unwrap(), served);
    assert_eq!(c.backend.publishes, 2);
}
#[test]
/// A lost publish response permits only read-only immutable-byte and attestation recovery.
fn ambiguous_publication_never_repeats_the_provider_write() {
    let (mut c, stage, _dir) = fixture();
    let served = c.stage(&stage).unwrap();
    let publish = publish_approval(&c, &served);
    c.backend.ambiguous_publish = true;
    assert!(c.publish(&publish).is_err());
    assert!(c.publish(&publish).is_err());
    assert_eq!(c.recover_published().unwrap(), served);
    assert_eq!(c.backend.publishes, 1);
}
#[test]
/// Missing, extra, replaced-ID, wrong-uploader and wrong-digest assets cannot be repaired by a retry.
fn draft_mutations_never_trigger_replacement_uploads() {
    for case in 0..5 {
        let (mut c, stage, _dir) = fixture();
        c.stage(&stage).unwrap();
        let remote = c.backend.remote.as_mut().unwrap();
        match case {
            0 => {
                remote.assets.pop();
            }
            1 => {
                let mut a = remote.assets[0].clone();
                a.id = 999;
                a.name = "extra".into();
                remote.assets.push(a);
            }
            2 => remote.assets[0].id += 99,
            3 => remote.assets[0].uploader = 99,
            _ => remote.assets[0].bytes = ByteIdentity::from_bytes(b"tamper"),
        }
        assert!(c.stage(&stage).is_err());
        assert_eq!(
            (c.backend.creates, c.backend.uploads, c.backend.publishes),
            (1, 2, 0)
        );
    }
}
#[test]
/// Wrong served bytes and bracketed draft mutations fail before a publication approval is possible.
fn actual_download_tamper_and_mutation_block_draft_verification() {
    for mutate in [true, false] {
        let (mut c, stage, _dir) = fixture();
        c.backend.mutate_download = mutate;
        c.backend.bad_download = !mutate;
        assert!(c.stage(&stage).is_err());
        assert_eq!(c.backend.publishes, 0);
        assert_ne!(
            c.state.load(&c.release.identity).unwrap().unwrap().phase,
            Phase::DraftVerified
        );
    }
}
#[test]
/// A changed prerequisite immediately before the publish boundary performs no public write.
fn final_mutable_preflight_failure_does_not_publish() {
    let (mut c, stage, _dir) = fixture();
    let served = c.stage(&stage).unwrap();
    let approval = publish_approval(&c, &served);
    c.backend.fail_check_at = Some(c.backend.checks + 2);
    assert!(c.publish(&approval).is_err());
    assert_eq!(c.backend.publishes, 0);
}
#[test]
/// The final release read and journal sync cannot carry expired authority into publication.
fn publish_rechecks_freshness_at_dispatch() {
    for (elapsed, expected) in [
        (31, "publication-prerequisites-unproven"),
        (600, "invalid-or-expired-publication-approval"),
        (3600, "invalid-publication-policy"),
    ] {
        let (mut c, stage, _dir) = fixture();
        let served = c.stage(&stage).unwrap();
        let approval = publish_approval(&c, &served);
        c.backend.write_delay = Some((c.backend.checks + 2, elapsed));
        assert!(matches!(c.publish(&approval), Err(Error::Invalid(reason)) if reason == expected));
        assert_eq!(c.backend.publishes, 0);
        assert!(c.backend.remote.as_ref().unwrap().draft);
        c.backend.write_delay = None;
        assert_eq!(c.publish(&publish_approval(&c, &served)).unwrap(), served);
        assert_eq!(c.backend.publishes, 1);
    }
}
#[test]
/// Self-review and approvals for another release ID or served receipt cannot publish.
fn publication_approval_requires_independent_reviewer_and_exact_draft() {
    for case in 0..3 {
        let (mut c, stage, _dir) = fixture();
        let served = c.stage(&stage).unwrap();
        let mut approval = publish_approval(&c, &served);
        let owned_id = c
            .state
            .load(&c.release.identity)
            .unwrap()
            .unwrap()
            .release_id
            .unwrap();
        match case {
            0 => approval.approval.approver_id = 1,
            1 => approval.approval.release_id = Some(owned_id + 1),
            _ => approval.approval.served_bytes = Some(ByteIdentity::from_bytes(b"other receipt")),
        }
        assert!(c.publish(&approval).is_err());
        assert_eq!(c.backend.publishes, 0);
    }
}
#[test]
/// A rerun initiator, missing initiator or zero ID cannot authorize a publication write.
fn rerun_initiator_cannot_approve_publication() {
    for (actor, triggering_actor) in [
        (Some(1), Some(3)),
        (Some(1), None),
        (Some(1), Some(0)),
        (None, Some(2)),
        (Some(0), Some(2)),
    ] {
        let (mut c, stage, _dir) = fixture();
        let served = c.stage(&stage).unwrap();
        let approval = publish_approval(&c, &served);
        c.backend.actor = Some(actor);
        c.backend.triggering_actor = Some(triggering_actor);
        assert!(matches!(
            c.publish(&approval),
            Err(Error::Invalid(reason)) if reason == "publication-self-approval"
        ));
        assert_eq!(
            (c.backend.creates, c.backend.uploads, c.backend.publishes),
            (1, 2, 0)
        );
        assert_eq!(
            c.state.load(&c.release.identity).unwrap().unwrap().phase,
            Phase::DraftVerified
        );
    }
}
#[test]
/// A rerun actor change at the last mutable preflight still prevents the public write.
fn rerun_reviewer_change_at_final_preflight_does_not_publish() {
    let (mut c, stage, _dir) = fixture();
    let served = c.stage(&stage).unwrap();
    let approval = publish_approval(&c, &served);
    c.backend.triggering_actor_change_at = Some(c.backend.checks + 2);
    assert!(matches!(
        c.publish(&approval),
        Err(Error::Invalid(reason)) if reason == "publication-self-approval"
    ));
    assert_eq!(c.backend.publishes, 0);
    assert_eq!(
        c.state.load(&c.release.identity).unwrap().unwrap().phase,
        Phase::DraftVerified
    );
}
#[test]
/// A third independent reviewer can approve when the original and rerun actors differ.
fn distinct_original_and_rerun_actors_allow_independent_reviewer() {
    let (mut c, stage, _dir) = fixture();
    let served = c.stage(&stage).unwrap();
    let approval = publish_approval(&c, &served);
    c.backend.triggering_actor = Some(Some(2));
    c.publish(&approval).unwrap();
    assert_eq!(c.backend.publishes, 1);
    assert_eq!(
        c.state.load(&c.release.identity).unwrap().unwrap().phase,
        Phase::Complete
    );
}
#[test]
/// Post-publication immutability and cryptographic-proof failures preserve an incomplete incident state.
fn post_publication_failures_never_claim_completion_or_repair_bytes() {
    for immutable in [true, false] {
        let (mut c, stage, _dir) = fixture();
        let served = c.stage(&stage).unwrap();
        let approval = publish_approval(&c, &served);
        c.backend.bad_immutable = immutable;
        c.backend.bad_attestation = !immutable;
        assert!(c.publish(&approval).is_err());
        assert_ne!(
            c.state.load(&c.release.identity).unwrap().unwrap().phase,
            Phase::Complete
        );
        assert!(c.stage(&stage).is_err());
        assert_eq!((c.backend.uploads, c.backend.publishes), (2, 1));
    }
}
#[test]
/// A completed prior plan is archived on load so the next release is not wedged by journal conflict.
fn completed_journal_is_archived_for_the_next_plan() {
    let (mut c, stage, _dir) = fixture();
    let served = c.stage(&stage).unwrap();
    let publish = publish_approval(&c, &served);
    c.publish(&publish).unwrap();
    let prior_plan = c.release.identity.clone();
    let other_plan = ByteIdentity::from_bytes(b"a different release plan");
    assert!(c.state.load(&other_plan).unwrap().is_none());
    assert!(c.state.load(&prior_plan).unwrap().is_none());
    assert!(
        _dir.path()
            .join(format!("{}.complete.json", prior_plan.sha256))
            .exists()
    );
}
#[test]
/// One kernel lock covers different tags and releases automatically when its owning process drops it.
fn repository_wide_lock_serializes_concurrent_tags_and_releases_on_drop() {
    let directory = tempfile::tempdir().unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let first = StateStore::open(directory.path(), 5).unwrap();
    assert!(StateStore::open(directory.path(), 5).is_err());
    drop(first);
    assert!(StateStore::open(directory.path(), 5).is_ok());
}
#[test]
/// A duplicate descriptor cannot keep a finished controller locked or release its successor's lock.
fn publication_lock_releases_before_duplicate_descriptors_close() {
    let directory = tempfile::tempdir().unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let first = StateStore::open(directory.path(), 5).unwrap();
    let inherited = first._lock.try_clone().unwrap();
    assert!(StateStore::open(directory.path(), 5).is_err());
    drop(first);
    let next = StateStore::open(directory.path(), 5).unwrap();
    drop(inherited);
    assert!(StateStore::open(directory.path(), 5).is_err());
    drop(next);
    StateStore::open(directory.path(), 5).unwrap();
}
#[test]
/// A symlink or group-writable state directory cannot hold publication ownership.
fn unsafe_state_directory_and_symlink_lock_fail_closed() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let root = tempfile::tempdir().unwrap();
    let target = tempfile::tempdir().unwrap();
    let link = root.path().join("link");
    symlink(target.path(), &link).unwrap();
    assert!(StateStore::open(&link, 5).is_err());
    fs::set_permissions(target.path(), fs::Permissions::from_mode(0o770)).unwrap();
    assert!(StateStore::open(target.path(), 5).is_err());
    fs::set_permissions(target.path(), fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(root.path().join("unrelated"), b"preserve").unwrap();
    symlink(root.path().join("unrelated"), target.path().join("5.lock")).unwrap();
    assert!(StateStore::open(target.path(), 5).is_err());
    assert_eq!(
        fs::read(root.path().join("unrelated")).unwrap(),
        b"preserve"
    );
}

// --- Deployment gate observations: pure synthetic doubles, no live provider reads or writes. ---

/// One attempt-bound deployment exactly as the pinned controller writes it before any publication write.
fn bound_deployment(id: u64) -> serde_json::Value {
    json!({
        "id": id,
        "sha": "a".repeat(40),
        "environment": "release-publish",
        "creator": {"login": "github-actions[bot]", "type": "Bot"},
        "payload": {
            "armorer_run_id": 10,
            "armorer_run_attempt": 1,
            "armorer_source_commit": "a".repeat(40)
        }
    })
}

/// Only an in-progress status from the controller bot proves an active deployment.
fn active_status(id: u64) -> serde_json::Value {
    json!({"id": id, "state": "in_progress", "creator": {"login": "github-actions[bot]", "type": "Bot"}})
}

/// An approved entry for the policy environment by allowed approver 3, independent of actor 1.
fn independent_approval() -> serde_json::Value {
    json!({"state": "approved", "environments": [{"id": 9, "name": "release-publish"}], "user": {"id": 3}})
}

/// Decide both gates against the frozen run/attempt identity; never supplies expectations from provider data.
fn decide(
    deployments: Vec<serde_json::Value>,
    statuses: BTreeMap<u64, serde_json::Value>,
    approvals: Vec<serde_json::Value>,
) -> (GateState, GateState) {
    let commit = "a".repeat(40);
    let approvers: BTreeSet<u64> = [1, 3].into();
    let expected = github::DeploymentExpectation {
        deployment_id: None,
        run_id: 10,
        run_attempt: 1,
        source_commit: &commit,
        environment: "release-publish",
        environment_id: 9,
        approvers: &approvers,
        actor: Some(1),
        triggering_actor: Some(1),
    };
    github::deployment_gate_states(&deployments, &statuses, &approvals, &expected)
}

#[test]
/// A sole active attempt-bound deployment with an independent approval enforces both gates.
fn observed_attempt_bound_deployment_and_independent_approval_enforce_both_gates() {
    let mut statuses = BTreeMap::new();
    statuses.insert(100, active_status(500));
    assert_eq!(
        decide(
            vec![bound_deployment(100)],
            statuses,
            vec![independent_approval()]
        ),
        (GateState::Enforced, GateState::Enforced)
    );
}

#[test]
/// Missing, foreign-environment and stale (terminal-status) deployments never bind the attempt.
fn missing_foreign_and_stale_deployments_are_unknown() {
    assert_eq!(
        decide(vec![], BTreeMap::new(), vec![independent_approval()]),
        (GateState::Unknown, GateState::Unknown)
    );
    let mut foreign = bound_deployment(100);
    foreign["environment"] = json!("release-signing");
    let mut statuses = BTreeMap::new();
    statuses.insert(100, active_status(500));
    assert_eq!(
        decide(
            vec![foreign],
            statuses.clone(),
            vec![independent_approval()]
        ),
        (GateState::Unknown, GateState::Unknown)
    );
    let mut stale = BTreeMap::new();
    stale.insert(100, json!({"id": 500, "state": "success"}));
    assert_eq!(
        decide(
            vec![bound_deployment(100)],
            stale,
            vec![independent_approval()]
        ),
        (GateState::Unknown, GateState::Unknown)
    );
}

#[test]
/// A bound deployment without an observable latest status cannot be confirmed active.
fn bound_deployment_without_status_is_not_active() {
    assert_eq!(
        decide(
            vec![bound_deployment(100)],
            BTreeMap::new(),
            vec![independent_approval()]
        ),
        (GateState::Unknown, GateState::Unknown)
    );
}

#[test]
/// Run, attempt, source-commit or creator substitution is rejected with no partial credit.
fn run_attempt_commit_and_creator_mismatches_are_rejected() {
    let mut statuses = BTreeMap::new();
    statuses.insert(100, active_status(500));
    let mutations: [fn(&mut serde_json::Value); 5] = [
        |d| d["payload"]["armorer_run_id"] = json!(11),
        |d| d["payload"]["armorer_run_attempt"] = json!(2),
        |d| d["payload"]["armorer_source_commit"] = json!("b".repeat(40)),
        |d| d["sha"] = json!("b".repeat(40)),
        |d| d["creator"]["login"] = json!("some-user"),
    ];
    for mutate in mutations {
        let mut deployment = bound_deployment(100);
        mutate(&mut deployment);
        assert_eq!(
            decide(
                vec![deployment],
                statuses.clone(),
                vec![independent_approval()]
            ),
            (GateState::Unknown, GateState::Unknown)
        );
    }
}

#[test]
/// A second active deployment blocks runner-wide serialization even when this attempt is approved.
fn second_active_deployment_blocks_serialization_only() {
    let mut statuses = BTreeMap::new();
    statuses.insert(100, active_status(500));
    statuses.insert(200, active_status(600));
    let mut other = bound_deployment(200);
    other["payload"]["armorer_run_id"] = json!(99);
    assert_eq!(
        decide(
            vec![bound_deployment(100), other],
            statuses,
            vec![independent_approval()]
        ),
        (GateState::Enforced, GateState::Unknown)
    );
}

#[test]
/// Two deployments binding the same attempt are ambiguous; neither gate is credited.
fn duplicate_attempt_bindings_are_ambiguous() {
    let mut statuses = BTreeMap::new();
    statuses.insert(100, active_status(500));
    statuses.insert(200, active_status(600));
    assert_eq!(
        decide(
            vec![bound_deployment(100), bound_deployment(200)],
            statuses,
            vec![independent_approval()]
        ),
        (GateState::Unknown, GateState::Unknown)
    );
}

#[test]
/// Self-approval (approver is the actor/triggering actor) blocks enforcement, not serialization.
fn self_approval_blocks_enforcement_only() {
    let mut statuses = BTreeMap::new();
    statuses.insert(100, active_status(500));
    let self_approval = json!({"state": "approved", "environments": [{"id": 9, "name": "release-publish"}], "user": {"id": 1}});
    assert_eq!(
        decide(vec![bound_deployment(100)], statuses, vec![self_approval]),
        (GateState::Unknown, GateState::Enforced)
    );
    // A rerun initiator distinct from the actor is equally excluded: approver == triggering actor.
    let commit = "a".repeat(40);
    let approvers: BTreeSet<u64> = [1, 3].into();
    let expected = github::DeploymentExpectation {
        deployment_id: None,
        run_id: 10,
        run_attempt: 1,
        source_commit: &commit,
        environment: "release-publish",
        environment_id: 9,
        approvers: &approvers,
        actor: Some(1),
        triggering_actor: Some(3),
    };
    let initiator_approval = independent_approval();
    let mut statuses = BTreeMap::new();
    statuses.insert(100, active_status(500));
    assert_eq!(
        github::deployment_gate_states(
            &[bound_deployment(100)],
            &statuses,
            &[initiator_approval],
            &expected,
        ),
        (GateState::Unknown, GateState::Enforced)
    );
}

#[test]
/// Only an approved entry for the exact policy environment by an allowed independent approver counts.
fn approval_environment_state_and_reviewer_are_exact() {
    let mut statuses = BTreeMap::new();
    statuses.insert(100, active_status(500));
    for approval in [
        json!({"state": "approved", "environments": [{"id": 8, "name": "release-publish"}], "user": {"id": 3}}),
        json!({"state": "approved", "environments": [{"id": 9, "name": "release-publish"}], "user": {"id": 7}}),
        json!({"state": "rejected", "environments": [{"id": 9, "name": "release-publish"}], "user": {"id": 3}}),
        json!({"state": "pending", "environments": [{"id": 9, "name": "release-publish"}], "user": {"id": 3}}),
    ] {
        assert_eq!(
            decide(
                vec![bound_deployment(100)],
                statuses.clone(),
                vec![approval]
            ),
            (GateState::Unknown, GateState::Enforced)
        );
    }
}

#[test]
/// More than one hundred deployments fails closed without scanning an unbounded listing.
fn over_one_hundred_deployments_fail_closed() {
    // One bound active deployment plus 100 distinct-run active deployments: without the cap the
    // decision would be (Enforced, Unknown), so only the >100 limit produces (Unknown, Unknown).
    let mut deployments = vec![bound_deployment(1)];
    let mut statuses = BTreeMap::new();
    statuses.insert(1, active_status(500));
    for id in 2..=101 {
        let mut other = bound_deployment(id);
        other["payload"]["armorer_run_id"] = (id + 1000).into();
        deployments.push(other);
        statuses.insert(id, active_status(500 + id));
    }
    // The discriminating 100-deployment control decides (Enforced, Unknown).
    let control: Vec<_> = deployments[..100].to_vec();
    let control_statuses: BTreeMap<_, _> = statuses
        .iter()
        .filter(|(id, _)| **id <= 100)
        .map(|(k, v)| (*k, v.clone()))
        .collect();
    assert_eq!(
        decide(control, control_statuses, vec![independent_approval()]),
        (GateState::Enforced, GateState::Unknown)
    );
    assert_eq!(
        decide(deployments, statuses, vec![independent_approval()]),
        (GateState::Unknown, GateState::Unknown)
    );
}

#[test]
/// Unavailable status/approval reads map to denied/unknown/unsupported/error and never upgrade a gate.
fn unavailable_observations_map_without_upgrading() {
    let enforced = (GateState::Enforced, GateState::Enforced);
    for (status, state) in [
        (401u16, GateState::Denied),
        (403, GateState::Unknown),
        (404, GateState::Unknown),
        (410, GateState::Unsupported),
        (500, GateState::Error),
    ] {
        // The run-scoped approvals read is the enforcement evidence; its availability maps directly.
        assert_eq!(
            github::finalize_deployment_gates(enforced, None, false, status),
            (state, GateState::Enforced)
        );
        // A failed deployment-status read downgrades both gates from Enforced.
        assert_eq!(
            github::finalize_deployment_gates(enforced, Some(status), false, 200),
            (state, state)
        );
    }
    // An already-unknown gate is never upgraded by a later unavailable read.
    assert_eq!(
        github::finalize_deployment_gates(
            (GateState::Unknown, GateState::Unknown),
            Some(401),
            false,
            200
        ),
        (GateState::Unknown, GateState::Unknown)
    );
    // A truncated status page fails closed for both gates.
    assert_eq!(
        github::finalize_deployment_gates(enforced, None, true, 200),
        (GateState::Unknown, GateState::Unknown)
    );
}

#[test]
/// The decision is deterministic and order-independent so the controller's two observations compare equal.
fn double_observation_is_deterministic_and_order_independent() {
    let mut statuses = BTreeMap::new();
    statuses.insert(100, active_status(500));
    statuses.insert(200, active_status(600));
    let mut other = bound_deployment(200);
    other["payload"]["armorer_run_id"] = json!(99);
    let deployments = vec![bound_deployment(100), other];
    let approvals = vec![independent_approval()];
    let first = decide(deployments.clone(), statuses.clone(), approvals.clone());
    let second = decide(deployments.clone(), statuses.clone(), approvals.clone());
    assert_eq!(first, second);
    let mut reversed = deployments.clone();
    reversed.reverse();
    assert_eq!(decide(reversed, statuses, approvals), first);
    assert_eq!(
        github::finalize_deployment_gates(first, None, false, 200),
        github::finalize_deployment_gates(second, None, false, 200)
    );
}
