//! Independently approved release expectations; never learned from downloaded release files.
use super::{
    cyclonedx, io,
    sigstore::{self, ExpectedAttestation, OfflineVerifier, Trigger},
};
use crate::{
    Error, Result,
    config::{self, Config, Lock, Profile},
    trust::{
        ByteIdentity, InputIdentity, Review, WorkflowIdentity,
        capability::{AdapterId, CapabilityId, Enforcement},
        evidence::{EvidenceRequirements, InputKind, Outcome, Selection, StepKind},
        inventory::{AssetRole, ReleaseInventory},
        native::{LINUX_TARGETS, NativeAdapter, NativeCatalogV2, NativeCatalogV3, RuntimeArchive},
        policy::{EvidenceScope, Predicate, VerificationPolicy},
        require,
    },
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

pub const FEATURE_CONTEXT_NAME: &str = "armorer-verification-context-v3.json";
const MAX_CONTEXT: u64 = 4 * 1024 * 1024;

/// Only the existing supported secure release/rehearsal invoking events are representable.
#[derive(Debug, Clone, Copy, Deserialize, Serialize, JsonSchema)]
pub enum ContextTrigger {
    #[serde(rename = "push")]
    Push,
    #[serde(rename = "workflow_dispatch")]
    WorkflowDispatch,
}
impl ContextTrigger {
    /// Convert a reviewed fixed event into the native verifier's exact trigger enum.
    fn trigger(self) -> Trigger {
        match self {
            Self::Push => Trigger::Push,
            Self::WorkflowDispatch => Trigger::WorkflowDispatch,
        }
    }
}

/// The target name/version and evidence requirements are independently resolved from reviewed source.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReleaseSelection {
    pub selection: Selection,
    pub root_component_name: String,
    pub evidence_requirements: EvidenceRequirements,
}

/// Serializable claims become trusted only through an independently approved exact context digest.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReleaseExpectations {
    #[schemars(range(min = 1, max = 1))]
    #[schemars(transform = crate::schema_bounds::unsigned)]
    pub schema_version: u32,
    pub inputs: InputIdentity,
    pub caller_workflow: WorkflowIdentity,
    pub trigger: ContextTrigger,
    pub catalog: ByteIdentity,
    pub verification_policy: ByteIdentity,
    pub native_sbom_validator: ByteIdentity,
    /// One exact signer per fixed scope; multiple policy candidates never select a signer implicitly.
    #[schemars(extend("minProperties" = 5, "maxProperties" = 5, "required" = serde_json::json!(["final-artifact", "cargo-sbom-file", "sbom-predicate", "evidence-file", "inventory"])))]
    pub signers: BTreeMap<EvidenceScope, WorkflowIdentity>,
    #[schemars(length(min = 1, max = 384))]
    pub selections: Vec<ReleaseSelection>,
    pub review: Review,
}

/// Explicit v3 adds exact resolved root features independently approved for every selection.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReleaseExpectationsV3 {
    #[schemars(range(min = 3, max = 3))]
    #[schemars(transform = crate::schema_bounds::unsigned)]
    pub schema_version: u32,
    pub runtime_source: crate::trust::Source,
    pub release: ReleaseExpectations,
    /// Selection keys map to sorted unique features resolved from separately reviewed source and flags.
    /// Sortedness and key linkage are enforced at runtime (resolved_root_features), not by schema.
    #[schemars(extend("propertyNames" = serde_json::json!({"pattern": "^[A-Za-z0-9][A-Za-z0-9_-]{0,99}--[a-z0-9_]+(-[a-z0-9_]+)*--[A-Za-z0-9][A-Za-z0-9_-]{0,99}$(?![\\s\\S])"}), "additionalProperties" = serde_json::json!({"type": "array", "items": {"type": "string"}, "uniqueItems": true})))]
    pub root_features: BTreeMap<String, Vec<String>>,
}

/// Explicit Linux-only context, with independent resolved features for both baseline selections.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReleaseExpectationsV4 {
    #[schemars(range(min = 4, max = 4))]
    #[schemars(transform = crate::schema_bounds::unsigned)]
    pub schema_version: u32,
    pub runtime_source: crate::trust::Source,
    #[schemars(extend("allOf" = serde_json::json!([{"properties": {"selections": {"minItems": 2, "maxItems": 2}}}])))]
    pub release: ReleaseExpectations,
    #[schemars(extend("minProperties" = 2, "maxProperties" = 2, "propertyNames" = serde_json::json!({"pattern": "^[A-Za-z0-9][A-Za-z0-9_-]{0,99}--(x86_64|aarch64)-unknown-linux-gnu--baseline$(?![\\s\\S])"}), "additionalProperties" = serde_json::json!({"type": "array", "items": {"type": "string"}, "uniqueItems": true})))]
    pub root_features: BTreeMap<String, Vec<String>>,
}

#[derive(Clone, Copy)]
enum Edition {
    NativeV3,
    NativeV4,
}

impl Edition {
    /// Under the v4 policy only the two diagnostic pairs are optional in inventory v1.
    /// Unique validated names and relationships plus the exact count require both pairs.
    fn validate_inventory(
        self,
        inventory: &ReleaseInventory,
        config: &Config,
        policy: &VerificationPolicy,
        inputs: &InputIdentity,
        now: u64,
    ) -> Result<()> {
        inventory.validate_against(config, policy, inputs, now)?;
        if matches!(self, Self::NativeV4) {
            require(
                inventory.assets.len() == 26,
                "linux-release-asset-set-mismatch",
            )?;
        }
        Ok(())
    }
}

enum CatalogAuthority {
    NativeV2 {
        catalog: Box<NativeCatalogV2>,
        runtime_source: crate::trust::Source,
    },
    NativeV3 {
        catalog: Box<NativeCatalogV3>,
        runtime_source: crate::trust::Source,
    },
}
impl CatalogAuthority {
    /// Recheck the explicitly selected catalog without projecting native members into v1 pins.
    fn validate(&self, lock: &Lock, inputs: &InputIdentity, now: u64) -> Result<()> {
        match self {
            Self::NativeV2 {
                catalog,
                runtime_source,
            } => catalog.validate(lock, inputs, runtime_source, now),
            Self::NativeV3 {
                catalog,
                runtime_source,
            } => catalog.validate(lock, inputs, runtime_source, now),
        }
    }
    /// Both editions retain all locked tools, not only the runtime's supported host set.
    fn adapters(&self) -> &[NativeAdapter] {
        match self {
            Self::NativeV2 { catalog, .. } => &catalog.adapters,
            Self::NativeV3 { catalog, .. } => &catalog.adapters,
        }
    }
    /// Require baseline adapters from the actual approved catalog version.
    fn has_adapter(&self, id: AdapterId) -> bool {
        self.adapters().iter().any(|adapter| adapter.id == id)
    }
    /// Bind exact bytes or selected executable members according to explicit authority.
    fn matches_tool(&self, tool: &crate::trust::evidence::ToolEvidence, target: &str) -> bool {
        self.adapters()
            .iter()
            .flat_map(|a| &a.pins)
            .any(|pin| pin.matches(tool, target))
    }
    /// Require every applicable baseline input, rejecting adapters with no pins for the selection.
    fn baseline_present(&self, requirements: &EvidenceRequirements, mac: bool) -> bool {
        let baseline = |id| {
            matches!(
                id,
                AdapterId::RustNative | AdapterId::CargoCyclonedx | AdapterId::GithubSigstore
            ) || (mac && id == AdapterId::AppleNative)
        };
        let target = &requirements.selection.target;
        self.adapters()
            .iter()
            .filter(|a| baseline(a.id))
            .all(|adapter| {
                let mut pins = adapter
                    .pins
                    .iter()
                    .filter(|pin| pin.applies_to(target))
                    .peekable();
                pins.peek().is_some()
                    && pins.all(|pin| {
                        requirements
                            .tools
                            .iter()
                            .any(|tool| pin.matches(tool, target))
                    })
            })
    }
}

/// Private-constructor independently approved context, distinct from producer JSON and policy review syntax.
/// ```compile_fail
/// let context: armorer_internal::verification::context::TrustedReleaseContext = serde_json::from_str("{}").unwrap();
/// ```
pub struct TrustedReleaseContext {
    expectations: ReleaseExpectations,
    identity: ByteIdentity,
    config: Config,
    lock: Lock,
    catalog: CatalogAuthority,
    policy: VerificationPolicy,
    root_features: Option<BTreeMap<String, Vec<String>>>,
}
impl TrustedReleaseContext {
    /// Match the independently approved context SHA first, then exact config/locks/catalog/policy bytes.
    /// This reads trusted input files only; it never discovers, builds or executes a consuming repository.
    /// Requires the original three-host catalog; errors never fall back to another edition.
    pub fn open_native_v3(directory: &Path, independently_approved_sha256: &str) -> Result<Self> {
        Self::open(directory, independently_approved_sha256, Edition::NativeV3)
    }

    /// Authenticate only armorer-verification-context-v4.json and its two-host Linux catalog.
    /// Offline review does not provision a runtime or permit execution on a different host.
    pub fn open_native_v4(directory: &Path, independently_approved_sha256: &str) -> Result<Self> {
        Self::open(directory, independently_approved_sha256, Edition::NativeV4)
    }

    fn open(
        directory: &Path,
        independently_approved_sha256: &str,
        edition: Edition,
    ) -> Result<Self> {
        require(
            config::hex_digest(independently_approved_sha256, 64),
            "invalid-approved-release-context-digest",
        )?;
        require(
            std::fs::symlink_metadata(directory)?.is_dir(),
            "release-context-directory-type",
        )?;
        let filename = match edition {
            Edition::NativeV3 => FEATURE_CONTEXT_NAME,
            Edition::NativeV4 => "armorer-verification-context-v4.json",
        };
        let bytes = io::read_bounded(&directory.join(filename), MAX_CONTEXT)?;
        let identity = ByteIdentity::from_bytes(&bytes);
        require(
            identity.sha256 == independently_approved_sha256,
            "unapproved-release-context",
        )?;
        let (expectations, runtime_source, root_features) = match edition {
            Edition::NativeV3 => {
                let outer: ReleaseExpectationsV3 = io::parse(&bytes)?;
                require(
                    outer.schema_version == 3,
                    "unsupported-feature-release-context-version",
                )?;
                (outer.release, outer.runtime_source, outer.root_features)
            }
            Edition::NativeV4 => {
                let outer: ReleaseExpectationsV4 = io::parse(&bytes)?;
                require(
                    outer.schema_version == 4,
                    "unsupported-feature-release-context-version",
                )?;
                (outer.release, outer.runtime_source, outer.root_features)
            }
        };
        let now = sigstore::wall_time()?;
        require(
            expectations.schema_version == 1,
            "unsupported-release-context-version",
        )?;
        expectations.inputs.validate()?;
        expectations.review.validate_at(now)?;
        let (config, config_bytes) = config::load_config(directory)?;
        require(
            crate::digest(&config_bytes) == expectations.inputs.config_sha256,
            "approved-config-byte-mismatch",
        )?;
        if matches!(edition, Edition::NativeV4) {
            require(
                matches!(config.deliverables.as_slice(), [cli] if cli.profile == Profile::Cli
                    && cli.feature_set == "baseline"
                    && cli.targets.len() == LINUX_TARGETS.len()
                    && LINUX_TARGETS.iter().all(|target| cli.targets.iter().any(|name| name == target.name())))
                    && matches!(expectations.selections.as_slice(), [first, second]
                        if first.selection.package_version == second.selection.package_version),
                "release-context-selection-set-mismatch",
            )?;
        }
        let (lock, lock_bytes) = config::load_lock(directory, &expectations.inputs.config_sha256)?
            .ok_or_else(|| Error::Invalid("approved-release-lock-missing".into()))?;
        require(
            crate::digest(&lock_bytes) == expectations.inputs.lock_sha256
                && crate::digest(&io::read_bounded(&directory.join("Cargo.lock"), 1_048_576)?)
                    == expectations.inputs.cargo_lock_sha256
                // The lock records the runtime contract; the approved runtime may be a
                // later patch of that line.
                && crate::runtime::compatible_with(
                    &lock.runtime_version,
                    &expectations.inputs.runtime_version,
                )
                && lock.workflows.repository == expectations.inputs.run.workflow.repository
                && lock.workflows.commit == expectations.inputs.run.workflow.commit,
            "approved-release-input-mismatch",
        )?;
        expectations.catalog.validate()?;
        let catalog_bytes = io::read_bounded(&directory.join("catalog.json"), 1_048_576)?;
        expectations.catalog.matches(&catalog_bytes)?;
        let catalog = match edition {
            Edition::NativeV3 => CatalogAuthority::NativeV2 {
                catalog: io::parse(&catalog_bytes)?,
                runtime_source,
            },
            Edition::NativeV4 => CatalogAuthority::NativeV3 {
                catalog: io::parse(&catalog_bytes)?,
                runtime_source,
            },
        };
        catalog.validate(&lock, &expectations.inputs, now)?;
        for id in [
            AdapterId::RustNative,
            AdapterId::CargoCyclonedx,
            AdapterId::GithubSigstore,
        ] {
            require(catalog.has_adapter(id), "release-baseline-adapter-missing")?;
        }
        expectations.verification_policy.validate()?;
        let policy_bytes =
            io::read_bounded(&directory.join("verification-policy.json"), 1_048_576)?;
        expectations.verification_policy.matches(&policy_bytes)?;
        let policy: VerificationPolicy = io::parse(&policy_bytes)?;
        policy.validate(now)?;
        policy.accept_source(&expectations.inputs.source)?;
        let validator_approved = match edition {
            Edition::NativeV3 => {
                expectations.native_sbom_validator == cyclonedx::qualified_native_validator()?
            }
            Edition::NativeV4 => {
                require(
                    policy.supplemental_assets.len() == 1
                        && policy.supplemental_assets.get(&AssetRole::Diagnostic) == Some(&false),
                    "release-context-supplemental-policy-mismatch",
                )?;
                cyclonedx::qualified_linux_validator(&expectations.native_sbom_validator)
            }
        };
        require(
            config.repository == expectations.inputs.source.repository
                && policy.repository == config.repository
                && validator_approved,
            "release-context-authority-mismatch",
        )?;
        let context = Self {
            expectations,
            identity,
            config,
            lock,
            catalog,
            policy,
            root_features: Some(root_features),
        };
        context.validate_at(now)?;
        Ok(context)
    }

    /// Return only the exact privately retained expectation; a missing selection never falls back.
    pub(crate) fn resolved_root_features(
        &self,
        selection: &Selection,
    ) -> Result<Option<&[String]>> {
        self.root_features
            .as_ref()
            .map(|features| {
                features
                    .get(&selection.key())
                    .map(Vec::as_slice)
                    .ok_or_else(|| {
                        Error::Invalid("release-context-root-feature-set-mismatch".into())
                    })
            })
            .transpose()
    }

    /// Recheck current review/policy/catalog expiry and all independently selected contexts.
    pub(crate) fn validate_at(&self, now: u64) -> Result<()> {
        self.expectations.review.validate_at(now)?;
        self.policy.validate(now)?;
        self.catalog
            .validate(&self.lock, &self.expectations.inputs, now)?;
        let source = &self.expectations.inputs.source;
        let caller = &self.expectations.caller_workflow;
        caller.validate()?;
        require(
            caller.repository == source.repository && caller.commit == source.commit,
            "release-context-caller-mismatch",
        )?;
        let scopes = [
            (EvidenceScope::FinalArtifact, Predicate::SlsaProvenanceV1),
            (EvidenceScope::CargoSbomFile, Predicate::SlsaProvenanceV1),
            (EvidenceScope::SbomPredicate, Predicate::CycloneDxV15),
            (EvidenceScope::EvidenceFile, Predicate::SlsaProvenanceV1),
            (EvidenceScope::Inventory, Predicate::SlsaProvenanceV1),
        ];
        require(
            self.expectations.signers.len() == scopes.len(),
            "release-context-signer-set-mismatch",
        )?;
        for (scope, predicate) in scopes {
            let expected = self.attestation("context-check.json", scope, predicate)?;
            expected.validate(&self.policy)?;
            require(
                expected.run.workflow.repository == self.lock.workflows.repository
                    && expected.run.workflow.commit == self.lock.workflows.commit,
                "release-context-workflow-pin-mismatch",
            )?;
        }
        let expected_keys: BTreeSet<_> = self
            .config
            .deliverables
            .iter()
            .flat_map(|deliverable| {
                deliverable.targets.iter().map(move |target| {
                    format!(
                        "{}--{}--{}",
                        deliverable.id, target, deliverable.feature_set
                    )
                })
            })
            .collect();
        require(
            self.expectations.selections.len() == expected_keys.len() && expected_keys.len() <= 384,
            "release-context-selection-set-mismatch",
        )?;
        if let Some(features) = &self.root_features {
            require(
                features.keys().cloned().collect::<BTreeSet<_>>() == expected_keys,
                "release-context-root-feature-set-mismatch",
            )?;
        }
        let mut seen = BTreeSet::new();
        for selected in &self.expectations.selections {
            let selection = &selected.selection;
            selection.validate_against(&self.config)?;
            let key = selection.key();
            if let Some(features) = self.resolved_root_features(selection)? {
                super::graph::validate_root_feature_expectation(selection, features)?;
            }
            require(
                expected_keys.contains(&key) && seen.insert(key),
                "release-context-selection-set-mismatch",
            )?;
            require(
                !selected.root_component_name.is_empty()
                    && selected.root_component_name.len() <= 1024
                    && !selected.root_component_name.chars().any(char::is_control),
                "release-context-root-name-invalid",
            )?;
            let requirements = &selected.evidence_requirements;
            requirements.review.validate_at(now)?;
            require(
                requirements.schema_version == 1
                    && requirements.max_age_seconds > 0
                    && requirements.inputs == self.expectations.inputs
                    && requirements.selection == *selection
                    && requirements.catalog == self.expectations.catalog,
                "release-context-evidence-requirements-mismatch",
            )?;
            let mac = selection.profile != Profile::Library
                && selection.target.ends_with("-apple-darwin");
            if mac {
                require(
                    self.policy.apple_team.is_some()
                        && requirements.apple_team == self.policy.apple_team
                        && self.catalog.has_adapter(AdapterId::AppleNative),
                    "release-context-apple-requirements-missing",
                )?;
            } else {
                require(
                    requirements.apple_team.is_none(),
                    "release-context-unexpected-apple-requirements",
                )?;
            }
            let required_steps: BTreeSet<_> = if mac {
                [
                    StepKind::Build,
                    StepKind::Sign,
                    StepKind::Notarize,
                    StepKind::Package,
                ]
                .into_iter()
                .collect()
            } else {
                [StepKind::Build, StepKind::Package].into_iter().collect()
            };
            require(
                requirements.steps.keys().copied().collect::<BTreeSet<_>>() == required_steps,
                "release-context-step-set-mismatch",
            )?;
            require(
                !requirements.tools.is_empty()
                    && requirements.tools.len() <= 128
                    && requirements.required_coverage.len() <= 128
                    && requirements.allowed_exceptions.len() <= 128,
                "release-context-evidence-bounds",
            )?;
            let mut tools = BTreeSet::new();
            for tool in &requirements.tools {
                tool.bytes.validate()?;
                tool.authentication_record.validate()?;
                require(
                    tools.insert(&tool.name)
                        && tool.observed_at > 0
                        && tool.observed_at <= now
                        && tool
                            .max_age_seconds
                            .is_none_or(|age| age > 0 && now - tool.observed_at <= age)
                        && (tool.kind != InputKind::Database || tool.max_age_seconds.is_some())
                        && self.catalog.matches_tool(tool, &selection.target),
                    "release-context-tool-pin-or-time-mismatch",
                )?;
            }
            require(
                self.catalog.baseline_present(requirements, mac),
                "release-context-baseline-tool-missing",
            )?;
            let mut coverage = BTreeSet::new();
            for record in &requirements.required_coverage {
                record.tested_subject.validate()?;
                require(
                    coverage.insert(record.capability)
                        && !record.scope.trim().is_empty()
                        && record.outcome == Outcome::Passed
                        && record.enforcement == Enforcement::Enforced
                        && record.exception_ids.is_empty(),
                    "release-context-required-coverage-invalid",
                )?;
            }
            for capability in [
                CapabilityId::CargoSbom,
                CapabilityId::DependencyPolicy,
                CapabilityId::PlatformAttestations,
            ] {
                require(
                    coverage.contains(&capability),
                    "release-context-baseline-coverage-missing",
                )?;
            }
            if mac {
                require(
                    coverage.contains(&CapabilityId::AppleSigning),
                    "release-context-apple-coverage-missing",
                )?;
            }
            let mut exceptions = BTreeSet::new();
            for exception in &requirements.allowed_exceptions {
                exception.validate_at(now)?;
                require(
                    exceptions.insert(&exception.id),
                    "release-context-duplicate-exception",
                )?;
            }
            for workflow in requirements.steps.values() {
                workflow.validate()?;
                require(
                    workflow.repository == self.lock.workflows.repository
                        && workflow.commit == self.lock.workflows.commit,
                    "release-context-step-workflow-pin-mismatch",
                )?;
            }
        }
        Ok(())
    }

    /// Enforce the authenticated edition without selecting one from the offered assets.
    pub(super) fn validate_inventory(&self, inventory: &ReleaseInventory, now: u64) -> Result<()> {
        let edition = match &self.catalog {
            CatalogAuthority::NativeV2 { .. } => Edition::NativeV3,
            CatalogAuthority::NativeV3 { .. } => Edition::NativeV4,
        };
        edition.validate_inventory(inventory, &self.config, &self.policy, self.inputs(), now)
    }

    /// Only runtime provisioning, not offline context review, requires a matching execution host.
    pub(crate) fn runtime_distribution(&self) -> Result<RuntimeArchive<'_>> {
        match &self.catalog {
            CatalogAuthority::NativeV2 { catalog, .. } => Ok(catalog.runtime.archive()),
            CatalogAuthority::NativeV3 { catalog, .. } => {
                require(
                    cfg!(all(target_os = "linux", target_env = "gnu")),
                    "unsupported-runtime-platform",
                )?;
                Ok(catalog.runtime.archive())
            }
        }
    }

    /// Bind an independently opened cryptographic adapter to this exact approved policy identity.
    pub(crate) fn bind_verifier(&self, verifier: &OfflineVerifier) -> Result<()> {
        require(
            verifier.policy_identity() == &self.expectations.verification_policy,
            "release-context-verifier-policy-mismatch",
        )
    }
    /// Construct a fixed scoped request without learning signer/source/run expectations from a release.
    pub(crate) fn attestation(
        &self,
        name: &str,
        scope: EvidenceScope,
        predicate: Predicate,
    ) -> Result<ExpectedAttestation> {
        let workflow = self
            .expectations
            .signers
            .get(&scope)
            .ok_or_else(|| Error::Invalid("release-context-signer-missing".into()))?;
        let mut run = self.expectations.inputs.run.clone();
        run.workflow = workflow.clone();
        Ok(ExpectedAttestation {
            source: self.expectations.inputs.source.clone(),
            run,
            caller_workflow: self.expectations.caller_workflow.clone(),
            trigger: self.expectations.trigger.trigger(),
            predicate,
            scope,
            subject_name: name.into(),
        })
    }
    /// Return the authenticated context bytes' identity, never a producer assertion.
    pub fn identity(&self) -> &ByteIdentity {
        &self.identity
    }
    /// Borrow the exact independently approved input identities.
    pub fn inputs(&self) -> &InputIdentity {
        &self.expectations.inputs
    }
    /// Borrow independently approved intent without permitting mutation.
    pub fn config(&self) -> &Config {
        &self.config
    }
    /// Borrow the independently approved exact workflow/tool lock.
    pub fn lock(&self) -> &Lock {
        &self.lock
    }
    /// Borrow the independently approved catalog identity.
    pub fn catalog_identity(&self) -> &ByteIdentity {
        &self.expectations.catalog
    }
    /// Borrow the exact independent policy identity for constructing the pinned verifier.
    pub fn policy_identity(&self) -> &ByteIdentity {
        &self.expectations.verification_policy
    }
    /// Borrow the independently approved verification policy.
    pub fn policy(&self) -> &VerificationPolicy {
        &self.policy
    }
    /// Borrow all independently selected roots, versions and evidence requirements.
    pub fn selections(&self) -> &[ReleaseSelection] {
        &self.expectations.selections
    }
    /// Return the independently approved compiled native complete-SBOM validator identity.
    pub fn sbom_validator(&self) -> &ByteIdentity {
        &self.expectations.native_sbom_validator
    }
    /// Assemble a synthetic context from independently built parts for sibling
    /// semantic tests only; production trust comes solely from `open_native_v4`.
    #[cfg(test)]
    pub(crate) fn synthetic(
        expectations: ReleaseExpectations,
        config: Config,
        lock: Lock,
        catalog: NativeCatalogV3,
        runtime_source: crate::trust::Source,
        policy: VerificationPolicy,
        root_features: BTreeMap<String, Vec<String>>,
    ) -> Self {
        Self {
            identity: ByteIdentity::from_bytes(b"synthetic context identity"),
            expectations,
            config,
            lock,
            catalog: CatalogAuthority::NativeV3 {
                catalog: Box::new(catalog),
                runtime_source,
            },
            policy,
            root_features: Some(root_features),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trust::inventory::{Asset, expected_assets};

    #[test]
    fn only_v4_requires_both_diagnostic_pairs_in_the_authenticated_inventory() {
        const NOW: u64 = 1_790_870_400;
        let mut config: Config = toml::from_str(include_str!(
            "../../examples/trust-v1/linux-cli/armorer.toml"
        ))
        .unwrap();
        config.deliverables[0]
            .targets
            .push("aarch64-unknown-linux-gnu".into());
        let policy: VerificationPolicy = io::parse(include_bytes!(
            "../../examples/trust-v1/linux-cli/verification-policy.json"
        ))
        .unwrap();
        let mut inventory: ReleaseInventory = io::parse(include_bytes!(
            "../../examples/trust-v1/linux-cli/release-inventory.json"
        ))
        .unwrap();
        inventory.assets = expected_assets(&config, &policy)
            .unwrap()
            .into_iter()
            .map(|slot| Asset {
                name: slot.name,
                role: slot.role,
                bytes: ByteIdentity::from_bytes(b"inert"),
                subjects: slot.subjects,
                predicate: slot.predicate,
                predicate_asset: slot.predicate_asset,
            })
            .collect();
        let inputs = inventory.inputs.clone();
        let check = |edition: Edition, inventory: &ReleaseInventory| {
            edition.validate_inventory(inventory, &config, &policy, &inputs, NOW)
        };
        check(Edition::NativeV4, &inventory).unwrap();
        for target in ["x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"] {
            inventory.assets.retain(|asset| {
                !(asset.name.contains(target) && asset.name.contains(".diagnostic.json"))
            });
            check(Edition::NativeV3, &inventory).unwrap();
            assert!(check(Edition::NativeV4, &inventory).is_err());
        }
    }
}
