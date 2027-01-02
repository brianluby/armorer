//! Inventory-first authentication of every declared release asset; no fallback or artifact execution.
use super::{
    context::TrustedReleaseContext,
    cyclonedx::{OfflineSbomValidator, ValidatedSbom, qualified_native_validator},
    graph::CargoGraphV2,
    io,
    sigstore::{self, ExpectedAttestation, OfflineVerifier, VerifiedAttestation},
};
use crate::{
    Error, Result,
    config::Profile,
    trust::{
        ByteIdentity, asset_name,
        evidence::ArtifactEvidence,
        inventory::{Asset, AssetRole, INVENTORY_BUNDLE_NAME, INVENTORY_NAME, ReleaseInventory},
        policy::{EvidenceScope, Predicate},
        require,
    },
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
    time::{Duration, Instant},
};

const MAX_METADATA: u64 = 17 * 1024 * 1024;
const MAX_ASSET: u64 = 1024 * 1024 * 1024;
const MAX_TOTAL: u64 = 4 * 1024 * 1024 * 1024;
const MAX_FILES: usize = 8194;
const DEADLINE: Duration = Duration::from_secs(20 * 60);

/// Check the complete authenticated claim before copying any asset bytes.
fn preflight_assets(assets: &[Asset], retained_bytes: u64) -> Result<()> {
    require(assets.len() <= MAX_FILES - 2, "release-file-count-limit")?;
    let mut total = retained_bytes;
    require(total <= MAX_TOTAL, "release-total-byte-limit")?;
    for asset in assets {
        require(
            asset.bytes.size <= asset_cap(asset.role),
            "release-asset-byte-limit",
        )?;
        total = total
            .checked_add(asset.bytes.size)
            .ok_or_else(|| Error::Invalid("release-total-byte-limit".into()))?;
        require(total <= MAX_TOTAL, "release-total-byte-limit")?;
    }
    Ok(())
}

/// Complete authenticated file/graph/schema evidence, distinct from publication or operational acceptance.
/// A failed required slot produces no result, and ordinary JSON cannot manufacture this result.
/// ```compile_fail
/// let proof: armorer_internal::verification::release::AuthenticatedReleaseFiles = serde_json::from_str("{}").unwrap();
/// ```
pub struct AuthenticatedReleaseFiles {
    workspace: tempfile::TempDir,
    inventory: ReleaseInventory,
    inventory_proof: VerifiedAttestation,
    attestations: BTreeMap<String, VerifiedAttestation>,
    sboms: BTreeMap<String, ValidatedSbom>,
    identities: BTreeMap<String, ByteIdentity>,
    context_identity: ByteIdentity,
}
impl AuthenticatedReleaseFiles {
    /// Authenticate inventory before parsing its claims, then rehash every offered file and verify every bundle.
    /// Independently approved context and the exact approved native adapters are mandatory.
    pub fn verify(
        directory: &Path,
        context: &TrustedReleaseContext,
        verifier: &OfflineVerifier,
        sbom_validator: &OfflineSbomValidator,
    ) -> Result<Self> {
        let started = Instant::now();
        context.validate_at(sigstore::wall_time()?)?;
        // An archive may be qualified on either Linux host, but release verification
        // must run on the one whose exact validator was independently approved.
        require(
            *context.sbom_validator() == qualified_native_validator()?,
            "release-sbom-validator-context-mismatch",
        )?;
        context.bind_verifier(verifier)?;
        require(
            fs::symlink_metadata(directory)?.is_dir(),
            "release-download-directory-type",
        )?;
        let workspace = crate::filesystem::private_tempdir("armorer-release-files-", None)?;
        let inventory_path = workspace.path().join(INVENTORY_NAME);
        let bundle_path = workspace.path().join(INVENTORY_BUNDLE_NAME);
        let inventory_identity = io::snapshot(
            &directory.join(INVENTORY_NAME),
            &inventory_path,
            MAX_METADATA,
        )?;
        let inventory_bundle = io::snapshot(
            &directory.join(INVENTORY_BUNDLE_NAME),
            &bundle_path,
            io::MAX_BUNDLE,
        )?;
        io::readonly(&inventory_path, false)?;
        io::readonly(&bundle_path, false)?;
        // The observed digest is a subject candidate. Source, signer, run, trigger and roots are independent.
        let inventory_expected = context.attestation(
            INVENTORY_NAME,
            EvidenceScope::Inventory,
            Predicate::SlsaProvenanceV1,
        )?;
        let inventory_proof = verifier.verify(
            &inventory_path,
            &inventory_identity,
            &bundle_path,
            &inventory_expected,
        )?;
        require(
            inventory_proof.bundle() == &inventory_bundle,
            "inventory-authentication-bundle-mismatch",
        )?;
        // No asset filenames, graph claims or other producer JSON are read before that authentication succeeds.
        let inventory: ReleaseInventory =
            io::parse(&io::read_bounded(&inventory_path, MAX_METADATA)?)?;
        preflight_assets(
            &inventory.assets,
            inventory_identity.size + inventory_bundle.size,
        )?;
        context.validate_inventory(&inventory, sigstore::wall_time()?)?;
        // Names are unique after validation; one index replaces the per-asset linear
        // scans below so maximum-scale releases stay inside the verification budget.
        let by_name: BTreeMap<&str, &Asset> = inventory
            .assets
            .iter()
            .map(|asset| (asset.name.as_str(), asset))
            .collect();
        let names: BTreeSet<_> = inventory
            .assets
            .iter()
            .map(|asset| asset.name.clone())
            .chain([INVENTORY_NAME.into(), INVENTORY_BUNDLE_NAME.into()])
            .collect();
        compare_directory(directory, &names)?;
        let mut identities = BTreeMap::from([
            (INVENTORY_NAME.into(), inventory_identity),
            (INVENTORY_BUNDLE_NAME.into(), inventory_bundle),
        ]);
        for asset in &inventory.assets {
            deadline(started)?;
            let cap = asset_cap(asset.role);
            require(asset.bytes.size <= cap, "release-asset-byte-limit")?;
            let path = workspace.path().join(&asset.name);
            let identity = io::snapshot(&directory.join(&asset.name), &path, asset.bytes.size)?;
            require(
                identity == asset.bytes,
                "authenticated-release-asset-byte-mismatch",
            )?;
            io::readonly(&path, false)?;
            identities.insert(asset.name.clone(), identity);
        }
        let mut attestations = BTreeMap::new();
        for asset in inventory
            .assets
            .iter()
            .filter(|asset| asset.role == AssetRole::AttestationBundle)
        {
            deadline(started)?;
            context.validate_at(sigstore::wall_time()?)?;
            require(
                asset.subjects.len() == 1,
                "release-attestation-subject-count",
            )?;
            let subject = by_name
                .get(asset.subjects[0].as_str())
                .ok_or_else(|| Error::Invalid("release-attestation-subject-missing".into()))?;
            let predicate = asset
                .predicate
                .ok_or_else(|| Error::Invalid("release-attestation-predicate-missing".into()))?;
            let scope = slot_scope(subject.role, predicate)?;
            let expected = context.attestation(&subject.name, scope, predicate)?;
            let proof = verifier.verify(
                &workspace.path().join(&subject.name),
                &subject.bytes,
                &workspace.path().join(&asset.name),
                &expected,
            )?;
            require(
                proof.bundle() == &asset.bytes,
                "release-attestation-bundle-byte-mismatch",
            )?;
            attestations.insert(asset.name.clone(), proof);
        }
        let mut sboms = BTreeMap::new();
        for selected in context.selections() {
            deadline(started)?;
            let key = selected.selection.key();
            let sbom_name = format!("{key}.cdx.json");
            let graph_name = format!("{key}.cargo-graph.json");
            let sbom_identity = identities
                .get(&sbom_name)
                .ok_or_else(|| Error::Invalid("authenticated-sbom-missing".into()))?;
            let sbom =
                sbom_validator.validate(&workspace.path().join(&sbom_name), sbom_identity)?;
            require(
                sbom.validator() == context.sbom_validator(),
                "release-sbom-validator-context-mismatch",
            )?;
            let final_name = format!(
                "{key}{}",
                if selected.selection.profile == Profile::Library {
                    ".crate"
                } else {
                    ".tar.gz"
                }
            );
            let predicate_bundle = format!("{final_name}.sbom.sigstore.json");
            let proof = attestations
                .get(&predicate_bundle)
                .ok_or_else(|| Error::Invalid("authenticated-sbom-predicate-missing".into()))?;
            validate_sbom_slot(proof.expected(), &final_name)?;
            require(
                identities.get(&final_name) == Some(proof.subject())
                    && proof.predicate() == sbom.document(),
                "authenticated-sbom-predicate-document-mismatch",
            )?;
            let graph: CargoGraphV2 = io::parse(&io::read_bounded(
                &workspace.path().join(&graph_name),
                MAX_METADATA,
            )?)?;
            if let Some(features) = context.resolved_root_features(&selected.selection)? {
                graph.validate_against_with_resolved_features(
                    context.config(),
                    &selected.selection,
                    &selected.root_component_name,
                    context.inputs(),
                    &context.lock().workflows.commit,
                    features,
                )?;
            } else {
                graph.validate_against(
                    context.config(),
                    &selected.selection,
                    &selected.root_component_name,
                    context.inputs(),
                    &context.lock().workflows.commit,
                )?;
            }
            graph.compare_sbom(sbom.document())?;
            let mut records = vec![format!("{key}.build.json"), format!("{key}.package.json")];
            if selected.selection.profile != Profile::Library
                && selected.selection.target == "aarch64-apple-darwin"
            {
                records.push(format!("{key}.apple.json"));
            }
            for name in records {
                let evidence: ArtifactEvidence = io::parse(&io::read_bounded(
                    &workspace.path().join(&name),
                    MAX_METADATA,
                )?)?;
                evidence.validate_against_requirements(
                    context.config(),
                    &inventory,
                    &selected.evidence_requirements,
                    sigstore::wall_time()?,
                )?;
                // References require actual retained authenticated report bytes, never a producer's bare hash.
                for reference in evidence
                    .steps
                    .iter()
                    .flat_map(|step| &step.platform_evidence)
                    .chain(
                        evidence
                            .apple_assertions
                            .iter()
                            .map(|apple| &apple.notarization_log),
                    )
                {
                    validate_retained_reference(&inventory.assets, reference, &final_name)?;
                }
            }
            sboms.insert(sbom_name, sbom);
        }
        // Optional reporting assets are still byte-authenticated. Unsupported required semantic adapters fail closed.
        require(
            !context
                .policy()
                .supplemental_assets
                .values()
                .any(|required| *required),
            "required-supplemental-release-semantics-unsupported",
        )?;
        deadline(started)?;
        context.validate_at(sigstore::wall_time()?)?;
        compare_directory(directory, &names)?;
        for (name, identity) in &identities {
            deadline(started)?;
            require(
                io::identity(
                    &workspace.path().join(name),
                    if name == INVENTORY_BUNDLE_NAME {
                        io::MAX_BUNDLE
                    } else if name == INVENTORY_NAME {
                        MAX_METADATA
                    } else {
                        asset_cap(
                            by_name
                                .get(name.as_str())
                                .ok_or_else(|| {
                                    Error::Invalid("release-snapshot-asset-missing".into())
                                })?
                                .role,
                        )
                    },
                )? == *identity,
                "release-snapshot-changed",
            )?;
        }
        Ok(Self {
            workspace,
            inventory,
            inventory_proof,
            attestations,
            sboms,
            identities,
            context_identity: context.identity().clone(),
        })
    }

    /// Borrow the authenticated exact inventory, without allowing producer claims to mutate the proof.
    pub fn inventory(&self) -> &ReleaseInventory {
        &self.inventory
    }
    /// Borrow the actual cryptographic proof that authenticated the inventory before it was parsed.
    pub fn inventory_proof(&self) -> &VerifiedAttestation {
        &self.inventory_proof
    }
    /// Total verified bundles: every asset attestation plus the inventory proof.
    pub fn verified_bundle_count(&self) -> usize {
        self.attestations.len() + 1
    }
    /// Borrow every verified bundle proof; no verified subset can construct this result.
    pub fn attestations(&self) -> &BTreeMap<String, VerifiedAttestation> {
        &self.attestations
    }
    /// Borrow complete validated SBOM documents already compared with verified predicates and selected graphs.
    pub fn sboms(&self) -> &BTreeMap<String, ValidatedSbom> {
        &self.sboms
    }
    /// Return the independent context identity used throughout this complete file verification.
    pub fn context_identity(&self) -> &ByteIdentity {
        &self.context_identity
    }
    /// Read one inert verified snapshot only after rechecking its exact identity; never execute or extract it.
    pub fn asset_bytes(&self, name: &str) -> Result<Vec<u8>> {
        let expected = self
            .identities
            .get(name)
            .ok_or_else(|| Error::Invalid("authenticated-release-asset-missing".into()))?;
        let cap = if name == INVENTORY_NAME {
            MAX_METADATA
        } else if name == INVENTORY_BUNDLE_NAME {
            io::MAX_BUNDLE
        } else {
            asset_cap(
                self.inventory
                    .assets
                    .iter()
                    .find(|asset| asset.name == name)
                    .ok_or_else(|| Error::Invalid("authenticated-release-asset-missing".into()))?
                    .role,
            )
        };
        let bytes = io::read_bounded(&self.workspace.path().join(name), cap)?;
        expected.matches(&bytes)?;
        Ok(bytes)
    }
}

/// Recheck the cryptographically matched subject/scope/predicate at the local selected-SBOM boundary.
/// Inventory validation already enforces the pairing; this check never relies on a filename alone.
fn validate_sbom_slot(expected: &ExpectedAttestation, final_name: &str) -> Result<()> {
    require(
        expected.subject_name == final_name
            && expected.scope == EvidenceScope::SbomPredicate
            && expected.predicate == Predicate::CycloneDxV15,
        "authenticated-sbom-predicate-slot-mismatch",
    )
}

/// Require retained evidence bytes, an admitted evidence role and scope to this exact distributable.
fn validate_retained_reference(
    assets: &[Asset],
    reference: &ByteIdentity,
    final_name: &str,
) -> Result<()> {
    require(
        assets.iter().any(|asset| {
            asset.bytes == *reference
                && asset.subjects.iter().any(|subject| subject == final_name)
                && matches!(
                    asset.role,
                    AssetRole::Diagnostic
                        | AssetRole::BuildEvidence
                        | AssetRole::PackageEvidence
                        | AssetRole::TransformationEvidence
                )
        }),
        "release-platform-evidence-bytes-not-retained",
    )
}

/// Authenticate one pre-inventory slot. A partial proof never constructs a release or writer permit.
pub fn verify_linux_payload(
    context: &TrustedReleaseContext,
    verifier: &OfflineVerifier,
    subject: &Path,
    bundle: &Path,
    predicate_asset: Option<&Path>,
) -> Result<VerifiedAttestation> {
    context.validate_at(sigstore::wall_time()?)?;
    context.bind_verifier(verifier)?;
    let name = subject
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| Error::Invalid("linux-subject-name".into()))?;
    let predicate = if predicate_asset.is_some() {
        Predicate::CycloneDxV15
    } else {
        Predicate::SlsaProvenanceV1
    };
    let (scope, cap) = linux_slot(context, name, predicate, predicate_asset)?;
    let expected = context.attestation(name, scope, predicate)?;
    let proof = verifier.verify(subject, &io::identity(subject, cap)?, bundle, &expected)?;
    if let Some(path) = predicate_asset {
        require(
            proof.predicate()
                == &io::parse::<serde_json::Value>(&io::read_bounded(path, MAX_METADATA)?)?,
            "authenticated-sbom-predicate-document-mismatch",
        )?;
    }
    context.validate_at(sigstore::wall_time()?)?;
    Ok(proof)
}

/// Select the exact approved slot for one pre-inventory subject; a partial or
/// cross-selection pairing never authenticates. Split out so the security
/// pairing is testable without native cryptography.
fn linux_slot(
    context: &TrustedReleaseContext,
    name: &str,
    predicate: Predicate,
    predicate_asset: Option<&Path>,
) -> Result<(EvidenceScope, u64)> {
    if name == INVENTORY_NAME && predicate_asset.is_none() {
        return Ok((EvidenceScope::Inventory, MAX_METADATA));
    }
    let assets = crate::trust::inventory::expected_assets(context.config(), context.policy())?;
    let role = assets
        .iter()
        .find(|asset| asset.name == name)
        .ok_or_else(|| Error::Invalid("linux-subject-not-selected".into()))?
        .role;
    let paired = assets.iter().any(|slot| {
        slot.predicate == Some(predicate)
            && matches!(slot.subjects.as_slice(), [subject] if subject == name)
            && slot.predicate_asset.as_deref()
                == predicate_asset.and_then(|p| p.file_name()?.to_str())
    });
    require(paired, "linux-attestation-slot-mismatch")?;
    Ok((slot_scope(role, predicate)?, asset_cap(role)))
}
/// Map exact role/predicate relationships to independently approved signer scopes.
fn slot_scope(role: AssetRole, predicate: Predicate) -> Result<EvidenceScope> {
    match (role, predicate) {
        (AssetRole::Distributable, Predicate::CycloneDxV15) => Ok(EvidenceScope::SbomPredicate),
        (AssetRole::Distributable, Predicate::SlsaProvenanceV1) => Ok(EvidenceScope::FinalArtifact),
        (AssetRole::CargoSbom, Predicate::SlsaProvenanceV1) => Ok(EvidenceScope::CargoSbomFile),
        (
            AssetRole::CargoGraph
            | AssetRole::BuildEvidence
            | AssetRole::PackageEvidence
            | AssetRole::TransformationEvidence
            | AssetRole::Diagnostic
            | AssetRole::EmbeddedMetadata
            | AssetRole::RebuildEvidence
            | AssetRole::NativeSbom,
            Predicate::SlsaProvenanceV1,
        ) => Ok(EvidenceScope::EvidenceFile),
        _ => Err(Error::Invalid("release-slot-scope-unsupported".into())),
    }
}
/// Enforce fixed per-role caps in addition to the aggregate release budget.
fn asset_cap(role: AssetRole) -> u64 {
    match role {
        AssetRole::Distributable => MAX_ASSET,
        AssetRole::AttestationBundle => io::MAX_BUNDLE,
        _ => MAX_METADATA,
    }
}
/// Refuse partial work after the fixed complete-consumer deadline has elapsed.
fn deadline(started: Instant) -> Result<()> {
    require(
        started.elapsed() < DEADLINE,
        "release-verification-deadline",
    )
}
/// Require a bounded exact set of safe regular leaves; no source directory entry becomes an authority.
fn compare_directory(directory: &Path, expected: &BTreeSet<String>) -> Result<()> {
    let mut actual = BTreeSet::new();
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| Error::Invalid("release-download-name-invalid".into()))?;
        require(
            actual.len() < MAX_FILES && asset_name(&name) && entry.file_type()?.is_file(),
            "release-download-entry-type-or-count",
        )?;
        actual.insert(name);
    }
    require(actual == *expected, "release-download-file-set-mismatch")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    /// A late oversized claim fails before any asset pathname or copy is attempted.
    fn all_asset_budgets_are_preflighted() {
        let asset = |size| Asset {
            name: "not-opened.tar.gz".into(),
            role: AssetRole::Distributable,
            bytes: ByteIdentity {
                sha256: "a".repeat(64),
                size,
            },
            subjects: vec![],
            predicate: None,
            predicate_asset: None,
        };
        preflight_assets(&[asset(MAX_ASSET)], MAX_TOTAL - MAX_ASSET).unwrap();
        assert!(
            matches!(preflight_assets(&[asset(MAX_ASSET), asset(1)], MAX_TOTAL - MAX_ASSET).unwrap_err(), Error::Invalid(code) if code == "release-total-byte-limit")
        );
        assert!(
            matches!(preflight_assets(&[asset(MAX_ASSET + 1)], 0).unwrap_err(), Error::Invalid(code) if code == "release-asset-byte-limit")
        );
        assert!(
            matches!(preflight_assets(&[], u64::MAX).unwrap_err(), Error::Invalid(code) if code == "release-total-byte-limit")
        );
        let assets = vec![asset(1); MAX_FILES - 1];
        assert!(
            matches!(preflight_assets(&assets, 0).unwrap_err(), Error::Invalid(code) if code == "release-file-count-limit")
        );
    }

    /// Authenticated-looking bytes scoped to selection A cannot satisfy selection B's retained reference.
    #[test]
    fn retained_platform_evidence_requires_the_current_distributable_subject() {
        let first = "app--x86_64-unknown-linux-gnu--minimal.tar.gz";
        let second = "app--aarch64-unknown-linux-gnu--minimal.tar.gz";
        let bytes = ByteIdentity::from_bytes(b"retained first-selection evidence");
        for role in [
            AssetRole::Diagnostic,
            AssetRole::BuildEvidence,
            AssetRole::PackageEvidence,
            AssetRole::TransformationEvidence,
        ] {
            let mut asset = Asset {
                name: "first-selection.build.json".into(),
                role,
                bytes: bytes.clone(),
                subjects: vec![first.into()],
                predicate: None,
                predicate_asset: None,
            };
            validate_retained_reference(&[asset.clone()], &bytes, first).unwrap();
            assert!(validate_retained_reference(&[asset.clone()], &bytes, second).is_err());
            asset.subjects.clear();
            assert!(validate_retained_reference(&[asset.clone()], &bytes, first).is_err());
            asset.subjects.push(second.into());
            validate_retained_reference(&[asset.clone()], &bytes, second).unwrap();
            asset.bytes = ByteIdentity::from_bytes(b"different retained bytes");
            assert!(validate_retained_reference(&[asset.clone()], &bytes, second).is_err());
            asset.bytes = bytes.clone();
            asset.role = AssetRole::Distributable;
            assert!(validate_retained_reference(&[asset], &bytes, second).is_err());
        }
    }

    #[test]
    /// Check post-crypto identity semantics only; no synthetic claim constructs a signature proof.
    fn selected_sbom_slot_rejects_another_target_scope_or_predicate() {
        use crate::trust::{RunIdentity, Source, WorkflowIdentity};
        let final_name = "app--x86_64-unknown-linux-gnu--minimal.tar.gz";
        let workflow = WorkflowIdentity {
            repository: "fixture/workflows".into(),
            path: ".github/workflows/release.yml".into(),
            commit: "b".repeat(40),
        };
        let mut expected = ExpectedAttestation {
            source: Source {
                repository: "fixture/project".into(),
                commit: "a".repeat(40),
                git_ref: "refs/tags/v1.0.0".into(),
            },
            run: RunIdentity {
                id: 12,
                attempt: 1,
                workflow: workflow.clone(),
            },
            caller_workflow: WorkflowIdentity {
                repository: "fixture/project".into(),
                path: workflow.path.clone(),
                commit: "a".repeat(40),
            },
            trigger: sigstore::Trigger::Push,
            scope: EvidenceScope::SbomPredicate,
            predicate: Predicate::CycloneDxV15,
            subject_name: final_name.into(),
        };
        validate_sbom_slot(&expected, final_name).unwrap();
        expected.subject_name = "app--aarch64-unknown-linux-gnu--minimal.tar.gz".into();
        assert!(validate_sbom_slot(&expected, final_name).is_err());
        expected.subject_name = final_name.into();
        expected.scope = EvidenceScope::FinalArtifact;
        assert!(validate_sbom_slot(&expected, final_name).is_err());
        expected.scope = EvidenceScope::SbomPredicate;
        expected.predicate = Predicate::SlsaProvenanceV1;
        assert!(validate_sbom_slot(&expected, final_name).is_err());
    }
    #[test]
    /// Exact regular-leaf downloads reject extras, missing leaves and nested paths.
    fn downloaded_file_set_is_exact_and_never_traverses_subdirectories() {
        let directory = tempfile::tempdir().unwrap();
        let names = BTreeSet::from(["inventory.json".into(), "artifact.tar.gz".into()]);
        for name in &names {
            fs::write(directory.path().join(name), b"inert").unwrap();
        }
        compare_directory(directory.path(), &names).unwrap();
        fs::write(directory.path().join("extra.json"), b"extra").unwrap();
        assert!(compare_directory(directory.path(), &names).is_err());
        fs::remove_file(directory.path().join("extra.json")).unwrap();
        fs::remove_file(directory.path().join("artifact.tar.gz")).unwrap();
        assert!(compare_directory(directory.path(), &names).is_err());
        fs::create_dir(directory.path().join("artifact.tar.gz")).unwrap();
        fs::write(directory.path().join("artifact.tar.gz/hidden"), b"inert").unwrap();
        assert!(compare_directory(directory.path(), &names).is_err());
    }
    #[cfg(unix)]
    #[test]
    /// A leaf symlink cannot substitute an authentic-looking safe filename.
    fn downloaded_safe_name_cannot_hide_symlinked_bytes() {
        use std::os::unix::fs::symlink;
        let directory = tempfile::tempdir().unwrap();
        let outside = tempfile::NamedTempFile::new().unwrap();
        fs::write(outside.path(), b"inert").unwrap();
        symlink(outside.path(), directory.path().join("artifact.tar.gz")).unwrap();
        assert!(
            compare_directory(
                directory.path(),
                &BTreeSet::from(["artifact.tar.gz".into()])
            )
            .is_err()
        );
    }
    /// The pre-inventory slot gate accepts only the exact approved pairing; a
    /// wrong predicate filename or a foreign selection never authenticates.
    #[test]
    fn linux_preflight_slot_requires_the_exact_approved_pairing() {
        use crate::trust::{
            Review, RunIdentity, Source, WorkflowIdentity,
            capability::{AdapterId, CapabilityId, Enforcement, adapter_capability},
            evidence::{Coverage, InputKind, Outcome, StepKind},
            native::{
                DistributionFormat, NativeAdapter, NativeCatalogV3, NativePin, NativeTarget,
                PinMaterial, RuntimeDistributionV2, RuntimeMember,
            },
            policy::{SignerRule, TrustBackend, TrustRoots, VerificationMode},
        };
        use crate::verification::context::{ContextTrigger, ReleaseExpectations, ReleaseSelection};
        let now = sigstore::wall_time().unwrap();
        let review = Review {
            owner: "fixture-reviewer".into(),
            rationale: "Synthetic slot-pairing test only; no release acceptance".into(),
            reviewed_at: now - 60,
            expires_at: now + 3600,
            record: ByteIdentity::from_bytes(b"synthetic slot review record"),
        };
        let source = Source {
            repository: "fixture/project".into(),
            commit: "a".repeat(40),
            git_ref: "refs/tags/v1.0.0".into(),
        };
        let signer = WorkflowIdentity {
            repository: "fixture/workflows".into(),
            path: ".github/workflows/release.yml".into(),
            commit: "b".repeat(40),
        };
        let caller = WorkflowIdentity {
            repository: source.repository.clone(),
            path: ".github/workflows/release.yml".into(),
            commit: source.commit.clone(),
        };
        let config: crate::config::Config = toml::from_str(
            "schema_version = 1\nrepository = \"fixture/project\"\ntoolchain = \"1.95.0\"\n\
             [[deliverables]]\nid = \"app\"\nprofile = \"cli\"\npackage = \"app\"\nbinary = \"app\"\n\
             targets = [\"x86_64-unknown-linux-gnu\", \"aarch64-unknown-linux-gnu\"]\nfeature_set = \"baseline\"\n\
             [feature_sets.baseline]\ndefault_features = true\nfeatures = []\n\
             [policy]\nlicense_file = \"LICENSE\"\nattestations = \"required\"\n",
        )
        .unwrap();
        let lock = crate::config::Lock {
            schema_version: 1,
            config_sha256: "c".repeat(64),
            runtime_version: "0.1.0".into(),
            workflows: crate::config::WorkflowPin {
                repository: signer.repository.clone(),
                commit: signer.commit.clone(),
            },
            tools: BTreeMap::new(),
        };
        let runtime_source = Source {
            repository: "fixture/armorer".into(),
            commit: "e".repeat(40),
            git_ref: "refs/heads/main".into(),
        };
        let distribution = ByteIdentity::from_bytes(b"synthetic two-host runtime archive");
        let runtime = RuntimeDistributionV2 {
            schema_version: 2,
            version: "0.1.0".into(),
            source: runtime_source.clone(),
            compiler: "1.95.0".into(),
            cargo_lock: ByteIdentity::from_bytes(b"synthetic runtime Cargo.lock"),
            build_workflow: WorkflowIdentity {
                repository: runtime_source.repository.clone(),
                path: ".github/workflows/development.yml".into(),
                commit: runtime_source.commit.clone(),
            },
            authentication_record: ByteIdentity::from_bytes(b"synthetic runtime qualification"),
            distribution: distribution.clone(),
            members: [NativeTarget::LinuxX86, NativeTarget::LinuxArm]
                .into_iter()
                .map(|target| {
                    (
                        target,
                        RuntimeMember {
                            name: target.runtime_member(),
                            bytes: ByteIdentity::from_bytes(
                                &format!("synthetic executed member {:<64}", target.name())
                                    .into_bytes(),
                            ),
                        },
                    )
                })
                .collect(),
        };
        let adapters: Vec<NativeAdapter> = [
            AdapterId::RustNative,
            AdapterId::CargoCyclonedx,
            AdapterId::GithubSigstore,
        ]
        .into_iter()
        .map(|id| NativeAdapter {
            id,
            capability: adapter_capability(id),
            config_versions: vec![1],
            runtime_versions: vec!["0.1.0".into()],
            workflow: signer.clone(),
            pins: vec![NativePin {
                name: "rust-native".into(),
                version: "1.95.0".into(),
                kind: InputKind::Tool,
                format: DistributionFormat::Raw,
                distribution: ByteIdentity::from_bytes(b"rust-native"),
                authentication_record: ByteIdentity::from_bytes(b"synthetic tool review"),
                material: PinMaterial::Exact,
            }],
            review: review.clone(),
        })
        .collect();
        // The lock maps each tool name to one pinned distribution; give each adapter its own pin.
        let mut adapters = adapters;
        let mut tools = lock.tools.clone();
        for adapter in &mut adapters {
            let name = format!("{:?}", adapter.id).to_lowercase();
            let distribution = ByteIdentity::from_bytes(name.as_bytes());
            adapter.pins[0].name = name.clone();
            adapter.pins[0].distribution = distribution.clone();
            tools.insert(
                name,
                crate::config::ToolPin {
                    version: "1.95.0".into(),
                    sha256: distribution.sha256.clone(),
                },
            );
        }
        let lock = crate::config::Lock { tools, ..lock };
        let catalog = NativeCatalogV3 {
            schema_version: 3,
            previous_catalog: None,
            runtime,
            adapters: adapters.clone(),
        };
        let catalog_identity = ByteIdentity::from_bytes(&serde_json::to_vec(&catalog).unwrap());
        let inputs = crate::trust::InputIdentity {
            source: source.clone(),
            config_sha256: lock.config_sha256.clone(),
            lock_sha256: "f".repeat(64),
            cargo_lock_sha256: "1".repeat(64),
            runtime: distribution,
            runtime_version: "0.1.0".into(),
            run: RunIdentity {
                id: 12,
                attempt: 1,
                workflow: signer.clone(),
            },
        };
        let scopes = [
            (EvidenceScope::FinalArtifact, Predicate::SlsaProvenanceV1),
            (EvidenceScope::CargoSbomFile, Predicate::SlsaProvenanceV1),
            (EvidenceScope::SbomPredicate, Predicate::CycloneDxV15),
            (EvidenceScope::EvidenceFile, Predicate::SlsaProvenanceV1),
            (EvidenceScope::Inventory, Predicate::SlsaProvenanceV1),
        ];
        let policy = crate::trust::policy::VerificationPolicy {
            mode: VerificationMode::Release,
            schema_version: 1,
            repository: source.repository.clone(),
            sources: vec![source.clone()],
            signers: scopes
                .iter()
                .map(|(scope, predicate)| SignerRule {
                    predicate: *predicate,
                    workflow: signer.clone(),
                    scope: *scope,
                })
                .collect(),
            roots: TrustRoots {
                backend: TrustBackend::SigstorePublicGood,
                trusted_root: ByteIdentity::from_bytes(b"synthetic trusted root"),
                verifier: ByteIdentity::from_bytes(b"synthetic verifier"),
                verifier_version: "2.102.0".into(),
                review: review.clone(),
            },
            deny_self_hosted_runners: true,
            supplemental_assets: [(AssetRole::Diagnostic, false)].into(),
            apple_team: None,
            historical: vec![],
            review: review.clone(),
        };
        let selections: Vec<ReleaseSelection> =
            ["x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"]
                .into_iter()
                .map(|target| {
                    let selection = crate::trust::evidence::Selection {
                        deliverable_id: "app".into(),
                        profile: Profile::Cli,
                        package: "app".into(),
                        package_version: "1.0.0".into(),
                        binary: Some("app".into()),
                        target: target.into(),
                        feature_set: "baseline".into(),
                        default_features: true,
                        features: vec![],
                        toolchain: "1.95.0".into(),
                    };
                    ReleaseSelection {
                        selection: selection.clone(),
                        root_component_name: "app".into(),
                        evidence_requirements: crate::trust::evidence::EvidenceRequirements {
                            schema_version: 1,
                            inputs: inputs.clone(),
                            selection,
                            catalog: catalog_identity.clone(),
                            max_age_seconds: 3600,
                            steps: [StepKind::Build, StepKind::Package]
                                .into_iter()
                                .map(|kind| (kind, signer.clone()))
                                .collect(),
                            tools: adapters
                                .iter()
                                .map(|adapter| crate::trust::evidence::ToolEvidence {
                                    name: adapter.pins[0].name.clone(),
                                    kind: InputKind::Tool,
                                    version: "1.95.0".into(),
                                    bytes: adapter.pins[0].distribution.clone(),
                                    authentication_record: adapter.pins[0]
                                        .authentication_record
                                        .clone(),
                                    observed_at: now - 30,
                                    max_age_seconds: None,
                                })
                                .collect(),
                            required_coverage: [
                                CapabilityId::CargoSbom,
                                CapabilityId::DependencyPolicy,
                                CapabilityId::PlatformAttestations,
                            ]
                            .into_iter()
                            .map(|capability| Coverage {
                                capability,
                                scope: "synthetic baseline coverage".into(),
                                tested_subject: ByteIdentity::from_bytes(
                                    b"synthetic coverage subject",
                                ),
                                omissions: vec![],
                                outcome: Outcome::Passed,
                                enforcement: Enforcement::Enforced,
                                exception_ids: vec![],
                            })
                            .collect(),
                            allowed_exceptions: vec![],
                            apple_team: None,
                            review: review.clone(),
                        },
                    }
                })
                .collect();
        let context = TrustedReleaseContext::synthetic(
            ReleaseExpectations {
                schema_version: 1,
                inputs: inputs.clone(),
                caller_workflow: caller,
                trigger: ContextTrigger::Push,
                catalog: catalog_identity,
                verification_policy: ByteIdentity::from_bytes(b"synthetic policy identity"),
                native_sbom_validator: ByteIdentity::from_bytes(b"synthetic linux validator"),
                signers: scopes
                    .iter()
                    .map(|(scope, _)| (*scope, signer.clone()))
                    .collect(),
                selections,
                review: review.clone(),
            },
            config,
            lock,
            catalog,
            runtime_source,
            policy,
            [
                "app--x86_64-unknown-linux-gnu--baseline",
                "app--aarch64-unknown-linux-gnu--baseline",
            ]
            .into_iter()
            .map(|key| (key.to_string(), vec![]))
            .collect(),
        );
        context.validate_at(now).unwrap();
        let final_name = "app--x86_64-unknown-linux-gnu--baseline.tar.gz";
        let sbom = "app--x86_64-unknown-linux-gnu--baseline.cdx.json";
        let predicate = Path::new(sbom);
        // The approved distributable SBOM slot pairs the exact predicate filename.
        let (scope, cap) = linux_slot(
            &context,
            final_name,
            Predicate::CycloneDxV15,
            Some(predicate),
        )
        .unwrap();
        assert_eq!(scope, EvidenceScope::SbomPredicate);
        assert_eq!(cap, MAX_ASSET);
        // The provenance slot for the same subject needs no predicate asset.
        let (scope, _) =
            linux_slot(&context, final_name, Predicate::SlsaProvenanceV1, None).unwrap();
        assert_eq!(scope, EvidenceScope::FinalArtifact);
        // The inventory slot is fixed and needs no predicate asset.
        let (scope, cap) =
            linux_slot(&context, INVENTORY_NAME, Predicate::SlsaProvenanceV1, None).unwrap();
        assert_eq!(scope, EvidenceScope::Inventory);
        assert_eq!(cap, MAX_METADATA);
        let mismatch = |name: &str, predicate_type, asset: Option<&Path>| {
            matches!(
                linux_slot(&context, name, predicate_type, asset),
                Err(Error::Invalid(code)) if code == "linux-attestation-slot-mismatch"
            )
        };
        // A wrong predicate filename never pairs, even for the right subject.
        assert!(mismatch(
            final_name,
            Predicate::CycloneDxV15,
            Some(Path::new(
                "app--aarch64-unknown-linux-gnu--baseline.cdx.json"
            ))
        ));
        // Offering the SBOM predicate without its document never pairs.
        assert!(mismatch(final_name, Predicate::CycloneDxV15, None));
        // A provenance bundle cannot borrow the SBOM slot's predicate document.
        assert!(mismatch(
            final_name,
            Predicate::SlsaProvenanceV1,
            Some(predicate)
        ));
        // The other selection's distributable is not this subject's slot.
        assert!(mismatch(
            "app--aarch64-unknown-linux-gnu--baseline.tar.gz",
            Predicate::CycloneDxV15,
            Some(predicate)
        ));
        // A subject outside the approved selection is refused before any pairing.
        assert!(matches!(
            linux_slot(
                &context,
                "unapproved--x86_64-unknown-linux-gnu--baseline.tar.gz",
                Predicate::SlsaProvenanceV1,
                None
            ),
            Err(Error::Invalid(code)) if code == "linux-subject-not-selected"
        ));
    }
    #[test]
    /// Swapping an SBOM predicate onto another evidence role cannot change its independent signer scope.
    fn scoped_predicates_reject_every_non_distributable_cyclonedx_slot() {
        assert_eq!(
            slot_scope(AssetRole::Distributable, Predicate::CycloneDxV15).unwrap(),
            EvidenceScope::SbomPredicate
        );
        for role in [
            AssetRole::CargoSbom,
            AssetRole::CargoGraph,
            AssetRole::BuildEvidence,
            AssetRole::PackageEvidence,
            AssetRole::TransformationEvidence,
            AssetRole::Diagnostic,
            AssetRole::EmbeddedMetadata,
            AssetRole::RebuildEvidence,
            AssetRole::NativeSbom,
            AssetRole::AttestationBundle,
        ] {
            assert!(slot_scope(role, Predicate::CycloneDxV15).is_err());
        }
        assert!(slot_scope(AssetRole::AttestationBundle, Predicate::SlsaProvenanceV1).is_err());
    }
}
