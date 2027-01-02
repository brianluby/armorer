//! Repository configuration, local transactions and offline release verification.
//!
//! ```
//! use armorer::config::repository_name;
//! assert!(repository_name("example/my-project"));
//! assert!(!repository_name("https://example.invalid/project"));
//! ```
//! Publication and raw authority selectors are not supported library operations.
//! ```compile_fail
//! use armorer::verification::publication::OwnedDraftController;
//! ```
//! ```compile_fail
//! use armorer::catalog::authenticate;
//! ```
//! ```compile_fail
//! use armorer::upgrade::authority::select;
//! ```
//! ```compile_fail
//! use armorer::fuzzing;
//! ```
//! ```compile_fail
//! use armorer::catalog::reviewed;
//! ```
//! ```compile_fail
//! let _: armorer::verification::context::TrustedReleaseContext = serde_json::from_str("{}").unwrap();
//! ```

pub use armorer_internal::{Error, Result, bootstrap, plan};

pub mod catalog {
    pub use armorer_internal::catalog::{
        AuthenticatedCatalog, Distribution, Tool, reviewed_v2, reviewed_v3, reviewed_v4,
    };
}
pub mod ci_policy {
    pub use armorer_internal::ci_policy::{
        Advisories, Bans, CiPolicy, DuplicatePolicy, Exception, Licenses, Sources, load,
    };
}
pub mod config {
    pub use armorer_internal::config::{
        Attestations, Config, Deliverable, FeatureSet, Lock, Policy, Profile, RepositoryFiles,
        ToolPin, WorkflowPin, load_config, load_lock, repository_name,
    };
}
/// Workspace records embedded in plans; discovery itself stays internal.
pub mod discovery {
    pub use armorer_internal::discovery::{Package, Target, Workspace};
}
pub mod init {
    pub use armorer_internal::init::{Proposal, ProposedFile, Receipt, propose, run, write};
}
pub mod upgrade {
    pub use armorer_internal::upgrade::{
        Change, Compatibility, PinChange, Plan, Receipt, Restore, RollbackPlan, SourceFormat,
        apply, apply_rollback, inspect, inspect_rollback, load_plan, load_rollback_plan, recover,
        validate_fresh,
    };
    pub mod authority {
        pub use armorer_internal::upgrade::authority::Authority;
    }
    pub mod merge {
        pub use armorer_internal::upgrade::merge::Decision;
    }
}
pub mod trust {
    pub use armorer_internal::trust::{
        ByteIdentity, InputIdentity, Review, RunIdentity, Source, WorkflowIdentity, capability,
        evidence, load_json, policy, publication,
    };
    pub mod inventory {
        pub use armorer_internal::trust::inventory::{
            Asset, AssetRequirement, AssetRole, ReleaseInventory, expected_assets,
        };
    }
    pub mod native {
        pub use armorer_internal::trust::native::{
            DistributionFormat, NativeAdapter, NativeCatalogV2, NativeCatalogV3, NativePin,
            NativeTarget, PinMaterial, RuntimeDistributionV1, RuntimeDistributionV2, RuntimeMember,
        };
    }
}
pub mod verification {
    pub use armorer_internal::verification::{apple, graph, historical, runtime};
    pub mod bundle {
        pub use armorer_internal::verification::bundle::UnverifiedBundle;
    }
    pub mod context {
        pub use armorer_internal::verification::context::{
            ContextTrigger, ReleaseExpectations, ReleaseExpectationsV3, ReleaseExpectationsV4,
            ReleaseSelection, TrustedReleaseContext,
        };
    }
    pub mod cyclonedx {
        pub use armorer_internal::verification::cyclonedx::{OfflineSbomValidator, ValidatedSbom};
    }
    pub mod manifest {
        pub use armorer_internal::verification::manifest::{
            PublicationFiles, PublicationManifest, ReleaseContextKind, ReleaseInputs,
            ReleaseInputsManifest, ReleaseInputsManifestV2,
        };
    }
    /// Data only. Provider clients, approvals and mutation methods are binary-internal.
    pub mod publication {
        pub use armorer_internal::verification::publication::{
            ApprovalKind, PublicationApproval, PublicationPlan, PublicationPolicy,
        };
    }
    pub mod release {
        pub use armorer_internal::verification::release::AuthenticatedReleaseFiles;
    }
    pub mod sigstore {
        pub use armorer_internal::verification::sigstore::{
            ExpectedAttestation, OfflineVerifier, Trigger, VerifiedAttestation,
        };
    }
}
