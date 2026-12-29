//! Pure, prospective service-side selection; not authentication or enforcement.
//!
//! Integration is deliberately disabled: these trust-bearing inputs have private
//! fields and no production constructors or deserializers. Only synthetic unit
//! fixtures construct them. Rust types alone cannot establish their provenance.
//! A future trusted service adapter must establish all of the following first:
//! - Local account identity from OS-authenticated session/peer credentials, with
//!   current privilege checks (including supplementary groups and UID reuse).
//! - Device identity and integrity-checked policy with protected, persistent
//!   device/profile revision history; structural validation is not authenticity.
//! - Current parent-approved account assignments from a protected authority,
//!   pinned to the exact device policy and profile revisions below.
//!
//! CLI arguments, arbitrary JSON, schema-1 Hub profiles, loopback HTTP and the
//! user-owned preview cache supply none of this provenance. No adapter is wired
//! to the CLI, agent or HTTP transport. A result selects rules only: it does not
//! grant session access, override pause/time limits or apply restrictions.

use crate::{Policy, Profile};
use std::collections::HashSet;

/// Assertion supplied by a future authenticated OS adapter, never a UI choice.
pub struct TrustedLocalAccount {
    uid: u32,
    privilege: AccountPrivilege,
}

/// Current privilege assessment; unknown must fail closed.
pub enum AccountPrivilege {
    NonAdmin,
    Admin,
    Unknown,
}

/// Current service policy after authenticity and persisted anti-rollback checks.
/// This wrapper does not perform those checks; no production source exists yet.
pub struct TrustedServicePolicy {
    device_id: String,
    policy: Policy,
}

/// Current approval snapshot from a future protected parent authority.
/// Exact policy revision pinning intentionally requires renewed approval input
/// after any policy update. This core neither persists nor refreshes approvals.
pub struct ParentApprovedBindings {
    device_id: String,
    policy_revision: u64,
    assignments: Vec<AccountBinding>,
}

struct AccountBinding {
    uid: u32,
    profile_id: String,
    profile_revision: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum BindingError {
    MissingTrustedAccount,
    UnsupportedAccount,
    MissingTrustedPolicy,
    MissingApprovedBindings,
    InvalidPolicy,
    DeviceMismatch,
    PolicyRevisionMismatch,
    AmbiguousBindings,
    UnknownProfile,
    ProfileRevisionMismatch,
    MissingBinding,
}

/// Select one profile for an asserted non-admin account, or fail closed.
/// The complete approval snapshot must be unambiguous and match the current
/// policy. Missing input never falls back to the first profile or desktop layout.
pub fn resolve_profile<'a>(
    account: Option<&TrustedLocalAccount>,
    service: Option<&'a TrustedServicePolicy>,
    bindings: Option<&ParentApprovedBindings>,
) -> Result<&'a Profile, BindingError> {
    let account = account.ok_or(BindingError::MissingTrustedAccount)?;
    if account.uid == 0 || !matches!(account.privilege, AccountPrivilege::NonAdmin) {
        return Err(BindingError::UnsupportedAccount);
    }
    let service = service.ok_or(BindingError::MissingTrustedPolicy)?;
    let bindings = bindings.ok_or(BindingError::MissingApprovedBindings)?;
    let policy = &service.policy;
    if bindings.device_id != service.device_id || policy.device_id != service.device_id {
        return Err(BindingError::DeviceMismatch);
    }
    // Structural defense only. Authenticity and persisted history are explicit
    // prerequisites of TrustedServicePolicy, not established by accepts(None).
    if !policy.accepts(&service.device_id, None) {
        return Err(BindingError::InvalidPolicy);
    }
    if bindings.policy_revision != policy.revision {
        return Err(BindingError::PolicyRevisionMismatch);
    }

    let mut uids = HashSet::new();
    let mut profiles = HashSet::new();
    let mut selected = None;
    for binding in &bindings.assignments {
        if !uids.insert(binding.uid) || !profiles.insert(&binding.profile_id) {
            return Err(BindingError::AmbiguousBindings);
        }
        let profile = policy
            .profiles
            .iter()
            .find(|p| p.id == binding.profile_id)
            .ok_or(BindingError::UnknownProfile)?;
        if binding.profile_revision != profile.revision {
            return Err(BindingError::ProfileRevisionMismatch);
        }
        if binding.uid == account.uid {
            selected = Some(profile);
        }
    }
    selected.ok_or(BindingError::MissingBinding)
}

#[cfg(test)]
mod tests;
