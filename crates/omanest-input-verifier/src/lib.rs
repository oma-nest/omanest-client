//! Authenticated structure inspection only. No access grant or Trusted* adapter.
//! See ../../../tests/authenticated-input/README.md for the versioned contract.

use ed25519_dalek::{Signature, VerifyingKey};
use omanest_core::Policy;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

const MAX_BYTES: usize = 262_144;

/// Public verification material from protected service configuration ONLY.
/// No deserializer, HTTP/cache loader, key discovery or provisioning is supplied.
#[derive(Clone)]
pub struct AuthorityPin {
    pub signer: String,
    pub key_epoch: u64,
    pub public_key: [u8; 32],
}

/// The caller must obtain this assessment from protected time handling.
/// A supplied timestamp is not itself proof of trusted time or durable freshness.
pub enum ClockAssessment {
    Known { unix_seconds: u64 },
    Suspect,
}

#[derive(Debug, PartialEq, Eq)]
pub enum VerificationError {
    Configuration,
    Size,
    Encoding,
    Signature,
    Metadata,
    Clock,
    Policy,
    Approval,
    PolicyPin,
    Mapping,
}

/// Deliberately has no variant representing permission to use a session.
#[derive(Debug, PartialEq, Eq)]
pub enum AccessBlocker {
    ProtectedFreshnessAnchorAndLocalAccountRequired,
}

pub struct Verifier {
    device_id: String,
    policy_pin: AuthorityPin,
    approval_pin: AuthorityPin,
    policy_key: VerifyingKey,
    approval_key: VerifyingKey,
}

/// Immutable authenticated structure, NOT current authority or offline permission.
/// No public constructor, deserializer, or conversion to core Trusted* wrappers.
///
/// ```compile_fail
/// use omanest_input_verifier::VerifiedStructure;
/// let forged: VerifiedStructure = serde_json::from_str("{}").unwrap();
/// ```
///
/// ```compile_fail
/// use omanest_core::account_binding::TrustedServicePolicy;
/// use omanest_input_verifier::VerifiedStructure;
/// fn promote(value: VerifiedStructure) -> TrustedServicePolicy { value.into() }
/// ```
pub struct VerifiedStructure {
    raw: Vec<u8>,
    envelope: Envelope,
    policy: PolicyDocument,
    approvals: ApprovalDocument,
    policy_pin: AuthorityPin,
    approval_pin: AuthorityPin,
}

impl VerifiedStructure {
    pub fn access_granted(&self) -> bool {
        false
    }

    pub fn access_blocker(&self) -> AccessBlocker {
        AccessBlocker::ProtectedFreshnessAnchorAndLocalAccountRequired
    }

    pub fn policy(&self) -> &Policy {
        &self.policy.policy
    }

    pub fn mapping_count(&self) -> usize {
        self.approvals.mappings.len()
    }

    pub fn exact_envelope_bytes(&self) -> &[u8] {
        &self.raw
    }

    pub fn exact_policy_bytes(&self) -> &[u8] {
        self.envelope.policy.payload.as_bytes()
    }

    pub fn exact_approval_bytes(&self) -> &[u8] {
        self.envelope.approvals.payload.as_bytes()
    }

    pub fn policy_authority(&self) -> &AuthorityPin {
        &self.policy_pin
    }

    pub fn approval_authority(&self) -> &AuthorityPin {
        &self.approval_pin
    }
}

// Field declaration order is part of the v1 canonical encoding. No maps,
// flatten, optional/default fields, floats, or untagged alternatives are used.
#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct SignedDocument {
    payload: String,
    signature: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    policy: SignedDocument,
    approvals: SignedDocument,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyDocument {
    kind: String,
    version: u32,
    signer: String,
    key_epoch: u64,
    device_id: String,
    issued_at: u64,
    expires_at: u64,
    policy: Policy,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalDocument {
    kind: String,
    version: u32,
    signer: String,
    key_epoch: u64,
    device_id: String,
    issued_at: u64,
    expires_at: u64,
    revision: u64,
    approved: bool,
    complete: bool,
    policy_revision: u64,
    signed_policy: SignedDocument,
    mappings: Vec<Mapping>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Mapping {
    uid: u32,
    profile_id: String,
    profile_revision: u64,
}

impl Verifier {
    /// Configuration provenance is a caller precondition, not inferred from JSON.
    /// Two distinct pinned authorities; key rotation requires protected config.
    pub fn from_protected_configuration(
        device_id: String,
        policy_pin: AuthorityPin,
        approval_pin: AuthorityPin,
    ) -> Result<Self, VerificationError> {
        let policy_key = VerifyingKey::from_bytes(&policy_pin.public_key)
            .map_err(|_| VerificationError::Configuration)?;
        let approval_key = VerifyingKey::from_bytes(&approval_pin.public_key)
            .map_err(|_| VerificationError::Configuration)?;
        if !identifier(&device_id)
            || !identifier(&policy_pin.signer)
            || !identifier(&approval_pin.signer)
            || policy_pin.signer == approval_pin.signer
            || policy_pin.public_key == approval_pin.public_key
            || policy_pin.key_epoch == 0
            || approval_pin.key_epoch == 0
            || policy_key.is_weak()
            || approval_key.is_weak()
        {
            return Err(VerificationError::Configuration);
        }
        Ok(Self {
            device_id,
            policy_pin,
            approval_pin,
            policy_key,
            approval_key,
        })
    }

    pub fn verify_structure(
        &self,
        bytes: &[u8],
        clock: ClockAssessment,
    ) -> Result<VerifiedStructure, VerificationError> {
        if bytes.len() > MAX_BYTES {
            return Err(VerificationError::Size);
        }
        let envelope: Envelope = canonical(bytes)?;
        let policy: PolicyDocument = authenticate(&envelope.policy, &self.policy_key)?;
        let approvals: ApprovalDocument = authenticate(&envelope.approvals, &self.approval_key)?;
        if policy.kind != "omanest.policy"
            || approvals.kind != "omanest.parent-approvals"
            || policy.version != 1
            || approvals.version != 1
            || policy.signer != self.policy_pin.signer
            || approvals.signer != self.approval_pin.signer
            || policy.key_epoch != self.policy_pin.key_epoch
            || approvals.key_epoch != self.approval_pin.key_epoch
            || policy.device_id != self.device_id
            || approvals.device_id != self.device_id
        {
            return Err(VerificationError::Metadata);
        }
        let ClockAssessment::Known { unix_seconds: now } = clock else {
            return Err(VerificationError::Clock);
        };
        for (issued, expiry) in [
            (policy.issued_at, policy.expires_at),
            (approvals.issued_at, approvals.expires_at),
        ] {
            if issued == 0 || now == 0 || issued > now || expiry <= now || expiry <= issued {
                return Err(VerificationError::Clock);
            }
        }
        if !policy.policy.accepts(&self.device_id, None) {
            return Err(VerificationError::Policy);
        }
        if !approvals.approved || !approvals.complete || approvals.revision == 0 {
            return Err(VerificationError::Approval);
        }
        // Compare the complete original signed document: includes signer, epoch,
        // lifetime and every policy field, plus the actual policy signature.
        // Revision equality alone cannot establish that the parent approved it.
        if approvals.signed_policy != envelope.policy
            || approvals.policy_revision != policy.policy.revision
        {
            return Err(VerificationError::PolicyPin);
        }
        if approvals.mappings.len() != policy.policy.profiles.len() {
            return Err(VerificationError::Mapping);
        }
        let mut uids = HashSet::new();
        let mut profiles = HashSet::new();
        for mapping in &approvals.mappings {
            if mapping.uid == 0
                || mapping.uid == u32::MAX
                || !uids.insert(mapping.uid)
                || !profiles.insert(&mapping.profile_id)
                || !policy.policy.profiles.iter().any(|profile| {
                    profile.id == mapping.profile_id && profile.revision == mapping.profile_revision
                })
            {
                return Err(VerificationError::Mapping);
            }
        }
        // Deliberately no history, persistence, account resolver or access token.
        Ok(VerifiedStructure {
            raw: bytes.to_vec(),
            envelope,
            policy,
            approvals,
            policy_pin: self.policy_pin.clone(),
            approval_pin: self.approval_pin.clone(),
        })
    }
}

fn identifier(value: &str) -> bool {
    !value.trim().is_empty() && value.len() <= 120 && !value.chars().any(char::is_control)
}

fn canonical<T: serde::de::DeserializeOwned + Serialize>(
    bytes: &[u8],
) -> Result<T, VerificationError> {
    // Deserialize straight into closed structs. Never via Value/a map: derive
    // rejects duplicate known keys, and deny_unknown_fields rejects all others.
    let value: T = serde_json::from_slice(bytes).map_err(|_| VerificationError::Encoding)?;
    if serde_json::to_vec(&value).map_err(|_| VerificationError::Encoding)? != bytes {
        return Err(VerificationError::Encoding);
    }
    Ok(value)
}

fn authenticate<T: serde::de::DeserializeOwned + Serialize>(
    document: &SignedDocument,
    key: &VerifyingKey,
) -> Result<T, VerificationError> {
    let signature =
        Signature::from_slice(&document.signature).map_err(|_| VerificationError::Signature)?;
    key.verify_strict(document.payload.as_bytes(), &signature)
        .map_err(|_| VerificationError::Signature)?;
    canonical(document.payload.as_bytes())
}

#[cfg(test)]
mod tests;

#[cfg(any(test, target_os = "linux"))]
mod freshness;

#[cfg(target_os = "linux")]
pub use freshness::service;
