//! Unsigned, non-authoritative wire data. Never convert this into trusted bindings.
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PreviewApprovals {
    pub snapshot_version: u32,
    pub device_id: String,
    pub policy_revision: u64,
    pub approval_revision: u64,
    pub approved: bool,
    pub assignments: Vec<PreviewAssignment>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PreviewAssignment {
    pub uid: u32,
    pub profile_id: String,
    pub profile_revision: u64,
}
