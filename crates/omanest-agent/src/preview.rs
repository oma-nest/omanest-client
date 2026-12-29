//! Account selection for display only. No trusted account_binding types enter here.
use omanest_api::preview::PreviewApprovals;
use omanest_core::{Policy, Profile};

const MAX_REVISION: u64 = 9_007_199_254_740_991;

fn select<'a>(
    uid: u32,
    device: &str,
    policy: &'a Policy,
    previous: Option<&Policy>,
    approvals: &PreviewApprovals,
) -> Option<&'a Profile> {
    if uid == 0
        || !policy.accepts(device, previous)
        || approvals.snapshot_version != 1
        || approvals.device_id != device
        || approvals.policy_revision != policy.revision
        || !(1..=MAX_REVISION).contains(&approvals.policy_revision)
        || !(1..=MAX_REVISION).contains(&approvals.approval_revision)
        || !approvals.approved
        || !(1..=100).contains(&approvals.assignments.len())
    {
        return None;
    }
    let mut uids = std::collections::HashSet::new();
    let mut profiles = std::collections::HashSet::new();
    let mut selected = None;
    // Validate the entire device set, including mappings for other UIDs.
    for a in &approvals.assignments {
        if a.uid == 0
            || !uids.insert(a.uid)
            || !profiles.insert(&a.profile_id)
            || !(1..=MAX_REVISION).contains(&a.profile_revision)
        {
            return None;
        }
        let profile = policy.profiles.iter().find(|p| p.id == a.profile_id)?;
        if profile.revision != a.profile_revision {
            return None;
        }
        if a.uid == uid {
            selected = Some(profile);
        }
    }
    selected
}

#[cfg(test)]
mod tests;

impl crate::Store {
    /// Non-authoritative display only; never supplies trusted account bindings.
    pub fn account_preview(&self) -> Result<Profile, crate::SyncError> {
        use crate::SyncError;
        use omanest_api::{Error, Hub};
        let uid = rustix::process::geteuid().as_raw();
        if uid == 0 {
            return Err(std::io::Error::other("PREVIEW denied: root caller").into());
        }
        let _lock = self.lock()?;
        let state = self
            .load()?
            .ok_or_else(|| std::io::Error::other("Not enrolled"))?;
        let hub = Hub::new(state.port);
        let transport_error = |e| match e {
            Error::Offline => SyncError::Offline,
            Error::Invalid => SyncError::Rejected,
            Error::Denied => {
                std::io::Error::other("PREVIEW denied: device access or local Hub claim required")
                    .into()
            }
        };
        let policy = hub
            .policy(&state.credential.token)
            .map_err(transport_error)?;
        let approvals = hub
            .preview_approvals(&state.credential.token)
            .map_err(transport_error)?;
        // Separate online snapshots can race. Exact pins reject detected mismatch;
        // success is neither a linearizable decision nor authenticated transport.
        let selected = select(
            uid,
            &state.credential.device_id,
            &policy,
            state.policy.as_ref(),
            &approvals,
        )
        .ok_or(SyncError::Rejected)?;
        let index = policy
            .profiles
            .iter()
            .position(|p| p.id == selected.id)
            .ok_or(SyncError::Rejected)?;
        policy
            .profiles
            .into_iter()
            .nth(index)
            .ok_or(SyncError::Rejected)
    }
}
