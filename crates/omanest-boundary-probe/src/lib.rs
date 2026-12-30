//! Synthetic process-bound selection only. Never constructs Trusted* inputs.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]
use omanest_core::{Policy, Profile};
use serde::Deserialize;

mod accounts;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fixture {
    test_only: bool,
    generation: u64,
    approved: bool,
    boot_id: String,
    policy_revision: u64,
    policy: Policy,
    mappings: Vec<Mapping>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Mapping {
    uid: u32,
    pid: i32,
    start_ticks: u64,
    session: SessionFacts,
    account_generation: String,
    profile_id: String,
    profile_revision: u64,
}

// Internal assertions for this probe, not public caller-provided identities.
#[derive(PartialEq, Eq)]
struct Peer {
    uid: u32,
    gid: u32,
    groups: Vec<u32>,
    pid: i32,
    start_ticks: u64,
    session: SessionFacts,
    unprivileged: bool,
}

// Observed process facts, not proof of a PAM/logind/Omarchy login session.
#[derive(Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct SessionFacts {
    sid: u32,
    login_uid: u32,
    audit_session: u32,
}

#[derive(Default)]
struct History {
    last: Option<(u64, Vec<u8>)>,
    policy: Option<Policy>,
}
impl History {
    fn accept(&mut self, generation: u64, bytes: &[u8], policy: &Policy) -> bool {
        if generation == 0
            || self
                .last
                .as_ref()
                .is_some_and(|(old, raw)| generation < *old || (generation == *old && bytes != raw))
            || !policy.accepts("boundary-test-device", self.policy.as_ref())
        {
            return false;
        }
        // Policy intentionally has no Clone requirement in the existing core.
        let Ok(policy_bytes) = serde_json::to_vec(policy) else {
            return false;
        };
        let Ok(saved) = serde_json::from_slice(&policy_bytes) else {
            return false;
        };
        // Neither anchor changes unless both checks and the policy copy succeed.
        self.policy = Some(saved);
        self.last = Some((generation, bytes.to_vec()));
        true
    }
}

fn unprivileged_status(status: &str, uid: u32, gid: u32, groups: &[u32]) -> bool {
    let field = |name: &str| -> Option<&str> {
        let mut values = status.lines().filter_map(|line| line.strip_prefix(name));
        let value = values.next()?;
        if values.next().is_some() {
            return None;
        }
        Some(value.trim())
    };
    let numbers = |name: &str| -> Option<Vec<u32>> {
        field(name)?
            .split_whitespace()
            .map(|s| s.parse().ok())
            .collect()
    };
    numbers("Uid:").as_deref() == Some(&[uid; 4])
        && numbers("Gid:").as_deref() == Some(&[gid; 4])
        && numbers("Groups:").as_deref() == Some(groups)
        && ["CapInh:", "CapPrm:", "CapEff:", "CapBnd:", "CapAmb:"]
            .iter()
            .all(|key| field(key).and_then(|v| u64::from_str_radix(v, 16).ok()) == Some(0))
        && field("NoNewPrivs:") == Some("1")
        && field("Seccomp:") == Some("2")
        && field("TracerPid:") == Some("0")
        && field("Threads:") == Some("1")
}

fn request_valid(bytes: &[u8]) -> bool {
    bytes == b"SELECT\n"
}

fn select<'a>(fixture: &'a Fixture, peer: &Peer, boot: &str) -> Option<&'a Profile> {
    if !fixture.test_only
        || !fixture.approved
        || fixture.generation == 0
        || fixture.boot_id != boot
        || !matches!(peer.uid, 1001 | 1002)
        || peer.gid != 2400
        || peer.groups != [2400]
        || !peer.unprivileged
        || !fixture.policy.accepts("boundary-test-device", None)
        || fixture.policy_revision != fixture.policy.revision
        || !(1..=2).contains(&fixture.mappings.len())
    {
        return None;
    }
    let mut uids = std::collections::HashSet::new();
    let mut pids = std::collections::HashSet::new();
    let mut profiles = std::collections::HashSet::new();
    let mut selected = None;
    for m in &fixture.mappings {
        if !matches!(m.uid, 1001 | 1002)
            || m.pid <= 0
            || m.start_ticks == 0
            || m.session.sid == 0
            || !matches!(m.session.login_uid, u32::MAX) && m.session.login_uid != m.uid
            || !uids.insert(m.uid)
            || !pids.insert(m.pid)
            || !profiles.insert(&m.profile_id)
        {
            return None;
        }
        let p = fixture
            .policy
            .profiles
            .iter()
            .find(|p| p.id == m.profile_id)?;
        if p.revision != m.profile_revision {
            return None;
        }
        if peer.uid == m.uid
            && peer.pid == m.pid
            && peer.start_ticks == m.start_ticks
            && peer.session == m.session
        {
            selected = Some(p);
        }
    }
    selected
}

#[cfg(target_os = "linux")]
pub mod linux;

#[cfg(test)]
mod tests;
