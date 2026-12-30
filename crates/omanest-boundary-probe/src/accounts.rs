//! Test-only local-files account contract. No account-generation inference.
use serde::Deserialize;
use std::collections::HashSet;

#[derive(Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Pin {
    uid: u32,
    gid: u32,
    name: String,
    home: String,
    generation: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pins {
    version: u32,
    test_only: bool,
    accounts: Vec<Pin>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Current {
    pin: Pin,
    active: bool,
    non_admin: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Registry {
    version: u32,
    external_generation: bool,
    accounts: Vec<Current>,
}

// Inputs must first be read from protected service-owned files by linux.rs.
pub(super) fn matches(
    pins: &[u8],
    current: &[u8],
    passwd: &str,
    groups: &str,
    uids: &[u32],
) -> bool {
    let Ok(p): Result<Pins, _> = serde_json::from_slice(pins) else {
        return false;
    };
    let Ok(c): Result<Registry, _> = serde_json::from_slice(current) else {
        return false;
    };
    if p.version != 1
        || !p.test_only
        || c.version != 1
        || !c.external_generation
        || !(1..=2).contains(&p.accounts.len())
        || p.accounts.len() != c.accounts.len()
        || uids.is_empty()
        || uids
            .iter()
            .any(|uid| !p.accounts.iter().any(|a| a.uid == *uid))
    {
        return false;
    }
    let mut seen_uids = HashSet::new();
    let mut seen_names = HashSet::new();
    for a in &p.accounts {
        if !matches!(a.uid, 1001 | 1002)
            || a.gid != 2400
            || !seen_uids.insert(a.uid)
            || !seen_names.insert(&a.name)
            || a.name.is_empty()
            || a.name.len() > 32
            || !a
                .name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            || a.home != format!("/home/{}", a.name)
            || a.generation.len() != 32
            || a.generation.bytes().all(|b| b == b'0')
            || !a
                .generation
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || c.accounts.iter().filter(|v| v.pin.uid == a.uid).count() != 1
            || !c
                .accounts
                .iter()
                .any(|v| v.pin == *a && v.active && v.non_admin)
        {
            return false;
        }
        let mut found = 0;
        let mut names = HashSet::new();
        let mut ids = HashSet::new();
        for line in passwd.lines() {
            let row: Vec<_> = line.split(':').collect();
            if row.len() != 7 || !names.insert(row[0]) {
                return false;
            }
            let (Ok(uid), Ok(gid)) = (row[2].parse::<u32>(), row[3].parse::<u32>()) else {
                return false;
            };
            if !ids.insert(uid) {
                return false;
            }
            if uid == a.uid || row[0] == a.name {
                if uid != a.uid || row[0] != a.name || gid != a.gid || row[5] != a.home {
                    return false;
                }
                found += 1;
            }
        }
        if found != 1 {
            return false;
        }
        let mut found = 0;
        let mut names = HashSet::new();
        let mut ids = HashSet::new();
        for line in groups.lines() {
            let row: Vec<_> = line.split(':').collect();
            if row.len() != 4 || !names.insert(row[0]) {
                return false;
            }
            let Ok(gid) = row[2].parse::<u32>() else {
                return false;
            };
            if !ids.insert(gid) {
                return false;
            }
            if gid == a.gid {
                if row[0] != "probe" {
                    return false;
                }
                found += 1;
            } else if row[3].split(',').any(|name| name == a.name) {
                // Deny even memberships absent from the current process groups.
                // Arbitrary sudo/polkit privilege needs the external assessment.
                return false;
            }
        }
        if found != 1 {
            return false;
        }
    }
    true
}

pub(super) fn mapping_matches(pins: &[u8], mappings: &[crate::Mapping]) -> bool {
    let Ok(p): Result<Pins, _> = serde_json::from_slice(pins) else {
        return false;
    };
    mappings.iter().all(|m| {
        p.accounts
            .iter()
            .any(|a| a.uid == m.uid && a.generation == m.account_generation)
    })
}

#[cfg(test)]
mod tests;
