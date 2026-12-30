use omanest_core::Policy;
use serde::{Deserialize, Serialize};

pub(crate) const BASE: &str = "/var/lib/omanest-host-probe-240";
pub(crate) const NAMES: [&str; 2] = ["omanest-probe-fiction-a", "omanest-probe-fiction-b"];
pub(crate) const GROUP: &str = "omanest-probe-fiction";

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Process {
    pub uid: u32,
    pub pid: i32,
    pub start_ticks: u64,
    pub sid: u32,
    pub login_uid: u32,
    pub audit_session: u32,
    pub confined: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Account {
    pub uid: u32,
    pub generation: String,
    pub current_generation: String,
    pub active: bool,
    pub non_admin: bool,
    pub process_generation: String,
    pub process: Process,
    pub profile_id: String,
    pub profile_revision: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Fixture {
    pub version: u32,
    pub test_only: bool,
    pub approved: bool,
    pub external_generation: bool,
    pub generation: u64,
    pub boot_id: String,
    pub accounts: Vec<Account>,
    pub policy: Policy,
}
#[derive(Default)]
pub(crate) struct History {
    last: Option<(u64, Vec<u8>, Policy)>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Query {
    UserName(usize),
    UserId(usize),
    GroupName,
    GroupId,
    Groups(usize),
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Answer {
    Missing,
    User(String),
    Group(String),
    Groups(Vec<u32>),
    Uncertain,
}
pub(crate) trait Nss {
    fn query(&mut self, systemd: bool, query: Query) -> Answer;
    // Descriptor identity of local homes only; never systemd enumeration.
    fn local_home_matches(&mut self, _home: &str, _expected: Option<usize>) -> bool {
        false
    }
}

// Reject rather than simplify dot/dotdot: lexical removal can change meaning
// across symlinks. Descriptor traversal separately rejects symlinks/mounts.
pub(crate) fn canonical_home(home: &str) -> bool {
    home == "/"
        || (home.starts_with('/')
            && !home.contains(['\0', '\r', '\n'])
            && home[1..]
                .split('/')
                .all(|part| !matches!(part, "" | "." | "..")))
}

// Selection is inspection only. The service must obtain these facts independently.
pub(crate) fn inspect(
    raw: &[u8],
    peer: &Process,
    processes: &[Process],
    boot: &str,
    history: &mut History,
) -> Option<serde_json::Value> {
    let f: Fixture = serde_json::from_slice(raw).ok()?;
    if f.version != 1
        || !f.test_only
        || !f.approved
        || !f.external_generation
        || f.generation == 0
        || f.boot_id != boot
        || f.accounts.len() != 2
        || processes.len() != 2
        || !f
            .policy
            .accepts("host-probe-240", history.last.as_ref().map(|(_, _, p)| p))
        || history
            .last
            .as_ref()
            .is_some_and(|(g, b, _)| f.generation < *g || (f.generation == *g && raw != b))
    {
        return None;
    }
    let mut selected = None;
    for (i, a) in f.accounts.iter().enumerate() {
        if a.uid != 1001 + i as u32
            || a.process.uid != a.uid
            || !a.active
            || !a.non_admin
            || a.generation.len() != 32
            || a.generation.bytes().all(|b| b == b'0')
            || !a
                .generation
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || a.generation != a.current_generation
            || a.generation != a.process_generation
            || !a.process.confined
            || a.process.pid <= 0
            || a.process.start_ticks == 0
            || a.process.sid == 0
            || ![a.uid, u32::MAX].contains(&a.process.login_uid)
            || processes[i] != a.process
        {
            return None;
        }
        let profile = f
            .policy
            .profiles
            .iter()
            .find(|p| p.id == a.profile_id && p.revision == a.profile_revision)?;
        if peer == &a.process {
            selected = Some(serde_json::to_value(profile).ok()?);
        }
    }
    if f.accounts[0].process.pid == f.accounts[1].process.pid
        || f.accounts[0].profile_id == f.accounts[1].profile_id
    {
        return None;
    }
    let selected = selected?;
    history.last = Some((f.generation, raw.to_vec(), f.policy));
    Some(report(Some(selected)))
}

pub(crate) fn report(selection: Option<serde_json::Value>) -> serde_json::Value {
    serde_json::json!({"test_only":true,"mode":"host-probe-240","selection":selection,
        "access_granted":false,"applied":false,"real_login_supported":false,
        "signed_binding":false,"independent_head_inspected":false,
        "systemd_home_enumeration_complete":false,
        "label":"TEST ONLY — NOT ENFORCED"})
}

pub(crate) fn status_confined(status: &str, uid: u32) -> bool {
    let field = |key: &str| {
        let mut rows = status.lines().filter_map(|l| l.strip_prefix(key));
        let value = rows.next()?;
        if rows.next().is_some() {
            None
        } else {
            Some(value.trim())
        }
    };
    let nums = |key| {
        field(key)?
            .split_whitespace()
            .map(|s| s.parse::<u32>().ok())
            .collect::<Option<Vec<_>>>()
    };
    matches!(uid, 1001 | 1002)
        && nums("Uid:").as_deref() == Some(&[uid; 4])
        && nums("Gid:").as_deref() == Some(&[2400; 4])
        && nums("Groups:").as_deref() == Some(&[2400])
        && ["CapInh:", "CapPrm:", "CapEff:", "CapBnd:", "CapAmb:"]
            .iter()
            .all(|k| field(k).and_then(|v| u64::from_str_radix(v, 16).ok()) == Some(0))
        && field("NoNewPrivs:") == Some("1")
        && field("Seccomp:") == Some("2")
        && field("TracerPid:") == Some("0")
        && field("Threads:") == Some("1")
}

// Only a single full /run tmpfs mount in this namespace is supported. A shared
// device elsewhere is ambiguous (including bind aliases), so it denies.
pub(crate) fn run_mount_matches(info: &str, id: u64, parent: u64, device: &str) -> bool {
    let rows: Vec<Vec<_>> = info
        .lines()
        .map(|l| l.split_whitespace().collect())
        .collect();
    let matching: Vec<_> = rows.iter().filter(|r| r.get(4) == Some(&"/run")).collect();
    if matching.len() != 1 || rows.iter().filter(|r| r.get(2) == Some(&device)).count() != 1 {
        return false;
    }
    let row = matching[0];
    let Some(separator) = row.iter().position(|v| *v == "-") else {
        return false;
    };
    row.first().and_then(|s| s.parse::<u64>().ok()) == Some(id)
        && row.get(1).and_then(|s| s.parse::<u64>().ok()) == Some(parent)
        && row.get(2) == Some(&device)
        && row.get(3) == Some(&"/")
        && row.get(separator + 1) == Some(&"tmpfs")
        && row.len() == separator + 4
}

pub(crate) fn nss_matches(nss: &str, passwd: &str, groups: &str, resolver: &mut impl Nss) -> bool {
    if nss
        .lines()
        .map(|l| l.split('#').next().unwrap_or("").trim())
        .any(|l| !l.is_empty() && (!l.contains(':') || l.contains('\0')))
    {
        return false;
    }
    for (key, expected) in [
        ("passwd", vec!["files", "systemd"]),
        ("group", vec!["files", "[SUCCESS=merge]", "systemd"]),
        ("initgroups", vec!["files", "systemd"]),
    ] {
        let rows: Vec<_> = nss
            .lines()
            .filter_map(|l| l.split('#').next()?.split_once(':'))
            .filter(|(k, _)| k.trim() == key)
            .collect();
        if key == "initgroups" && rows.is_empty() {
            continue;
        }
        if rows.len() != 1 || rows[0].1.split_whitespace().collect::<Vec<_>>() != expected {
            return false;
        }
    }
    let mut users = [String::new(), String::new()];
    let mut group = None;
    for (text, columns, is_user) in [(passwd, 7, true), (groups, 4, false)] {
        let mut names = std::collections::HashSet::new();
        let mut ids = std::collections::HashSet::new();
        for line in text.lines() {
            let row: Vec<_> = line.split(':').collect();
            if row.len() != columns || row[0].is_empty() || !names.insert(row[0]) {
                return false;
            }
            let Ok(id) = row[2].parse::<u32>() else {
                return false;
            };
            if !ids.insert(id) {
                return false;
            }
            if is_user {
                let Ok(gid) = row[3].parse::<u32>() else {
                    return false;
                };
                if !canonical_home(row[5]) {
                    return false;
                }
                let mut expected_home = None;
                for i in 0..2 {
                    let home = format!("{BASE}/home-{}", if i == 0 { "a" } else { "b" });
                    if row[0] == NAMES[i] || id == 1001 + i as u32 || row[5] == home {
                        if row[0] != NAMES[i]
                            || id != 1001 + i as u32
                            || gid != 2400
                            || row[5] != home
                        {
                            return false;
                        }
                        users[i] = line.to_owned();
                        expected_home = Some(i);
                    }
                }
                if !resolver.local_home_matches(row[5], expected_home) {
                    return false;
                }
            } else {
                let members: Vec<_> = row[3].split(',').filter(|s| !s.is_empty()).collect();
                if id == 2400 || row[0] == GROUP {
                    if id != 2400
                        || row[0] != GROUP
                        || members.iter().any(|m| !NAMES.contains(m))
                        || members
                            .iter()
                            .collect::<std::collections::HashSet<_>>()
                            .len()
                            != members.len()
                    {
                        return false;
                    }
                    group = Some(line.to_owned());
                } else if members.iter().any(|m| NAMES.contains(m)) {
                    return false;
                }
            }
        }
    }
    let Some(group) = group else {
        return false;
    };
    if users.iter().any(String::is_empty) {
        return false;
    }
    let queries = [
        Query::UserName(0),
        Query::UserId(0),
        Query::UserName(1),
        Query::UserId(1),
        Query::GroupName,
        Query::GroupId,
        Query::Groups(0),
        Query::Groups(1),
    ];
    for q in queries {
        let expected = match q {
            Query::UserName(i) | Query::UserId(i) => Answer::User(users[i].clone()),
            Query::GroupName | Query::GroupId => Answer::Group(group.clone()),
            Query::Groups(_) => Answer::Groups(vec![2400]),
        };
        if resolver.query(false, q.clone()) != expected {
            return false;
        }
        match (q.clone(), resolver.query(true, q)) {
            (_, Answer::Missing) => {}
            (Query::Groups(_), Answer::Groups(g)) if g.is_empty() => {}
            _ => return false,
        }
    }
    true
}

#[cfg(test)]
pub(crate) mod tests;
