use super::*;
use serde_json::{Value, json};

pub(crate) fn fixture() -> Value {
    json!({"version":1,"test_only":true,"approved":true,"external_generation":true,
      "generation":1,"boot_id":"fiction-boot",
      "accounts": (0..2).map(|i| json!({"uid":1001+i,"generation":format!("{:032x}",i+1),
        "current_generation":format!("{:032x}",i+1),"active":true,"non_admin":true,
        "process_generation":format!("{:032x}",i+1),"process":process(i),
        "profile_id":format!("fiction-{i}"),"profile_revision":1})).collect::<Vec<_>>(),
      "policy":{"schemaVersion":1,"deviceId":"host-probe-240","revision":1,
        "profiles":(0..2).map(|i| json!({"id":format!("fiction-{i}"),"revision":1,
        "name":format!("Fiction {i}"),"layout":"guided","dailyMinutes":25,
        "paused":true,"allowedApps":["drawing"],"allowedHosts":["school.example"]})).collect::<Vec<_>>()}})
}
fn process(i: u32) -> Process {
    Process {
        uid: 1001 + i,
        pid: 41 + i as i32,
        start_ticks: 111 + i as u64,
        sid: 41 + i,
        login_uid: u32::MAX,
        audit_session: u32::MAX,
        confined: true,
    }
}
fn select(v: &Value, uid: u32, h: &mut History) -> Option<Value> {
    inspect(
        &serde_json::to_vec(v).unwrap(),
        &process(uid - 1001),
        &[process(0), process(1)],
        "fiction-boot",
        h,
    )
}
#[test]
fn host_selects_both_fixed_fictional_processes_without_grant() {
    let mut h = History::default();
    for uid in [1001, 1002, 1001] {
        let result = select(&fixture(), uid, &mut h).unwrap();
        assert_eq!(result["selection"]["id"], format!("fiction-{}", uid - 1001));
        for flag in [
            "access_granted",
            "applied",
            "signed_binding",
            "real_login_supported",
            "independent_head_inspected",
            "systemd_home_enumeration_complete",
        ] {
            assert_eq!(result[flag], false);
        }
        assert_eq!(result["test_only"], true);
    }
}
#[test]
fn complete_fixture_and_external_lifecycle_uncertainty_deny() {
    for case in 0..19 {
        let mut v = fixture();
        match case {
            0 => v["test_only"] = json!(false),
            1 => v["approved"] = json!(false),
            2 => v["external_generation"] = json!(false),
            3 => v["accounts"][1]["active"] = json!(false),
            4 => v["accounts"][1]["non_admin"] = json!(false),
            5 => v["accounts"][1]["current_generation"] = json!("c".repeat(32)),
            6 => v["accounts"][1]["process_generation"] = json!("c".repeat(32)),
            7 => v["accounts"][1]["generation"] = json!("0".repeat(32)),
            8 => v["accounts"][1]["process"]["pid"] = json!(41),
            9 => v["accounts"][1]["process"]["start_ticks"] = json!(999),
            10 => v["accounts"][1]["process"]["confined"] = json!(false),
            11 => v["accounts"][1]["profile_revision"] = json!(2),
            12 => v["accounts"][1]["profile_id"] = json!("fiction-0"),
            13 => {
                v["accounts"].as_array_mut().unwrap().pop();
            }
            14 => v["boot_id"] = json!("other-boot"),
            15 => v["generation"] = json!(0),
            16 => v["accounts"][1]["uid"] = json!(0),
            17 => v["accounts"][1]["home"] = json!("/arbitrary"),
            _ => v["policy"]["deviceId"] = json!("other"),
        }
        let mut h = History::default();
        assert!(select(&v, 1001, &mut h).is_none(), "case {case}");
        assert!(h.last.is_none());
    }
}
#[test]
fn every_process_pin_and_peer_must_be_live_exact_and_confined() {
    let raw = serde_json::to_vec(&fixture()).unwrap();
    for case in 0..8 {
        let mut ps = vec![process(0), process(1)];
        let mut peer = process(0);
        match case {
            0 => {
                ps.pop();
            }
            1 => ps[1].confined = false,
            2 => ps[1].sid += 1,
            3 => ps[1].login_uid = 0,
            4 => ps[1].audit_session = 7,
            5 => peer.uid = 0,
            6 => peer.pid += 1,
            _ => peer.confined = false,
        }
        assert!(inspect(&raw, &peer, &ps, "fiction-boot", &mut History::default()).is_none());
    }
}
#[test]
fn history_commits_only_valid_complete_selection_and_rejects_rollback() {
    let original = fixture();
    let mut h = History::default();
    assert!(select(&original, 1001, &mut h).is_some());
    let mut changed = fixture();
    changed["policy"]["revision"] = json!(2);
    changed["generation"] = json!(2);
    changed["accounts"][1]["active"] = json!(false);
    assert!(select(&changed, 1001, &mut h).is_none());
    assert!(select(&original, 1001, &mut h).is_some());
    changed["accounts"][1]["active"] = json!(true);
    assert!(select(&changed, 1001, &mut h).is_some());
    assert!(select(&original, 1001, &mut h).is_none());
    changed["approved"] = json!(false);
    assert!(select(&changed, 1001, &mut h).is_none());
    changed["approved"] = json!(true);
    changed["generation"] = json!(3);
    changed["policy"]["revision"] = json!(1);
    assert!(select(&changed, 1001, &mut h).is_none());
}
const STATUS: &str = "Uid: 1001 1001 1001 1001\nGid: 2400 2400 2400 2400\nGroups: 2400\nCapInh: 0\nCapPrm: 0\nCapEff: 0\nCapBnd: 0\nCapAmb: 0\nNoNewPrivs: 1\nSeccomp: 2\nTracerPid: 0\nThreads: 1\n";
#[test]
fn ordinary_login_capabilities_and_any_privilege_uncertainty_deny() {
    assert!(status_confined(STATUS, 1001));
    for (from, to) in [
        ("CapBnd: 0", "CapBnd: 1"),
        ("CapEff: 0", "CapEff: 1"),
        ("NoNewPrivs: 1", "NoNewPrivs: 0"),
        ("Seccomp: 2", "Seccomp: 0"),
        ("Threads: 1", "Threads: 2"),
        ("TracerPid: 0", "TracerPid: 9"),
        ("Groups: 2400", "Groups: 2400 27"),
        ("Uid: 1001 1001 1001 1001", "Uid: 1001 1001 0 1001"),
        ("CapAmb: 0\n", ""),
        ("CapInh: 0", "CapInh: invalid"),
    ] {
        assert!(!status_confined(&STATUS.replace(from, to), 1001), "{from}");
    }
    assert!(!status_confined(
        &(STATUS.to_owned() + "NoNewPrivs: 1\n"),
        1001
    ));
}
const NSS: &str = "passwd: files systemd\ngroup: files [SUCCESS=merge] systemd\n";
fn passwd() -> String {
    format!(
        "root:x:0:0::/root:/bin/sh\n{}:x:1001:2400::{BASE}/home-a:/bin/sh\n{}:x:1002:2400::{BASE}/home-b:/bin/sh\n",
        NAMES[0], NAMES[1]
    )
}
fn groups() -> String {
    format!(
        "root:x:0:\n{GROUP}:x:2400:{},{}\nsudo:x:27:\n",
        NAMES[0], NAMES[1]
    )
}
struct MockNss {
    bad: Option<(bool, Query, Answer)>,
    calls: usize,
}
impl Nss for MockNss {
    fn local_home_matches(&mut self, home: &str, expected: Option<usize>) -> bool {
        // Synthetic descriptor observations, not actual host home separation.
        match expected {
            Some(i) => home == format!("{BASE}/home-{}", if i == 0 { "a" } else { "b" }),
            None => home == "/root",
        }
    }
    fn query(&mut self, systemd: bool, q: Query) -> Answer {
        self.calls += 1;
        if let Some((s, bad, a)) = &self.bad
            && *s == systemd
            && *bad == q
        {
            return a.clone();
        }
        if systemd {
            return Answer::Missing;
        }
        match q {
            Query::UserName(i) | Query::UserId(i) => {
                Answer::User(passwd().lines().nth(i + 1).unwrap().to_owned())
            }
            Query::GroupName | Query::GroupId => {
                Answer::Group(groups().lines().nth(1).unwrap().to_owned())
            }
            Query::Groups(_) => Answer::Groups(vec![2400]),
        }
    }
}
fn resolver() -> MockNss {
    MockNss {
        bad: None,
        calls: 0,
    }
}
#[test]
fn omarchy_nss_requires_local_effective_and_each_systemd_lookup() {
    let mut n = resolver();
    assert!(nss_matches(NSS, &passwd(), &groups(), &mut n));
    assert_eq!(n.calls, 16);
    assert!(nss_matches(
        &(NSS.to_owned() + "initgroups: files systemd\n"),
        &passwd(),
        &groups(),
        &mut resolver()
    ));
}
#[test]
fn nss_conflicts_hidden_by_files_and_merged_membership_errors_deny() {
    for systemd in [false, true] {
        for q in [
            Query::UserName(0),
            Query::UserId(0),
            Query::UserName(1),
            Query::UserId(1),
            Query::GroupName,
            Query::GroupId,
            Query::Groups(0),
            Query::Groups(1),
        ] {
            for a in [
                Answer::Uncertain,
                Answer::User("conflict".into()),
                Answer::Group("conflict".into()),
                Answer::Groups(vec![27, 2400]),
            ] {
                let mut n = resolver();
                n.bad = Some((systemd, q.clone(), a));
                assert!(
                    !nss_matches(NSS, &passwd(), &groups(), &mut n),
                    "{systemd} {q:?}"
                );
            }
        }
    }
}
#[test]
fn nss_unknown_sources_actions_duplicates_and_local_aliases_deny() {
    for nss in [
        NSS.replace("files systemd", "files sss"),
        NSS.replace("merge", "return"),
        NSS.to_owned() + "passwd: files systemd\n",
        NSS.to_owned() + "initgroups: files\n",
        NSS.to_owned() + "initgroups: files systemd\ninitgroups: files systemd\n",
        String::new(),
    ] {
        assert!(!nss_matches(&nss, &passwd(), &groups(), &mut resolver()));
    }
    for p in [
        passwd().replace("1001:2400", "1001:0"),
        passwd().replace("home-b", "home-a"),
        passwd() + &format!("alias:x:2000:2400::{BASE}/home-a:/bin/sh\n"),
        passwd() + "alias:x:1001:2400::/elsewhere:/bin/sh\n",
        passwd() + "malformed\n",
    ] {
        assert!(!nss_matches(NSS, &p, &groups(), &mut resolver()));
    }
    for g in [
        groups().replace("sudo:x:27:", &format!("sudo:x:27:{}", NAMES[1])),
        groups().replace(GROUP, "other"),
        groups() + "alias:x:2400:\n",
    ] {
        assert!(!nss_matches(NSS, &passwd(), &g, &mut resolver()));
    }
}

#[test]
fn local_scan_rejects_noncanonical_homes_before_nss_even_for_other_accounts() {
    for i in 0..2 {
        let home = format!("{BASE}/home-{}", if i == 0 { "a" } else { "b" });
        for alias in [
            format!("{home}/"),
            format!("{home}/."),
            format!("{home}/../home-{}", if i == 0 { "a" } else { "b" }),
            home.replace("/home-", "/./home-"),
            home.replace("/home-", "//home-"),
            format!("/unresolved/../{home}"),
        ] {
            for p in [
                passwd() + &format!("alias:x:2000:2400::{alias}:/bin/sh\n"),
                passwd().replace(&home, &alias),
            ] {
                let mut n = resolver();
                assert!(!nss_matches(NSS, &p, &groups(), &mut n), "{alias}");
                assert_eq!(n.calls, 0);
            }
        }
    }
    for home in ["", "relative", "/a\0b", "/a\rb", "/a\nb", "//", "/..", "/."] {
        assert!(!canonical_home(home), "{home:?}");
    }
    for home in ["/", "/root", "/some/home"] {
        assert!(canonical_home(home));
    }
    // Unknown descriptor identity is a denial even with a canonical spelling.
    assert!(!nss_matches(
        NSS,
        &(passwd() + "other:x:2000:2000::/unknown:/bin/sh\n"),
        &groups(),
        &mut resolver()
    ));
}

#[test]
fn systemd_home_records_or_unknown_results_for_fixed_identities_deny() {
    for q in [
        Query::UserName(0),
        Query::UserId(0),
        Query::UserName(1),
        Query::UserId(1),
    ] {
        for home in [
            format!("{BASE}/home-a/"),
            format!("{BASE}/home-b/../home-a"),
            "/unknown-systemd-home".into(),
        ] {
            let mut n = resolver();
            n.bad = Some((
                true,
                q.clone(),
                Answer::User(format!("other:x:2000:2400::{home}:/bin/sh")),
            ));
            assert!(!nss_matches(NSS, &passwd(), &groups(), &mut n));
        }
        let mut n = resolver();
        n.bad = Some((true, q, Answer::Uncertain));
        assert!(!nss_matches(NSS, &passwd(), &groups(), &mut n));
    }
}

#[test]
fn fixed_systemd_absence_cannot_establish_unknown_accounts_home_separation() {
    // The same targeted answers are possible with an unqueried systemd account
    // pointing at either protected home. No complete enumeration is available.
    let mut n = resolver();
    assert!(nss_matches(NSS, &passwd(), &groups(), &mut n));
    assert_eq!(n.calls, 16);
    for result in [
        report(None),
        select(&fixture(), 1001, &mut History::default()).unwrap(),
    ] {
        assert_eq!(result["systemd_home_enumeration_complete"], false);
        assert_eq!(result["access_granted"], false);
        assert_eq!(result["applied"], false);
    }
}

#[test]
fn run_mount_requires_exact_tmpfs_root_and_no_device_alias_or_overmount() {
    let good = "20 1 0:1 / / ro - btrfs /dev/fiction ro\n21 20 0:2 / /run rw - tmpfs tmpfs rw\n";
    assert!(run_mount_matches(good, 21, 20, "0:2"));
    for bad in [
        good.replace("0:2 / /run", "0:2 /subdir /run"),
        good.replace("21 20", "21 99"),
        good.replace("tmpfs tmpfs", "ext4 fiction"),
        good.to_owned() + "22 20 0:2 / /alias rw - tmpfs tmpfs rw\n",
        good.to_owned() + "23 20 0:3 / /run rw - tmpfs tmpfs rw\n",
        String::new(),
    ] {
        assert!(!run_mount_matches(&bad, 21, 20, "0:2"));
    }
    assert!(!run_mount_matches(good, 22, 20, "0:2"));
}
#[test]
fn malformed_json_and_any_extra_identity_fields_deny() {
    let raw = serde_json::to_string(&fixture()).unwrap();
    for bad in [
        String::new(),
        "{}".into(),
        raw.clone() + "{}",
        raw.replacen(
            "\"approved\":true",
            "\"approved\":true,\"approved\":true",
            1,
        ),
        raw.replacen("\"accounts\":", "\"name\":\"arbitrary\",\"accounts\":", 1),
    ] {
        assert!(
            inspect(
                bad.as_bytes(),
                &process(0),
                &[process(0), process(1)],
                "fiction-boot",
                &mut History::default()
            )
            .is_none()
        );
    }
}
