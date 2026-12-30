use super::*;
use serde_json::{Value, json};

pub(super) fn fixture() -> Value {
    json!({"test_only":true,"generation":2,"approved":true,"boot_id":"test-boot",
        "policy_revision":7,"policy":{"schemaVersion":1,"deviceId":"boundary-test-device","revision":7,
        "profiles":[
          {"id":"a","revision":3,"name":"Fiction A","layout":"guided","dailyMinutes":25,"paused":true,"allowedApps":["drawing"],"allowedHosts":["school.example"]},
          {"id":"b","revision":5,"name":"Fiction B","layout":"standard","dailyMinutes":90,"paused":false,"allowedApps":["game"],"allowedHosts":["games.example"]}]},
        "mappings":[{"uid":1001,"pid":41,"start_ticks":111,"account_generation":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","session":{"sid":1,"login_uid":4294967295u32,"audit_session":4294967295u32},"profile_id":"a","profile_revision":3},
        {"uid":1002,"pid":42,"start_ticks":222,"account_generation":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","session":{"sid":1,"login_uid":4294967295u32,"audit_session":4294967295u32},"profile_id":"b","profile_revision":5}]})
}
fn peer() -> Peer {
    Peer {
        uid: 1001,
        gid: 2400,
        groups: vec![2400],
        pid: 41,
        start_ticks: 111,
        session: SessionFacts {
            sid: 1,
            login_uid: u32::MAX,
            audit_session: u32::MAX,
        },
        unprivileged: true,
    }
}
fn selected(v: Value, p: &Peer) -> Option<String> {
    let f: Fixture = serde_json::from_value(v).ok()?;
    select(&f, p, "test-boot").map(|p| p.id.clone())
}
#[test]
fn synthetic_process_selects_only_its_profile_and_preserves_rules() {
    let f: Fixture = serde_json::from_value(fixture()).unwrap();
    let a = select(&f, &peer(), "test-boot").unwrap();
    assert_eq!((a.id.as_str(), a.daily_minutes, a.paused), ("a", 25, true));
    let b = Peer {
        uid: 1002,
        pid: 42,
        start_ticks: 222,
        ..peer()
    };
    assert_eq!(select(&f, &b, "test-boot").unwrap().id, "b");
}
#[test]
fn rejects_root_admin_unknown_groups_and_uid_reuse() {
    for p in [
        Peer { uid: 0, ..peer() },
        Peer {
            uid: 9999,
            ..peer()
        },
        Peer { gid: 0, ..peer() },
        Peer {
            groups: vec![0, 2400],
            ..peer()
        },
        Peer {
            groups: vec![],
            ..peer()
        },
        Peer {
            groups: vec![27, 2400],
            ..peer()
        },
        Peer {
            unprivileged: false,
            ..peer()
        },
        Peer { pid: 99, ..peer() },
        Peer {
            start_ticks: 112,
            ..peer()
        },
    ] {
        assert!(selected(fixture(), &p).is_none());
    }
    let f: Fixture = serde_json::from_value(fixture()).unwrap();
    assert!(select(&f, &peer(), "other-boot").is_none());
}
#[test]
fn rejects_missing_duplicate_foreign_stale_and_revoked_complete_sets() {
    for case in 0..15 {
        let mut f = fixture();
        match case {
            0 => f["mappings"] = json!([]),
            1 => f["mappings"][1]["uid"] = json!(1001),
            2 => f["mappings"][1]["profile_id"] = json!("a"),
            3 => f["mappings"][1]["profile_id"] = json!("foreign"),
            4 => f["mappings"][1]["profile_revision"] = json!(4),
            5 => f["policy_revision"] = json!(6),
            6 => f["policy"]["deviceId"] = json!("foreign"),
            7 => f["approved"] = json!(false),
            8 => f["test_only"] = json!(false),
            9 => f["generation"] = json!(0),
            10 => f["mappings"][1]["uid"] = json!(0),
            11 => f["mappings"][1]["pid"] = json!(41),
            12 => f["mappings"][1]["start_ticks"] = json!(0),
            13 => f["policy"]["profiles"][1]["dailyMinutes"] = json!(0),
            _ => {
                f.as_object_mut().unwrap().remove("approved");
            }
        }
        assert!(selected(f, &peer()).is_none(), "case {case}");
    }
}

#[test]
fn process_status_requires_all_credentials_groups_caps_and_no_new_privileges() {
    let s = "Uid:\t1001\t1001\t1001\t1001\nGid:\t2400\t2400\t2400\t2400\nGroups:\t2400\nCapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapBnd:\t0000000000000000\nCapAmb:\t0000000000000000\nNoNewPrivs:\t1\nSeccomp:\t2\nTracerPid:\t0\nThreads:\t1\n";
    assert!(unprivileged_status(s, 1001, 2400, &[2400]));
    for (before, after) in [
        ("1001\t1001\t1001\t1001", "0\t1001\t0\t1001"),
        ("Groups:\t2400", "Groups:\t0 2400"),
        ("CapEff:\t0000000000000000", "CapEff:\t0000000000000001"),
        ("CapBnd:\t0000000000000000", "CapBnd:\t0000000000000001"),
        ("NoNewPrivs:\t1", "NoNewPrivs:\t0"),
        ("Seccomp:\t2", "Seccomp:\t0"),
        ("CapAmb:\t0000000000000000\n", ""),
    ] {
        assert!(
            !unprivileged_status(&s.replace(before, after), 1001, 2400, &[2400]),
            "{before}"
        );
    }
    assert!(!unprivileged_status(
        &(s.to_owned() + "Uid:\t1001\t1001\t1001\t1001\n"),
        1001,
        2400,
        &[2400]
    ));
    assert!(!unprivileged_status(s, 1001, 2400, &[0, 2400]));
}

#[test]
fn accepted_fixture_cannot_roll_back_or_change_at_same_generation() {
    let mut h = History::default();
    let f: Fixture = serde_json::from_value(fixture()).unwrap();
    assert!(h.accept(2, b"approved", &f.policy));
    assert!(h.accept(2, b"approved", &f.policy));
    assert!(!h.accept(1, b"older", &f.policy));
    assert!(!h.accept(2, b"changed", &f.policy));
    assert!(h.accept(3, b"new approval", &f.policy));
    assert!(!h.accept(2, b"approved", &f.policy));
    assert!(!h.accept(0, b"invalid", &f.policy));
}

#[test]
fn wire_protocol_has_no_identity_or_update_operation() {
    assert!(request_valid(b"SELECT\n"));
    for b in [
        b"".as_slice(),
        b"SELECT\nuid=1002",
        b"{\"uid\":1002}",
        b"SELECT 1002\n",
        b"UPDATE\n",
        b"SELECT\nSELECT\n",
    ] {
        assert!(!request_valid(b));
    }
}

#[test]
fn newer_fixture_generation_cannot_roll_back_policy_or_retained_profiles() {
    let mut h = History::default();
    let original: Fixture = serde_json::from_value(fixture()).unwrap();
    assert!(h.accept(2, b"original", &original.policy));
    for case in 0..3 {
        let mut changed: Fixture = serde_json::from_value(fixture()).unwrap();
        match case {
            0 => changed.policy.revision = 6,
            1 => changed.policy.profiles[0].paused = false,
            _ => {
                changed.policy.revision = 8;
                changed.policy.profiles[1].revision = 4;
            }
        }
        assert!(!h.accept(3, b"invalid policy", &changed.policy));
    }
    assert!(h.accept(2, b"original", &original.policy));
    assert!(h.accept(3, b"corrected", &original.policy));
}

#[test]
fn rejected_generation_cannot_advance_policy_history() {
    for generation in [0, 1, 2] {
        let mut h = History::default();
        let original: Fixture = serde_json::from_value(fixture()).unwrap();
        assert!(h.accept(2, b"original", &original.policy));
        let mut newer: Fixture = serde_json::from_value(fixture()).unwrap();
        newer.policy.revision += 1;
        newer.policy.profiles[0].revision += 1;
        newer.policy.profiles[0].paused = false;
        assert!(!h.accept(generation, b"conflicting", &newer.policy));
        assert!(h.accept(2, b"original", &original.policy));
        assert!(h.accept(3, b"corrected", &original.policy));
        assert!(h.accept(4, b"newer", &newer.policy));
        assert!(!h.accept(5, b"stale policy", &original.policy));
        assert!(h.accept(4, b"newer", &newer.policy));
    }
}

#[test]
fn traced_or_multithreaded_process_is_not_a_supported_peer() {
    let s = "Uid: 1001 1001 1001 1001\nGid: 2400 2400 2400 2400\nGroups: 2400\nCapInh: 0\nCapPrm: 0\nCapEff: 0\nCapBnd: 0\nCapAmb: 0\nNoNewPrivs: 1\nSeccomp: 2\nTracerPid: 0\nThreads: 1\n";
    assert!(unprivileged_status(s, 1001, 2400, &[2400]));
    assert!(!unprivileged_status(
        &s.replace("TracerPid: 0", "TracerPid: 42"),
        1001,
        2400,
        &[2400]
    ));
    assert!(!unprivileged_status(
        &s.replace("Threads: 1", "Threads: 2"),
        1001,
        2400,
        &[2400]
    ));
}

#[test]
fn session_sid_and_audit_facts_must_match_the_process_pin() {
    for field in ["sid", "login_uid", "audit_session"] {
        let mut f = fixture();
        f["mappings"][0]["session"][field] = json!(42);
        assert!(selected(f, &peer()).is_none(), "{field}");
    }
    let mut f = fixture();
    f["mappings"][0].as_object_mut().unwrap().remove("session");
    assert!(selected(f, &peer()).is_none());
}

// Baseline preservation tests: synthetic facts, not a physical login experiment.
#[test]
fn host_contract_baseline_ordinary_login_privileges_deny_selection() {
    let confined = "Uid: 1001 1001 1001 1001\nGid: 2400 2400 2400 2400\nGroups: 2400\nCapInh: 0\nCapPrm: 0\nCapEff: 0\nCapBnd: 0\nCapAmb: 0\nNoNewPrivs: 1\nSeccomp: 2\nTracerPid: 0\nThreads: 1\n";
    assert!(unprivileged_status(confined, 1001, 2400, &[2400]));
    assert_eq!(selected(fixture(), &peer()).as_deref(), Some("a"));
    // Even with zero effective capabilities, any one of these ordinary-session
    // facts violates the existing Docker process contract. Do not relax it.
    for status in [
        confined.replace("CapBnd: 0", "CapBnd: 1"),
        confined.replace("NoNewPrivs: 1", "NoNewPrivs: 0"),
        confined.replace("Seccomp: 2", "Seccomp: 0"),
        confined.replace("Threads: 1", "Threads: 2"),
    ] {
        let observed = Peer {
            unprivileged: unprivileged_status(&status, 1001, 2400, &[2400]),
            ..peer()
        };
        assert!(!observed.unprivileged);
        assert!(selected(fixture(), &observed).is_none());
    }
}

#[test]
fn host_contract_baseline_restart_and_relogin_cannot_inherit_process_pin() {
    assert_eq!(selected(fixture(), &peer()).as_deref(), Some("a"));
    for observed in [
        Peer { pid: 99, ..peer() },
        Peer {
            start_ticks: 112,
            ..peer()
        },
        Peer {
            session: SessionFacts {
                sid: 99,
                login_uid: 1001,
                audit_session: 2,
            },
            ..peer()
        },
    ] {
        // Same UID/account generation and policy; even a fresh volatile service
        // history cannot make old exact process/session pins fit a new caller.
        assert!(selected(fixture(), &observed).is_none());
    }
}
