use super::*;
use serde_json::{Value, json};

fn policy() -> Policy {
    serde_json::from_value(json!({
        "schemaVersion":1, "deviceId":"d".repeat(43), "revision":7,
        "profiles":[
            {"id":"fiction-a","revision":3,"name":"Fiction A","layout":"guided",
             "dailyMinutes":60,"paused":true,"allowedApps":["drawing"],"allowedHosts":["school.example"]},
            {"id":"fiction-b","revision":5,"name":"Fiction B","layout":"standard",
             "dailyMinutes":90,"paused":false,"allowedApps":["game"],"allowedHosts":["games.example"]}
        ]
    })).unwrap()
}
fn approvals() -> Value {
    json!({"snapshotVersion":1,"deviceId":"d".repeat(43),"policyRevision":7,
    "approvalRevision":2,"approved":true,"assignments":[
        {"uid":1001,"profileId":"fiction-a","profileRevision":3},
        {"uid":1002,"profileId":"fiction-b","profileRevision":5}
    ]})
}
fn choose<'a>(uid: u32, p: &'a Policy, old: Option<&Policy>, a: Value) -> Option<&'a Profile> {
    let a = serde_json::from_value(a).ok()?;
    select(uid, &"d".repeat(43), p, old, &a)
}
#[test]
fn selects_a_b_a_and_preserves_pause_and_rules() {
    let p = policy();
    for (uid, index) in [(1001, 0), (1002, 1), (1001, 0)] {
        assert!(choose(uid, &p, None, approvals()) == Some(&p.profiles[index]));
    }
    assert!(p.profiles[0].paused);
}
#[test]
fn layout_name_and_order_are_not_identity() {
    let mut p = policy();
    p.profiles.reverse();
    p.profiles[0].name = "Fiction A".into();
    p.profiles[0].layout = "guided".into();
    assert_eq!(choose(1001, &p, None, approvals()).unwrap().id, "fiction-a");
}
#[test]
fn rejects_root_and_missing_uid() {
    for uid in [0, 9999] {
        assert!(choose(uid, &policy(), None, approvals()).is_none());
    }
}
#[test]
fn rejects_foreign_devices_in_either_response() {
    let mut p = policy();
    p.device_id = "s".repeat(43);
    assert!(choose(1001, &p, None, approvals()).is_none());
    let mut a = approvals();
    a["deviceId"] = json!("s".repeat(43));
    assert!(choose(1001, &policy(), None, a).is_none());
}
#[test]
fn rejects_policy_race_in_both_directions() {
    for revision in [6, 8] {
        let mut a = approvals();
        a["policyRevision"] = json!(revision);
        assert!(choose(1001, &policy(), None, a).is_none());
    }
}
#[test]
fn rejects_stale_and_future_profile_pins_even_for_other_uid() {
    for revision in [4, 6] {
        let mut a = approvals();
        a["assignments"][1]["profileRevision"] = json!(revision);
        assert!(choose(1001, &policy(), None, a).is_none());
    }
}
#[test]
fn rejects_foreign_or_sibling_profile_in_complete_set() {
    let mut a = approvals();
    a["assignments"][1]["profileId"] = json!("unassigned-sibling");
    assert!(choose(1001, &policy(), None, a).is_none());
}
#[test]
fn rejects_duplicate_uid_profile_and_identical_mapping() {
    for duplicate in [0, 1, 2] {
        let mut a = approvals();
        match duplicate {
            0 => a["assignments"][1]["uid"] = json!(1001),
            1 => {
                a["assignments"][1]["profileId"] = json!("fiction-a");
                a["assignments"][1]["profileRevision"] = json!(3);
            }
            _ => a["assignments"][1] = a["assignments"][0].clone(),
        }
        assert!(choose(1001, &policy(), None, a).is_none());
    }
}
#[test]
fn rejects_unapproved_revoked_empty_or_oversized_set() {
    for mutation in [0, 1, 2, 3] {
        let mut a = approvals();
        match mutation {
            0 => a["approved"] = json!(false),
            1 => a["approvalRevision"] = json!(0),
            2 => a["assignments"] = json!([]),
            _ => a["assignments"] = json!(vec![a["assignments"][0].clone(); 101]),
        }
        assert!(choose(1001, &policy(), None, a).is_none());
    }
}
#[test]
fn rejects_invalid_schema_missing_unknown_duplicate_and_wrong_types() {
    for (field, value) in [
        ("snapshotVersion", json!(2)),
        ("approved", json!("true")),
        ("assignments", Value::Null),
        ("extra", json!(1)),
    ] {
        let mut a = approvals();
        a[field] = value;
        assert!(choose(1001, &policy(), None, a).is_none());
    }
    for field in approvals().as_object().unwrap().keys() {
        let mut a = approvals();
        a.as_object_mut().unwrap().remove(field);
        assert!(choose(1001, &policy(), None, a).is_none());
    }
    let raw = serde_json::to_string(&approvals()).unwrap();
    let duplicate = raw.replacen('{', "{\"approved\":true,", 1);
    assert!(serde_json::from_str::<PreviewApprovals>(&duplicate).is_err());
    let mut p = policy();
    p.schema_version = 2;
    assert!(choose(1001, &p, None, approvals()).is_none());
}
#[test]
fn rejects_invalid_uid_and_revision_bounds() {
    for (field, values) in [
        (
            "uid",
            vec![json!(0), json!(-1), json!(4294967296_u64), json!(1001.5)],
        ),
        (
            "profileRevision",
            vec![json!(0), json!(9007199254740992_u64)],
        ),
    ] {
        for v in values {
            let mut a = approvals();
            a["assignments"][1][field] = v;
            assert!(choose(1001, &policy(), None, a).is_none());
        }
    }
    let mut a = approvals();
    a["approvalRevision"] = json!(9007199254740992_u64);
    assert!(choose(1001, &policy(), None, a).is_none());
}
#[test]
fn rejects_stale_policy_conflicts_and_retained_profile_rollback() {
    let old = policy();
    for mutation in [0, 1, 2, 3] {
        let mut p = policy();
        match mutation {
            0 => p.revision -= 1,
            1 => p.profiles[0].paused = false,
            2 => {
                p.revision += 1;
                p.profiles[0].revision -= 1;
            }
            _ => p.profiles[1].allowed_hosts = vec!["invalid/host".into()],
        }
        let mut a = approvals();
        a["policyRevision"] = json!(p.revision);
        a["assignments"][0]["profileRevision"] = json!(p.profiles[0].revision);
        assert!(choose(1001, &p, Some(&old), a).is_none());
    }
}

use crate::{State, Store};
use omanest_api::Credentials;
use std::{
    io::{Read, Write},
    net::TcpListener,
    thread,
    time::{Duration, Instant},
};

// Bounded fake loopback Hub: records methods/paths and checks bearer, never logs it.
fn endpoint(responses: Vec<(u16, String)>) -> (u16, thread::JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        let mut requests = Vec::new();
        for (status, body) in responses {
            let deadline = Instant::now() + Duration::from_secs(2);
            let mut stream = loop {
                match listener.accept() {
                    Ok((s, _)) => break s,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if Instant::now() >= deadline {
                            return requests;
                        }
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(e) => panic!("{e}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut raw = Vec::new();
            while !raw.ends_with(b"\r\n\r\n") {
                let mut b = [0];
                assert_eq!(stream.read(&mut b).unwrap(), 1);
                raw.push(b[0]);
                assert!(raw.len() < 8192);
            }
            let request = String::from_utf8(raw).unwrap();
            assert!(
                request
                    .to_ascii_lowercase()
                    .contains(&format!("authorization: bearer {}", "t".repeat(43)))
            );
            requests.push(request.lines().next().unwrap().to_string());
            write!(
                stream,
                "HTTP/1.1 {status} Test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        }
        requests
    });
    (port, handle)
}
fn stored(port: u16) -> (tempfile::TempDir, Store, Vec<u8>) {
    let tmp = tempfile::tempdir().unwrap();
    let store = Store::open(tmp.path().join("client")).unwrap();
    store
        .save(&State {
            port,
            credential: Credentials {
                device_id: "d".repeat(43),
                token: "t".repeat(43),
            },
            policy: Some(policy()),
            last_sync: 123,
        })
        .unwrap();
    let bytes = std::fs::read(store.0.join("state.json")).unwrap();
    (tmp, store, bytes)
}
#[test]
fn online_preview_uses_kernel_euid_bearer_and_both_reads_without_mutating_old_state() {
    let uid = rustix::process::geteuid().as_raw();
    // Root denial is also exercised by the Docker CLI test. Host suite is unprivileged.
    assert_ne!(uid, 0, "run these tests unprivileged");
    let mut a = approvals();
    a["assignments"][0]["uid"] = json!(uid);
    a["assignments"][1]["uid"] = json!(if uid == 1002 { 1003 } else { 1002 });
    let (port, server) = endpoint(vec![
        (200, serde_json::to_string(&policy()).unwrap()),
        (200, a.to_string()),
    ]);
    let (_tmp, store, before) = stored(port);
    let selected = store.account_preview().unwrap();
    assert_eq!(selected.id, "fiction-a");
    assert_eq!(
        server.join().unwrap(),
        [
            "GET /api/policy HTTP/1.1",
            "GET /api/uid-approvals HTTP/1.1"
        ]
    );
    assert_eq!(std::fs::read(store.0.join("state.json")).unwrap(), before);
    assert_eq!(std::fs::read_dir(&store.0).unwrap().count(), 1);
}
#[test]
fn online_preview_rejects_racing_policy_and_revoked_complete_set() {
    let uid = rustix::process::geteuid().as_raw();
    for revoked in [false, true] {
        let mut a = approvals();
        a["assignments"][0]["uid"] = json!(uid);
        if revoked {
            a["approved"] = json!(false);
            a["assignments"] = json!([]);
        } else {
            a["policyRevision"] = json!(8);
        }
        let (port, server) = endpoint(vec![
            (200, serde_json::to_string(&policy()).unwrap()),
            (200, a.to_string()),
        ]);
        let (_tmp, store, before) = stored(port);
        assert!(store.account_preview().is_err());
        assert_eq!(server.join().unwrap().len(), 2);
        assert_eq!(std::fs::read(store.0.join("state.json")).unwrap(), before);
    }
}
#[test]
fn online_preview_denies_auth_errors_invalid_json_redirects_and_outages_at_either_read() {
    for second in [false, true] {
        for status in [401, 403, 500, 302, 200] {
            let mut responses = vec![];
            if second {
                responses.push((200, serde_json::to_string(&policy()).unwrap()));
            }
            responses.push((status, "not JSON".into()));
            let (port, server) = endpoint(responses);
            let (_tmp, store, before) = stored(port);
            assert!(store.account_preview().is_err(), "{second} {status}");
            assert_eq!(server.join().unwrap().len(), if second { 2 } else { 1 });
            assert_eq!(std::fs::read(store.0.join("state.json")).unwrap(), before);
        }
    }
}
#[test]
fn online_preview_never_uses_offline_user_owned_cache_or_missing_enrollment() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let (_tmp, store, before) = stored(port);
    assert!(store.account_preview().is_err());
    assert_eq!(std::fs::read(store.0.join("state.json")).unwrap(), before);
    std::fs::remove_file(store.0.join("state.json")).unwrap();
    assert!(store.account_preview().is_err());
}

#[test]
fn website_mode_sync_preserves_schema_one_and_rejects_incompatible_envelopes() {
    let mut latest = serde_json::to_value(policy()).unwrap();
    latest["revision"] = json!(9);
    latest["profiles"][0]["revision"] = json!(5);
    latest["profiles"][0]["paused"] = json!(false);
    latest["profiles"][0]["allowedHosts"] = json!(["latest.example"]);
    let envelope = |p: Value| json!({"wireVersion":1,"websiteMode":"approved-only","policy":p});
    let (port, server) = endpoint(vec![(200, envelope(latest.clone()).to_string())]);
    let (_tmp, store, before) = stored(port);
    let original = serde_json::to_value(store.load().unwrap().unwrap()).unwrap();
    assert_eq!(std::fs::read(store.0.join("state.json")).unwrap(), before);
    // Reconnect skips an intermediate edit and accepts only latest resumed rules.
    let result = store.sync_website_mode();
    assert_eq!(
        server.join().unwrap(),
        ["GET /api/policy?format=website-mode-v1 HTTP/1.1"]
    );
    assert_eq!(result.unwrap(), 9);
    let cached = serde_json::to_value(store.load().unwrap().unwrap().policy.unwrap()).unwrap();
    assert_eq!(cached, latest);
    assert_eq!(cached["profiles"][1], original["policy"]["profiles"][1]);

    for mutation in 0..14 {
        let mut next = envelope(latest.clone());
        match mutation {
            0 => next["wireVersion"] = json!(2),
            1 => next["websiteMode"] = json!("blocked-sites"),
            2 => {
                next.as_object_mut().unwrap().remove("websiteMode");
            }
            3 => next["policy"]["schemaVersion"] = json!(2),
            4 => next["policy"]["deviceId"] = json!("s".repeat(43)),
            5 => next["policy"]["revision"] = json!(6),
            6 => {
                next["policy"]["revision"] = json!(7);
                next["policy"]["profiles"][0]["paused"] = json!(false);
            }
            7 => {
                next["policy"]["profiles"][1]["allowedHosts"] = json!(["changed.example"]);
            }
            8 => next["extra"] = json!(true),
            9 => next = latest.clone(), // Old Hub ignored negotiation: no silent downgrade.
            10 => next["policy"]["profiles"][0]["revision"] = json!(2),
            11 => next["websiteMode"] = Value::Null,
            12 => {
                next.as_object_mut().unwrap().remove("wireVersion");
            }
            _ => {
                next.as_object_mut().unwrap().remove("policy");
            }
        }
        let (port, server) = endpoint(vec![(200, next.to_string())]);
        let (_tmp, store, before) = stored(port);
        assert!(
            matches!(store.sync_website_mode(), Err(crate::SyncError::Rejected)),
            "mutation {mutation}"
        );
        assert_eq!(
            server.join().unwrap(),
            ["GET /api/policy?format=website-mode-v1 HTTP/1.1"]
        );
        assert_eq!(
            std::fs::read(store.0.join("state.json")).unwrap(),
            before,
            "rejected response changed state: {mutation}"
        );
    }
}

#[test]
fn website_mode_empty_approved_list_and_legacy_sync_remain_distinct() {
    let mut next = serde_json::to_value(policy()).unwrap();
    next["revision"] = json!(8);
    next["profiles"][0]["revision"] = json!(4);
    next["profiles"][0]["allowedHosts"] = json!([]);
    let envelope = json!({"wireVersion":1,"websiteMode":"approved-only","policy":next});
    let (port, server) = endpoint(vec![(200, envelope.to_string()), (200, next.to_string())]);
    let (_tmp, store, _) = stored(port);
    assert_eq!(store.sync_website_mode().unwrap(), 8);
    let cached = store.load().unwrap().unwrap().policy.unwrap();
    // Empty approved-only means zero approved entries, never an unrestricted mode.
    assert!(cached.profiles[0].allowed_hosts.is_empty());
    assert_eq!(cached.profiles[1].allowed_hosts, ["games.example"]);
    assert_eq!(store.sync().unwrap(), 8);
    assert_eq!(
        server.join().unwrap(),
        [
            "GET /api/policy?format=website-mode-v1 HTTP/1.1",
            "GET /api/policy HTTP/1.1",
        ]
    );
    let saved = serde_json::to_value(store.load().unwrap().unwrap()).unwrap();
    assert_eq!(saved["policy"], next);
    assert_eq!(saved.as_object().unwrap().len(), 4);
}

#[test]
fn website_mode_denial_cleans_enrollment_and_other_errors_preserve_it() {
    for (status, body) in [
        (401, "{}"),
        (403, "{}"),
        (500, "{}"),
        (302, "{}"),
        (200, "invalid"),
    ] {
        let (port, server) = endpoint(vec![(status, body.into())]);
        let (_tmp, store, before) = stored(port);
        assert!(store.sync_website_mode().is_err());
        assert_eq!(
            server.join().unwrap(),
            ["GET /api/policy?format=website-mode-v1 HTTP/1.1"]
        );
        if matches!(status, 401 | 403) {
            assert!(store.load().unwrap().is_none());
        } else {
            assert_eq!(std::fs::read(store.0.join("state.json")).unwrap(), before);
        }
    }
}
