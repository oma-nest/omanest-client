//! External consumer: links the normal library, without its cfg(test) code.
#![cfg(target_os = "linux")]
use ed25519_dalek::{Signer, SigningKey};
use omanest_input_verifier::{ClockAssessment, service::InspectionStore};
use sha2::{Digest, Sha256};
use std::{fs, os::unix::fs::PermissionsExt};

fn json(value: &impl serde::Serialize) -> String {
    serde_json::to_string(value).unwrap()
}
fn hash(bytes: &[u8]) -> String {
    json(&<[u8; 32]>::from(Sha256::digest(bytes)))
}
fn signed(payload: &str, role: u8) -> String {
    let signature = SigningKey::from_bytes(&[role; 32]).sign(payload.as_bytes());
    format!(
        r#"{{"payload":{},"signature":{}}}"#,
        json(&payload),
        json(&signature.to_bytes().as_slice())
    )
}
fn pin(role: u8, config: bool) -> String {
    let key = SigningKey::from_bytes(&[role; 32])
        .verifying_key()
        .to_bytes();
    let (epoch, public_key) = if config {
        ("key_epoch", "public_key")
    } else {
        ("epoch", "key")
    };
    format!(
        r#"{{"signer":"fiction-authority-{role}","{epoch}":3,"{public_key}":{}}}"#,
        json(&key)
    )
}
fn clock() -> ClockAssessment {
    ClockAssessment::Known { unix_seconds: 150 }
}

#[test]
#[ignore = "Docker-only external consumer of non-test production library"]
fn service_non_test_restart_missing_corrupt_and_restore() {
    assert_eq!(rustix::process::geteuid().as_raw(), 0);
    let root = tempfile::tempdir_in("/root").unwrap();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let head = root.path().join("head-root");
    let snapshot = root.path().join("snapshot-root");
    for path in [&head, &snapshot] {
        fs::create_dir(path).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let write = |path: &std::path::Path, bytes: &[u8]| {
        fs::write(path, bytes).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    };
    let config = root.path().join("config.json");
    write(&config, format!(r#"{{"version":1,"service_uid":0,"device_id":"fiction-device","policy_authority":{},"approval_authority":{},"head_root":{},"snapshot_root":{}}}"#,pin(1,true),pin(2,true),json(&head),json(&snapshot)).as_bytes());
    assert!(InspectionStore::open(&config).is_err());
    assert!(!head.join("head").exists());

    // Fictional out-of-band generation-1 seed exists only in this integration test.
    let profile = r#"{"id":"a","revision":4,"name":"Fiction A","layout":"guided","dailyMinutes":30,"paused":true,"allowedApps":["drawing"],"allowedHosts":["school.example"]}"#;
    let envelope = |revision, approval| {
        let policy = format!(
            r#"{{"kind":"omanest.policy","version":1,"signer":"fiction-authority-1","key_epoch":3,"device_id":"fiction-device","issued_at":100,"expires_at":200,"policy":{{"schemaVersion":1,"deviceId":"fiction-device","revision":{revision},"profiles":[{profile}]}}}}"#
        );
        let policy = signed(&policy, 1);
        let approvals = format!(
            r#"{{"kind":"omanest.parent-approvals","version":1,"signer":"fiction-authority-2","key_epoch":3,"device_id":"fiction-device","issued_at":110,"expires_at":190,"revision":{approval},"approved":true,"complete":true,"policy_revision":{revision},"signed_policy":{policy},"mappings":[{{"uid":1001,"profile_id":"a","profile_revision":4}}]}}"#
        );
        format!(
            r#"{{"policy":{policy},"approvals":{}}}"#,
            signed(&approvals, 2)
        )
    };
    let old = envelope(7, 9);
    let new = envelope(8, 10);
    let payload = format!(
        r#"{{"version":1,"current":{{"token":{{"generation":1,"digest":{}}},"device":"fiction-device","policy_pin":{},"approval_pin":{},"policy_revision":7,"approval_revision":9,"profiles":{{"a":[4,{}]}}}},"pending":null}}"#,
        hash(old.as_bytes()),
        pin(1, false),
        pin(2, false),
        hash(profile.as_bytes())
    );
    let record = format!(
        r#"{{"payload":{},"checksum":{}}}"#,
        json(&payload),
        hash(payload.as_bytes())
    );
    write(&head.join("head"), record.as_bytes());
    write(&snapshot.join("snapshot"), old.as_bytes());
    let mut store = InspectionStore::open(&config).unwrap();
    let (token, value) = store.inspect(clock()).unwrap();
    assert_eq!(value.exact_envelope_bytes(), old.as_bytes());
    assert!(!value.access_granted());
    assert!(InspectionStore::open(&config).is_err());
    let authority = |role| omanest_input_verifier::AuthorityPin {
        signer: format!("fiction-authority-{role}"),
        key_epoch: 3,
        public_key: SigningKey::from_bytes(&[role; 32])
            .verifying_key()
            .to_bytes(),
    };
    let verifier = omanest_input_verifier::Verifier::from_protected_configuration(
        "fiction-device".into(),
        authority(1),
        authority(2),
    )
    .unwrap();
    let verified = verifier.verify_structure(new.as_bytes(), clock()).unwrap();
    let next = store.update(&token, &verified, clock()).unwrap();
    assert!(store.update(&token, &verified, clock()).is_err());
    assert!(store.inspect(ClockAssessment::Suspect).is_err());
    drop(store);
    let mut store = InspectionStore::open(&config).unwrap();
    let (current, value) = store.inspect(clock()).unwrap();
    assert_eq!(current, next);
    assert_eq!(value.exact_envelope_bytes(), new.as_bytes());
    assert!(!value.access_granted());
    drop(store);
    write(&snapshot.join("snapshot"), old.as_bytes());
    assert!(
        InspectionStore::open(&config)
            .unwrap()
            .inspect(clock())
            .is_err()
    );
    write(&head.join("head"), b"{}");
    assert!(InspectionStore::open(&config).is_err());
}
