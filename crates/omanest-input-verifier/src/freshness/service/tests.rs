use super::*;
use crate::tests::{documents, envelope, pin, signed, verify};
use std::os::unix::{
    fs::{DirBuilderExt, PermissionsExt, symlink},
    process::CommandExt,
};
use std::path::PathBuf;

struct Fixture {
    _root: tempfile::TempDir,
    config: PathBuf,
    head: PathBuf,
    snapshot: PathBuf,
    old: Vec<u8>,
    new: Vec<u8>,
}
impl Fixture {
    fn new() -> Self {
        assert_eq!(
            rustix::process::geteuid().as_raw(),
            0,
            "Docker-only root test"
        );
        // Explicitly ignored outside the container invocation; no host provisioning.
        let root = tempfile::tempdir_in("/root").unwrap();
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let head = root.path().join("head-root");
        let snapshot = root.path().join("snapshot-root");
        for path in [&head, &snapshot] {
            fs::DirBuilder::new().mode(0o700).create(path).unwrap();
        }
        let (p, a) = documents();
        let old = envelope(&p, &a);
        let (mut p, mut a) = documents();
        p.policy.revision += 1;
        a.revision += 1;
        a.policy_revision += 1;
        a.signed_policy = signed(&p, 1);
        let new = envelope(&p, &a);
        let config = root.path().join("service.json");
        let authority = |role| {
            let p = pin(role);
            serde_json::json!({"signer":p.signer,"key_epoch":p.key_epoch,"public_key":p.public_key})
        };
        write(
            &config,
            &serde_json::to_vec(&serde_json::json!({
                "version":1,"service_uid":0,"device_id":"fiction-device",
                "head_root":head,"snapshot_root":snapshot,
                "policy_authority":authority(1),"approval_authority":authority(2)
            }))
            .unwrap(),
        );
        // Fictional bootstrap belongs only to this test, never the public API.
        let j = Journal {
            version: 1,
            current: Anchor::for_value(&verify(&old).unwrap(), 1, None).unwrap(),
            pending: None,
        };
        write(&head.join("head"), &journal_bytes(&j).unwrap());
        write(&snapshot.join("snapshot"), &old);
        Self {
            _root: root,
            config,
            head,
            snapshot,
            old,
            new,
        }
    }
    fn open(&self) -> InspectionStore {
        InspectionStore::open(&self.config).unwrap()
    }
}
fn write(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}
fn clock() -> ClockAssessment {
    ClockAssessment::Known { unix_seconds: 150 }
}

#[test]
#[ignore = "Docker-only synthetic protected service test"]
fn restart_and_verified_update() {
    let f = Fixture::new();
    let mut s = f.open();
    let (old, v) = s.inspect(clock()).unwrap();
    assert_eq!(v.exact_envelope_bytes(), f.old);
    assert!(!v.access_granted());
    let new = s.update(&old, &verify(&f.new).unwrap(), clock()).unwrap();
    assert_ne!(old, new);
    drop(s);
    let (token, v) = f.open().inspect(clock()).unwrap();
    assert_eq!(token, new);
    assert_eq!(v.exact_envelope_bytes(), f.new);
    assert!(!v.access_granted());
}
#[test]
#[ignore = "Docker-only synthetic protected service test"]
fn missing_and_corrupt_head_never_bootstrap() {
    let f = Fixture::new();
    assert!(f.open().inspect(clock()).is_ok());
    fs::remove_file(f.head.join("head")).unwrap();
    assert!(InspectionStore::open(&f.config).is_err());
    assert!(!f.head.join("head").exists());
    write(&f.head.join("head"), b"{}");
    assert!(InspectionStore::open(&f.config).is_err());
    assert_eq!(fs::read(f.head.join("head")).unwrap(), b"{}");
}
#[test]
#[ignore = "Docker-only synthetic protected service test"]
fn stale_corestored_snapshot_and_metadata_deny() {
    let f = Fixture::new();
    let mut s = f.open();
    let old = s.inspect(clock()).unwrap().0;
    s.update(&old, &verify(&f.new).unwrap(), clock()).unwrap();
    drop(s);
    // Old signed policy + complete signed approvals, together, are still valid.
    write(&f.snapshot.join("snapshot"), &f.old);
    let head = fs::read(f.head.join("head")).unwrap();
    assert!(f.open().inspect(clock()).is_err());
    assert_eq!(fs::read(f.head.join("head")).unwrap(), head);
}
#[test]
#[ignore = "Docker-only synthetic protected service test"]
fn concurrent_and_stale_cas_deny() {
    let f = Fixture::new();
    let mut s = f.open();
    assert!(InspectionStore::open(&f.config).is_err());
    let old = s.inspect(clock()).unwrap().0;
    let new = s.update(&old, &verify(&f.new).unwrap(), clock()).unwrap();
    assert!(s.update(&old, &verify(&f.new).unwrap(), clock()).is_err());
    assert_eq!(s.inspect(clock()).unwrap().0, new);
}
#[test]
#[ignore = "Docker-only synthetic protected service test"]
fn protected_time_required_each_call() {
    let f = Fixture::new();
    let mut s = f.open();
    let old = s.inspect(clock()).unwrap().0;
    for time in [
        ClockAssessment::Suspect,
        ClockAssessment::Known { unix_seconds: 190 },
        ClockAssessment::Known { unix_seconds: 0 },
    ] {
        assert!(s.inspect(time).is_err());
    }
    assert!(
        s.update(&old, &verify(&f.new).unwrap(), ClockAssessment::Suspect)
            .is_err()
    );
    assert!(
        s.update(
            &old,
            &verify(&f.new).unwrap(),
            ClockAssessment::Known { unix_seconds: 190 }
        )
        .is_err()
    );
    assert_eq!(s.inspect(clock()).unwrap().0, old);
}
#[test]
#[ignore = "Docker-only synthetic protected service test"]
fn protected_configuration_paths_modes_and_aliases() {
    for case in 0..19 {
        let f = Fixture::new();
        assert!(f.open().inspect(clock()).is_ok());
        match case {
            0 => fs::set_permissions(&f.head, fs::Permissions::from_mode(0o777)).unwrap(),
            1 => fs::set_permissions(&f.snapshot, fs::Permissions::from_mode(0o750)).unwrap(),
            2 => fs::set_permissions(&f.config, fs::Permissions::from_mode(0o644)).unwrap(),
            3 => fs::set_permissions(f._root.path(), fs::Permissions::from_mode(0o777)).unwrap(),
            4 => {
                fs::rename(&f.head, f.head.with_extension("old")).unwrap();
                symlink(f.head.with_extension("old"), &f.head).unwrap();
            }
            5 => {
                fs::rename(&f.config, f.config.with_extension("old")).unwrap();
                symlink(f.config.with_extension("old"), &f.config).unwrap();
            }
            6 => fs::remove_dir_all(&f.head).unwrap(),
            16 => rustix::fs::chown(&f.head, Some(rustix::process::Uid::from_raw(1001)), None)
                .unwrap(),
            17 => rustix::fs::chown(
                f._root.path(),
                Some(rustix::process::Uid::from_raw(1001)),
                None,
            )
            .unwrap(),
            18 => rustix::fs::chown(&f.config, Some(rustix::process::Uid::from_raw(1001)), None)
                .unwrap(),
            _ => {
                let mut c: serde_json::Value =
                    serde_json::from_slice(&fs::read(&f.config).unwrap()).unwrap();
                if case == 7 {
                    c["snapshot_root"] = serde_json::json!(f.head);
                }
                if case == 8 {
                    c["snapshot_root"] = serde_json::json!(f.head.join("nested"));
                }
                if case == 10 {
                    c["head_root"] = serde_json::json!("/dev/shm");
                }
                if case == 11 {
                    c["head_root"] =
                        serde_json::json!(format!("{}/../head-root", f.head.display()));
                }
                if case == 12 {
                    c["unknown"] = serde_json::json!(true);
                }
                if case == 13 {
                    c["head_root"] = serde_json::json!(format!("{}/", f.head.display()));
                }
                if case == 14 {
                    c["head_root"] = serde_json::json!(format!("/{}", f.head.display()));
                }
                if case == 15 {
                    c["version"] = serde_json::json!(2);
                }
                if case == 9 {
                    c["service_uid"] = serde_json::json!(1001);
                }
                write(&f.config, &serde_json::to_vec(&c).unwrap());
            }
        }
        assert!(InspectionStore::open(&f.config).is_err(), "case {case}");
    }
}
#[test]
#[ignore = "Docker-only synthetic protected service test"]
fn revalidate_configuration_and_root_after_open() {
    for case in 0..4 {
        let f = Fixture::new();
        let mut s = f.open();
        let token = s.inspect(clock()).unwrap().0;
        match case {
            0 => fs::set_permissions(&f.head, fs::Permissions::from_mode(0o777)).unwrap(),
            1 => write(&f.config, b"{}"),
            2 => {
                fs::rename(&f.head, f.head.with_extension("old")).unwrap();
                fs::DirBuilder::new().mode(0o700).create(&f.head).unwrap();
            }
            _ => fs::set_permissions(f._root.path(), fs::Permissions::from_mode(0o777)).unwrap(),
        }
        assert!(s.inspect(clock()).is_err());
        assert!(s.update(&token, &verify(&f.new).unwrap(), clock()).is_err());
    }
}
#[test]
#[ignore = "Docker-only synthetic protected service test"]
fn synthetic_user_cannot_open_service() {
    let f = Fixture::new();
    assert!(f.open().inspect(clock()).is_ok());
    for uid in [1001, 1002] {
        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "freshness::service::tests::unprivileged_process_denies",
                "--nocapture",
            ])
            .env("OMANEST_TEST_CONFIG", &f.config)
            .uid(uid)
            .gid(uid)
            .status()
            .unwrap();
        assert!(result.success());
    }
}
#[test]
fn unprivileged_process_denies() {
    if rustix::process::geteuid().as_raw() != 0 {
        let config = std::env::var_os("OMANEST_TEST_CONFIG")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/missing-service-config"));
        assert!(InspectionStore::open(&config).is_err());
    }
}

#[test]
#[ignore = "Docker-only synthetic protected service test"]
fn verified_structure_is_rechecked_against_store_pins() {
    let f = Fixture::new();
    let mut s = f.open();
    let old = s.inspect(clock()).unwrap().0;
    let (mut p, mut a) = documents();
    p.signer = "fiction-other-authority".into();
    p.policy.revision += 1;
    a.revision += 1;
    a.policy_revision += 1;
    a.signed_policy = signed(&p, 1);
    let mut policy_pin = pin(1);
    policy_pin.signer = p.signer.clone();
    let alternate =
        Verifier::from_protected_configuration("fiction-device".into(), policy_pin, pin(2))
            .unwrap();
    let value = alternate
        .verify_structure(&envelope(&p, &a), clock())
        .unwrap();
    assert!(s.update(&old, &value, clock()).is_err());
    assert_eq!(s.inspect(clock()).unwrap().0, old);
}
