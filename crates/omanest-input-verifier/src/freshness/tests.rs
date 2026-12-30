use super::*;
use crate::tests::{documents, envelope, signed, verifier, verify};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};

struct Fixture {
    _temp: tempfile::TempDir,
    head: std::path::PathBuf,
    snapshot: std::path::PathBuf,
    old: Vec<u8>,
    new: Vec<u8>,
}
impl Fixture {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let head = root.join("service-owned");
        let snapshot = root.join("restore-domain");
        for p in [&head, &snapshot] {
            fs::DirBuilder::new().mode(0o700).create(p).unwrap();
        }
        let (p, a) = documents();
        let old = envelope(&p, &a);
        let (mut p, mut a) = documents();
        p.policy.revision += 1;
        a.revision += 1;
        a.policy_revision += 1;
        a.signed_policy = signed(&p, 1);
        let new = envelope(&p, &a);
        seed(&head, &snapshot, &old);
        Self {
            _temp: temp,
            head,
            snapshot,
            old,
            new,
        }
    }
    fn open(&self) -> Store {
        Store::open(&self.head, &self.snapshot, verifier(), 150).unwrap()
    }
}

#[test]
fn restart_preserves_exact_bytes_and_never_grants_access() {
    let f = Fixture::new();
    let mut s = f.open();
    let (old, value) = s.inspect().unwrap();
    assert_eq!(old.generation, 1);
    assert_eq!(value.exact_envelope_bytes(), f.old);
    assert!(!value.access_granted());
    let next = s.update(&old, &f.new).unwrap();
    assert_eq!(next.generation, 2);
    assert_ne!(old.digest, next.digest);
    drop(s);
    let (token, value) = f.open().inspect().unwrap();
    assert_eq!(token, next);
    assert_eq!(value.exact_envelope_bytes(), f.new);
    assert!(!value.access_granted());
}

#[test]
fn whole_snapshot_restore_does_not_restore_independent_head() {
    let f = Fixture::new();
    let backup = fs::read(f.snapshot.join("snapshot")).unwrap();
    let mut s = f.open();
    let old = s.inspect().unwrap().0;
    s.update(&old, &f.new).unwrap();
    drop(s);
    let head = fs::read(f.head.join("head")).unwrap();
    fs::remove_dir_all(&f.snapshot).unwrap();
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&f.snapshot)
        .unwrap();
    fs::write(f.snapshot.join("snapshot"), backup).unwrap();
    fs::set_permissions(
        f.snapshot.join("snapshot"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    assert!(verify(&f.old).is_ok(), "old signatures are still valid");
    assert!(f.open().inspect().is_err());
    assert_eq!(fs::read(f.head.join("head")).unwrap(), head);
}

#[test]
fn stale_replay_and_failed_cas_do_not_consume_generation() {
    let f = Fixture::new();
    let mut s = f.open();
    let old = s.inspect().unwrap().0;
    assert!(s.update(&old, &f.old).is_err());
    let mut wrong = old.clone();
    wrong.digest[0] ^= 1;
    assert!(s.update(&wrong, &f.new).is_err());
    let next = s.update(&old, &f.new).unwrap();
    assert!(s.update(&old, &f.new).is_err());
    assert!(s.update(&next, &f.old).is_err());
    assert!(s.update(&next, &f.new).is_err());
    assert_eq!(s.inspect().unwrap().0, next);
}

#[test]
fn unknown_missing_corrupt_heads_and_unsafe_paths_deny() {
    for case in 0..9 {
        let f = Fixture::new();
        match case {
            0 => {
                fs::remove_file(f.head.join("head")).unwrap();
            }
            1 => fs::write(f.head.join("head"), b"{}").unwrap(),
            2 => fs::set_permissions(&f.head, fs::Permissions::from_mode(0o755)).unwrap(),
            3 => {
                fs::set_permissions(f.head.join("head"), fs::Permissions::from_mode(0o644)).unwrap()
            }
            4 => {
                fs::remove_file(f.head.join("head")).unwrap();
                symlink(f.snapshot.join("snapshot"), f.head.join("head")).unwrap();
            }
            5 => {
                fs::remove_file(f.snapshot.join("snapshot")).unwrap();
                symlink(f.head.join("head"), f.snapshot.join("snapshot")).unwrap();
            }
            6 => {
                fs::hard_link(f.head.join("head"), f.head.join("alias")).unwrap();
            }
            7 => fs::write(f.snapshot.join("snapshot"), b"corrupt").unwrap(),
            _ => fs::set_permissions(&f.snapshot, fs::Permissions::from_mode(0o777)).unwrap(),
        }
        assert!(
            Store::open(&f.head, &f.snapshot, verifier(), 150)
                .and_then(|mut s| s.inspect())
                .is_err(),
            "case {case}"
        );
    }
}

#[test]
fn separate_non_nested_roots_and_exclusive_writers_are_required() {
    let f = Fixture::new();
    assert!(Store::open(&f.head, &f.head, verifier(), 150).is_err());
    let child = f.head.join("nested");
    fs::DirBuilder::new().mode(0o700).create(&child).unwrap();
    assert!(Store::open(&f.head, &child, verifier(), 150).is_err());
    assert!(Store::open(&child, &f.head, verifier(), 150).is_err());
    let alias = f.head.with_file_name("symlink");
    symlink(&f.head, &alias).unwrap();
    assert!(Store::open(&alias, &f.snapshot, verifier(), 150).is_err());
    let first = f.open();
    assert!(Store::open(&f.head, &f.snapshot, verifier(), 150).is_err());
    drop(first);
    assert!(f.open().inspect().is_ok());
}

fn seed(head: &Path, snapshot: &Path, raw: &[u8]) {
    let value = verify(raw).unwrap();
    let journal = Journal {
        version: 1,
        current: Anchor::for_value(&value, 1, None).unwrap(),
        pending: None,
    };
    let h = directory(head).unwrap();
    let s = directory(snapshot).unwrap();
    stage(&s, "snapshot", raw, &mut Fault::default()).unwrap();
    stage(
        &h,
        "head",
        &journal_bytes(&journal).unwrap(),
        &mut Fault::default(),
    )
    .unwrap();
}

fn cut_update(f: &Fixture, cut: usize) -> Vec<String> {
    let mut s = f.open();
    let expected = s.inspect().unwrap().0;
    s.fault = Fault {
        cut: Some(cut),
        ..Fault::default()
    };
    assert!(s.update(&expected, &f.new).is_err(), "cut {cut}");
    s.fault.trace.clone()
}
fn update_trace() -> Vec<String> {
    let f = Fixture::new();
    let mut s = f.open();
    let expected = s.inspect().unwrap().0;
    s.fault = Fault::default();
    s.update(&expected, &f.new).unwrap();
    s.fault.trace
}

#[test]
fn every_update_io_cut_restarts_as_recognized_old_new_or_denial() {
    let trace = update_trace();
    eprintln!("update IO crash cuts: {}", trace.len());
    assert!(trace.iter().any(|v| v == "after write candidate prefix"));
    assert!(
        trace
            .iter()
            .any(|v| v == "after rename candidate to snapshot")
    );
    for (cut, label) in trace.iter().enumerate() {
        let f = Fixture::new();
        cut_update(&f, cut);
        let before = fs::read(f.head.join("head")).unwrap();
        let journal = parse_journal(&before).unwrap();
        let mut s = f.open();
        if let Ok((token, value)) = s.inspect() {
            assert!(!value.access_granted());
            if journal.pending.is_some() || journal.current.token.generation == 2 {
                assert_eq!(token.generation, 2, "{cut}: {label}");
                assert_eq!(value.exact_envelope_bytes(), f.new);
            } else {
                assert_eq!(token.generation, 1);
                assert_eq!(value.exact_envelope_bytes(), f.old);
            }
            drop(s);
            assert_eq!(f.open().inspect().unwrap().0, token);
        } else {
            assert_eq!(
                fs::read(f.head.join("head")).unwrap(),
                before,
                "denial mutated head at {label}"
            );
        }
    }
}

#[test]
fn every_recovery_io_cut_can_only_complete_new_or_deny() {
    let trace = update_trace();
    for stop in [
        "after rename head.tmp to head",
        "after rename candidate to snapshot",
    ] {
        let stop_index = trace.iter().position(|s| s == stop).unwrap();
        let f = Fixture::new();
        cut_update(&f, stop_index);
        let mut s = f.open();
        s.fault = Fault::default();
        assert_eq!(s.inspect().unwrap().0.generation, 2);
        let recovery_trace = s.fault.trace;
        eprintln!("recovery IO crash cuts ({stop}): {}", recovery_trace.len());
        for cut in 0..recovery_trace.len() {
            let f = Fixture::new();
            cut_update(&f, stop_index);
            let mut s = f.open();
            s.fault = Fault {
                cut: Some(cut),
                ..Fault::default()
            };
            assert!(s.inspect().is_err(), "{stop} recovery cut {cut}");
            drop(s);
            let j = parse_journal(&fs::read(f.head.join("head")).unwrap()).unwrap();
            assert!(j.pending.is_some() || j.current.token.generation == 2);
            if let Ok((token, value)) = f.open().inspect() {
                assert_eq!(token.generation, 2);
                assert_eq!(value.exact_envelope_bytes(), f.new);
                assert!(!value.access_granted());
            }
        }
    }
}

#[test]
fn interrupted_or_restored_journal_combinations_never_guess() {
    for case in 0..9 {
        let f = Fixture::new();
        let trace = update_trace();
        let index = trace
            .iter()
            .position(|s| s == "after rename head.tmp to head")
            .unwrap();
        cut_update(&f, index);
        match case {
            0 => {
                fs::remove_file(f.snapshot.join("candidate")).unwrap();
            }
            1 => fs::write(f.snapshot.join("candidate"), &f.old).unwrap(),
            2 => fs::write(f.snapshot.join("candidate"), b"partial").unwrap(),
            3 => {
                fs::remove_file(f.snapshot.join("snapshot")).unwrap();
            }
            4 => fs::write(f.snapshot.join("snapshot"), b"partial").unwrap(),
            5 => fs::write(f.snapshot.join("snapshot"), &f.new).unwrap(), // new + extra candidate
            6 => {
                fs::write(f.head.join("head.tmp"), b"partial").unwrap();
            }
            7 => {
                fs::remove_file(f.head.join("head")).unwrap();
            }
            _ => fs::write(f.head.join("head"), b"partial").unwrap(),
        }
        let before = fs::read(f.head.join("head")).ok();
        assert!(f.open().inspect().is_err(), "case {case}");
        assert_eq!(fs::read(f.head.join("head")).ok(), before);
    }
}

#[test]
fn exact_bytes_provenance_unknown_version_and_checksum_are_bound() {
    let f = Fixture::new();
    let mut s = f.open();
    let (token, value) = s.inspect().unwrap();
    assert_eq!(token.digest, digest(&f.old));
    assert_eq!(
        value.policy_authority().public_key,
        crate::tests::pin(1).public_key
    );
    let original = required(&s.head, "head").unwrap();
    let j = parse_journal(&original).unwrap();
    assert_eq!(
        j.current.policy_pin,
        Provenance::from(value.policy_authority())
    );
    assert_eq!(
        j.current.approval_pin,
        Provenance::from(value.approval_authority())
    );
    let mut appended = f.new.clone();
    appended.push(b'\n');
    assert!(s.update(&token, &appended).is_err());
    assert_eq!(required(&s.head, "head").unwrap(), original);
    drop(s);
    for case in 0..6 {
        let mut j = j.clone();
        match case {
            0 => j.version = 2,
            1 => j.current.token.digest[0] ^= 1,
            2 => j.current.policy_pin.key[0] ^= 1,
            3 => j.current.approval_pin.epoch += 1,
            4 => j.current.token.generation = 0,
            _ => j.current.device = "foreign".into(),
        }
        // Recomputed checksums show semantic checks, not only checksum rejection.
        fs::write(f.head.join("head"), journal_bytes(&j).unwrap()).unwrap();
        assert!(f.open().inspect().is_err(), "case {case}");
    }
    let mut damaged: Record = serde_json::from_slice(&original).unwrap();
    damaged.checksum[0] ^= 1;
    fs::write(f.head.join("head"), encode(&damaged).unwrap()).unwrap();
    assert!(f.open().inspect().is_err());
}

#[test]
fn signed_stale_revisions_and_retained_profile_reintroduction_deny() {
    let f = Fixture::new();
    let mut s = f.open();
    let old = s.inspect().unwrap().0;
    for case in 0..4 {
        let (mut p, mut a) = documents();
        p.policy.revision += 1;
        a.revision += 1;
        match case {
            0 => p.policy.revision -= 1,
            1 => a.revision -= 1,
            2 => p.policy.profiles[0].revision -= 1,
            _ => p.policy.profiles[0].paused = !p.policy.profiles[0].paused,
        }
        a.policy_revision = p.policy.revision;
        a.mappings[0].profile_revision = p.policy.profiles[0].revision;
        a.signed_policy = signed(&p, 1);
        let bytes = envelope(&p, &a);
        assert!(verify(&bytes).is_ok());
        assert!(s.update(&old, &bytes).is_err());
    }
    let (mut p, mut a) = documents();
    p.policy.revision += 1;
    a.revision += 1;
    a.policy_revision += 1;
    p.policy.profiles.remove(0);
    a.mappings.remove(0);
    a.signed_policy = signed(&p, 1);
    let next = s.update(&old, &envelope(&p, &a)).unwrap();
    drop(s);
    let mut s = f.open();
    let (mut p, mut a) = documents();
    p.policy.revision += 2;
    a.revision += 2;
    a.policy_revision += 2;
    p.policy.profiles[0].revision -= 1;
    a.mappings[0].profile_revision -= 1;
    a.signed_policy = signed(&p, 1);
    assert!(s.update(&next, &envelope(&p, &a)).is_err());
}

#[test]
fn time_is_rechecked_after_restart_and_during_recovery() {
    for prepared in [false, true] {
        let f = Fixture::new();
        if prepared {
            let trace = update_trace();
            cut_update(
                &f,
                trace
                    .iter()
                    .position(|s| s == "after rename head.tmp to head")
                    .unwrap(),
            );
        }
        let head = fs::read(f.head.join("head")).unwrap();
        for now in [0, 99, 190, 201] {
            let mut s = Store::open(&f.head, &f.snapshot, verifier(), now).unwrap();
            assert!(s.inspect().is_err());
            assert_eq!(fs::read(f.head.join("head")).unwrap(), head);
        }
    }
}

#[test]
fn generation_overflow_cannot_wrap() {
    let f = Fixture::new();
    let mut j = parse_journal(&fs::read(f.head.join("head")).unwrap()).unwrap();
    j.current.token.generation = u64::MAX;
    fs::write(f.head.join("head"), journal_bytes(&j).unwrap()).unwrap();
    let mut s = f.open();
    let token = s.inspect().unwrap().0;
    assert!(s.update(&token, &f.new).is_err());
    assert_eq!(s.inspect().unwrap().0, token);
}

#[test]
fn concurrent_writer_loses_lock_then_loses_cas_after_restart() {
    let f = Fixture::new();
    let mut s = f.open();
    let old = s.inspect().unwrap().0;
    std::thread::scope(|scope| {
        let head = &f.head;
        let snapshot = &f.snapshot;
        scope
            .spawn(move || assert!(Store::open(head, snapshot, verifier(), 150).is_err()))
            .join()
            .unwrap();
    });
    let next = s.update(&old, &f.new).unwrap();
    drop(s);
    let mut loser = f.open();
    assert!(loser.update(&old, &f.new).is_err());
    assert_eq!(loser.inspect().unwrap().0, next);
}

#[test]
fn symlink_ancestors_and_staging_targets_and_special_files_deny() {
    for name in ["candidate", "head.tmp", "snapshot", "head"] {
        let f = Fixture::new();
        let dir = if name.starts_with("head") {
            &f.head
        } else {
            &f.snapshot
        };
        let target = f._temp.path().join("sentinel");
        fs::write(&target, b"do not touch").unwrap();
        let p = dir.join(name);
        if p.exists() {
            fs::remove_file(&p).unwrap();
        }
        symlink(&target, &p).unwrap();
        assert!(f.open().inspect().is_err());
        assert_eq!(fs::read(&target).unwrap(), b"do not touch");
    }
    let f = Fixture::new();
    let alias = f.head.with_file_name("parent-alias");
    symlink(f._temp.path().canonicalize().unwrap(), &alias).unwrap();
    assert!(Store::open(&alias.join("service-owned"), &f.snapshot, verifier(), 150).is_err());
    fs::remove_file(f.head.join("head")).unwrap();
    rustix::fs::mknodat(
        directory(&f.head).unwrap(),
        "head",
        rustix::fs::FileType::Fifo,
        Mode::RUSR | Mode::WUSR,
        0,
    )
    .unwrap();
    assert!(f.open().inspect().is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn linux_distinct_filesystems_all_update_cuts_fail_closed() {
    // /dev/shm tmpfs versus Docker build's ordinary /tmp overlay. Fail, don't
    // silently skip, when the claimed two-filesystem setup cannot be exercised.
    let trace = update_trace();
    for cut in 0..trace.len() {
        let mut f = Fixture::new();
        let shm = tempfile::tempdir_in("/dev/shm").unwrap();
        fs::set_permissions(shm.path(), fs::Permissions::from_mode(0o700)).unwrap();
        fs::copy(f.snapshot.join("snapshot"), shm.path().join("snapshot")).unwrap();
        f.snapshot = shm.path().to_owned();
        assert_ne!(
            f.head.metadata().unwrap().dev(),
            f.snapshot.metadata().unwrap().dev()
        );
        cut_update(&f, cut);
        let j = parse_journal(&fs::read(f.head.join("head")).unwrap()).unwrap();
        if let Ok((token, value)) = f.open().inspect() {
            if j.pending.is_some() || j.current.token.generation == 2 {
                assert_eq!(token.generation, 2);
                assert_eq!(value.exact_envelope_bytes(), f.new);
            } else {
                assert_eq!(token.generation, 1);
                assert_eq!(value.exact_envelope_bytes(), f.old);
            }
            assert!(!value.access_granted());
        }
    }
}

#[test]
fn restoring_both_roots_is_out_of_model_and_is_not_detected() {
    let f = Fixture::new();
    let old_head = fs::read(f.head.join("head")).unwrap();
    let mut s = f.open();
    let old = s.inspect().unwrap().0;
    s.update(&old, &f.new).unwrap();
    drop(s);
    // A privileged whole-host rollback can undo the independent root too.
    fs::write(f.head.join("head"), old_head).unwrap();
    fs::write(f.snapshot.join("snapshot"), &f.old).unwrap();
    let (token, value) = f.open().inspect().unwrap();
    assert_eq!(token, old);
    assert!(!value.access_granted());
}

#[test]
fn modeled_cross_filesystem_disk_states_have_only_four_success_cases() {
    let mut successes = 0;
    for head_state in 0..3 {
        for snapshot_state in 0..4 {
            for candidate_state in 0..4 {
                let f = Fixture::new();
                let mut j = parse_journal(&fs::read(f.head.join("head")).unwrap()).unwrap();
                let next =
                    Anchor::for_value(&verify(&f.new).unwrap(), 2, Some(&j.current)).unwrap();
                if head_state == 1 {
                    j.pending = Some(next);
                } else if head_state == 2 {
                    j.current = next;
                }
                fs::write(f.head.join("head"), journal_bytes(&j).unwrap()).unwrap();
                for (name, state) in [("snapshot", snapshot_state), ("candidate", candidate_state)]
                {
                    let path = f.snapshot.join(name);
                    if path.exists() {
                        fs::remove_file(&path).unwrap();
                    }
                    if state != 0 {
                        fs::write(
                            &path,
                            match state {
                                1 => f.old.as_slice(),
                                2 => f.new.as_slice(),
                                _ => b"torn",
                            },
                        )
                        .unwrap();
                        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
                    }
                }
                let expected = matches!(
                    (head_state, snapshot_state, candidate_state),
                    (0, 1, 0) | (1, 1, 2) | (1, 2, 0) | (2, 2, 0)
                );
                let before = fs::read(f.head.join("head")).unwrap();
                let result = f.open().inspect();
                assert_eq!(
                    result.is_ok(),
                    expected,
                    "head {head_state}, snapshot {snapshot_state}, candidate {candidate_state}"
                );
                if let Ok((token, value)) = result {
                    successes += 1;
                    assert_eq!(token.generation, if head_state == 0 { 1 } else { 2 });
                    assert!(!value.access_granted());
                } else {
                    assert_eq!(fs::read(f.head.join("head")).unwrap(), before);
                }
            }
        }
    }
    assert_eq!(successes, 4);
}
