use super::*;
use std::io::{Read, Seek, SeekFrom};

fn fixture() -> (tempfile::TempDir, Journal, World) {
    let temp = tempfile::tempdir().unwrap();
    let journal = Journal::create(&temp).unwrap();
    (temp, journal, World::fictional())
}
fn setup(journal: &mut Journal, world: &mut World) {
    for _ in RESOURCES {
        journal.step(world, Command::Setup, Cut::None).unwrap();
    }
}
fn cleanup(journal: &mut Journal, world: &mut World) {
    for _ in 0..=RESOURCES.len() {
        journal.step(world, Command::Cleanup, Cut::None).unwrap();
    }
    assert!(journal.state.complete);
    assert!(world.slots.iter().all(Option::is_none));
}
#[test]
fn fixed_two_account_inventory_and_restart_cleanup_preserve_unrelated_data() {
    assert_eq!(
        crate::contract::NAMES,
        ["omanest-probe-fiction-a", "omanest-probe-fiction-b"]
    );
    assert_eq!(
        RESOURCES
            .iter()
            .filter(|r| matches!(r, Resource::AccountA | Resource::AccountB))
            .count(),
        2
    );
    let (temp, mut journal, mut world) = fixture();
    let unrelated = world.unrelated.clone();
    setup(&mut journal, &mut world);
    assert_eq!(journal.state.owned.len(), 9);
    drop(journal);
    let mut journal = Journal::open(&temp).unwrap();
    cleanup(&mut journal, &mut world);
    assert_eq!(world.unrelated, unrelated);
    assert_eq!(
        journal.step(&mut world, Command::Setup, Cut::None),
        Err(Stop::Denied)
    );
    drop(journal);
    assert!(Journal::open(&temp).unwrap().state.complete);
}
#[test]
fn every_create_and_remove_fault_cut_preserves_unknown_resources() {
    for command in [Command::Setup, Command::Cleanup] {
        for index in 0..RESOURCES.len() {
            for cut in [
                Cut::BeforeIntent,
                Cut::TornIntent,
                Cut::SyncIntent,
                Cut::AfterIntent,
                Cut::ConcurrentMutation,
                Cut::AfterMutation,
                Cut::TornReceipt,
                Cut::SyncReceipt,
                Cut::AfterReceipt,
            ] {
                let (temp, mut journal, mut world) = fixture();
                if command == Command::Cleanup {
                    setup(&mut journal, &mut world);
                }
                for _ in 0..index {
                    journal.step(&mut world, command, Cut::None).unwrap();
                }
                let before = world.clone();
                assert!(
                    journal.step(&mut world, command, cut).is_err(),
                    "{command:?} {index} {cut:?}"
                );
                assert_eq!(world.unrelated, before.unrelated);
                if matches!(
                    cut,
                    Cut::BeforeIntent
                        | Cut::TornIntent
                        | Cut::SyncIntent
                        | Cut::AfterIntent
                        | Cut::ConcurrentMutation
                ) {
                    assert_eq!(world.slots, before.slots);
                }
                drop(journal);
                let after_cut = world.clone();
                match cut {
                    Cut::TornIntent | Cut::TornReceipt => assert!(Journal::open(&temp).is_err()),
                    Cut::SyncIntent
                    | Cut::AfterIntent
                    | Cut::ConcurrentMutation
                    | Cut::AfterMutation => {
                        let mut recovered = Journal::open(&temp).unwrap();
                        assert_eq!(
                            recovered.step(&mut world, Command::Cleanup, Cut::None),
                            Err(Stop::Ambiguous)
                        );
                        assert_eq!(world, after_cut);
                    }
                    _ => {
                        // Complete records that survived can be recovered; never adopt an intent.
                        let mut recovered = Journal::open(&temp).unwrap();
                        cleanup(&mut recovered, &mut world);
                        assert_eq!(world.unrelated, before.unrelated);
                    }
                }
            }
        }
    }
}
#[test]
fn incomplete_systemd_vacancy_fence_sessions_and_unexpected_files_deny() {
    for command in [Command::Setup, Command::Cleanup] {
        for fault in 0..8 {
            let (_temp, mut journal, mut world) = fixture();
            if command == Command::Cleanup {
                setup(&mut journal, &mut world);
            }
            match fault {
                0 => world.vacancy = Vacancy::TargetedSystemdNotFound,
                1 => world.vacancy = Vacancy::Unknown,
                2 => world.vacancy = Vacancy::Conflict,
                3 => world.fenced = false,
                4 => world.epoch += 1,
                5 => world.sessions[0] = true,
                6 => world.sessions[1] = true,
                _ => world.unexpected = true,
            }
            let before = world.clone();
            assert_eq!(
                journal.step(&mut world, command, Cut::None),
                Err(Stop::Denied)
            );
            assert_eq!(world, before);
        }
    }
}
#[test]
fn preexisting_replaced_missing_or_nonempty_resources_are_never_deleted() {
    for index in 0..RESOURCES.len() {
        for fault in 0..4 {
            let (_temp, mut journal, mut world) = fixture();
            let command = if fault == 0 {
                Command::Setup
            } else {
                setup(&mut journal, &mut world);
                Command::Cleanup
            };
            match fault {
                0 | 1 => {
                    world.slots[index] = Some(Object {
                        incarnation: 999,
                        empty: true,
                    })
                }
                2 => world.slots[index] = None,
                _ => world.slots[index].as_mut().unwrap().empty = false,
            }
            let before = world.clone();
            assert_eq!(
                journal.step(&mut world, command, Cut::None),
                Err(Stop::Denied)
            );
            assert_eq!(world, before);
        }
    }
}
#[test]
fn journal_excludes_a_second_writer_and_refuses_reset() {
    let (temp, journal, _) = fixture();
    assert!(Journal::create(&temp).is_err());
    assert!(Journal::open(&temp).is_err());
    drop(journal);
    assert!(Journal::open(&temp).is_ok());
}
#[test]
fn journal_truncation_at_every_byte_cannot_authorize_unknown_mutations() {
    let (temp, mut journal, mut world) = fixture();
    setup(&mut journal, &mut world);
    journal.file.seek(SeekFrom::Start(0)).unwrap();
    let mut full = Vec::new();
    journal.file.read_to_end(&mut full).unwrap();
    drop(journal);
    for end in 0..full.len() {
        std::fs::write(temp.path().join("journal"), &full[..end]).unwrap();
        if let Ok(mut recovered) = Journal::open(&temp) {
            let before = world.clone();
            assert!(
                recovered
                    .step(&mut world, Command::Cleanup, Cut::None)
                    .is_err()
            );
            assert_eq!(world, before);
        }
    }
}
#[test]
fn malformed_oversize_duplicate_reordered_and_unknown_journal_records_deny() {
    let (temp, mut journal, mut world) = fixture();
    setup(&mut journal, &mut world);
    drop(journal);
    let original = std::fs::read(temp.path().join("journal")).unwrap();
    let lines: Vec<_> = original.split_inclusive(|b| *b == b'\n').collect();
    let mut duplicate = original.clone();
    duplicate.extend_from_slice(lines[1]);
    let mut reordered = lines.clone();
    reordered.swap(1, 2);
    for bytes in [
        b"{}\n".to_vec(),
        vec![b'x'; 65537],
        duplicate,
        reordered.concat(),
        String::from_utf8(original.clone())
            .unwrap()
            .replace("\"version\":1", "\"version\":2")
            .into_bytes(),
        String::from_utf8(original.clone())
            .unwrap()
            .replace("\"version\":1", "\"version\":1,\"extra\":0")
            .into_bytes(),
        String::from_utf8(original)
            .unwrap()
            .replace("\"version\":1", "\"version\":1,\"version\":1")
            .into_bytes(),
    ] {
        std::fs::write(temp.path().join("journal"), bytes).unwrap();
        assert!(Journal::open(&temp).is_err());
    }
}
#[test]
fn failed_journal_write_poison_prevents_further_in_process_mutation() {
    for cut in [
        Cut::TornIntent,
        Cut::SyncIntent,
        Cut::TornReceipt,
        Cut::SyncReceipt,
    ] {
        let (_temp, mut journal, mut world) = fixture();
        assert!(journal.step(&mut world, Command::Setup, cut).is_err());
        let before = world.clone();
        assert!(journal.step(&mut world, Command::Setup, Cut::None).is_err());
        assert_eq!(world, before);
    }
}

#[test]
fn cleanup_torn_at_every_byte_preserves_the_world_including_personal_sentinels() {
    let (temp, mut journal, mut world) = fixture();
    setup(&mut journal, &mut world);
    cleanup(&mut journal, &mut world);
    drop(journal);
    let full = std::fs::read(temp.path().join("journal")).unwrap();
    for end in 0..full.len() {
        std::fs::write(temp.path().join("journal"), &full[..end]).unwrap();
        if let Ok(mut recovered) = Journal::open(&temp) {
            let before = world.clone();
            // The one valid suffix loss is Complete after the last durable
            // removal receipt. It may finalize the tombstone without mutation.
            let result = recovered.step(&mut world, Command::Cleanup, Cut::None);
            assert_eq!(world, before);
            if result.is_ok() {
                assert!(recovered.state.complete);
            }
        }
    }
}

#[test]
fn lifecycle_control_records_also_fail_closed_at_write_and_sync_cuts() {
    for phase in 0..3 {
        for cut in [Cut::TornIntent, Cut::SyncIntent] {
            let (temp, mut journal, mut world) = fixture();
            let event = match phase {
                0 => {
                    // Exercise interrupted initial Begin, before any resources.
                    journal.file.set_len(0).unwrap();
                    journal.state = State::default();
                    Event::Begin
                }
                1 => {
                    setup(&mut journal, &mut world);
                    Event::Cleaning
                }
                _ => {
                    setup(&mut journal, &mut world);
                    for _ in RESOURCES {
                        journal
                            .step(&mut world, Command::Cleanup, Cut::None)
                            .unwrap();
                    }
                    Event::Complete
                }
            };
            let before = world.clone();
            assert!(journal.append(event, cut).is_err());
            assert!(journal.step(&mut world, Command::Setup, Cut::None).is_err());
            assert_eq!(world, before);
            drop(journal);
            if cut == Cut::TornIntent {
                assert!(Journal::open(&temp).is_err());
            } else {
                let mut recovered = Journal::open(&temp).unwrap();
                cleanup(&mut recovered, &mut world);
                assert_eq!(world.unrelated, before.unrelated);
            }
        }
    }
}

#[test]
fn forged_receipts_and_illegal_phase_transitions_are_rejected() {
    let (_temp, mut journal, mut world) = fixture();
    for event in [
        Event::Begin,
        Event::Complete,
        Event::Created {
            resource: Resource::Project,
            incarnation: 2,
        },
        Event::CreateIntent {
            resource: Resource::AccountB,
        },
        Event::RemoveIntent {
            resource: Resource::Project,
        },
    ] {
        let state = journal.state.clone();
        assert_eq!(journal.append(event, Cut::None), Err(Stop::InvalidJournal));
        assert_eq!(journal.state, state);
    }
    journal
        .append(
            Event::CreateIntent {
                resource: Resource::Project,
            },
            Cut::None,
        )
        .unwrap();
    for event in [
        Event::Created {
            resource: Resource::Project,
            incarnation: 0,
        },
        Event::Created {
            resource: Resource::State,
            incarnation: 2,
        },
        Event::Cleaning,
        Event::Complete,
    ] {
        assert_eq!(journal.append(event, Cut::None), Err(Stop::InvalidJournal));
    }
    let before = world.clone();
    assert_eq!(
        journal.step(&mut world, Command::Cleanup, Cut::None),
        Err(Stop::Ambiguous)
    );
    assert_eq!(world, before);
}

#[test]
fn missing_symlink_and_hardlinked_journals_do_not_bootstrap_or_recover() {
    let (temp, journal, _world) = fixture();
    drop(journal);
    std::fs::rename(temp.path().join("journal"), temp.path().join("saved")).unwrap();
    assert!(Journal::open(&temp).is_err());
    std::os::unix::fs::symlink("saved", temp.path().join("journal")).unwrap();
    assert!(Journal::open(&temp).is_err());
    std::fs::remove_file(temp.path().join("journal")).unwrap();
    std::fs::hard_link(temp.path().join("saved"), temp.path().join("journal")).unwrap();
    assert!(Journal::open(&temp).is_err());
}

#[test]
fn nested_unknown_duplicate_and_noncanonical_records_are_not_silently_normalized() {
    let (temp, journal, _world) = fixture();
    drop(journal);
    let original = std::fs::read_to_string(temp.path().join("journal")).unwrap();
    for replacement in [
        "\"kind\":\"Begin\",\"extra\":true",
        "\"kind\":\"Begin\",\"kind\":\"Begin\"",
        "\"kind\" : \"Begin\"",
        "\"kind\":\"Unknown\"",
    ] {
        std::fs::write(
            temp.path().join("journal"),
            original.replace("\"kind\":\"Begin\"", replacement),
        )
        .unwrap();
        assert!(Journal::open(&temp).is_err(), "{replacement}");
    }
}
