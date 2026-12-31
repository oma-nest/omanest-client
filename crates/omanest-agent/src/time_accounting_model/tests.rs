use super::*;

// UTC bounds of local midnights, independently checked with Python zoneinfo.
// A finite fixture, not a timezone resolver or authenticated calendar source.
fn config(device: &str, fall: bool) -> Config {
    let (names, bounds) = if fall {
        (
            ["2026-10-31", "2026-11-01", "2026-11-02"],
            [1793419200, 1793505600, 1793595600, 1793682000],
        )
    } else {
        (
            ["2026-03-07", "2026-03-08", "2026-03-09"],
            [1772859600, 1772946000, 1773028800, 1773115200],
        )
    };
    Config {
        device: device.into(),
        timezone: "America/New_York".into(),
        days: names
            .into_iter()
            .enumerate()
            .map(|(i, name)| Day {
                name: name.into(),
                start: bounds[i],
                end: bounds[i + 1],
            })
            .collect(),
        profiles: vec![
            Budget {
                profile: "fiction-a".into(),
                seconds: 3600,
            },
            Budget {
                profile: "fiction-b".into(),
                seconds: 5400,
            },
        ],
    }
}

struct Fixture {
    dir: tempfile::TempDir,
    config: Config,
    bootstrap: SyntheticBootstrapDecision,
    journal: Journal,
}
impl Fixture {
    fn new(fall: bool) -> Self {
        Self::device("fiction-desktop", fall)
    }
    fn device(device: &str, fall: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let config = config(device, fall);
        let mut bootstrap = SyntheticBootstrapDecision::Fresh;
        let journal = Journal::create(&dir, config.clone(), Some(&mut bootstrap)).unwrap();
        assert_eq!(bootstrap, SyntheticBootstrapDecision::Consumed);
        Self {
            dir,
            config,
            bootstrap,
            journal,
        }
    }
    fn start(&mut self, epoch: u64, wall: i64, recovery: Option<SyntheticRecovery>) {
        let record = self.record(Event::Start {
            epoch,
            at: Stamp { mono: 0, wall },
            recovery,
        });
        assert_eq!(
            self.journal.submit(record, Cut::None),
            Ok(Outcome::Recorded)
        );
    }
    fn record(&self, event: Event) -> Record {
        Record {
            sequence: self.journal.state.sequence + 1,
            event,
        }
    }
    fn tick(&mut self, mono: u64, wall: i64, mode: Mode) -> Outcome {
        let record = self.record(Event::Sample {
            epoch: self.journal.state.epoch,
            at: Stamp { mono, wall },
            mode,
        });
        self.journal.submit(record, Cut::None).unwrap()
    }
    fn reopen(self) -> Self {
        let witness = self.journal.witness();
        drop(self.journal);
        let journal = Journal::open(&self.dir, self.config.clone(), &witness).unwrap();
        Self { journal, ..self }
    }
    fn used(&self, profile: usize, day: usize) -> u64 {
        self.journal.state.used[profile][day]
    }
}

#[test]
fn active_unlocked_charges_monotonic_seconds_and_every_inactive_state_excludes() {
    for inactive in [
        Mode::Idle(0),
        Mode::Locked(0),
        Mode::Sleeping(0),
        Mode::SignedOut,
    ] {
        let mut f = Fixture::new(false);
        let t = f.config.days[0].start;
        f.start(1, t, None);
        f.tick(0, t, Mode::Active(0));
        f.tick(17, t + 17, inactive);
        assert_eq!(f.used(0, 0), 17);
        f.tick(1017, t + 1017, Mode::Active(0));
        assert_eq!(f.used(0, 0), 17);
        f.tick(1040, t + 1040, Mode::SignedOut);
        assert_eq!(f.used(0, 0), 40);
        assert_eq!(f.journal.remaining(0), Some(3560));
    }
}

#[test]
fn duplicate_stale_conflicting_and_gapped_events_cannot_double_charge() {
    let mut f = Fixture::new(false);
    let t = f.config.days[0].start;
    f.start(1, t, None);
    f.tick(0, t, Mode::Active(0));
    let old = f.journal.state.last.clone().unwrap();
    f.tick(60, t + 60, Mode::SignedOut);
    let last = f.journal.state.last.clone().unwrap();
    let before = f.journal.witness();
    assert_eq!(
        f.journal.submit(last.clone(), Cut::None),
        Ok(Outcome::Duplicate)
    );
    assert_eq!(f.journal.submit(old, Cut::None), Err(Stop::Sequence));
    let mut conflict = last.clone();
    conflict.event = Event::Sample {
        epoch: 1,
        at: Stamp {
            mono: 60,
            wall: t + 60,
        },
        mode: Mode::Active(0),
    };
    assert_eq!(f.journal.submit(conflict, Cut::None), Err(Stop::Sequence));
    let mut gap = last;
    gap.sequence += 2;
    assert_eq!(f.journal.submit(gap, Cut::None), Err(Stop::Sequence));
    assert_eq!(f.journal.witness(), before);
    assert_eq!(f.used(0, 0), 60);
    let mut f = f.reopen();
    assert_eq!(f.journal.remaining(0), None);
    let duplicate = f.journal.state.last.clone().unwrap();
    assert_eq!(
        f.journal.submit(duplicate, Cut::None),
        Ok(Outcome::Duplicate)
    );
    assert_eq!(f.journal.remaining(0), None);
    f.start(2, t + 120, None);
    f.tick(0, t + 120, Mode::Active(0));
    f.tick(40, t + 160, Mode::SignedOut);
    assert_eq!(f.used(0, 0), 100);
}

#[test]
fn sibling_switch_requires_signout_and_each_device_has_its_own_budget() {
    let mut f = Fixture::new(false);
    let mut laptop = Fixture::device("fiction-laptop", false);
    let t = f.config.days[0].start;
    f.start(1, t, None);
    laptop.start(1, t, None);
    f.tick(0, t, Mode::Active(0));
    let wrong = f.record(Event::Sample {
        epoch: 1,
        at: Stamp {
            mono: 60,
            wall: t + 60,
        },
        mode: Mode::Active(1),
    });
    assert_eq!(f.journal.submit(wrong, Cut::None), Err(Stop::Session));
    f.tick(2400, t + 2400, Mode::SignedOut);
    f.tick(2400, t + 2400, Mode::Active(1));
    f.tick(2500, t + 2500, Mode::SignedOut);
    f.tick(2500, t + 2500, Mode::Active(0));
    assert_eq!(f.journal.remaining(0), Some(1200));
    assert_eq!(f.journal.remaining(1), Some(5300));
    assert_eq!(laptop.journal.remaining(0), Some(3600));
    assert_eq!(laptop.used(0, 0), 0);
    f.tick(5000, t + 5000, Mode::SignedOut);
    assert_eq!(f.used(0, 0), 4900); // Usage is measured even beyond a requested budget.
    assert_eq!(f.journal.remaining(0), Some(0));
    assert_eq!(f.journal.remaining(1), Some(5300));
}

#[test]
fn household_midnight_splits_intervals_on_both_dst_day_lengths() {
    for fall in [false, true] {
        let mut f = Fixture::new(fall);
        let boundary = f.config.days[1].start;
        let length = f.config.days[1].end - boundary;
        assert_eq!(length, if fall { 90000 } else { 82800 });
        f.start(1, boundary - 20, None);
        f.tick(0, boundary - 20, Mode::Active(0));
        f.tick(50, boundary + 30, Mode::Active(0));
        assert_eq!((f.used(0, 0), f.used(0, 1)), (20, 30));
        // Cross the skipped/repeated local hour and the NEXT local midnight.
        f.tick(
            (length + 60) as u64,
            boundary + length + 40,
            Mode::SignedOut,
        );
        assert_eq!(
            (f.used(0, 0), f.used(0, 1), f.used(0, 2)),
            (20, length as u64, 40)
        );
        assert_eq!(f.journal.remaining(0), Some(3560));
        assert_eq!(f.journal.remaining(1), Some(5400));
    }
}

#[test]
fn inactive_cross_day_sleep_and_offline_reboot_do_not_charge_or_pool_days() {
    let mut f = Fixture::new(false);
    let t = f.config.days[0].end - 60;
    f.start(1, t, None);
    f.tick(0, t, Mode::Active(0));
    f.tick(30, t + 30, Mode::Sleeping(0));
    f.tick(3600, t + 3600, Mode::SignedOut);
    assert_eq!((f.used(0, 0), f.used(0, 1)), (30, 0));
    let mut f = f.reopen();
    f.start(2, t + 4000, None);
    assert_eq!(f.journal.remaining(0), Some(3600));
    f.tick(0, t + 4000, Mode::Active(0));
    f.tick(10, t + 4010, Mode::SignedOut);
    assert_eq!((f.used(0, 0), f.used(0, 1)), (30, 10));
}

#[test]
fn active_crash_tail_is_not_invented_or_forgiven_by_reboot_or_recovery() {
    let mut f = Fixture::new(false);
    let t = f.config.days[0].start;
    f.start(1, t, None);
    f.tick(0, t, Mode::Active(0));
    f.tick(100, t + 100, Mode::Active(0));
    let mut f = f.reopen();
    f.start(2, t + 300, None);
    assert_eq!(f.used(0, 0), 100);
    assert_eq!(f.journal.remaining(0), None);
    let mut f = f.reopen();
    f.start(3, t + 400, Some(SyntheticRecovery::Parent));
    assert_eq!(f.journal.remaining(0), Some(0));
    assert_eq!(f.journal.remaining(1), Some(5400));
    let next = f.config.days[1].start;
    f.tick((next - t - 400) as u64, next, Mode::SignedOut);
    assert_eq!(f.journal.remaining(0), Some(3600));
    assert_eq!(f.used(0, 0), 100);
}

#[test]
fn rollback_is_sticky_across_restart_and_catchup_until_explicit_recovery() {
    for recovery in [SyntheticRecovery::TrustedTime, SyntheticRecovery::Parent] {
        let mut f = Fixture::new(false);
        let t = f.config.days[0].end - 100;
        f.start(1, t, None);
        f.tick(0, t, Mode::Active(0));
        f.tick(20, t + 20, Mode::Active(0));
        assert_eq!(f.tick(30, t - 1, Mode::SignedOut), Outcome::ClockBlocked);
        assert_eq!(f.journal.remaining(0), None);
        let mut f = f.reopen();
        f.start(2, t + 200, None); // A later day does NOT clear suspicion.
        assert_eq!(f.journal.remaining(0), None);
        assert_eq!(f.tick(100, t + 300, Mode::SignedOut), Outcome::ClockBlocked);
        f.start(3, t + 400, Some(recovery));
        assert_eq!(f.journal.remaining(0), Some(3600));
        assert_eq!(f.used(0, 0), 20);
        let replay = f.record(Event::Start {
            epoch: 3,
            at: Stamp {
                mono: 0,
                wall: t + 400,
            },
            recovery: Some(recovery),
        });
        assert_eq!(f.journal.submit(replay, Cut::None), Err(Stop::Epoch));
    }
}

#[test]
fn monotonic_reset_forward_wall_jump_and_out_of_calendar_time_fail_closed() {
    for (mono, delta) in [(9, 11), (11, 9), (11, 100000), (u64::MAX, i64::MAX)] {
        let mut f = Fixture::new(false);
        let t = f.config.days[0].start;
        f.start(1, t, None);
        f.tick(0, t, Mode::Active(0));
        f.tick(10, t + 10, Mode::Active(0));
        let wall = t.checked_add(delta).unwrap_or(i64::MAX);
        assert_eq!(f.tick(mono, wall, Mode::SignedOut), Outcome::ClockBlocked);
        assert_eq!(f.journal.remaining(0), None);
        let mut f = f.reopen();
        f.start(2, t + 20, Some(SyntheticRecovery::TrustedTime));
        // A recovery earlier than the persistent high-water mark cannot clear it.
        assert_eq!(f.journal.remaining(0).is_none(), wall > t + 20);
    }
}

#[test]
fn reboots_cannot_reuse_epoch_or_sample_before_a_new_anchor() {
    let mut f = Fixture::new(false);
    let t = f.config.days[0].start;
    f.start(9, t, None);
    f.tick(0, t, Mode::SignedOut);
    let mut f = f.reopen();
    let sample = f.record(Event::Sample {
        epoch: 9,
        at: Stamp {
            mono: 10,
            wall: t + 10,
        },
        mode: Mode::Active(0),
    });
    assert_eq!(
        f.journal.submit(sample, Cut::None),
        Err(Stop::RestartRequired)
    );
    for epoch in [0, 8, 9] {
        let r = f.record(Event::Start {
            epoch,
            at: Stamp {
                mono: 0,
                wall: t + 10,
            },
            recovery: None,
        });
        assert_eq!(f.journal.submit(r, Cut::None), Err(Stop::Epoch));
    }
    f.start(10, t + 10, None);
    assert_eq!(f.journal.remaining(0), Some(3600));
}

#[test]
fn config_pinning_wrong_device_unknown_profiles_and_single_writer_deny() {
    let mut f = Fixture::new(false);
    assert!(Journal::open(&f.dir, f.config.clone(), &f.journal.witness()).is_err());
    let t = f.config.days[0].start;
    f.start(1, t, None);
    let wrong = f.record(Event::Sample {
        epoch: 1,
        at: Stamp { mono: 0, wall: t },
        mode: Mode::Active(2),
    });
    assert_eq!(f.journal.submit(wrong, Cut::None), Err(Stop::Session));
    assert_eq!(f.journal.remaining(2), None);
    let witness = f.journal.witness();
    drop(f.journal);
    for change in 0..4 {
        let mut bad = f.config.clone();
        match change {
            0 => bad.device = "fiction-laptop".into(),
            1 => bad.timezone = "UTC".into(),
            2 => bad.profiles[0].seconds += 1,
            _ => bad.days[1].start += 1,
        }
        assert!(Journal::open(&f.dir, bad, &witness).is_err());
    }
}

#[test]
fn journal_faults_never_publish_uncommitted_counters_and_retries_deduplicate() {
    for cut in [
        Cut::BeforeWrite,
        Cut::TornWrite,
        Cut::BeforeSync,
        Cut::AfterSync,
    ] {
        let mut f = Fixture::new(false);
        let t = f.config.days[0].start;
        f.start(1, t, None);
        f.tick(0, t, Mode::Active(0));
        let witness = f.journal.witness();
        let record = f.record(Event::Sample {
            epoch: 1,
            at: Stamp {
                mono: 60,
                wall: t + 60,
            },
            mode: Mode::SignedOut,
        });
        assert_eq!(f.journal.submit(record.clone(), cut), Err(Stop::Io));
        assert_eq!(f.used(0, 0), 0);
        assert_eq!(f.journal.remaining(0), None);
        assert!(f.journal.submit(record.clone(), Cut::None).is_err());
        drop(f.journal);
        let reopened = Journal::open(&f.dir, f.config.clone(), &witness);
        if cut == Cut::BeforeWrite {
            let mut journal = reopened.unwrap();
            let r = Record {
                sequence: journal.state.sequence + 1,
                event: Event::Start {
                    epoch: 2,
                    at: Stamp {
                        mono: 0,
                        wall: t + 100,
                    },
                    recovery: None,
                },
            };
            journal.submit(r, Cut::None).unwrap();
            assert_eq!(journal.remaining(0), None);
        } else {
            // A new file with an old external witness is ambiguous, even if complete.
            assert!(reopened.is_err());
        }
    }
}

#[test]
fn missing_truncated_corrupt_or_restored_journal_never_reinitializes() {
    for case in 0..5 {
        let mut f = Fixture::new(false);
        let old = f.journal.witness();
        let t = f.config.days[0].start;
        f.start(1, t, None);
        f.tick(0, t, Mode::Active(0));
        f.tick(60, t + 60, Mode::SignedOut);
        let witness = f.journal.witness();
        drop(f.journal);
        let path = f.dir.path().join("accounting.journal");
        match case {
            0 => std::fs::remove_file(&path).unwrap(),
            1 => std::fs::write(&path, &witness.0[..witness.0.len() - 1]).unwrap(),
            2 => std::fs::write(&path, b"invalid\n").unwrap(),
            3 => std::fs::write(&path, &old.0).unwrap(),
            _ => std::fs::write(&path, vec![0; MAX_BYTES + 1]).unwrap(),
        }
        assert!(Journal::open(&f.dir, f.config, &witness).is_err());
    }
}

#[test]
fn review_co_restored_witness_can_expose_old_allowance_after_new_epoch() {
    let mut f = Fixture::new(false);
    let old = f.journal.witness();
    let t = f.config.days[0].start;
    f.start(1, t, None);
    f.tick(0, t, Mode::Active(0));
    f.tick(60, t + 60, Mode::SignedOut);
    assert_eq!(f.journal.remaining(0), Some(3540));
    let current = f.journal.witness();
    drop(f.journal);
    std::fs::write(f.dir.path().join("accounting.journal"), &old.0).unwrap();
    assert!(Journal::open(&f.dir, f.config.clone(), &current).is_err());
    let mut restored = Journal::open(&f.dir, f.config, &old).unwrap();
    assert_eq!(restored.state.used[0][0], 0);
    assert_eq!(restored.remaining(0), None); // Reopen is never a session grant.
    restored
        .submit(
            Record {
                sequence: 1,
                event: Event::Start {
                    epoch: 2,
                    at: Stamp {
                        mono: 0,
                        wall: t + 120,
                    },
                    recovery: None,
                },
            },
            Cut::None,
        )
        .unwrap();
    // LIMIT: a co-restored witness accepts the lost counters; a new epoch exposes
    // the old allowance. The retained bootstrap decision cannot detect co-restore.
    assert_eq!(f.bootstrap, SyntheticBootstrapDecision::Consumed);
    assert_eq!(restored.remaining(0), Some(3600));
    assert!(!restored.state.blocked);
}

#[test]
fn review_missing_journal_cannot_be_recreated_after_use() {
    let mut f = Fixture::new(false);
    let t = f.config.days[0].start;
    f.start(1, t, None);
    f.tick(0, t, Mode::Active(0));
    f.tick(3600, t + 3600, Mode::SignedOut);
    assert_eq!(f.journal.remaining(0), Some(0));
    let witness = f.journal.witness();
    drop(f.journal);
    let path = f.dir.path().join("accounting.journal");
    std::fs::remove_file(&path).unwrap();
    assert!(Journal::open(&f.dir, f.config.clone(), &witness).is_err());
    assert!(matches!(
        Journal::create(&f.dir, f.config, Some(&mut f.bootstrap)),
        Err(Stop::Bootstrap)
    ));
    assert!(!path.exists());
}

#[test]
fn review_equal_delta_forgery_can_select_an_unspent_day() {
    let mut f = Fixture::new(false);
    let t = f.config.days[0].start;
    f.start(1, t, None);
    f.tick(0, t, Mode::Active(0));
    f.tick(3600, t + 3600, Mode::SignedOut);
    assert_eq!(f.journal.remaining(0), Some(0));
    // No actual day elapsed: the caller advances both asserted clocks equally.
    let tomorrow = f.config.days[1].start;
    assert_eq!(
        f.tick((tomorrow - t) as u64, tomorrow, Mode::Active(0)),
        Outcome::Recorded
    );
    // LIMIT: equal deltas evade mismatch detection and expose an unspent day.
    assert_eq!(f.journal.remaining(0), Some(3600));
    assert!(!f.journal.state.blocked);
    assert_eq!((f.used(0, 0), f.used(0, 1)), (3600, 0));
    let mono = (tomorrow - t) as u64;
    assert_eq!(
        f.tick(mono + 1, tomorrow + 2, Mode::SignedOut),
        Outcome::ClockBlocked
    );
    // Equal deltas alone cannot CLEAR an already latched suspicion.
    assert_eq!(
        f.tick(mono + 2, tomorrow + 3, Mode::SignedOut),
        Outcome::ClockBlocked
    );
    assert_eq!(f.journal.remaining(0), None);
}

#[test]
fn review_forged_recovery_enum_can_clear_persisted_suspicion() {
    for recovery in [SyntheticRecovery::TrustedTime, SyntheticRecovery::Parent] {
        let mut f = Fixture::new(false);
        let t = f.config.days[0].start;
        f.start(1, t, None);
        // Inactive mismatch isolates recovery from active-tail forfeiture.
        assert_eq!(f.tick(1, t + 2, Mode::SignedOut), Outcome::ClockBlocked);
        let mut f = f.reopen();
        f.start(2, t + 2, None);
        assert_eq!(f.journal.remaining(0), None);
        // Caller constructs this enum without any independent approval.
        f.start(3, t + 2, Some(recovery));
        // LIMIT: both enum variants clear the latch without authenticating anyone.
        assert_eq!(f.journal.remaining(0), Some(3600));
        assert!(!f.journal.state.blocked);
        let f = f.reopen();
        assert!(!f.journal.state.blocked); // The forged clearance also replays.
        assert_eq!(f.journal.remaining(0), None); // A new epoch is still required.
    }
}

#[test]
fn review_absent_bootstrap_decision_denies_even_when_no_file_exists() {
    let dir = tempfile::tempdir().unwrap();
    let c = config("fiction-desktop", false);
    assert!(matches!(
        Journal::create(&dir, c, None),
        Err(Stop::Bootstrap)
    ));
    assert!(!dir.path().join("accounting.journal").exists());
}

#[test]
fn review_failed_bootstrap_attempt_consumes_decision_without_overwrite_or_retry() {
    let dir = tempfile::tempdir().unwrap();
    let c = config("fiction-desktop", false);
    let path = dir.path().join("accounting.journal");
    std::fs::write(&path, b"existing synthetic evidence\n").unwrap();
    let mut decision = SyntheticBootstrapDecision::Fresh;
    assert!(matches!(
        Journal::create(&dir, c.clone(), Some(&mut decision)),
        Err(Stop::Io)
    ));
    assert_eq!(
        std::fs::read(&path).unwrap(),
        b"existing synthetic evidence\n"
    );
    assert_eq!(decision, SyntheticBootstrapDecision::Consumed);
    std::fs::remove_file(&path).unwrap();
    assert!(matches!(
        Journal::create(&dir, c, Some(&mut decision)),
        Err(Stop::Bootstrap)
    ));
    assert!(!path.exists());
}

#[test]
fn bounded_history_refuses_growth_without_resetting_counters() {
    let mut f = Fixture::new(false);
    let t = f.config.days[0].start;
    f.start(1, t, None);
    f.tick(0, t, Mode::Active(0));
    for n in 1..MAX_RECORDS - 1 {
        f.tick(n as u64, t + n as i64, Mode::Active(0));
    }
    let before = f.journal.witness();
    let r = f.record(Event::Sample {
        epoch: 1,
        at: Stamp {
            mono: MAX_RECORDS as u64,
            wall: t + MAX_RECORDS as i64,
        },
        mode: Mode::SignedOut,
    });
    assert_eq!(f.journal.submit(r, Cut::None), Err(Stop::Capacity));
    assert_eq!(f.journal.remaining(0), None);
    assert_eq!(f.journal.witness(), before);
    assert_eq!(f.used(0, 0), MAX_RECORDS as u64 - 2);
}

#[test]
fn exact_midnight_and_zero_elapsed_events_preserve_persisted_sibling_totals() {
    let mut f = Fixture::new(true);
    let t = f.config.days[1].start - 10;
    f.start(1, t, None);
    f.tick(0, t, Mode::Active(0));
    f.tick(10, t + 10, Mode::SignedOut);
    assert_eq!((f.used(0, 0), f.used(0, 1)), (10, 0));
    f.tick(10, t + 10, Mode::Active(1));
    f.tick(10, t + 10, Mode::Active(1));
    f.tick(70, t + 70, Mode::SignedOut);
    let mut f = f.reopen();
    f.start(2, t + 100, None);
    assert_eq!(f.journal.remaining(0), Some(3600));
    assert_eq!(f.journal.remaining(1), Some(5340));
    assert_eq!((f.used(0, 0), f.used(0, 1), f.used(1, 1)), (10, 0, 60));
}

#[test]
fn repeated_and_skipped_local_hour_are_elapsed_time_not_clock_rollback() {
    for fall in [false, true] {
        let mut f = Fixture::new(fall);
        // Spring: 01:30 EST -> 03:30 EDT. Fall: 01:30 EDT -> 01:30 EST.
        let t = f.config.days[1].start + 5400;
        f.start(1, t, None);
        f.tick(0, t, Mode::Active(0));
        f.tick(3600, t + 3600, Mode::SignedOut);
        assert_eq!(f.used(0, 1), 3600);
        assert_eq!(f.journal.remaining(0), Some(0));
        assert!(!f.journal.state.blocked);
    }
}

#[test]
fn restart_wall_rollback_and_recovery_before_high_water_remain_blocked() {
    let mut f = Fixture::new(false);
    let t = f.config.days[0].start + 200;
    f.start(1, t, None);
    let mut f = f.reopen();
    f.start(2, t - 10, None);
    assert_eq!(f.journal.remaining(0), None);
    f.start(3, t - 1, Some(SyntheticRecovery::Parent));
    assert_eq!(f.journal.remaining(0), None);
    f.start(4, t, Some(SyntheticRecovery::TrustedTime));
    assert_eq!(f.journal.remaining(0), Some(3600));
}

#[test]
fn active_crash_across_midnight_forfeits_both_days_only_for_that_profile() {
    let mut f = Fixture::new(false);
    let t = f.config.days[0].end - 10;
    f.start(1, t, None);
    f.tick(0, t, Mode::Active(0));
    let mut f = f.reopen();
    f.start(2, t + 20, Some(SyntheticRecovery::Parent));
    assert_eq!(f.journal.remaining(0), Some(0));
    assert_eq!(f.journal.remaining(1), Some(5400));
    assert_eq!(f.journal.state.forfeited[0], [true, true, false]);
    assert_eq!(f.journal.state.used[0], [0, 0, 0]);
}

#[test]
fn invalid_or_unbounded_configuration_is_never_bootstrapped() {
    for case in 0..9 {
        let dir = tempfile::tempdir().unwrap();
        let mut c = config("fiction-desktop", false);
        match case {
            0 => c.profiles.clear(),
            1 => c.profiles.push(c.profiles[0].clone()),
            2 => c.profiles[0].seconds = u64::MAX,
            3 => c.days.clear(),
            4 => c.days[1].start += 1,
            5 => c.days[0].end = i64::MAX,
            6 => c.days[1].name = c.days[0].name.clone(),
            7 => c.days = vec![c.days[0].clone(); 33],
            _ => c.device = "x".repeat(65),
        }
        let mut bootstrap = SyntheticBootstrapDecision::Fresh;
        assert!(matches!(
            Journal::create(&dir, c, Some(&mut bootstrap)),
            Err(Stop::Configuration)
        ));
        assert!(!dir.path().join("accounting.journal").exists());
    }
}

#[test]
fn matching_synthetic_witness_does_not_bypass_record_validation() {
    for case in 0..6 {
        let mut f = Fixture::new(false);
        let t = f.config.days[0].start;
        f.start(1, t, None);
        let witness = f.journal.witness();
        let record = f.journal.state.last.clone().unwrap();
        drop(f.journal);
        let mut bytes = witness.0;
        match case {
            0 => bytes.extend(line(&record).unwrap()), // Duplicate sequence on disk.
            1 => {
                bytes.pop();
            } // Torn final record.
            2 => bytes.extend(b"{}\n"),
            3 => bytes.extend(b"{\"sequence\":2,\"sequence\":2,\"event\":{}}\n"),
            4 => bytes.extend(b"{\"sequence\":2,\"event\":{},\"unknown\":true}\n"),
            _ => {
                let impossible = Record {
                    sequence: 2,
                    event: Event::Sample {
                        epoch: 999,
                        at: Stamp {
                            mono: 1,
                            wall: t + 1,
                        },
                        mode: Mode::Active(0),
                    },
                };
                bytes.extend(line(&impossible).unwrap());
            }
        }
        std::fs::write(f.dir.path().join("accounting.journal"), &bytes).unwrap();
        assert!(Journal::open(&f.dir, f.config, &Witness(bytes)).is_err());
    }
}
