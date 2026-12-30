//! Shared orchestration, with private injectable OS observations for fixture tests.
use crate::contract::{self, Account, Fixture, History, Process};
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Snapshot {
    pub fixture: Vec<u8>,
    pub passwd: Vec<u8>,
    pub group: Vec<u8>,
    pub nss: Vec<u8>,
}
pub(crate) trait Source {
    fn snapshot(&mut self) -> Option<Snapshot>;
    fn boot(&self) -> Option<String>;
    fn pin(&mut self, accounts: &[Account]) -> Option<Vec<Process>>;
    fn nss(&mut self, snapshot: &Snapshot) -> bool;
    fn current(&self, peer: &Process, processes: &[Process]) -> bool;
    fn expired(&self) -> bool;
}
pub(crate) fn run(
    source: &mut impl Source,
    peer: &Process,
    history: &mut History,
) -> Option<serde_json::Value> {
    if source.expired() {
        return None;
    }
    let snapshot = source.snapshot()?;
    let f: Fixture = serde_json::from_slice(&snapshot.fixture).ok()?;
    if f.accounts.len() != 2 {
        return None;
    }
    let boot = source.boot()?;
    let processes = source.pin(&f.accounts)?;
    if !source.nss(&snapshot)
        || source.snapshot()? != snapshot
        || !source.nss(&snapshot)
        || source.snapshot()? != snapshot
        || !source.current(peer, &processes)
        || source.expired()
    {
        return None;
    }
    contract::inspect(&snapshot.fixture, peer, &processes, boot.trim(), history)
}
#[cfg(test)]
mod tests {
    use super::*;
    struct Mock {
        snapshots: std::collections::VecDeque<Snapshot>,
        reads: usize,
        nss_calls: usize,
        fail_nss: usize,
        live: bool,
        expire_after_reads: usize,
    }
    impl Source for Mock {
        fn snapshot(&mut self) -> Option<Snapshot> {
            self.reads += 1;
            self.snapshots.pop_front()
        }
        fn boot(&self) -> Option<String> {
            Some("fiction-boot".into())
        }
        fn pin(&mut self, a: &[Account]) -> Option<Vec<Process>> {
            Some(a.iter().map(|a| a.process.clone()).collect())
        }
        fn nss(&mut self, _: &Snapshot) -> bool {
            self.nss_calls += 1;
            self.nss_calls != self.fail_nss
        }
        fn current(&self, _: &Process, _: &[Process]) -> bool {
            self.live
        }
        fn expired(&self) -> bool {
            self.reads >= self.expire_after_reads
        }
    }
    fn mock() -> (Mock, Process) {
        let raw = serde_json::to_vec(&crate::contract::tests::fixture()).unwrap();
        let f: Fixture = serde_json::from_slice(&raw).unwrap();
        let s = Snapshot {
            fixture: raw,
            passwd: b"fictional passwd".to_vec(),
            group: vec![],
            nss: vec![],
        };
        (
            Mock {
                snapshots: vec![s; 3].into(),
                reads: 0,
                nss_calls: 0,
                fail_nss: usize::MAX,
                live: true,
                expire_after_reads: usize::MAX,
            },
            f.accounts[0].process.clone(),
        )
    }
    #[test]
    fn changed_or_missing_protected_inputs_never_commit_and_corrected_fixture_still_works() {
        let mut history = History::default();
        for read in 0..3 {
            for field in 0..5 {
                let (mut source, peer) = mock();
                match field {
                    0 => source.snapshots[read].fixture.push(b' '),
                    1 => source.snapshots[read].passwd.push(b'!'),
                    2 => source.snapshots[read].group.push(b'!'),
                    3 => source.snapshots[read].nss.push(b'!'),
                    _ => {
                        source.snapshots.truncate(read);
                    }
                }
                assert!(
                    run(&mut source, &peer, &mut history).is_none(),
                    "read {read} field {field}"
                );
                let (mut corrected, peer) = mock();
                assert!(run(&mut corrected, &peer, &mut history).is_some());
            }
        }
    }
    #[test]
    fn nss_or_liveness_uncertainty_and_expiry_deny_without_history_commit() {
        for case in 0..6 {
            let (mut source, peer) = mock();
            let mut history = History::default();
            match case {
                0 => source.fail_nss = 1,
                1 => source.fail_nss = 2,
                2 => source.live = false,
                3 => source.expire_after_reads = 0,
                4 => source.expire_after_reads = 1,
                _ => source.expire_after_reads = 3,
            }
            assert!(run(&mut source, &peer, &mut history).is_none());
            let (mut corrected, peer) = mock();
            assert!(run(&mut corrected, &peer, &mut history).is_some());
        }
    }
}
