//! TEST BUILD ONLY. Synthetic transaction model, never a host backend/helper.
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
};

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
enum Resource {
    Project,
    State,
    Group,
    HomeA,
    HomeB,
    AccountA,
    AccountB,
    Run,
    Socket,
}
const RESOURCES: [Resource; 9] = [
    Resource::Project,
    Resource::State,
    Resource::Group,
    Resource::HomeA,
    Resource::HomeB,
    Resource::AccountA,
    Resource::AccountB,
    Resource::Run,
    Resource::Socket,
];
#[derive(Clone, Debug, PartialEq, Eq)]
struct Object {
    incarnation: u64,
    // No untracked/personal contents. Explicit modeled child edges are allowed;
    // this is not an OS directory-emptiness check or filesystem identity proof.
    empty: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Vacancy {
    CompleteSynthetic,
    TargetedSystemdNotFound,
    Unknown,
    Conflict,
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct World {
    slots: [Option<Object>; 9],
    epoch: u64,
    vacancy: Vacancy,
    fenced: bool,
    sessions: [bool; 2],
    unexpected: bool,
    unrelated: BTreeMap<String, String>,
}
impl World {
    fn fictional() -> Self {
        Self {
            slots: std::array::from_fn(|_| None),
            epoch: 1,
            vacancy: Vacancy::CompleteSynthetic,
            fenced: true,
            sessions: [false; 2],
            unexpected: false,
            unrelated: BTreeMap::from([
                (
                    "unrelated-fictional-account".into(),
                    "unchanged record".into(),
                ),
                ("personal-file-sentinel".into(), "do not remove".into()),
            ]),
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Command {
    Setup,
    Cleanup,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cut {
    None,
    BeforeIntent,
    TornIntent,
    SyncIntent,
    AfterIntent,
    ConcurrentMutation,
    AfterMutation,
    TornReceipt,
    SyncReceipt,
    AfterReceipt,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stop {
    Denied,
    Ambiguous,
    InvalidJournal,
    Io,
    Cut,
}
type Result<T> = std::result::Result<T, Stop>;
impl From<io::Error> for Stop {
    fn from(_: io::Error) -> Self {
        Self::Io
    }
}
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct State {
    owned: Vec<u64>,
    mutations: u64,
    pending: Option<(Resource, bool)>,
    cleaning: bool,
    complete: bool,
    records: u32,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Record {
    version: u32,
    sequence: u32,
    event: Event,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "kind", deny_unknown_fields)]
enum Event {
    Begin,
    CreateIntent {
        resource: Resource,
    },
    Created {
        resource: Resource,
        incarnation: u64,
    },
    Cleaning,
    RemoveIntent {
        resource: Resource,
    },
    Removed {
        resource: Resource,
        incarnation: u64,
    },
    Complete,
}
impl State {
    fn apply(&self, record: &Record) -> Result<Self> {
        if record.version != 1 || record.sequence != self.records + 1 || self.complete {
            return Err(Stop::InvalidJournal);
        }
        let mut next = self.clone();
        match record.event {
            Event::Begin if self.records == 0 => {}
            Event::CreateIntent { resource }
                if self.records > 0
                    && !self.cleaning
                    && self.pending.is_none()
                    && RESOURCES.get(self.owned.len()) == Some(&resource) =>
            {
                next.pending = Some((resource, false));
            }
            Event::Created {
                resource,
                incarnation,
            } if self.pending == Some((resource, false)) && incarnation == self.mutations + 2 => {
                next.owned.push(incarnation);
                next.mutations += 1;
                next.pending = None;
            }
            Event::Cleaning if self.records > 0 && !self.cleaning && self.pending.is_none() => {
                next.cleaning = true;
            }
            Event::RemoveIntent { resource }
                if self.cleaning
                    && self.pending.is_none()
                    && self
                        .owned
                        .len()
                        .checked_sub(1)
                        .and_then(|i| RESOURCES.get(i))
                        == Some(&resource) =>
            {
                next.pending = Some((resource, true));
            }
            Event::Removed {
                resource,
                incarnation,
            } if self.pending == Some((resource, true))
                && self.owned.last() == Some(&incarnation) =>
            {
                next.owned.pop();
                next.mutations += 1;
                next.pending = None;
            }
            Event::Complete if self.cleaning && self.owned.is_empty() && self.pending.is_none() => {
                next.complete = true;
            }
            _ => return Err(Stop::InvalidJournal),
        }
        next.records += 1;
        Ok(next)
    }
    fn check_world(&self, world: &World) -> Result<()> {
        // These are synthetic assumptions, NOT available OS evidence or a real
        // account-database lock. Targeted systemd NOTFOUND cannot satisfy vacancy.
        if world.vacancy != Vacancy::CompleteSynthetic
            || !world.fenced
            || world.epoch != self.mutations + 1
            || world.sessions != [false; 2]
            || world.unexpected
        {
            return Err(Stop::Denied);
        }
        for (i, slot) in world.slots.iter().enumerate() {
            match (self.owned.get(i), slot) {
                (Some(id), Some(object)) if *id == object.incarnation && object.empty => {}
                (None, None) => {}
                _ => return Err(Stop::Denied),
            }
        }
        Ok(())
    }
}
const JOURNAL_LIMIT: u64 = 65536;
struct Journal {
    file: File,
    state: State,
    poisoned: bool,
}
impl Journal {
    fn create(temp: &tempfile::TempDir) -> Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(temp.path().join("journal"))?;
        file.try_lock().map_err(|_| Stop::Denied)?;
        let mut journal = Self {
            file,
            state: State::default(),
            poisoned: false,
        };
        journal.append(Event::Begin, Cut::None)?;
        // Only a caller-owned TempDir is accepted. This is NOT journal bootstrap
        // for /var/lib: host ownership, ancestor and mount validation are absent.
        File::open(temp.path())?.sync_all()?;
        Ok(journal)
    }
    fn open(temp: &tempfile::TempDir) -> Result<Self> {
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(temp.path().join("journal"))?;
        file.try_lock().map_err(|_| Stop::Denied)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.nlink() != 1 || metadata.len() > JOURNAL_LIMIT {
            return Err(Stop::InvalidJournal);
        }
        let mut bytes = Vec::new();
        (&mut file)
            .take(JOURNAL_LIMIT + 1)
            .read_to_end(&mut bytes)?;
        if bytes.is_empty() || bytes.len() as u64 > JOURNAL_LIMIT || bytes.last() != Some(&b'\n') {
            return Err(Stop::InvalidJournal);
        }
        let mut state = State::default();
        for line in bytes.split_inclusive(|b| *b == b'\n') {
            let record: Record = serde_json::from_slice(line).map_err(|_| Stop::InvalidJournal)?;
            // Some serde unit-enum variants discard extra fields even with
            // deny_unknown_fields. Accept only the exact bytes our writer emits.
            let mut canonical = serde_json::to_vec(&record).map_err(|_| Stop::InvalidJournal)?;
            canonical.push(b'\n');
            if canonical != line {
                return Err(Stop::InvalidJournal);
            }
            state = state.apply(&record)?;
        }
        Ok(Self {
            file,
            state,
            poisoned: false,
        })
    }
    fn append(&mut self, event: Event, cut: Cut) -> Result<()> {
        if self.poisoned {
            return Err(Stop::InvalidJournal);
        }
        let record = Record {
            version: 1,
            sequence: self.state.records + 1,
            event,
        };
        let next = self.state.apply(&record)?;
        let mut bytes = serde_json::to_vec(&record).map_err(|_| Stop::InvalidJournal)?;
        bytes.push(b'\n');
        self.poisoned = true; // Including real seek/write/sync failures: never continue.
        let end = self.file.seek(SeekFrom::End(0))?;
        if end + bytes.len() as u64 > JOURNAL_LIMIT {
            return Err(Stop::InvalidJournal);
        }
        if matches!(cut, Cut::TornIntent | Cut::TornReceipt) {
            self.file.write_all(&bytes[..bytes.len() / 2])?;
            self.file.sync_all()?;
            return Err(Stop::Cut);
        }
        self.file.write_all(&bytes)?;
        if matches!(cut, Cut::SyncIntent | Cut::SyncReceipt) {
            // Simulated failed sync with bytes still visible. Truncation tests
            // separately cover loss of every possible suffix after a crash.
            return Err(Stop::Cut);
        }
        self.file.sync_all()?;
        self.state = next;
        self.poisoned = false;
        Ok(())
    }
    fn step(&mut self, world: &mut World, command: Command, cut: Cut) -> Result<()> {
        if self.poisoned {
            return Err(Stop::InvalidJournal);
        }
        if self.state.pending.is_some() {
            return Err(Stop::Ambiguous);
        }
        self.state.check_world(world)?;
        if command == Command::Setup && (self.state.cleaning || self.state.complete) {
            return Err(Stop::Denied);
        }
        if self.state.complete {
            return Ok(());
        }
        if command == Command::Cleanup && !self.state.cleaning {
            self.append(Event::Cleaning, Cut::None)?;
        }
        if command == Command::Cleanup && self.state.owned.is_empty() {
            return self.append(Event::Complete, Cut::None);
        }
        if command == Command::Setup && self.state.owned.len() == RESOURCES.len() {
            return Ok(());
        }
        let remove = command == Command::Cleanup;
        let index = if remove {
            self.state.owned.len() - 1
        } else {
            self.state.owned.len()
        };
        let resource = RESOURCES[index];
        if cut == Cut::BeforeIntent {
            return Err(Stop::Cut);
        }
        let intent = if remove {
            Event::RemoveIntent { resource }
        } else {
            Event::CreateIntent { resource }
        };
        self.append(
            intent,
            if matches!(cut, Cut::TornIntent | Cut::SyncIntent) {
                cut
            } else {
                Cut::None
            },
        )?;
        if cut == Cut::AfterIntent {
            return Err(Stop::Cut);
        }
        if cut == Cut::ConcurrentMutation {
            world.epoch += 1;
        }
        // An OS implementation would require an unbroken fence spanning this
        // check AND mutation. Repeated snapshots alone cannot implement it.
        self.state.check_world(world)?;
        let incarnation = if remove {
            self.state.owned[index]
        } else {
            world.epoch + 1
        };
        world.slots[index] = if remove {
            None
        } else {
            Some(Object {
                incarnation,
                empty: true,
            })
        };
        world.epoch += 1;
        if cut == Cut::AfterMutation {
            return Err(Stop::Cut);
        }
        let receipt = if remove {
            Event::Removed {
                resource,
                incarnation,
            }
        } else {
            Event::Created {
                resource,
                incarnation,
            }
        };
        self.append(
            receipt,
            if matches!(cut, Cut::TornReceipt | Cut::SyncReceipt) {
                cut
            } else {
                Cut::None
            },
        )?;
        if cut == Cut::AfterReceipt {
            return Err(Stop::Cut);
        }
        Ok(())
    }
}

#[path = "lifecycle_model/tests.rs"]
mod tests;
