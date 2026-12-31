//! Test-only synthetic #241 model; no production clock, storage or OS adapter.
//!
//! Compiled only under the parent module's cfg(test). All inputs are fictional
//! assertions. See tests/time-accounting/README.md for the trust contract.

use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};

const MAX_BYTES: usize = 1024 * 1024;
const MAX_RECORDS: usize = 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Day {
    name: String,
    start: i64,
    end: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Budget {
    profile: String,
    seconds: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    device: String,
    timezone: String,
    days: Vec<Day>,
    profiles: Vec<Budget>,
}

impl Config {
    fn valid(&self) -> bool {
        fn identifier(s: &str) -> bool {
            !s.is_empty()
                && s.len() <= 64
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_/".contains(&b))
        }
        identifier(&self.device)
            && identifier(&self.timezone)
            && (1..=32).contains(&self.days.len())
            && (1..=16).contains(&self.profiles.len())
            && self.days.iter().all(|d| {
                identifier(&d.name)
                    && d.start > 0
                    && d.end
                        .checked_sub(d.start)
                        .is_some_and(|s| (82800..=90000).contains(&s))
            })
            && self
                .days
                .windows(2)
                .all(|w| w[0].end == w[1].start && w[0].name < w[1].name)
            && self.profiles.iter().enumerate().all(|(i, p)| {
                identifier(&p.profile)
                    && p.seconds <= 86400
                    && !self.profiles[..i]
                        .iter()
                        .any(|old| old.profile == p.profile)
            })
    }
    fn day(&self, wall: i64) -> Option<usize> {
        self.days
            .iter()
            .position(|d| d.start <= wall && wall < d.end)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stamp {
    mono: u64,
    wall: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Mode {
    SignedOut,
    Active(usize),
    Idle(usize),
    Locked(usize),
    Sleeping(usize),
}
impl Mode {
    fn profile(self) -> Option<usize> {
        match self {
            Self::SignedOut => None,
            Self::Active(p) | Self::Idle(p) | Self::Locked(p) | Self::Sleeping(p) => Some(p),
        }
    }
}

// These variants are test fixtures, not proof of trusted time or parent identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum SyntheticRecovery {
    TrustedTime,
    Parent,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum Event {
    Start {
        epoch: u64,
        at: Stamp,
        recovery: Option<SyntheticRecovery>,
    },
    Sample {
        epoch: u64,
        at: Stamp,
        mode: Mode,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    sequence: u64,
    event: Event,
}

#[derive(Debug, PartialEq, Eq)]
enum Stop {
    Bootstrap,
    Configuration,
    Journal,
    Sequence,
    Epoch,
    Session,
    RestartRequired,
    Capacity,
    Io,
}
impl From<std::io::Error> for Stop {
    fn from(_: std::io::Error) -> Self {
        Self::Io
    }
}
type Result<T> = std::result::Result<T, Stop>;

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Recorded,
    Duplicate,
    ClockBlocked,
}

#[derive(Clone)]
struct State {
    sequence: u64,
    last: Option<Record>,
    epoch: u64,
    at: Stamp,
    high_water: i64,
    mode: Mode,
    blocked: bool,
    used: Vec<Vec<u64>>,
    forfeited: Vec<Vec<bool>>,
}
impl State {
    fn new(config: &Config) -> Self {
        Self {
            sequence: 0,
            last: None,
            epoch: 0,
            at: Stamp { mono: 0, wall: 0 },
            high_water: 0,
            mode: Mode::SignedOut,
            blocked: false,
            used: vec![vec![0; config.days.len()]; config.profiles.len()],
            forfeited: vec![vec![false; config.days.len()]; config.profiles.len()],
        }
    }

    // Unknown active tails are not fabricated as measured time. Instead exhaust
    // that profile's possibly affected days, independently of measured counters.
    fn forfeit_tail(&mut self, config: &Config, until: i64) {
        if let Mode::Active(profile) = self.mode {
            let first = config.day(self.at.wall).unwrap_or(0);
            let last = config
                .day(until)
                .unwrap_or(config.days.len() - 1)
                .max(first);
            self.forfeited[profile][first..=last].fill(true);
        }
    }

    fn charge(&mut self, config: &Config, profile: usize, until: i64) -> Result<()> {
        // apply has established that this UTC projection advances by exactly the
        // elapsed monotonic seconds. Calendar bounds only partition that duration.
        for (day, bound) in config.days.iter().enumerate() {
            let start = self.at.wall.max(bound.start);
            let end = until.min(bound.end);
            if end > start {
                let elapsed = u64::try_from(end - start).map_err(|_| Stop::Capacity)?;
                self.used[profile][day] = self.used[profile][day]
                    .checked_add(elapsed)
                    .ok_or(Stop::Capacity)?;
            }
        }
        Ok(())
    }

    fn apply(&self, config: &Config, record: &Record) -> Result<(Self, Outcome)> {
        if record.sequence != self.sequence.checked_add(1).ok_or(Stop::Capacity)? {
            return Err(Stop::Sequence);
        }
        let mut next = self.clone();
        let mut outcome = Outcome::Recorded;
        match record.event {
            Event::Start {
                epoch,
                at,
                recovery,
            } => {
                if epoch <= self.epoch || at.mono != 0 {
                    return Err(Stop::Epoch);
                }
                let interrupted = matches!(self.mode, Mode::Active(_));
                next.forfeit_tail(config, at.wall);
                let clock_ok = at.wall >= self.high_water && config.day(at.wall).is_some();
                next.blocked = !clock_ok || ((self.blocked || interrupted) && recovery.is_none());
                next.epoch = epoch;
                next.at = at;
                next.high_water = self.high_water.max(at.wall);
                next.mode = Mode::SignedOut;
            }
            Event::Sample { epoch, at, mode } => {
                if epoch == 0 || epoch != self.epoch {
                    return Err(Stop::Epoch);
                }
                if mode.profile().is_some_and(|p| p >= config.profiles.len())
                    || (self.mode.profile().is_some()
                        && mode.profile().is_some()
                        && self.mode.profile() != mode.profile())
                {
                    return Err(Stop::Session);
                }
                let elapsed = at.mono.checked_sub(self.at.mono);
                let wall_elapsed = at
                    .wall
                    .checked_sub(self.at.wall)
                    .and_then(|n| u64::try_from(n).ok());
                let clock_ok = elapsed.is_some()
                    && elapsed == wall_elapsed
                    && at.wall >= self.high_water
                    && config.day(at.wall).is_some();
                if self.blocked || !clock_ok {
                    next.forfeit_tail(config, at.wall);
                    next.blocked = true;
                    next.mode = Mode::SignedOut;
                    outcome = Outcome::ClockBlocked;
                } else {
                    if let Mode::Active(profile) = self.mode {
                        next.charge(config, profile, at.wall)?;
                    }
                    next.mode = mode;
                }
                next.at = at;
                next.high_water = self.high_water.max(at.wall);
            }
        }
        next.sequence = record.sequence;
        next.last = Some(record.clone());
        Ok((next, outcome))
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    version: u32,
    config: Config,
}

// Exact bytes stand in for an independently retained protected freshness anchor.
// The test harness owns this witness. It is NOT a protected store implementation.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Witness(Vec<u8>);

// Separately retained by the synthetic harness, never inferred from file absence
// or reset by open/recovery. This mutable input is NOT protected/durable authority.
#[derive(Debug, PartialEq, Eq)]
enum SyntheticBootstrapDecision {
    Fresh,
    Consumed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cut {
    None,
    BeforeWrite,
    TornWrite,
    BeforeSync,
    AfterSync,
}

struct Journal {
    _lock: File,
    file: File,
    config: Config,
    state: State,
    bytes: Vec<u8>,
    ready: bool,
    poisoned: bool,
}

fn line<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec(value).map_err(|_| Stop::Journal)?;
    bytes.push(b'\n');
    Ok(bytes)
}
fn decode<T: serde::de::DeserializeOwned + Serialize>(bytes: &[u8]) -> Result<T> {
    let value = serde_json::from_slice(bytes).map_err(|_| Stop::Journal)?;
    if line(&value)? != bytes {
        return Err(Stop::Journal);
    }
    Ok(value)
}
impl Journal {
    fn create(
        dir: &tempfile::TempDir,
        config: Config,
        decision: Option<&mut SyntheticBootstrapDecision>,
    ) -> Result<Self> {
        if !config.valid() {
            return Err(Stop::Configuration);
        }
        let decision = decision.ok_or(Stop::Bootstrap)?;
        if *decision != SyntheticBootstrapDecision::Fresh {
            return Err(Stop::Bootstrap);
        }
        // Burn before any I/O: an unsuccessful/ambiguous attempt cannot retry
        // bootstrap automatically. Real independent persistence is not supplied.
        *decision = SyntheticBootstrapDecision::Consumed;
        let lock = File::open(dir.path())?;
        lock.try_lock().map_err(|_| Stop::Io)?;
        let mut file = OpenOptions::new()
            .read(true)
            .append(true)
            .create_new(true)
            .open(dir.path().join("accounting.journal"))?;
        let bytes = line(&Header {
            version: 1,
            config: config.clone(),
        })?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        lock.sync_all()?;
        Ok(Self {
            _lock: lock,
            file,
            state: State::new(&config),
            config,
            bytes,
            ready: false,
            poisoned: false,
        })
    }

    fn open(dir: &tempfile::TempDir, config: Config, witness: &Witness) -> Result<Self> {
        if !config.valid() {
            return Err(Stop::Configuration);
        }
        let lock = File::open(dir.path())?;
        lock.try_lock().map_err(|_| Stop::Io)?;
        let path = dir.path().join("accounting.journal");
        let meta = path.symlink_metadata()?;
        if !meta.is_file() || meta.len() > MAX_BYTES as u64 {
            return Err(Stop::Journal);
        }
        let mut file = OpenOptions::new().read(true).append(true).open(path)?;
        let mut bytes = Vec::new();
        (&mut file)
            .take(MAX_BYTES as u64 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.is_empty()
            || bytes.len() > MAX_BYTES
            || bytes != witness.0
            || bytes.last() != Some(&b'\n')
        {
            return Err(Stop::Journal);
        }
        let mut lines = bytes.split_inclusive(|b| *b == b'\n');
        let header: Header = decode(lines.next().ok_or(Stop::Journal)?)?;
        if header.version != 1 || header.config != config {
            return Err(Stop::Configuration);
        }
        let mut state = State::new(&config);
        for bytes in lines {
            if state.sequence >= MAX_RECORDS as u64 {
                return Err(Stop::Capacity);
            }
            state = state.apply(&config, &decode(bytes)?)?.0;
        }
        // A process restart cannot silently reuse a live session/monotonic anchor.
        Ok(Self {
            _lock: lock,
            file,
            config,
            state,
            bytes,
            ready: false,
            poisoned: false,
        })
    }

    fn witness(&self) -> Witness {
        Witness(self.bytes.clone())
    }

    fn remaining(&self, profile: usize) -> Option<u64> {
        if !self.ready || self.poisoned || self.state.blocked {
            return None;
        }
        let budget = self.config.profiles.get(profile)?;
        let day = self.config.day(self.state.at.wall)?;
        Some(if self.state.forfeited[profile][day] {
            0
        } else {
            budget.seconds.saturating_sub(self.state.used[profile][day])
        })
    }

    fn submit(&mut self, record: Record, cut: Cut) -> Result<Outcome> {
        if self.poisoned {
            return Err(Stop::Journal);
        }
        if self.state.last.as_ref() == Some(&record) {
            return Ok(Outcome::Duplicate);
        }
        if !self.ready && matches!(record.event, Event::Sample { .. }) {
            return Err(Stop::RestartRequired);
        }
        let (next, outcome) = self.state.apply(&self.config, &record)?;
        let bytes = line(&record)?;
        if next.sequence > MAX_RECORDS as u64 || self.bytes.len() + bytes.len() > MAX_BYTES {
            self.poisoned = true;
            return Err(Stop::Capacity);
        }
        // Never publish candidate counters or continue after ambiguous I/O.
        self.poisoned = true;
        if cut == Cut::BeforeWrite {
            return Err(Stop::Io);
        }
        if cut == Cut::TornWrite {
            self.file.write_all(&bytes[..bytes.len() / 2])?;
            self.file.sync_all()?;
            return Err(Stop::Io);
        }
        self.file.write_all(&bytes)?;
        if cut == Cut::BeforeSync {
            return Err(Stop::Io);
        }
        self.file.sync_all()?;
        if cut == Cut::AfterSync {
            return Err(Stop::Io);
        }
        self.state = next;
        self.bytes.extend_from_slice(&bytes);
        self.ready = true;
        self.poisoned = false;
        Ok(outcome)
    }
}

#[cfg(test)]
mod tests;
