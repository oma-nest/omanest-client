//! Shared inspection-only persistence core; fixture bootstrap remains test-only.
use crate::*;
use rustix::fs::{Mode, OFlags, openat, renameat};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{self, Read, Write},
    os::unix::fs::MetadataExt,
    path::Path,
};

#[cfg(test)]
use std::path::Component;

type Result<T> = io::Result<T>;
const LIMIT: u64 = 1_048_576;
fn deny() -> io::Error {
    io::Error::other("freshness inspection store denies")
}
fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}
fn encode<T: Serialize>(v: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(v).map_err(|_| deny())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Token {
    generation: u64,
    digest: [u8; 32],
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Provenance {
    signer: String,
    epoch: u64,
    key: [u8; 32],
}
impl From<&AuthorityPin> for Provenance {
    fn from(p: &AuthorityPin) -> Self {
        Self {
            signer: p.signer.clone(),
            epoch: p.key_epoch,
            key: p.public_key,
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Anchor {
    token: Token,
    device: String,
    policy_pin: Provenance,
    approval_pin: Provenance,
    policy_revision: u64,
    approval_revision: u64,
    // Retained even across removal. Equal profile revisions require exact content.
    profiles: BTreeMap<String, (u64, [u8; 32])>,
}
impl Anchor {
    fn for_value(v: &VerifiedStructure, generation: u64, old: Option<&Self>) -> Result<Self> {
        if generation == 0 {
            return Err(deny());
        }
        let mut profiles = old.map(|a| a.profiles.clone()).unwrap_or_default();
        for p in &v.policy().profiles {
            let entry = (p.revision, digest(&encode(p)?));
            if profiles.get(&p.id).is_some_and(|before| {
                entry.0 < before.0 || (entry.0 == before.0 && entry != *before)
            }) {
                return Err(deny());
            }
            profiles.insert(p.id.clone(), entry);
        }
        Ok(Self {
            token: Token {
                generation,
                digest: digest(v.exact_envelope_bytes()),
            },
            device: v.policy().device_id.clone(),
            policy_pin: v.policy_authority().into(),
            approval_pin: v.approval_authority().into(),
            policy_revision: v.policy().revision,
            approval_revision: v.approvals.revision,
            profiles,
        })
    }
    fn follows(&self, old: &Self) -> bool {
        old.token.generation.checked_add(1) == Some(self.token.generation)
            && self.token.digest != old.token.digest
            && self.device == old.device
            && self.policy_pin == old.policy_pin
            && self.approval_pin == old.approval_pin
            && self.policy_revision > old.policy_revision
            && self.approval_revision > old.approval_revision
            && old.profiles.iter().all(|(id, prior)| {
                self.profiles
                    .get(id)
                    .is_some_and(|next| next.0 > prior.0 || next == prior)
            })
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    version: u32,
    current: Anchor,
    pending: Option<Anchor>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    payload: String,
    checksum: [u8; 32],
}
fn journal_bytes(j: &Journal) -> Result<Vec<u8>> {
    let payload = String::from_utf8(encode(j)?).map_err(|_| deny())?;
    let bytes = encode(&Record {
        checksum: digest(payload.as_bytes()),
        payload,
    })?;
    if bytes.len() as u64 > LIMIT {
        return Err(deny());
    }
    Ok(bytes)
}
fn parse_journal(bytes: &[u8]) -> Result<Journal> {
    let r: Record = canonical(bytes).map_err(|_| deny())?;
    if digest(r.payload.as_bytes()) != r.checksum {
        return Err(deny());
    }
    let j: Journal = canonical(r.payload.as_bytes()).map_err(|_| deny())?;
    if j.version != 1
        || j.current.token.generation == 0
        || j.current.policy_revision == 0
        || j.current.approval_revision == 0
        || j.current.profiles.is_empty()
        || j.pending.as_ref().is_some_and(|p| !p.follows(&j.current))
    {
        return Err(deny());
    }
    Ok(j)
}

// Every create/write/fsync/rename has a before and after cut. An injected error
// leaves bytes untouched thereafter; dropping/reopening simulates process loss.
#[derive(Default)]
struct Fault {
    #[cfg(test)]
    cut: Option<usize>,
    #[cfg(test)]
    trace: Vec<String>,
}
impl Fault {
    #[cfg(test)]
    fn point(&mut self, name: String) -> Result<()> {
        let index = self.trace.len();
        self.trace.push(name);
        if self.cut == Some(index) {
            return Err(deny());
        }
        Ok(())
    }
    fn step<T>(&mut self, name: &str, f: impl FnOnce() -> Result<T>) -> Result<T> {
        #[cfg(not(test))]
        let _ = name;
        #[cfg(test)]
        self.point(format!("before {name}"))?;
        let value = f()?;
        #[cfg(test)]
        self.point(format!("after {name}"))?;
        Ok(value)
    }
}
fn private(m: &fs::Metadata, dir: bool) -> bool {
    m.uid() == rustix::process::geteuid().as_raw()
        && m.mode() & 0o7777 == if dir { 0o700 } else { 0o600 }
        && if dir {
            m.is_dir()
        } else {
            m.is_file() && m.nlink() == 1 && m.len() <= LIMIT
        }
}
#[cfg(test)]
fn directory(path: &Path) -> Result<File> {
    if !path.is_absolute() {
        return Err(deny());
    }
    let mut dir = File::open("/")?;
    for c in path.components().skip(1) {
        let Component::Normal(name) = c else {
            return Err(deny());
        };
        dir = File::from(openat(
            &dir,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        let m = dir.metadata()?;
        // A root-owned sticky /tmp is allowed. Other writable ancestors deny.
        if (m.uid() != 0 && m.uid() != rustix::process::geteuid().as_raw())
            || (m.mode() & 0o022 != 0 && !(m.uid() == 0 && m.mode() & 0o1000 != 0))
        {
            return Err(deny());
        }
    }
    if !private(&dir.metadata()?, true) {
        return Err(deny());
    }
    Ok(dir)
}
// The production service also refuses file mount aliases below a validated root.
fn open_existing(
    dir: &File,
    name: &str,
    flags: OFlags,
    mode: Mode,
) -> rustix::io::Result<std::os::fd::OwnedFd> {
    #[cfg(target_os = "linux")]
    {
        use rustix::fs::{ResolveFlags, openat2};
        openat2(
            dir,
            name,
            flags,
            mode,
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        openat(dir, name, flags, mode)
    }
}
fn read(dir: &File, name: &str) -> Result<Option<Vec<u8>>> {
    let fd = match open_existing(
        dir,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        result => result?,
    };
    let file = File::from(fd);
    if !private(&file.metadata()?, false) {
        return Err(deny());
    }
    let mut bytes = Vec::new();
    file.take(LIMIT + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > LIMIT {
        return Err(deny());
    }
    Ok(Some(bytes))
}
fn required(dir: &File, name: &str) -> Result<Vec<u8>> {
    read(dir, name)?.ok_or_else(deny)
}
fn durable_file(dir: &File, name: &str, fault: &mut Fault) -> Result<()> {
    let file = File::from(open_existing(
        dir,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    if !private(&file.metadata()?, false) {
        return Err(deny());
    }
    fault.step(&format!("sync {name}"), || file.sync_all())
}
fn stage(dir: &File, name: &str, bytes: &[u8], fault: &mut Fault) -> Result<()> {
    let mut file = fault.step(&format!("create {name}"), || {
        Ok(File::from(openat(
            dir,
            name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )?))
    })?;
    // Two writes expose a deterministic torn-file state as well as whole writes.
    let middle = bytes.len() / 2;
    fault.step(&format!("write {name} prefix"), || {
        file.write_all(&bytes[..middle])
    })?;
    fault.step(&format!("write {name} suffix"), || {
        file.write_all(&bytes[middle..])
    })?;
    fault.step(&format!("sync {name}"), || file.sync_all())?;
    fault.step(&format!("sync directory after {name}"), || dir.sync_all())
}
fn replace(dir: &File, from: &str, to: &str, fault: &mut Fault) -> Result<()> {
    fault.step(&format!("rename {from} to {to}"), || {
        Ok(renameat(dir, from, dir, to)?)
    })?;
    fault.step(&format!("sync directory after rename {to}"), || {
        dir.sync_all()
    })
}

struct Store {
    head: File,
    snapshot: File,
    verifier: Verifier,
    now: u64,
    fault: Fault,
}
impl Store {
    #[cfg(test)]
    fn open(head: &Path, snapshot: &Path, verifier: Verifier, now: u64) -> Result<Self> {
        if head.starts_with(snapshot) || snapshot.starts_with(head) {
            return Err(deny());
        }
        let head = directory(head)?;
        let snapshot = directory(snapshot)?;
        let hm = head.metadata()?;
        let sm = snapshot.metadata()?;
        if (hm.dev(), hm.ino()) == (sm.dev(), sm.ino()) {
            return Err(deny());
        }
        // Lock fixed directory inodes, never replaceable lock sidecars.
        head.try_lock().map_err(|_| deny())?;
        snapshot.try_lock().map_err(|_| deny())?;
        Ok(Self {
            head,
            snapshot,
            verifier,
            now,
            fault: Fault::default(),
        })
    }
    fn journal(&self) -> Result<(Vec<u8>, Journal)> {
        if !private(&self.head.metadata()?, true)
            || !private(&self.snapshot.metadata()?, true)
            || read(&self.head, "head.tmp")?.is_some()
        {
            return Err(deny());
        }
        let bytes = required(&self.head, "head")?;
        let j = parse_journal(&bytes)?;
        Ok((bytes, j))
    }
    fn verify(&self, bytes: &[u8]) -> Result<VerifiedStructure> {
        self.verifier
            .verify_structure(
                bytes,
                ClockAssessment::Known {
                    unix_seconds: self.now,
                },
            )
            .map_err(|_| deny())
    }
    fn matches(&self, bytes: &[u8], anchor: &Anchor) -> Result<VerifiedStructure> {
        let value = self.verify(bytes)?;
        if Anchor::for_value(&value, anchor.token.generation, Some(anchor))? != *anchor {
            return Err(deny());
        }
        Ok(value)
    }
    fn write_head(&mut self, expected: &[u8], j: &Journal) -> Result<()> {
        let bytes = journal_bytes(j)?;
        // Conditional replacement under both exclusive locks. No unconditional
        // save or recreation of a missing head, even after staging a candidate.
        if required(&self.head, "head")? != expected {
            return Err(deny());
        }
        stage(&self.head, "head.tmp", &bytes, &mut self.fault)?;
        replace(&self.head, "head.tmp", "head", &mut self.fault)
    }
    fn inspect(&mut self) -> Result<(Token, VerifiedStructure)> {
        let (bytes, mut j) = self.journal()?;
        let snapshot = required(&self.snapshot, "snapshot")?;
        let candidate = read(&self.snapshot, "candidate")?;
        if let Some(next) = &j.pending {
            // Only two recognized post-journal states. Never infer a head from
            // restored snapshot bytes, and never revert an existing journal.
            if digest(&snapshot) == j.current.token.digest {
                let staged = candidate.ok_or_else(deny)?;
                self.matches(&staged, next)?;
                durable_file(&self.snapshot, "candidate", &mut self.fault)?;
                durable_file(&self.head, "head", &mut self.fault)?;
                self.fault
                    .step("sync prepared head directory", || self.head.sync_all())?;
                replace(&self.snapshot, "candidate", "snapshot", &mut self.fault)?;
            } else if digest(&snapshot) == next.token.digest && candidate.is_none() {
                self.matches(&snapshot, next)?;
            } else {
                return Err(deny());
            }
            durable_file(&self.snapshot, "snapshot", &mut self.fault)?;
            self.fault.step("sync published snapshot directory", || {
                self.snapshot.sync_all()
            })?;
            j.current = j.pending.take().ok_or_else(deny)?;
            self.write_head(&bytes, &j)?;
        } else if candidate.is_some() {
            return Err(deny());
        }
        let value = self.matches(&required(&self.snapshot, "snapshot")?, &j.current)?;
        // Before returning after a restart, make the observed stable pair durable.
        durable_file(&self.snapshot, "snapshot", &mut self.fault)?;
        self.fault.step("sync stable snapshot directory", || {
            self.snapshot.sync_all()
        })?;
        durable_file(&self.head, "head", &mut self.fault)?;
        self.fault
            .step("sync stable head directory", || self.head.sync_all())?;
        Ok((j.current.token, value))
    }
    fn update(&mut self, expected: &Token, raw: &[u8]) -> Result<Token> {
        let (current, _) = self.inspect()?;
        if &current != expected {
            return Err(deny());
        }
        let (bytes, mut j) = self.journal()?;
        let value = self.verify(raw)?;
        let generation = current.generation.checked_add(1).ok_or_else(deny)?;
        let next = Anchor::for_value(&value, generation, Some(&j.current))?;
        if !next.follows(&j.current) {
            return Err(deny());
        }
        j.pending = Some(next);
        // Ensure the bounded journal can be represented before touching disk.
        journal_bytes(&j)?;
        stage(&self.snapshot, "candidate", raw, &mut self.fault)?;
        self.write_head(&bytes, &j)?;
        // Recovery and ordinary publish use the identical state machine.
        self.inspect().map(|(token, _)| token)
    }
}

#[cfg(test)]
mod tests;

#[cfg(target_os = "linux")]
pub mod service;
