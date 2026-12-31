//! One private, atomically replaced snapshot per local preview client.
mod preview;
#[cfg(test)]
mod time_accounting_model;
use omanest_api::{Credentials, Error, Hub};
use omanest_core::Policy;
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};
use std::{
    fs::{self, DirBuilder, File},
    io,
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::PathBuf,
};
use tempfile::NamedTempFile;

#[derive(Serialize, Deserialize)]
pub struct State {
    pub port: u16,
    credential: Credentials,
    pub policy: Option<Policy>,
    pub last_sync: u64,
}
pub struct Store(PathBuf);
fn private(meta: &fs::Metadata) -> bool {
    meta.uid() == rustix::process::geteuid().as_raw() && meta.mode() & 0o077 == 0
}
impl Store {
    pub fn open(path: PathBuf) -> io::Result<Self> {
        if !path.is_absolute() {
            return Err(io::Error::other("use an absolute state directory"));
        }
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&path)?;
        let meta = path.symlink_metadata()?;
        if !meta.is_dir() || !private(&meta) {
            return Err(io::Error::other(
                "state directory must be private and owned by this user",
            ));
        }
        Ok(Self(path))
    }
    fn lock(&self) -> io::Result<File> {
        let dir = File::open(&self.0)?;
        dir.try_lock()
            .map_err(|_| io::Error::other("client busy or locking unavailable"))?;
        Ok(dir)
    }
    pub fn load(&self) -> io::Result<Option<State>> {
        let path = self.0.join("state.json");
        let meta = match path.symlink_metadata() {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            m => m?,
        };
        if !meta.is_file() || !private(&meta) || meta.nlink() != 1 || meta.len() > 4 * 1024 * 1024 {
            return Err(io::Error::other("unsafe state file"));
        }
        let invalid = || io::Error::other("invalid client state");
        let state: State = serde_json::from_slice(&fs::read(path)?).map_err(|_| invalid())?;
        if !state.credential.valid()
            || state.port == 0
            || state
                .policy
                .as_ref()
                .is_some_and(|p| !p.accepts(&state.credential.device_id, None))
        {
            return Err(invalid());
        }
        Ok(Some(state))
    }
    fn save(&self, state: &State) -> io::Result<()> {
        let temp = NamedTempFile::new_in(&self.0)?;
        let bytes = serde_json::to_vec(state)
            .map_err(|_| io::Error::other("cannot encode client state"))?;
        io::Write::write_all(&mut temp.as_file(), &bytes)?;
        temp.as_file().sync_all()?;
        temp.persist(self.0.join("state.json"))?;
        File::open(&self.0)?.sync_all()
    }
}

#[derive(Debug)]
pub enum SyncError {
    Offline,
    Rejected,
    Local(io::Error),
}
impl From<io::Error> for SyncError {
    fn from(e: io::Error) -> Self {
        Self::Local(e)
    }
}
impl std::fmt::Display for SyncError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Offline => f.write_str("Hub offline or unavailable; keeping local state"),
            Self::Rejected => {
                f.write_str("Rejected unexpected, invalid or stale policy; keeping local state")
            }
            Self::Local(err) => write!(f, "{err}"),
        }
    }
}
impl Store {
    pub fn enroll(&self, port: u16, invite: &str) -> Result<u64, SyncError> {
        let _lock = self.lock()?;
        if port == 0 || self.load()?.is_some() {
            return Err(io::Error::other("invalid port or already enrolled; use sync").into());
        }
        let credential = Hub::new(port).enroll(invite).map_err(|err| match err {
            Error::Denied => io::Error::other("Invitation expired, invalid or already used"),
            Error::Invalid => io::Error::other("Invalid invitation or enrollment response"),
            Error::Offline => {
                io::Error::other("Hub offline or enrollment interrupted; check pairing in Hub")
            }
        })?;
        let state = State {
            port,
            credential,
            policy: None,
            last_sync: 0,
        };
        // Enrollment is single-use. Persist the token even if the first fetch fails.
        self.save(&state)?;
        self.refresh(state, false)
    }
    pub fn sync(&self) -> Result<u64, SyncError> {
        self.sync_format(false)
    }
    /// Explicit website-mode-v1 negotiation, preserving schema-1 storage.
    /// Downloads desired rules only; never sends an applied acknowledgement.
    pub fn sync_website_mode(&self) -> Result<u64, SyncError> {
        self.sync_format(true)
    }
    fn sync_format(&self, website_mode: bool) -> Result<u64, SyncError> {
        let _lock = self.lock()?;
        let state = self
            .load()?
            .ok_or_else(|| io::Error::other("Not enrolled. Run omanest enroll first."))?;
        self.refresh(state, website_mode)
    }
    fn refresh(&self, mut state: State, website_mode: bool) -> Result<u64, SyncError> {
        let hub = Hub::new(state.port);
        let fetched = if website_mode {
            hub.policy_website_mode(&state.credential.token)
        } else {
            hub.policy(&state.credential.token)
        };
        let policy = match fetched {
            Ok(policy) => policy,
            Err(Error::Denied) => {
                fs::remove_file(self.0.join("state.json"))?;
                File::open(&self.0)?.sync_all()?;
                return Err(io::Error::other("Device access revoked or denied. Local enrollment and cache removed; enroll again.").into());
            }
            Err(Error::Offline) => return Err(SyncError::Offline),
            Err(Error::Invalid) => return Err(SyncError::Rejected),
        };
        if !policy.accepts(&state.credential.device_id, state.policy.as_ref()) {
            return Err(SyncError::Rejected);
        }
        let rev = policy.revision;
        state.last_sync = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| io::Error::other("check system clock"))?
            .as_secs();
        state.policy = Some(policy);
        self.save(&state)?;
        Ok(rev)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn reopening_offline_cache_preserves_two_profiles_and_revisions() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("client");
        let device_id = "d".repeat(43);
        let policy: Policy = serde_json::from_value(serde_json::json!({
            "schemaVersion": 1, "deviceId": device_id, "revision": 7,
            "profiles": [
                {"id": "test-a", "revision": 3, "name": "Test A", "layout": "guided",
                 "dailyMinutes": 60, "paused": true, "allowedApps": ["drawing"],
                 "allowedHosts": ["school.example"]},
                {"id": "test-b", "revision": 5, "name": "Test B", "layout": "standard",
                 "dailyMinutes": 90, "paused": false, "allowedApps": ["game"],
                 "allowedHosts": ["games.example"]}
            ]
        }))
        .unwrap();
        let state = State {
            port: 1, // No server or network operation: only existing cache IO.
            credential: Credentials {
                device_id,
                token: "t".repeat(43),
            },
            policy: Some(policy),
            last_sync: 123,
        };
        let expected = serde_json::to_value(&state).unwrap();
        Store::open(dir.clone()).unwrap().save(&state).unwrap();
        let reopened = Store::open(dir).unwrap().load().unwrap().unwrap();
        assert_eq!(serde_json::to_value(reopened).unwrap(), expected);
    }

    #[test]
    fn state_private_and_single_writer() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("client");
        let db = Store::open(dir.clone()).unwrap();
        let lock = db.lock().unwrap();
        assert!(db.lock().is_err());
        drop(lock);
        assert!(db.load().unwrap().is_none());
        db.save(&State {
            port: 8787,
            credential: Credentials {
                device_id: "x".repeat(43),
                token: "y".repeat(43),
            },
            policy: None,
            last_sync: 0,
        })
        .unwrap();
        assert_eq!(db.load().unwrap().unwrap().port, 8787);
        assert_eq!(dir.metadata().unwrap().mode() & 0o777, 0o700);
        let path = dir.join("state.json");
        assert_eq!(path.metadata().unwrap().mode() & 0o777, 0o600);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(db.load().is_err());
        fs::remove_file(&path).unwrap();
        symlink("target", &path).unwrap();
        assert!(db.load().is_err());
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(Store::open(dir).is_err());
    }
}
