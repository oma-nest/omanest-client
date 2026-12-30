//! Linux protected service inspection only. No provisioning or access decisions.
//!
//! Configuration must be an existing root-owned 0600 file in a root-owned 0700
//! directory. Roots must already exist, be root-owned 0700, and be nonnested.
//! All ancestors must be root-owned and not group/other writable (no sticky-dir
//! exception). Only ext4, XFS and overlay on the root mount are supported here;
//! mount crossings, including bind aliases, fail closed through openat2.
//! Root ownership does not protect against privileged restore or compromise.
//!
//! This library neither starts a service nor creates a head. An independently
//! provisioned current head is required; no production provisioner is supplied.
//! Every call requires a protected caller time assessment. That assertion is
//! NOT a trusted clock. Inspection may finish a recognized journal transition.
use super::*;
use rustix::fs::{ResolveFlags, fstatfs, openat2};
use std::path::PathBuf;

pub use super::Token as InspectionToken;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigPin {
    signer: String,
    key_epoch: u64,
    public_key: [u8; 32],
}
impl From<ConfigPin> for AuthorityPin {
    fn from(p: ConfigPin) -> Self {
        Self {
            signer: p.signer,
            key_epoch: p.key_epoch,
            public_key: p.public_key,
        }
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Configuration {
    version: u32,
    service_uid: u32,
    device_id: String,
    policy_authority: ConfigPin,
    approval_authority: ConfigPin,
    head_root: PathBuf,
    snapshot_root: PathBuf,
}

/// A locked inspection-only store, not an authorization or account resolver.
/// No fixture bootstrap, default roots, environment overrides or Trusted* adapter.
/// Linux only; unsupported kernel/filesystem/identity configurations deny.
pub struct InspectionStore {
    core: Store,
    configuration: PathBuf,
    configuration_bytes: Vec<u8>,
    head_root: PathBuf,
    snapshot_root: PathBuf,
}
impl InspectionStore {
    /// Load explicit protected configuration and require an existing valid head.
    /// This does not inspect a snapshot or attest to independent backup policy.
    pub fn open(configuration: &Path) -> Result<Self> {
        service_process()?;
        let bytes = configuration_bytes(configuration)?;
        let c: Configuration = serde_json::from_slice(&bytes).map_err(|_| deny())?;
        if c.version != 1
            || c.service_uid != 0
            || c.head_root.starts_with(&c.snapshot_root)
            || c.snapshot_root.starts_with(&c.head_root)
        {
            return Err(deny());
        }
        let head = protected_directory(&c.head_root, true)?;
        let snapshot = protected_directory(&c.snapshot_root, true)?;
        if identity(&head)? == identity(&snapshot)? {
            return Err(deny());
        }
        // Locks live for the handle's lifetime, on the validated directory inodes.
        head.try_lock().map_err(|_| deny())?;
        snapshot.try_lock().map_err(|_| deny())?;
        let verifier = Verifier::from_protected_configuration(
            c.device_id,
            c.policy_authority.into(),
            c.approval_authority.into(),
        )
        .map_err(|_| deny())?;
        let core = Store {
            head,
            snapshot,
            verifier,
            now: 0,
            fault: Fault::default(),
        };
        core.journal()?;
        Ok(Self {
            core,
            configuration: configuration.to_path_buf(),
            configuration_bytes: bytes,
            head_root: c.head_root,
            snapshot_root: c.snapshot_root,
        })
    }

    /// Reverify signatures, time, provenance and current independent head.
    /// May complete only the core's recognized prepared publication states.
    pub fn inspect(
        &mut self,
        clock: ClockAssessment,
    ) -> Result<(InspectionToken, VerifiedStructure)> {
        self.validate(clock)?;
        self.core.inspect()
    }

    /// Conditional update from verified structure, reverified using this store's
    /// configuration and this call's time. Requires a currently valid old pair.
    /// The returned token is only a CAS version, never an access credential.
    pub fn update(
        &mut self,
        expected: &InspectionToken,
        value: &VerifiedStructure,
        clock: ClockAssessment,
    ) -> Result<InspectionToken> {
        self.validate(clock)?;
        self.core.update(expected, value.exact_envelope_bytes())
    }

    fn validate(&mut self, clock: ClockAssessment) -> Result<()> {
        service_process()?;
        if configuration_bytes(&self.configuration)? != self.configuration_bytes
            || identity(&protected_directory(&self.head_root, true)?)? != identity(&self.core.head)?
            || identity(&protected_directory(&self.snapshot_root, true)?)?
                != identity(&self.core.snapshot)?
        {
            return Err(deny());
        }
        let ClockAssessment::Known { unix_seconds } = clock else {
            return Err(deny());
        };
        if unix_seconds == 0 {
            return Err(deny());
        }
        self.core.now = unix_seconds;
        Ok(())
    }
}
fn identity(file: &File) -> Result<(u64, u64)> {
    let m = file.metadata()?;
    Ok((m.dev(), m.ino()))
}
fn safe_ancestor(file: &File) -> Result<()> {
    let m = file.metadata()?;
    if !m.is_dir() || m.uid() != 0 || m.mode() & 0o022 != 0 {
        return Err(deny());
    }
    Ok(())
}
fn protected_directory(path: &Path, private_root: bool) -> Result<File> {
    // Reject lexical aliases too, including redundant '/', '.', '..', trailing '/'.
    let text = path.to_str().ok_or_else(deny)?;
    if !text.starts_with('/')
        || text == "/"
        || text[1..]
            .split('/')
            .any(|c| c.is_empty() || c == "." || c == "..")
    {
        return Err(deny());
    }
    let mut dir = File::open("/")?;
    safe_ancestor(&dir)?;
    // Linux UAPI filesystem magic values: ext4, XFS, overlay. tmpfs is not durable.
    if !matches!(
        fstatfs(&dir)?.f_type as u64,
        0xef53 | 0x58465342 | 0x794c7630
    ) {
        return Err(deny());
    }
    for name in text[1..].split('/') {
        dir = File::from(openat2(
            &dir,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
        )?);
        safe_ancestor(&dir)?;
    }
    if private_root && !private(&dir.metadata()?, true) {
        return Err(deny());
    }
    Ok(dir)
}
fn configuration_bytes(path: &Path) -> Result<Vec<u8>> {
    let parent = path.parent().ok_or_else(deny)?;
    let name = path.file_name().and_then(|n| n.to_str()).ok_or_else(deny)?;
    // Validate the full lexical spelling, not just Path's normalized components.
    if parent.join(name).as_os_str() != path.as_os_str() {
        return Err(deny());
    }
    let dir = protected_directory(parent, true)?;
    // NO_XDEV also excludes file bind mounts. The shared reader checks type,
    // owner, mode, link count and size on the opened descriptor.
    let file = File::from(openat2(
        &dir,
        name,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    )?);
    if !private(&file.metadata()?, false) {
        return Err(deny());
    }
    let mut bytes = Vec::new();
    file.take(LIMIT + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > LIMIT {
        return Err(deny());
    }
    Ok(bytes)
}
fn service_process() -> Result<()> {
    if rustix::process::geteuid().as_raw() != 0
        || rustix::process::getuid().as_raw() != 0
        || rustix::process::getegid().as_raw() != 0
        || rustix::process::getgid().as_raw() != 0
    {
        return Err(deny());
    }
    // Per-thread saved/filesystem IDs matter too. Require actual procfs; reject
    // mapped user namespaces and tracing. No environment-supplied identity.
    let proc_text = |name: &str| -> Result<String> {
        let file = File::open(format!("/proc/thread-self/{name}"))?;
        if fstatfs(&file)?.f_type as u64 != 0x9fa0 {
            return Err(deny());
        }
        let mut text = String::new();
        file.take(65537).read_to_string(&mut text)?;
        if text.len() > 65536 {
            return Err(deny());
        }
        Ok(text)
    };
    for name in ["uid_map", "gid_map"] {
        if proc_text(name)?.split_whitespace().collect::<Vec<_>>() != ["0", "0", "4294967295"] {
            return Err(deny());
        }
    }
    let status = proc_text("status")?;
    for (field, expected) in [
        ("Uid:", vec!["0"; 4]),
        ("Gid:", vec!["0"; 4]),
        ("TracerPid:", vec!["0"]),
    ] {
        let rows = status
            .lines()
            .filter(|l| l.starts_with(field))
            .collect::<Vec<_>>();
        if rows.len() != 1 || rows[0].split_whitespace().skip(1).collect::<Vec<_>>() != expected {
            return Err(deny());
        }
    }
    if rustix::process::getgroups()?
        .iter()
        .any(|g| g.as_raw() != 0)
    {
        return Err(deny());
    }
    Ok(())
}

#[cfg(test)]
mod tests;
