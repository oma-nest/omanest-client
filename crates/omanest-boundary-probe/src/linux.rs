//! Linux-only plumbing for the disposable container probe. No installer.
use crate::{Fixture, History, Peer, SessionFacts, request_valid, select, unprivileged_status};
use rustix::fs::{Mode, OFlags, ResolveFlags, openat2};
use std::{
    fs::{self, File},
    io::{self, BufRead, Read, Write},
    net::Shutdown,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{
            fs::{FileTypeExt, MetadataExt},
            net::{UnixListener, UnixStream},
        },
    },
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc::{SyncSender, TrySendError, sync_channel},
    },
    thread,
    time::{Duration, Instant},
};

const SOCKET: &str = "/probe/service.sock";
const LIMIT: u64 = 65536;
const LIFETIME: Duration = Duration::from_secs(120);
fn denied() -> io::Error {
    io::Error::other("TEST ONLY: selection denied; no access granted")
}

fn credentials(stream: &UnixStream) -> io::Result<(libc::ucred, Vec<u32>)> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut size = std::mem::size_of_val(&cred) as libc::socklen_t;
    // SAFETY: valid socket fd and writable ucred buffer of the declared size.
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut size,
        )
    };
    if result != 0 || size as usize != std::mem::size_of_val(&cred) || cred.pid <= 0 {
        return Err(denied());
    }
    let mut groups = [0u32; 32];
    size = std::mem::size_of_val(&groups) as libc::socklen_t;
    // SAFETY: valid socket fd and writable gid buffer of the declared size.
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERGROUPS,
            groups.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if result != 0 || size as usize > std::mem::size_of_val(&groups) || !size.is_multiple_of(4) {
        return Err(denied());
    }
    Ok((cred, groups[..size as usize / 4].to_vec()))
}

fn peer_pidfd(stream: &UnixStream) -> io::Result<OwnedFd> {
    let mut fd: libc::c_int = -1;
    let mut size = std::mem::size_of_val(&fd) as libc::socklen_t;
    // SAFETY: getsockopt writes one newly owned pidfd into the valid int buffer.
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERPIDFD,
            (&mut fd as *mut libc::c_int).cast(),
            &mut size,
        )
    };
    if result != 0 || fd < 0 {
        return Err(denied());
    }
    // SAFETY: successful SO_PEERPIDFD transfers this fresh descriptor to us.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    if size as usize != std::mem::size_of_val(&fd) {
        return Err(denied());
    }
    Ok(owned)
}

fn alive(fd: &OwnedFd) -> bool {
    let mut poll = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one valid pollfd, nonblocking poll; errors and any events deny.
    unsafe { libc::poll(&mut poll, 1, 0) == 0 }
}

fn mapped_processes(fixture: &Fixture) -> io::Result<Vec<(OwnedFd, Peer)>> {
    let mut refs = Vec::new();
    for mapping in &fixture.mappings {
        // SAFETY: pidfd_open takes a numeric PID and zero flags, no pointers.
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, mapping.pid, 0) };
        if raw < 0 {
            return Err(denied());
        }
        // SAFETY: a successful pidfd_open returns a fresh, owned descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(raw as i32) };
        if !alive(&fd) {
            return Err(denied());
        }
        let observed = process(
            &libc::ucred {
                pid: mapping.pid,
                uid: mapping.uid,
                gid: 2400,
            },
            vec![2400],
        )?;
        if !observed.unprivileged
            || observed.start_ticks != mapping.start_ticks
            || observed.session != mapping.session
            || !alive(&fd)
        {
            return Err(denied());
        }
        refs.push((fd, observed));
    }
    Ok(refs)
}

fn process(cred: &libc::ucred, groups: Vec<u32>) -> io::Result<Peer> {
    let proc_text = |name: &str| -> io::Result<String> {
        let file = File::open(format!("/proc/{}/{name}", cred.pid))?;
        if rustix::fs::fstatfs(&file)?.f_type as u64 != 0x9fa0 {
            return Err(denied());
        }
        let mut text = String::new();
        file.take(LIMIT + 1).read_to_string(&mut text)?;
        if text.len() as u64 > LIMIT {
            return Err(denied());
        }
        Ok(text)
    };
    for name in ["uid_map", "gid_map"] {
        if proc_text(name)?.split_whitespace().collect::<Vec<_>>() != ["0", "0", "4294967295"] {
            return Err(denied());
        }
    }
    let status = proc_text("status")?;
    let stat = proc_text("stat")?;
    let start_ticks = stat
        .rsplit_once(')')
        .and_then(|(_, s)| s.split_whitespace().nth(19))
        .and_then(|s| s.parse().ok())
        .ok_or_else(denied)?;
    let sid = stat
        .rsplit_once(')')
        .and_then(|(_, s)| s.split_whitespace().nth(3))
        .and_then(|s| s.parse().ok())
        .filter(|s| *s > 0)
        .ok_or_else(denied)?;
    let session = SessionFacts {
        sid,
        login_uid: proc_text("loginuid")?
            .trim()
            .parse()
            .map_err(|_| denied())?,
        audit_session: proc_text("sessionid")?
            .trim()
            .parse()
            .map_err(|_| denied())?,
    };
    if session.login_uid != u32::MAX && session.login_uid != cred.uid {
        return Err(denied());
    }
    Ok(Peer {
        uid: cred.uid,
        gid: cred.gid,
        pid: cred.pid,
        start_ticks,
        session,
        unprivileged: unprivileged_status(&status, cred.uid, cred.gid, &groups),
        groups,
    })
}

fn directory(path: &str, gid: u32, mode: u32) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_dir() || meta.uid() != 0 || meta.gid() != gid || meta.mode() & 0o7777 != mode {
        return Err(denied());
    }
    Ok(())
}

fn fixture_bytes() -> io::Result<Vec<u8>> {
    protected_bytes("state", "fixture.json", 0o600)
}

fn protected_bytes(parent: &str, name: &str, mode: u32) -> io::Result<Vec<u8>> {
    directory("/", 0, 0o755)?;
    // Fixed immediate children of /. /state and /etc may be explicit test
    // volumes; below their validated descriptors no mount/symlink aliases pass.
    let root = File::open("/")?;
    let dir = File::from(openat2(
        &root,
        parent,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS,
    )?);
    let m = dir.metadata()?;
    if m.uid() != 0
        || m.gid() != 0
        || m.mode() & 0o7777 != if parent == "state" { 0o700 } else { 0o755 }
    {
        return Err(denied());
    }
    let file = File::from(openat2(
        &dir,
        name,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    )?);
    let m = file.metadata()?;
    if !m.is_file()
        || m.uid() != 0
        || m.gid() != 0
        || m.mode() & 0o7777 != mode
        || m.nlink() != 1
        || m.len() > LIMIT
    {
        return Err(denied());
    }
    let mut bytes = Vec::new();
    file.take(LIMIT + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > LIMIT {
        return Err(denied());
    }
    Ok(bytes)
}

#[derive(PartialEq, Eq)]
struct AccountSnapshot {
    pins: Vec<u8>,
    generations: Vec<u8>,
    passwd: Vec<u8>,
    groups: Vec<u8>,
    nss: Vec<u8>,
}
impl AccountSnapshot {
    fn read(fixture: &Fixture) -> io::Result<Self> {
        let s = Self {
            pins: protected_bytes("state", "accounts.json", 0o600)?,
            generations: protected_bytes("state", "account-generations.json", 0o600)?,
            passwd: protected_bytes("etc", "passwd", 0o644)?,
            groups: protected_bytes("etc", "group", 0o644)?,
            nss: protected_bytes("etc", "nsswitch.conf", 0o644)?,
        };
        fn text(bytes: &[u8]) -> io::Result<&str> {
            std::str::from_utf8(bytes).map_err(|_| denied())
        }
        // This bounded probe supports local files ONLY, never LDAP/SSSD/NIS or
        // arbitrary NSS modules. Do not silently use a partial account database.
        let nss = text(&s.nss)?;
        for key in ["passwd", "group", "initgroups"] {
            let rows: Vec<_> = nss
                .lines()
                .filter_map(|l| l.split('#').next()?.split_once(':'))
                .filter(|(name, _)| name.trim() == key)
                .collect();
            if (key != "initgroups" || !rows.is_empty())
                && (rows.len() != 1
                    || rows[0].1.split_whitespace().collect::<Vec<_>>() != ["files"])
            {
                return Err(denied());
            }
        }
        let uids: Vec<_> = fixture.mappings.iter().map(|m| m.uid).collect();
        if !crate::accounts::matches(
            &s.pins,
            &s.generations,
            text(&s.passwd)?,
            text(&s.groups)?,
            &uids,
        ) || !crate::accounts::mapping_matches(&s.pins, &fixture.mappings)
        {
            return Err(denied());
        }
        Ok(s)
    }
}

fn response(
    stream: &mut UnixStream,
    history: &Mutex<History>,
    started: Instant,
) -> io::Result<serde_json::Value> {
    // These credentials are obtained from THIS accepted connection, before parsing bytes.
    let (cred, groups) = credentials(stream)?;
    let pidfd = peer_pidfd(stream)?;
    if !alive(&pidfd) {
        return Err(denied());
    }
    let peer = process(&cred, groups)?;
    let mut request = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(denied)?;
        stream.set_read_timeout(Some(remaining))?;
        let mut buffer = [0; 129];
        let count = stream.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        request.extend_from_slice(&buffer[..count]);
        if request.len() > 128 {
            return Err(denied());
        }
    }
    if !request_valid(&request) || started.elapsed() >= LIFETIME {
        return Err(denied());
    }
    let bytes = fixture_bytes()?;
    let fixture: Fixture = serde_json::from_slice(&bytes).map_err(|_| denied())?;
    let accounts = AccountSnapshot::read(&fixture)?;
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    let selected = select(&fixture, &peer, boot.trim()).ok_or_else(denied)?;
    let mapped = mapped_processes(&fixture)?;
    // Initial socket/file reads precede this lock. Serialize protected-input
    // revalidation, final live-peer/expiry checks and both history anchors.
    // Poison fails closed; an older snapshot cannot commit after a newer one.
    let mut history = history.lock().map_err(|_| denied())?;
    if accounts != AccountSnapshot::read(&fixture)? || bytes != fixture_bytes()? {
        return Err(denied());
    }
    // Exact kernel pidfd prevents /proc PID-reuse races. Privilege drift denies.
    let current = process(&cred, peer.groups.clone())?;
    if !alive(&pidfd)
        || !current.unprivileged
        || current != peer
        || !mapped.iter().all(|(fd, before)| {
            alive(fd)
                && process(
                    &libc::ucred {
                        uid: before.uid,
                        gid: before.gid,
                        pid: before.pid,
                    },
                    before.groups.clone(),
                )
                .is_ok_and(|after| after == *before && after.unprivileged)
        })
        || started.elapsed() >= LIFETIME
    {
        return Err(denied());
    }
    // Commit both volatile anchors only after complete validation, before the
    // worker can write a selection. A failed write retains them.
    if !history.accept(fixture.generation, &bytes, &fixture.policy) {
        return Err(denied());
    }
    Ok(
        serde_json::json!({"test_only":true,"access_granted":false,"applied":false,
        "signed_binding":false,"independent_head_inspected":false,
        "binding_denial":"signed_account_generation_and_head_binding_unavailable",
        "identity_inspection":"matched_external_generation",
        "selection":selected,"label":"TEST ONLY — NOT ENFORCED"}),
    )
}

fn denial() -> serde_json::Value {
    serde_json::json!({"test_only":true,"access_granted":false,"applied":false,
        "signed_binding":false,"independent_head_inspected":false,
        "binding_denial":"signed_account_generation_and_head_binding_unavailable",
        "identity_inspection":"denied",
        "selection":null,"label":"TEST ONLY — selection denied"})
}

struct Worker {
    sender: SyncSender<UnixStream>,
    busy: Arc<AtomicBool>,
}

impl Worker {
    fn start<'scope>(
        scope: &'scope thread::Scope<'scope, '_>,
        history: &'scope Mutex<History>,
        started: Instant,
    ) -> io::Result<Self> {
        // One handoff slot, gated across BOTH handoff and processing. There is
        // never a second request queued behind this UID's active request.
        let (sender, receiver) = sync_channel::<UnixStream>(1);
        let busy = Arc::new(AtomicBool::new(false));
        let active = Arc::clone(&busy);
        thread::Builder::new().spawn_scoped(scope, move || {
            for mut stream in receiver {
                if stream
                    .set_write_timeout(Some(Duration::from_secs(2)))
                    .is_ok()
                {
                    let result =
                        response(&mut stream, history, started).unwrap_or_else(|_| denial());
                    let _ = writeln!(stream, "{result}");
                }
                drop(stream);
                active.store(false, Ordering::Release);
            }
        })?;
        Ok(Self { sender, busy })
    }

    fn dispatch(&self, stream: UnixStream) -> Result<(), UnixStream> {
        if self
            .busy
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            return Err(stream);
        }
        self.sender.try_send(stream).map_err(|error| {
            self.busy.store(false, Ordering::Release);
            match error {
                TrySendError::Full(stream) | TrySendError::Disconnected(stream) => stream,
            }
        })
    }
}

fn reject(mut stream: UnixStream) {
    // Admission never waits for caller bytes or output space. A busy/invalid
    // caller may receive a denial or a closed connection, never a selection.
    if stream.set_nonblocking(true).is_ok() {
        let mut drain = [0; 129];
        let _ = stream.read(&mut drain);
        let _ = writeln!(stream, "{}", denial());
    }
}

pub fn serve() -> io::Result<()> {
    // SAFETY: getuid/geteuid are no-argument credential queries.
    if unsafe { libc::getuid() != 0 || libc::geteuid() != 0 } {
        return Err(denied());
    }
    directory("/", 0, 0o755)?;
    directory("/state", 0, 0o700)?;
    directory("/probe", 2400, 0o2750)?;
    let lock = File::open("/state")?;
    lock.try_lock()?;
    match fs::symlink_metadata(SOCKET) {
        Ok(m)
            if m.file_type().is_socket()
                && m.uid() == 0
                && m.gid() == 2400
                && m.mode() & 0o7777 == 0o660 =>
        {
            fs::remove_file(SOCKET)?
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        _ => return Err(denied()),
    }
    // SAFETY: single-threaded executable sets its restrictive creation mask once.
    unsafe { libc::umask(0o117) };
    let listener = UnixListener::bind(SOCKET)?;
    // SAFETY: valid listening socket; explicitly bound the kernel backlog too.
    if unsafe { libc::listen(listener.as_raw_fd(), 8) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let meta = fs::symlink_metadata(SOCKET)?;
    if meta.uid() != 0 || meta.gid() != 2400 || meta.mode() & 0o7777 != 0o660 {
        return Err(denied());
    }
    let started = Instant::now();
    let history = Mutex::new(History::default());
    thread::scope(|scope| {
        // Exactly two long-lived workers, reserved by kernel UID, not request
        // contents. All process/pin checks still run in response(). No fork.
        let workers = [
            Worker::start(scope, &history, started)?,
            Worker::start(scope, &history, started)?,
        ];
        println!("TEST SERVICE READY");
        io::stdout().flush()?;
        for incoming in listener.incoming() {
            let stream = incoming?;
            let slot = credentials(&stream).ok().and_then(|(cred, groups)| {
                match (cred.uid, cred.gid, groups.as_slice()) {
                    (1001, 2400, [2400]) => Some(0),
                    (1002, 2400, [2400]) => Some(1),
                    _ => None,
                }
            });
            let rejected = match slot {
                Some(index) => workers[index].dispatch(stream).err(),
                None => Some(stream),
            };
            if let Some(stream) = rejected {
                reject(stream);
            }
        }
        Ok(())
    })
}

pub fn client() -> io::Result<()> {
    println!("TEST CLIENT READY");
    io::stdout().flush()?;
    // Persistent test process: provisioned by the root harness through /proc,
    // never by metadata from this UI. No identity/path/env override exists.
    let mut input = io::stdin().lock();
    loop {
        let mut request = Vec::new();
        if input.by_ref().take(129).read_until(b'\n', &mut request)? == 0 {
            return Ok(());
        }
        if request.len() > 128 {
            return Err(denied());
        }
        let mut stream = UnixStream::connect(SOCKET)?;
        stream.set_read_timeout(Some(Duration::from_secs(3)))?;
        stream.set_write_timeout(Some(Duration::from_secs(3)))?;
        stream.write_all(&request)?;
        stream.shutdown(Shutdown::Write)?;
        let mut result = String::new();
        stream.take(LIMIT + 1).read_to_string(&mut result)?;
        if result.len() as u64 > LIMIT || result.is_empty() {
            return Err(denied());
        }
        print!("{result}");
        io::stdout().flush()?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::net::UnixListener};

    #[test]
    fn busy_worker_has_no_waiting_request_and_other_worker_can_respond() {
        let history = Mutex::new(History::default());
        thread::scope(|scope| {
            let started = Instant::now();
            let a = Worker::start(scope, &history, started).unwrap();
            let b = Worker::start(scope, &history, started).unwrap();
            let (mut stalled, accepted) = UnixStream::pair().unwrap();
            stalled.write_all(b"SE").unwrap();
            a.dispatch(accepted).unwrap();
            for _ in 0..32 {
                let (_caller, excess) = UnixStream::pair().unwrap();
                assert!(a.dispatch(excess).is_err());
            }
            let (mut caller, accepted) = UnixStream::pair().unwrap();
            caller
                .set_read_timeout(Some(Duration::from_secs(1)))
                .unwrap();
            caller.write_all(b"invalid\n").unwrap();
            caller.shutdown(Shutdown::Write).unwrap();
            b.dispatch(accepted).unwrap();
            let mut raw = String::new();
            caller.read_to_string(&mut raw).unwrap();
            let result: serde_json::Value = serde_json::from_str(&raw).unwrap();
            assert_eq!(result, denial());
            assert!(started.elapsed() < Duration::from_secs(1));
            assert!(history.try_lock().is_ok());
            // Release the intentionally stalled request; scope joins workers.
            drop(stalled);
        });
    }

    #[test]
    fn credentials_come_from_the_accepted_socket() {
        let directory = std::env::temp_dir().join(format!("boundary-{}", std::process::id()));
        fs::create_dir(&directory).unwrap();
        let path = directory.join("sock");
        let listener = UnixListener::bind(&path).unwrap();
        let _client = UnixStream::connect(&path).unwrap();
        let (accepted, _) = listener.accept().unwrap();
        let (cred, groups) = credentials(&accepted).unwrap();
        let pidfd = peer_pidfd(&accepted).unwrap();
        assert!(alive(&pidfd));
        assert_eq!(cred.pid, std::process::id() as i32);
        // SAFETY: these no-argument libc queries have no memory preconditions.
        assert_eq!(cred.uid, unsafe { libc::getuid() });
        assert_eq!(cred.gid, unsafe { libc::getgid() });
        let status = fs::read_to_string("/proc/self/status").unwrap();
        let expected: Vec<u32> = status
            .lines()
            .find_map(|s| s.strip_prefix("Groups:"))
            .unwrap()
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        assert_eq!(groups, expected);
        fs::remove_file(path).unwrap();
        fs::remove_dir(directory).unwrap();
    }
}
