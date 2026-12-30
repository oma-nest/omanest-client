//! Foreground host component only. Requires separately provisioned test resources.
//! No setup, account creation, service installation, deletion or privilege relaxation.
use crate::{
    contract::{self, Account, History, Process},
    inspection::{self, Snapshot, Source},
    nss::Resolver,
    paths::{Dir, LIMIT, denied},
};
use rustix::fs::{Mode, OFlags, ResolveFlags, openat2};
use std::{
    fs::File,
    io::{self, BufRead, Read, Write},
    net::Shutdown,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{
            fs::{FileTypeExt, MetadataExt},
            net::{UnixListener, UnixStream},
        },
    },
    thread,
    time::{Duration, Instant},
};
const LIFETIME: Duration = Duration::from_secs(120);
const REQUEST: Duration = Duration::from_secs(2);

fn text(bytes: &[u8]) -> io::Result<&str> {
    std::str::from_utf8(bytes).map_err(|_| denied())
}
fn bounded(mut file: File) -> io::Result<String> {
    let mut s = String::new();
    (&mut file).take(LIMIT + 1).read_to_string(&mut s)?;
    if s.len() as u64 > LIMIT {
        return Err(denied());
    }
    Ok(s)
}
fn proc_root() -> io::Result<File> {
    let root = File::from(openat2(
        rustix::fs::CWD,
        "/proc",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )?);
    if rustix::fs::fstatfs(&root)?.f_type as u64 != 0x9fa0 {
        return Err(denied());
    }
    Ok(root)
}
fn proc_read(parent: &File, name: &str) -> io::Result<String> {
    bounded(File::from(openat2(
        parent,
        name,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    )?))
}
fn proc_dir(pid: i32) -> io::Result<File> {
    if pid <= 0 {
        return Err(denied());
    }
    Ok(File::from(openat2(
        proc_root()?,
        pid.to_string(),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    )?))
}
fn one_thread() -> io::Result<()> {
    let p = proc_dir(std::process::id() as i32)?;
    let s = proc_read(&p, "status")?;
    if s.lines()
        .filter_map(|l| l.strip_prefix("Threads:"))
        .map(str::trim)
        .collect::<Vec<_>>()
        != ["1"]
    {
        return Err(denied());
    }
    Ok(())
}
fn mount_id(file: &File) -> io::Result<u64> {
    let s = rustix::fs::statx(
        file,
        "",
        rustix::fs::AtFlags::EMPTY_PATH,
        rustix::fs::StatxFlags::MNT_ID,
    )?;
    if s.stx_mask & rustix::fs::StatxFlags::MNT_ID.bits() == 0 {
        return Err(denied());
    }
    Ok(s.stx_mnt_id)
}
fn run_directory(root: &Dir) -> io::Result<Dir> {
    let run = root.child("run", 0, 0, 0o755, true)?;
    // /run is the only allowed project-path mount crossing.
    if rustix::fs::fstatfs(&run.file)?.f_type as u64 != 0x01021994 {
        return Err(denied());
    }
    let metadata = run.file.metadata()?;
    let device = format!(
        "{}:{}",
        libc::major(metadata.dev()),
        libc::minor(metadata.dev())
    );
    let info = proc_read(&proc_dir(std::process::id() as i32)?, "mountinfo")?;
    if !contract::run_mount_matches(&info, mount_id(&run.file)?, mount_id(&root.file)?, &device) {
        return Err(denied());
    }
    Ok(run)
}
struct Layout {
    dirs: Vec<Dir>,
    state: Dir,
    etc: Dir,
    run: Dir,
}
impl Layout {
    fn open() -> io::Result<Self> {
        let root = Dir::root()?;
        let var = root.child("var", 0, 0, 0o755, false)?;
        let lib = var.child("lib", 0, 0, 0o755, false)?;
        let base = lib.child("omanest-host-probe-240", 0, 0, 0o711, false)?;
        let state = base.child("state", 0, 0, 0o700, false)?;
        let a = base.child("home-a", 1001, 2400, 0o700, false)?;
        let b = base.child("home-b", 1002, 2400, 0o700, false)?;
        let etc = root.child("etc", 0, 0, 0o755, false)?;
        let runtime = run_directory(&root)?;
        let run = runtime.child("omanest-host-probe-240", 0, 2400, 0o2750, false)?;
        Ok(Self {
            dirs: vec![root, var, lib, base, a, b, runtime],
            state,
            etc,
            run,
        })
    }
    fn identities(&self) -> io::Result<Vec<(u64, u64, u64)>> {
        self.dirs
            .iter()
            .chain([&self.state, &self.etc, &self.run])
            .map(|d| {
                let (dev, ino) = d.identity()?;
                Ok((dev, ino, mount_id(&d.file)?))
            })
            .collect()
    }
    fn current(&self) -> io::Result<()> {
        if self.identities()? != Self::open()?.identities()? {
            return Err(denied());
        }
        Ok(())
    }
    fn snapshot(&self) -> io::Result<Snapshot> {
        self.current()?;
        let s = Snapshot {
            fixture: self.state.read("fixture.json", 0o600)?,
            passwd: self.etc.read("passwd", 0o644)?,
            group: self.etc.read("group", 0o644)?,
            nss: self.etc.read("nsswitch.conf", 0o644)?,
        };
        self.current()?;
        Ok(s)
    }
}
fn library_file() -> io::Result<File> {
    let root = Dir::root()?;
    let usr = root.child("usr", 0, 0, 0o755, false)?;
    let lib = usr.child("lib", 0, 0, 0o755, false)?;
    let f = lib.open("libnss_systemd.so.2", false, false)?;
    let m = f.metadata()?;
    if !m.is_file()
        || m.uid() != 0
        || m.gid() != 0
        || m.nlink() != 1
        || !matches!(m.mode() & 0o7777, 0o644 | 0o755)
        || m.len() > 16 * 1024 * 1024
    {
        return Err(denied());
    }
    Ok(f)
}
fn nss_child(snapshot: &Snapshot) -> io::Result<()> {
    // A new helper for every observation avoids retaining libc/NSS caches across
    // requests. Parent never loads NSS, remains single-threaded, and bounds helper
    // time. No shell, external executable, identity registration or environment.
    one_thread()?;
    let library = library_file()?;
    let (mut parent, mut child) = UnixStream::pair()?;
    parent.set_read_timeout(Some(REQUEST))?;
    // SAFETY: this standalone executable is single-threaded; child never returns
    // to the caller and exits via _exit, without running inherited destructors.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(io::Error::last_os_error());
    }
    if pid == 0 {
        drop(parent);
        // SAFETY: isolated single-threaded child, no environment borrows exist.
        unsafe { libc::clearenv() };
        let valid = (|| -> io::Result<bool> {
            let mut resolver = Resolver::open()?;
            let m = library.metadata()?;
            let now = library_file()?.metadata()?;
            if m.dev() != now.dev()
                || m.ino() != now.ino()
                || m.len() != now.len()
                || m.ctime() != now.ctime()
                || m.ctime_nsec() != now.ctime_nsec()
            {
                return Err(denied());
            }
            Ok(contract::nss_matches(
                text(&snapshot.nss)?,
                text(&snapshot.passwd)?,
                text(&snapshot.group)?,
                &mut resolver,
            ))
        })()
        .unwrap_or(false);
        let _ = child.write_all(&[u8::from(valid)]);
        // SAFETY: terminate only this helper without inherited Rust cleanup.
        unsafe { libc::_exit(if valid { 0 } else { 1 }) };
    }
    drop(child);
    let deadline = Instant::now() + REQUEST;
    let mut byte = [0];
    let read = parent.read_exact(&mut byte);
    let mut status = 0;
    loop {
        // SAFETY: owned unreaped child PID; writable status and no blocking wait.
        let result = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        if result == pid {
            return if read.is_ok()
                && byte == [1]
                && libc::WIFEXITED(status)
                && libc::WEXITSTATUS(status) == 0
            {
                Ok(())
            } else {
                Err(denied())
            };
        }
        if result < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return Err(denied());
        }
        if Instant::now() >= deadline {
            // SAFETY: unreaped child cannot have its PID reused. Never kill a peer.
            unsafe { libc::kill(pid, libc::SIGKILL) };
            loop {
                // SAFETY: reap the owned killed child; retry only interrupted wait.
                let r = unsafe { libc::waitpid(pid, &mut status, 0) };
                if r == pid
                    || (r < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted)
                {
                    break;
                }
            }
            return Err(denied());
        }
        thread::sleep(Duration::from_millis(5));
    }
}

fn alive(fd: &OwnedFd) -> bool {
    let mut p = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one valid pollfd and nonblocking poll.
    unsafe { libc::poll(&mut p, 1, 0) == 0 }
}
fn pidfd(pid: i32) -> io::Result<OwnedFd> {
    if pid <= 0 {
        return Err(denied());
    }
    // SAFETY: numeric pidfd_open syscall with zero flags, no pointers.
    let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    if raw < 0 {
        return Err(denied());
    }
    // SAFETY: syscall returned a fresh owned descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(raw as i32) })
}
fn credentials(s: &UnixStream) -> io::Result<(libc::ucred, Vec<u32>, OwnedFd)> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut size = std::mem::size_of_val(&cred) as libc::socklen_t;
    // SAFETY: accepted socket and writable ucred buffer of declared size.
    if unsafe {
        libc::getsockopt(
            s.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut size,
        )
    } != 0
        || size as usize != std::mem::size_of_val(&cred)
        || cred.pid <= 0
    {
        return Err(denied());
    }
    let mut groups = [0u32; 32];
    size = std::mem::size_of_val(&groups) as _;
    // SAFETY: accepted socket and writable group buffer of declared capacity.
    if unsafe {
        libc::getsockopt(
            s.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERGROUPS,
            groups.as_mut_ptr().cast(),
            &mut size,
        )
    } != 0
        || size as usize > std::mem::size_of_val(&groups)
        || !size.is_multiple_of(4)
    {
        return Err(denied());
    }
    let groups = groups[..size as usize / 4].to_vec();
    let mut fd: i32 = -1;
    size = std::mem::size_of_val(&fd) as _;
    // SAFETY: SO_PEERPIDFD transfers a fresh descriptor to this int buffer.
    if unsafe {
        libc::getsockopt(
            s.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERPIDFD,
            (&mut fd as *mut i32).cast(),
            &mut size,
        )
    } != 0
        || fd < 0
    {
        return Err(denied());
    }
    // SAFETY: successful SO_PEERPIDFD returned an owned descriptor.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    if size as usize != std::mem::size_of::<i32>() || !alive(&fd) {
        return Err(denied());
    }
    Ok((cred, groups, fd))
}
fn process_once(pid: i32, uid: u32) -> io::Result<Process> {
    let dir = proc_dir(pid)?;
    for name in ["uid_map", "gid_map"] {
        if proc_read(&dir, name)?
            .split_whitespace()
            .collect::<Vec<_>>()
            != ["0", "0", "4294967295"]
        {
            return Err(denied());
        }
    }
    for name in ["user", "mnt", "pid"] {
        // Intentional procfs namespace magic links, anchored at retained process
        // descriptors; these are not configuration-path traversal exceptions.
        let namespace =
            File::open(format!("/proc/self/fd/{}/ns/{name}", dir.as_raw_fd()))?.metadata()?;
        let ours = File::open(format!("/proc/self/ns/{name}"))?.metadata()?;
        if namespace.dev() != ours.dev() || namespace.ino() != ours.ino() {
            return Err(denied());
        }
    }
    let status = proc_read(&dir, "status")?;
    let stat = proc_read(&dir, "stat")?;
    let (_, tail) = stat.rsplit_once(')').ok_or_else(denied)?;
    let fields: Vec<_> = tail.split_whitespace().collect();
    let p = Process {
        uid,
        pid,
        start_ticks: fields
            .get(19)
            .and_then(|s| s.parse().ok())
            .ok_or_else(denied)?,
        sid: fields
            .get(3)
            .and_then(|s| s.parse().ok())
            .ok_or_else(denied)?,
        login_uid: proc_read(&dir, "loginuid")?
            .trim()
            .parse()
            .map_err(|_| denied())?,
        audit_session: proc_read(&dir, "sessionid")?
            .trim()
            .parse()
            .map_err(|_| denied())?,
        confined: contract::status_confined(&status, uid),
    };
    if !p.confined {
        return Err(denied());
    }
    Ok(p)
}
fn process(pid: i32, uid: u32) -> io::Result<Process> {
    let before = process_once(pid, uid)?;
    if process_once(pid, uid)? != before {
        return Err(denied());
    }
    Ok(before)
}
fn socket_identity(run: &Dir) -> io::Result<(u64, u64)> {
    // O_PATH can inspect a socket without connecting; NO_XDEV also rejects
    // bind-mounted socket aliases even when device/inode would match.
    let fd = File::from(openat2(
        &run.file,
        "service.sock",
        OFlags::PATH | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    )?);
    let m = fd.metadata()?;
    if !m.file_type().is_socket()
        || m.uid() != 0
        || m.gid() != 2400
        || m.mode() & 0o7777 != 0o660
        || m.nlink() != 1
    {
        return Err(denied());
    }
    Ok((m.dev(), m.ino()))
}
fn request(stream: &mut UnixStream) -> io::Result<()> {
    let deadline = Instant::now() + REQUEST;
    let mut bytes = Vec::new();
    loop {
        stream.set_read_timeout(Some(
            deadline
                .checked_duration_since(Instant::now())
                .ok_or_else(denied)?,
        ))?;
        let mut buffer = [0; 129];
        let n = stream.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        bytes.extend_from_slice(&buffer[..n]);
        if bytes.len() > 128 {
            return Err(denied());
        }
    }
    if bytes != b"SELECT\n" {
        return Err(denied());
    }
    Ok(())
}
fn response(
    stream: &mut UnixStream,
    layout: &Layout,
    socket: (u64, u64),
    started: Instant,
    history: &mut History,
) -> io::Result<serde_json::Value> {
    let (cred, groups, peer_fd) = credentials(stream)?;
    if !matches!(cred.uid, 1001 | 1002) || cred.gid != 2400 || groups != [2400] {
        return Err(denied());
    }
    let peer = process(cred.pid, cred.uid)?;
    request(stream)?;
    let mut source = HostSource {
        layout,
        socket,
        started,
        cred,
        peer_fd,
        pins: Vec::new(),
    };
    inspection::run(&mut source, &peer, history).ok_or_else(denied)
}
struct HostSource<'a> {
    layout: &'a Layout,
    socket: (u64, u64),
    started: Instant,
    cred: libc::ucred,
    peer_fd: OwnedFd,
    pins: Vec<OwnedFd>,
}
impl Source for HostSource<'_> {
    fn snapshot(&mut self) -> Option<Snapshot> {
        self.layout.snapshot().ok()
    }
    fn boot(&self) -> Option<String> {
        proc_read(&proc_root().ok()?, "sys/kernel/random/boot_id").ok()
    }
    fn pin(&mut self, accounts: &[Account]) -> Option<Vec<Process>> {
        let mut processes = Vec::new();
        for a in accounts {
            let fd = pidfd(a.process.pid).ok()?;
            if !alive(&fd) {
                return None;
            }
            processes.push(process(a.process.pid, a.uid).ok()?);
            self.pins.push(fd);
        }
        Some(processes)
    }
    fn nss(&mut self, snapshot: &Snapshot) -> bool {
        nss_child(snapshot).is_ok()
    }
    fn current(&self, peer: &Process, processes: &[Process]) -> bool {
        if socket_identity(&self.layout.run).ok() != Some(self.socket)
            || !alive(&self.peer_fd)
            || process(self.cred.pid, self.cred.uid).ok().as_ref() != Some(peer)
            || self.pins.len() != processes.len()
        {
            return false;
        }
        for (fd, p) in self.pins.iter().zip(processes) {
            if !alive(fd) || process(p.pid, p.uid).ok().as_ref() != Some(p) || !alive(fd) {
                return false;
            }
        }
        alive(&self.peer_fd)
    }
    fn expired(&self) -> bool {
        self.started.elapsed() >= LIFETIME
    }
}

pub(crate) fn serve() -> io::Result<()> {
    // SAFETY: no-argument credential queries. No setuid or capability changes.
    if unsafe {
        libc::getuid() != 0 || libc::geteuid() != 0 || libc::getgid() != 0 || libc::getegid() != 0
    } {
        return Err(denied());
    }
    one_thread()?;
    let layout = Layout::open()?;
    layout.run.file.try_lock()?;
    // Binding is exclusive. A stale socket or ANY existing object stops startup.
    // No unlink/cleanup exists: ownership of a pathname is not creation evidence.
    match std::fs::symlink_metadata(layout.run.fd_path("service.sock")) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        _ => return Err(denied()),
    }
    // SAFETY: standalone single-threaded test executable sets restrictive mask.
    unsafe { libc::umask(0o117) };
    let listener = UnixListener::bind(layout.run.fd_path("service.sock"))?;
    let socket = socket_identity(&layout.run)?;
    // SAFETY: live listening socket; bounded kernel backlog.
    if unsafe { libc::listen(listener.as_raw_fd(), 8) } != 0 {
        return Err(denied());
    }
    listener.set_nonblocking(true)?;
    layout.current()?;
    println!("TEST ONLY HOST PROBE READY — NOT ENFORCED");
    io::stdout().flush()?;
    let started = Instant::now();
    let mut history = History::default();
    while started.elapsed() < LIFETIME {
        match listener.accept() {
            Ok((mut stream, _)) => {
                stream.set_write_timeout(Some(REQUEST))?;
                let result = response(&mut stream, &layout, socket, started, &mut history)
                    .unwrap_or_else(|_| contract::report(None));
                let _ = writeln!(stream, "{result}");
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(10))
            }
            Err(_) => return Err(denied()),
        }
    }
    Ok(())
}

pub(crate) fn client() -> io::Result<()> {
    // SAFETY: no-argument credential queries.
    let uid = unsafe { libc::getuid() };
    if !matches!(uid, 1001 | 1002) || unsafe { libc::geteuid() != uid } {
        return Err(denied());
    }
    process(std::process::id() as i32, uid)?;
    let root = Dir::root()?;
    let runtime = run_directory(&root)?;
    let run = runtime.child("omanest-host-probe-240", 0, 2400, 0o2750, false)?;
    println!("TEST ONLY HOST CLIENT READY — NOT ENFORCED");
    io::stdout().flush()?;
    let mut input = io::stdin().lock();
    loop {
        let mut bytes = Vec::new();
        if input.by_ref().take(129).read_until(b'\n', &mut bytes)? == 0 {
            return Ok(());
        }
        if bytes != b"SELECT\n" {
            return Err(denied());
        }
        let before = socket_identity(&run)?;
        let mut stream = UnixStream::connect(run.fd_path("service.sock"))?;
        let (server, _, fd) = credentials(&stream)?;
        if server.uid != 0 || server.gid != 0 {
            return Err(denied());
        }
        stream.set_read_timeout(Some(Duration::from_secs(7)))?;
        stream.set_write_timeout(Some(REQUEST))?;
        stream.write_all(&bytes)?;
        stream.shutdown(Shutdown::Write)?;
        let mut reply = Vec::new();
        stream.take(LIMIT + 1).read_to_end(&mut reply)?;
        if reply.len() as u64 > LIMIT || socket_identity(&run)? != before || !alive(&fd) {
            return Err(denied());
        }
        let value: serde_json::Value = serde_json::from_slice(&reply).map_err(|_| denied())?;
        for key in [
            "access_granted",
            "applied",
            "real_login_supported",
            "signed_binding",
            "independent_head_inspected",
            "systemd_home_enumeration_complete",
        ] {
            if value[key] != false {
                return Err(denied());
            }
        }
        if value["test_only"] != true || value["mode"] != "host-probe-240" {
            return Err(denied());
        }
        println!("{value}");
        io::stdout().flush()?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn linux_kernel_socket_identity_and_pidfd_require_no_privilege() {
        let (mut caller, mut accepted) = UnixStream::pair().unwrap();
        let (cred, _, fd) = credentials(&accepted).unwrap();
        assert_eq!(cred.pid, std::process::id() as i32);
        assert!(alive(&fd));
        caller.write_all(b"SELECT\n").unwrap();
        caller.shutdown(Shutdown::Write).unwrap();
        request(&mut accepted).unwrap();
    }
    #[test]
    fn malformed_or_claimed_identity_request_denies() {
        for bytes in [
            b"SELECT 1002\n".as_slice(),
            b"UPDATE\n",
            b"SELECT\nuid=1002",
            b"",
        ] {
            let (mut caller, mut accepted) = UnixStream::pair().unwrap();
            caller.write_all(bytes).unwrap();
            caller.shutdown(Shutdown::Write).unwrap();
            assert!(request(&mut accepted).is_err());
        }
    }
    #[test]
    fn unprivileged_process_and_service_deny_without_provisioning() {
        // Numeric container identity only; no account is created for this test.
        assert_ne!(unsafe { libc::geteuid() }, 0, "run as an unprivileged UID");
        assert!(serve().is_err());
        assert!(client().is_err());
        assert!(process(std::process::id() as i32, 1001).is_err());
        assert!(pidfd(0).is_err());
        assert!(proc_dir(0).is_err());
    }

    #[test]
    fn kernel_api_denials_fail_closed() {
        const CHILD: &str = "OMANEST_HOST_PROBE_TEST_DENIAL";
        if let Ok(case) = std::env::var(CHILD) {
            // Test-process-only seccomp filter: exercise real syscall errors,
            // without changing host policy, privileges, accounts or mounts.
            let (syscall, option, errno) = match case.as_str() {
                "openat2" => (libc::SYS_openat2, None, libc::ENOSYS),
                "pidfd_open" => (libc::SYS_pidfd_open, None, libc::EPERM),
                "peer_groups" => (
                    libc::SYS_getsockopt,
                    Some(libc::SO_PEERGROUPS),
                    libc::ENOPROTOOPT,
                ),
                "peer_pidfd" => (
                    libc::SYS_getsockopt,
                    Some(libc::SO_PEERPIDFD),
                    libc::ENOPROTOOPT,
                ),
                _ => panic!("unknown denial case"),
            };
            let stmt = |code, k| libc::sock_filter {
                code,
                jt: 0,
                jf: 0,
                k,
            };
            let jump = |k, jf| libc::sock_filter {
                code: 0x15,
                jt: 0,
                jf,
                k,
            };
            // seccomp_data: syscall number at offset 0, args[2] at offset 32.
            let mut filter = vec![
                stmt(0x20, 0),
                jump(syscall as u32, if option.is_some() { 3 } else { 1 }),
            ];
            if let Some(option) = option {
                filter.extend([stmt(0x20, 32), jump(option as u32, 1)]);
            }
            filter.extend([
                stmt(0x06, 0x00050000 | errno as u32),
                stmt(0x06, 0x7fff0000),
            ]);
            let program = libc::sock_fprog {
                len: filter.len() as u16,
                filter: filter.as_mut_ptr(),
            };
            // SAFETY: applies only to this disposable test subprocess; live BPF
            // buffer and correct prctl arguments. No privilege elevation.
            unsafe {
                assert_eq!(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), 0);
                assert_eq!(libc::prctl(libc::PR_SET_SECCOMP, 2, &program), 0);
            }
            match case.as_str() {
                "openat2" => assert!(proc_root().is_err()),
                "pidfd_open" => assert!(pidfd(std::process::id() as i32).is_err()),
                _ => {
                    let (_, accepted) = UnixStream::pair().unwrap();
                    assert!(credentials(&accepted).is_err());
                }
            }
            return;
        }
        for case in ["openat2", "pidfd_open", "peer_groups", "peer_pidfd"] {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "linux::tests::kernel_api_denials_fail_closed",
                    "--nocapture",
                ])
                .env(CHILD, case)
                .status()
                .unwrap();
            assert!(status.success(), "{case}");
        }
    }
}
