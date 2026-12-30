//! Retained, component-relative descriptors; production paths have no overrides.
use std::{
    fs::{File, Metadata},
    io::{self, Read},
    os::{fd::AsRawFd, unix::fs::MetadataExt},
};
pub(crate) const LIMIT: u64 = 65536;
pub(crate) fn denied() -> io::Error {
    io::Error::other("TEST ONLY host probe denied; no access granted")
}
pub(crate) struct Dir {
    pub file: File,
}
fn same(a: &Metadata, b: &Metadata) -> bool {
    a.dev() == b.dev()
        && a.ino() == b.ino()
        && a.uid() == b.uid()
        && a.gid() == b.gid()
        && a.mode() == b.mode()
        && a.nlink() == b.nlink()
        && a.len() == b.len()
        && a.mtime() == b.mtime()
        && a.mtime_nsec() == b.mtime_nsec()
        && a.ctime() == b.ctime()
        && a.ctime_nsec() == b.ctime_nsec()
}
fn check(m: &Metadata, uid: u32, gid: u32, mode: u32, dir: bool) -> io::Result<()> {
    if m.uid() != uid
        || m.gid() != gid
        || m.mode() & 0o7777 != mode
        || if dir {
            !m.is_dir()
        } else {
            !m.is_file() || m.nlink() != 1 || m.len() > LIMIT
        }
    {
        return Err(denied());
    }
    Ok(())
}
impl Dir {
    fn checked(file: File, uid: u32, gid: u32, mode: u32) -> io::Result<Self> {
        check(&file.metadata()?, uid, gid, mode, true)?;
        Ok(Self { file })
    }
    pub fn root() -> io::Result<Self> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open("/")?;
        Self::checked(file, 0, 0, 0o555)
    }
    pub(crate) fn open(&self, name: &str, directory: bool, cross_mount: bool) -> io::Result<File> {
        if name.is_empty()
            || name == "."
            || name == ".."
            || name.contains('/')
            || name.contains('\0')
        {
            return Err(denied());
        }
        #[cfg(target_os = "linux")]
        {
            use rustix::fs::{Mode, OFlags, ResolveFlags, openat2};
            let flags = OFlags::RDONLY
                | OFlags::CLOEXEC
                | OFlags::NONBLOCK
                | if directory {
                    OFlags::DIRECTORY
                } else {
                    OFlags::empty()
                };
            let resolve = ResolveFlags::BENEATH
                | ResolveFlags::NO_SYMLINKS
                | if cross_mount {
                    ResolveFlags::empty()
                } else {
                    ResolveFlags::NO_XDEV
                };
            Ok(File::from(openat2(
                &self.file,
                name,
                flags,
                Mode::empty(),
                resolve,
            )?))
        }
        #[cfg(not(target_os = "linux"))]
        {
            // Portable fixture tests only; production entry points are Linux-only.
            let name = std::ffi::CString::new(name).map_err(|_| denied())?;
            let flags = libc::O_RDONLY
                | libc::O_CLOEXEC
                | libc::O_NOFOLLOW
                | libc::O_NONBLOCK
                | if directory { libc::O_DIRECTORY } else { 0 };
            // SAFETY: retained directory fd, validated single component, no creation.
            let fd = unsafe { libc::openat(self.file.as_raw_fd(), name.as_ptr(), flags) };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: openat returned a fresh owned descriptor.
            let file = unsafe { File::from_raw_fd(fd) };
            if !cross_mount && file.metadata()?.dev() != self.file.metadata()?.dev() {
                return Err(denied());
            }
            Ok(file)
        }
    }
    pub fn child(
        &self,
        name: &str,
        uid: u32,
        gid: u32,
        mode: u32,
        cross_mount: bool,
    ) -> io::Result<Self> {
        Self::checked(self.open(name, true, cross_mount)?, uid, gid, mode)
    }
    pub fn read(&self, name: &str, mode: u32) -> io::Result<Vec<u8>> {
        self.read_owned(name, mode, 0, 0)
    }
    fn read_owned(&self, name: &str, mode: u32, uid: u32, gid: u32) -> io::Result<Vec<u8>> {
        let mut file = self.open(name, false, false)?;
        let before = file.metadata()?;
        check(&before, uid, gid, mode, false)?;
        let mut bytes = Vec::new();
        (&mut file).take(LIMIT + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > LIMIT
            || !same(&before, &file.metadata()?)
            || !same(&before, &self.open(name, false, false)?.metadata()?)
        {
            return Err(denied());
        }
        Ok(bytes)
    }
    pub fn identity(&self) -> io::Result<(u64, u64)> {
        let m = self.file.metadata()?;
        Ok((m.dev(), m.ino()))
    }
    pub fn fd_path(&self, name: &str) -> String {
        format!("/proc/self/fd/{}/{}", self.file.as_raw_fd(), name)
    }
}
#[cfg(not(target_os = "linux"))]
use std::os::fd::FromRawFd;
use std::os::unix::fs::OpenOptionsExt;

// Metadata-only local passwd scan. Missing/inaccessible homes are uncertainty,
// not evidence of separation. Never read or enumerate their contents.
#[cfg(target_os = "linux")]
pub(crate) struct LocalHomes {
    root: Dir,
    protected: [File; 2],
}
#[cfg(target_os = "linux")]
impl LocalHomes {
    pub fn open() -> io::Result<Self> {
        Self::at(
            Dir::root()?,
            &[
                &format!("{}/home-a", crate::contract::BASE),
                &format!("{}/home-b", crate::contract::BASE),
            ],
        )
    }
    fn resolve(root: &Dir, path: &str) -> io::Result<File> {
        use rustix::fs::{Mode, OFlags, ResolveFlags, openat2};
        if !crate::contract::canonical_home(path) {
            return Err(denied());
        }
        Ok(File::from(openat2(
            &root.file,
            if path == "/" { "." } else { &path[1..] },
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
        )?))
    }
    fn at(root: Dir, paths: &[&str; 2]) -> io::Result<Self> {
        let protected = [
            Self::resolve(&root, paths[0])?,
            Self::resolve(&root, paths[1])?,
        ];
        let a = protected[0].metadata()?;
        let b = protected[1].metadata()?;
        if (a.dev(), a.ino()) == (b.dev(), b.ino()) {
            return Err(denied());
        }
        Ok(Self { root, protected })
    }
    pub fn matches(&self, path: &str, expected: Option<usize>) -> io::Result<bool> {
        let home = Self::resolve(&self.root, path)?.metadata()?;
        let mut matched = None;
        for (i, protected) in self.protected.iter().enumerate() {
            let m = protected.metadata()?;
            if (home.dev(), home.ino()) == (m.dev(), m.ino()) {
                matched = Some(i);
            }
        }
        Ok(matched == expected)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};
    fn scratch() -> (tempfile::TempDir, Dir, u32, u32) {
        let temp = tempfile::tempdir().unwrap();
        std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let f = File::open(temp.path()).unwrap();
        let m = f.metadata().unwrap();
        let d = Dir::checked(f, m.uid(), m.gid(), 0o700).unwrap();
        (temp, d, m.uid(), m.gid())
    }
    #[test]
    fn descriptor_child_opens_only_exact_owner_mode_and_single_component() {
        let (t, d, uid, gid) = scratch();
        std::fs::create_dir(t.path().join("child")).unwrap();
        std::fs::set_permissions(
            t.path().join("child"),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        assert!(d.child("child", uid, gid, 0o700, false).is_ok());
        for name in ["..", ".", "/", "child/..", "child/", "", "missing"] {
            assert!(d.child(name, uid, gid, 0o700, false).is_err(), "{name}");
        }
        assert!(d.child("child", uid + 1, gid, 0o700, false).is_err());
        assert!(d.child("child", uid, gid, 0o755, false).is_err());
        symlink("child", t.path().join("alias")).unwrap();
        assert!(d.child("alias", uid, gid, 0o700, false).is_err());
    }
    #[test]
    fn descriptor_retains_original_directory_after_replacement() {
        let (t, d, uid, gid) = scratch();
        std::fs::create_dir(t.path().join("child")).unwrap();
        std::fs::set_permissions(
            t.path().join("child"),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        let before = d.child("child", uid, gid, 0o700, false).unwrap();
        std::fs::rename(t.path().join("child"), t.path().join("old")).unwrap();
        std::fs::create_dir(t.path().join("child")).unwrap();
        std::fs::set_permissions(
            t.path().join("child"),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        let after = d.child("child", uid, gid, 0o700, false).unwrap();
        assert_ne!(before.identity().unwrap(), after.identity().unwrap());
        assert_eq!(
            before.identity().unwrap(),
            d.child("old", uid, gid, 0o700, false)
                .unwrap()
                .identity()
                .unwrap()
        );
    }
    #[test]
    fn readonly_root_fixture_traverses_without_chmod_or_global_root_access() {
        let (t, d, uid, gid) = scratch();
        std::fs::create_dir(t.path().join("var")).unwrap();
        std::fs::set_permissions(t.path().join("var"), std::fs::Permissions::from_mode(0o755))
            .unwrap();
        std::fs::set_permissions(t.path(), std::fs::Permissions::from_mode(0o555)).unwrap();
        let readonly = Dir::checked(d.file.try_clone().unwrap(), uid, gid, 0o555).unwrap();
        assert!(readonly.child("var", uid, gid, 0o755, false).is_ok());
        assert!(Dir::checked(d.file.try_clone().unwrap(), uid, gid, 0o755).is_err());
        // Restore only our temporary fixture so its owner can clean it up.
        std::fs::set_permissions(t.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    #[test]
    fn protected_read_checks_owned_fixtures_and_rejects_linked_or_unsafe_files() {
        let (t, d, uid, gid) = scratch();
        let p = t.path().join("fixture");
        std::fs::write(&p, b"fictional fixture").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            d.read_owned("fixture", 0o600, uid, gid).unwrap(),
            b"fictional fixture"
        );
        assert!(d.read_owned("fixture", 0o600, uid + 1, gid).is_err());
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(d.read_owned("fixture", 0o600, uid, gid).is_err());
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::hard_link(&p, t.path().join("alias")).unwrap();
        assert!(d.read_owned("fixture", 0o600, uid, gid).is_err());
    }
    #[test]
    fn file_metadata_rejects_links_special_files_owners_modes_and_size() {
        let (t, d, uid, gid) = scratch();
        let p = t.path().join("fixture");
        std::fs::write(&p, b"{}").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        let f = d.open("fixture", false, false).unwrap();
        let m = f.metadata().unwrap();
        assert!(check(&m, uid, gid, 0o600, false).is_ok());
        assert!(check(&m, uid + 1, gid, 0o600, false).is_err());
        assert!(check(&m, uid, gid, 0o644, false).is_err());
        std::fs::hard_link(&p, t.path().join("hard")).unwrap();
        assert!(check(&f.metadata().unwrap(), uid, gid, 0o600, false).is_err());
        symlink("fixture", t.path().join("sym")).unwrap();
        assert!(d.open("sym", false, false).is_err());
        assert!(check(&d.file.metadata().unwrap(), uid, gid, 0o700, false).is_err());
        let large = File::create(t.path().join("large")).unwrap();
        large.set_len(LIMIT + 1).unwrap();
        assert!(check(&large.metadata().unwrap(), uid, gid, 0o644, false).is_err());
        let fifo =
            std::ffi::CString::new(t.path().join("fifo").as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: a valid nul-terminated path within this owned scratch directory.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert!(
            check(
                &d.open("fifo", false, false).unwrap().metadata().unwrap(),
                uid,
                gid,
                0o600,
                false
            )
            .is_err()
        );
    }
}

#[cfg(all(test, target_os = "linux"))]
mod linux_tests {
    use super::*;
    #[test]
    fn no_xdev_rejects_a_real_procfs_mount_without_privileged_setup() {
        let file = File::open("/").unwrap();
        let m = file.metadata().unwrap();
        let root = Dir::checked(file, m.uid(), m.gid(), m.mode() & 0o7777).unwrap();
        assert!(root.open("proc", true, false).is_err());
        assert!(root.open("proc", true, true).is_ok());
    }
    #[test]
    fn local_home_descriptor_scan_denies_aliases_and_unresolved_paths() {
        use std::os::unix::fs::symlink;
        let t = tempfile::tempdir().unwrap();
        for name in ["home-a", "home-b", "other"] {
            std::fs::create_dir(t.path().join(name)).unwrap();
        }
        let homes = LocalHomes::at(
            Dir {
                file: File::open(t.path()).unwrap(),
            },
            &["/home-a", "/home-b"],
        )
        .unwrap();
        assert!(homes.matches("/home-a", Some(0)).unwrap());
        assert!(homes.matches("/home-b", Some(1)).unwrap());
        assert!(homes.matches("/other", None).unwrap());
        assert!(!homes.matches("/home-a", None).unwrap());
        assert!(!homes.matches("/home-b", Some(0)).unwrap());
        symlink("home-a", t.path().join("alias")).unwrap();
        for path in [
            "/alias",
            "/missing",
            "/home-a/",
            "/home-a/.",
            "/home-a/../home-a",
        ] {
            assert!(homes.matches(path, None).is_err(), "{path}");
        }
        // A retained object is not refreshed by replacing its pathname.
        std::fs::rename(t.path().join("home-a"), t.path().join("old")).unwrap();
        std::fs::create_dir(t.path().join("home-a")).unwrap();
        assert!(!homes.matches("/home-a", Some(0)).unwrap());
        assert!(!homes.matches("/old", None).unwrap());
    }
    #[test]
    fn local_home_scan_denies_existing_mount_alias_without_mounting() {
        let root = Dir {
            file: File::open("/").unwrap(),
        };
        assert!(LocalHomes::resolve(&root, "/proc").is_err());
    }
}
