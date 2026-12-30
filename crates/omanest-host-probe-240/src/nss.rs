//! Fixed glibc/systemd NSS adapter. Never changes NSS configuration.
use crate::{
    contract::{Answer, GROUP, NAMES, Nss, Query},
    paths::denied,
};
use std::{
    ffi::{CStr, CString, c_char, c_int, c_long, c_void},
    io, ptr,
};

// glibc NSS source statuses: NOTFOUND=0, SUCCESS=1. Every other status denies.
fn absent(status: c_int, error: c_int) -> Answer {
    if status == 0 && error == 0 {
        Answer::Missing
    } else {
        Answer::Uncertain
    }
}
fn empty_groups(status: c_int, error: c_int, start: c_long) -> Answer {
    if start != 0 {
        return Answer::Uncertain;
    }
    if status == 1 && error == 0 {
        Answer::Groups(vec![])
    } else {
        absent(status, error)
    }
}
// All strings must actually be contained in the caller-owned reentrant buffer.
fn text(pointer: *const c_char, buffer: &[u8]) -> Option<String> {
    let offset = (pointer as usize).checked_sub(buffer.as_ptr() as usize)?;
    let tail = buffer.get(offset..)?;
    let end = tail.iter().position(|b| *b == 0)?;
    let s = std::str::from_utf8(&tail[..end]).ok()?;
    if s.contains([':', '\n', '\r']) {
        return None;
    }
    Some(s.to_owned())
}

type PwName =
    unsafe extern "C" fn(*const c_char, *mut libc::passwd, *mut c_char, usize, *mut c_int) -> c_int;
type PwId =
    unsafe extern "C" fn(libc::uid_t, *mut libc::passwd, *mut c_char, usize, *mut c_int) -> c_int;
type GrName =
    unsafe extern "C" fn(*const c_char, *mut libc::group, *mut c_char, usize, *mut c_int) -> c_int;
type GrId =
    unsafe extern "C" fn(libc::gid_t, *mut libc::group, *mut c_char, usize, *mut c_int) -> c_int;
type InitGroups = unsafe extern "C" fn(
    *const c_char,
    libc::gid_t,
    *mut c_long,
    *mut c_long,
    *mut *mut libc::gid_t,
    c_long,
    *mut c_int,
) -> c_int;
pub(crate) struct Resolver {
    #[cfg(target_os = "linux")]
    homes: crate::paths::LocalHomes,
    handle: *mut c_void,
    pwname: PwName,
    pwid: PwId,
    grname: GrName,
    grid: GrId,
    initgroups: InitGroups,
}
impl Resolver {
    // Caller first descriptor-validates the fixed OS library and its ancestors.
    // The service runs this only in a bounded, fresh, single-threaded child.
    pub fn open() -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        let homes = crate::paths::LocalHomes::open()?;
        // SAFETY: fixed absolute library name, loader owns symbol resolution.
        let handle = unsafe {
            libc::dlopen(
                c"/usr/lib/libnss_systemd.so.2".as_ptr(),
                libc::RTLD_NOW | libc::RTLD_LOCAL,
            )
        };
        if handle.is_null() {
            return Err(denied());
        }
        let symbol = |name: &CStr| {
            // SAFETY: live dlopen handle and static nul-terminated symbol name.
            let p = unsafe { libc::dlsym(handle, name.as_ptr()) };
            if p.is_null() { Err(denied()) } else { Ok(p) }
        };
        let load = || -> io::Result<Self> {
            // SAFETY: glibc NSS ABI types for these exact documented systemd symbols.
            Ok(unsafe {
                Self {
                    #[cfg(target_os = "linux")]
                    homes,
                    handle,
                    pwname: std::mem::transmute::<*mut c_void, PwName>(symbol(
                        c"_nss_systemd_getpwnam_r",
                    )?),
                    pwid: std::mem::transmute::<*mut c_void, PwId>(symbol(
                        c"_nss_systemd_getpwuid_r",
                    )?),
                    grname: std::mem::transmute::<*mut c_void, GrName>(symbol(
                        c"_nss_systemd_getgrnam_r",
                    )?),
                    grid: std::mem::transmute::<*mut c_void, GrId>(symbol(
                        c"_nss_systemd_getgrgid_r",
                    )?),
                    initgroups: std::mem::transmute::<*mut c_void, InitGroups>(symbol(
                        c"_nss_systemd_initgroups_dyn",
                    )?),
                }
            })
        };
        let result = load();
        if result.is_err() {
            // SAFETY: this branch still owns the live handle.
            unsafe { libc::dlclose(handle) };
        }
        result
    }
    fn lookup(&self, systemd: bool, query: Query) -> Option<Answer> {
        let mut buffer = vec![0u8; 65536];
        let mut error = 0;
        match query {
            Query::UserName(i) | Query::UserId(i) => {
                let name = CString::new(*NAMES.get(i)?).ok()?;
                // SAFETY: output struct is initialized and valid for reentrant NSS calls.
                let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
                if systemd {
                    // SAFETY: exact ABI, bounded writable buffer, fixed valid UID/name.
                    let status = unsafe {
                        match query {
                            Query::UserName(_) => (self.pwname)(
                                name.as_ptr(),
                                &mut pw,
                                buffer.as_mut_ptr().cast(),
                                buffer.len(),
                                &mut error,
                            ),
                            _ => (self.pwid)(
                                1001 + i as u32,
                                &mut pw,
                                buffer.as_mut_ptr().cast(),
                                buffer.len(),
                                &mut error,
                            ),
                        }
                    };
                    return Some(absent(status, error)); // Even a matching systemd duplicate denies.
                }
                let mut result = ptr::null_mut();
                // SAFETY: live output buffers and fixed name/UID; no credential changes.
                let status = unsafe {
                    match query {
                        Query::UserName(_) => libc::getpwnam_r(
                            name.as_ptr(),
                            &mut pw,
                            buffer.as_mut_ptr().cast(),
                            buffer.len(),
                            &mut result,
                        ),
                        _ => libc::getpwuid_r(
                            1001 + i as u32,
                            &mut pw,
                            buffer.as_mut_ptr().cast(),
                            buffer.len(),
                            &mut result,
                        ),
                    }
                };
                if status != 0 || result != &mut pw {
                    return None;
                }
                Some(Answer::User(format!(
                    "{}:{}:{}:{}:{}:{}:{}",
                    text(pw.pw_name, &buffer)?,
                    text(pw.pw_passwd, &buffer)?,
                    pw.pw_uid,
                    pw.pw_gid,
                    text(pw.pw_gecos, &buffer)?,
                    text(pw.pw_dir, &buffer)?,
                    text(pw.pw_shell, &buffer)?
                )))
            }
            Query::GroupName | Query::GroupId => {
                let name = CString::new(GROUP).ok()?;
                // SAFETY: output struct initialized for reentrant NSS calls.
                let mut gr: libc::group = unsafe { std::mem::zeroed() };
                if systemd {
                    // SAFETY: exact ABI and live writable buffers.
                    let status = unsafe {
                        match query {
                            Query::GroupName => (self.grname)(
                                name.as_ptr(),
                                &mut gr,
                                buffer.as_mut_ptr().cast(),
                                buffer.len(),
                                &mut error,
                            ),
                            _ => (self.grid)(
                                2400,
                                &mut gr,
                                buffer.as_mut_ptr().cast(),
                                buffer.len(),
                                &mut error,
                            ),
                        }
                    };
                    return Some(absent(status, error));
                }
                let mut result = ptr::null_mut();
                // SAFETY: exact libc signatures with bounded live writable buffers.
                let status = unsafe {
                    match query {
                        Query::GroupName => libc::getgrnam_r(
                            name.as_ptr(),
                            &mut gr,
                            buffer.as_mut_ptr().cast(),
                            buffer.len(),
                            &mut result,
                        ),
                        _ => libc::getgrgid_r(
                            2400,
                            &mut gr,
                            buffer.as_mut_ptr().cast(),
                            buffer.len(),
                            &mut result,
                        ),
                    }
                };
                if status != 0 || result != &mut gr {
                    return None;
                }
                let mut members = Vec::new();
                for i in 0..=32 {
                    let offset = (gr.gr_mem as usize)
                        .checked_sub(buffer.as_ptr() as usize)?
                        .checked_add(i * std::mem::size_of::<*mut c_char>())?;
                    buffer.get(offset..offset + std::mem::size_of::<*mut c_char>())?;
                    // SAFETY: bounds checked pointer slot within the NSS buffer; may be unaligned.
                    let p = unsafe {
                        std::ptr::read_unaligned(buffer.as_ptr().add(offset).cast::<*mut c_char>())
                    };
                    if p.is_null() {
                        return Some(Answer::Group(format!(
                            "{}:{}:{}:{}",
                            text(gr.gr_name, &buffer)?,
                            text(gr.gr_passwd, &buffer)?,
                            gr.gr_gid,
                            members.join(",")
                        )));
                    }
                    members.push(text(p, &buffer)?);
                }
                None
            }
            Query::Groups(i) => {
                let name = CString::new(*NAMES.get(i)?).ok()?;
                if systemd {
                    let mut start: c_long = 0;
                    let mut size: c_long = 32;
                    // SAFETY: allocation has capacity for 32 gid_t values; NSS may realloc it.
                    let mut groups =
                        unsafe { libc::calloc(32, std::mem::size_of::<libc::gid_t>()) }
                            .cast::<libc::gid_t>();
                    if groups.is_null() {
                        return None;
                    }
                    // SAFETY: glibc initgroups_dyn ABI, initialized malloc-owned array and bounded limit.
                    let status = unsafe {
                        (self.initgroups)(
                            name.as_ptr(),
                            2400,
                            &mut start,
                            &mut size,
                            &mut groups,
                            32,
                            &mut error,
                        )
                    };
                    let storage_valid = !groups.is_null() && size == 32;
                    // SAFETY: NSS retains malloc ownership, possibly reallocating. free accepts null.
                    unsafe { libc::free(groups.cast()) };
                    return Some(if storage_valid {
                        empty_groups(status, error, start)
                    } else {
                        Answer::Uncertain
                    });
                }
                let mut groups = [0; 32];
                let mut count = 32;
                // SAFETY: array capacity matches count and fixed account name is nul-terminated.
                let result = unsafe {
                    libc::getgrouplist(name.as_ptr(), 2400, groups.as_mut_ptr(), &mut count)
                };
                if result < 0 || !(1..=32).contains(&count) {
                    return None;
                }
                Some(Answer::Groups(
                    groups[..count as usize]
                        .iter()
                        .copied()
                        .map(group_id)
                        .collect(),
                ))
            }
        }
    }
}
impl Nss for Resolver {
    fn query(&mut self, systemd: bool, query: Query) -> Answer {
        self.lookup(systemd, query).unwrap_or(Answer::Uncertain)
    }
    fn local_home_matches(&mut self, home: &str, expected: Option<usize>) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.homes.matches(home, expected).unwrap_or(false)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (home, expected);
            false
        }
    }
}
impl Drop for Resolver {
    fn drop(&mut self) {
        // SAFETY: this object exclusively owns its live dlopen handle.
        unsafe { libc::dlclose(self.handle) };
    }
}

// Darwin getgrouplist uses signed gids; Linux uses gid_t (u32).
#[cfg(target_os = "linux")]
fn group_id(g: u32) -> u32 {
    g
}
#[cfg(not(target_os = "linux"))]
fn group_id(g: i32) -> u32 {
    g as u32
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_clean_explicit_source_absence_or_empty_membership_is_acceptable() {
        assert_eq!(absent(0, 0), Answer::Missing);
        assert_eq!(empty_groups(1, 0, 0), Answer::Groups(vec![]));
        assert_eq!(empty_groups(0, 0, 0), Answer::Missing);
        for status in [-2, -1, 1, 2, 42] {
            assert_eq!(absent(status, 0), Answer::Uncertain);
        }
        for errno in [libc::ENOENT, libc::EIO, libc::ERANGE] {
            assert_eq!(absent(0, errno), Answer::Uncertain);
            assert_eq!(empty_groups(1, errno, 0), Answer::Uncertain);
        }
        for count in [-1, 1, 32, 33] {
            assert_eq!(empty_groups(1, 0, count), Answer::Uncertain);
        }
    }
    #[test]
    fn reentrant_strings_must_be_bounded_utf8_without_record_injection() {
        for bytes in [
            b"okay\0".as_slice(),
            b"bad:\0",
            b"bad\n\0",
            b"\xff\0",
            b"no-end",
        ] {
            assert_eq!(
                text(bytes.as_ptr().cast(), bytes).is_some(),
                bytes == b"okay\0"
            );
        }
        assert!(text(ptr::null(), b"x\0").is_none());
    }
}
