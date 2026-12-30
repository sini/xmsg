use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, Weak};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::AppError;
use crate::http::AppState;
use crate::process::{Ancestry, PeerCred};

#[path = "codex_transcript.rs"]
pub mod transcript;

/// Maximum bytes allowed for the first `session_meta` line of a Codex rollout (§2.1 XB2: 1 MiB).
pub const MAX_CODEX_ROLLOUT_FIRST_LINE_BYTES: usize = 1_048_576;

/// Maximum number of envelopes drained in a single hook batch (§2.5: 8).
pub const MAX_CODEX_HOOK_DRAIN_ENVELOPES: usize = 8;

/// Soft UTF-8 byte budget for a hook drain batch (§2.5: 6,000 bytes; oversized head allowed alone).
pub const MAX_CODEX_HOOK_DRAIN_BYTES: usize = 6_000;

fn effective_uid() -> u32 {
    unsafe { libc::geteuid() }
}

/// Resolve the kernel path of an open file descriptor: via `/proc/self/fd/<fd>` + `canonicalize`
/// on Linux, and via `fcntl(fd, F_GETPATH, ...)` on macOS (`P4`: never `realpath` a kernel vnode path).
fn opened_fd_kernel_path(fd: libc::c_int) -> std::result::Result<PathBuf, String> {
    #[cfg(target_os = "linux")]
    {
        let fd_proc_path = format!("/proc/self/fd/{fd}");
        std::fs::canonicalize(&fd_proc_path)
            .map_err(|e| format!("cannot canonicalize opened fd {fd}: {e}"))
    }
    #[cfg(target_os = "macos")]
    {
        let mut buf = [0 as libc::c_char; libc::PATH_MAX as usize];
        let rc = unsafe { libc::fcntl(fd, libc::F_GETPATH, buf.as_mut_ptr()) };
        if rc != 0 {
            return Err(format!(
                "fcntl(F_GETPATH) failed on fd {fd}: {}",
                std::io::Error::last_os_error()
            ));
        }
        let c_str = unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()) };
        Ok(PathBuf::from(std::ffi::OsStr::from_bytes(c_str.to_bytes())))
    }
}

#[cfg(target_os = "macos")]
thread_local! {
    static FORCE_OMIT_NOTE_FUNLOCK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static FORCE_IGNORE_KEVENT_FFLAGS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Test seam (`M2b`): when `true` on macOS, omits `NOTE_FUNLOCK` from
/// the `EVFILT_VNODE` registration mask in [`LockLeaseWatch::install`].
pub fn set_force_omit_note_funlock_for_test(omit: bool) {
    #[cfg(target_os = "macos")]
    FORCE_OMIT_NOTE_FUNLOCK.with(|c| c.set(omit));
    #[cfg(not(target_os = "macos"))]
    let _ = omit;
}

/// Test seam (`M3`): when `true` on macOS, ignores `kevent` `fflags` in [`LockLeaseWatch::drain_events`]
/// and checks only path/inode existence.
pub fn set_force_ignore_kevent_fflags_for_test(ignore: bool) {
    #[cfg(target_os = "macos")]
    FORCE_IGNORE_KEVENT_FFLAGS.with(|c| c.set(ignore));
    #[cfg(not(target_os = "macos"))]
    let _ = ignore;
}

#[derive(Debug, Clone)]
pub struct CodexConfig {
    /// Canonicalized paths of trusted Codex binaries (`--codex-exe`).
    pub trusted_codex_exes: Vec<PathBuf>,
    /// Require exact canonical path match instead of default canonical file-name match (`--codex-exe-strict`).
    pub codex_exe_strict: bool,
    /// Configured Codex home directories (`--codex-home`).
    pub codex_homes: Vec<PathBuf>,
    /// `/proc` root (overridable in unit tests).
    pub proc_root: PathBuf,
    /// Last observed executable path drift for `xmsg doctor`.
    pub exe_drift: crate::process::ExeDriftSlot,
}

impl Default for CodexConfig {
    fn default() -> Self {
        Self {
            trusted_codex_exes: Vec::new(),
            codex_exe_strict: false,
            codex_homes: Vec::new(),
            proc_root: PathBuf::from(crate::process::LIVE_PROC_ROOT),
            exe_drift: crate::process::new_exe_drift_slot(),
        }
    }
}

/// Resolve each configured `--codex-exe` path to its canonical regular file and, when it is a
/// `#!` wrapper script (e.g. a NixOS `makeWrapper` script), also resolve the absolute `exec`
/// target it invokes.
pub fn resolve_codex_exe_paths(exe_paths: &[PathBuf]) -> Result<Vec<PathBuf>, AppError> {
    let mut trusted_codex_exes = Vec::with_capacity(exe_paths.len());
    for p in exe_paths {
        let mut current = std::fs::canonicalize(p).map_err(|e| {
            AppError::BadRequest(format!(
                "--codex-exe {}: cannot canonicalize: {e}",
                p.display()
            ))
        })?;
        for depth in 0..=4 {
            let meta = std::fs::metadata(&current).map_err(|e| {
                AppError::BadRequest(format!(
                    "--codex-exe {}: cannot stat: {e}",
                    current.display()
                ))
            })?;
            if !meta.is_file() {
                return Err(AppError::BadRequest(format!(
                    "--codex-exe {}: not a regular file",
                    current.display()
                )));
            }
            if !trusted_codex_exes.contains(&current) {
                trusted_codex_exes.push(current.clone());
            }
            if depth == 4 {
                break;
            }
            let Some(next) = resolve_wrapper_exec_target(&current) else {
                break;
            };
            let next_canon = std::fs::canonicalize(&next).map_err(|e| {
                AppError::BadRequest(format!(
                    "--codex-exe {} (wrapper target {}): cannot canonicalize: {e}",
                    current.display(),
                    next.display()
                ))
            })?;
            if next_canon == current {
                break;
            }
            current = next_canon;
        }
    }
    Ok(trusted_codex_exes)
}

fn resolve_wrapper_exec_target(path: &Path) -> Option<PathBuf> {
    use std::io::Read;
    let mut file = std::fs::File::open(path).ok()?;
    let mut buf = [0u8; 64 * 1024];
    let n = file.read(&mut buf).ok()?;
    let head = &buf[..n];
    if !head.starts_with(b"#!") {
        return None;
    }
    let text = std::str::from_utf8(head).ok()?;
    let mut exec_lines = text.lines().filter_map(|line| {
        let trimmed = line.trim();
        trimmed
            .strip_prefix("exec ")
            .or_else(|| trimmed.strip_prefix("exec\t"))
    });
    let only_rest = exec_lines.next()?;
    if exec_lines.next().is_some() {
        // Multi-exec wrappers are ambiguous; fail closed without resolving any target.
        return None;
    }
    if only_rest.contains(';')
        || only_rest.contains("&&")
        || only_rest.contains("||")
        || only_rest.contains('|')
    {
        return None;
    }
    extract_exec_abs_path(only_rest).map(PathBuf::from)
}

fn extract_exec_abs_path(mut rest: &str) -> Option<&str> {
    loop {
        rest = rest.trim_start();
        if rest.is_empty() {
            return None;
        }
        if let Some(after) = rest.strip_prefix("-a") {
            if after.is_empty() || after.starts_with(char::is_whitespace) {
                // skip the argv0 token after `-a`
                let (_, tail) = split_shell_token(after)?;
                rest = tail;
                continue;
            }
        }
        if rest.starts_with("-c") || rest.starts_with("-l") {
            let (tok, tail) = split_shell_token(rest)?;
            if tok == "-c" || tok == "-l" {
                rest = tail;
                continue;
            }
        }
        let (tok, _) = split_shell_token(rest)?;
        if tok.starts_with('/') && !tok.contains('$') {
            return Some(tok);
        }
        return None;
    }
}

fn split_shell_token(input: &str) -> Option<(&str, &str)> {
    let s = input.trim_start();
    if s.is_empty() {
        return None;
    }
    if let Some(inner) = s.strip_prefix('"') {
        let end = inner.find('"')?;
        return Some((&inner[..end], &inner[end + 1..]));
    }
    if let Some(inner) = s.strip_prefix('\'') {
        let end = inner.find('\'')?;
        return Some((&inner[..end], &inner[end + 1..]));
    }
    let end = s.find(char::is_whitespace).unwrap_or(s.len());
    Some((&s[..end], &s[end..]))
}

impl CodexConfig {
    pub fn from_paths(exe_paths: &[PathBuf], home_paths: &[PathBuf]) -> Result<Self, AppError> {
        let trusted_codex_exes = resolve_codex_exe_paths(exe_paths)?;

        let mut codex_homes = Vec::new();
        if home_paths.is_empty() {
            if let Ok(env_home) = std::env::var("CODEX_HOME") {
                if !env_home.trim().is_empty() {
                    codex_homes.push(PathBuf::from(env_home));
                }
            }
            if codex_homes.is_empty() {
                let lookup = crate::install_paths::SystemHomeLookup;
                let env = crate::install_paths::ResolveEnv::from_process(&lookup);
                if let Some(home) = crate::install_paths::resolve_optional_home(&env) {
                    codex_homes.push(home.join(".codex"));
                }
            }
        } else {
            for h in home_paths {
                codex_homes.push(h.clone());
            }
        }

        Ok(Self {
            trusted_codex_exes,
            codex_exe_strict: false,
            codex_homes,
            proc_root: PathBuf::from(crate::process::LIVE_PROC_ROOT),
            exe_drift: crate::process::new_exe_drift_slot(),
        })
    }

    pub fn is_enabled(&self) -> bool {
        !self.trusted_codex_exes.is_empty()
    }
}

/// Continuous witness over a root's writer-lock inode (§2.1 on Linux via `inotify` + `O_PATH`;
/// §5.3 on macOS via `kqueue` `EVFILT_VNODE` + `O_EVTONLY`).
#[derive(Debug)]
pub struct LockLeaseWatch {
    #[cfg(target_os = "linux")]
    pub inotify_fd: OwnedFd,
    #[cfg(target_os = "linux")]
    pub watch_wd: i32,
    #[cfg(target_os = "linux")]
    pub lock_opath_fd: OwnedFd,
    #[cfg(target_os = "macos")]
    pub lock_evtonly_fd: OwnedFd,
    pub lock_path: PathBuf,
    pub lock_dev: u64,
    pub lock_ino: u64,
}

#[cfg(target_os = "macos")]
impl Drop for LockLeaseWatch {
    fn drop(&mut self) {
        if let Ok(kq) = SharedKqueue::global() {
            kq.unregister(self.lock_evtonly_fd.as_raw_fd());
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for LockLeaseWatch {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::inotify_rm_watch(self.inotify_fd.as_raw_fd(), self.watch_wd);
        }
    }
}

impl LockLeaseWatch {
    /// Open `<canon_home>/thread-writer-locks/<root_id>.lock` without following symlinks,
    /// retain a kernel vnode handle (`O_PATH` on Linux, `O_EVTONLY` on macOS) to prevent inode
    /// reuse, and install a non-blocking continuous watch (`inotify` on Linux, `kqueue`
    /// `EVFILT_VNODE` on macOS).
    pub fn install(canon_home: &Path, root_id: &str) -> std::result::Result<Self, String> {
        if !crate::claim::is_uuid_shaped(root_id) {
            return Err(format!("invalid codex root UUID: {root_id}"));
        }
        let euid = effective_uid();

        let home_fd = open_dir_nofollow(canon_home, euid)?;
        let locks_dir_fd = openat_dir_nofollow(home_fd.as_raw_fd(), "thread-writer-locks", euid)?;
        let lock_filename = format!("{root_id}.lock");
        let lock_c = CString::new(lock_filename.as_str()).map_err(|_| "nul in lock filename")?;

        let mut lst: libc::stat = unsafe { std::mem::zeroed() };
        let rc = unsafe {
            libc::fstatat(
                locks_dir_fd.as_raw_fd(),
                lock_c.as_ptr(),
                &mut lst,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc != 0 {
            return Err(format!(
                "writer lock missing for {root_id}: {}",
                std::io::Error::last_os_error()
            ));
        }
        if (lst.st_mode & libc::S_IFMT) != libc::S_IFREG {
            return Err(format!("writer lock for {root_id} is not a regular file"));
        }
        if lst.st_uid != euid {
            return Err(format!(
                "writer lock for {root_id} is not owned by current uid"
            ));
        }

        let lock_path = canon_home.join("thread-writer-locks").join(&lock_filename);

        #[cfg(target_os = "linux")]
        let watch = {
            let raw_opath = unsafe {
                libc::openat(
                    locks_dir_fd.as_raw_fd(),
                    lock_c.as_ptr(),
                    libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if raw_opath < 0 {
                return Err(format!(
                    "openat O_PATH writer lock failed for {root_id}: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let lock_opath_fd = unsafe { OwnedFd::from_raw_fd(raw_opath) };

            let empty_c = CString::new("").unwrap();
            let mut fst: libc::stat = unsafe { std::mem::zeroed() };
            let rc_f = unsafe {
                libc::fstatat(
                    lock_opath_fd.as_raw_fd(),
                    empty_c.as_ptr(),
                    &mut fst,
                    libc::AT_EMPTY_PATH,
                )
            };
            if rc_f != 0 {
                return Err(format!(
                    "fstatat AT_EMPTY_PATH failed on writer lock: {}",
                    std::io::Error::last_os_error()
                ));
            }
            if (fst.st_mode & libc::S_IFMT) != libc::S_IFREG
                || fst.st_uid != euid
                || fst.st_nlink == 0
                || fst.st_dev != lst.st_dev
                || fst.st_ino != lst.st_ino
            {
                return Err("writer lock inode changed or invalid during open".to_string());
            }

            let fd_proc_path = format!("/proc/self/fd/{}", lock_opath_fd.as_raw_fd());
            let canon_opened = opened_fd_kernel_path(lock_opath_fd.as_raw_fd())?;
            if canon_opened != lock_path || !canon_opened.starts_with(canon_home) {
                return Err("opened lock fd escapes canonical codex home".to_string());
            }

            let raw_inotify = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
            if raw_inotify < 0 {
                return Err(format!(
                    "inotify_init1 failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let inotify_fd = unsafe { OwnedFd::from_raw_fd(raw_inotify) };

            let watch_target_c = CString::new(fd_proc_path.as_bytes()).unwrap();
            let mask = LEASE_FATAL_MASK & !libc::IN_Q_OVERFLOW;
            let wd = unsafe {
                libc::inotify_add_watch(inotify_fd.as_raw_fd(), watch_target_c.as_ptr(), mask)
            };
            if wd < 0 {
                return Err(format!(
                    "inotify_add_watch failed: {}",
                    std::io::Error::last_os_error()
                ));
            }

            Self {
                inotify_fd,
                watch_wd: wd,
                lock_opath_fd,
                lock_path,
                lock_dev: fst.st_dev as u64,
                lock_ino: fst.st_ino,
            }
        };

        #[cfg(target_os = "macos")]
        let watch = {
            let raw_evtonly = unsafe {
                libc::openat(
                    locks_dir_fd.as_raw_fd(),
                    lock_c.as_ptr(),
                    libc::O_EVTONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if raw_evtonly < 0 {
                return Err(format!(
                    "openat O_EVTONLY writer lock failed for {root_id}: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let lock_evtonly_fd = unsafe { OwnedFd::from_raw_fd(raw_evtonly) };

            let omit_funlock = FORCE_OMIT_NOTE_FUNLOCK.with(|c| c.get());
            let mut fflags: u32 = libc::NOTE_DELETE
                | libc::NOTE_RENAME
                | libc::NOTE_REVOKE
                | libc::NOTE_LINK
                | libc::NOTE_EXTEND
                | libc::NOTE_WRITE
                | libc::NOTE_ATTRIB;
            if !omit_funlock {
                fflags |= libc::NOTE_FUNLOCK;
            }
            SharedKqueue::global()?.register(lock_evtonly_fd.as_raw_fd(), fflags)?;

            let mut fst: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(lock_evtonly_fd.as_raw_fd(), &mut fst) } != 0 {
                return Err(format!(
                    "fstat failed on O_EVTONLY writer lock: {}",
                    std::io::Error::last_os_error()
                ));
            }
            if (fst.st_mode & libc::S_IFMT) != libc::S_IFREG
                || fst.st_uid != euid
                || fst.st_nlink == 0
                || fst.st_dev != lst.st_dev
                || fst.st_ino != lst.st_ino
            {
                return Err("writer lock inode changed or invalid during open".to_string());
            }

            let kernel_path = opened_fd_kernel_path(lock_evtonly_fd.as_raw_fd())?;
            if kernel_path != lock_path || !kernel_path.starts_with(canon_home) {
                return Err("opened lock fd escapes canonical codex home".to_string());
            }

            Self {
                lock_evtonly_fd,
                lock_path,
                lock_dev: fst.st_dev as u64,
                lock_ino: fst.st_ino,
            }
        };

        watch.drain_events()?;
        Ok(watch)
    }

    /// Drain all pending watcher events on the watched lock inode. Any delete,
    /// move, unmount/revoke, unlock, overflow, or inode/link mismatch returns `Err`.
    pub fn drain_events(&self) -> std::result::Result<(), String> {
        #[cfg(target_os = "linux")]
        {
            let mut buf = [0u8; 4096];
            loop {
                let n = unsafe {
                    libc::read(
                        self.inotify_fd.as_raw_fd(),
                        buf.as_mut_ptr() as *mut libc::c_void,
                        buf.len(),
                    )
                };
                if n < 0 {
                    let err = std::io::Error::last_os_error();
                    #[allow(unreachable_patterns)]
                    match err.raw_os_error() {
                        Some(libc::EAGAIN) | Some(libc::EWOULDBLOCK) => break,
                        Some(libc::EINTR) => continue,
                        _ => return Err(format!("inotify read error: {err}")),
                    }
                }
                if n == 0 {
                    return Err("inotify unexpected EOF".to_string());
                }
                let n_usize = n as usize;
                let mut offset = 0usize;
                let hdr_size = std::mem::size_of::<libc::inotify_event>();
                while offset + hdr_size <= n_usize {
                    let ev: libc::inotify_event = unsafe {
                        std::ptr::read_unaligned(
                            buf[offset..].as_ptr() as *const libc::inotify_event
                        )
                    };
                    if (ev.mask & LEASE_FATAL_MASK) != 0 {
                        return Err(format!(
                            "writer-lock lease discontinuity event mask=0x{:x}",
                            ev.mask
                        ));
                    }
                    offset = offset
                        .saturating_add(hdr_size)
                        .saturating_add(ev.len as usize);
                }
            }

            let empty_c = CString::new("").unwrap();
            let mut fst: libc::stat = unsafe { std::mem::zeroed() };
            let rc_f = unsafe {
                libc::fstatat(
                    self.lock_opath_fd.as_raw_fd(),
                    empty_c.as_ptr(),
                    &mut fst,
                    libc::AT_EMPTY_PATH,
                )
            };
            if rc_f != 0
                || fst.st_nlink == 0
                || fst.st_dev as u64 != self.lock_dev
                || fst.st_ino != self.lock_ino
            {
                return Err("writer-lock O_PATH inode unlinked or mismatched".to_string());
            }
        }

        #[cfg(target_os = "macos")]
        {
            let ignore_fflags = FORCE_IGNORE_KEVENT_FFLAGS.with(|c| c.get());
            let fatal_fflags: u32 = libc::NOTE_DELETE
                | libc::NOTE_RENAME
                | libc::NOTE_REVOKE
                | libc::NOTE_LINK
                | libc::NOTE_WRITE
                | libc::NOTE_EXTEND
                | libc::NOTE_ATTRIB
                | libc::NOTE_FUNLOCK;
            let fflags = SharedKqueue::global()?.drain_for(self.lock_evtonly_fd.as_raw_fd())?;
            if !ignore_fflags && (fflags & fatal_fflags) != 0 {
                return Err(format!(
                    "writer-lock lease discontinuity kevent fflags=0x{fflags:x}"
                ));
            }

            let mut fst: libc::stat = unsafe { std::mem::zeroed() };
            let rc_f = unsafe { libc::fstat(self.lock_evtonly_fd.as_raw_fd(), &mut fst) };
            if rc_f != 0
                || fst.st_nlink == 0
                || fst.st_dev as u64 != self.lock_dev
                || fst.st_ino != self.lock_ino
            {
                return Err("writer-lock O_EVTONLY inode unlinked or mismatched".to_string());
            }
        }

        let lst = std::fs::symlink_metadata(&self.lock_path)
            .map_err(|e| format!("writer-lock path disappeared: {e}"))?;
        if lst.file_type().is_symlink() || lst.dev() != self.lock_dev || lst.ino() != self.lock_ino
        {
            return Err("writer-lock path replaced or mismatched inode".to_string());
        }

        Ok(())
    }

    /// Perform the full §2.1 continuous-witness check:
    /// 1. Drain watcher events before ownership/metadata check.
    /// 2. Verify owner `(pid, starttime)` still holds an open fd to `(lock_dev, lock_ino)` at `lock_path`.
    /// 3. Drain watcher events again immediately after.
    pub fn verify_continuity(
        &self,
        proc_root: &Path,
        owner_pid: u32,
        owner_starttime: &str,
    ) -> std::result::Result<(), String> {
        self.drain_events()?;
        if !owner_holds_lock_inode(
            proc_root,
            owner_pid,
            owner_starttime,
            &self.lock_path,
            self.lock_dev,
            self.lock_ino,
        ) {
            return Err(format!(
                "owner pid={owner_pid} start={owner_starttime} no longer holds writer lock {}",
                self.lock_path.display()
            ));
        }
        self.drain_events()?;
        Ok(())
    }
}

/// A close-on-exec `kqueue` with one `EVFILT_VNODE` `EV_CLEAR` registration of `fd` for `fflags`.
#[cfg(target_os = "macos")]
pub(crate) fn kqueue_vnode(fd: std::os::fd::RawFd, fflags: u32) -> std::io::Result<OwnedFd> {
    let raw_kq = unsafe { libc::kqueue() };
    if raw_kq < 0 {
        return Err(std::io::Error::other(format!(
            "kqueue() failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let kq_fd = unsafe { OwnedFd::from_raw_fd(raw_kq) };
    let _ = unsafe { libc::fcntl(kq_fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) };
    let kev = libc::kevent {
        ident: fd as libc::uintptr_t,
        filter: libc::EVFILT_VNODE,
        flags: libc::EV_ADD | libc::EV_ENABLE | libc::EV_CLEAR,
        fflags,
        data: 0,
        udata: std::ptr::null_mut(),
    };
    let rc_k = unsafe {
        libc::kevent(
            kq_fd.as_raw_fd(),
            &kev as *const libc::kevent,
            1,
            std::ptr::null_mut(),
            0,
            std::ptr::null(),
        )
    };
    if rc_k < 0 {
        return Err(std::io::Error::other(format!(
            "kevent EVFILT_VNODE registration failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(kq_fd)
}

/// Polls `kq` without blocking until it is empty and returns the OR of the fired `fflags`;
/// an `EV_ERROR` event is an error.
#[cfg(target_os = "macos")]
pub(crate) fn kqueue_drain(kq: &OwnedFd) -> std::io::Result<u32> {
    let zero_ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let mut events: [libc::kevent; 16] = unsafe { std::mem::zeroed() };
    let mut fired = 0u32;
    loop {
        let n = unsafe {
            libc::kevent(
                kq.as_raw_fd(),
                std::ptr::null(),
                0,
                events.as_mut_ptr(),
                events.len() as libc::c_int,
                &zero_ts as *const libc::timespec,
            )
        };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(std::io::Error::other(format!("kevent poll error: {err}")));
        }
        if n == 0 {
            return Ok(fired);
        }
        for ev in &events[..(n as usize)] {
            if (ev.flags & libc::EV_ERROR) != 0 {
                let data = ev.data;
                return Err(std::io::Error::other(format!(
                    "kevent returned EV_ERROR data={data}"
                )));
            }
            fired |= ev.fflags;
        }
    }
}

#[cfg(target_os = "macos")]
struct SharedKqueueState {
    pending: std::collections::HashMap<libc::uintptr_t, u32>,
    errors: std::collections::HashMap<libc::uintptr_t, i64>,
}

#[cfg(target_os = "macos")]
struct SharedKqueue {
    kq_fd: OwnedFd,
    state: std::sync::Mutex<SharedKqueueState>,
}

#[cfg(target_os = "macos")]
impl SharedKqueue {
    fn global() -> std::result::Result<&'static Self, String> {
        static SHARED: std::sync::OnceLock<std::result::Result<SharedKqueue, String>> =
            std::sync::OnceLock::new();
        SHARED
            .get_or_init(|| {
                let raw_kq = unsafe { libc::kqueue() };
                if raw_kq < 0 {
                    return Err(format!(
                        "kqueue() failed: {}",
                        std::io::Error::last_os_error()
                    ));
                }
                let kq_fd = unsafe { OwnedFd::from_raw_fd(raw_kq) };
                let _ = unsafe { libc::fcntl(kq_fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) };
                Ok(SharedKqueue {
                    kq_fd,
                    state: std::sync::Mutex::new(SharedKqueueState {
                        pending: std::collections::HashMap::new(),
                        errors: std::collections::HashMap::new(),
                    }),
                })
            })
            .as_ref()
            .map_err(Clone::clone)
    }

    fn register(&self, fd: std::os::fd::RawFd, fflags: u32) -> std::result::Result<(), String> {
        let ident = fd as libc::uintptr_t;
        let mut guard = self.state.lock().unwrap();
        guard.pending.remove(&ident);
        guard.errors.remove(&ident);
        let kev = libc::kevent {
            ident,
            filter: libc::EVFILT_VNODE,
            flags: libc::EV_ADD | libc::EV_ENABLE | libc::EV_CLEAR,
            fflags,
            data: 0,
            udata: std::ptr::null_mut(),
        };
        let rc_k = unsafe {
            libc::kevent(
                self.kq_fd.as_raw_fd(),
                &kev as *const libc::kevent,
                1,
                std::ptr::null_mut(),
                0,
                std::ptr::null(),
            )
        };
        if rc_k < 0 {
            return Err(format!(
                "kevent EVFILT_VNODE registration failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    fn pump_locked(&self, guard: &mut SharedKqueueState) -> std::result::Result<(), String> {
        let zero_ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        let mut events: [libc::kevent; 64] = unsafe { std::mem::zeroed() };
        loop {
            let n = unsafe {
                libc::kevent(
                    self.kq_fd.as_raw_fd(),
                    std::ptr::null(),
                    0,
                    events.as_mut_ptr(),
                    events.len() as libc::c_int,
                    &zero_ts as *const libc::timespec,
                )
            };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(format!("kevent poll error: {err}"));
            }
            if n == 0 {
                return Ok(());
            }
            for ev in &events[..(n as usize)] {
                if (ev.flags & libc::EV_ERROR) != 0 {
                    guard.errors.insert(ev.ident, ev.data as i64);
                } else {
                    *guard.pending.entry(ev.ident).or_insert(0) |= ev.fflags;
                }
            }
        }
    }

    fn drain_for(&self, fd: std::os::fd::RawFd) -> std::result::Result<u32, String> {
        let ident = fd as libc::uintptr_t;
        let mut guard = self.state.lock().unwrap();
        self.pump_locked(&mut guard)?;
        if let Some(data) = guard.errors.remove(&ident) {
            return Err(format!("kevent returned EV_ERROR data={data}"));
        }
        Ok(guard.pending.remove(&ident).unwrap_or(0))
    }

    fn has_pending_for(&self, fd: std::os::fd::RawFd) -> std::result::Result<bool, String> {
        let ident = fd as libc::uintptr_t;
        let mut guard = self.state.lock().unwrap();
        self.pump_locked(&mut guard)?;
        Ok(guard.errors.contains_key(&ident)
            || guard.pending.get(&ident).copied().unwrap_or(0) != 0)
    }

    fn unregister(&self, fd: std::os::fd::RawFd) {
        let ident = fd as libc::uintptr_t;
        let mut guard = self.state.lock().unwrap();
        let kev = libc::kevent {
            ident,
            filter: libc::EVFILT_VNODE,
            flags: libc::EV_DELETE,
            fflags: 0,
            data: 0,
            udata: std::ptr::null_mut(),
        };
        unsafe {
            let _ = libc::kevent(
                self.kq_fd.as_raw_fd(),
                &kev as *const libc::kevent,
                1,
                std::ptr::null_mut(),
                0,
                std::ptr::null(),
            );
        }
        guard.pending.remove(&ident);
        guard.errors.remove(&ident);
    }
}

/// Structural `inotify` mask for writer-lock lease discontinuity (§7.2.1 `F4`).
/// `IN_CLOSE_WRITE` is intentionally omitted because Codex 0.166.0's
/// `WriterLockCoordinator::remove_stale_thread_locks`, `WriterLockCoordinator::acquire`,
/// and `WriterLockCoordinator::try_acquire_for_publication` open sibling `<P>.lock`
/// files `O_RDWR` and close them on `WouldBlock`.
#[cfg(target_os = "linux")]
const LEASE_FATAL_MASK: u32 = libc::IN_DELETE_SELF
    | libc::IN_MOVE_SELF
    | libc::IN_UNMOUNT
    | libc::IN_IGNORED
    | libc::IN_Q_OVERFLOW;

/// Check that `owner_pid` has `owner_starttime` and currently holds an open file descriptor
/// with an active kernel `flock(LOCK_EX)` write lock (§7.2.1, §7.2.2) to `(expected_dev, expected_ino)`
/// whose path resolves to `expected_lock_path` via `crate::process::open_file_vnodes` (`P3`, `P4`).
pub fn owner_holds_lock_inode(
    proc_root: &Path,
    owner_pid: u32,
    owner_starttime: &str,
    expected_lock_path: &Path,
    expected_dev: u64,
    expected_ino: u64,
) -> bool {
    let euid = effective_uid();
    let Ok(vnodes) = crate::process::open_file_vnodes(proc_root, owner_pid, Some(owner_starttime))
    else {
        return false;
    };
    let Ok(lst) = std::fs::symlink_metadata(expected_lock_path) else {
        return false;
    };
    if lst.file_type().is_symlink()
        || !lst.is_file()
        || lst.uid() != euid
        || lst.dev() != expected_dev
        || lst.ino() != expected_ino
        || lst.nlink() < 1
    {
        return false;
    }
    let found_fd = vnodes.into_iter().any(|v| {
        (v.mode & libc::S_IFMT) == libc::S_IFREG
            && v.uid == euid
            && v.nlink >= 1
            && v.dev == expected_dev
            && v.ino == expected_ino
            && v.path == expected_lock_path
            && v.has_flock
    });
    if !found_fd {
        return false;
    }
    if proc_root != Path::new(crate::process::LIVE_PROC_ROOT) || cfg!(target_os = "linux") {
        let has_flock = matches!(
            crate::agy::attested_lock_holder(
                proc_root,
                &proc_root.join("locks"),
                owner_pid,
                expected_dev,
                expected_ino,
            ),
            Ok(Some(holder)) if holder == owner_pid
        );
        if !has_flock {
            return false;
        }
        return crate::process::starttime(proc_root, owner_pid)
            .ok()
            .as_deref()
            == Some(owner_starttime);
    }
    true
}

/// Open a directory with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` and verify UID.
fn open_dir_nofollow(path: &Path, expected_uid: u32) -> std::result::Result<OwnedFd, String> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| format!("nul byte in path {}", path.display()))?;
    let mut lst: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::lstat(c_path.as_ptr(), &mut lst) } != 0 {
        return Err(format!(
            "cannot lstat {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    if (lst.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        return Err(format!("{} is not a real directory", path.display()));
    }
    if lst.st_uid != expected_uid {
        return Err(format!(
            "{} is not owned by uid {}",
            path.display(),
            expected_uid
        ));
    }
    let raw = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return Err(format!(
            "cannot open directory {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut fst: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut fst) } != 0
        || (fst.st_mode & libc::S_IFMT) != libc::S_IFDIR
        || fst.st_uid != expected_uid
        || fst.st_dev != lst.st_dev
        || fst.st_ino != lst.st_ino
    {
        return Err(format!(
            "directory inode mismatch opening {}",
            path.display()
        ));
    }
    Ok(fd)
}

/// Open a child directory via `openat` with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`
/// and compare `(st_dev, st_ino)` against `fstatat(AT_SYMLINK_NOFOLLOW)`.
fn openat_dir_nofollow(
    parent_fd: i32,
    name: &str,
    expected_uid: u32,
) -> std::result::Result<OwnedFd, String> {
    if name.is_empty() || name.contains('/') || name == "." || name == ".." {
        return Err(format!("invalid directory component {name:?}"));
    }
    let c_name = CString::new(name).map_err(|_| format!("nul in directory component {name:?}"))?;
    let mut lst: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe {
        libc::fstatat(
            parent_fd,
            c_name.as_ptr(),
            &mut lst,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(format!(
            "cannot fstatat {name}: {}",
            std::io::Error::last_os_error()
        ));
    }
    if (lst.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        return Err(format!("{name} is not a real directory"));
    }
    if lst.st_uid != expected_uid {
        return Err(format!("{name} is not owned by uid {expected_uid}"));
    }
    let raw = unsafe {
        libc::openat(
            parent_fd,
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return Err(format!(
            "openat directory {name} failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut fst: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut fst) } != 0
        || (fst.st_mode & libc::S_IFMT) != libc::S_IFDIR
        || fst.st_uid != expected_uid
        || fst.st_dev != lst.st_dev
        || fst.st_ino != lst.st_ino
    {
        return Err(format!("directory inode mismatch on {name}"));
    }
    Ok(fd)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodexRolloutMeta {
    path: PathBuf,
    pub id: String,
    pub session_id: String,
    pub parent_thread_id: Option<String>,
    pub cwd: Option<String>,
    pub agent_type: Option<String>,
    pub rollout_dev: u64,
    pub rollout_ino: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RolloutLookupError {
    /// No rollout matching `target_id` exists yet under `<H>/sessions` (eligible for fresh
    /// candidate retry when owner + lock + continuous watch are already valid).
    NotFound(String),
    /// Hard XB2 or metadata violation (symlink, FIFO, oversize, duplicate, wrong session/parent).
    /// Never eligible for retry candidate creation.
    Invalid(String),
}

impl std::fmt::Display for RolloutLookupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RolloutLookupError::NotFound(s) | RolloutLookupError::Invalid(s) => f.write_str(s),
        }
    }
}

/// Walk `<canon_home>/sessions` using directory fds (`O_NOFOLLOW`) and locate the unique
/// regular bounded rollout for `target_id` (§2.1, §2.3, XB2).
pub fn verify_codex_rollout(
    canon_home: &Path,
    target_id: &str,
    expected_session_id: &str,
    expected_parent_id: Option<&str>,
) -> std::result::Result<CodexRolloutMeta, RolloutLookupError> {
    if !crate::claim::is_uuid_shaped(target_id) {
        return Err(RolloutLookupError::Invalid(format!(
            "XB2: target thread id {target_id:?} is not UUID-shaped"
        )));
    }
    if !crate::claim::is_uuid_shaped(expected_session_id) {
        return Err(RolloutLookupError::Invalid(format!(
            "XB2: session id {expected_session_id:?} is not UUID-shaped"
        )));
    }
    if let Some(parent_id) = expected_parent_id {
        if !crate::claim::is_uuid_shaped(parent_id) {
            return Err(RolloutLookupError::Invalid(format!(
                "XB2: parent thread id {parent_id:?} is not UUID-shaped"
            )));
        }
        if crate::claim::validate_subagent_id(target_id).is_err() {
            return Err(RolloutLookupError::Invalid(format!(
                "XB2: child thread id {target_id:?} failed validate_subagent_id"
            )));
        }
        if target_id == parent_id {
            return Err(RolloutLookupError::Invalid(
                "XB2: child thread id cannot equal root parent id".to_string(),
            ));
        }
    } else if target_id != expected_session_id {
        return Err(RolloutLookupError::Invalid(
            "XB2: root registration requires target_id == session_id".to_string(),
        ));
    }

    let euid = effective_uid();
    let home_fd = open_dir_nofollow(canon_home, euid).map_err(RolloutLookupError::Invalid)?;
    let sessions_path = canon_home.join("sessions");
    let mut lst_sessions: libc::stat = unsafe { std::mem::zeroed() };
    let sessions_c = CString::new("sessions").unwrap();
    let rc_s = unsafe {
        libc::fstatat(
            home_fd.as_raw_fd(),
            sessions_c.as_ptr(),
            &mut lst_sessions,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc_s != 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::NotFound {
            return Err(RolloutLookupError::NotFound(
                "sessions directory does not exist yet".to_string(),
            ));
        }
        return Err(RolloutLookupError::Invalid(format!(
            "XB2: cannot stat sessions directory: {err}"
        )));
    }
    let sessions_fd = openat_dir_nofollow(home_fd.as_raw_fd(), "sessions", euid)
        .map_err(RolloutLookupError::Invalid)?;
    let canon_sessions = std::fs::canonicalize(&sessions_path)
        .map_err(|e| RolloutLookupError::Invalid(format!("XB2: canonicalize sessions: {e}")))?;
    if !canon_sessions.starts_with(canon_home) || canon_sessions != sessions_path {
        return Err(RolloutLookupError::Invalid(
            "XB2: sessions directory escapes canonical codex home".to_string(),
        ));
    }

    let mut matches = Vec::new();
    walk_sessions_dir_fd(
        sessions_fd.as_raw_fd(),
        &canon_sessions,
        target_id,
        expected_session_id,
        expected_parent_id,
        euid,
        0,
        &mut matches,
    )?;

    if matches.is_empty() {
        return Err(RolloutLookupError::NotFound(format!(
            "no rollout found for {target_id} under {}",
            canon_sessions.display()
        )));
    }
    if matches.len() > 1 {
        return Err(RolloutLookupError::Invalid(format!(
            "XB2: multiple ({}) rollouts matched {target_id}",
            matches.len()
        )));
    }
    Ok(matches.pop().unwrap())
}

#[allow(clippy::too_many_arguments)]
fn walk_sessions_dir_fd(
    dir_fd: i32,
    canon_sessions: &Path,
    target_id: &str,
    expected_session_id: &str,
    expected_parent_id: Option<&str>,
    euid: u32,
    depth: usize,
    matches: &mut Vec<CodexRolloutMeta>,
) -> std::result::Result<(), RolloutLookupError> {
    if depth > 8 {
        return Err(RolloutLookupError::Invalid(
            "XB2: sessions directory tree exceeds maximum depth".to_string(),
        ));
    }

    let dup_fd = unsafe { libc::dup(dir_fd) };
    if dup_fd < 0 {
        return Err(RolloutLookupError::Invalid(format!(
            "XB2: dup dir_fd failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let dirp = unsafe { libc::fdopendir(dup_fd) };
    if dirp.is_null() {
        unsafe {
            libc::close(dup_fd);
        }
        return Err(RolloutLookupError::Invalid(format!(
            "XB2: fdopendir failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    let mut entry_names = Vec::new();
    loop {
        let ent = unsafe { libc::readdir(dirp) };
        if ent.is_null() {
            break;
        }
        let name_c = unsafe { std::ffi::CStr::from_ptr((*ent).d_name.as_ptr()) };
        let Ok(name_str) = name_c.to_str() else {
            unsafe {
                libc::closedir(dirp);
            }
            return Err(RolloutLookupError::Invalid(
                "XB2: non-utf8 entry in sessions directory".to_string(),
            ));
        };
        if name_str == "." || name_str == ".." {
            continue;
        }
        entry_names.push(name_str.to_string());
    }
    unsafe {
        libc::closedir(dirp);
    }
    entry_names.sort();

    let id_suffix = format!("{target_id}.jsonl");

    for name in entry_names {
        let c_name = CString::new(name.as_str())
            .map_err(|_| RolloutLookupError::Invalid("XB2: nul in entry name".to_string()))?;
        let mut lst: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatat(dir_fd, c_name.as_ptr(), &mut lst, libc::AT_SYMLINK_NOFOLLOW) }
            != 0
        {
            return Err(RolloutLookupError::Invalid(format!(
                "XB2: fstatat failed on {name}: {}",
                std::io::Error::last_os_error()
            )));
        }

        let ftype = lst.st_mode & libc::S_IFMT;
        if ftype == libc::S_IFDIR {
            let child_fd =
                openat_dir_nofollow(dir_fd, &name, euid).map_err(RolloutLookupError::Invalid)?;
            walk_sessions_dir_fd(
                child_fd.as_raw_fd(),
                canon_sessions,
                target_id,
                expected_session_id,
                expected_parent_id,
                euid,
                depth + 1,
                matches,
            )?;
            continue;
        }

        let name_mentions_target = name.ends_with(&id_suffix) || name.contains(target_id);
        if !name.ends_with(".jsonl") && !name_mentions_target {
            continue;
        }

        if ftype != libc::S_IFREG {
            return Err(RolloutLookupError::Invalid(format!(
                "XB2: rollout entry {name} is not a regular file (mode=0o{:o})",
                lst.st_mode
            )));
        }
        if lst.st_uid != euid {
            return Err(RolloutLookupError::Invalid(format!(
                "XB2: rollout entry {name} is owned by uid {} != {euid}",
                lst.st_uid
            )));
        }

        let raw_file = unsafe {
            libc::openat(
                dir_fd,
                c_name.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            )
        };
        if raw_file < 0 {
            return Err(RolloutLookupError::Invalid(format!(
                "XB2: openat failed on {name}: {}",
                std::io::Error::last_os_error()
            )));
        }
        let file_fd = unsafe { OwnedFd::from_raw_fd(raw_file) };

        let mut fst: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(file_fd.as_raw_fd(), &mut fst) } != 0
            || (fst.st_mode & libc::S_IFMT) != libc::S_IFREG
            || fst.st_uid != euid
            || fst.st_dev != lst.st_dev
            || fst.st_ino != lst.st_ino
        {
            return Err(RolloutLookupError::Invalid(format!(
                "XB2: opened inode mismatch on {name}"
            )));
        }

        let canon_file = opened_fd_kernel_path(file_fd.as_raw_fd()).map_err(|e| {
            RolloutLookupError::Invalid(format!("XB2: cannot resolve opened rollout path: {e}"))
        })?;
        if !canon_file.starts_with(canon_sessions) {
            return Err(RolloutLookupError::Invalid(format!(
                "XB2: rollout {name} escapes canonical sessions directory"
            )));
        }

        let first_line = read_bounded_first_line(&mut std::fs::File::from(file_fd), &name)?;
        if first_line.trim().is_empty() {
            if name_mentions_target {
                return Err(RolloutLookupError::Invalid(format!(
                    "XB2: rollout {name} has empty first line"
                )));
            }
            continue;
        }

        let val: Value = match serde_json::from_str(&first_line) {
            Ok(v) => v,
            Err(e) => {
                if name_mentions_target {
                    return Err(RolloutLookupError::Invalid(format!(
                        "XB2: invalid JSON in rollout {name}: {e}"
                    )));
                }
                continue;
            }
        };

        if val.get("type").and_then(|v| v.as_str()) != Some("session_meta") {
            if name_mentions_target {
                return Err(RolloutLookupError::Invalid(format!(
                    "XB2: first line of {name} is not session_meta"
                )));
            }
            continue;
        }

        let Some(payload) = val.get("payload").and_then(|v| v.as_object()) else {
            if name_mentions_target {
                return Err(RolloutLookupError::Invalid(format!(
                    "XB2: session_meta in {name} missing payload object"
                )));
            }
            continue;
        };

        let Some(id_str) = payload.get("id").and_then(|v| v.as_str()) else {
            if name_mentions_target {
                return Err(RolloutLookupError::Invalid(format!(
                    "XB2: session_meta in {name} missing string payload.id"
                )));
            }
            continue;
        };

        if name_mentions_target && id_str != target_id {
            return Err(RolloutLookupError::Invalid(format!(
                "XB2: rollout {name} has payload.id={id_str:?} != expected {target_id:?}"
            )));
        }
        if id_str != target_id {
            continue;
        }

        let Some(sess_str) = payload.get("session_id").and_then(|v| v.as_str()) else {
            return Err(RolloutLookupError::Invalid(format!(
                "XB2: rollout {name} missing string payload.session_id"
            )));
        };
        if sess_str != expected_session_id {
            return Err(RolloutLookupError::Invalid(format!(
                "XB2: rollout {name} has payload.session_id={sess_str:?} != expected {expected_session_id:?}"
            )));
        }

        let parent_val = payload.get("parent_thread_id");
        let parent_thread_id = match expected_parent_id {
            Some(expected_parent) => {
                let Some(actual_parent) = parent_val.and_then(|v| v.as_str()) else {
                    return Err(RolloutLookupError::Invalid(format!(
                        "XB2: child rollout {name} missing string payload.parent_thread_id"
                    )));
                };
                if actual_parent != expected_parent {
                    return Err(RolloutLookupError::Invalid(format!(
                        "XB2: child rollout {name} has parent_thread_id={actual_parent:?} != {expected_parent:?}"
                    )));
                }
                Some(actual_parent.to_string())
            }
            None => {
                if let Some(pv) = parent_val {
                    if !pv.is_null() {
                        return Err(RolloutLookupError::Invalid(format!(
                            "XB2: root rollout {name} has non-null parent_thread_id={pv}"
                        )));
                    }
                }
                if payload
                    .get("source")
                    .and_then(|s| s.get("subagent"))
                    .is_some()
                {
                    return Err(RolloutLookupError::Invalid(format!(
                        "XB2: subagent rollout {name} cannot register as root"
                    )));
                }
                None
            }
        };

        let cwd = payload
            .get("cwd")
            .and_then(|v| v.as_str())
            .map(String::from);
        let agent_type = payload
            .get("source")
            .and_then(|s| s.get("subagent"))
            .and_then(|sub| sub.get("thread_spawn"))
            .and_then(|ts| {
                ts.get("agent_role")
                    .and_then(|v| v.as_str())
                    .or_else(|| ts.get("agent_nickname").and_then(|v| v.as_str()))
            })
            .map(String::from);

        matches.push(CodexRolloutMeta {
            path: canon_file,
            id: id_str.to_string(),
            session_id: sess_str.to_string(),
            parent_thread_id,
            cwd,
            agent_type,
            rollout_dev: fst.st_dev as u64,
            rollout_ino: fst.st_ino as u64,
        });
    }

    Ok(())
}

fn read_bounded_first_line(
    file: &mut std::fs::File,
    name: &str,
) -> std::result::Result<String, RolloutLookupError> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    loop {
        match file.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if let Some(nl_pos) = chunk[..n].iter().position(|&b| b == b'\n') {
                    if buf.len() + nl_pos > MAX_CODEX_ROLLOUT_FIRST_LINE_BYTES {
                        return Err(RolloutLookupError::Invalid(format!(
                            "XB2: first line of {name} exceeds 1 MiB cap"
                        )));
                    }
                    buf.extend_from_slice(&chunk[..nl_pos]);
                    break;
                }
                if buf.len() + n > MAX_CODEX_ROLLOUT_FIRST_LINE_BYTES {
                    return Err(RolloutLookupError::Invalid(format!(
                        "XB2: first line of {name} exceeds 1 MiB cap"
                    )));
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(RolloutLookupError::Invalid(format!(
                    "XB2: error reading rollout {name}: {e}"
                )));
            }
        }
    }
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    String::from_utf8(buf).map_err(|_| {
        RolloutLookupError::Invalid(format!("XB2: first line of {name} is not valid UTF-8"))
    })
}

/// Check whether `pid` in `proc_root` has a canonical executable matching
/// `config.trusted_codex_exes` (by canonical file name by default, or exact canonical path when
/// `config.codex_exe_strict` is set), rechecking `starttime` and `exe` after canonicalization.
pub fn is_trusted_codex_owner_step(
    config: &CodexConfig,
    pid: u32,
    expected_start: &str,
) -> Option<PathBuf> {
    if config.trusted_codex_exes.is_empty() {
        return None;
    }
    let exe = crate::process::exe_path(&config.proc_root, pid).ok()?;
    let canon_exe = std::fs::canonicalize(&exe).ok()?;
    let matched = crate::process::evaluate_trusted_exe(
        &config.trusted_codex_exes,
        &canon_exe,
        config.codex_exe_strict,
    );
    match matched {
        crate::process::ExeMatch::NoMatch => return None,
        crate::process::ExeMatch::RefusedPathDrift => {
            if crate::process::starttime(&config.proc_root, pid)
                .ok()
                .as_deref()
                == Some(expected_start)
            {
                crate::process::record_exe_drift(
                    &config.exe_drift,
                    pid,
                    expected_start,
                    canon_exe,
                    true,
                    crate::storage::now_epoch_secs(),
                );
            }
            return None;
        }
        crate::process::ExeMatch::ExactPath | crate::process::ExeMatch::NameOnly => {}
    }
    if crate::process::starttime(&config.proc_root, pid)
        .ok()
        .as_deref()
        != Some(expected_start)
    {
        return None;
    }
    let exe_after = crate::process::exe_path(&config.proc_root, pid).ok()?;
    if std::fs::canonicalize(&exe_after).ok().as_ref() != Some(&canon_exe) {
        return None;
    }
    match matched {
        crate::process::ExeMatch::NameOnly => {
            crate::process::record_exe_drift(
                &config.exe_drift,
                pid,
                expected_start,
                canon_exe.clone(),
                false,
                crate::storage::now_epoch_secs(),
            );
        }
        crate::process::ExeMatch::ExactPath => {
            crate::process::clear_exe_drift_if_replaced(&config.exe_drift, &config.proc_root, pid);
        }
        _ => {}
    }
    Some(canon_exe)
}

/// Find the nearest ancestor in `peer`'s pinned ancestry walk whose `/proc/<pid>/exe`
/// canonicalizes to one of `config.trusted_codex_exes`.
pub fn find_nearest_codex_owner_from_peer(
    config: &CodexConfig,
    peer: &PeerCred,
) -> Option<(u32, String, PathBuf)> {
    if config.trusted_codex_exes.is_empty() {
        return None;
    }
    for (pid, start) in Ancestry::from_peer(&config.proc_root, peer) {
        if let Some(canon_exe) = is_trusted_codex_owner_step(config, pid, &start) {
            return Some((pid, start, canon_exe));
        }
    }
    None
}

/// An admitted Codex root session (`P`) with its continuous writer-lease witness (§2.1, §6.2).
#[derive(Debug)]
pub struct CodexRootEntry {
    rollout_path: PathBuf,
    pub root_id: String,
    pub codex_home: PathBuf,
    pub owner_pid: u32,
    pub owner_starttime: String,
    pub owner_boot_id: Option<String>,
    pub owner_uid: Option<u32>,
    pub generation: u64,
    pub launch_label: [Option<String>; 2],
    pub label: String,
    pub cwd: Option<String>,
    pub registered_at: i64,
    registered_at_ms: i64,
    pub rollout_dev: u64,
    pub rollout_ino: u64,
    pub watch: Arc<LockLeaseWatch>,
}

impl CodexRootEntry {
    pub fn snapshot(&self) -> CodexRootSnapshot {
        CodexRootSnapshot {
            root_id: self.root_id.clone(),
            codex_home: self.codex_home.clone(),
            owner_pid: self.owner_pid,
            owner_starttime: self.owner_starttime.clone(),
            owner_boot_id: self.owner_boot_id.clone(),
            owner_uid: self.owner_uid,
            generation: self.generation,
            launch_label: self.launch_label.clone(),
            label: self.label.clone(),
            cwd: self.cwd.clone(),
            registered_at: self.registered_at,
            rollout_dev: self.rollout_dev,
            rollout_ino: self.rollout_ino,
        }
    }

    pub fn to_stale(&self) -> StaleCodexRoot {
        StaleCodexRoot {
            root_id: self.root_id.clone(),
            codex_home: self.codex_home.clone(),
            rollout_dev: self.rollout_dev,
            rollout_ino: self.rollout_ino,
            label: self.label.clone(),
            cwd: self.cwd.clone(),
            generation: self.generation,
        }
    }
}

/// A parked (`StaleAfterResume`) Codex root record (`active = 0, revoked = 0`) that is
/// non-addressable while parked, but rebindable via full witness re-attestation (§6.2).
#[derive(Debug, Clone)]
pub struct StaleCodexRoot {
    pub root_id: String,
    pub codex_home: PathBuf,
    pub rollout_dev: u64,
    pub rollout_ino: u64,
    pub label: String,
    pub cwd: Option<String>,
    pub generation: u64,
}

/// A bounded, non-addressable retry candidate retained when a fresh `SessionStart`
/// (`startup`, `clear`, `fork`) validates owner + lock + continuous watch before
/// the rollout file is flushed to disk (§2.1).
#[derive(Debug)]
pub struct CodexRetryCandidate {
    pub root_id: String,
    pub codex_home: PathBuf,
    pub owner_pid: u32,
    pub owner_starttime: String,
    pub label: [Option<String>; 2],
    pub cwd_hint: Option<String>,
    pub watch: LockLeaseWatch,
}

/// Active child turn record `(P, X, root_generation, active_turn_ids)` (§2.3).
#[derive(Debug, Clone)]
pub struct CodexChildState {
    pub root_id: String,
    pub child_id: String,
    pub root_generation: u64,
    pub owner_pid: u32,
    pub owner_starttime: String,
    pub agent_type: Option<String>,
    pub rollout_dev: u64,
    pub rollout_ino: u64,
    pub active_turns: HashSet<String>,
    pub stopped_turns: HashSet<String>,
    pub stopped_all: bool,
}

#[derive(Debug, Clone)]
pub struct CodexRootSnapshot {
    pub root_id: String,
    pub codex_home: PathBuf,
    pub owner_pid: u32,
    pub owner_starttime: String,
    pub owner_boot_id: Option<String>,
    pub owner_uid: Option<u32>,
    pub generation: u64,
    pub launch_label: [Option<String>; 2],
    pub label: String,
    pub cwd: Option<String>,
    pub registered_at: i64,
    pub rollout_dev: u64,
    pub rollout_ino: u64,
}

/// In-memory store of admitted Codex roots, retry candidates, parked (`StaleAfterResume`)
/// roots, active child turns, and explicitly operator-revoked (`RevokedByOperator`) roots (§6.2).
#[derive(Debug)]
pub struct CodexStore {
    next_generation: u64,
    roots: HashMap<String, CodexRootEntry>,
    candidates: HashMap<String, CodexRetryCandidate>,
    stale_roots: HashMap<String, StaleCodexRoot>,
    children: HashMap<(String, String), CodexChildState>,
    revoked_by_operator: HashSet<String>,
    noted_unavailable_roots: HashSet<String>,
    load_failed: bool,
}

impl Default for CodexStore {
    fn default() -> Self {
        Self::new(0, HashSet::new())
    }
}

/// Parameters for admitting or revalidating a fresh Codex root `P` (`startup`, `clear`, `fork`).
pub struct FreshRootRegistration<'a> {
    pub owner_pid: u32,
    pub owner_starttime: &'a str,
    pub root_id: &'a str,
    pub cwd_hint: Option<&'a str>,
    pub label_override: Option<&'a str>,
    pub allow_candidate: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidateRootError {
    RolloutNotReady(String),
    Rejected(String),
}

impl std::fmt::Display for ValidateRootError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RolloutNotReady(msg) | Self::Rejected(msg) => f.write_str(msg),
        }
    }
}

impl From<String> for ValidateRootError {
    fn from(msg: String) -> Self {
        Self::Rejected(msg)
    }
}

impl CodexStore {
    fn launch_labels(
        config: &CodexConfig,
        pid: u32,
        starttime: &str,
        explicit: Option<&str>,
    ) -> [Option<String>; 2] {
        if let Some(value) = explicit.filter(|value| crate::labels::valid(value)) {
            return [Some(value.to_owned()), None];
        }
        // A shared app-server's environment belongs to none of its clients, even its first.
        if !crate::process::cmdline(&config.proc_root, pid).is_ok_and(|argv| {
            matches!(
                argv.get(1).map(String::as_str),
                Some("--no-daemon" | "exec")
            ) && !argv.iter().skip(1).any(|arg| arg == "app-server")
        }) {
            return Default::default();
        }
        crate::process::launch_labels(&config.proc_root, pid, starttime).unwrap_or_default()
    }

    fn registration_label(cwd: Option<&str>, launch: Option<&str>) -> String {
        launch
            .filter(|label| crate::labels::valid(label))
            .or_else(|| {
                cwd.and_then(|p| Path::new(p).file_name()?.to_str())
                    .filter(|label| crate::labels::valid(label))
            })
            .unwrap_or_default()
            .to_owned()
    }

    pub(crate) fn transcript_generation(&self, root_id: &str) -> Option<u64> {
        self.roots.get(root_id).map(|root| root.generation)
    }

    pub(crate) fn transcript_registered_at_ms(&self, root_id: &str) -> Option<i64> {
        self.roots.get(root_id).map(|root| root.registered_at_ms)
    }

    pub fn new(max_persisted_generation: u64, initially_revoked: HashSet<String>) -> Self {
        Self::with_stale(max_persisted_generation, initially_revoked, HashMap::new())
    }

    pub fn with_stale(
        max_persisted_generation: u64,
        initially_revoked: HashSet<String>,
        initially_stale: HashMap<String, StaleCodexRoot>,
    ) -> Self {
        Self {
            next_generation: max_persisted_generation.saturating_add(1),
            roots: HashMap::new(),
            candidates: HashMap::new(),
            stale_roots: initially_stale,
            children: HashMap::new(),
            revoked_by_operator: initially_revoked,
            noted_unavailable_roots: HashSet::new(),
            load_failed: false,
        }
    }

    pub fn mark_load_failed(&mut self) {
        self.load_failed = true;
    }

    pub fn is_revoked(&self, root_id: &str) -> bool {
        self.load_failed || self.revoked_by_operator.contains(root_id)
    }

    pub fn is_stale(&self, root_id: &str) -> bool {
        self.stale_roots.contains_key(root_id)
    }

    pub fn has_root(&self, root_id: &str) -> bool {
        self.roots.contains_key(root_id)
    }

    pub fn roots_iter(&self) -> impl Iterator<Item = (&String, &CodexRootEntry)> {
        self.roots.iter()
    }

    /// Record that the one-shot unavailable note has been emitted for `root_id`.
    /// Returns `true` the first time it is called for `root_id`, and `false` on all subsequent calls.
    pub fn take_unavailable_note(&mut self, root_id: &str) -> bool {
        self.noted_unavailable_roots.insert(root_id.to_string())
    }

    /// Park an admitted root `P` into `StaleAfterResume` (`active = 0, revoked = 0`) on normal
    /// `SessionEnd`, thread unload (`thread/unsubscribe`), owner exit, or lease close (§6.2.1).
    /// While parked, `P` is not in `self.roots` (MCP calls fail closed), but `P` can re-attest
    /// via `rebind_resumed_root` when a trusted owner holds `<P>.lock` and valid rollout metadata.
    pub fn park_root_for_resume(&mut self, root_id: &str) -> Option<(u32, u64)> {
        self.candidates.remove(root_id);
        self.children.retain(|(p, _), _| p != root_id);
        if let Some(entry) = self.roots.remove(root_id) {
            let info = (entry.owner_pid, entry.generation);
            if !self.is_revoked(root_id) {
                self.stale_roots
                    .insert(root_id.to_string(), entry.to_stale());
            }
            Some(info)
        } else {
            None
        }
    }

    /// Put a root `P` into `RevokedByOperator` (`active = 0, revoked = 1`) — sticky refusal
    /// even when the caller holds a valid live `<P>.lock` and matching rollout witness (§6.2.1).
    pub fn revoke_by_operator(&mut self, root_id: &str) -> Option<(u32, u64)> {
        if let Some(entry) = self.roots.remove(root_id) {
            let info = (entry.owner_pid, entry.generation);
            self.stale_roots
                .insert(root_id.to_string(), entry.to_stale());
            self.revoked_by_operator.insert(root_id.to_string());
            self.candidates.remove(root_id);
            self.children.retain(|(p, _), _| p != root_id);
            Some(info)
        } else {
            self.revoked_by_operator.insert(root_id.to_string());
            self.candidates.remove(root_id);
            self.children.retain(|(p, _), _| p != root_id);
            None
        }
    }

    /// Clear `RevokedByOperator` back to `StaleAfterResume` on explicit operator `--unrevoke` (§6.2.1).
    pub fn unrevoke_by_operator(&mut self, root_id: &str) -> bool {
        self.noted_unavailable_roots.remove(root_id);
        self.revoked_by_operator.remove(root_id)
    }

    /// Transition a root on normal `SessionEnd` to `StaleAfterResume` (`park_root_for_resume`)
    /// so it is no longer live, yet can be rebound if later resumed with a valid witness (§6.2.1).
    pub fn end_root(&mut self, root_id: &str) -> Option<(u32, u64)> {
        self.park_root_for_resume(root_id)
    }

    /// Resolve the canonical trusted home `H` under which `owner_pid` currently holds
    /// `<H>/thread-writer-locks/<root_id>.lock`, installing a `LockLeaseWatch`.
    fn locate_lock_home_and_watch(
        config: &CodexConfig,
        owner_pid: u32,
        owner_starttime: &str,
        root_id: &str,
    ) -> std::result::Result<(PathBuf, LockLeaseWatch), String> {
        let euid = effective_uid();
        let mut matched: Option<(PathBuf, LockLeaseWatch)> = None;

        for configured in &config.codex_homes {
            let Ok(canon_home) = std::fs::canonicalize(configured) else {
                continue;
            };
            let Ok(meta) = std::fs::symlink_metadata(&canon_home) else {
                continue;
            };
            if !meta.is_dir() || meta.uid() != euid {
                continue;
            }
            let Ok(watch) = LockLeaseWatch::install(&canon_home, root_id) else {
                continue;
            };
            if watch
                .verify_continuity(&config.proc_root, owner_pid, owner_starttime)
                .is_err()
            {
                continue;
            }
            if matched.is_some() {
                return Err(format!(
                    "duplicate writer lock for {root_id} across multiple configured codex homes"
                ));
            }
            matched = Some((canon_home, watch));
        }

        matched.ok_or_else(|| {
            format!(
                "owner pid={owner_pid} does not hold a valid writer lock for {root_id} in any configured --codex-home"
            )
        })
    }

    /// Admit or revalidate a fresh root `P` (`startup`, `clear`, `fork`).
    pub fn register_fresh_root(
        &mut self,
        config: &CodexConfig,
        req: FreshRootRegistration<'_>,
    ) -> std::result::Result<Option<CodexRootSnapshot>, String> {
        let FreshRootRegistration {
            owner_pid,
            owner_starttime,
            root_id,
            cwd_hint,
            label_override,
            allow_candidate,
        } = req;
        if !crate::claim::is_uuid_shaped(root_id) {
            return Err(format!("invalid codex root UUID: {root_id:?}"));
        }
        if self.is_revoked(root_id) {
            return Err(format!(
                "codex root {root_id} has been revoked by operator; start a fresh codex thread"
            ));
        }
        if self.stale_roots.contains_key(root_id) {
            return self
                .rebind_resumed_root(
                    config,
                    owner_pid,
                    owner_starttime,
                    root_id,
                    cwd_hint,
                    label_override,
                )
                .map(Some);
        }

        if self.roots.contains_key(root_id) {
            let continuity = self.roots.get(root_id).unwrap().watch.verify_continuity(
                &config.proc_root,
                owner_pid,
                owner_starttime,
            );
            let same_owner = self
                .roots
                .get(root_id)
                .is_some_and(|r| r.owner_pid == owner_pid && r.owner_starttime == owner_starttime);
            if same_owner && continuity.is_ok() {
                let canon_home = self.roots.get(root_id).unwrap().codex_home.clone();
                verify_codex_rollout(&canon_home, root_id, root_id, None).map_err(|e| {
                    self.park_root_for_resume(root_id);
                    format!("codex root {root_id} rollout revalidation failed: {e}")
                })?;
                if let Err(e) = self.roots.get(root_id).unwrap().watch.verify_continuity(
                    &config.proc_root,
                    owner_pid,
                    owner_starttime,
                ) {
                    self.park_root_for_resume(root_id);
                    return Err(format!("codex root {root_id} lease lost: {e}"));
                }
                return Ok(self.roots.get(root_id).map(CodexRootEntry::snapshot));
            } else {
                let existing = self.roots.get(root_id).unwrap();
                let other_alive = existing
                    .watch
                    .verify_continuity(
                        &config.proc_root,
                        existing.owner_pid,
                        &existing.owner_starttime,
                    )
                    .is_ok();
                if other_alive {
                    return Err(format!(
                        "duplicate codex root {root_id} already owned by live pid {}",
                        existing.owner_pid
                    ));
                }
                self.park_root_for_resume(root_id);
                return self
                    .rebind_resumed_root(
                        config,
                        owner_pid,
                        owner_starttime,
                        root_id,
                        cwd_hint,
                        label_override,
                    )
                    .map(Some);
            }
        }

        let (canon_home, watch, label, candidate_cwd) =
            if let Some(cand) = self.candidates.remove(root_id) {
                if cand.owner_pid != owner_pid || cand.owner_starttime != owner_starttime {
                    return Err(format!(
                        "codex candidate {root_id} owner changed during retry"
                    ));
                }
                if let Err(e) =
                    cand.watch
                        .verify_continuity(&config.proc_root, owner_pid, owner_starttime)
                {
                    return Err(format!("codex candidate {root_id} lease lost: {e}"));
                }
                (cand.codex_home, cand.watch, cand.label, cand.cwd_hint)
            } else {
                let (canon_home, watch) =
                    Self::locate_lock_home_and_watch(config, owner_pid, owner_starttime, root_id)?;
                let label = Self::launch_labels(config, owner_pid, owner_starttime, label_override);
                let cwd = cwd_hint.map(String::from);
                (canon_home, watch, label, cwd)
            };

        match verify_codex_rollout(&canon_home, root_id, root_id, None) {
            Ok(rollout_meta) => {
                if let Err(e) =
                    watch.verify_continuity(&config.proc_root, owner_pid, owner_starttime)
                {
                    return Err(format!(
                        "codex root {root_id} lease lost during admission commit: {e}"
                    ));
                }
                let generation = self.next_generation;
                self.next_generation = self.next_generation.saturating_add(1);
                let final_cwd = rollout_meta.cwd.or(candidate_cwd);
                let final_label = Self::registration_label(
                    final_cwd.as_deref(),
                    label.iter().flatten().next().map(String::as_str),
                );
                self.noted_unavailable_roots.remove(root_id);
                let owner_boot_id =
                    crate::process_identity::boot_id_for_proc_root(&config.proc_root);
                let owner_uid = crate::process::owner_uid(&config.proc_root, owner_pid).ok();
                let entry = CodexRootEntry {
                    rollout_path: rollout_meta.path,
                    root_id: root_id.to_string(),
                    codex_home: canon_home,
                    owner_pid,
                    owner_starttime: owner_starttime.to_string(),
                    owner_boot_id,
                    owner_uid,
                    generation,
                    launch_label: label,
                    label: final_label,
                    cwd: final_cwd,
                    registered_at: crate::storage::now_epoch_secs(),
                    registered_at_ms: chrono::Utc::now().timestamp_millis(),
                    rollout_dev: rollout_meta.rollout_dev,
                    rollout_ino: rollout_meta.rollout_ino,
                    watch: Arc::new(watch),
                };
                let snap = entry.snapshot();
                self.roots.insert(root_id.to_string(), entry);
                Ok(Some(snap))
            }
            Err(RolloutLookupError::NotFound(msg)) if allow_candidate => {
                if let Err(e) =
                    watch.verify_continuity(&config.proc_root, owner_pid, owner_starttime)
                {
                    return Err(format!("codex candidate {root_id} lease lost: {e}"));
                }
                self.candidates.insert(
                    root_id.to_string(),
                    CodexRetryCandidate {
                        root_id: root_id.to_string(),
                        codex_home: canon_home,
                        owner_pid,
                        owner_starttime: owner_starttime.to_string(),
                        label,
                        cwd_hint: candidate_cwd,
                        watch,
                    },
                );
                tracing::debug!(root_id = %root_id, %msg, "retained codex retry candidate awaiting rollout flush");
                Ok(None)
            }
            Err(e) => {
                if matches!(e, RolloutLookupError::Invalid(_)) {
                    self.park_root_for_resume(root_id);
                }
                Err(format!("codex root {root_id} admission refused: {e}"))
            }
        }
    }

    /// Re-attest from scratch and atomically rebind a resumed Codex root `P` on
    /// `SessionStart(source="resume")` or first hook after resume/restart (§6.2.2).
    pub fn rebind_resumed_root(
        &mut self,
        config: &CodexConfig,
        owner_pid: u32,
        owner_starttime: &str,
        root_id: &str,
        cwd_hint: Option<&str>,
        label_override: Option<&str>,
    ) -> std::result::Result<CodexRootSnapshot, String> {
        // 1. UUID and RevokedByOperator gate (§6.2.2 step 1).
        if !crate::claim::is_uuid_shaped(root_id) {
            return Err(format!("invalid codex root UUID: {root_id:?}"));
        }
        if self.is_revoked(root_id) {
            return Err(format!(
                "codex root {root_id} is revoked by operator; start a fresh codex thread"
            ));
        }

        // 3. Incumbent live-writer check (two-process race protection, §6.2.2 step 3).
        if self.roots.contains_key(root_id) {
            let (inc_pid, inc_start, inc_home, inc_alive) = {
                let inc = self.roots.get(root_id).unwrap();
                let alive = inc
                    .watch
                    .verify_continuity(&config.proc_root, inc.owner_pid, &inc.owner_starttime)
                    .is_ok();
                (
                    inc.owner_pid,
                    inc.owner_starttime.clone(),
                    inc.codex_home.clone(),
                    alive,
                )
            };
            if inc_alive {
                if inc_pid != owner_pid || inc_start != owner_starttime {
                    return Err(format!(
                        "codex root {root_id} already has a live writer pid={inc_pid}"
                    ));
                }
                verify_codex_rollout(&inc_home, root_id, root_id, None).map_err(|e| {
                    self.park_root_for_resume(root_id);
                    format!("codex root {root_id} rollout verification failed on resume: {e}")
                })?;
                if self
                    .roots
                    .get(root_id)
                    .unwrap()
                    .watch
                    .verify_continuity(&config.proc_root, owner_pid, owner_starttime)
                    .is_ok()
                {
                    return Ok(self.roots.get(root_id).unwrap().snapshot());
                }
            }
            self.park_root_for_resume(root_id);
        }

        // 4. Live writer-lock attestation and fresh continuous witness (§6.2.2 step 4).
        let (canon_home, watch) =
            Self::locate_lock_home_and_watch(config, owner_pid, owner_starttime, root_id)?;

        // XR8 / GT3: file history is not an admission key; re-attest metadata and the live lease.
        // See amendment XR8 to the HA9-A.codex spec, §6.2.
        let rollout_meta = match verify_codex_rollout(&canon_home, root_id, root_id, None) {
            Ok(meta) => meta,
            Err(RolloutLookupError::Invalid(e)) => {
                self.park_root_for_resume(root_id);
                return Err(format!(
                    "codex root {root_id} resume refused due to rollout integrity error: {e}"
                ));
            }
            Err(RolloutLookupError::NotFound(e)) => {
                return Err(format!(
                    "codex root {root_id} resume refused: rollout not found: {e}"
                ));
            }
        };

        let prior = self.stale_roots.get(root_id).cloned();
        // 6. Post-rollout lease re-check and atomic rebind (§6.2.2 step 6).
        if let Err(e) = watch.verify_continuity(&config.proc_root, owner_pid, owner_starttime) {
            return Err(format!(
                "codex root {root_id} writer lease lost during resume rebind: {e}"
            ));
        }

        let generation = self.next_generation;
        self.next_generation = self.next_generation.saturating_add(1);

        let final_cwd = rollout_meta
            .cwd
            .or_else(|| cwd_hint.map(String::from))
            .or_else(|| prior.as_ref().and_then(|p| p.cwd.clone()));
        let label = Self::launch_labels(config, owner_pid, owner_starttime, label_override);
        let final_label = Self::registration_label(
            final_cwd.as_deref(),
            label.iter().flatten().next().map(String::as_str),
        );

        self.stale_roots.remove(root_id);
        self.candidates.remove(root_id);
        self.children.retain(|(p, _), _| p != root_id);
        self.noted_unavailable_roots.remove(root_id);

        let owner_boot_id = crate::process_identity::boot_id_for_proc_root(&config.proc_root);
        let owner_uid = crate::process::owner_uid(&config.proc_root, owner_pid).ok();
        let entry = CodexRootEntry {
            rollout_path: rollout_meta.path,
            root_id: root_id.to_string(),
            codex_home: canon_home,
            owner_pid,
            owner_starttime: owner_starttime.to_string(),
            owner_boot_id,
            owner_uid,
            generation,
            launch_label: label,
            label: final_label,
            cwd: final_cwd,
            registered_at: crate::storage::now_epoch_secs(),
            registered_at_ms: chrono::Utc::now().timestamp_millis(),
            rollout_dev: rollout_meta.rollout_dev,
            rollout_ino: rollout_meta.rollout_ino,
            watch: Arc::new(watch),
        };
        let snap = entry.snapshot();
        self.roots.insert(root_id.to_string(), entry);
        Ok(snap)
    }

    /// Revalidate an existing admitted root `P` under `(owner_pid, owner_starttime)`.
    pub fn validate_or_retry_root(
        &mut self,
        config: &CodexConfig,
        owner_pid: u32,
        owner_starttime: &str,
        root_id: &str,
        allow_candidate_retry: bool,
    ) -> std::result::Result<CodexRootSnapshot, ValidateRootError> {
        if !crate::claim::is_uuid_shaped(root_id) {
            return Err(ValidateRootError::Rejected(format!(
                "invalid codex root UUID: {root_id:?}"
            )));
        }
        if self.is_revoked(root_id) {
            return Err(ValidateRootError::Rejected(format!(
                "codex root {root_id} is revoked by operator; start a fresh codex thread"
            )));
        }

        if allow_candidate_retry && self.candidates.contains_key(root_id) {
            match self.register_fresh_root(
                config,
                FreshRootRegistration {
                    owner_pid,
                    owner_starttime,
                    root_id,
                    cwd_hint: None,
                    label_override: None,
                    allow_candidate: true,
                },
            )? {
                Some(snap) => return Ok(snap),
                None => {
                    return Err(ValidateRootError::RolloutNotReady(format!(
                        "codex root {root_id} rollout persistence is still not ready"
                    )));
                }
            }
        }

        let Some(entry) = self.roots.get(root_id) else {
            return Err(ValidateRootError::Rejected(format!(
                "codex root {root_id} is not admitted"
            )));
        };
        if entry.owner_pid != owner_pid || entry.owner_starttime != owner_starttime {
            if entry
                .watch
                .verify_continuity(&config.proc_root, entry.owner_pid, &entry.owner_starttime)
                .is_err()
            {
                self.park_root_for_resume(root_id);
            }
            return Err(ValidateRootError::Rejected(format!(
                "codex root {root_id} does not belong to caller owner pid={owner_pid}"
            )));
        }

        let generation = entry.generation;
        let result =
            self.verify_admitted_root(config, root_id, owner_pid, owner_starttime, generation);
        if result.is_err() {
            self.park_root_for_resume(root_id);
        }
        Ok(result?)
    }

    fn admitted_root(
        &self,
        root_id: &str,
        owner_pid: u32,
        owner_starttime: &str,
        generation: u64,
    ) -> Option<&CodexRootEntry> {
        self.roots.get(root_id).filter(|entry| {
            crate::claim::is_uuid_shaped(root_id)
                && !self.is_revoked(root_id)
                && entry.owner_pid == owner_pid
                && entry.owner_starttime == owner_starttime
                && entry.generation == generation
        })
    }

    fn verify_admitted_root(
        &self,
        config: &CodexConfig,
        root_id: &str,
        owner_pid: u32,
        owner_starttime: &str,
        generation: u64,
    ) -> Result<CodexRootSnapshot, String> {
        let entry = self
            .admitted_root(root_id, owner_pid, owner_starttime, generation)
            .ok_or_else(|| format!("codex root {root_id} is not the admitted registration"))?;
        let continuity = || {
            entry
                .watch
                .verify_continuity(&config.proc_root, owner_pid, owner_starttime)
                .map_err(|e| format!("codex root {root_id} writer lease closed: {e}"))
        };
        continuity()?;
        verify_codex_rollout(&entry.codex_home, root_id, root_id, None)
            .map_err(|e| format!("codex root {root_id} rollout verification failed: {e}"))?;
        continuity()?;
        Ok(entry.snapshot())
    }

    /// Revalidate an active root `P` on a hook (`UserPromptSubmit`, `PreModelRequest`,
    /// `Stop`, `SubagentStart`), or if `P` is not currently active in `self.roots`
    /// (e.g. first hook after bus restart or after `thread/unsubscribe` + `thread/resume`
    /// without a separate `SessionStart`), re-attest and rebind `P` from scratch via
    /// `rebind_resumed_root` (§6.2.2).
    ///
    /// Returns `(snapshot, did_rebind)`.
    pub fn validate_or_rebind_root_on_hook(
        &mut self,
        config: &CodexConfig,
        owner_pid: u32,
        owner_starttime: &str,
        root_id: &str,
        cwd_hint: Option<&str>,
        label_override: Option<&str>,
    ) -> std::result::Result<(CodexRootSnapshot, bool), String> {
        if !crate::claim::is_uuid_shaped(root_id) {
            return Err(format!("invalid codex root UUID: {root_id:?}"));
        }
        if self.is_revoked(root_id) {
            return Err(format!(
                "codex root {root_id} is revoked by operator; start a fresh codex thread"
            ));
        }
        if self.candidates.contains_key(root_id) {
            match self.register_fresh_root(
                config,
                FreshRootRegistration {
                    owner_pid,
                    owner_starttime,
                    root_id,
                    cwd_hint,
                    label_override,
                    allow_candidate: true,
                },
            )? {
                Some(snap) => return Ok((snap, true)),
                None => {
                    return Err(format!(
                        "codex root {root_id} rollout persistence is still not ready"
                    ));
                }
            }
        }
        if self.roots.contains_key(root_id) {
            match self.validate_or_retry_root(config, owner_pid, owner_starttime, root_id, false) {
                Ok(snap) => return Ok((snap, false)),
                Err(e) => {
                    if self.is_revoked(root_id) || self.roots.contains_key(root_id) {
                        return Err(e.to_string());
                    }
                    // Incumbent root lost its lease and was parked into `stale_roots`; fall through
                    // to `rebind_resumed_root` so a new or reloaded owner holding `<root_id>.lock`
                    // can re-attest from scratch.
                }
            }
        }
        let snap = self.rebind_resumed_root(
            config,
            owner_pid,
            owner_starttime,
            root_id,
            cwd_hint,
            label_override,
        )?;
        Ok((snap, true))
    }

    /// Revalidate a root `P` by its ID and expected `generation` alone.
    pub fn validate_root_by_id(
        &mut self,
        config: &CodexConfig,
        root_id: &str,
        expected_generation: Option<u64>,
    ) -> std::result::Result<CodexRootSnapshot, String> {
        if self.is_revoked(root_id) {
            return Err(format!("codex root {root_id} is revoked"));
        }
        let Some(entry) = self.roots.get(root_id) else {
            return Err(format!("codex root {root_id} is not registered"));
        };
        if let Some(gen) = expected_generation {
            if entry.generation != gen {
                return Err(format!(
                    "codex root {root_id} generation {} != expected {gen}",
                    entry.generation
                ));
            }
        }
        let owner_pid = entry.owner_pid;
        let owner_starttime = entry.owner_starttime.clone();
        self.validate_or_retry_root(config, owner_pid, &owner_starttime, root_id, false)
            .map_err(|e| e.to_string())
    }

    /// Sweep all admitted roots and candidates, returning any root IDs whose writer lease
    /// or owner continuity failed so the caller can park/clean up SQLite state.
    pub fn sweep_live_roots(&mut self, config: &CodexConfig) -> Vec<(String, u32, u64)> {
        let root_ids: Vec<String> = self.roots.keys().cloned().collect();
        let mut parked_or_revoked = Vec::new();
        for id in root_ids {
            let prev = self.roots.get(&id).map(|r| (r.owner_pid, r.generation));
            if self.validate_root_by_id(config, &id, None).is_err() {
                let _ = self.park_root_for_resume(&id);
                if let Some((pid, gen)) = prev {
                    parked_or_revoked.push((id, pid, gen));
                }
            }
        }
        let cand_ids: Vec<String> = self.candidates.keys().cloned().collect();
        for id in cand_ids {
            let expired = self.candidates.get(&id).is_none_or(|c| {
                c.watch
                    .verify_continuity(&config.proc_root, c.owner_pid, &c.owner_starttime)
                    .is_err()
            });
            if expired {
                self.candidates.remove(&id);
            }
        }
        parked_or_revoked
    }

    /// Return a snapshot of all currently valid admitted roots after draining their watches.
    pub fn live_roots(&mut self, config: &CodexConfig) -> Vec<CodexRootSnapshot> {
        let _ = self.sweep_live_roots(config);
        let mut out: Vec<CodexRootSnapshot> =
            self.roots.values().map(CodexRootEntry::snapshot).collect();
        out.sort_by(|a, b| a.root_id.cmp(&b.root_id));
        out
    }

    /// Admit or revalidate a direct child `X` under admitted root `P` (§2.3 `admit_codex(P, X)`).
    pub fn admit_child(
        &mut self,
        config: &CodexConfig,
        root_id: &str,
        child_id: &str,
        agent_type_hint: Option<&str>,
    ) -> std::result::Result<(CodexRootSnapshot, CodexChildState), String> {
        if crate::claim::validate_subagent_id(child_id).is_err()
            || !crate::claim::is_uuid_shaped(child_id)
        {
            return Err(format!("invalid codex child thread UUID: {child_id:?}"));
        }
        if child_id == root_id {
            return Err("codex child id cannot equal root id".to_string());
        }
        if self.roots.contains_key(child_id) || self.candidates.contains_key(child_id) {
            return Err(format!(
                "codex thread {child_id} is a root session, not a child"
            ));
        }

        let root_snap = self.validate_root_by_id(config, root_id, None)?;
        let canon_home = root_snap.codex_home.clone();
        let owner_pid = root_snap.owner_pid;
        let owner_starttime = root_snap.owner_starttime.clone();
        let root_generation = root_snap.generation;

        let child_meta = verify_codex_rollout(&canon_home, child_id, root_id, Some(root_id))
            .map_err(|e| format!("admit_codex({root_id}, {child_id}) refused: {e}"))?;

        let key = (root_id.to_string(), child_id.to_string());
        let root_snap = self.validate_root_by_id(config, root_id, Some(root_generation))?;

        let state = self.children.entry(key).or_insert_with(|| CodexChildState {
            root_id: root_id.to_string(),
            child_id: child_id.to_string(),
            root_generation,
            owner_pid,
            owner_starttime: owner_starttime.clone(),
            agent_type: None,
            rollout_dev: child_meta.rollout_dev,
            rollout_ino: child_meta.rollout_ino,
            active_turns: HashSet::new(),
            stopped_turns: HashSet::new(),
            stopped_all: false,
        });
        if state.root_generation != root_generation {
            state.root_generation = root_generation;
            state.owner_pid = owner_pid;
            state.owner_starttime = owner_starttime;
            state.rollout_dev = child_meta.rollout_dev;
            state.rollout_ino = child_meta.rollout_ino;
            state.active_turns.clear();
            state.stopped_turns.clear();
            state.stopped_all = false;
        }
        if let Some(t) = agent_type_hint
            .filter(|s| !s.is_empty())
            .or(child_meta.agent_type.as_deref())
        {
            state.agent_type = crate::inbox::clean_label(t);
        }

        Ok((root_snap, state.clone()))
    }

    pub fn mark_child_turn_active(
        &mut self,
        root_id: &str,
        child_id: &str,
        root_generation: u64,
        turn_id: Option<&str>,
    ) -> Option<CodexChildState> {
        let key = (root_id.to_string(), child_id.to_string());
        let state = self.children.get_mut(&key)?;
        if state.root_generation != root_generation {
            return None;
        }
        state.stopped_all = false;
        let tid = turn_id
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("__active__");
        state.stopped_turns.remove(tid);
        state.active_turns.insert(tid.to_string());
        Some(state.clone())
    }

    /// Repair a missed start on an admitted child call when `params._meta["x-codex-turn-metadata"].turn_id`
    /// is present, without allowing turn creation after `SubagentStop` for that same `turn_id` (§2.2 step 4).
    pub fn repair_child_turn_from_meta(
        &mut self,
        root_id: &str,
        child_id: &str,
        root_generation: u64,
        turn_id: &str,
    ) -> Option<CodexChildState> {
        let tid = turn_id.trim();
        if tid.is_empty() {
            return None;
        }
        let key = (root_id.to_string(), child_id.to_string());
        let state = self.children.get_mut(&key)?;
        if state.root_generation != root_generation {
            return None;
        }
        if state.stopped_all || state.stopped_turns.contains(tid) {
            return None;
        }
        state.active_turns.insert(tid.to_string());
        Some(state.clone())
    }

    /// Clear a child's turn on `SubagentStop` (§2.3: clears only the matching `turn_id` and
    /// `root_generation` so a delayed old `SubagentStop` cannot clear a newer turn).
    pub fn stop_child_turn(
        &mut self,
        root_id: &str,
        child_id: &str,
        root_generation: u64,
        turn_id: Option<&str>,
    ) -> std::result::Result<bool, String> {
        let key = (root_id.to_string(), child_id.to_string());
        let Some(state) = self.children.get_mut(&key) else {
            return Err(format!("codex child {root_id}/{child_id} is not admitted"));
        };
        if state.root_generation != root_generation {
            return Err(format!(
                "codex child {root_id}/{child_id} generation mismatch"
            ));
        }
        match turn_id.filter(|s| !s.trim().is_empty()) {
            Some(tid) => {
                state.stopped_turns.insert(tid.to_string());
                let removed = state.active_turns.remove(tid);
                if !removed
                    && state.active_turns.len() == 1
                    && state.active_turns.contains("__active__")
                {
                    state.active_turns.remove("__active__");
                }
            }
            None => {
                state.stopped_all = true;
                state.active_turns.clear();
            }
        }
        Ok(state.active_turns.is_empty())
    }

    pub fn is_child_active(&self, root_id: &str, child_id: &str, root_generation: u64) -> bool {
        self.children
            .get(&(root_id.to_string(), child_id.to_string()))
            .is_some_and(|s| s.root_generation == root_generation && !s.active_turns.is_empty())
    }
}

#[derive(Debug)]
pub struct CodexRuntime {
    pub config: CodexConfig,
    pub store: CodexStore,
    restart: HashMap<String, RestartRecovery>,
    restart_cursor: usize,
}

impl CodexRuntime {
    pub fn clear_restart_recovery(&mut self, root_id: &str) {
        self.restart.remove(root_id);
    }

    pub fn update_restart_recovery_generation(&mut self, root_id: &str, generation: u64) {
        if let Some(entry) = self.restart.get_mut(root_id) {
            entry.generation = generation;
        }
    }
}

#[derive(Debug, Clone)]
struct RestartRecovery {
    generation: u64,
    owner_pid: u32,
    owner_starttime: String,
    next_attempt: tokio::time::Instant,
    delay: std::time::Duration,
    in_progress: bool,
    last_class: Option<&'static str>,
}

fn note_restart_class(candidate: &mut RestartRecovery, class: &'static str) {
    if candidate.last_class != Some(class) {
        tracing::info!(class, "codex startup recovery");
        candidate.last_class = Some(class);
    }
}

fn defer_restart_recovery(candidate: &mut RestartRecovery, class: &'static str) {
    note_restart_class(candidate, class);
    candidate.in_progress = false;
    candidate.next_attempt = tokio::time::Instant::now() + candidate.delay;
    candidate.delay = (candidate.delay * 2).min(std::time::Duration::from_secs(30));
}

struct RestartAttemptGuard {
    runtime: Arc<Mutex<CodexRuntime>>,
    root_id: String,
    armed: bool,
}

impl Drop for RestartAttemptGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if let Ok(mut rt) = self.runtime.lock() {
            if let Some(candidate) = rt.restart.get_mut(&self.root_id) {
                if candidate.in_progress {
                    defer_restart_recovery(candidate, "cancelled");
                }
            }
        }
    }
}

pub fn awaiting_startup_recovery(db: &Arc<Mutex<rusqlite::Connection>>) -> HashSet<String> {
    let runtime = for_db(db);
    let rt = runtime.lock().unwrap();
    let Ok(conn) = db.lock() else {
        return HashSet::new();
    };
    rt.restart
        .iter()
        .filter(|(id, candidate)| {
            !rt.store.has_root(id)
                && !rt.store.is_revoked(id)
                && crate::storage::codex_startup_pending_generation(
                    &conn,
                    id,
                    candidate.owner_pid,
                    &candidate.owner_starttime,
                )
                .ok()
                .flatten()
                .is_some()
        })
        .map(|(id, _)| id.clone())
        .collect()
}

fn finish_restart_recovery(
    local: &crate::surface::Local<'_>,
    root_id: &str,
    candidate: &RestartRecovery,
    class: &'static str,
    park: bool,
) {
    let runtime = for_db(local.db);
    let mut rt = runtime.lock().unwrap();
    let Some(current) = rt.restart.get_mut(root_id) else {
        return;
    };
    note_restart_class(current, class);
    let generation = current.generation;
    if let Ok(conn) = local.db.lock() {
        let _ = crate::storage::finish_codex_startup_recovery(
            &conn,
            root_id,
            candidate.owner_pid,
            &candidate.owner_starttime,
            generation,
            park,
        );
    }
    if park
        && rt.store.roots.get(root_id).is_some_and(|root| {
            root.owner_pid == candidate.owner_pid
                && root.owner_starttime == candidate.owner_starttime
                && root.generation == generation
        })
    {
        rt.store.park_root_for_resume(root_id);
    }
    rt.restart.remove(root_id);
}

pub(crate) async fn recover_restart_root(local: &crate::surface::Local<'_>, root_id: &str) {
    let runtime = for_db(local.db);
    let (candidate, managed_launch) = {
        let mut rt = runtime.lock().unwrap();
        let Some(candidate) = rt.restart.get(root_id).cloned() else {
            return;
        };
        if candidate.in_progress || tokio::time::Instant::now() < candidate.next_attempt {
            return;
        }
        let Ok(conn) = local.db.lock() else { return };
        if rt.store.is_revoked(root_id)
            || crate::storage::codex_startup_pending_generation(
                &conn,
                root_id,
                candidate.owner_pid,
                &candidate.owner_starttime,
            )
            .ok()
            .flatten()
                != Some(candidate.generation)
        {
            rt.restart.remove(root_id);
            return;
        }
        let Ok(managed_launch) = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM executor_launch_tags
             WHERE address=?1 AND harness='codex' AND registration=?2)",
            rusqlite::params![root_id, format!("codex:{}", candidate.generation)],
            |row| row.get::<_, bool>(0),
        ) else {
            return;
        };
        rt.restart.get_mut(root_id).unwrap().in_progress = true;
        (candidate, managed_launch)
    };
    let mut attempt = RestartAttemptGuard {
        runtime: runtime.clone(),
        root_id: root_id.to_string(),
        armed: true,
    };
    let result = attempt_restart_recovery(local, root_id, &candidate, managed_launch).await;
    attempt.armed = false;
    match result {
        Ok(()) => finish_restart_recovery(local, root_id, &candidate, "recovered", false),
        Err((class, true)) => finish_restart_recovery(
            local,
            root_id,
            &candidate,
            class,
            matches!(
                class,
                "owner_changed"
                    | "revoked"
                    | "managed_launch_changed"
                    | "identity_proof_missing"
                    | "boot_changed"
                    | "uid_changed"
            ),
        ),
        Err((class, false)) => {
            let mut rt = runtime.lock().unwrap();
            if let Some(current) = rt.restart.get_mut(root_id) {
                defer_restart_recovery(current, class);
            }
        }
    }
}

fn verify_interactive_restart_identity(
    config: &CodexConfig,
    owner_pid: u32,
    expected_boot: Option<&str>,
    expected_uid: Option<u32>,
) -> Result<(), &'static str> {
    let (Some(boot), Some(uid)) = (expected_boot, expected_uid) else {
        return Err("identity_proof_missing");
    };
    let current_boot = crate::process_identity::boot_id_for_proc_root(&config.proc_root);
    if current_boot.as_deref() != Some(boot) {
        return Err("boot_changed");
    }
    let current_uid = crate::process::owner_uid(&config.proc_root, owner_pid).ok();
    if current_uid != Some(uid) || uid != effective_uid() {
        return Err("uid_changed");
    }
    Ok(())
}

async fn attempt_restart_recovery(
    local: &crate::surface::Local<'_>,
    root_id: &str,
    candidate: &RestartRecovery,
    managed_launch: bool,
) -> Result<(), (&'static str, bool)> {
    let runtime = for_db(local.db);
    let snap = {
        let mut rt = runtime.lock().unwrap();
        let config = rt.config.clone();
        let pidfd = crate::process::open_pidfd(&config.proc_root, candidate.owner_pid);
        if crate::process::starttime(&config.proc_root, candidate.owner_pid)
            .ok()
            .as_deref()
            != Some(&candidate.owner_starttime)
            || is_trusted_codex_owner_step(&config, candidate.owner_pid, &candidate.owner_starttime)
                .is_none()
        {
            return Err(("owner_changed", true));
        }
        if rt.store.is_revoked(root_id) {
            return Err(("revoked", true));
        }
        let conn = local
            .db
            .lock()
            .map_err(|_| ("storage_unavailable", false))?;
        let (generation, saved_boot, saved_uid) = crate::storage::codex_startup_pending_row(
            &conn,
            root_id,
            candidate.owner_pid,
            &candidate.owner_starttime,
        )
        .map_err(|_| ("storage_unavailable", false))?
        .ok_or(("eligibility_changed", true))?;
        if generation != candidate.generation {
            return Err(("eligibility_changed", true));
        }
        if !managed_launch {
            verify_interactive_restart_identity(
                &config,
                candidate.owner_pid,
                saved_boot.as_deref(),
                saved_uid,
            )
            .map_err(|class| (class, true))?;
        }
        let launch_nonce = if managed_launch {
            let bytes = crate::process::environ(&config.proc_root, candidate.owner_pid)
                .map_err(|_| ("managed_launch_unavailable", false))?;
            let mut values = bytes
                .split(|byte| *byte == 0)
                .filter_map(|entry| entry.strip_prefix(b"XMSG_EXECUTOR_LAUNCH="));
            let nonce = values
                .next()
                .and_then(|value| std::str::from_utf8(value).ok())
                .filter(|nonce| crate::client::valid_executor_launch_nonce(nonce))
                .ok_or(("managed_launch_changed", true))?;
            let matches: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM executor_launch_tags
                 WHERE nonce=?1 AND address=?2 AND harness='codex' AND registration=?3)",
                    rusqlite::params![nonce, root_id, format!("codex:{generation}")],
                    |row| row.get(0),
                )
                .map_err(|_| ("storage_unavailable", false))?;
            if !matches || values.next().is_some() {
                return Err(("managed_launch_changed", true));
            }
            Some(nonce.to_owned())
        } else {
            None
        };
        if managed_launch
            && crate::process::starttime(&config.proc_root, candidate.owner_pid)
                .ok()
                .as_deref()
                != Some(&candidate.owner_starttime)
        {
            return Err(("owner_changed", true));
        }
        let snap = rt
            .store
            .rebind_resumed_root(
                &config,
                candidate.owner_pid,
                &candidate.owner_starttime,
                root_id,
                None,
                None,
            )
            .map_err(|reason| {
                (
                    if reason.contains("rollout") {
                        "rollout_unavailable"
                    } else {
                        "writer_unavailable"
                    },
                    false,
                )
            })?;
        // Recheck liveness, identity, and revocation at publication time.
        let still_alive = pidfd
            .as_ref()
            .is_none_or(|fd| crate::process::pidfd_is_alive(fd, candidate.owner_pid));
        let same_start = crate::process::starttime(&config.proc_root, candidate.owner_pid)
            .ok()
            .as_deref()
            == Some(&candidate.owner_starttime);
        let still_trusted =
            is_trusted_codex_owner_step(&config, candidate.owner_pid, &candidate.owner_starttime)
                .is_some();
        if !still_alive || !same_start || !still_trusted {
            rt.store.park_root_for_resume(root_id);
            return Err(("owner_changed", true));
        }
        // Check revocation before committing live state.
        if rt.store.is_revoked(root_id) {
            rt.store.park_root_for_resume(root_id);
            return Err(("revoked", true));
        }
        if !managed_launch {
            if let Err(class) = verify_interactive_restart_identity(
                &config,
                candidate.owner_pid,
                saved_boot.as_deref(),
                saved_uid,
            ) {
                rt.store.park_root_for_resume(root_id);
                return Err((class, true));
            }
        }
        let required_identity = if !managed_launch {
            Some((
                match saved_boot.as_deref() {
                    Some(boot) => boot,
                    None => {
                        rt.store.park_root_for_resume(root_id);
                        return Err(("identity_proof_missing", true));
                    }
                },
                match saved_uid {
                    Some(uid) => uid,
                    None => {
                        rt.store.park_root_for_resume(root_id);
                        return Err(("identity_proof_missing", true));
                    }
                },
            ))
        } else {
            None
        };
        if snap.generation != generation {
            match crate::storage::rebind_startup_codex_root_with_launch(
                &conn,
                &snap,
                generation,
                launch_nonce.as_deref(),
                required_identity,
            ) {
                Ok(true) => {}
                Ok(false) => {
                    rt.store.park_root_for_resume(root_id);
                    return Err(("eligibility_changed", true));
                }
                Err(_) => {
                    rt.store.park_root_for_resume(root_id);
                    return Err(("storage_unavailable", false));
                }
            }
        }
        if let Some(current) = rt.restart.get_mut(root_id) {
            current.generation = snap.generation;
        }
        snap
    };
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
    for _ in 0..MAX_CODEX_HOOK_DRAIN_ENVELOPES {
        if tokio::time::Instant::now() >= deadline {
            break;
        }
        let next = {
            let conn = local
                .db
                .lock()
                .map_err(|_| ("storage_unavailable", false))?;
            crate::storage::next_codex_relay_pending(
                &conn,
                root_id,
                snap.generation,
                local.reply_ttl.as_secs(),
            )
            .map_err(|_| ("storage_unavailable", false))?
        };
        let Some((id, envelope)) = next else { break };
        match crate::surface::try_push_codex_queued_message_for_recovery(
            local, &snap, &id, &envelope,
        )
        .await
        {
            Ok(("delivered", _)) => {}
            Ok((_, true)) => return Err(("owner_changed", true)),
            Ok(("delivery_unknown", _)) => return Err(("handoff_unknown", false)),
            _ => return Err(("app_server_unavailable", false)),
        }
    }
    let conn = local
        .db
        .lock()
        .map_err(|_| ("storage_unavailable", false))?;
    if crate::storage::codex_startup_has_pending(&conn, root_id, local.reply_ttl.as_secs())
        .map_err(|_| ("storage_unavailable", false))?
    {
        Err(("pending", false))
    } else {
        Ok(())
    }
}

pub async fn recover_restart_roots(state: &AppState) {
    let runtime = for_state(state);
    let ids = {
        let mut rt = runtime.lock().unwrap();
        let mut ids: Vec<_> = rt.restart.keys().cloned().collect();
        ids.sort();
        if !ids.is_empty() {
            let offset = rt.restart_cursor % ids.len();
            ids.rotate_left(offset);
            rt.restart_cursor = offset.saturating_add(8);
        }
        ids.truncate(8);
        ids
    };
    for id in ids {
        recover_restart_root(&state.local(), &id).await;
    }
}

pub async fn run_restart_recovery(state: Arc<AppState>) {
    let mut timer = tokio::time::interval(std::time::Duration::from_secs(1));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        timer.tick().await;
        recover_restart_roots(&state).await;
    }
}

struct RegistrySlot {
    weak_db: Weak<Mutex<rusqlite::Connection>>,
    runtime: Arc<Mutex<CodexRuntime>>,
}

static CODEX_REGISTRY: OnceLock<Mutex<HashMap<usize, RegistrySlot>>> = OnceLock::new();

fn registry() -> &'static Mutex<HashMap<usize, RegistrySlot>> {
    CODEX_REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Initialize (or replace) the `CodexRuntime` associated with `db`, running
/// startup invalidation over persisted `codex_roots` and `codex_handoff` rows (§2.1, §2.5, §6.2).
pub fn init_for_db(
    db: &Arc<Mutex<rusqlite::Connection>>,
    config: CodexConfig,
) -> Arc<Mutex<CodexRuntime>> {
    let (max_gen, revoked, stale_rows, load_failed) = {
        let conn = db.lock().unwrap();
        match crate::observe_effects::autocommit_registered(&conn, |observed_connection| {
            crate::storage::startup_invalidate_codex(observed_connection, |pid, starttime| {
                is_trusted_codex_owner_step(&config, pid, starttime).is_some()
            })
        }) {
            Ok((max_gen, revoked, stale_rows)) => (max_gen, revoked, stale_rows, false),
            Err(e) => {
                tracing::error!(
                    "codex startup_invalidate_codex failed; failing closed on Codex root admission: {e}"
                );
                (0, HashSet::new(), HashMap::new(), true)
            }
        }
    };
    let mut stale_map = HashMap::new();
    let mut restart = HashMap::new();
    for (root_id, s) in stale_rows {
        if s.restart_pending && !revoked.contains(&root_id) {
            restart.insert(
                root_id.clone(),
                RestartRecovery {
                    generation: s.generation,
                    owner_pid: s.owner_pid,
                    owner_starttime: s.owner_starttime.clone(),
                    next_attempt: tokio::time::Instant::now(),
                    delay: std::time::Duration::from_secs(1),
                    in_progress: false,
                    last_class: None,
                },
            );
        }
        stale_map.insert(
            root_id,
            StaleCodexRoot {
                root_id: s.root_id,
                codex_home: s.codex_home,
                rollout_dev: s.rollout_dev,
                rollout_ino: s.rollout_ino,
                label: s.label,
                cwd: s.cwd,
                generation: s.generation,
            },
        );
    }
    let mut store = CodexStore::with_stale(max_gen, revoked, stale_map);
    if load_failed {
        store.mark_load_failed();
    }
    let rt = Arc::new(Mutex::new(CodexRuntime {
        config,
        store,
        restart,
        restart_cursor: 0,
    }));
    let key = Arc::as_ptr(db) as usize;
    let mut map = registry().lock().unwrap();
    map.retain(|_, slot| slot.weak_db.strong_count() > 0);
    map.insert(
        key,
        RegistrySlot {
            weak_db: Arc::downgrade(db),
            runtime: rt.clone(),
        },
    );
    rt
}

/// Inspect the runtime registry without initializing it or invalidating persisted state.
pub fn runtime_initialized(db: &Arc<Mutex<rusqlite::Connection>>) -> bool {
    let key = Arc::as_ptr(db) as usize;
    let weak = Arc::downgrade(db);
    registry().lock().is_ok_and(|map| {
        map.get(&key)
            .is_some_and(|slot| Weak::ptr_eq(&slot.weak_db, &weak))
    })
}

/// Obtain the `CodexRuntime` associated with `db`, lazily initializing a default
/// disabled runtime (with startup DB invalidation) if `init_for_db` was not called.
pub fn for_db(db: &Arc<Mutex<rusqlite::Connection>>) -> Arc<Mutex<CodexRuntime>> {
    let key = Arc::as_ptr(db) as usize;
    let weak = Arc::downgrade(db);
    {
        let map = registry().lock().unwrap();
        if let Some(slot) = map.get(&key) {
            if Weak::ptr_eq(&slot.weak_db, &weak) {
                return slot.runtime.clone();
            }
        }
    }
    init_for_db(db, CodexConfig::default())
}

/// Initialize (or replace) the `CodexRuntime` associated with `state.db`, running
/// startup invalidation over persisted `codex_roots` and `codex_handoff` rows (§2.1, §2.5).
pub fn init_for_state(state: &AppState, config: CodexConfig) -> Arc<Mutex<CodexRuntime>> {
    init_for_db(&state.db, config)
}

/// Obtain the `CodexRuntime` associated with `state.db`, lazily initializing a default
/// disabled runtime (with startup DB invalidation) if `init_for_state` was not called.
pub fn for_state(state: &AppState) -> Arc<Mutex<CodexRuntime>> {
    for_db(&state.db)
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CodexHookPayload {
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub turn_id: Option<String>,
    #[serde(default)]
    pub transcript_path: Option<String>,
    #[serde(default)]
    pub agent_transcript_path: Option<String>,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub hook_event_name: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub agent_id: Option<String>,
    #[serde(default)]
    pub agent_type: Option<String>,
    #[serde(default)]
    pub stop_hook_active: Option<bool>,
}

/// Format a batch of envelopes with an
/// optional remaining count, enforcing the 8-envelope / 6,000-byte limits (while allowing
/// a single oversized head envelope intact without truncation).
///
/// Returns `(selected_message_ids, formatted_text)`.
pub fn select_and_format_codex_drain_batch(
    candidates: &[(String, String)],
) -> Option<(Vec<String>, String)> {
    if candidates.is_empty() {
        return None;
    }

    let mut selected_ids = Vec::new();
    let mut selected_envelopes = Vec::new();
    let mut total_bytes = 0usize;

    for (msg_id, env_text) in candidates {
        if selected_envelopes.is_empty() && env_text.len() > MAX_CODEX_HOOK_DRAIN_BYTES {
            selected_ids.push(msg_id.clone());
            selected_envelopes.push(env_text.as_str());
            break;
        }
        let sep = if selected_envelopes.is_empty() { 0 } else { 2 };
        if selected_envelopes.len() >= MAX_CODEX_HOOK_DRAIN_ENVELOPES
            || total_bytes + sep + env_text.len() > MAX_CODEX_HOOK_DRAIN_BYTES
        {
            break;
        }
        total_bytes += sep + env_text.len();
        selected_ids.push(msg_id.clone());
        selected_envelopes.push(env_text.as_str());
    }

    if selected_envelopes.is_empty() {
        return None;
    }

    let remaining = candidates.len().saturating_sub(selected_envelopes.len());
    let mut out = selected_envelopes.join("\n\n");
    if remaining > 0 {
        out.push_str(&format!(
            "\n\n(+{remaining} more pending xmsg message{} queued)",
            if remaining == 1 { "" } else { "s" }
        ));
    }

    Some((selected_ids, out))
}

/// Convert a `CodexRootSnapshot` to a `crate::registry::Session`.
pub fn codex_root_to_session(snap: &CodexRootSnapshot) -> crate::registry::Session {
    crate::registry::Session {
        session_id: snap.root_id.clone(),
        name: (!snap.label.is_empty()).then(|| snap.label.clone()),
        pid: snap.owner_pid,
        cwd: snap.cwd.clone().unwrap_or_else(|| "/".to_string()),
        status: "idle".to_string(),
        kind: "interactive".to_string(),
        entrypoint: None,
        version: None,
        started_at: snap.registered_at.max(0) as u64,
        updated_at: snap.registered_at.max(0) as u64,
        harness: "codex".to_string(),
        registered: Some(true),
    }
}

/// Sweep all admitted Codex roots in `for_db(db)`, draining their continuous watches,
/// parking any lease-lost roots in SQLite (`StaleAfterResume`) or invalidating operator-revoked
/// roots, and returning the currently valid roots.
pub fn sweep_codex_roots(db: &Arc<Mutex<rusqlite::Connection>>) -> Vec<CodexRootSnapshot> {
    let rt_arc = for_db(db);
    let (parked, mut live) = {
        let mut rt = rt_arc.lock().unwrap();
        let cfg = rt.config.clone();
        let lost = rt.store.sweep_live_roots(&cfg);
        let parked: Vec<(String, bool)> = lost
            .into_iter()
            .map(|(id, _, _)| {
                let is_rev = rt.store.is_revoked(&id);
                (id, is_rev)
            })
            .collect();
        let live: Vec<CodexRootSnapshot> = rt
            .store
            .roots
            .values()
            .map(CodexRootEntry::snapshot)
            .collect();
        (parked, live)
    };
    if !parked.is_empty() || !live.is_empty() {
        if let Ok(conn) = db.lock() {
            let now = crate::storage::now_epoch_secs();
            for (rev_id, is_rev) in &parked {
                if *is_rev {
                    let _ = crate::storage::invalidate_codex_root(&conn, rev_id);
                } else {
                    let _ = crate::storage::park_codex_root_preserving_startup(&conn, rev_id);
                }
            }
            for snap in &mut live {
                snap.label = crate::labels::effective(&conn, "codex", &snap.root_id)
                    .ok()
                    .flatten()
                    .unwrap_or_default();
                let _ = crate::storage::mark_live(&conn, &snap.root_id, "codex", now);
            }
        }
    }
    let mut sorted = live;
    sorted.sort_by(|a, b| a.root_id.cmp(&b.root_id));
    sorted
}

#[cfg(test)]
thread_local! {
    static OBSERVATION_LOCK_TIMES: std::cell::Cell<(std::time::Duration, std::time::Duration)> =
        const { std::cell::Cell::new((std::time::Duration::ZERO, std::time::Duration::ZERO)) };
    static AFTER_OBSERVATION_IDENTITY: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

fn inspect_observation_runtime<T>(
    runtime: &Mutex<CodexRuntime>,
    inspect: impl FnOnce(&CodexRuntime) -> T,
) -> Option<T> {
    let locked = runtime.try_lock().ok()?;
    #[cfg(test)]
    let start = std::time::Instant::now();
    let result = inspect(&locked);
    drop(locked);
    #[cfg(test)]
    OBSERVATION_LOCK_TIMES.with(|times| {
        let elapsed = start.elapsed();
        let (sum, peak) = times.get();
        times.set((sum + elapsed, peak.max(elapsed)));
    });
    Some(result)
}

pub(crate) fn observe_admitted_root(
    db: &Arc<Mutex<rusqlite::Connection>>,
    root_id: &str,
    owner_pid: u32,
    owner_starttime: &str,
    generation: u64,
    deadline: std::time::Instant,
) -> Option<bool> {
    use crate::client::caller_attribution::FailureReason;

    if std::time::Instant::now() >= deadline {
        return None;
    }
    let runtime = match readonly_runtime_for_db(db, deadline) {
        Ok(runtime) => runtime,
        Err(FailureReason::AuthorityUnavailable) => return Some(false),
        Err(_) => return None,
    };
    let current_root = |runtime: &CodexRuntime| {
        runtime
            .store
            .admitted_root(root_id, owner_pid, owner_starttime, generation)
            .map(|root| {
                (
                    runtime.config.proc_root.clone(),
                    root.watch.clone(),
                    root.rollout_path.clone(),
                    (root.rollout_dev, root.rollout_ino),
                )
            })
    };
    let Some((proc_root, watch, rollout_path, inode)) =
        inspect_observation_runtime(&runtime, current_root)?
    else {
        return Some(false);
    };
    #[cfg(test)]
    AFTER_OBSERVATION_IDENTITY.with(|hook| {
        if let Some(hook) = hook.borrow_mut().take() {
            hook();
        }
    });
    match watch.readonly_continuity(&proc_root, owner_pid, owner_starttime, deadline) {
        Ok(()) => {}
        Err(FailureReason::DeadPeer | FailureReason::Context | FailureReason::Changed) => {
            return Some(false)
        }
        Err(_) => return None,
    }
    // Reuse the inode and path verified at admission, without walking the sessions tree.
    let meta = match std::fs::symlink_metadata(&rollout_path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Some(false),
        Err(_) => return None,
    };
    if !meta.is_file() || meta.uid() != effective_uid() || (meta.dev(), meta.ino()) != inode {
        return Some(false);
    }
    if std::time::Instant::now() >= deadline {
        return None;
    }
    if rollout_path.canonicalize().ok()? != rollout_path {
        return Some(false);
    }
    watch.readonly_watch_clear().ok()?;
    if std::time::Instant::now() >= deadline {
        return None;
    }
    inspect_observation_runtime(&runtime, |runtime| {
        runtime
            .store
            .admitted_root(root_id, owner_pid, owner_starttime, generation)
            .is_some_and(|root| Arc::ptr_eq(&root.watch, &watch))
    })
}

/// Revalidate a single Codex root `root_id` in `for_db(db)`, syncing any lease loss (`park_codex_root`)
/// or revocation (`invalidate_codex_root`) to SQLite.
pub fn resolve_codex_root(
    db: &Arc<Mutex<rusqlite::Connection>>,
    root_id: &str,
) -> Option<CodexRootSnapshot> {
    let rt_arc = for_db(db);
    let (was_admitted, res, is_rev) = {
        let mut rt = rt_arc.lock().unwrap();
        let cfg = rt.config.clone();
        let had = rt.store.roots.contains_key(root_id);
        let res = rt.store.validate_root_by_id(&cfg, root_id, None);
        let is_rev = rt.store.is_revoked(root_id);
        (had, res, is_rev)
    };
    match res {
        Ok(mut snap) => {
            if let Ok(conn) = db.lock() {
                snap.label = crate::labels::effective(&conn, "codex", &snap.root_id)
                    .ok()
                    .flatten()
                    .unwrap_or_default();
                let _ = crate::storage::mark_live(
                    &conn,
                    &snap.root_id,
                    "codex",
                    crate::storage::now_epoch_secs(),
                );
            }
            Some(snap)
        }
        Err(_) => {
            if was_admitted {
                if let Ok(conn) = db.lock() {
                    if is_rev {
                        let _ = crate::storage::invalidate_codex_root(&conn, root_id);
                    } else {
                        let _ = crate::storage::park_codex_root_preserving_startup(&conn, root_id);
                    }
                }
            }
            None
        }
    }
}

/// Admit or revalidate a direct Codex child `child_id` under `root_id`, syncing the `subagents`
/// row in SQLite and removing any stale row on failure (§2.2, §2.3).
pub fn admit_codex_subagent(
    db: &Arc<Mutex<rusqlite::Connection>>,
    root_id: &str,
    child_id: &str,
    agent_type_hint: Option<&str>,
) -> std::result::Result<
    (
        CodexRootSnapshot,
        CodexChildState,
        crate::storage::SubagentBinding,
    ),
    AppError,
> {
    let child_id = crate::claim::validate_subagent_id(child_id)?;
    if !crate::claim::is_uuid_shaped(child_id) {
        return Err(AppError::NotRecipient(format!(
            "codex child thread id '{child_id}' is not UUID-shaped"
        )));
    }
    let rt_arc = for_db(db);
    let (res, root_revoked, root_missing) = {
        let mut rt = rt_arc.lock().unwrap();
        let cfg = rt.config.clone();
        let res = rt
            .store
            .admit_child(&cfg, root_id, child_id, agent_type_hint);
        let revoked = rt.store.is_revoked(root_id);
        let missing = !rt.store.roots.contains_key(root_id);
        (res, revoked, missing)
    };

    match res {
        Ok((root_snap, child_state)) => {
            let conn = db.lock().map_err(|e| AppError::Internal(e.to_string()))?;
            let now = crate::storage::now_epoch_secs();
            let existing = crate::storage::get_subagent(&conn, root_id, child_id)
                .map_err(|e| AppError::Internal(e.to_string()))?;
            if !child_state.active_turns.is_empty() {
                if existing.is_none() {
                    crate::storage::subagent_start_turn(
                        &conn,
                        root_id,
                        child_id,
                        root_snap.owner_pid,
                        &root_snap.owner_starttime,
                        None,
                        child_state.agent_type.as_deref(),
                        None,
                        now,
                    )
                    .map_err(|e| AppError::Internal(e.to_string()))?;
                }
            } else {
                crate::storage::subagent_upsert_agy(
                    &conn,
                    root_id,
                    child_id,
                    None,
                    child_state.agent_type.as_deref(),
                    now,
                )
                .map_err(|e| AppError::Internal(e.to_string()))?;
                if child_state.stopped_all || !child_state.stopped_turns.is_empty() {
                    crate::storage::subagent_stop_turn(&conn, root_id, child_id)
                        .map_err(|e| AppError::Internal(e.to_string()))?;
                } else {
                    crate::storage::subagent_clear_turn_only(&conn, root_id, child_id)
                        .map_err(|e| AppError::Internal(e.to_string()))?;
                }
            }
            let binding = crate::storage::get_subagent(&conn, root_id, child_id)
                .map_err(|e| AppError::Internal(e.to_string()))?
                .ok_or_else(|| {
                    AppError::Internal(format!(
                        "subagent row missing after upsert for {root_id}/{child_id}"
                    ))
                })?;
            Ok((root_snap, child_state, binding))
        }
        Err(msg) => {
            if let Ok(conn) = db.lock() {
                let _ = crate::storage::subagent_delete_row(&conn, root_id, child_id);
                if root_revoked {
                    let _ = crate::storage::invalidate_codex_root(&conn, root_id);
                } else if root_missing {
                    let _ = crate::storage::park_codex_root_preserving_startup(&conn, root_id);
                }
            }
            Err(AppError::NotRecipient(msg))
        }
    }
}

pub(crate) struct ParkedCodexSubagentFallback {
    pub session: crate::registry::Session,
    pub subagent_header: String,
}

#[cfg(any(test, feature = "test-hooks"))]
type ParkedRolloutVerifyHook = Box<dyn FnOnce() + Send>;

#[cfg(any(test, feature = "test-hooks"))]
static AFTER_PARKED_ROLLOUT_VERIFY: std::sync::LazyLock<
    std::sync::Mutex<HashMap<String, ParkedRolloutVerifyHook>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(HashMap::new()));

#[cfg(any(test, feature = "test-hooks"))]
pub fn set_after_parked_rollout_verify_hook(root_id: &str, hook: impl FnOnce() + Send + 'static) {
    AFTER_PARKED_ROLLOUT_VERIFY
        .lock()
        .unwrap()
        .insert(root_id.to_string(), Box::new(hook));
}

/// Verify a direct Codex child `child_id` under a parked root `root_id` off the async threads
/// and without holding the database or Codex runtime locks across the file walk.
pub(crate) async fn resolve_parked_codex_subagent_fallback(
    db: &Arc<Mutex<rusqlite::Connection>>,
    parent_session: &crate::registry::Session,
    child_id: &str,
    expected_generation: Option<u64>,
    now: i64,
    ttl_secs: i64,
) -> std::result::Result<ParkedCodexSubagentFallback, AppError> {
    let root_id = parent_session.session_id.as_str();
    let child_id = crate::claim::validate_subagent_id(child_id)?;
    if !crate::claim::is_uuid_shaped(child_id) {
        return Err(AppError::NotRecipient(format!(
            "codex child thread id '{child_id}' is not UUID-shaped"
        )));
    }
    if child_id == root_id {
        return Err(AppError::NotRecipient(
            "codex child id cannot equal root id".to_string(),
        ));
    }

    let rt_arc = for_db(db);
    let (revoked, is_active_root, child_is_root, stale_info) = {
        let rt = rt_arc.lock().unwrap();
        let revoked = rt.store.is_revoked(root_id);
        let is_active =
            rt.store.roots.contains_key(root_id) || rt.store.candidates.contains_key(root_id);
        let child_is_root =
            rt.store.roots.contains_key(child_id) || rt.store.candidates.contains_key(child_id);
        let stale = rt
            .store
            .stale_roots
            .get(root_id)
            .map(|s| (s.generation, s.codex_home.clone()));
        (revoked, is_active, child_is_root, stale)
    };
    if revoked || is_active_root {
        return Err(AppError::NotRecipient(format!(
            "codex root {root_id} is not parked"
        )));
    }
    if child_is_root {
        return Err(AppError::NotRecipient(format!(
            "codex thread {child_id} is a root session, not a child"
        )));
    }

    let (_generation, codex_home) = {
        use rusqlite::OptionalExtension as _;
        let conn = db.lock().map_err(|e| AppError::Internal(e.to_string()))?;
        let Some(parked_gen) =
            crate::storage::parked_codex_generation(&conn, root_id, now, ttl_secs)
                .map_err(|e| AppError::Internal(e.to_string()))?
        else {
            return Err(AppError::NotRecipient(format!(
                "codex root {root_id} is not parked"
            )));
        };
        if let Some(exp) = expected_generation {
            if parked_gen != exp {
                return Err(AppError::NotRecipient(format!(
                    "codex root {root_id} generation {parked_gen} != expected {exp}"
                )));
            }
        }
        let home: Option<String> = conn
            .query_row(
                "SELECT codex_home FROM codex_roots WHERE root_id = ?1 AND revoked = 0 AND active = 0",
                rusqlite::params![root_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| AppError::Internal(e.to_string()))?;
        let home_path = match home.filter(|h| !h.is_empty()) {
            Some(h) => PathBuf::from(h),
            None => match stale_info {
                Some((stale_gen, stale_home)) if stale_gen == parked_gen => stale_home,
                _ => {
                    return Err(AppError::NotRecipient(format!(
                        "codex root {root_id} has no codex_home"
                    )));
                }
            },
        };
        (parked_gen, home_path)
    };

    let root_owned = root_id.to_string();
    let child_owned = child_id.to_string();
    let meta = tokio::task::spawn_blocking(move || {
        verify_codex_rollout(&codex_home, &child_owned, &root_owned, Some(&root_owned))
    })
    .await
    .map_err(|e| AppError::Internal(format!("verify_codex_rollout task failed: {e}")))?
    .map_err(|e| {
        AppError::NotRecipient(format!("admit_codex({root_id}, {child_id}) refused: {e}"))
    })?;

    #[cfg(any(test, feature = "test-hooks"))]
    if let Some(hook) = AFTER_PARKED_ROLLOUT_VERIFY.lock().unwrap().remove(root_id) {
        hook();
    }

    let label = meta
        .agent_type
        .as_deref()
        .and_then(crate::inbox::clean_label);
    let sub_session = crate::registry::Session {
        session_id: format!("{root_id}/{child_id}"),
        name: label,
        pid: 0,
        cwd: parent_session.cwd.clone(),
        status: parent_session.status.clone(),
        kind: "subagent".to_string(),
        entrypoint: None,
        version: None,
        started_at: 0,
        updated_at: 0,
        harness: parent_session.harness.clone(),
        registered: parent_session.registered,
    };
    Ok(ParkedCodexSubagentFallback {
        session: sub_session,
        subagent_header: format!("to={root_id}/{child_id} agent_id={child_id}"),
    })
}
pub fn readonly_runtime_for_db(
    db: &Arc<Mutex<rusqlite::Connection>>,
    deadline: std::time::Instant,
) -> Result<Arc<Mutex<CodexRuntime>>, crate::client::caller_attribution::FailureReason> {
    use crate::client::caller_attribution::FailureReason;
    let registry = CODEX_REGISTRY
        .get()
        .ok_or(FailureReason::AuthorityUnavailable)?;
    loop {
        if std::time::Instant::now() >= deadline {
            return Err(FailureReason::Deadline);
        }
        match registry.try_lock() {
            Ok(map) => {
                let key = Arc::as_ptr(db) as usize;
                let weak = Arc::downgrade(db);
                return map
                    .get(&key)
                    .filter(|slot| Weak::ptr_eq(&slot.weak_db, &weak))
                    .map(|slot| slot.runtime.clone())
                    .ok_or(FailureReason::AuthorityUnavailable);
            }
            Err(std::sync::TryLockError::WouldBlock) => std::thread::yield_now(),
            Err(std::sync::TryLockError::Poisoned(_)) => {
                return Err(FailureReason::AuthorityUnavailable)
            }
        }
    }
}

pub fn readonly_codex_owner_step(
    config: &CodexConfig,
    pid: u32,
    start: &str,
    deadline: std::time::Instant,
) -> Result<bool, crate::client::caller_attribution::FailureReason> {
    use crate::client::caller_attribution::FailureReason;
    if std::time::Instant::now() >= deadline {
        return Err(FailureReason::Deadline);
    }
    if config.trusted_codex_exes.is_empty() {
        return Ok(false);
    }
    if crate::process::strict_process_link(&config.proc_root, pid)?.start != start {
        return Err(FailureReason::Changed);
    }
    let before = crate::process::exe_path(&config.proc_root, pid)
        .map_err(|_| FailureReason::AuthorityUnavailable)?
        .canonicalize()
        .map_err(|_| FailureReason::AuthorityUnavailable)?;
    let matched = crate::process::evaluate_trusted_exe(
        &config.trusted_codex_exes,
        &before,
        config.codex_exe_strict,
    );
    if matched == crate::process::ExeMatch::RefusedPathDrift {
        return Err(FailureReason::Context);
    }
    let after = crate::process::exe_path(&config.proc_root, pid)
        .map_err(|_| FailureReason::AuthorityUnavailable)?
        .canonicalize()
        .map_err(|_| FailureReason::AuthorityUnavailable)?;
    if before != after
        || crate::process::strict_process_link(&config.proc_root, pid)?.start != start
    {
        return Err(FailureReason::Changed);
    }
    Ok(matched != crate::process::ExeMatch::NoMatch)
}

#[derive(Debug, Clone, serde::Serialize, PartialEq, Eq)]
pub struct ReadonlyCodexBinding {
    pub codex_home: String,
    pub principal_id: String,
    pub root_id: String,
    pub owner_pid: u32,
    pub owner_starttime: String,
    pub root_generation: u64,
    pub child_generation: Option<u64>,
    pub root_rollout: (u64, u64),
    pub child_rollout: Option<(u64, u64)>,
    pub active_turns: Vec<String>,
}
impl CodexStore {
    pub fn readonly_attribution_binding(
        &self,
        config: &CodexConfig,
        owner: (u32, &str),
        root_id: &str,
        thread_id: &str,
        turn_id: Option<&str>,
        deadline: std::time::Instant,
    ) -> Result<ReadonlyCodexBinding, crate::client::caller_attribution::FailureReason> {
        use crate::client::caller_attribution::FailureReason;
        let (owner_pid, owner_start) = owner;
        if std::time::Instant::now() >= deadline {
            return Err(FailureReason::Deadline);
        }
        if !crate::claim::is_uuid_shaped(root_id) || !crate::claim::is_uuid_shaped(thread_id) {
            return Err(FailureReason::Context);
        }
        if self.revoked_by_operator.contains(root_id) {
            return Err(FailureReason::Context);
        }
        let root = self.roots.get(root_id).ok_or(FailureReason::Context)?;
        if root.owner_pid != owner_pid
            || root.owner_starttime != owner_start
            || root.generation == 0
        {
            return Err(FailureReason::Context);
        }
        root.watch
            .readonly_continuity(&config.proc_root, owner_pid, owner_start, deadline)?;
        let meta = readonly_rollout(&root.codex_home, root_id, root_id, None, deadline)?;
        if (meta.rollout_dev, meta.rollout_ino) != (root.rollout_dev, root.rollout_ino) {
            return Err(FailureReason::Changed);
        }
        let mut out = ReadonlyCodexBinding {
            codex_home: root
                .codex_home
                .to_str()
                .ok_or(FailureReason::Context)?
                .to_owned(),
            principal_id: root_id.into(),
            root_id: root_id.into(),
            owner_pid,
            owner_starttime: owner_start.into(),
            root_generation: root.generation,
            child_generation: None,
            root_rollout: (root.rollout_dev, root.rollout_ino),
            child_rollout: None,
            active_turns: Vec::new(),
        };
        if thread_id != root_id {
            if self.roots.contains_key(thread_id) || self.candidates.contains_key(thread_id) {
                return Err(FailureReason::Context);
            }
            let child = self
                .children
                .get(&(root_id.into(), thread_id.into()))
                .ok_or(FailureReason::Context)?;
            if child.root_generation != root.generation
                || child.owner_pid != owner_pid
                || child.owner_starttime != owner_start
                || child.stopped_all
                || child.active_turns.is_empty()
            {
                return Err(FailureReason::Context);
            }
            if turn_id.is_some_and(|turn| !child.active_turns.contains(turn)) {
                return Err(FailureReason::Context);
            }
            let meta = readonly_rollout(
                &root.codex_home,
                thread_id,
                root_id,
                Some(root_id),
                deadline,
            )?;
            if (meta.rollout_dev, meta.rollout_ino) != (child.rollout_dev, child.rollout_ino) {
                return Err(FailureReason::Changed);
            }
            out.principal_id = format!("{root_id}/{thread_id}");
            out.child_generation = Some(child.root_generation);
            out.child_rollout = Some((child.rollout_dev, child.rollout_ino));
            out.active_turns = child.active_turns.iter().cloned().collect();
            out.active_turns.sort();
        }
        root.watch
            .readonly_continuity(&config.proc_root, owner_pid, owner_start, deadline)?;
        Ok(out)
    }
}
impl LockLeaseWatch {
    fn readonly_continuity(
        &self,
        proc_root: &Path,
        pid: u32,
        start: &str,
        deadline: std::time::Instant,
    ) -> Result<(), crate::client::caller_attribution::FailureReason> {
        use crate::client::caller_attribution::FailureReason;
        self.readonly_watch_clear()?;
        let entries = crate::process::strict_open_file_vnodes(proc_root, pid, start, deadline)?;
        let metadata = std::fs::symlink_metadata(&self.lock_path)
            .map_err(|_| FailureReason::AuthorityUnavailable)?;
        if !metadata.is_file()
            || metadata.file_type().is_symlink()
            || metadata.uid() != effective_uid()
            || metadata.nlink() == 0
            || (metadata.dev(), metadata.ino()) != (self.lock_dev, self.lock_ino)
        {
            return Err(FailureReason::Context);
        }
        if !entries.iter().any(|v| {
            v.path == self.lock_path
                && v.uid == effective_uid()
                && v.nlink > 0
                && (v.mode & libc::S_IFMT) == libc::S_IFREG
                && (v.dev, v.ino) == (self.lock_dev, self.lock_ino)
                && v.has_flock
        }) {
            return Err(FailureReason::Context);
        }
        self.readonly_watch_clear()?;
        Ok(())
    }
    fn readonly_watch_clear(&self) -> Result<(), crate::client::caller_attribution::FailureReason> {
        use crate::client::caller_attribution::FailureReason;
        #[cfg(target_os = "linux")]
        {
            let (watch, held) = (self.inotify_fd.as_raw_fd(), self.lock_opath_fd.as_raw_fd());
            let mut poll = libc::pollfd {
                fd: watch,
                events: libc::POLLIN,
                revents: 0,
            };
            if unsafe { libc::poll(&mut poll, 1, 0) } < 0 || poll.revents != 0 {
                return Err(FailureReason::AuthorityUnavailable);
            }
            let mut stat: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(held, &mut stat) } != 0
                || stat.st_nlink == 0
                || (stat.st_dev as u64, stat.st_ino as u64) != (self.lock_dev, self.lock_ino)
            {
                return Err(FailureReason::Context);
            }
        }
        #[cfg(target_os = "macos")]
        {
            let pending = SharedKqueue::global()
                .and_then(|kq| kq.has_pending_for(self.lock_evtonly_fd.as_raw_fd()))
                .map_err(|_| FailureReason::AuthorityUnavailable)?;
            if pending {
                return Err(FailureReason::AuthorityUnavailable);
            }
            let mut stat: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(self.lock_evtonly_fd.as_raw_fd(), &mut stat) } != 0
                || stat.st_nlink == 0
                || (stat.st_dev as u64, stat.st_ino as u64) != (self.lock_dev, self.lock_ino)
            {
                return Err(FailureReason::Context);
            }
        }
        Ok(())
    }
}

fn readonly_rollout(
    home: &Path,
    target: &str,
    session: &str,
    parent: Option<&str>,
    deadline: std::time::Instant,
) -> Result<CodexRolloutMeta, crate::client::caller_attribution::FailureReason> {
    open_readonly_rollout(home, target, session, parent, deadline).map(|(meta, _)| meta)
}

pub(crate) fn rollout_length_for_root(
    codex_home: &Path,
    root_id: &str,
    rollout_dev: u64,
    rollout_ino: u64,
) -> Option<u64> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
    let (meta, file) = open_readonly_rollout(codex_home, root_id, root_id, None, deadline).ok()?;
    if (meta.rollout_dev, meta.rollout_ino) != (rollout_dev, rollout_ino) {
        return None;
    }
    file.metadata().ok().map(|m| m.len())
}

fn open_readonly_rollout(
    home: &Path,
    target: &str,
    session: &str,
    parent: Option<&str>,
    deadline: std::time::Instant,
) -> Result<(CodexRolloutMeta, std::fs::File), crate::client::caller_attribution::FailureReason> {
    use crate::client::caller_attribution::FailureReason;
    let sessions = home.join("sessions");
    let expected =
        std::fs::canonicalize(&sessions).map_err(|_| FailureReason::AuthorityUnavailable)?;
    if expected != sessions || !expected.starts_with(home) {
        return Err(FailureReason::Context);
    }
    let mut pending = vec![(expected.clone(), 0usize)];
    let mut seen = 0usize;
    let mut matches = Vec::new();
    while let Some((directory, depth)) = pending.pop() {
        if std::time::Instant::now() >= deadline {
            return Err(FailureReason::Deadline);
        }
        if depth > 8 {
            return Err(FailureReason::Limit);
        }
        let dir = open_dir_nofollow(&directory, effective_uid())
            .map_err(|_| FailureReason::AuthorityUnavailable)?;
        if !opened_fd_kernel_path(dir.as_raw_fd())
            .map_err(|_| FailureReason::AuthorityUnavailable)?
            .starts_with(&expected)
        {
            return Err(FailureReason::Context);
        }
        let dup = unsafe { libc::fcntl(dir.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
        if dup < 0 {
            return Err(FailureReason::AuthorityUnavailable);
        }
        let stream = unsafe { libc::fdopendir(dup) };
        if stream.is_null() {
            unsafe { libc::close(dup) };
            return Err(FailureReason::AuthorityUnavailable);
        }
        struct Stream(*mut libc::DIR);
        impl Drop for Stream {
            fn drop(&mut self) {
                unsafe { libc::closedir(self.0) };
            }
        }
        let stream = Stream(stream);
        let mut names = Vec::new();
        loop {
            if std::time::Instant::now() >= deadline {
                return Err(FailureReason::Deadline);
            }
            #[cfg(target_os = "linux")]
            unsafe {
                *libc::__errno_location() = 0;
            }
            #[cfg(target_os = "macos")]
            unsafe {
                *libc::__error() = 0;
            }
            let item = unsafe { libc::readdir(stream.0) };
            if item.is_null() {
                if std::io::Error::last_os_error().raw_os_error() != Some(0) {
                    return Err(FailureReason::AuthorityUnavailable);
                }
                break;
            }
            let name = unsafe { std::ffi::CStr::from_ptr((*item).d_name.as_ptr()) }
                .to_str()
                .map_err(|_| FailureReason::AuthorityUnavailable)?;
            if name == "." || name == ".." {
                continue;
            }
            seen += 1;
            if seen > 8192 {
                return Err(FailureReason::Limit);
            }
            names.push(name.to_owned());
        }
        drop(stream);
        names.sort();
        for name in names {
            if std::time::Instant::now() >= deadline {
                return Err(FailureReason::Deadline);
            }
            let c_name = CString::new(name.as_str()).map_err(|_| FailureReason::Context)?;
            let mut stat: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe {
                libc::fstatat(
                    dir.as_raw_fd(),
                    c_name.as_ptr(),
                    &mut stat,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } != 0
            {
                return Err(FailureReason::AuthorityUnavailable);
            }
            let kind = stat.st_mode & libc::S_IFMT;
            if kind == libc::S_IFDIR {
                if stat.st_uid != effective_uid() {
                    return Err(FailureReason::Context);
                }
                pending.push((directory.join(name), depth + 1));
                continue;
            }
            if !name.ends_with(".jsonl") && !name.contains(target) {
                continue;
            }
            if kind != libc::S_IFREG || stat.st_uid != effective_uid() {
                return Err(FailureReason::Context);
            }
            let raw = unsafe {
                libc::openat(
                    dir.as_raw_fd(),
                    c_name.as_ptr(),
                    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
                )
            };
            if raw < 0 {
                return Err(FailureReason::AuthorityUnavailable);
            }
            let owned = unsafe { OwnedFd::from_raw_fd(raw) };
            let mut after: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(owned.as_raw_fd(), &mut after) } != 0
                || (after.st_dev, after.st_ino) != (stat.st_dev, stat.st_ino)
                || after.st_uid != effective_uid()
            {
                return Err(FailureReason::Changed);
            }
            let canonical_file = opened_fd_kernel_path(owned.as_raw_fd())
                .map_err(|_| FailureReason::AuthorityUnavailable)?;
            if !canonical_file.starts_with(&expected) {
                return Err(FailureReason::Context);
            }
            let mut file = std::fs::File::from(owned);
            let text = read_bounded_first_line(&mut file, &name)
                .map_err(|_| FailureReason::AuthorityUnavailable)?;
            let value: Value =
                serde_json::from_str(&text).map_err(|_| FailureReason::AuthorityUnavailable)?;
            if value.get("type").and_then(Value::as_str) != Some("session_meta") {
                return Err(FailureReason::Context);
            }
            let payload = value
                .get("payload")
                .and_then(Value::as_object)
                .ok_or(FailureReason::Context)?;
            let id = payload
                .get("id")
                .and_then(Value::as_str)
                .ok_or(FailureReason::Context)?;
            if name.contains(target) && id != target {
                return Err(FailureReason::Context);
            }
            if id != target {
                continue;
            }
            if payload.get("session_id").and_then(Value::as_str) != Some(session) {
                return Err(FailureReason::Context);
            }
            let actual_parent = payload
                .get("parent_thread_id")
                .filter(|p| !p.is_null())
                .and_then(Value::as_str);
            if actual_parent != parent
                || parent.is_none()
                    && payload
                        .get("parent_thread_id")
                        .is_some_and(|value| !value.is_null())
                || parent.is_none()
                    && payload
                        .get("source")
                        .and_then(|s| s.get("subagent"))
                        .is_some()
            {
                return Err(FailureReason::Context);
            }
            matches.push((
                CodexRolloutMeta {
                    path: canonical_file,
                    id: id.into(),
                    session_id: session.into(),
                    parent_thread_id: parent.map(str::to_owned),
                    cwd: None,
                    agent_type: None,
                    rollout_dev: after.st_dev as u64,
                    rollout_ino: after.st_ino as u64,
                },
                file,
            ));
            if matches.len() > 1 {
                return Err(FailureReason::Ambiguous);
            }
        }
    }
    matches.pop().ok_or(FailureReason::Context)
}

#[cfg(test)]
mod readonly_attribution_tests {
    use super::*;
    use std::os::unix::fs::{symlink, OpenOptionsExt};
    const A: &str = "11111111-1111-4111-8111-111111111111";
    const B: &str = "22222222-2222-4222-8222-222222222222";
    const CHILD: &str = "33333333-3333-4333-8333-333333333333";
    struct Fixture {
        _dir: tempfile::TempDir,
        home: PathBuf,
        config: CodexConfig,
        store: CodexStore,
        locks: Vec<std::fs::File>,
    }
    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("codex");
        std::fs::create_dir_all(home.join("sessions")).unwrap();
        std::fs::create_dir_all(home.join("thread-writer-locks")).unwrap();
        let home = home.canonicalize().unwrap();
        let proc_root = dir.path().join("proc");
        fixture_owner(&proc_root, 100);
        let config = CodexConfig {
            proc_root,
            codex_homes: vec![home.clone()],
            ..Default::default()
        };
        Fixture {
            _dir: dir,
            home,
            config,
            store: CodexStore::default(),
            locks: Vec::new(),
        }
    }
    fn fixture_owner(proc_root: &Path, pid: u32) {
        let owner = proc_root.join(pid.to_string());
        std::fs::create_dir_all(owner.join("fd")).unwrap();
        std::fs::create_dir_all(owner.join("fdinfo")).unwrap();
        let mut fields = vec!["0"; 20];
        fields[0] = "S";
        fields[19] = "42";
        std::fs::write(
            owner.join("stat"),
            format!("{pid} (fixture) {}\n", fields.join(" ")),
        )
        .unwrap();
    }
    fn rollout(f: &Fixture, id: &str, root: &str, parent: Option<&str>) -> (u64, u64) {
        let file_path = f.home.join("sessions").join(format!("rollout-{id}.jsonl"));
        std::fs::write(&file_path,format!("{}\n",serde_json::json!({"type":"session_meta","payload":{"id":id,"session_id":root,"parent_thread_id":parent}}))).unwrap();
        let meta = std::fs::metadata(file_path).unwrap();
        (meta.dev(), meta.ino())
    }
    fn root(f: &mut Fixture, id: &str, generation: u64) {
        root_with_owner(f, id, generation, 100);
    }
    fn root_with_owner(f: &mut Fixture, id: &str, generation: u64, pid: u32) {
        let lock_path = f
            .home
            .join("thread-writer-locks")
            .join(format!("{id}.lock"));
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&lock_path)
            .unwrap();
        assert_eq!(
            unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        let meta = file.metadata().unwrap();
        let number = f.locks.len() + 4;
        symlink(
            &lock_path,
            f.config.proc_root.join(format!("{pid}/fd/{number}")),
        )
        .unwrap();
        std::fs::write(
            f.config.proc_root.join(format!("{pid}/fdinfo/{number}")),
            format!(
                "lock: 1: FLOCK ADVISORY WRITE {pid} {:02x}:{:02x}:{} 0 EOF\n",
                crate::agy::dev_major(meta.dev()),
                crate::agy::dev_minor(meta.dev()),
                meta.ino()
            ),
        )
        .unwrap();
        let (dev, ino) = rollout(f, id, id, None);
        let watch = LockLeaseWatch::install(&f.home, id).unwrap();
        f.store.roots.insert(
            id.into(),
            CodexRootEntry {
                rollout_path: f.home.join("sessions").join(format!("rollout-{id}.jsonl")),
                root_id: id.into(),
                codex_home: f.home.clone(),
                owner_pid: pid,
                owner_starttime: "42".into(),
                owner_boot_id: None,
                owner_uid: None,
                generation,
                launch_label: Default::default(),
                label: "fixture".into(),
                cwd: None,
                registered_at: 1,
                registered_at_ms: 1_000,
                rollout_dev: dev,
                rollout_ino: ino,
                watch: Arc::new(watch),
            },
        );
        f.locks.push(file);
    }
    fn inventory_state(f: &mut Fixture) -> Arc<crate::fed::FedState> {
        let state = crate::observe_snapshot_tests::inventory_fixture(
            rusqlite::Connection::open(f._dir.path().join("primary.sqlite")).unwrap(),
        );
        let runtime = init_for_db(&state.db, f.config.clone());
        for root in f.store.roots.values() {
            crate::storage::upsert_codex_root(&state.db.lock().unwrap(), &root.snapshot()).unwrap();
        }
        runtime.lock().unwrap().store = std::mem::take(&mut f.store);
        state
    }

    fn assert_inventory_budget(state: &Arc<crate::fed::FedState>) {
        state
            .db
            .lock()
            .unwrap()
            .execute("DELETE FROM instance_seen", [])
            .unwrap();
        OBSERVATION_LOCK_TIMES.with(|times| times.set(Default::default()));
        // A loaded machine can take the scan's wall-clock budget away, so the scan gets a long
        // one here and the thread's own processor time is held to the shipped budget.
        crate::observe_snapshot::TEST_SCAN_BUDGET
            .with(|budget| budget.set(Some(std::time::Duration::from_secs(60))));
        let start = std::time::Instant::now();
        let cpu_start = thread_cpu_time();
        let (records, partial) = crate::observe_snapshot::scan_at(state, start);
        let cpu = thread_cpu_time() - cpu_start;
        crate::observe_snapshot::TEST_SCAN_BUDGET.with(|budget| budget.set(None));
        let current = records
            .iter()
            .filter(|row| row.state == crate::observe_export::RegistrationState::Registered)
            .count();
        let (lock_total, lock_peak) = OBSERVATION_LOCK_TIMES.with(|times| times.get());
        eprintln!("200-root observation scan: {current} current in {:?}, processor time {cpu:?}, runtime lock total {lock_total:?}, max {lock_peak:?}", start.elapsed());
        assert!(!partial);
        assert_eq!(current, 200);
        assert!(
            cpu < crate::observe_snapshot::CODEX_REGISTRATION_SCAN_BUDGET,
            "200 roots used {cpu:?} of processor time"
        );
    }

    fn thread_cpu_time() -> std::time::Duration {
        let mut time: libc::timespec = unsafe { std::mem::zeroed() };
        assert_eq!(
            unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut time) },
            0
        );
        std::time::Duration::new(time.tv_sec as u64, time.tv_nsec as u32)
    }

    fn inventory_ids() -> impl Iterator<Item = String> {
        (0..200).map(|index| format!("00000000-0000-4000-8000-{index:012}"))
    }

    #[test]
    fn observation_proves_two_hundred_uncontended_admitted_roots() {
        if std::env::var_os("XMSG_TEST_200_UNCONTENDED_CHILD").is_none() {
            let exe = std::env::current_exe().unwrap();
            let out = std::process::Command::new(exe)
                .env("XMSG_TEST_200_UNCONTENDED_CHILD", "1")
                .arg("--exact")
                .arg("codex::readonly_attribution_tests::observation_proves_two_hundred_uncontended_admitted_roots")
                .arg("--nocapture")
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                out.status.success() && stdout.contains("1 passed"),
                "child failed:\nstdout:\n{stdout}\nstderr:\n{}",
                String::from_utf8_lossy(&out.stderr)
            );
            return;
        }
        // This test fixture simulates 200 external Codex writer-lock flock fds alongside the
        // daemon's 201 watcher fds in a single process (401 fds > macOS default soft 256).
        let mut rl: libc::rlimit = unsafe { std::mem::zeroed() };
        if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) } == 0 && rl.rlim_cur < 1024 {
            rl.rlim_cur = rl.rlim_max.min(1024);
            unsafe {
                libc::setrlimit(libc::RLIMIT_NOFILE, &rl);
            }
        }
        let mut f = fixture();
        for (index, id) in inventory_ids().enumerate() {
            let pid = 101 + index as u32;
            fixture_owner(&f.config.proc_root, pid);
            root_with_owner(&mut f, &id, 7, pid);
        }
        assert_inventory_budget(&inventory_state(&mut f));
    }

    #[test]
    fn observation_survives_transient_codex_registry_contention() {
        let mut f = fixture();
        root(&mut f, A, 7);
        let state = inventory_state(&mut f);
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let holder = std::thread::spawn(move || {
            let guard = registry().lock().unwrap();
            locked_tx.send(()).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(20));
            drop(guard);
        });
        locked_rx.recv().unwrap();
        let (records, partial) =
            crate::observe_snapshot::scan_at(&state, std::time::Instant::now());
        holder.join().unwrap();
        assert!(
            !partial,
            "transient CODEX_REGISTRY contention caused partial observation"
        );
        assert!(records.iter().any(|row| {
            row.id == A && row.state == crate::observe_export::RegistrationState::Registered
        }));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn observation_proves_two_hundred_native_owner_descriptors_within_budget() {
        if std::env::var_os("XMSG_TEST_200_NATIVE_CHILD").is_none() {
            let exe = std::env::current_exe().unwrap();
            let out = std::process::Command::new(exe)
                .env("XMSG_TEST_200_NATIVE_CHILD", "1")
                .arg("--exact")
                .arg("codex::readonly_attribution_tests::observation_proves_two_hundred_native_owner_descriptors_within_budget")
                .arg("--nocapture")
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                out.status.success() && stdout.contains("1 passed"),
                "child failed:\nstdout:\n{stdout}\nstderr:\n{}",
                String::from_utf8_lossy(&out.stderr)
            );
            return;
        }
        // This test fixture simulates 200 external Codex writer-lock flock fds alongside the
        // daemon's 201 watcher fds in a single process (401 fds > macOS default soft 256).
        let mut rl: libc::rlimit = unsafe { std::mem::zeroed() };
        if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) } == 0 && rl.rlim_cur < 1024 {
            rl.rlim_cur = rl.rlim_max.min(1024);
            unsafe {
                libc::setrlimit(libc::RLIMIT_NOFILE, &rl);
            }
        }
        struct Owners(Vec<std::process::Child>);
        impl Drop for Owners {
            fn drop(&mut self) {
                for owner in &mut self.0 {
                    let _ = owner.kill();
                    let _ = owner.wait();
                }
            }
        }

        let mut f = fixture();
        for id in inventory_ids() {
            root(&mut f, &id, 7);
        }
        f.config.proc_root = PathBuf::from(crate::process::LIVE_PROC_ROOT);
        let mut owners = Owners(Vec::new());
        for (id, lock) in inventory_ids().zip(&f.locks) {
            let owner = std::process::Command::new("/bin/sleep")
                .arg("90")
                .stdin(lock.try_clone().unwrap())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap();
            let pid = owner.id();
            owners.0.push(owner);
            let root = f.store.roots.get_mut(&id).unwrap();
            root.owner_pid = pid;
            root.owner_starttime = crate::process::starttime(&f.config.proc_root, pid).unwrap();
        }
        assert_inventory_budget(&inventory_state(&mut f));
    }

    #[test]
    fn observation_omits_unproved_shared_owner_rows_after_budget_expires() {
        let mut f = fixture();
        root(&mut f, A, 7);
        root(&mut f, B, 7);
        let state = inventory_state(&mut f);
        let (records, partial) =
            crate::observe_snapshot::scan_at(&state, std::time::Instant::now());
        assert!(!partial);
        for id in [A, B] {
            assert!(records.iter().any(|row| {
                row.id == id && row.state == crate::observe_export::RegistrationState::Registered
            }));
        }
        AFTER_OBSERVATION_IDENTITY.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(|| {
                std::thread::sleep(std::time::Duration::from_secs(1));
            }));
        });
        let (records, partial) =
            crate::observe_snapshot::scan_at(&state, std::time::Instant::now());
        assert!(partial, "expired proof must mark the snapshot partial");
        assert!(
            records.iter().all(|row| row.id != A && row.id != B),
            "expired roots must not fall back to Seen or appear Registered"
        );
    }

    #[test]
    fn observation_requires_the_current_admitted_root_and_does_not_repair_it() {
        let mut f = fixture();
        root(&mut f, A, 7);
        let db = Arc::new(Mutex::new(rusqlite::Connection::open_in_memory().unwrap()));
        crate::storage::init_db(&db.lock().unwrap()).unwrap();
        let runtime = init_for_db(&db, f.config.clone());
        runtime.lock().unwrap().store = f.store;
        let proof = |id, start, generation| {
            observe_admitted_root(&db, id, 100, start, generation, deadline())
        };
        assert_eq!(proof(A, "42", 7), Some(true));
        assert_eq!(proof(B, "42", 7), Some(false));
        assert_eq!(proof(A, "43", 7), Some(false));

        runtime
            .lock()
            .unwrap()
            .store
            .roots
            .get_mut(A)
            .unwrap()
            .generation = 8;
        assert_eq!(proof(A, "42", 7), Some(false));
        assert_eq!(proof(A, "42", 8), Some(true));

        AFTER_OBSERVATION_IDENTITY.with(|hook| {
            let runtime = runtime.clone();
            *hook.borrow_mut() = Some(Box::new(move || {
                runtime
                    .try_lock()
                    .expect("filesystem proof held the runtime mutex")
                    .store
                    .roots
                    .get_mut(A)
                    .unwrap()
                    .generation = 9;
            }));
        });
        assert_eq!(proof(A, "42", 8), Some(false));
        assert_eq!(proof(A, "42", 9), Some(true));

        std::fs::remove_file(f.config.proc_root.join("100/fd/4")).unwrap();
        assert_eq!(proof(A, "42", 9), Some(false));
        assert_eq!(
            runtime.lock().unwrap().store.transcript_generation(A),
            Some(9)
        );
    }

    #[tokio::test]
    async fn session_reads_conform_for_codex_and_declared_poll() {
        use crate::session_reads::{wire::*, Sessions};
        use execution_result::Result as Output;
        use std::os::unix::fs::PermissionsExt;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::{UnixListener, UnixStream};

        fn strip_occupancy(mut res: Option<Output>) -> Option<Output> {
            if let Some(Output::Status(ref mut s)) = res {
                if let Some(ref mut c) = s.context {
                    c.occupancy = None;
                }
            }
            res
        }
        fn expected(execution: &ExecutionRef, state: ExecutionState) -> Option<Output> {
            Some(Output::Status(ExecutionStatus {
                execution: Some(execution.clone()),
                state: state.into(),
                context: Some(ContextStatus::unsupported()),
            }))
        }

        fn conformance(
            reader: &Sessions<'_>,
            node: &str,
            id: &str,
            generation: u64,
            state: ExecutionState,
        ) -> ExecutionRef {
            let session = SessionRef {
                node: node.into(),
                session_id: id.into(),
            };
            let exact = ExecutionRef {
                session: Some(session.clone()),
                generation,
                turn_id: None,
            };
            assert_eq!(
                strip_occupancy(reader.lookup(&session).unwrap().result),
                expected(&exact, state)
            );
            assert_eq!(
                strip_occupancy(reader.get_execution(&exact).unwrap().result),
                expected(&exact, state)
            );
            let stale = ExecutionRef {
                generation: generation + 1,
                ..exact.clone()
            };
            assert_eq!(
                reader.get_execution(&stale).unwrap().result,
                Some(Output::Failure(ReadFailure::Stale.into()))
            );
            let missing = SessionRef {
                session_id: "unregistered-fixture".into(),
                ..session
            };
            assert_eq!(
                reader.lookup(&missing).unwrap().result,
                Some(Output::Failure(ReadFailure::NotFound.into()))
            );
            assert_eq!(
                reader
                    .get_execution(&ExecutionRef {
                        session: Some(missing),
                        ..exact.clone()
                    })
                    .unwrap()
                    .result,
                Some(Output::Failure(ReadFailure::NotFound.into()))
            );
            assert_eq!(
                reader
                    .get_execution(&ExecutionRef {
                        turn_id: Some("unproved-turn".into()),
                        ..exact.clone()
                    })
                    .unwrap()
                    .result,
                Some(Output::Failure(ReadFailure::Unsupported.into()))
            );
            exact
        }

        async fn plugin_call(
            socket: &mut BufReader<UnixStream>,
            input: serde_json::Value,
        ) -> serde_json::Value {
            socket
                .get_mut()
                .write_all(format!("{input}\n").as_bytes())
                .await
                .unwrap();
            let mut line = String::new();
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                socket.read_line(&mut line),
            )
            .await
            .unwrap()
            .unwrap();
            let frame: serde_json::Value = serde_json::from_str(&line).unwrap();
            assert_eq!(frame["status"], "ok", "{frame}");
            frame
        }

        let mut fixture = fixture();
        root(&mut fixture, A, 7);
        let local = crate::caller_attribution::tests::state(fixture._dir.path());
        let runtime = init_for_state(&local, fixture.config.clone());
        crate::storage::upsert_codex_root(
            &local.db.lock().unwrap(),
            &fixture.store.roots[A].snapshot(),
        )
        .unwrap();
        runtime.lock().unwrap().store = std::mem::take(&mut fixture.store);
        let reader = Sessions::local(&local);
        let original = conformance(&reader, &local.node_name, A, 7, ExecutionState::Running);

        let replacement = {
            let mut runtime = runtime.lock().unwrap();
            let entry = runtime.store.roots.get_mut(A).unwrap();
            entry.generation = 8;
            entry.snapshot()
        };
        crate::storage::upsert_codex_root(&local.db.lock().unwrap(), &replacement).unwrap();
        let successor = conformance(&reader, &local.node_name, A, 8, ExecutionState::Running);
        assert_eq!(
            reader.get_execution(&original).unwrap().result,
            Some(Output::Failure(ReadFailure::Stale.into()))
        );
        std::fs::remove_file(fixture.config.proc_root.join("100/fd/4")).unwrap();
        assert_eq!(
            strip_occupancy(reader.get_execution(&successor).unwrap().result),
            expected(&successor, ExecutionState::Unknown)
        );
        crate::storage::park_codex_root(&local.db.lock().unwrap(), A).unwrap();
        assert_eq!(
            strip_occupancy(reader.get_execution(&successor).unwrap().result),
            expected(&successor, ExecutionState::Exited)
        );

        let descriptors = fixture._dir.path().join("harnesses.json");
        std::fs::write(
            &descriptors,
            r#"{"harnesses":{"session-poll":{"delivery_mode":"poll"}}}"#,
        )
        .unwrap();
        std::fs::set_permissions(&descriptors, std::fs::Permissions::from_mode(0o600)).unwrap();
        crate::harnesses::init_for_state(
            &local,
            crate::harnesses::HarnessRegistry::load_file(descriptors).unwrap(),
        );
        let (engine, _, _) = crate::activity::ActivityEngine::load_or_init(
            &mut local.db.lock().unwrap(),
            true,
            Default::default(),
            &crate::activity::DbOwnerResolver {
                sessions_dirs: vec![],
            },
            crate::storage::now_epoch_secs(),
            tokio::time::Instant::now(),
        )
        .unwrap();
        crate::activity::register_runtime(
            &local.db,
            crate::activity::ActivityRuntime {
                engine: Arc::new(Mutex::new(engine)),
                tx: tokio::sync::mpsc::channel(1).0,
            },
        );
        struct Runtime(Arc<Mutex<rusqlite::Connection>>);
        impl Drop for Runtime {
            fn drop(&mut self) {
                crate::activity::unregister_runtime(&self.0);
            }
        }
        let _runtime = Runtime(local.db.clone());

        let path = fixture._dir.path().join("register.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let server = tokio::spawn(crate::agy::run_register_server_with_listener(
            listener,
            local.clone(),
            unsafe { libc::geteuid() },
            Default::default(),
        ));
        let mut socket = BufReader::new(UnixStream::connect(path).await.unwrap());
        plugin_call(&mut socket, serde_json::json!({"harness":"session-poll"})).await;
        let register = serde_json::json!({"action":"register","request_id":"register","session":"native-label"});
        let first = plugin_call(&mut socket, register.clone()).await;
        let address = first["address"].as_str().unwrap();
        let first_id = address.split_once('@').unwrap().0;
        let polled = conformance(
            &reader,
            &local.node_name,
            first_id,
            1,
            ExecutionState::Unknown,
        );
        plugin_call(
            &mut socket,
            serde_json::json!({"action":"activity","request_id":"working","session":"native-label","address":address,"state":"working"}),
        ).await;
        assert_eq!(
            strip_occupancy(reader.get_execution(&polled).unwrap().result),
            expected(&polled, ExecutionState::Running)
        );

        plugin_call(
            &mut socket,
            serde_json::json!({"action":"release","request_id":"end","session":"native-label"}),
        )
        .await;
        let second = plugin_call(&mut socket, register).await;
        let second_id = second["address"]
            .as_str()
            .unwrap()
            .split_once('@')
            .unwrap()
            .0;
        assert_ne!(first_id, second_id);
        conformance(
            &reader,
            &local.node_name,
            second_id,
            1,
            ExecutionState::Unknown,
        );
        assert_eq!(
            strip_occupancy(reader.get_execution(&polled).unwrap().result),
            expected(&polled, ExecutionState::Exited)
        );
        assert_eq!(
            strip_occupancy(
                reader
                    .lookup(polled.session.as_ref().unwrap())
                    .unwrap()
                    .result
            ),
            expected(&polled, ExecutionState::Exited)
        );
        server.abort();
    }

    #[test]
    fn explicit_launch_or_cwd_labels_are_reusable_and_canonical() {
        let cwd = Some("/work/fixture");
        let mut f = fixture();
        root(&mut f, A, 1);
        assert_eq!(
            CodexStore::registration_label(cwd, Some("worker")),
            "worker"
        );
        for launch in [Some("bad@node"), Some(" fixture "), Some("fixture"), None] {
            assert_eq!(CodexStore::registration_label(cwd, launch), "fixture");
        }
        assert_eq!(CodexStore::registration_label(Some("/"), None), "");
        assert_eq!(f.store.roots.get(A).unwrap().label, "fixture");
    }

    fn deadline() -> std::time::Instant {
        std::time::Instant::now() + std::time::Duration::from_secs(15)
    }
    fn append_rollout(f: &Fixture, id: &str, rows: &[Value]) -> PathBuf {
        use std::io::Write;
        let path = f.home.join("sessions").join(format!("rollout-{id}.jsonl"));
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        for row in rows {
            writeln!(file, "{row}").unwrap();
        }
        path
    }

    fn transcript_message(text: &str) -> Value {
        serde_json::json!({"type":"response_item", "payload":{
            "type":"message", "role":"user", "content":[{"type":"input_text","text":text}]
        }})
    }

    #[test]
    fn transcript_refuses_a_replaced_rollout_even_with_matching_metadata() {
        use transcript::{ReadError, Reader};
        let mut f = fixture();
        root(&mut f, A, 1);
        let path = append_rollout(&f, A, &[transcript_message("visible")]);
        let mut reader = Reader::default();
        assert_eq!(
            reader
                .read(&f.store, &f.config, "owner-a", A, None)
                .unwrap()
                .events
                .len(),
            1
        );
        let replacement = path.with_extension("new");
        std::fs::copy(&path, &replacement).unwrap();
        std::fs::rename(replacement, path).unwrap();
        assert!(matches!(
            reader.read(&f.store, &f.config, "owner-a", A, None),
            Err(ReadError::Changed)
        ));
    }

    #[test]
    fn transcript_cursor_is_scoped_and_refuses_truncation() {
        use transcript::{ReadError, Reader};
        let mut f = fixture();
        root(&mut f, A, 1);
        root(&mut f, B, 2);
        append_rollout(&f, A, &vec![transcript_message("visible"); 70]);
        let mut reader = Reader::default();
        let page = reader
            .read(&f.store, &f.config, "owner-a", A, None)
            .unwrap();
        assert_eq!(page.events.len(), 64);
        let cursor = page.next_cursor.unwrap();
        assert!(matches!(
            reader.read(&f.store, &f.config, "owner-a", B, Some(&cursor)),
            Err(ReadError::InvalidCursor)
        ));
        assert!(matches!(
            reader.read(&f.store, &f.config, "owner-b", A, Some(&cursor)),
            Err(ReadError::InvalidCursor)
        ));
        rollout(&f, A, A, None);
        assert!(matches!(
            reader.read(&f.store, &f.config, "owner-a", A, Some(&cursor)),
            Err(ReadError::Changed)
        ));
    }

    #[test]
    fn transcript_projects_allowlisted_fields_without_echoing_canaries() {
        let mut f = fixture();
        root(&mut f, A, 1);
        append_rollout(
            &f,
            A,
            &[
                serde_json::json!({"type":"turn_context", "payload":{"base_instructions":"DROP_CONTEXT_CANARY"}}),
                serde_json::json!({"type":"event_msg","timestamp":"2026-12-05T00:00:00Z","payload":{"type":"task_started","cwd":"DROP_TURN_CANARY"}}),
                serde_json::json!({"type":"response_item","payload":{"type":"message","role":"system","content":[{"type":"input_text","text":"DROP_SYSTEM_CANARY"}]}}),
                serde_json::json!({"type":"response_item","payload":{"type":"message","role":"user", "env":"DROP_ENV_CANARY","content":[{"type":"input_text","text":"visible user: clientUserMessageId=synthetic-lookalike","file_path":"DROP_PATH_CANARY"}]}}),
                serde_json::json!({"type":"event_msg","payload":{"type":"item_completed","item":{"type":"UserMessage","id":"DROP_NATIVE_ID","client_id":"visible-client-id","extra":"DROP_ITEM_CANARY","content":[{"type":"text","text":"visible completed user"}]}}}),
                serde_json::json!({"type":"response_item","payload":{"type":"function_call","name":"test_tool","arguments":"visible arguments","account":"DROP_ACCOUNT_CANARY"}}),
                serde_json::json!({"type":"response_item","payload":{"type":"function_call_output","output":"visible result","tokens":"DROP_TOKEN_CANARY"}}),
                serde_json::json!({"type":"event_msg", "timestamp":"DROP_TIMESTAMP_CANARY", "payload":{"type":"task_complete"}}),
            ],
        );
        let mut reader = transcript::Reader::default();
        let page = reader
            .read(&f.store, &f.config, "owner-a", A, None)
            .unwrap();
        assert_eq!(page.events.len(), 6);
        assert_eq!(page.ignored_records, 3);
        let encoded = serde_json::to_string(&page).unwrap();
        for allowed in [
            "visible user: clientUserMessageId=synthetic-lookalike",
            "visible-client-id",
            "visible completed user",
            "test_tool",
            "visible arguments",
            "visible result",
            "2026-12-05T00:00:00Z",
        ] {
            assert!(encoded.contains(allowed), "missing {allowed}");
        }
        assert!(!encoded.contains("DROP_"));
        assert!(!encoded.contains(f.home.to_str().unwrap()));
        let metadata = reader
            .read_turn_events(&f.store, &f.config, A, None)
            .unwrap();
        assert_eq!(metadata.events.len(), 2);
        assert!(matches!(
            metadata.events[1].kind,
            transcript::EventKind::TurnCompleted { error: false, .. }
        ));
        let encoded = serde_json::to_string(&metadata).unwrap();
        assert!(!encoded.contains("visible"));
        assert!(!encoded.contains("DROP_"));
    }

    #[test]
    fn transcript_pages_cap_output_and_keep_the_open_window() {
        use std::io::Write;
        let mut f = fixture();
        root(&mut f, A, 1);
        let long_text = format!("{}é", "\u{001b}".repeat(2047));
        let path = append_rollout(
            &f,
            A,
            &[
                serde_json::json!({"type":"unlisted", "padding":"x".repeat(1024*1024)}),
                serde_json::json!({"type":"unlisted", "padding":"x".repeat(128*1024)}),
                transcript_message(&long_text),
                transcript_message(&long_text),
                transcript_message(&long_text),
            ],
        );
        let mut file = std::fs::OpenOptions::new().append(true).open(path).unwrap();
        write!(file, "{{").unwrap();
        let mut reader = transcript::Reader::default();
        let first = reader
            .read(&f.store, &f.config, "owner-a", A, None)
            .unwrap();
        assert!(first.earlier_window_omitted && first.incomplete_tail);
        assert_eq!(first.events.len(), 2);
        assert_eq!(first.oversized_records, 1);
        assert!(serde_json::to_vec(&first).unwrap().len() <= 32 * 1024);
        let transcript::EventKind::Message { content, .. } = &first.events[0].kind else {
            panic!("expected projected message");
        };
        assert!(content.truncated);
        assert_eq!(content.text.len(), 2047);
        let cursor = first.next_cursor.unwrap();
        writeln!(file, "}}").unwrap();
        writeln!(file, "{}", transcript_message("appended outside window")).unwrap();
        let second = reader
            .read(&f.store, &f.config, "owner-a", A, Some(&cursor))
            .unwrap();
        assert_eq!(second.events.len(), 1);
        assert!(second.next_cursor.is_none());
        assert!(!serde_json::to_string(&second)
            .unwrap()
            .contains("appended outside window"));
    }

    #[test]
    fn readonly_held_sibling_roots_do_not_require_single_root_owner() {
        let mut f = fixture();
        root(&mut f, A, 1);
        root(&mut f, B, 2);
        let before = (
            f.store.roots.len(),
            f.store.children.len(),
            f.store.candidates.len(),
            f.store.stale_roots.len(),
        );
        let first = f
            .store
            .readonly_attribution_binding(&f.config, (100, "42"), A, A, None, deadline())
            .unwrap();
        let second = f
            .store
            .readonly_attribution_binding(&f.config, (100, "42"), B, B, None, deadline())
            .unwrap();
        assert_eq!(first.principal_id, A);
        assert_eq!(second.principal_id, B);
        assert_eq!(second.root_generation, 2);
        assert_eq!(
            (
                f.store.roots.len(),
                f.store.children.len(),
                f.store.candidates.len(),
                f.store.stale_roots.len()
            ),
            before,
            "readonly snapshot mutated Codex authority"
        );
    }
    #[test]
    fn readonly_codex_wrong_owner_and_unheld_root_refuse() {
        let mut f = fixture();
        root(&mut f, A, 1);
        let other = f.config.proc_root.join("101");
        std::fs::create_dir_all(other.join("fd")).unwrap();
        std::fs::create_dir_all(other.join("fdinfo")).unwrap();
        let original = f.config.proc_root.join("100");
        for (file, from, to) in [
            ("stat", "100 (", "101 ("),
            ("fdinfo/4", "WRITE 100 ", "WRITE 101 "),
        ] {
            let content = std::fs::read_to_string(original.join(file)).unwrap();
            std::fs::write(other.join(file), content.replace(from, to)).unwrap();
        }
        symlink(
            std::fs::read_link(original.join("fd/4")).unwrap(),
            other.join("fd/4"),
        )
        .unwrap();
        f.store.roots[A]
            .watch
            .readonly_continuity(&f.config.proc_root, 101, "42", deadline())
            .expect("other owner must pass the independent held-inode predicate");
        assert_eq!(
            f.store
                .readonly_attribution_binding(&f.config, (101, "42"), A, A, None, deadline())
                .err(),
            Some(crate::client::caller_attribution::FailureReason::Context),
            "a held inode cannot override the registered owner"
        );
        assert_eq!(
            f.store
                .readonly_attribution_binding(&f.config, (100, "42"), B, B, None, deadline())
                .err(),
            Some(crate::client::caller_attribution::FailureReason::Context)
        );
    }
    fn attach_child(f: &mut Fixture) {
        let (dev, ino) = rollout(f, CHILD, A, Some(A));
        let state = CodexChildState {
            root_id: A.into(),
            child_id: CHILD.into(),
            root_generation: 1,
            owner_pid: 100,
            owner_starttime: "42".into(),
            agent_type: None,
            rollout_dev: dev,
            rollout_ino: ino,
            active_turns: HashSet::from(["turn-a".into()]),
            stopped_turns: HashSet::new(),
            stopped_all: false,
        };
        f.store.children.insert((A.into(), CHILD.into()), state);
    }

    #[test]
    fn readonly_existing_child_checks_owner_generation_and_turn_without_repair() {
        let mut f = fixture();
        root(&mut f, A, 1);
        attach_child(&mut f);
        let snapshot = f
            .store
            .readonly_attribution_binding(
                &f.config,
                (100, "42"),
                A,
                CHILD,
                Some("turn-a"),
                deadline(),
            )
            .unwrap();
        assert_eq!(snapshot.principal_id, format!("{A}/{CHILD}"));
        assert_eq!(snapshot.child_generation, Some(1));
        let child = f.store.children.get_mut(&(A.into(), CHILD.into())).unwrap();
        child.owner_pid = 101;
        assert_eq!(
            f.store
                .readonly_attribution_binding(
                    &f.config,
                    (100, "42"),
                    A,
                    CHILD,
                    Some("turn-a"),
                    deadline()
                )
                .err(),
            Some(crate::client::caller_attribution::FailureReason::Context),
            "a child owned by another process cannot attribute",
        );
        let child = f.store.children.get_mut(&(A.into(), CHILD.into())).unwrap();
        child.owner_pid = 100;
        child.root_generation = 2;
        assert_eq!(
            f.store
                .readonly_attribution_binding(
                    &f.config,
                    (100, "42"),
                    A,
                    CHILD,
                    Some("turn-a"),
                    deadline()
                )
                .err(),
            Some(crate::client::caller_attribution::FailureReason::Context),
            "a stale child generation cannot attribute"
        );
        f.store
            .children
            .get_mut(&(A.into(), CHILD.into()))
            .unwrap()
            .root_generation = 1;
        assert_eq!(
            f.store
                .readonly_attribution_binding(
                    &f.config,
                    (100, "42"),
                    A,
                    CHILD,
                    Some("turn-b"),
                    deadline()
                )
                .err(),
            Some(crate::client::caller_attribution::FailureReason::Context)
        );
        assert_eq!(
            f.store
                .children
                .get(&(A.into(), CHILD.into()))
                .unwrap()
                .active_turns,
            HashSet::from(["turn-a".into()])
        );
    }
    #[test]
    fn readonly_resolver_rechecks_root_and_child_generations_after_capture() {
        use crate::caller_attribution::resolve::{resolve, REVALIDATION_BARRIER};
        use crate::client::caller_attribution::{CallerContext, FailureReason};
        use crate::process::PeerCred;

        let mut f = fixture();
        root(&mut f, A, 1);
        attach_child(&mut f);
        let exe = std::env::current_exe().unwrap().canonicalize().unwrap();
        symlink(&exe, f.config.proc_root.join("100/exe")).unwrap();
        f.config.trusted_codex_exes = vec![exe];
        let query_dir = f.config.proc_root.join("900");
        std::fs::create_dir(&query_dir).unwrap();
        let caller_stat = std::fs::read_to_string(f.config.proc_root.join("100/stat")).unwrap();
        std::fs::write(
            query_dir.join("stat"),
            caller_stat.replacen("100 (", "900 (", 1),
        )
        .unwrap();

        let mut app = crate::caller_attribution::tests::state(f._dir.path());
        Arc::get_mut(&mut app).unwrap().agy_config.proc_root = f.config.proc_root.clone();
        let runtime = init_for_state(&app, f.config.clone());
        let store = std::mem::take(&mut f.store);
        crate::storage::upsert_codex_root(&app.db.lock().unwrap(), &store.roots[A].snapshot())
            .unwrap();
        runtime.lock().unwrap().store = store;
        crate::storage::subagent_start_turn(
            &app.db.lock().unwrap(),
            A,
            CHILD,
            100,
            "42",
            None,
            None,
            None,
            1,
        )
        .unwrap();

        let uid = crate::client::current_uid();
        let caller = PeerCred::unpinned(uid, 100);
        let executor = PeerCred::unpinned(uid, 900);
        for (generation, thread) in [(1, A), (2, CHILD)] {
            let context = CallerContext::Codex {
                session_id: A.into(),
                thread_id: thread.into(),
                turn_id: (thread == CHILD).then(|| "turn-a".into()),
            };
            let query = || resolve(&app, &caller, &executor, Some(&context), deadline());
            let before = query().expect("root and child witnesses must resolve before drift");
            assert_eq!(before.stamp.root_generation, Some(generation));
            assert_eq!(
                before.stamp.child_generation,
                (thread == CHILD).then_some(generation)
            );

            let app = app.clone();
            let runtime = runtime.clone();
            REVALIDATION_BARRIER.with(|barrier| {
                *barrier.borrow_mut() = Some(Box::new(move || {
                    let mut runtime = runtime.lock().unwrap();
                    let root = runtime.store.roots.get_mut(A).unwrap();
                    root.generation = generation + 1;
                    let snapshot = root.snapshot();
                    runtime
                        .store
                        .children
                        .get_mut(&(A.into(), CHILD.into()))
                        .unwrap()
                        .root_generation = generation + 1;
                    crate::storage::upsert_codex_root(&app.db.lock().unwrap(), &snapshot).unwrap();
                }));
            });
            assert_eq!(
                query().err(),
                Some(FailureReason::Changed),
                "generation changed after capture but the resolver published stale authority for {thread}"
            );
            let after = query().expect("a fresh capture must see the new eligible generation");
            assert_eq!(after.stamp.root_generation, Some(generation + 1));
            assert_eq!(
                after.stamp.child_generation,
                (thread == CHILD).then_some(generation + 1)
            );
        }
    }

    #[test]
    fn readonly_root_rollout_nonstring_parent_is_not_root_scope() {
        let mut f = fixture();
        root(&mut f, A, 1);
        let file_path = f.home.join("sessions").join(format!("rollout-{A}.jsonl"));
        std::fs::write(file_path,format!("{}\n",serde_json::json!({"type":"session_meta","payload":{"id":A,"session_id":A,"parent_thread_id":true}}))).unwrap();
        assert_eq!(
            f.store
                .readonly_attribution_binding(&f.config, (100, "42"), A, A, None, deadline())
                .err(),
            Some(crate::client::caller_attribution::FailureReason::Context)
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_shared_kqueue_watches_two_hundred_roots_under_rlimit_256() {
        if std::env::var_os("XMSG_TEST_RLIMIT_256_CHILD").is_none() {
            let exe = std::env::current_exe().unwrap();
            let out = std::process::Command::new(exe)
                .env("XMSG_TEST_RLIMIT_256_CHILD", "1")
                .arg("--exact")
                .arg("codex::readonly_attribution_tests::macos_shared_kqueue_watches_two_hundred_roots_under_rlimit_256")
                .arg("--nocapture")
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                out.status.success() && stdout.contains("1 passed"),
                "child failed:\nstdout:\n{stdout}\nstderr:\n{}",
                String::from_utf8_lossy(&out.stderr)
            );
            return;
        }

        let mut rl: libc::rlimit = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) }, 0);
        rl.rlim_cur = 256;
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &rl) }, 0);

        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().canonicalize().unwrap().join("codex-home");
        std::fs::create_dir_all(home.join("thread-writer-locks")).unwrap();
        let mut watches = Vec::with_capacity(200);
        let mut lock_paths = Vec::with_capacity(200);
        for i in 0..200 {
            let root_id = format!("00000000-0000-4000-8000-{i:012x}");
            let lock_path = home
                .join("thread-writer-locks")
                .join(format!("{root_id}.lock"));
            std::fs::write(&lock_path, b"").unwrap();
            lock_paths.push(lock_path);
            let watch = LockLeaseWatch::install(&home, &root_id)
                .unwrap_or_else(|e| panic!("install failed at root {i}: {e}"));
            watches.push(watch);
        }
        for watch in &watches {
            watch.drain_events().unwrap();
        }
        std::fs::write(&lock_paths[0], b"x").unwrap();
        assert!(
            watches[0].drain_events().is_err(),
            "shared kqueue must still report lock discontinuity"
        );
        watches[1].drain_events().unwrap();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_shared_kqueue_reused_fd_does_not_inherit_stale_events() {
        if std::env::var_os("XMSG_TEST_REUSED_FD_CHILD").is_none() {
            let exe = std::env::current_exe().unwrap();
            let out = std::process::Command::new(exe)
                .env("XMSG_TEST_REUSED_FD_CHILD", "1")
                .arg("--exact")
                .arg("codex::readonly_attribution_tests::macos_shared_kqueue_reused_fd_does_not_inherit_stale_events")
                .arg("--nocapture")
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                out.status.success() && stdout.contains("1 passed"),
                "child failed:\nstdout:\n{stdout}\nstderr:\n{}",
                String::from_utf8_lossy(&out.stderr)
            );
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().canonicalize().unwrap().join("codex-home");
        std::fs::create_dir_all(home.join("thread-writer-locks")).unwrap();

        let id_a = "00000000-0000-4000-8000-00000000000a";
        let id_b = "00000000-0000-4000-8000-00000000000b";
        let lock_a = home
            .join("thread-writer-locks")
            .join(format!("{id_a}.lock"));
        let mut file_a = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&lock_a)
            .unwrap();
        let lock_b = home
            .join("thread-writer-locks")
            .join(format!("{id_b}.lock"));
        let _file_b = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&lock_b)
            .unwrap();

        let watch_a = LockLeaseWatch::install(&home, id_a).unwrap();
        let fd_a = watch_a.lock_evtonly_fd.as_raw_fd();
        // Trigger a kernel vnode event on A without draining watch_a before drop.
        std::io::Write::write_all(&mut file_a, b"dirty").unwrap();
        drop(watch_a);

        let watch_b = LockLeaseWatch::install(&home, id_b).unwrap();
        assert_eq!(
            watch_b.lock_evtonly_fd.as_raw_fd(),
            fd_a,
            "expected OS to reuse the just-closed O_EVTONLY fd number"
        );
        watch_b
            .drain_events()
            .expect("root B reusing A's fd number must never inherit A's pending flags");
    }

    #[test]
    fn resolve_codex_exe_paths_resolves_wrapper_exec_target_and_denies_other_codex() {
        let dir = tempfile::tempdir().unwrap();
        let libexec = dir.path().join("store/libexec/codex/bin/codex");
        let other = dir.path().join("other/bin/codex");
        let wrapper = dir.path().join("store/bin/codex");
        std::fs::create_dir_all(libexec.parent().unwrap()).unwrap();
        std::fs::create_dir_all(other.parent().unwrap()).unwrap();
        std::fs::create_dir_all(wrapper.parent().unwrap()).unwrap();
        std::fs::write(&libexec, b"elf-libexec").unwrap();
        std::fs::write(&other, b"elf-other").unwrap();
        std::fs::write(
            &wrapper,
            format!(
                "#!/bin/sh\nexec -a \"$0\" \"{}\" \"$@\"\n",
                libexec.display()
            ),
        )
        .unwrap();

        let resolved = resolve_codex_exe_paths(std::slice::from_ref(&wrapper)).unwrap();
        let libexec_canon = libexec.canonicalize().unwrap();
        let other_canon = other.canonicalize().unwrap();
        assert!(
            resolved.contains(&libexec_canon),
            "resolved={resolved:?} must include libexec target {libexec_canon:?}"
        );
        assert!(!resolved.contains(&other_canon));

        let mut cfg = CodexConfig {
            trusted_codex_exes: resolved,
            codex_exe_strict: true,
            ..Default::default()
        };
        let proc_dir = dir.path().join("proc");
        cfg.proc_root = proc_dir.clone();
        let trusted_pid_dir = proc_dir.join("1001");
        let untrusted_pid_dir = proc_dir.join("1002");
        std::fs::create_dir_all(&trusted_pid_dir).unwrap();
        std::fs::create_dir_all(&untrusted_pid_dir).unwrap();
        std::fs::write(
            trusted_pid_dir.join("stat"),
            "1001 (codex) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 20 0 1 0 1 42 0 0\n",
        )
        .unwrap();
        std::fs::write(
            untrusted_pid_dir.join("stat"),
            "1002 (codex) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 20 0 1 0 1 43 0 0\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(&libexec_canon, trusted_pid_dir.join("exe")).unwrap();
        std::os::unix::fs::symlink(&other_canon, untrusted_pid_dir.join("exe")).unwrap();

        assert_eq!(
            is_trusted_codex_owner_step(&cfg, 1001, "42"),
            Some(libexec_canon)
        );
        assert_eq!(is_trusted_codex_owner_step(&cfg, 1002, "43"), None);
    }

    #[test]
    fn resolve_codex_exe_paths_refuses_multi_exec_and_relative_wrappers() {
        let dir = tempfile::tempdir().unwrap();
        let target_a = dir.path().join("a/codex");
        let target_b = dir.path().join("b/codex");
        let multi_wrapper = dir.path().join("bin/multi-codex");
        let rel_wrapper = dir.path().join("bin/rel-codex");
        std::fs::create_dir_all(target_a.parent().unwrap()).unwrap();
        std::fs::create_dir_all(target_b.parent().unwrap()).unwrap();
        std::fs::create_dir_all(multi_wrapper.parent().unwrap()).unwrap();
        std::fs::write(&target_a, b"elf-a").unwrap();
        std::fs::write(&target_b, b"elf-b").unwrap();
        std::fs::write(
            &multi_wrapper,
            format!(
                "#!/bin/sh\nif [ -n \"$1\" ]; then\nexec \"{}\" \"$@\"\nfi\nexec \"{}\" \"$@\"\n",
                target_a.display(),
                target_b.display()
            ),
        )
        .unwrap();
        std::fs::write(&rel_wrapper, "#!/bin/sh\nexec codex \"$@\"\n").unwrap();

        let resolved_multi = resolve_codex_exe_paths(std::slice::from_ref(&multi_wrapper)).unwrap();
        assert_eq!(resolved_multi, vec![multi_wrapper.canonicalize().unwrap()]);

        let resolved_rel = resolve_codex_exe_paths(std::slice::from_ref(&rel_wrapper)).unwrap();
        assert_eq!(resolved_rel, vec![rel_wrapper.canonicalize().unwrap()]);

        let mut cfg = CodexConfig {
            trusted_codex_exes: resolved_multi,
            codex_exe_strict: true,
            ..Default::default()
        };
        let proc_dir = dir.path().join("proc");
        cfg.proc_root = proc_dir.clone();
        let pid_dir = proc_dir.join("2001");
        std::fs::create_dir_all(&pid_dir).unwrap();
        std::fs::write(
            pid_dir.join("stat"),
            "2001 (codex) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 20 0 1 0 1 55 0 0\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(target_b.canonicalize().unwrap(), pid_dir.join("exe")).unwrap();
        assert_eq!(is_trusted_codex_owner_step(&cfg, 2001, "55"), None);
    }
}
