/// Current boot or sandbox identifier, where the kernel exposes one.
pub fn boot_id() -> Option<String> {
    let value = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
    Some(value.trim().to_owned()).filter(|value| !value.is_empty())
}

/// Scope for the process start token recorded in the executor journal.
pub fn launch_boot_id() -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        // Darwin's start token is an absolute timestamp, not ticks since boot.
        Some("darwin-absolute-start".to_owned())
    }
    #[cfg(not(target_os = "macos"))]
    {
        boot_id()
    }
}

/// Boot identifier scoped to `proc_root` (for `launch_activity` and tests with synthetic `/proc`).
pub fn boot_id_for_proc_root(proc_root: &std::path::Path) -> Option<String> {
    #[cfg(target_os = "macos")]
    if proc_root == std::path::Path::new("/proc") {
        return launch_boot_id();
    }
    let value = std::fs::read_to_string(proc_root.join("sys/kernel/random/boot_id")).ok()?;
    Some(value.trim().to_owned()).filter(|value| !value.is_empty())
}

/// Retries `read` up to `budget` when `hidepid=invisible` temporarily hides a live owned
/// `/proc/<pid>` entry during `execve`, returning `NotFound` immediately once `ours()` is false.
pub fn read_through_exec<T>(
    budget: std::time::Duration,
    mut read: impl FnMut() -> std::io::Result<T>,
    ours: impl Fn() -> bool,
) -> std::io::Result<T> {
    let until = std::time::Instant::now() + budget;
    loop {
        match read() {
            Err(error)
                if error.kind() == std::io::ErrorKind::NotFound
                    && ours()
                    && std::time::Instant::now() < until =>
            {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            result => return result,
        }
    }
}

/// Whether `pid` is a live process owned by this user on live `/proc`.
pub fn is_live_owned_pid(proc_root: &std::path::Path, pid: u32) -> bool {
    proc_root == std::path::Path::new("/proc")
        && i32::try_from(pid).is_ok_and(|p| unsafe { libc::kill(p, 0) } == 0)
}

/// Whether thread `tid` of `pid` is alive and owned by this user on live `/proc`.
pub fn is_live_owned_tid(proc_root: &std::path::Path, pid: u32, tid: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        proc_root == std::path::Path::new("/proc")
            && i32::try_from(pid).is_ok_and(|p| {
                i32::try_from(tid).is_ok_and(|t| {
                    t > 0 && unsafe { libc::syscall(libc::SYS_tgkill, p, t, 0) } == 0
                })
            })
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (proc_root, pid, tid);
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boot_id_for_proc_root_uses_synthetic_root_and_live_darwin_scope() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(boot_id_for_proc_root(dir.path()), None);

        std::fs::create_dir_all(dir.path().join("sys/kernel/random")).unwrap();
        std::fs::write(dir.path().join("sys/kernel/random/boot_id"), "  \n").unwrap();
        assert_eq!(boot_id_for_proc_root(dir.path()), None);

        std::fs::write(dir.path().join("sys/kernel/random/boot_id"), "boot-1\n").unwrap();
        assert_eq!(boot_id_for_proc_root(dir.path()).as_deref(), Some("boot-1"));

        #[cfg(target_os = "macos")]
        assert_eq!(
            boot_id_for_proc_root(std::path::Path::new("/proc")),
            launch_boot_id()
        );
    }
}
