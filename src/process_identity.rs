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
    if crate::process::is_live(proc_root) {
        return launch_boot_id();
    }
    let value = std::fs::read_to_string(proc_root.join("sys/kernel/random/boot_id")).ok()?;
    Some(value.trim().to_owned()).filter(|value| !value.is_empty())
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
            boot_id_for_proc_root(std::path::Path::new(crate::process::LIVE_PROC_ROOT)),
            launch_boot_id()
        );
    }
}
