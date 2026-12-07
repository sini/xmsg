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
