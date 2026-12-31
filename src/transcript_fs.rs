use std::ffi::CString;
use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path};

use crate::transcript::ReadError;

pub(crate) const PROJECT_PATH_BYTES: usize = 4096;

#[cfg(test)]
std::thread_local! {
    static TEST_UID_OVERRIDE: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) };
}

fn effective_uid() -> u32 {
    #[cfg(test)]
    if let Some(uid) = TEST_UID_OVERRIDE.with(|c| c.get()) {
        return uid;
    }
    unsafe { libc::geteuid() }
}

#[cfg(test)]
pub(crate) fn with_simulated_uid<T>(uid: u32, f: impl FnOnce() -> T) -> T {
    TEST_UID_OVERRIDE.with(|c| {
        let prev = c.replace(Some(uid));
        let out = f();
        c.set(prev);
        out
    })
}

pub(crate) fn open_component(
    parent: &File,
    name: &std::ffi::OsStr,
    flags: i32,
) -> Result<File, ReadError> {
    let name = CString::new(name.as_bytes()).map_err(|_| ReadError::Unavailable)?;
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK | flags,
        )
    };
    if fd < 0 {
        return Err(ReadError::Unavailable);
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

pub(crate) fn open_owned_directory(project_dir: &Path) -> Result<File, ReadError> {
    if project_dir.as_os_str().as_bytes().len() > PROJECT_PATH_BYTES {
        return Err(ReadError::Unavailable);
    }
    let mut parts = project_dir.components();
    if parts.next() != Some(Component::RootDir) || parts.as_path().as_os_str().is_empty() {
        return Err(ReadError::Unavailable);
    }
    let mut directory = File::open("/").map_err(|_| ReadError::Unavailable)?;
    for part in parts {
        let Component::Normal(name) = part else {
            return Err(ReadError::Unavailable);
        };
        directory = open_component(&directory, name, libc::O_DIRECTORY)?;
    }
    let uid = effective_uid();
    let dir = directory.metadata().map_err(|_| ReadError::Unavailable)?;
    if dir.uid() != uid {
        return Err(ReadError::Unavailable);
    }

    Ok(directory)
}

pub(crate) fn open_owned_file(directory: &File, name: &std::ffi::OsStr) -> Result<File, ReadError> {
    let file = open_component(directory, name, 0)?;
    let meta = file.metadata().map_err(|_| ReadError::Unavailable)?;
    if !meta.is_file() || meta.uid() != effective_uid() || meta.nlink() == 0 {
        return Err(ReadError::Unavailable);
    }
    Ok(file)
}
