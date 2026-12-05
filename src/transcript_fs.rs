use std::ffi::CString;
use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path};

use crate::transcript::ReadError;

pub(crate) const PROJECT_PATH_BYTES: usize = 4096;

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
    let uid = unsafe { libc::geteuid() };
    let dir = directory.metadata().map_err(|_| ReadError::Unavailable)?;
    if dir.uid() != uid {
        return Err(ReadError::Unavailable);
    }

    Ok(directory)
}

pub(crate) fn open_owned_file(directory: &File, name: &std::ffi::OsStr) -> Result<File, ReadError> {
    let file = open_component(directory, name, 0)?;
    let meta = file.metadata().map_err(|_| ReadError::Unavailable)?;
    if !meta.is_file() || meta.uid() != unsafe { libc::geteuid() } || meta.nlink() == 0 {
        return Err(ReadError::Unavailable);
    }
    Ok(file)
}
