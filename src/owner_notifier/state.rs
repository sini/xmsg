use serde::de::DeserializeOwned;
use serde::Serialize;
use std::ffi::CStr;
use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;

const STATE: &CStr = c"state.json";
const STAGED: &CStr = c"state.new";
const MAX_STATE_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug)]
pub(super) struct StateFile {
    dir: File,
    _lock: File,
    io_lock: Mutex<()>,
}

impl StateFile {
    pub(super) fn open(path: &Path) -> io::Result<Self> {
        if !path.is_absolute() || path.components().any(|part| part == Component::ParentDir) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let path: PathBuf = path.components().collect();
        let open = || {
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&path)
        };
        let dir = match open() {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                match DirBuilder::new().mode(0o700).create(&path) {
                    Ok(()) => {
                        File::open(path.parent().ok_or(io::ErrorKind::InvalidInput)?)?.sync_all()?
                    }
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(error) => return Err(error),
                }
                open()?
            }
            result => result?,
        };
        let metadata = dir.metadata()?;
        if metadata.uid() != uid() || metadata.mode() & 0o7777 != 0o700 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let lock = open_child(&dir, c"notifier.lock", libc::O_RDWR | libc::O_CREAT)?;
        check_private_file(&lock)?;
        // SAFETY: the descriptor remains open until this StateFile is dropped.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            dir,
            _lock: lock,
            io_lock: Mutex::new(()),
        })
    }

    pub(super) fn load<T: DeserializeOwned + Default>(&self) -> io::Result<T> {
        let _guard = self.io_lock.lock().map_err(|_| io::ErrorKind::Other)?;
        let Some(file) = self.state()? else {
            return Ok(T::default());
        };
        let mut data = Vec::new();
        file.take(MAX_STATE_BYTES + 1).read_to_end(&mut data)?;
        if data.len() as u64 > MAX_STATE_BYTES {
            return Err(io::ErrorKind::InvalidData.into());
        }
        serde_json::from_slice(&data).map_err(|_| io::ErrorKind::InvalidData.into())
    }

    pub(super) fn save<T: Serialize>(&self, state: &T) -> io::Result<()> {
        let _guard = self.io_lock.lock().map_err(|_| io::ErrorKind::Other)?;
        self.state()?;
        self.clear_staged()?;
        let result = self.write_staged(state);
        if result.is_err() {
            let _ = self.clear_staged();
        }
        result
    }

    fn state(&self) -> io::Result<Option<File>> {
        match open_child(&self.dir, STATE, libc::O_RDONLY) {
            Ok(file) => {
                check_private_file(&file)?;
                Ok(Some(file))
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn clear_staged(&self) -> io::Result<()> {
        // SAFETY: the directory descriptor and the constant C filename are valid.
        if unsafe { libc::unlinkat(self.dir.as_raw_fd(), STAGED.as_ptr(), 0) } == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::NotFound {
            Ok(())
        } else {
            Err(error)
        }
    }

    fn write_staged<T: Serialize>(&self, state: &T) -> io::Result<()> {
        let mut file = open_child(
            &self.dir,
            STAGED,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
        )?;
        check_private_file(&file)?;
        serde_json::to_writer(
            BoundedWrite {
                file: &mut file,
                remaining: MAX_STATE_BYTES as usize,
            },
            state,
        )
        .map_err(|error| {
            let kind = error.io_error_kind().unwrap_or(io::ErrorKind::InvalidData);
            io::Error::from(kind)
        })?;
        file.sync_all()?;
        let dir = self.dir.as_raw_fd();
        // SAFETY: both names are NUL-terminated constants and dir is an open descriptor.
        if unsafe { libc::renameat(dir, STAGED.as_ptr(), dir, STATE.as_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        self.dir.sync_all()
    }
}

fn open_child(directory: &File, name: &CStr, flags: libc::c_int) -> io::Result<File> {
    // SAFETY: directory and name remain live during openat; mode is passed for O_CREAT.
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK,
            0o600 as libc::c_uint,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openat returned a new descriptor whose ownership transfers here.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn check_private_file(file: &File) -> io::Result<()> {
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != uid()
        || metadata.mode() & 0o7777 != 0o600
        || metadata.nlink() != 1
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

fn uid() -> u32 {
    // SAFETY: geteuid has no arguments or preconditions.
    unsafe { libc::geteuid() }
}

struct BoundedWrite<'a> {
    file: &'a mut File,
    remaining: usize,
}

impl Write for BoundedWrite<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.remaining {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        let written = self.file.write(bytes)?;
        self.remaining -= written;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[test]
    fn state_survives_reopen_and_refuses_a_second_writer() {
        let tmp = tempfile::tempdir().unwrap();
        let directory = tmp.path().join("owner");
        let file = StateFile::open(&directory).unwrap();
        assert_eq!(file.load::<String>().unwrap(), "");
        file.save(&"retained summary").unwrap();
        assert_eq!(
            StateFile::open(&directory).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        // A concurrently forked test can retain this open file description until exec.
        let mut inherited = Some(file._lock.try_clone().unwrap());
        drop(file);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let file = loop {
            match StateFile::open(&directory) {
                Ok(file) => break file,
                Err(error)
                    if error.kind() == io::ErrorKind::WouldBlock
                        && std::time::Instant::now() < deadline =>
                {
                    drop(inherited.take());
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(error) => panic!("could not reopen notifier state: {error}"),
            }
        };
        assert_eq!(file.load::<String>().unwrap(), "retained summary");
        for name in ["state.json", "notifier.lock"] {
            let metadata = fs::metadata(directory.join(name)).unwrap();
            assert_eq!(metadata.mode() & 0o7777, 0o600);
        }
        assert_eq!(fs::metadata(directory).unwrap().mode() & 0o7777, 0o700);
    }

    #[test]
    fn unsafe_paths_and_permissions_are_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let directory = tmp.path().join("owner");
        let state = StateFile::open(&directory).unwrap();
        let link = tmp.path().join("symlink");
        symlink(&directory, &link).unwrap();
        assert!(StateFile::open(&link).is_err());

        let outside = tmp.path().join("outside");
        fs::write(&outside, b"untouched").unwrap();
        symlink(&outside, directory.join("state.json")).unwrap();
        assert!(state.load::<String>().is_err());
        assert!(state.save(&"forbidden").is_err());
        assert_eq!(fs::read(&outside).unwrap(), b"untouched");

        drop(state);
        fs::set_permissions(
            directory.join("notifier.lock"),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        assert_eq!(
            StateFile::open(&directory).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            StateFile::open(&directory).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn oversize_save_preserves_the_previous_state() {
        let tmp = tempfile::tempdir().unwrap();
        let directory = tmp.path().join("owner");
        let state = StateFile::open(&directory).unwrap();
        state.save(&"old state").unwrap();
        assert_eq!(
            state
                .save(&"x".repeat(MAX_STATE_BYTES as usize))
                .unwrap_err()
                .kind(),
            io::ErrorKind::FileTooLarge
        );
        assert_eq!(state.load::<String>().unwrap(), "old state");
        assert!(!directory.join("state.new").exists());

        OpenOptions::new()
            .write(true)
            .open(directory.join("state.json"))
            .unwrap()
            .set_len(MAX_STATE_BYTES + 1)
            .unwrap();
        assert_eq!(
            state.load::<String>().unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}
