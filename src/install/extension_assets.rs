use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use super::{transaction, Error};

pub(super) fn payload(executable: &Path, relative: &Path, uid: u32) -> Result<Vec<u8>, Error> {
    if !matches!(
        relative.to_str(),
        Some("pi/index.ts" | "opencode/xmsg.ts" | "hermes/__init__.py" | "hermes/plugin.yaml")
    ) {
        return Err(Error::Unsupported);
    }
    let bin = executable.parent().ok_or(Error::Unsupported)?;
    if !bin.ends_with("bin") {
        return Err(Error::Unsupported);
    }
    let prefix = bin.parent().ok_or(Error::Unsupported)?;
    let file = prefix.join("share/xmsg/extensions").join(relative);
    if transaction::canonical(&file)? != file {
        return Err(Error::Unsafe);
    }
    let mut directory = file.parent().ok_or(Error::Unsafe)?;
    loop {
        let metadata = fs::symlink_metadata(directory).map_err(|_| Error::Unsupported)?;
        if !metadata.is_dir()
            || !(metadata.uid() == uid || metadata.uid() == 0)
            || metadata.mode() & 0o022 != 0
        {
            return Err(Error::Unsafe);
        }
        if directory == prefix {
            break;
        }
        directory = directory.parent().ok_or(Error::Unsafe)?;
    }
    let metadata = fs::symlink_metadata(&file).map_err(|_| Error::Unsupported)?;
    if !metadata.is_file()
        || metadata.nlink() != 1
        || !(metadata.uid() == uid || metadata.uid() == 0)
    {
        return Err(Error::Unsafe);
    }
    transaction::read(&file, metadata.uid())?
        .filter(|snapshot| !snapshot.bytes.is_empty())
        .map(|snapshot| snapshot.bytes)
        .ok_or(Error::Unsupported)
}
