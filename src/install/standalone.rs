use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
        },
    },
    path::{Component, Path, PathBuf},
};

use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};

use super::{
    hash,
    transaction::{self, Fingerprint, Snapshot},
    Action, Error, Operation,
};

const COORDINATOR: &str = ".local/state/xmsg/standalone-coordinator";
const OWNER: &str = "ownership.json";
const INTENT: &str = "intent.json";
const LIMIT: usize = 1024 * 1024;

pub(super) type Render = Box<dyn Fn(Option<&[u8]>) -> Result<Vec<u8>, Error>>;

pub(super) struct Target {
    pub(super) path: PathBuf,
    pub(super) render: Render,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BeforeImage {
    file: String,
    hash: String,
    mode: u32,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DirProof {
    path: PathBuf,
    dev: u64,
    ino: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Ownership {
    version: u32,
    generation: String,
    paths: Vec<PathBuf>,
    original: Vec<Option<BeforeImage>>,
    installed: Vec<Fingerprint>,
    dirs: Vec<DirProof>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Image {
    hash: String,
    mode: u32,
    dev: u64,
    ino: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Publish {
    Same,
    Remove,
    Prepare(BeforeImage),
    Replace(Image),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    before: Option<Fingerprint>,
    publish: Publish,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    version: u32,
    transaction: String,
    action: Action,
    paths: Vec<PathBuf>,
    prior_owner: Option<String>,
    original: Vec<Option<BeforeImage>>,
    entries: Vec<Entry>,
    dirs: Vec<DirProof>,
}

struct Plan {
    owner: Option<Ownership>,
    prior_owner: Option<String>,
    before: Vec<Option<Snapshot>>,
    desired: Vec<Option<(Vec<u8>, u32)>>,
    operations: Vec<Operation>,
}

fn cstring(part: &std::ffi::OsStr) -> Result<std::ffi::CString, Error> {
    std::ffi::CString::new(part.as_bytes()).map_err(|_| Error::Unsafe)
}

fn name(path: &Path) -> Result<std::ffi::CString, Error> {
    cstring(path.file_name().ok_or(Error::Unsafe)?)
}

fn metadata(file: &File) -> Result<fs::Metadata, Error> {
    file.metadata().map_err(|_| Error::Io)
}

fn open_dir(
    home: &Path,
    path: &Path,
    uid: u32,
    mut created: Option<&mut Vec<DirProof>>,
) -> Result<Option<File>, Error> {
    if !path.starts_with(home) || !home.is_absolute() {
        return Err(Error::Unsafe);
    }
    let mut current = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open("/")
        .map_err(|_| Error::Io)?;
    let mut walked = PathBuf::from("/");
    for component in path.components() {
        let Component::Normal(part) = component else {
            if component == Component::RootDir {
                continue;
            }
            return Err(Error::Unsafe);
        };
        walked.push(part);
        let part = cstring(part)?;
        let open = || unsafe {
            libc::openat(
                current.as_raw_fd(),
                part.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        let mut fd = open();
        let mut made = false;
        if fd < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::NotFound {
            if created.is_none() || !walked.starts_with(home) || walked == home {
                return Ok(None);
            }
            if unsafe { libc::mkdirat(current.as_raw_fd(), part.as_ptr(), 0o700) } != 0 {
                return Err(Error::Drift);
            }
            made = true;
            fd = open();
        }
        if fd < 0 {
            return Err(Error::Unsafe);
        }
        let next = unsafe { File::from_raw_fd(fd) };
        let meta = metadata(&next)?;
        if walked.starts_with(home) && (meta.uid() != uid || meta.mode() & 0o022 != 0) {
            return Err(Error::Unsafe);
        }
        if made {
            next.set_permissions(fs::Permissions::from_mode(0o700))
                .map_err(|_| Error::Io)?;
            current.sync_all().map_err(|_| Error::Io)?;
            created.as_deref_mut().unwrap().push(DirProof {
                path: walked.clone(),
                dev: meta.dev(),
                ino: meta.ino(),
            });
        }
        current = next;
    }
    Ok(Some(current))
}

fn private_dir(home: &Path, path: &Path, uid: u32, create: bool) -> Result<Option<File>, Error> {
    let mut ignored = Vec::new();
    let dir = open_dir(home, path, uid, create.then_some(&mut ignored))?;
    if let Some(dir) = &dir {
        if metadata(dir)?.mode() & 0o7777 != 0o700 {
            return Err(Error::Unsafe);
        }
    }
    Ok(dir)
}

fn lock(home: &Path, coordinator: &Path, uid: u32) -> Result<transaction::Lock, Error> {
    let dir = private_dir(home, coordinator, uid, true)?.ok_or(Error::Unsafe)?;
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            c"adapter.lock".as_ptr(),
            libc::O_RDWR | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        return Err(Error::Unsafe);
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let meta = metadata(&file)?;
    if !meta.is_file() || meta.mode() & 0o777 != 0o600 || meta.uid() != uid || meta.nlink() != 1 {
        return Err(Error::Unsafe);
    }
    transaction::Lock::acquire(file)
}

fn checked_target(path: &Path, uid: u32) -> Result<Option<fs::Metadata>, Error> {
    match fs::symlink_metadata(path) {
        Ok(meta)
            if meta.is_file()
                && meta.uid() == uid
                && meta.mode() & 0o7022 == 0
                && meta.nlink() == 1 =>
        {
            Ok(Some(meta))
        }
        Ok(_) => Err(Error::Unsafe),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(Error::Unsafe),
    }
}

fn snapshot(home: &Path, path: &Path, uid: u32) -> Result<Option<Snapshot>, Error> {
    if open_dir(home, path.parent().ok_or(Error::Unsafe)?, uid, None)?.is_none() {
        return Ok(None);
    }
    let before = checked_target(path, uid)?;
    let value = transaction::read(path, uid)?;
    let after = checked_target(path, uid)?;
    let stable = match (before, after) {
        (None, None) => value.is_none(),
        (Some(a), Some(b)) => {
            value.is_some()
                && (
                    a.dev(),
                    a.ino(),
                    a.mode(),
                    a.len(),
                    a.mtime(),
                    a.mtime_nsec(),
                    a.ctime(),
                    a.ctime_nsec(),
                ) == (
                    b.dev(),
                    b.ino(),
                    b.mode(),
                    b.len(),
                    b.mtime(),
                    b.mtime_nsec(),
                    b.ctime(),
                    b.ctime_nsec(),
                )
        }
        _ => false,
    };
    if !stable {
        return Err(Error::Drift);
    }
    Ok(value)
}

fn write_new(dir: &File, path: &Path, bytes: &[u8], mode: u32, uid: u32) -> Result<Image, Error> {
    if bytes.len() > LIMIT {
        return Err(Error::Unsafe);
    }
    let entry = name(path)?;
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            entry.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        return Err(Error::Drift);
    }
    let mut file = unsafe { File::from_raw_fd(fd) };
    let meta = metadata(&file)?;
    if !meta.is_file() || meta.uid() != uid || meta.nlink() != 1 {
        return Err(Error::Unsafe);
    }
    file.write_all(bytes).map_err(|_| Error::Io)?;
    file.set_permissions(fs::Permissions::from_mode(mode))
        .map_err(|_| Error::Io)?;
    file.sync_all().map_err(|_| Error::Io)?;
    dir.sync_all().map_err(|_| Error::Io)?;
    Ok(Image {
        hash: hash(bytes),
        mode,
        dev: meta.dev(),
        ino: meta.ino(),
    })
}

fn rename(dir: &File, from: &Path, to: &Path) -> Result<(), Error> {
    let from = name(from)?;
    let to = name(to)?;
    if unsafe { libc::renameat(dir.as_raw_fd(), from.as_ptr(), dir.as_raw_fd(), to.as_ptr()) } != 0
    {
        return Err(Error::Io);
    }
    dir.sync_all().map_err(|_| Error::Io)
}

fn remove(dir: &File, path: &Path) -> Result<(), Error> {
    let entry = name(path)?;
    if unsafe { libc::unlinkat(dir.as_raw_fd(), entry.as_ptr(), 0) } != 0 {
        return Err(Error::Drift);
    }
    dir.sync_all().map_err(|_| Error::Io)
}

fn atomic_metadata<T: Serialize>(
    dir: &File,
    directory: &Path,
    filename: &str,
    value: &T,
    uid: u32,
) -> Result<(), Error> {
    let tmp = directory.join(format!(".metadata-{}.tmp", ulid::Ulid::new()));
    let serialized = serde_json::to_vec(value).map_err(|_| Error::Io)?;
    write_new(dir, &tmp, &serialized, 0o600, uid)?;
    rename(dir, &tmp, &directory.join(filename))
}

fn load<T: DeserializeOwned>(
    home: &Path,
    directory: &Path,
    filename: &str,
    uid: u32,
) -> Result<Option<(T, String)>, Error> {
    if private_dir(home, directory, uid, false)?.is_none() {
        return Ok(None);
    }
    let Some(content) = snapshot(home, &directory.join(filename), uid)? else {
        return Ok(None);
    };
    if content.mode() != 0o600 {
        return Err(Error::Unsafe);
    }
    Ok(Some((
        serde_json::from_slice(&content.bytes).map_err(|_| Error::Recovery)?,
        hash(&content.bytes),
    )))
}

fn source(
    home: &Path,
    area: &Path,
    original: &BeforeImage,
    uid: u32,
) -> Result<(Vec<u8>, u32), Error> {
    load_blob(home, area, original, "original-", uid)
}

fn load_blob(
    home: &Path,
    area: &Path,
    original: &BeforeImage,
    prefix: &str,
    uid: u32,
) -> Result<(Vec<u8>, u32), Error> {
    let file = Path::new(&original.file);
    if !original.file.starts_with(prefix)
        || !original
            .file
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        || file.components().count() != 1
    {
        return Err(Error::Recovery);
    }
    if original.mode > 0o777 || original.mode & 0o022 != 0 {
        return Err(Error::Recovery);
    }
    let content = snapshot(home, &area.join(file), uid)?.ok_or(Error::Recovery)?;
    if content.mode() != 0o600 || hash(&content.bytes) != original.hash {
        return Err(Error::Recovery);
    }
    Ok((content.bytes, original.mode))
}

fn paths_valid(home: &Path, paths: &[PathBuf], uid: u32) -> Result<(), Error> {
    if paths.is_empty() {
        return Err(Error::Arguments);
    }
    let claims = [
        ".claude.json",
        ".claude/settings.json",
        ".claude/skills/xmsg/SKILL.md",
    ];
    for (index, path) in paths.iter().enumerate() {
        if path == home
            || !path.starts_with(home)
            || path.starts_with(home.join(COORDINATOR))
            || path.starts_with(home.join(".local/state/xmsg/claude-coordinator"))
            || path.to_str().is_none()
            || transaction::canonical(path)? != *path
        {
            return Err(Error::Unsafe);
        }
        if claims.iter().any(|target| home.join(target) == *path)
            || paths[..index]
                .iter()
                .any(|other| other.starts_with(path) || path.starts_with(other))
        {
            return Err(Error::Conflict);
        }
        open_dir(home, path.parent().ok_or(Error::Unsafe)?, uid, None)?;
    }
    Ok(())
}

fn prevent_overlap(
    home: &Path,
    sets: &Path,
    area: &Path,
    paths: &[PathBuf],
    uid: u32,
) -> Result<(), Error> {
    if private_dir(home, sets, uid, false)?.is_none() {
        return Ok(());
    }
    for entry in fs::read_dir(sets).map_err(|_| Error::Io)? {
        let path = entry.map_err(|_| Error::Io)?.path();
        if path == area {
            continue;
        }
        let owner = load::<Ownership>(home, &path, OWNER, uid)?.map(|(record, _)| record.paths);
        let intent = load::<Intent>(home, &path, INTENT, uid)?.map(|(record, _)| record.paths);
        for other in owner.into_iter().chain(intent).flatten() {
            if paths
                .iter()
                .any(|target| target.starts_with(&other) || other.starts_with(target))
            {
                return Err(Error::Conflict);
            }
        }
    }
    Ok(())
}

fn fingerprints(values: &[Option<Snapshot>]) -> Vec<Option<Fingerprint>> {
    values
        .iter()
        .map(|value| value.as_ref().map(|value| value.fingerprint.clone()))
        .collect()
}

fn create_plan(
    home: &Path,
    area: &Path,
    uid: u32,
    paths: &[PathBuf],
    targets: &[Target],
    action: Action,
) -> Result<Plan, Error> {
    let (owner, prior_owner) = match load::<Ownership>(home, area, OWNER, uid)? {
        Some((owner, digest)) => (Some(owner), Some(digest)),
        None => (None, None),
    };
    let before = paths
        .iter()
        .map(|path| snapshot(home, path, uid))
        .collect::<Result<Vec<_>, _>>()?;
    if let Some(owner) = &owner {
        if owner.version != 1 || owner.paths != paths || owner.original.len() != paths.len() {
            return Err(Error::Recovery);
        }
        if fingerprints(&before)
            != owner
                .installed
                .iter()
                .cloned()
                .map(Some)
                .collect::<Vec<_>>()
        {
            return Err(Error::Drift);
        }
    }

    let mut operations = Vec::new();
    let mut desired = Vec::new();
    for (index, (current, target)) in before.iter().zip(targets).enumerate() {
        let original = match &owner {
            Some(owner) => owner.original[index]
                .as_ref()
                .map(|image| source(home, area, image, uid))
                .transpose()?,
            None => current
                .as_ref()
                .map(|before| (before.bytes.clone(), before.mode())),
        };
        let next = match action {
            Action::Install => Some((
                (target.render)(original.as_ref().map(|(bytes, _)| bytes.as_slice()))?,
                original.as_ref().map_or(0o600, |(_, mode)| *mode),
            )),
            Action::Uninstall if owner.is_some() => original,
            Action::Uninstall => current
                .as_ref()
                .map(|before| (before.bytes.clone(), before.mode())),
        };
        if next.as_ref().is_some_and(|(bytes, _)| bytes.len() > LIMIT) {
            return Err(Error::Unsafe);
        }
        let operation = match (current, &next) {
            (None, None) => Operation::Reuse,
            (None, Some(_)) => Operation::Add,
            (Some(_), None) => Operation::Remove,
            (Some(old), Some((bytes, mode))) if old.bytes == *bytes && old.mode() == *mode => {
                Operation::Reuse
            }
            (Some(_), Some(_)) => Operation::Replace,
        };
        operations.push(operation);
        desired.push(next);
    }
    Ok(Plan {
        owner,
        prior_owner,
        before,
        desired,
        operations,
    })
}

fn stage(path: &Path, transaction: &str, index: usize) -> PathBuf {
    path.with_file_name(format!(".xmsg-install-{transaction}-{index}.tmp"))
}

fn image_matches(
    home: &Path,
    path: &Path,
    value: Option<&Snapshot>,
    image: &Image,
    uid: u32,
) -> Result<bool, Error> {
    if open_dir(home, path.parent().ok_or(Error::Unsafe)?, uid, None)?.is_none() {
        return Ok(false);
    }
    let Some(meta) = checked_target(path, uid)? else {
        return Ok(false);
    };
    Ok(value.is_some_and(|value| {
        hash(&value.bytes) == image.hash
            && value.mode() == image.mode
            && meta.dev() == image.dev
            && meta.ino() == image.ino
    }))
}

fn before_matches(value: Option<&Snapshot>, expected: &Option<Fingerprint>) -> bool {
    value.map(|value| &value.fingerprint) == expected.as_ref()
}

fn cleanup_dirs(home: &Path, dirs: &[DirProof], uid: u32) -> Result<(), Error> {
    let mut sorted = dirs.iter().collect::<Vec<_>>();
    sorted.sort_by_key(|dir| std::cmp::Reverse(dir.path.components().count()));
    for proof in sorted {
        if proof.path == home || !proof.path.starts_with(home) {
            return Err(Error::Recovery);
        }
        let Some(dir) = open_dir(home, &proof.path, uid, None)? else {
            continue;
        };
        let meta = metadata(&dir)?;
        if meta.dev() != proof.dev || meta.ino() != proof.ino {
            continue;
        }
        let Some(parent) = open_dir(home, proof.path.parent().ok_or(Error::Unsafe)?, uid, None)?
        else {
            continue;
        };
        let entry = name(&proof.path)?;
        if unsafe { libc::unlinkat(parent.as_raw_fd(), entry.as_ptr(), libc::AT_REMOVEDIR) } == 0 {
            parent.sync_all().map_err(|_| Error::Io)?;
        } else {
            let error = std::io::Error::last_os_error();
            if !matches!(
                error.raw_os_error(),
                Some(libc::ENOTEMPTY | libc::EEXIST | libc::ENOENT)
            ) {
                return Err(Error::Io);
            }
        }
    }
    Ok(())
}

fn prepare_stages(
    home: &Path,
    area: &Path,
    area_dir: &File,
    paths: &[PathBuf],
    intent: &mut Intent,
    uid: u32,
) -> Result<(), Error> {
    for (path, entry) in paths.iter().zip(&intent.entries) {
        let current = snapshot(home, path, uid)?;
        if !before_matches(current.as_ref(), &entry.before) {
            return Err(Error::Drift);
        }
    }
    for (index, (path, entry)) in paths.iter().zip(&mut intent.entries).enumerate() {
        let Publish::Prepare(blob) = &entry.publish else {
            continue;
        };
        if blob.file != format!("desired-{}-{index}", intent.transaction) {
            return Err(Error::Recovery);
        }
        let (bytes, mode) = load_blob(home, area, blob, "desired-", uid)?;
        let parent = open_dir(
            home,
            path.parent().ok_or(Error::Unsafe)?,
            uid,
            Some(&mut intent.dirs),
        )?
        .ok_or(Error::Unsafe)?;
        let staged = stage(path, &intent.transaction, index);
        let image = match snapshot(home, &staged, uid)? {
            None => write_new(&parent, &staged, &bytes, mode, uid)?,
            Some(snapshot) if hash(&snapshot.bytes) == blob.hash && snapshot.mode() == mode => {
                let meta = checked_target(&staged, uid)?.ok_or(Error::Recovery)?;
                Image {
                    hash: blob.hash.clone(),
                    mode,
                    dev: meta.dev(),
                    ino: meta.ino(),
                }
            }
            Some(_) => return Err(Error::Recovery),
        };
        entry.publish = Publish::Replace(image);
    }
    atomic_metadata(area_dir, area, INTENT, intent, uid)
}

fn finish(
    home: &Path,
    area: &Path,
    uid: u32,
    paths: &[PathBuf],
    mut intent: Intent,
) -> Result<(), Error> {
    if intent.version != 1
        || intent.paths != paths
        || intent.entries.len() != paths.len()
        || intent.original.len() != paths.len()
        || ulid::Ulid::from_string(&intent.transaction).is_err()
        || intent.dirs.iter().any(|proof| {
            proof.path == home
                || !proof.path.starts_with(home)
                || !paths
                    .iter()
                    .any(|path| path != &proof.path && path.starts_with(&proof.path))
        })
    {
        return Err(Error::Recovery);
    }
    let area_dir = private_dir(home, area, uid, false)?.ok_or(Error::Recovery)?;
    let owner = load::<Ownership>(home, area, OWNER, uid)?;
    let still_prior = owner.as_ref().map(|(_, digest)| digest) == intent.prior_owner.as_ref();
    let committed = match (&owner, intent.action) {
        (Some((owner, _)), Action::Install) => owner.generation == intent.transaction,
        (None, Action::Uninstall) => true,
        _ => false,
    };
    if !still_prior && !committed {
        return Err(Error::Drift);
    }
    for image in intent.original.iter().flatten() {
        source(home, area, image, uid)?;
    }
    if intent
        .entries
        .iter()
        .any(|entry| matches!(entry.publish, Publish::Prepare(_)))
    {
        if !still_prior || committed {
            return Err(Error::Recovery);
        }
        prepare_stages(home, area, &area_dir, paths, &mut intent, uid)?;
    }
    let mut pending = Vec::new();
    for (index, (path, entry)) in paths.iter().zip(&intent.entries).enumerate() {
        let current = snapshot(home, path, uid)?;
        let was_before = before_matches(current.as_ref(), &entry.before);
        match &entry.publish {
            Publish::Same if was_before => {}
            Publish::Remove if current.is_none() => {}
            Publish::Replace(image) if image_matches(home, path, current.as_ref(), image, uid)? => {
            }
            Publish::Remove if was_before && still_prior => pending.push(index),
            Publish::Replace(image) if was_before && still_prior => {
                let staged = stage(path, &intent.transaction, index);
                let saved = snapshot(home, &staged, uid)?;
                if !image_matches(home, &staged, saved.as_ref(), image, uid)? {
                    return Err(Error::Recovery);
                }
                pending.push(index);
            }
            _ => return Err(Error::Drift),
        }
    }
    for index in pending {
        let path = &paths[index];
        let entry = &intent.entries[index];
        let parent =
            open_dir(home, path.parent().ok_or(Error::Unsafe)?, uid, None)?.ok_or(Error::Drift)?;
        let current = snapshot(home, path, uid)?;
        if !before_matches(current.as_ref(), &entry.before) {
            return Err(Error::Drift);
        }
        match &entry.publish {
            Publish::Replace(image) => {
                let staged = stage(path, &intent.transaction, index);
                let saved = snapshot(home, &staged, uid)?;
                if !image_matches(home, &staged, saved.as_ref(), image, uid)? {
                    return Err(Error::Recovery);
                }
                rename(&parent, &staged, path)?;
            }
            Publish::Remove => remove(&parent, path)?,
            Publish::Same | Publish::Prepare(_) => return Err(Error::Recovery),
        }
        #[cfg(test)]
        interrupt_for_test("after-replacement");
    }

    let mut installed = Vec::new();
    for (path, entry) in paths.iter().zip(&intent.entries) {
        let current = snapshot(home, path, uid)?;
        let matches = match &entry.publish {
            Publish::Same => before_matches(current.as_ref(), &entry.before),
            Publish::Prepare(_) => return Err(Error::Recovery),
            Publish::Remove => current.is_none(),
            Publish::Replace(image) => image_matches(home, path, current.as_ref(), image, uid)?,
        };
        if !matches {
            return Err(Error::Drift);
        }
        if let Some(current) = current {
            installed.push(current.fingerprint);
        }
    }
    if intent.action == Action::Uninstall {
        cleanup_dirs(home, &intent.dirs, uid)?;
    }
    if !committed {
        match intent.action {
            Action::Install => {
                if installed.len() != paths.len() {
                    return Err(Error::Recovery);
                }
                let record = Ownership {
                    version: 1,
                    generation: intent.transaction.clone(),
                    paths: paths.to_vec(),
                    original: intent.original,
                    installed,
                    dirs: intent.dirs,
                };
                atomic_metadata(&area_dir, area, OWNER, &record, uid)?;
            }
            Action::Uninstall => remove(&area_dir, &area.join(OWNER))?,
        }
    }
    for (index, entry) in intent.entries.iter().enumerate() {
        if matches!(entry.publish, Publish::Replace(_)) {
            let blob = area.join(format!("desired-{}-{index}", intent.transaction));
            if let Some(content) = snapshot(home, &blob, uid)? {
                if content.mode() != 0o600 {
                    return Err(Error::Recovery);
                }
                remove(&area_dir, &blob)?;
            }
        }
    }
    remove(&area_dir, &area.join(INTENT))
}

fn begin(
    home: &Path,
    area: &Path,
    uid: u32,
    paths: &[PathBuf],
    action: Action,
    plan: Plan,
) -> Result<(), Error> {
    let area_dir = private_dir(home, area, uid, true)?.ok_or(Error::Unsafe)?;
    let transaction = ulid::Ulid::new().to_string();
    let (original, dirs) = match plan.owner {
        Some(owner) => (owner.original, owner.dirs),
        None => {
            let mut original = Vec::new();
            for (index, before) in plan.before.iter().enumerate() {
                let saved = before
                    .as_ref()
                    .map(|before| {
                        let file = format!("original-{transaction}-{index}");
                        write_new(&area_dir, &area.join(&file), &before.bytes, 0o600, uid)?;
                        Ok(BeforeImage {
                            file,
                            hash: hash(&before.bytes),
                            mode: before.mode(),
                        })
                    })
                    .transpose()?;
                original.push(saved);
            }
            (original, Vec::new())
        }
    };
    let mut entries = Vec::new();
    for (index, operation) in plan.operations.into_iter().enumerate() {
        let publish = match operation {
            Operation::Reuse => Publish::Same,
            Operation::Remove => Publish::Remove,
            Operation::Add | Operation::Replace => {
                let (bytes, mode) = plan.desired[index].as_ref().ok_or(Error::Recovery)?;
                let file = format!("desired-{transaction}-{index}");
                write_new(&area_dir, &area.join(&file), bytes, 0o600, uid)?;
                Publish::Prepare(BeforeImage {
                    file,
                    hash: hash(bytes),
                    mode: *mode,
                })
            }
            _ => unreachable!("standalone installer only plans file changes"),
        };
        entries.push(Entry {
            before: plan.before[index]
                .as_ref()
                .map(|value| value.fingerprint.clone()),
            publish,
        });
    }
    let intent = Intent {
        version: 1,
        transaction,
        action,
        paths: paths.to_vec(),
        prior_owner: plan.prior_owner,
        original,
        entries,
        dirs,
    };
    #[cfg(test)]
    interrupt_for_test("before-intent");
    atomic_metadata(&area_dir, area, INTENT, &intent, uid)?;
    #[cfg(test)]
    interrupt_for_test("after-intent");
    finish(home, area, uid, paths, intent)
}

fn set_area(home: &Path, adapter: &str, paths: &[PathBuf]) -> Result<PathBuf, Error> {
    let key = hash(&serde_json::to_vec(paths).map_err(|_| Error::Unsafe)?);
    Ok(home
        .join(COORDINATOR)
        .join("sets")
        .join(format!("{adapter}-{key}")))
}

pub(super) fn owns_hermes_targets(
    home: &Path,
    uid: u32,
    targets: &[Target],
) -> Result<bool, Error> {
    let home = transaction::canonical(home)?;
    let mut paths = targets
        .iter()
        .map(|target| target.path.clone())
        .collect::<Vec<_>>();
    paths.sort();
    let area = set_area(&home, "hermes", &paths)?;
    let owner = load::<Ownership>(&home, &area, OWNER, uid)?;
    let intent = load::<Intent>(&home, &area, INTENT, uid)?;
    if owner
        .as_ref()
        .is_some_and(|(record, _)| record.version != 1 || record.paths != paths)
        || intent
            .as_ref()
            .is_some_and(|(record, _)| record.version != 1 || record.paths != paths)
    {
        return Err(Error::Recovery);
    }
    Ok(owner.is_some() || intent.is_some())
}

pub(super) fn run(
    adapter: &str,
    home: &Path,
    uid: u32,
    mut targets: Vec<Target>,
    action: Action,
    apply: bool,
) -> Result<Value, Error> {
    if !matches!(adapter, "codex" | "agy" | "pi" | "opencode" | "hermes") {
        return Err(Error::Arguments);
    }
    let home = transaction::canonical(home)?;
    if open_dir(&home, &home, uid, None)?.is_none() {
        return Err(Error::Unsafe);
    }
    targets.sort_by(|a, b| a.path.cmp(&b.path));
    let paths = targets
        .iter()
        .map(|target| target.path.clone())
        .collect::<Vec<_>>();
    paths_valid(&home, &paths, uid)?;
    let coordinator = home.join(COORDINATOR);
    private_dir(&home, &coordinator, uid, false)?;
    let sets = coordinator.join("sets");
    let area = set_area(&home, adapter, &paths)?;
    prevent_overlap(&home, &sets, &area, &paths, uid)?;
    let pending = load::<Intent>(&home, &area, INTENT, uid)?.is_some();
    let report = |status, operations: &[Operation]| {
        let changes = paths
            .iter()
            .zip(operations)
            .map(|(path, operation)| json!({"path":path,"operation":operation}))
            .collect::<Vec<_>>();
        json!({"action":action,"status":status,"changes":changes})
    };

    if pending && !apply {
        return Ok(report("recovery_pending", &[]));
    }
    let preflight = if pending {
        None
    } else {
        let plan = create_plan(&home, &area, uid, &paths, &targets, action)?;
        if plan
            .operations
            .iter()
            .all(|operation| *operation == Operation::Reuse)
        {
            return Ok(report("no_op", &plan.operations));
        }
        if !apply {
            return Ok(report("preview", &plan.operations));
        }
        Some(plan)
    };
    let _lock = lock(&home, &coordinator, uid)?;
    paths_valid(&home, &paths, uid)?;
    prevent_overlap(&home, &sets, &area, &paths, uid)?;
    if let Some((pending, _)) = load::<Intent>(&home, &area, INTENT, uid)? {
        finish(&home, &area, uid, &paths, pending)?;
    }
    let plan = create_plan(&home, &area, uid, &paths, &targets, action)?;
    if preflight.as_ref().is_some_and(|prior| {
        prior.prior_owner != plan.prior_owner
            || fingerprints(&prior.before) != fingerprints(&plan.before)
    }) {
        return Err(Error::Drift);
    }
    if plan
        .operations
        .iter()
        .all(|operation| *operation == Operation::Reuse)
    {
        return Ok(report(
            if pending { "applied" } else { "no_op" },
            &plan.operations,
        ));
    }
    private_dir(&home, &sets, uid, true)?;
    let result = report("applied", &plan.operations);
    begin(&home, &area, uid, &paths, action, plan)?;
    Ok(result)
}

#[cfg(test)]
thread_local! {
    static INTERRUPT_AT: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
fn interrupt_for_test(phase: &str) {
    if INTERRUPT_AT.with(|armed| armed.get() == Some(phase)) {
        std::process::exit(73);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn targets(home: &Path, suffix: &'static [u8]) -> Vec<Target> {
        ["config", "skills/xmsg/SKILL.md"]
            .into_iter()
            .map(|path| Target {
                path: home.join(path),
                render: Box::new(move |original| {
                    let mut bytes = original.unwrap_or_default().to_vec();
                    bytes.extend_from_slice(suffix);
                    Ok(bytes)
                }),
            })
            .collect()
    }

    fn install(home: &Path, uid: u32, suffix: &'static [u8]) -> Result<Value, Error> {
        run(
            "codex",
            home,
            uid,
            targets(home, suffix),
            Action::Install,
            true,
        )
    }

    fn private_home() -> (tempfile::TempDir, PathBuf, u32) {
        let directory = tempfile::tempdir().unwrap();
        let home = directory.path().canonicalize().unwrap();
        let uid = fs::metadata(&home).unwrap().uid();
        (directory, home, uid)
    }

    #[test]
    fn durable_original_and_owned_empty_directories_restore_exactly() {
        let (_dir, home, uid) = private_home();
        let original = b"# user Bytes\r\n\tkeep  \n";
        let file = home.join("config");
        fs::write(&file, original).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).unwrap();
        let plan = run(
            "codex",
            &home,
            uid,
            targets(&home, b"hook"),
            Action::Install,
            false,
        )
        .unwrap();
        assert_eq!(plan["status"], "preview");
        assert!(!home.join(COORDINATOR).exists());
        assert!(!home.join("skills").exists());

        assert_eq!(install(&home, uid, b"hook").unwrap()["status"], "applied");
        assert_eq!(
            fs::read(&file).unwrap(),
            [original.as_slice(), b"hook"].concat()
        );
        let fingerprint = snapshot(&home, &file, uid).unwrap().unwrap().fingerprint;
        assert_eq!(install(&home, uid, b"hook").unwrap()["status"], "no_op");
        assert_eq!(
            snapshot(&home, &file, uid).unwrap().unwrap().fingerprint,
            fingerprint
        );
        // A duplicate retains the same open file description as a child before exec.
        let owner = lock(&home, &home.join(COORDINATOR), uid).unwrap();
        let flags = unsafe { libc::fcntl(owner.file_for_test().as_raw_fd(), libc::F_GETFD) };
        assert_ne!(flags, -1);
        assert_ne!(flags & libc::FD_CLOEXEC, 0);
        let inherited = owner.file_for_test().try_clone().unwrap();
        assert!(matches!(install(&home, uid, b"updated"), Err(Error::Busy)));
        drop(owner);
        assert_eq!(
            install(&home, uid, b"updated").unwrap()["status"],
            "applied"
        );
        drop(inherited);
        assert_eq!(
            fs::read(&file).unwrap(),
            [original.as_slice(), b"updated"].concat()
        );

        let rolled_back = run(
            "codex",
            &home,
            uid,
            targets(&home, b"hook"),
            Action::Uninstall,
            true,
        )
        .unwrap();
        assert_eq!(rolled_back["status"], "applied");
        assert_eq!(fs::read(&file).unwrap(), original);
        assert_eq!(fs::metadata(&file).unwrap().mode() & 0o777, 0o640);
        assert!(!home.join("skills").exists());
    }

    #[test]
    fn alias_overlap_and_later_drift_refuse_without_target_writes() {
        let (_dir, home, uid) = private_home();
        let file = home.join("config");
        let alias = home.join("alias");
        fs::write(&file, b"original").unwrap();
        fs::hard_link(&file, &alias).unwrap();
        assert_eq!(install(&home, uid, b"hook"), Err(Error::Unsafe));
        assert!(!home.join(COORDINATOR).exists());
        fs::remove_file(&alias).unwrap();

        install(&home, uid, b"hook").unwrap();
        assert_eq!(
            run(
                "agy",
                &home,
                uid,
                targets(&home, b"hook"),
                Action::Install,
                true
            ),
            Err(Error::Conflict)
        );
        let skill = home.join("skills/xmsg/SKILL.md");
        fs::write(&file, b"user edit").unwrap();
        assert_eq!(
            run(
                "codex",
                &home,
                uid,
                targets(&home, b"hook"),
                Action::Uninstall,
                true
            ),
            Err(Error::Drift)
        );
        assert_eq!(fs::read(file).unwrap(), b"user edit");
        assert_eq!(fs::read(skill).unwrap(), b"hook");
    }

    #[test]
    fn interrupted_install_recovers_or_refuses_without_touching_a_competing_edit() {
        const CHILD: &str = "XMSG_STANDALONE_INTERRUPT_CHILD";
        if let Some(path) = std::env::var_os(CHILD) {
            let home = PathBuf::from(path);
            INTERRUPT_AT.with(|armed| armed.set(Some("after-replacement")));
            let uid = fs::metadata(&home).unwrap().uid();
            install(&home, uid, b"hook").expect("child had to reach first publication");
            panic!("interruption hook was not called");
        }
        for competing_edit in [false, true] {
            let (_dir, home, uid) = private_home();
            let first = home.join("config");
            let second = home.join("skills/xmsg/SKILL.md");
            fs::write(&first, b"before").unwrap();
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .env(CHILD, &home)
                .args([
                    "install::standalone::tests::interrupted_install_recovers_or_refuses_without_touching_a_competing_edit",
                    "--exact",
                ])
                .status()
                .unwrap();
            assert_eq!(status.code(), Some(73));
            assert_eq!(fs::read(&first).unwrap(), b"beforehook");
            assert!(!second.exists());
            if competing_edit {
                fs::write(&first, b"unrelated change").unwrap();
                assert_eq!(install(&home, uid, b"hook"), Err(Error::Drift));
                assert_eq!(fs::read(&first).unwrap(), b"unrelated change");
                assert!(!second.exists());
            } else {
                assert_eq!(install(&home, uid, b"hook").unwrap()["status"], "applied");
                assert_eq!(fs::read(&second).unwrap(), b"hook");
                run(
                    "codex",
                    &home,
                    uid,
                    targets(&home, b"hook"),
                    Action::Uninstall,
                    true,
                )
                .unwrap();
                assert_eq!(fs::read(&first).unwrap(), b"before");
                assert!(!home.join("skills").exists());
            }
        }
    }
    #[test]
    fn interrupted_preparation_leaves_active_paths_untouched() {
        const CHILD: &str = "XMSG_STANDALONE_PREPARATION_CHILD";
        if let Some(path) = std::env::var_os(CHILD) {
            let home = PathBuf::from(path);
            let phase = match std::env::var("XMSG_STANDALONE_PREPARATION_PHASE").as_deref() {
                Ok("before-intent") => "before-intent",
                Ok("after-intent") => "after-intent",
                _ => panic!("invalid interruption phase"),
            };
            INTERRUPT_AT.with(|armed| armed.set(Some(phase)));
            let uid = fs::metadata(&home).unwrap().uid();
            install(&home, uid, b"hook").expect("child preparation must not fail");
            panic!("preparation hook was not called");
        }
        for phase in ["before-intent", "after-intent"] {
            let (_dir, home, uid) = private_home();
            let file = home.join("config");
            fs::write(&file, b"before").unwrap();
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .env(CHILD, &home)
                .env("XMSG_STANDALONE_PREPARATION_PHASE", phase)
                .args([
                    "install::standalone::tests::interrupted_preparation_leaves_active_paths_untouched",
                    "--exact",
                ])
                .status()
                .unwrap();
            assert_eq!(status.code(), Some(73));
            assert_eq!(fs::read(&file).unwrap(), b"before");
            assert!(!home.join("skills").exists());
            assert_eq!(fs::read_dir(&home).unwrap().count(), 2);
            let preview = run(
                "codex",
                &home,
                uid,
                targets(&home, b"hook"),
                Action::Install,
                false,
            )
            .unwrap();
            assert_eq!(
                preview["status"],
                if phase == "before-intent" {
                    "preview"
                } else {
                    "recovery_pending"
                }
            );
            assert_eq!(install(&home, uid, b"hook").unwrap()["status"], "applied");
            assert_eq!(fs::read(&file).unwrap(), b"beforehook");
            assert_eq!(
                fs::read(home.join("skills/xmsg/SKILL.md")).unwrap(),
                b"hook"
            );
        }
    }
}
