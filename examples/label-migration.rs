//! Offline operator tool. Never open a daemon socket or initialize a missing database.
#[cfg(feature = "daemon")]
use rusqlite::{Connection, OpenFlags};
#[cfg(feature = "daemon")]
use std::os::unix::fs::{MetadataExt, PermissionsExt};

#[cfg(not(feature = "daemon"))]
fn main() {
    eprintln!("label-migration requires the daemon feature");
    std::process::exit(2);
}

#[cfg(feature = "daemon")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [action, file] = &args[..] else {
        return Err("usage: label-migration <preview|rollback> <offline-database>".into());
    };
    let meta = std::fs::symlink_metadata(file)?;
    if !meta.is_file()
        || meta.uid() != unsafe { libc::geteuid() }
        || meta.permissions().mode() & 0o077 != 0
    {
        return Err("use an owner-only, regular database snapshot".into());
    }
    match action.to_str() {
        Some("preview") => {
            let db = Connection::open_with_flags(file, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&xmsg::label_migration::preview(&db)?)?
            );
        }
        Some("rollback") => {
            let db = Connection::open_with_flags(file, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
            xmsg::label_migration::rollback(&db)?;
        }
        _ => return Err("expected preview or rollback".into()),
    }
    Ok(())
}
