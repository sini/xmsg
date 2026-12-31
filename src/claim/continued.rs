use std::collections::HashSet;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use rusqlite::Connection;
use serde_json::Value;

use crate::registry::SessionFileEntry;
use crate::storage;
use crate::transcript_fs;

use super::{is_uuid_shaped, resolve_claude_id_in, InstanceClaim};

const TAIL_READ_BYTES: u64 = 64 * 1024;
const MAX_CONTINUED_HOPS: usize = 8;
const MAX_PROJECT_DIRS: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
enum DirLink {
    Absent,
    NoLink,
    Link(String),
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum LinkStatus {
    NoLink,
    Link(String),
    Unknown,
}

fn is_not_found(path: &Path) -> bool {
    matches!(
        std::fs::symlink_metadata(path),
        Err(ref e) if e.kind() == std::io::ErrorKind::NotFound
    )
}

/// Read `<old_id>.jsonl` in `sessions_dir`'s sibling `projects` tree (same UID) and
/// return the `continuedInSessionId` if the bounded tail has a matching `continued-in`
/// record with no subsequent `user` or `assistant` record.
///
/// Distinguishes "no link / used again", "no such file", and "unknown" (unreadable,
/// malformed JSON, >64 KiB tail ambiguity, wrong UID, symlink, or disagreeing copies).
fn read_continued_in_status(sessions_dirs: &[PathBuf], old_id: &str) -> LinkStatus {
    if !is_uuid_shaped(old_id) {
        return LinkStatus::NoLink;
    }
    let filename = format!("{old_id}.jsonl");
    let mut observed: Option<DirLink> = None;
    for sessions_dir in sessions_dirs {
        let Some(root) = sessions_dir.parent() else {
            continue;
        };
        if transcript_fs::open_owned_directory(root).is_err() {
            if !is_not_found(root) {
                return LinkStatus::Unknown;
            }
            continue;
        }
        let projects_dir = root.join("projects");
        if transcript_fs::open_owned_directory(&projects_dir).is_err() {
            if !is_not_found(&projects_dir) {
                return LinkStatus::Unknown;
            }
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&projects_dir) else {
            return LinkStatus::Unknown;
        };
        for entry in entries.take(MAX_PROJECT_DIRS).flatten() {
            if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                continue;
            }
            match read_link_from_dir(&entry.path(), &filename, old_id) {
                DirLink::Absent => {}
                DirLink::Unknown => return LinkStatus::Unknown,
                res @ (DirLink::NoLink | DirLink::Link(_)) => {
                    if let Some(prev) = &observed {
                        if prev != &res {
                            return LinkStatus::Unknown;
                        }
                    } else {
                        observed = Some(res);
                    }
                }
            }
        }
    }
    match observed {
        Some(DirLink::Link(link)) => LinkStatus::Link(link),
        Some(DirLink::NoLink) | None => LinkStatus::NoLink,
        Some(DirLink::Absent | DirLink::Unknown) => LinkStatus::Unknown,
    }
}

#[cfg(test)]
pub(crate) fn read_continued_in_link(
    sessions_dirs: &[PathBuf],
    old_id: &str,
    _cwd_hint: Option<&str>,
) -> Option<String> {
    match read_continued_in_status(sessions_dirs, old_id) {
        LinkStatus::Link(link) => Some(link),
        LinkStatus::NoLink | LinkStatus::Unknown => None,
    }
}

fn read_link_from_dir(dir: &Path, filename: &str, old_id: &str) -> DirLink {
    let Ok(owned_dir) = transcript_fs::open_owned_directory(dir) else {
        return if is_not_found(dir) {
            DirLink::Absent
        } else {
            DirLink::Unknown
        };
    };
    let Ok(mut file) = transcript_fs::open_owned_file(&owned_dir, filename.as_ref()) else {
        return if is_not_found(&dir.join(filename)) {
            DirLink::Absent
        } else {
            DirLink::Unknown
        };
    };
    let Ok(meta) = file.metadata() else {
        return DirLink::Unknown;
    };
    let len = meta.len();
    let start = len.saturating_sub(TAIL_READ_BYTES);
    if file.seek(SeekFrom::Start(start)).is_err() {
        return DirLink::Unknown;
    }
    let mut buf = Vec::new();
    if file.take(TAIL_READ_BYTES).read_to_end(&mut buf).is_err() {
        return DirLink::Unknown;
    }
    parse_continued_in_tail(&buf, start > 0, old_id)
}

fn parse_continued_in_tail(buf: &[u8], started_mid_file: bool, old_id: &str) -> DirLink {
    let slice = if started_mid_file {
        let Some(pos) = buf.iter().position(|&b| b == b'\n') else {
            return DirLink::Unknown;
        };
        &buf[pos + 1..]
    } else {
        buf
    };
    let mut link: Option<String> = None;
    let mut saw_terminal = false;
    for raw_line in slice.split(|&b| b == b'\n') {
        let trimmed = trim_ascii_whitespace(raw_line);
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_slice::<Value>(trimmed) else {
            return DirLink::Unknown;
        };
        match val.get("type").and_then(Value::as_str) {
            Some("continued-in") => {
                if val.get("sessionId").and_then(Value::as_str) == Some(old_id) {
                    if let Some(next) = val.get("continuedInSessionId").and_then(Value::as_str) {
                        if is_uuid_shaped(next) && !next.eq_ignore_ascii_case(old_id) {
                            link = Some(next.to_string());
                            saw_terminal = true;
                        }
                    }
                }
            }
            Some("user") | Some("assistant") => {
                link = None;
                saw_terminal = true;
            }
            _ => {}
        }
    }
    if let Some(next) = link {
        DirLink::Link(next)
    } else if !started_mid_file || saw_terminal {
        DirLink::NoLink
    } else {
        DirLink::Unknown
    }
}

fn trim_ascii_whitespace(mut bytes: &[u8]) -> &[u8] {
    while let Some((first, rest)) = bytes.split_first() {
        if first.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    while let Some((last, rest)) = bytes.split_last() {
        if last.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

/// Collect the `continued-in` successor chain for `old_id` from transcript files only
/// (without holding the database mutex).
///
/// Refuses the whole chain (returns empty) on unknown state: unreadable/malformed
/// transcript, record older than the 64 KiB tail, hop limit exceeded, or disagreeing copies.
pub(crate) fn collect_continued_chain(
    sessions_dirs: &[PathBuf],
    old_id: &str,
    _cwd_hint: Option<&str>,
) -> Vec<String> {
    if !is_uuid_shaped(old_id) {
        return Vec::new();
    }
    let mut cur = old_id.to_string();
    let mut visited = HashSet::from([old_id.to_ascii_lowercase()]);
    let mut chain = Vec::new();
    for _ in 0..MAX_CONTINUED_HOPS {
        match read_continued_in_status(sessions_dirs, &cur) {
            LinkStatus::Unknown => return Vec::new(),
            LinkStatus::NoLink => return chain,
            LinkStatus::Link(next) => {
                if !visited.insert(next.to_ascii_lowercase()) {
                    return chain;
                }
                chain.push(next.clone());
                cur = next;
            }
        }
    }
    match read_continued_in_status(sessions_dirs, &cur) {
        LinkStatus::NoLink => chain,
        LinkStatus::Link(_) | LinkStatus::Unknown => Vec::new(),
    }
}

/// Given a pre-read `continued-in` chain, return the last successor ID that has
/// registered for this node/UID, if any.
pub(crate) fn select_registered_successor(
    conn: &Connection,
    pairs: &[(InstanceClaim, SessionFileEntry)],
    node_name: &str,
    chain: &[String],
    now: i64,
    ttl_secs: i64,
) -> Option<String> {
    let mut last_registered: Option<String> = None;
    for next in chain {
        let is_live = resolve_claude_id_in(conn, pairs, node_name, next).is_some();
        let is_seen = storage::seen_instance(conn, next, now, ttl_secs)
            .ok()
            .flatten()
            .is_some_and(|s| s.harness == "claude");
        if is_live || is_seen {
            last_registered = Some(next.clone());
        }
    }
    last_registered
}

/// Follow `continued-in` links from `old_id` (bounded, cycle-checked) and return the
/// last successor ID that has registered for this node/UID, if any.
#[cfg(test)]
pub(crate) fn resolve_continued_claude_id(
    conn: &Connection,
    pairs: &[(InstanceClaim, SessionFileEntry)],
    sessions_dirs: &[PathBuf],
    node_name: &str,
    old_id: &str,
    now: i64,
    ttl_secs: i64,
) -> Option<String> {
    let cwd_hint = pairs
        .iter()
        .find(|(c, _)| c.address() == old_id)
        .map(|(_, e)| e.cwd.as_str());
    let chain = collect_continued_chain(sessions_dirs, old_id, cwd_hint);
    select_registered_successor(conn, pairs, node_name, &chain, now, ttl_secs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::encode_claude_project_dir;
    use std::fs;
    use tempfile::TempDir;

    const OLD: &str = "11111111-1111-4111-8111-111111111111";
    const NEW: &str = "22222222-2222-4222-8222-222222222222";
    const NEWER: &str = "33333333-3333-4333-8333-333333333333";

    fn write_transcript(sessions_dir: &Path, cwd: &str, id: &str, lines: &[&str]) -> PathBuf {
        let root = sessions_dir.parent().unwrap();
        let dir = root.join("projects").join(encode_claude_project_dir(cwd));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(format!("{id}.jsonl"));
        fs::write(&path, lines.join("\n") + "\n").unwrap();
        path
    }

    #[test]
    fn continued_in_with_harness_metadata_tail_resolves_and_user_turn_switches_off() {
        let tmp = TempDir::new().unwrap();
        let sessions_dir = tmp.path().join("sessions");
        fs::create_dir_all(&sessions_dir).unwrap();
        let cwd = "/tmp/work";
        let path = write_transcript(
            &sessions_dir,
            cwd,
            OLD,
            &[
                &format!(r#"{{"type":"user","sessionId":"{OLD}","message":"hi"}}"#),
                &format!(
                    r#"{{"type":"continued-in","sessionId":"{OLD}","continuedInSessionId":"{NEW}"}}"#
                ),
                &format!(r#"{{"type":"cost-state","sessionId":"{OLD}","totalCostUSD":0.01}}"#),
                &format!(r#"{{"type":"session-owner","sessionId":"{OLD}"}}"#),
            ],
        );
        assert_eq!(
            read_continued_in_link(std::slice::from_ref(&sessions_dir), OLD, Some(cwd)),
            Some(NEW.to_string())
        );
        // Appending a user or assistant record switches the link off.
        let mut content = fs::read_to_string(&path).unwrap();
        content.push_str(&format!(
            r#"{{"type":"user","sessionId":"{OLD}","message":"back"}}"#
        ));
        content.push('\n');
        fs::write(&path, content).unwrap();
        assert_eq!(
            read_continued_in_link(&[sessions_dir], OLD, Some(cwd)),
            None
        );
    }

    #[test]
    fn mismatched_session_id_malformed_or_oversized_returns_none() {
        let tmp = TempDir::new().unwrap();
        let sessions_dir = tmp.path().join("sessions");
        fs::create_dir_all(&sessions_dir).unwrap();
        let cwd = "/tmp/work";
        write_transcript(
            &sessions_dir,
            cwd,
            OLD,
            &[&format!(
                r#"{{"type":"continued-in","sessionId":"{NEW}","continuedInSessionId":"{NEWER}"}}"#
            )],
        );
        assert_eq!(
            read_continued_in_link(std::slice::from_ref(&sessions_dir), OLD, Some(cwd)),
            None
        );

        write_transcript(&sessions_dir, cwd, OLD, &["{not valid json"]);
        assert_eq!(
            read_continued_in_link(std::slice::from_ref(&sessions_dir), OLD, Some(cwd)),
            None
        );

        // Single oversized line > 64 KiB
        let big = "x".repeat(70 * 1024);
        write_transcript(
            &sessions_dir,
            cwd,
            OLD,
            &[&format!(
                r#"{{"type":"continued-in","sessionId":"{OLD}","continuedInSessionId":"{NEW}","pad":"{big}"}}"#
            )],
        );
        assert_eq!(
            read_continued_in_link(&[sessions_dir], OLD, Some(cwd)),
            None
        );
    }

    #[test]
    fn chain_and_cycle_follow_last_registered() {
        let tmp = TempDir::new().unwrap();
        let sessions_dir = tmp.path().join("sessions");
        fs::create_dir_all(&sessions_dir).unwrap();
        let cwd = "/tmp/work";
        write_transcript(
            &sessions_dir,
            cwd,
            OLD,
            &[&format!(
                r#"{{"type":"continued-in","sessionId":"{OLD}","continuedInSessionId":"{NEW}"}}"#
            )],
        );
        write_transcript(
            &sessions_dir,
            cwd,
            NEW,
            &[&format!(
                r#"{{"type":"continued-in","sessionId":"{NEW}","continuedInSessionId":"{NEWER}"}}"#
            )],
        );
        // Cycle back from NEWER -> OLD
        write_transcript(
            &sessions_dir,
            cwd,
            NEWER,
            &[&format!(
                r#"{{"type":"continued-in","sessionId":"{NEWER}","continuedInSessionId":"{OLD}"}}"#
            )],
        );

        let conn = Connection::open_in_memory().unwrap();
        storage::init_db(&conn).unwrap();
        let now = storage::now_epoch_secs();
        // Neither NEW nor NEWER registered -> None
        assert_eq!(
            resolve_continued_claude_id(
                &conn,
                &[],
                std::slice::from_ref(&sessions_dir),
                "n",
                OLD,
                now,
                3600
            ),
            None
        );
        // Register NEW in instance_seen -> resolves to NEW
        storage::mark_live(&conn, NEW, "claude", now).unwrap();
        assert_eq!(
            resolve_continued_claude_id(
                &conn,
                &[],
                std::slice::from_ref(&sessions_dir),
                "n",
                OLD,
                now,
                3600
            ),
            Some(NEW.to_string())
        );
        // Register NEWER too -> resolves to NEWER (last registered, stops on cycle)
        storage::mark_live(&conn, NEWER, "claude", now).unwrap();
        assert_eq!(
            resolve_continued_claude_id(&conn, &[], &[sessions_dir], "n", OLD, now, 3600),
            Some(NEWER.to_string())
        );
    }

    #[test]
    fn hinted_found_no_link_does_not_fall_back_to_stale_copy_in_other_project() {
        let tmp = TempDir::new().unwrap();
        let sessions_dir = tmp.path().join("sessions");
        fs::create_dir_all(&sessions_dir).unwrap();
        let active_cwd = "/tmp/active-proj";
        let stale_cwd = "/tmp/stale-proj";
        // Active hinted project has continued-in followed by a user turn -> FoundNoLink.
        write_transcript(
            &sessions_dir,
            active_cwd,
            OLD,
            &[
                &format!(
                    r#"{{"type":"continued-in","sessionId":"{OLD}","continuedInSessionId":"{NEW}"}}"#
                ),
                &format!(r#"{{"type":"user","sessionId":"{OLD}","message":"owner-back"}}"#),
            ],
        );
        // Another project directory holds a stale copy with a bare continued-in link.
        write_transcript(
            &sessions_dir,
            stale_cwd,
            OLD,
            &[&format!(
                r#"{{"type":"continued-in","sessionId":"{OLD}","continuedInSessionId":"{NEW}"}}"#
            )],
        );
        assert_eq!(
            read_continued_in_link(std::slice::from_ref(&sessions_dir), OLD, Some(active_cwd)),
            None
        );
    }

    #[test]
    fn simulated_other_uid_refuses_owned_directory_file_and_continued_chain() {
        let tmp = TempDir::new().unwrap();
        let sessions_dir = tmp.path().canonicalize().unwrap().join("sessions");
        fs::create_dir_all(&sessions_dir).unwrap();
        let cwd = "/tmp/uid-seam";
        let path = write_transcript(
            &sessions_dir,
            cwd,
            OLD,
            &[&format!(
                r#"{{"type":"continued-in","sessionId":"{OLD}","continuedInSessionId":"{NEW}"}}"#
            )],
        );
        let project_dir = path.parent().unwrap();
        let owned_dir = transcript_fs::open_owned_directory(project_dir).unwrap();
        let other_uid = unsafe { libc::geteuid() }.wrapping_add(1);

        // Directory UID check rejects simulated other UID.
        assert!(transcript_fs::with_simulated_uid(other_uid, || {
            transcript_fs::open_owned_directory(project_dir).is_err()
        }));
        // File UID check rejects simulated other UID even when directory is already open.
        assert!(transcript_fs::with_simulated_uid(other_uid, || {
            transcript_fs::open_owned_file(&owned_dir, format!("{OLD}.jsonl").as_ref()).is_err()
        }));
        // Continued-chain collection returns empty under simulated other UID.
        assert!(transcript_fs::with_simulated_uid(other_uid, || {
            collect_continued_chain(std::slice::from_ref(&sessions_dir), OLD, None).is_empty()
        }));
    }
}
