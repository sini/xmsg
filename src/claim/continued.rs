use std::collections::HashSet;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use rusqlite::Connection;
use serde_json::Value;

use crate::registry::{encode_claude_project_dir, SessionFileEntry};
use crate::storage;
use crate::transcript_fs;

use super::{is_uuid_shaped, resolve_claude_id_in, InstanceClaim};

const TAIL_READ_BYTES: u64 = 64 * 1024;
const MAX_CONTINUED_HOPS: usize = 8;
const MAX_PROJECT_DIRS: usize = 4096;

/// Read `<old_id>.jsonl` in `sessions_dir`'s sibling `projects` tree (same UID) and
/// return the `continuedInSessionId` if the bounded tail has a matching `continued-in`
/// record with no subsequent `user` or `assistant` record.
pub(crate) fn read_continued_in_link(
    sessions_dirs: &[PathBuf],
    old_id: &str,
    cwd_hint: Option<&str>,
) -> Option<String> {
    if !is_uuid_shaped(old_id) {
        return None;
    }
    let filename = format!("{old_id}.jsonl");
    for sessions_dir in sessions_dirs {
        let Some(root) = sessions_dir.parent() else {
            continue;
        };
        if transcript_fs::open_owned_directory(root).is_err() {
            continue;
        }
        let projects_dir = root.join("projects");
        if transcript_fs::open_owned_directory(&projects_dir).is_err() {
            continue;
        }
        if let Some(cwd) = cwd_hint.filter(|s| !s.is_empty()) {
            let dir = projects_dir.join(encode_claude_project_dir(cwd));
            if let Some(link) = read_link_from_dir(&dir, &filename, old_id) {
                return Some(link);
            }
        }
        let Ok(entries) = std::fs::read_dir(&projects_dir) else {
            continue;
        };
        for entry in entries.take(MAX_PROJECT_DIRS).flatten() {
            if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                continue;
            }
            if let Some(link) = read_link_from_dir(&entry.path(), &filename, old_id) {
                return Some(link);
            }
        }
    }
    None
}

fn read_link_from_dir(dir: &Path, filename: &str, old_id: &str) -> Option<String> {
    let owned_dir = transcript_fs::open_owned_directory(dir).ok()?;
    let mut file = transcript_fs::open_owned_file(&owned_dir, filename.as_ref()).ok()?;
    let len = file.metadata().ok()?.len();
    let start = len.saturating_sub(TAIL_READ_BYTES);
    file.seek(SeekFrom::Start(start)).ok()?;
    let mut buf = Vec::new();
    file.take(TAIL_READ_BYTES).read_to_end(&mut buf).ok()?;
    parse_continued_in_tail(&buf, start > 0, old_id)
}

fn parse_continued_in_tail(buf: &[u8], started_mid_file: bool, old_id: &str) -> Option<String> {
    let slice = if started_mid_file {
        let pos = buf.iter().position(|&b| b == b'\n')?;
        &buf[pos + 1..]
    } else {
        buf
    };
    let mut link: Option<String> = None;
    for raw_line in slice.split(|&b| b == b'\n') {
        let trimmed = trim_ascii_whitespace(raw_line);
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_slice::<Value>(trimmed) else {
            return None;
        };
        match val.get("type").and_then(Value::as_str) {
            Some("continued-in") => {
                if val.get("sessionId").and_then(Value::as_str) == Some(old_id) {
                    if let Some(next) = val.get("continuedInSessionId").and_then(Value::as_str) {
                        if is_uuid_shaped(next) && !next.eq_ignore_ascii_case(old_id) {
                            link = Some(next.to_string());
                        }
                    }
                }
            }
            Some("user") | Some("assistant") => {
                link = None;
            }
            _ => {}
        }
    }
    link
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

/// Follow `continued-in` links from `old_id` (bounded, cycle-checked) and return the
/// last successor ID that has registered for this node/UID, if any.
pub(crate) fn resolve_continued_claude_id(
    conn: &Connection,
    pairs: &[(InstanceClaim, SessionFileEntry)],
    sessions_dirs: &[PathBuf],
    node_name: &str,
    old_id: &str,
    now: i64,
    ttl_secs: i64,
) -> Option<String> {
    if !is_uuid_shaped(old_id) {
        return None;
    }
    let mut cur = old_id.to_string();
    let mut visited = HashSet::from([old_id.to_ascii_lowercase()]);
    let mut last_registered: Option<String> = None;
    for _ in 0..MAX_CONTINUED_HOPS {
        let cwd_hint = pairs
            .iter()
            .find(|(c, _)| c.address() == cur)
            .map(|(_, e)| e.cwd.as_str());
        let Some(next) = read_continued_in_link(sessions_dirs, &cur, cwd_hint) else {
            break;
        };
        if !visited.insert(next.to_ascii_lowercase()) {
            break;
        }
        let is_live = resolve_claude_id_in(conn, pairs, node_name, &next).is_some();
        let is_seen = storage::seen_instance(conn, &next, now, ttl_secs)
            .ok()
            .flatten()
            .is_some_and(|s| s.harness == "claude");
        if is_live || is_seen {
            last_registered = Some(next.clone());
        }
        cur = next;
    }
    last_registered
}

/// Return true if `old_id` reaches `target_id` via valid `continued-in` links.
pub(crate) fn is_continued_successor(
    sessions_dirs: &[PathBuf],
    old_id: &str,
    target_id: &str,
) -> bool {
    if !is_uuid_shaped(old_id)
        || !is_uuid_shaped(target_id)
        || old_id.eq_ignore_ascii_case(target_id)
    {
        return false;
    }
    let mut cur = old_id.to_string();
    let mut visited = HashSet::from([old_id.to_ascii_lowercase()]);
    for _ in 0..MAX_CONTINUED_HOPS {
        let Some(next) = read_continued_in_link(sessions_dirs, &cur, None) else {
            break;
        };
        if next.eq_ignore_ascii_case(target_id) {
            return true;
        }
        if !visited.insert(next.to_ascii_lowercase()) {
            break;
        }
        cur = next;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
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
}
