//! Node-local projection of an attested Claude Code root session.

use std::fs::File;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::transcript::{event, Pager, Record, Source, WINDOW_BYTES};
pub use crate::transcript::{Event, EventKind, Page, ReadError, Role, TextField};

use crate::transcript_fs::{open_owned_directory, open_owned_file, PROJECT_PATH_BYTES};

#[derive(Clone, Copy, PartialEq, Eq)]
struct Binding {
    directory: (u64, u64),
    file: (u64, u64),
}

pub(crate) struct PageBoundary {
    pub(crate) before: u64,
    pub(crate) position: u64,
    pub(crate) anchor: String,
}

impl PageBoundary {
    pub(crate) fn current(&self, project: &Path, session: &str) -> bool {
        live_current(project, session, self.position, &self.anchor)
    }
}

/// Holds only bounded, short-lived cursor metadata.
pub struct Reader {
    pager: Pager<(PathBuf, String), Binding>,
}

impl Default for Reader {
    fn default() -> Self {
        Self::newest_first()
    }
}

impl Reader {
    pub(crate) fn newest_first() -> Self {
        Self {
            pager: Pager::newest_first(),
        }
    }

    /// The caller must authorize the scope, select an allowed project directory and supply
    /// the attested native root UUID. A filename or transcript is never a source of authority.
    pub fn read(
        &mut self,
        project_dir: &Path,
        scope: &str,
        session_id: &str,
        cursor: Option<&str>,
    ) -> Result<Page, ReadError> {
        self.read_from(project_dir, scope, session_id, cursor, 0)
    }

    pub fn read_from(
        &mut self,
        project_dir: &Path,
        scope: &str,
        session_id: &str,
        cursor: Option<&str>,
        min_byte: u64,
    ) -> Result<Page, ReadError> {
        self.read_range(project_dir, scope, session_id, cursor, min_byte, None)
    }

    pub(crate) fn read_range(
        &mut self,
        project_dir: &Path,
        scope: &str,
        session_id: &str,
        cursor: Option<&str>,
        min_byte: u64,
        boundary: Option<&PageBoundary>,
    ) -> Result<Page, ReadError> {
        let open = || {
            let (file, binding) = open_verified(project_dir, session_id)?;
            let source = Source::File(file);
            if let Some(fence) = boundary {
                if live_anchor(&source, binding, fence.position)? != fence.anchor {
                    return Err(ReadError::Changed);
                }
            }
            Ok((source, binding))
        };
        self.pager.read_range(
            scope,
            (project_dir.to_owned(), session_id.to_owned()),
            cursor,
            min_byte,
            boundary.map(|fence| fence.before),
            |_| open(),
            |binding| {
                if open()?.1 != *binding {
                    return Err(ReadError::Changed);
                }
                Ok(())
            },
            |row| project(row, session_id).map(Record::Events),
        )
    }
}

fn live_anchor(source: &Source, binding: Binding, position: u64) -> Result<String, ReadError> {
    let ((dev, ino), (file_dev, file_ino)) = (binding.directory, binding.file);
    Ok(format!(
        "{dev}:{ino}:{file_dev}:{file_ino}:{}",
        source.append_anchor(position)?
    ))
}

pub(crate) fn live_current(project: &Path, session: &str, position: u64, expected: &str) -> bool {
    open_verified(project, session)
        .and_then(|(file, binding)| live_anchor(&Source::File(file), binding, position))
        .is_ok_and(|anchor| anchor == expected)
}

pub(crate) fn read_live_span(
    project_dir: &Path,
    session: &str,
    after: Option<(u64, &str)>,
) -> Result<crate::observe::harness_live::InputSpan, ReadError> {
    let (file, binding) = open_verified(project_dir, session)?;
    let source = Source::File(file);
    if let Some((position, expected)) = after {
        if live_anchor(&source, binding, position)? != expected {
            return Err(ReadError::Changed);
        }
    }
    let (position, rows) = crate::observe::harness_live::read_display_span(
        &source,
        after.map(|(position, _)| position),
        |line| {
            crate::transcript::decode_record(line, |row| project(row, session).map(Record::Events))
        },
    )?;
    let anchor = live_anchor(&source, binding, position)?;
    if !live_current(project_dir, session, position, &anchor) {
        return Err(ReadError::Changed);
    }
    Ok(crate::observe::harness_live::InputSpan {
        position: i64::try_from(position).map_err(|_| ReadError::Unavailable)?,
        anchor,
        rows,
    })
}

pub(crate) fn current_byte_len(project_dir: &Path, session_id: &str) -> Option<u64> {
    if project_dir.as_os_str().as_bytes().len() > PROJECT_PATH_BYTES
        || !crate::claim::is_uuid_shaped(session_id)
    {
        return None;
    }
    let (file, _) = open_verified(project_dir, session_id).ok()?;
    file.metadata().ok().map(|m| m.len())
}

fn open_verified(project_dir: &Path, session_id: &str) -> Result<(File, Binding), ReadError> {
    if project_dir.as_os_str().as_bytes().len() > PROJECT_PATH_BYTES
        || !crate::claim::is_uuid_shaped(session_id)
    {
        return Err(ReadError::Unavailable);
    }
    let directory = open_owned_directory(project_dir)?;
    let dir = directory.metadata().map_err(|_| ReadError::Unavailable)?;
    let name = format!("{session_id}.jsonl");
    let file = open_owned_file(&directory, name.as_ref())?;
    let meta = file.metadata().map_err(|_| ReadError::Unavailable)?;
    verify_tail(&file, meta.len(), session_id)?;

    Ok((
        file,
        Binding {
            directory: (dir.dev(), dir.ino()),
            file: (meta.dev(), meta.ino()),
        },
    ))
}

fn verify_tail(file: &File, mut end: u64, session: &str) -> Result<(), ReadError> {
    let floor = end.saturating_sub(WINDOW_BYTES);
    let mut line = Vec::new();
    let mut terminated = false;
    while end > floor {
        let start = end.saturating_sub(64 * 1024).max(floor);
        let chunk = crate::transcript::read_window(file, start, end)?;
        // Only byte zero is an implicit line boundary. A cut through a record isn't one.
        for byte in chunk
            .iter()
            .rev()
            .copied()
            .chain((start == 0).then_some(b'\n'))
        {
            if byte != b'\n' {
                if terminated {
                    line.push(byte);
                }
                continue;
            }
            if terminated {
                line.reverse();
                if let Ok(row) = serde_json::from_slice::<Value>(&line) {
                    if message_role(&row).is_some() && row["isSidechain"] != true {
                        return if row["sessionId"].as_str() == Some(session) {
                            Ok(())
                        } else {
                            Err(ReadError::Unavailable)
                        };
                    }
                }
                line.clear();
            }
            terminated = true;
        }
        end = start;
    }
    Err(ReadError::NoTailIdentity)
}

fn message_role(row: &Value) -> Option<Role> {
    match (row["type"].as_str()?, row["message"]["role"].as_str()?) {
        ("user", "user") => Some(Role::User),
        ("assistant", "assistant") => Some(Role::Assistant),
        _ => None,
    }
}

fn project(row: &Value, session_id: &str) -> Result<Vec<Event>, ReadError> {
    let Some(role) = message_role(row) else {
        return Ok(Vec::new());
    };
    if row["isSidechain"] == true || row["isMeta"] == true || row["isCompactSummary"] == true {
        return Ok(Vec::new());
    }
    if row["sessionId"].as_str() != Some(session_id) {
        return Err(ReadError::Unavailable);
    }
    let content = &row["message"]["content"];
    if let Some(text) = content.as_str() {
        return Ok(vec![event(
            row,
            EventKind::Message {
                role,
                content: TextField::new(text),
                transport_id: None,
            },
        )]);
    }

    let Some(parts) = content.as_array() else {
        return Ok(Vec::new());
    };
    let mut events = Vec::new();
    for part in parts {
        let kind = match (&role, part["type"].as_str()) {
            (_, Some("text")) => part["text"].as_str().map(|text| EventKind::Message {
                role,
                content: TextField::new(text),
                transport_id: None,
            }),
            (Role::Assistant, Some("tool_use")) => tool_call(part),
            (Role::User, Some("tool_result")) => {
                tool_output(&part["content"]).map(|output| EventKind::ToolResult { output })
            }
            _ => None,
        };
        if let Some(kind) = kind {
            events.push(event(row, kind));
        }
    }
    Ok(events)
}

fn tool_call(part: &Value) -> Option<EventKind> {
    let name = part["name"].as_str()?;
    if !crate::transcript::valid_tool_name(name) || !part["input"].is_object() {
        return None;
    }
    let arguments = serde_json::to_string(&part["input"]).ok()?;
    Some(EventKind::ToolCall {
        name: name.to_owned(),
        arguments: TextField::new(&arguments),
    })
}

fn tool_output(value: &Value) -> Option<TextField> {
    if let Some(text) = value.as_str() {
        return Some(TextField::new(text));
    }
    let mut output = TextField::empty();
    let mut found = false;
    for part in value.as_array()? {
        if part["type"] == "text" {
            if let Some(text) = part["text"].as_str() {
                output.append(text);
                found = true;
            }
        }
    }
    found.then_some(output)
}

#[cfg(test)]
mod tests {
    use std::fs::{self, OpenOptions};
    use std::io::Write;
    use std::os::unix::fs::symlink;

    use serde_json::json;

    use super::*;

    const ROOT: &str = "12345678-1234-1234-1234-123456789abc";
    const OTHER: &str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";

    fn row(id: &str, role: &str, content: Value) -> Value {
        json!({
            "type": role, "sessionId": id, "timestamp": "2026-12-05T00:00:00Z",
            "message": {"role": role, "content": content}
        })
    }

    fn fixture() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().canonicalize().unwrap();
        (dir, project)
    }

    fn root_file(project: &Path) -> PathBuf {
        project.join(format!("{ROOT}.jsonl"))
    }

    fn write(project: &Path, rows: &[Value]) {
        let mut out = File::create(root_file(project)).unwrap();
        for row in rows {
            writeln!(out, "{row}").unwrap();
        }
    }

    #[test]
    fn large_transcript_pages_back_across_windows_and_an_append() {
        use crate::transcript::BYTES_READ;
        let (_dir, project) = fixture();
        let file = root_file(&project);
        let mut out = File::create(&file).unwrap();
        let snapshot = json!({"type":"file-history-snapshot","data":"x".repeat(8192)}).to_string();
        for _ in 0..3072 {
            writeln!(out, "{snapshot}").unwrap();
        }
        for i in 0..150 {
            writeln!(out, "{snapshot}").unwrap();
            writeln!(out, "{}", row(ROOT, "user", json!(i.to_string()))).unwrap();
        }
        let size = out.metadata().unwrap().len();
        assert!(size > 24 * WINDOW_BYTES);
        let mut reader = Reader::default();
        let mut cursor = None;
        let mut expected = 150;
        for turn in 0..8 {
            BYTES_READ.set(0);
            let page = reader
                .read(&project, "scope", ROOT, cursor.as_deref())
                .unwrap();
            let bytes = BYTES_READ.get();
            assert!(bytes > 0 && bytes < size / 6, "{bytes} of {size}");
            if turn == 0 {
                assert_eq!(bytes, 2 * WINDOW_BYTES + 2 * 65536 + 1);
            }
            assert!(page.newest_first);
            if turn == 0 {
                assert!(!page.events.is_empty());
                writeln!(out, "{}", row(ROOT, "assistant", json!("new"))).unwrap();
            }
            for event in page.events.iter().rev() {
                let EventKind::Message { content, .. } = &event.kind else {
                    panic!()
                };
                expected -= 1;
                assert_eq!(content.text, expected.to_string());
            }
            if expected == 0 {
                return;
            }
            cursor = Some(page.next_cursor.unwrap());
        }
        panic!("missing {expected} messages");
    }

    #[test]
    fn tail_requires_a_complete_matching_root_within_the_cap() {
        let (_dir, project) = fixture();
        let mut side = row(ROOT, "assistant", json!("x".repeat(8192)));
        side["isSidechain"] = true.into();
        let mut rows = vec![row(ROOT, "user", json!("outside window"))];
        rows.extend(vec![side; 130]);
        write(&project, &rows);
        assert!(matches!(
            read_live_span(&project, ROOT, None),
            Err(ReadError::NoTailIdentity)
        ));
        assert_eq!(
            Reader::default()
                .read(&project, "scope", ROOT, None)
                .unwrap_err(),
            ReadError::NoTailIdentity
        );
        write(&project, &[row(ROOT, "user", json!("x".repeat(70000)))]);
        let mut out = OpenOptions::new()
            .append(true)
            .open(root_file(&project))
            .unwrap();
        write!(out, "{}", row(OTHER, "user", json!("partial"))).unwrap();
        assert!(open_verified(&project, ROOT).is_ok());
        writeln!(out).unwrap();
        assert!(matches!(
            open_verified(&project, ROOT),
            Err(ReadError::Unavailable)
        ));
        write(
            &project,
            &[json!({"type":"file-history-snapshot","data":"x".repeat(WINDOW_BYTES as usize)})],
        );
        crate::transcript::BYTES_READ.set(0);
        assert!(matches!(
            open_verified(&project, ROOT),
            Err(ReadError::NoTailIdentity)
        ));
        assert_eq!(crate::transcript::BYTES_READ.get(), WINDOW_BYTES);
    }

    #[test]
    fn long_snapshot_prefix_opens_for_page_and_follow() {
        let (_dir, project) = fixture();
        let mut rows = vec![json!({"type":"file-history-snapshot","data":"x".repeat(8000)}); 19];
        rows.push(row(ROOT, "user", json!("hello")));
        write(&project, &rows);
        let page = Reader::newest_first()
            .read(&project, "scope", ROOT, None)
            .unwrap();
        assert_eq!(page.events.len(), 1);
        let span = read_live_span(&project, ROOT, None).unwrap();
        assert_eq!(span.rows.len(), 1);
        writeln!(
            OpenOptions::new()
                .append(true)
                .open(root_file(&project))
                .unwrap(),
            "{}",
            row(ROOT, "assistant", json!("live"))
        )
        .unwrap();
        let next =
            read_live_span(&project, ROOT, Some((span.position as u64, &span.anchor))).unwrap();
        assert_eq!(next.rows.len(), 1);
        assert!(next.position > span.position);
        assert!(live_current(
            &project,
            ROOT,
            span.position as u64,
            &span.anchor
        ));
    }

    #[test]
    fn attested_key_matches_the_open_file_and_each_projected_record() {
        let (_dir, project) = fixture();
        let (_other_dir, other) = fixture();
        let mut reader = Reader::default();
        write(&project, &[row(OTHER, "user", json!("wrong root"))]);
        assert_eq!(
            reader.read(&project, "scope", ROOT, None).unwrap_err(),
            ReadError::Unavailable
        );
        write(
            &project,
            &[
                row(ROOT, "user", json!("matching header")),
                row(OTHER, "assistant", json!("wrong later record")),
            ],
        );
        assert_eq!(
            reader.read(&project, "scope", ROOT, None).unwrap_err(),
            ReadError::Unavailable
        );

        write(&other, &[row(ROOT, "user", json!("same UUID elsewhere"))]);
        fs::remove_file(root_file(&project)).unwrap();
        symlink(root_file(&other), root_file(&project)).unwrap();
        assert_eq!(
            reader.read(&project, "scope", ROOT, None).unwrap_err(),
            ReadError::Unavailable
        );
        symlink(&other, project.join("linked")).unwrap();
        fs::create_dir(other.join("nested")).unwrap();
        write(
            &other.join("nested"),
            &[row(ROOT, "user", json!("same UUID elsewhere"))],
        );
        assert_eq!(
            reader
                .read(&project.join("linked/nested"), "scope", ROOT, None)
                .unwrap_err(),
            ReadError::Unavailable
        );
        assert_eq!(
            reader.read(&other, "scope", "../root", None).unwrap_err(),
            ReadError::Unavailable
        );
    }

    #[test]
    fn projections_keep_only_text_and_tool_blocks_with_safe_metadata() {
        let (_dir, project) = fixture();
        let mut message = row(
            ROOT,
            "assistant",
            json!([
                {"type": "text", "text": "reply"},
                {"type": "thinking", "thinking": "CANARY-REASONING"},
                {"type": "tool_use", "name": "Read", "id": "CANARY-CALL-ID",
                 "input": {"path": "allowed-argument"}},
                {"type": "image", "source": "CANARY-IMAGE"}
            ]),
        );
        message["cwd"] = json!("CANARY-CWD");
        message["message"]["usage"] = json!({"metadata": "CANARY-TOKEN-METADATA"});
        let mut metadata = row(ROOT, "user", json!("CANARY-META"));
        metadata["isMeta"] = true.into();
        let mut result = row(
            ROOT,
            "user",
            json!([{"type": "tool_result", "content": [
                {"type": "image", "source": "CANARY-RESULT-IMAGE"},
                {"type": "text", "text": "tool output"}
            ]}]),
        );
        result["toolUseResult"] = json!("CANARY-RAW-RESULT");
        write(
            &project,
            &[
                json!({"type": "system", "content": "CANARY-SYSTEM"}),
                message,
                metadata,
                result,
            ],
        );
        let page = Reader::default()
            .read(&project, "scope", ROOT, None)
            .unwrap();
        let raw = serde_json::to_string(&page).unwrap();
        assert!(!raw.contains("CANARY-"), "{raw}");
        assert!(!raw.contains(ROOT));
        assert_eq!(page.ignored_records, 2);
        let events = serde_json::to_value(&page.events).unwrap();
        assert_eq!(events[0]["kind"], "message");
        assert_eq!(events[0]["content"]["text"], "reply");
        assert_eq!(events[0]["role"], "assistant");
        assert_eq!(events[0]["timestamp"], "2026-12-05T00:00:00Z");
        assert_eq!(events[1]["kind"], "tool_call");
        assert_eq!(
            events[1]["arguments"]["text"],
            r#"{"path":"allowed-argument"}"#
        );
        assert_eq!(events[2]["kind"], "tool_result");
        assert_eq!(events[2]["output"]["text"], "tool output");
    }

    #[test]
    fn cursor_pages_inside_a_record_without_repeating_or_skipping_events() {
        let (_dir, project) = fixture();
        let content = (0..91)
            .map(|i| json!({"type": "text", "text": i.to_string()}))
            .chain(std::iter::once(
                json!({"type": "text", "text": "🦀".repeat(700)}),
            ))
            .collect::<Vec<_>>();
        write(&project, &[row(ROOT, "assistant", json!(content))]);
        let mut reader = Reader::default();
        let first = reader.read(&project, "scope", ROOT, None).unwrap();
        assert_eq!(first.events.len(), 64);
        let cursor = first.next_cursor.unwrap();
        assert_eq!(
            reader
                .read(&project, "another-scope", ROOT, Some(&cursor))
                .unwrap_err(),
            ReadError::InvalidCursor
        );
        let (_other_dir, other) = fixture();
        write(&other, &[row(ROOT, "user", json!("other project"))]);
        assert_eq!(
            reader
                .read(&other, "scope", ROOT, Some(&cursor))
                .unwrap_err(),
            ReadError::InvalidCursor
        );
        let second = reader.read(&project, "scope", ROOT, Some(&cursor)).unwrap();
        assert!(second.next_cursor.is_none());
        let mut events = second.events.into_iter().chain(first.events);
        for i in 0..91 {
            let EventKind::Message { content, .. } = events.next().unwrap().kind else {
                panic!()
            };
            assert_eq!(content.text, i.to_string());
        }
        let EventKind::Message { content, .. } = events.next().unwrap().kind else {
            panic!()
        };
        assert_eq!(content.text.len(), 2048);
        assert!(content.truncated);
        assert!(events.next().is_none());
    }

    #[test]
    fn atomic_replacement_and_in_place_edits_reset_existing_cursors() {
        let (_dir, project) = fixture();
        let rows = |text| {
            (0..70)
                .map(|_| row(ROOT, "user", json!(text)))
                .collect::<Vec<_>>()
        };
        write(&project, &rows("one"));
        let mut reader = Reader::default();
        let first = reader.read(&project, "scope", ROOT, None).unwrap();
        let cursor = first.next_cursor.unwrap();
        let file = root_file(&project);
        let replacement = project.join("temporary");
        fs::copy(&file, &replacement).unwrap();
        fs::rename(&replacement, &file).unwrap();
        assert_eq!(
            reader
                .read(&project, "scope", ROOT, Some(&cursor))
                .unwrap_err(),
            ReadError::Changed
        );
        let new = reader.read(&project, "scope", ROOT, None).unwrap();
        let cursor = new.next_cursor.unwrap();
        writeln!(
            OpenOptions::new().append(true).open(&file).unwrap(),
            "{}",
            row(ROOT, "user", json!("appended"))
        )
        .unwrap();
        let last = reader.read(&project, "scope", ROOT, Some(&cursor)).unwrap();
        assert_eq!(last.events.len(), 6);

        let new = reader.read(&project, "scope", ROOT, None).unwrap();
        write(&project, &rows("two"));
        assert_eq!(
            reader
                .read(&project, "scope", ROOT, new.next_cursor.as_deref())
                .unwrap_err(),
            ReadError::Changed
        );
        let new = reader.read(&project, "scope", ROOT, None).unwrap();
        let before = fs::read(&file).unwrap();
        let after = String::from_utf8(before)
            .unwrap()
            .replace("\"two\"", "\"new\"");
        fs::write(&file, after).unwrap();
        assert_eq!(
            reader
                .read(&project, "scope", ROOT, new.next_cursor.as_deref())
                .unwrap_err(),
            ReadError::Changed
        );
    }
}
