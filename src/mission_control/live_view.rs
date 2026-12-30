//! The owner-only live view of one executor session generation.
//!
//! The collector reads the executor's `events` page over the local lifecycle socket for
//! subscribed sessions only, forwards the rows and keeps none of them. The executor has already
//! reduced each journaled ACP event to a bounded, user-visible row; this side decodes that row
//! strictly and refuses anything else.

use std::io::{BufRead, BufReader, Read as _, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use super::authority::{Class, Grants, Record};

const MAX_REPLY_BYTES: u64 = 512 * 1024;
use super::executor_wire::{LIVE_PAGE_ROWS as PAGE_ROWS, LIVE_PAGE_TEXT_BYTES as PAGE_TEXT_BYTES};

pub(crate) const READ_BOUND: Duration = Duration::from_secs(2);
const ROW_TEXT_BYTES: usize = 1024;

fn default_poll_ms() -> u64 {
    1000
}

/// `mission_control.live_view`. Absent is the default and means off: no capability is offered.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LiveViewConfig {
    pub lifecycle_socket: PathBuf,
    pub node: String,
    #[serde(default = "default_poll_ms")]
    pub poll_ms: u64,
}

impl LiveViewConfig {
    pub(super) fn valid(&self) -> bool {
        self.lifecycle_socket.is_absolute()
            && super::authority::valid_node(&self.node)
            && (250..=60_000).contains(&self.poll_ms)
    }
}

/// `live_view` is an explicit owner grant: no scope implies it, and only the owner's own
/// browser and native records hold it.
pub(super) fn entitled(record: &Record) -> bool {
    record.grants == Grants::Owner && matches!(record.class, Class::Browser | Class::Native)
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Kind {
    Message,
    User,
    Tool,
    Permission,
    Turn,
    Status,
    Unsupported,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Row {
    pub cursor: u64,
    pub kind: Kind,
    pub text: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Page {
    session_id: String,
    generation: u64,
    rows: Vec<Row>,
    next_after: u64,
    more: bool,
}

#[derive(Deserialize)]
struct Reply {
    events: Option<Page>,
}

#[derive(Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum Wire {
    Ok { result: Reply },
    Error { code: String },
}

#[derive(Debug, Eq, PartialEq)]
pub(super) enum Read {
    Rows {
        rows: Vec<Row>,
        next_after: u64,
        more: bool,
    },
    /// The addressed generation is no longer current.
    Fenced,
    Withdrawn,
    /// Any other refusal or failure; the code is the executor's or a local one.
    Failed(String),
}

pub(super) fn remote_entitled(record: &Record) -> bool {
    record.class == Class::Browser && entitled(record) && record.on_behalf_of.is_none()
}

fn request(session: &str, generation: u64, after: u64) -> serde_json::Value {
    serde_json::json!({
        "version":1,
        "request_id":format!("live-{}", ulid::Ulid::new().to_string().to_ascii_lowercase()),
        "verb":"events",
        "target":{"kind":"execution","session_id":session,"generation":generation},
        "args":{"after":after,"max_events":PAGE_ROWS,"max_text_bytes":PAGE_TEXT_BYTES},
        "deadline":null,
    })
}

pub(super) fn actor(
    state: &super::authority::State,
    record: &Record,
    node: &str,
) -> Option<super::executor_wire::RemoteActorConfig> {
    let current = state.command_record(&record.record_id).ok()?;
    if !remote_entitled(&current)
        || state.node_masked(node)
        || current.policy_generation != record.policy_generation
    {
        return None;
    }
    let super::executor_wire::ApprovalChannelDecisionCarrier::MissionControl {
        issuer,
        subject,
        ..
    } = state.approval_decision_carrier(&record.record_id).ok()??
    else {
        return None;
    };
    Some(super::executor_wire::RemoteActorConfig {
        iss: issuer,
        sub: subject,
    })
}

fn audit(
    state: &super::authority::State,
    record: &Record,
    node: &str,
    request: &serde_json::Value,
    action: &str,
    outcome: &str,
) -> rusqlite::Result<()> {
    state.conn.execute(
        "INSERT INTO audit(at,action,principal,record_id,node,verb,request_id,executor_request_id,outcome)
         VALUES (?1,?2,?3,?4,?5,'events',?6,?6,?7)",
        rusqlite::params![crate::storage::now_epoch_secs(), action, record.principal,
            record.record_id, node, request["request_id"].as_str(), outcome],
    )?;
    Ok(())
}

pub(super) async fn read_remote(
    issuer: &Arc<super::Issuer>,
    record: &Record,
    node: &str,
    session: &str,
    generation: u64,
    after: u64,
    mut cancelled: tokio::sync::watch::Receiver<()>,
) -> (Read, Option<super::executor_wire::RemoteActorConfig>) {
    use super::executor_wire::ExchangeError;
    if cancelled.has_changed().is_err() {
        return (Read::Withdrawn, None);
    }
    let Some(client) = issuer.commands.remote_client() else {
        return (Read::Failed("unreachable".into()), None);
    };
    let request = request(session, generation, after);
    let audit_record = record.clone();
    let audit_node = node.to_owned();
    let audit_request = request.clone();
    let claimed = match issuer
        .run_authority(move |authority| {
            let state = authority.locked()?;
            let Some(claimed) = actor(&state, &audit_record, &audit_node) else {
                return Err(super::authority::AuthorityError::Denied);
            };
            if audit(
                &state,
                &audit_record,
                &audit_node,
                &audit_request,
                "remote_executor_intent",
                "started",
            )
            .is_err()
            {
                return Err(super::authority::AuthorityError::Storage);
            }
            Ok(claimed)
        })
        .await
    {
        Ok(claimed) => claimed,
        Err(super::authority::AuthorityError::Denied) => return (Read::Withdrawn, None),
        Err(_) => return (Read::Failed("unavailable".into()), None),
    };
    let body = serde_json::json!({
        "actor":{"iss":claimed.iss,"sub":claimed.sub,"class":"owner","grant":"live_view"},
        "call":{"request":request},
    });
    let issuer_guard = issuer.clone();
    let record_guard = record.clone();
    let node_guard = node.to_owned();
    let expected = claimed.clone();
    let cancel_guard = cancelled.clone();
    let exchange = tokio::time::timeout(
        READ_BOUND,
        client.executor_guarded_read(node, &body, move || {
            cancel_guard.has_changed().is_ok()
                && issuer_guard.authority.locked().is_ok_and(|state| {
                    actor(&state, &record_guard, &node_guard).as_ref() == Some(&expected)
                })
        }),
    );
    let page = tokio::select! {
        biased;
        _ = cancelled.changed() => Read::Withdrawn,
        reply = exchange => match reply {
            Ok(Ok(bytes)) => decode_remote(&bytes, session, generation, after),
            Ok(Err(ExchangeError::Withdrawn)) => Read::Withdrawn,
            _ => Read::Failed("unreachable".into()),
        },
    };
    let Ok(state) = issuer.authority.locked() else {
        return (Read::Withdrawn, None);
    };
    let current = actor(&state, record, node).as_ref() == Some(&claimed);
    let cancelled = cancelled.has_changed().is_err();
    let page = if current && !cancelled {
        page
    } else {
        Read::Withdrawn
    };
    let outcome = match page {
        Read::Rows { .. } => "ok",
        Read::Withdrawn if cancelled && current => "cancelled",
        Read::Withdrawn => "denied",
        Read::Fenced => "stale_generation",
        Read::Failed(_) => "unavailable",
    };
    if audit(
        &state,
        record,
        node,
        &request,
        "remote_executor_outcome",
        outcome,
    )
    .is_err()
    {
        return (Read::Withdrawn, None);
    }
    let sender = matches!(page, Read::Rows { .. }).then_some(claimed);
    (page, sender)
}

fn decode_remote(bytes: &[u8], session: &str, generation: u64, after: u64) -> Read {
    let Ok(answer) = serde_json::from_slice::<serde_json::Value>(bytes) else {
        return Read::Failed("malformed_reply".into());
    };
    match (answer["forwarded"].as_bool(), answer["code"].as_str()) {
        (Some(false), Some("not_found_or_denied")) => Read::Withdrawn,
        (Some(false), Some("rate_limited")) => Read::Failed("rate_limited".into()),
        (Some(true), None) => {
            let result =
                serde_json::from_value(answer["reply"].clone()).map_err(|_| "malformed_reply");
            match result {
                Ok(Wire::Error { code })
                    if matches!(
                        code.as_str(),
                        "grant_denied" | "caller_qualification_unavailable"
                    ) =>
                {
                    Read::Withdrawn
                }
                _ => check_page(result, session, generation, after),
            }
        }
        _ => Read::Failed("unreachable".into()),
    }
}

/// One bounded page after `after`. Blocking; call from a blocking task.
pub(super) fn read(socket: &Path, session_id: &str, generation: u64, after: u64) -> Read {
    check_page(
        exchange(socket, session_id, generation, after),
        session_id,
        generation,
        after,
    )
}

fn check_page(
    reply: Result<Wire, &'static str>,
    session_id: &str,
    generation: u64,
    after: u64,
) -> Read {
    match reply {
        Ok(Wire::Error { code }) if code == "stale_generation" => Read::Fenced,
        Ok(Wire::Error { code }) => Read::Failed(bounded_code(&code)),
        Ok(Wire::Ok {
            result: Reply { events: Some(page) },
        }) if page.session_id == session_id
            && page.generation == generation
            && page.rows.len() <= usize::from(PAGE_ROWS)
            && page.rows.iter().all(|row| row.text.len() <= ROW_TEXT_BYTES)
            && page.rows.iter().map(|row| row.text.len()).sum::<usize>()
                <= PAGE_TEXT_BYTES as usize
            && page
                .rows
                .iter()
                .try_fold(after, |last, row| (row.cursor > last).then_some(row.cursor))
                .is_some_and(|last| last == page.next_after) =>
        {
            Read::Rows {
                rows: page.rows,
                next_after: page.next_after,
                more: page.more,
            }
        }
        Ok(Wire::Ok { .. }) => Read::Failed("malformed_reply".into()),
        Err(code) => Read::Failed(code.into()),
    }
}

fn bounded_code(code: &str) -> String {
    if code.len() <= 64 && code.bytes().all(|b| b.is_ascii_lowercase() || b == b'_') {
        code.into()
    } else {
        "malformed_reply".into()
    }
}

fn exchange(
    socket: &Path,
    session_id: &str,
    generation: u64,
    after: u64,
) -> Result<Wire, &'static str> {
    use crate::client::caller_attribution as wire;
    let deadline = Instant::now() + READ_BOUND;
    wire::private_socket(socket, crate::client::current_uid()).map_err(|_| "unreachable")?;
    let mut stream = wire::connect(socket, deadline).map_err(|_| "unreachable")?;
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining < Duration::from_micros(1) {
        return Err("unreachable");
    }
    stream
        .set_nonblocking(false)
        .and_then(|()| stream.set_read_timeout(Some(remaining)))
        .and_then(|()| stream.set_write_timeout(Some(remaining)))
        .map_err(|_| "unreachable")?;
    let call = serde_json::json!({"request":request(session_id, generation, after)});
    let mut body = call.to_string().into_bytes();
    body.push(b'\n');
    stream.write_all(&body).map_err(|_| "unreachable")?;
    let mut line = Vec::new();
    BufReader::new(stream)
        .take(MAX_REPLY_BYTES)
        .read_until(b'\n', &mut line)
        .map_err(|_| "unreachable")?;
    if line.last() != Some(&b'\n') {
        return Err("malformed_reply");
    }
    serde_json::from_slice(&line).map_err(|_| "malformed_reply")
}

#[cfg(test)]
pub(crate) mod fake {
    //! A same-UID fake executor lifecycle socket answering `events` from a script.
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    pub(crate) struct FakeExecutor {
        pub socket: PathBuf,
        pub reads: Arc<AtomicUsize>,
        pub writes: Arc<AtomicUsize>,
        /// Rows by cursor for generation `generation`; a different generation is fenced.
        pub rows: Arc<Mutex<Vec<serde_json::Value>>>,
        pub generation: Arc<std::sync::atomic::AtomicU64>,
        _dir: tempfile::TempDir,
    }

    impl FakeExecutor {
        pub(crate) fn start() -> Self {
            use std::os::unix::fs::PermissionsExt;
            let dir = tempfile::tempdir().unwrap();
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
            let socket = dir.path().canonicalize().unwrap().join("lifecycle.sock");
            let listener = UnixListener::bind(&socket).unwrap();
            std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
            let reads = Arc::new(AtomicUsize::new(0));
            let writes = Arc::new(AtomicUsize::new(0));
            let rows = Arc::new(Mutex::new(Vec::<serde_json::Value>::new()));
            let generation = Arc::new(std::sync::atomic::AtomicU64::new(1));
            let (r, w, rs, g) = (
                reads.clone(),
                writes.clone(),
                rows.clone(),
                generation.clone(),
            );
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    let Ok(mut stream) = stream else { return };
                    let mut line = String::new();
                    if BufReader::new(&stream).read_line(&mut line).is_err() {
                        continue;
                    }
                    let call: serde_json::Value = serde_json::from_str(&line).unwrap();
                    let request = &call["request"];
                    let reply = if request["verb"] != "events" {
                        w.fetch_add(1, Ordering::SeqCst);
                        serde_json::json!({"status":"error","code":"grant_denied"})
                    } else {
                        r.fetch_add(1, Ordering::SeqCst);
                        let wanted = request["target"]["generation"].as_u64().unwrap();
                        if wanted != g.load(Ordering::SeqCst) {
                            serde_json::json!({"status":"error","code":"stale_generation"})
                        } else {
                            let after = request["args"]["after"].as_u64().unwrap();
                            let max = request["args"]["max_events"].as_u64().unwrap() as usize;
                            let all = rs.lock().unwrap().clone();
                            let page: Vec<_> = all
                                .iter()
                                .filter(|row| row["cursor"].as_u64().unwrap() > after)
                                .take(max)
                                .cloned()
                                .collect();
                            let next = page
                                .last()
                                .map_or(after, |row| row["cursor"].as_u64().unwrap());
                            serde_json::json!({"status":"ok","result":{"events":{
                                "session_id":request["target"]["session_id"],
                                "generation":wanted,"rows":page,"next_after":next,
                                "more":all.iter().filter(|row| row["cursor"].as_u64().unwrap() > next).count() > 0}}})
                        }
                    };
                    let _ = writeln!(stream, "{reply}");
                }
            });
            Self {
                socket,
                reads,
                writes,
                rows,
                generation,
                _dir: dir,
            }
        }

        pub(crate) fn push(&self, cursor: u64, kind: &str, text: &str) {
            self.rows
                .lock()
                .unwrap()
                .push(serde_json::json!({"cursor":cursor,"kind":kind,"text":text}));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_accepts_only_an_ordered_matching_bounded_page() {
        let fake = fake::FakeExecutor::start();
        fake.push(1, "message", "one");
        fake.push(2, "tool", "Run ls · completed");
        assert_eq!(
            read(&fake.socket, "session-a", 1, 0),
            Read::Rows {
                rows: vec![
                    Row {
                        cursor: 1,
                        kind: Kind::Message,
                        text: "one".into()
                    },
                    Row {
                        cursor: 2,
                        kind: Kind::Tool,
                        text: "Run ls · completed".into()
                    },
                ],
                next_after: 2,
                more: false,
            }
        );
        assert_eq!(read(&fake.socket, "session-a", 2, 0), Read::Fenced);
        fake.push(3, "brand_new_kind", "x");
        assert_eq!(
            read(&fake.socket, "session-a", 1, 2),
            Read::Failed("malformed_reply".into()),
            "an unknown row kind must be refused, not forwarded"
        );
    }

    /// Wire compatibility with a real `xmsg-executor serve`: set XMSG_LIVE_VIEW_SOCKET,
    /// XMSG_LIVE_VIEW_SESSION and XMSG_LIVE_VIEW_GENERATION and run with `--ignored`.
    #[test]
    #[ignore = "needs a running xmsg-executor serve"]
    fn read_pages_a_real_executor() {
        let var = |name| std::env::var(name).unwrap_or_else(|_| panic!("{name} unset"));
        let socket = std::path::PathBuf::from(var("XMSG_LIVE_VIEW_SOCKET"));
        let session = var("XMSG_LIVE_VIEW_SESSION");
        let generation: u64 = var("XMSG_LIVE_VIEW_GENERATION").parse().unwrap();
        let page = read(&socket, &session, generation, 0);
        println!("{page:?}");
        assert!(matches!(page, Read::Rows { .. }), "{page:?}");
        assert_eq!(read(&socket, &session, generation + 1, 0), Read::Fenced);
    }

    #[test]
    fn read_reports_an_absent_executor_as_unreachable_not_empty() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            read(&dir.path().join("missing.sock"), "session-a", 1, 0),
            Read::Failed("unreachable".into())
        );
    }

    #[test]
    fn only_owner_browser_and_native_records_are_entitled() {
        assert!(!entitled_by(Class::Machine, Grants::Owner));
        assert!(!entitled_by(Class::Viewer, Grants::Owner));
        assert!(!entitled_by(
            Class::Delegated,
            Grants::Delegated {
                grant: super::super::authority::DelegatedGrant {
                    holder: "h".into(),
                    verbs: vec!["send".into()],
                    targets: Vec::new(),
                    presenter: None,
                    expires_at: 0,
                    rate: 1,
                    read_scope: None,
                    confirm_verbs: Vec::new(),
                },
            }
        ));
        assert!(entitled_by(Class::Browser, Grants::Owner));
        assert!(entitled_by(Class::Native, Grants::Owner));
        assert!(!entitled_by(
            Class::Machine,
            Grants::Machine {
                name: "m".into(),
                scope: vec![super::super::authority::Scope::Fleet],
                rate: 1,
                permissions: Vec::new(),
            }
        ));
    }

    fn entitled_by(class: Class, grants: Grants) -> bool {
        entitled(&Record {
            record_id: "r".into(),
            class,
            session_id: "s".into(),
            principal: "p".into(),
            on_behalf_of: None,
            parent_record: None,
            grants,
            policy_generation: 0,
            created_at: 0,
            last_used_at: 0,
            idle_expires_at: 0,
            absolute_expires_at: 0,
            revoked: false,
        })
    }
}

#[cfg(test)]
mod gate_r4_probe {
    use super::super::authority::{Class, Grants, Record};
    use super::remote_entitled;

    fn rec(class: Class, grants: Grants, on_behalf_of: Option<&str>) -> Record {
        Record {
            record_id: "r".into(),
            class,
            session_id: "s".into(),
            principal: "p".into(),
            on_behalf_of: on_behalf_of.map(str::to_owned),
            parent_record: None,
            grants,
            policy_generation: 0,
            created_at: 0,
            last_used_at: 0,
            idle_expires_at: 0,
            absolute_expires_at: 0,
            revoked: false,
        }
    }

    #[test]
    fn gate_remote_live_view_is_owner_browser_only() {
        assert!(remote_entitled(&rec(Class::Browser, Grants::Owner, None)));
        assert!(!remote_entitled(&rec(Class::Native, Grants::Owner, None)));
        assert!(!remote_entitled(&rec(Class::Viewer, Grants::Owner, None)));
        assert!(!remote_entitled(&rec(
            Class::Browser,
            Grants::Owner,
            Some("someone")
        )));
        let granted = Grants::Granted {
            preset: None,
            permissions: Vec::new(),
            scope: vec![super::super::authority::Scope::Fleet],
            grant_name: "g".into(),
        };
        assert!(!remote_entitled(&rec(Class::Browser, granted, None)));
    }
}
