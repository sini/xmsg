//! Scripted stream-json peer for manager-owned Claude Code 2.1.354 compaction.
use serde_json::{json, Value};
use std::{
    cell::RefCell,
    io::{BufRead, BufReader, Write},
    os::unix::net::UnixStream,
    sync::mpsc,
    thread,
    time::Duration,
};

const BOUND: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ClaudeScript {
    ManualBoundary,
    ManualBoundaryWithHook,
    SuccessNoBoundary,
    AutoBoundary,
    BoundaryBeforeSubmit,
    LostEcho,
}

fn send_line(writer: &mut UnixStream, frame: &Value) {
    writeln!(writer, "{frame}").unwrap();
}

fn serve(
    stream: UnixStream,
    script: ClaudeScript,
    gate: mpsc::Receiver<()>,
) -> (usize, Vec<Value>) {
    stream.set_read_timeout(Some(BOUND)).unwrap();
    stream.set_write_timeout(Some(BOUND)).unwrap();
    let mut writer = stream.try_clone().unwrap();
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let n = reader.read_line(&mut line).unwrap();
    assert!(n > 0);
    let req: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(req["type"], "user");
    assert_eq!(req["message"]["role"], "user");
    assert_eq!(req["message"]["content"], "/compact");

    if script == ClaudeScript::LostEcho {
        return (1, vec![]);
    }

    let echo = json!({
        "type": "user",
        "uuid": "u-compact-1",
        "session_id": "thread",
        "message": {"role": "user", "content": "/compact"}
    });
    let frames = match script {
        ClaudeScript::ManualBoundary => vec![
            echo.clone(),
            json!({
                "type": "system",
                "subtype": "compact_boundary",
                "uuid": "b-manual-1",
                "session_id": "thread",
                "compact_metadata": {"trigger": "manual", "pre_tokens": 12000},
                "emittedAtMs": 100010
            }),
            json!({
                "type": "result",
                "subtype": "success",
                "session_id": "thread",
                "is_error": false
            }),
        ],
        ClaudeScript::ManualBoundaryWithHook => vec![
            echo.clone(),
            json!({
                "type": "system",
                "subtype": "compact_boundary",
                "uuid": "b-manual-2",
                "session_id": "thread",
                "compact_metadata": {"trigger": "manual", "pre_tokens": 14000},
                "emittedAtMs": 100020
            }),
            json!({
                "type": "system",
                "subtype": "hook_response",
                "hook_event_name": "PostCompact",
                "session_id": "thread",
                "trigger": "manual"
            }),
            json!({
                "type": "result",
                "subtype": "success",
                "session_id": "thread",
                "is_error": false
            }),
        ],
        ClaudeScript::SuccessNoBoundary => vec![
            echo.clone(),
            json!({
                "type": "result",
                "subtype": "success",
                "session_id": "thread",
                "is_error": false,
                "result": "Not enough messages to compact."
            }),
        ],
        ClaudeScript::AutoBoundary => vec![
            echo.clone(),
            json!({
                "type": "system",
                "subtype": "compact_boundary",
                "uuid": "b-auto-1",
                "session_id": "thread",
                "compact_metadata": {"trigger": "auto", "pre_tokens": 900000},
                "emittedAtMs": 100030
            }),
            json!({
                "type": "result",
                "subtype": "success",
                "session_id": "thread",
                "is_error": false
            }),
        ],
        ClaudeScript::BoundaryBeforeSubmit => vec![
            json!({
                "type": "system",
                "subtype": "compact_boundary",
                "uuid": "b-prior-1",
                "session_id": "thread",
                "compact_metadata": {"trigger": "manual", "pre_tokens": 8000},
                "emittedAtMs": 99990
            }),
            echo.clone(),
            json!({
                "type": "result",
                "subtype": "success",
                "session_id": "thread",
                "is_error": false
            }),
        ],
        ClaudeScript::LostEcho => unreachable!(),
    };

    // Emit the --replay-user-messages echo immediately for scripts where echo precedes or follows.
    if script != ClaudeScript::BoundaryBeforeSubmit {
        send_line(&mut writer, &echo);
    } else {
        send_line(&mut writer, &frames[0]);
        send_line(&mut writer, &echo);
    }
    gate.recv_timeout(BOUND).expect("release claude frames");
    let start_idx = if script == ClaudeScript::BoundaryBeforeSubmit {
        2
    } else {
        1
    };
    for frame in &frames[start_idx..] {
        send_line(&mut writer, frame);
    }
    writer.shutdown(std::net::Shutdown::Write).unwrap();
    let mut extra = String::new();
    assert_eq!(
        reader.read_line(&mut extra).unwrap(),
        0,
        "unexpected resend"
    );
    (1, vec![])
}

pub(crate) struct ClaudePeer {
    stream: RefCell<BufReader<UnixStream>>,
    gate: mpsc::Sender<()>,
    server: thread::JoinHandle<(usize, Vec<Value>)>,
}

impl ClaudePeer {
    pub(crate) fn new(script: ClaudeScript) -> Self {
        let (client, server) = UnixStream::pair().unwrap();
        client.set_read_timeout(Some(BOUND)).unwrap();
        client.set_write_timeout(Some(BOUND)).unwrap();
        let (gate, wait) = mpsc::channel();
        let server = thread::spawn(move || serve(server, script, wait));
        Self {
            stream: RefCell::new(BufReader::new(client)),
            gate,
            server,
        }
    }

    pub(crate) fn submit(&self) {
        let msg = json!({
            "type": "user",
            "message": {"role": "user", "content": crate::journal::compaction::history::CLAUDE_COMPACT_COMMAND}
        });
        let mut reader = self.stream.borrow_mut();
        writeln!(reader.get_mut(), "{msg}").unwrap();
    }

    pub(crate) fn read(&self) -> Option<Value> {
        let mut line = String::new();
        let n = self.stream.borrow_mut().read_line(&mut line).unwrap();
        if n == 0 {
            return None;
        }
        Some(serde_json::from_str(&line).unwrap())
    }

    pub(crate) fn release(&self) {
        self.gate.send(()).unwrap();
    }

    pub(crate) fn finish(self) -> (usize, Vec<Value>) {
        drop(self.stream);
        self.server.join().unwrap()
    }
}
