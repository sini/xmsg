//! Scripted `claude-agent-acp` 0.108.0 JSON-RPC peer for Claude Code 2.1.327 compaction.
use serde_json::{json, Value};
use std::{
    cell::RefCell,
    io::{BufRead, BufReader, Write},
    os::unix::net::UnixStream,
    thread,
    time::Duration,
};

const BOUND: Duration = Duration::from_secs(10);
const CONFORMANCE_0_108_0: &str =
    include_str!("../../fixtures/conformance/claude-acp-0.108.0-auto-without-bypass.json");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ClaudeScript {
    ManualBoundary,
    NoopSuccess,
    AutoBoundary,
    OtherSessionBoundary,
    CompactNotAdvertised,
    LostResponse,
}

fn send_line(writer: &mut UnixStream, frame: &Value) {
    writeln!(writer, "{frame}").unwrap();
}

fn read_json(reader: &mut BufReader<UnixStream>) -> Option<Value> {
    let mut line = String::new();
    let n = reader.read_line(&mut line).unwrap();
    if n == 0 {
        return None;
    }
    Some(serde_json::from_str(&line).unwrap())
}

fn serve(stream: UnixStream, script: ClaudeScript) -> usize {
    stream.set_read_timeout(Some(BOUND)).unwrap();
    stream.set_write_timeout(Some(BOUND)).unwrap();
    let mut writer = stream.try_clone().unwrap();
    let mut reader = BufReader::new(stream);
    let fixture: Value = serde_json::from_str(CONFORMANCE_0_108_0).unwrap();
    let mut prompt_count = 0usize;

    while let Some(req) = read_json(&mut reader) {
        let id = req.get("id").cloned();
        let method = req["method"].as_str().unwrap_or("");
        match method {
            "initialize" => {
                send_line(
                    &mut writer,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "protocolVersion": 1,
                            "agentInfo": {"name": "claude-agent-acp", "version": "0.108.0"},
                            "agentCapabilities": {
                                "loadSession": true,
                                "promptCapabilities": {"embeddedContext": true, "image": true}
                            }
                        }
                    }),
                );
            }
            "session/new" => {
                let mut result = fixture["arms"]["flag_false"]["session_new_result"].clone();
                result["sessionId"] = json!("thread");
                send_line(
                    &mut writer,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": result
                    }),
                );
                let commands = if script == ClaudeScript::CompactNotAdvertised {
                    json!([
                        {"name": "help", "description": "Show help"},
                        {"name": "clear", "description": "Clear conversation"}
                    ])
                } else {
                    json!([
                        {"name": "help", "description": "Show help"},
                        {"name": "compact", "description": "Compact conversation history"}
                    ])
                };
                send_line(
                    &mut writer,
                    &json!({
                        "jsonrpc": "2.0",
                        "method": "session/update",
                        "params": {
                            "sessionId": "thread",
                            "update": {
                                "sessionUpdate": "available_commands_update",
                                "availableCommands": commands
                            }
                        }
                    }),
                );
            }
            "session/set_mode" => {
                let mode_id = req["params"]["modeId"].clone();
                send_line(
                    &mut writer,
                    &json!({"jsonrpc": "2.0", "id": id, "result": {}}),
                );
                send_line(
                    &mut writer,
                    &json!({
                        "jsonrpc": "2.0",
                        "method": "session/update",
                        "params": {
                            "sessionId": "thread",
                            "update": {
                                "sessionUpdate": "current_mode_update",
                                "currentModeId": mode_id
                            }
                        }
                    }),
                );
            }
            "session/set_config_option" => {
                let value = req["params"]["value"].clone();
                send_line(
                    &mut writer,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "configOptions": [{
                                "id": "model",
                                "type": "select",
                                "currentValue": value,
                                "options": [{"value": "sonnet", "name": "Sonnet"}]
                            }]
                        }
                    }),
                );
            }
            "session/prompt" => {
                prompt_count += 1;
                assert_eq!(req["params"]["sessionId"], "thread");
                assert_eq!(
                    req["params"]["prompt"],
                    json!([{"type": "text", "text": "/compact"}])
                );
                if script == ClaudeScript::LostResponse {
                    writer.shutdown(std::net::Shutdown::Write).unwrap();
                    let mut extra = String::new();
                    assert_eq!(
                        reader.read_line(&mut extra).unwrap(),
                        0,
                        "unexpected resend after lost response"
                    );
                    return prompt_count;
                }
                let updates: Vec<Value> = match script {
                    ClaudeScript::ManualBoundary => vec![
                        json!({
                            "jsonrpc": "2.0",
                            "method": "session/update",
                            "params": {
                                "sessionId": "thread",
                                "update": {
                                    "sessionUpdate": "tool_call",
                                    "toolCallId": "compact-uuid-1",
                                    "title": "Compact conversation",
                                    "kind": "think",
                                    "status": "in_progress",
                                    "_meta": {"claudeCode": {"toolName": "compact"}}
                                }
                            }
                        }),
                        json!({
                            "jsonrpc": "2.0",
                            "method": "session/update",
                            "params": {
                                "sessionId": "thread",
                                "update": {
                                    "sessionUpdate": "tool_call_update",
                                    "toolCallId": "compact-uuid-1",
                                    "status": "completed",
                                    "_meta": {"claudeCode": {"toolName": "compact"}}
                                }
                            },
                        }),
                        json!({
                            "jsonrpc": "2.0",
                            "method": "session/update",
                            "params": {
                                "sessionId": "thread",
                                "update": {
                                    "sessionUpdate": "tool_call_update",
                                    "toolCallId": "compact-uuid-1",
                                    "rawOutput": {
                                        "trigger": "manual",
                                        "preTokens": 12000,
                                        "postTokens": 4200,
                                        "durationMs": 310
                                    },
                                    "_meta": {"claudeCode": {"toolName": "compact"}}
                                }
                            },
                        }),
                    ],
                    ClaudeScript::NoopSuccess => vec![json!({
                        "jsonrpc": "2.0",
                        "method": "session/update",
                        "params": {
                            "sessionId": "thread",
                            "update": {
                                "sessionUpdate": "agent_message_chunk",
                                "content": {"type": "text", "text": "Not enough messages to compact."}
                            }
                        }
                    })],
                    ClaudeScript::AutoBoundary => vec![json!({
                        "jsonrpc": "2.0",
                        "method": "session/update",
                        "params": {
                            "sessionId": "thread",
                            "update": {
                                "sessionUpdate": "tool_call_update",
                                "toolCallId": "compact-auto-1",
                                "status": "completed",
                                "rawOutput": {
                                    "trigger": "automatic",
                                    "preTokens": 18000,
                                    "postTokens": 6000
                                },
                                "_meta": {"claudeCode": {"toolName": "compact"}}
                            }
                        },
                    })],
                    ClaudeScript::OtherSessionBoundary => vec![json!({
                        "jsonrpc": "2.0",
                        "method": "session/update",
                        "params": {
                            "sessionId": "other-session",
                            "update": {
                                "sessionUpdate": "tool_call_update",
                                "toolCallId": "compact-other-1",
                                "status": "completed",
                                "rawOutput": {
                                    "trigger": "manual",
                                    "preTokens": 12000,
                                    "postTokens": 4200
                                },
                                "_meta": {"claudeCode": {"toolName": "compact"}}
                            }
                        },
                    })],
                    ClaudeScript::CompactNotAdvertised | ClaudeScript::LostResponse => {
                        unreachable!()
                    }
                };
                for u in updates {
                    send_line(&mut writer, &u);
                }
                send_line(
                    &mut writer,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {"stopReason": "end_turn"}
                    }),
                );
            }
            _ => panic!("unexpected ACP method: {method}"),
        }
    }
    prompt_count
}

pub(crate) struct ClaudePeer {
    stream: RefCell<BufReader<UnixStream>>,
    server: thread::JoinHandle<usize>,
}

impl ClaudePeer {
    pub(crate) fn new(script: ClaudeScript) -> Self {
        let (client, server) = UnixStream::pair().unwrap();
        client.set_read_timeout(Some(BOUND)).unwrap();
        client.set_write_timeout(Some(BOUND)).unwrap();
        let server = thread::spawn(move || serve(server, script));
        Self {
            stream: RefCell::new(BufReader::new(client)),
            server,
        }
    }

    pub(crate) fn send_frame(&self, frame: &crate::framing::Frame) {
        let line = serde_json::to_string(frame).unwrap();
        let mut reader = self.stream.borrow_mut();
        writeln!(reader.get_mut(), "{line}").unwrap();
    }

    pub(crate) fn read(&self) -> Option<Value> {
        read_json(&mut self.stream.borrow_mut())
    }

    pub(crate) fn finish(self) -> usize {
        drop(self.stream);
        self.server.join().unwrap()
    }
}
