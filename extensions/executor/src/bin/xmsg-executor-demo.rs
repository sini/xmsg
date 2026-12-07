use std::{
    io::{self, BufRead, Read, Write},
    process::ExitCode,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

use serde_json::{json, Value};

const SESSION: &str = "demo-session";
const APPROVAL: &str = "demo-permission";
const MODE: &str = "review";
const MODEL: &str = "demo-v1";
const MAX_FRAME: u64 = 128 * 1024;
static STOPPING: AtomicBool = AtomicBool::new(false);

extern "C" fn stop(_: libc::c_int) {
    STOPPING.store(true, Ordering::Relaxed);
}

fn terminal() -> io::Result<()> {
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = stop as *const () as libc::sighandler_t;
    unsafe { libc::sigemptyset(&mut action.sa_mask) };
    for signal in [libc::SIGINT, libc::SIGTERM] {
        if unsafe { libc::sigaction(signal, &action, std::ptr::null_mut()) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    let expires = Instant::now() + Duration::from_secs(120);
    let stdout = io::stdout();
    writeln!(stdout.lock(), "Mission Control demo ready")?;
    while !STOPPING.load(Ordering::Relaxed) && Instant::now() < expires {
        std::thread::sleep(Duration::from_millis(25));
    }
    writeln!(stdout.lock(), "Mission Control demo stopped")
}

fn frame(out: &mut impl Write, value: &Value) -> io::Result<()> {
    serde_json::to_writer(&mut *out, value)?;
    out.write_all(b"\n")?;
    out.flush()
}

fn result(out: &mut impl Write, id: &Value, value: Value) -> io::Result<()> {
    frame(out, &json!({"jsonrpc":"2.0","id":id,"result":value}))
}

fn config() -> Value {
    json!({
        "configOptions":[
            {"id":"model","type":"select","currentValue":MODEL},
            {"id":"mode","type":"select","currentValue":MODE}
        ]
    })
}

fn acp(mut input: impl BufRead, mut out: impl Write) -> io::Result<()> {
    let mut pending = None;
    let mut first_prompt = true;
    let mut line = Vec::new();
    for _ in 0..128 {
        line.clear();
        let read = (&mut input)
            .take(MAX_FRAME + 1)
            .read_until(b'\n', &mut line)?;
        if read == 0 {
            return Ok(());
        }
        if read as u64 > MAX_FRAME || line.last() != Some(&b'\n') {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let call: Value = serde_json::from_slice(&line)?;
        if call["jsonrpc"] != "2.0" {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let id = &call["id"];
        if !id.is_null() && !id.is_u64() && id != APPROVAL {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let params = &call["params"];
        let matched = params["sessionId"] == SESSION;
        let value = match call["method"].as_str() {
            Some("initialize") => {
                json!({"protocolVersion":1,"agentCapabilities":{"sessionCapabilities":{"close":{}}}})
            }
            Some("session/new") if params["mcpServers"] == json!([]) => {
                json!({"sessionId":SESSION})
            }
            Some("session/set_mode") if matched && params["modeId"] == MODE => {
                frame(
                    &mut out,
                    &json!({"jsonrpc":"2.0","method":"session/update","params":{
                        "sessionId":SESSION,"update":{"sessionUpdate":"config_option_update","configOptions":config()["configOptions"]}
                    }}),
                )?;
                json!({})
            }
            Some("session/set_config_option")
                if matched && params["configId"] == "model" && params["value"] == MODEL =>
            {
                config()
            }
            Some("session/prompt") if matched && pending.is_none() => {
                if std::mem::take(&mut first_prompt)
                    && params["prompt"] == json!([{"type":"text","text":"demo approval"}])
                {
                    pending = Some(id.clone());
                    frame(
                        &mut out,
                        &json!({"jsonrpc":"2.0","id":APPROVAL,"method":"session/request_permission","params":{
                            "sessionId":SESSION,
                            "toolCall":{"toolCallId":"demo-noop","title":"Demo no-op","kind":"other"},
                            "options":[
                                {"optionId":"once","name":"Allow once","kind":"allow_once"},
                                {"optionId":"reject","name":"Reject once","kind":"reject_once"}
                            ]
                        }}),
                    )?;
                    continue;
                }
                frame(
                    &mut out,
                    &json!({"jsonrpc":"2.0","method":"session/update","params":{
                        "sessionId":SESSION,"update":{"sessionUpdate":"agent_message_chunk",
                        "content":{"type":"text","text":"Mission Control demo. No operation performed."}}
                    }}),
                )?;
                json!({"stopReason":"end_turn"})
            }
            None if id == APPROVAL && pending.is_some() => {
                if let Some(prompt) = pending.take() {
                    frame(
                        &mut out,
                        &json!({"jsonrpc":"2.0","method":"session/update","params":{
                            "sessionId":SESSION,"update":{"sessionUpdate":"agent_message_chunk",
                            "content":{"type":"text","text":"Demo review completed. No operation performed."}}
                        }}),
                    )?;
                    result(&mut out, &prompt, json!({"stopReason":"end_turn"}))?;
                }
                continue;
            }
            Some("session/cancel") if matched => {
                if let Some(prompt) = pending.take() {
                    result(&mut out, &prompt, json!({"stopReason":"cancelled"}))?;
                }
                continue;
            }
            Some("session/close") if matched => {
                result(&mut out, id, json!({}))?;
                return Ok(());
            }
            _ if !id.is_null() => {
                frame(
                    &mut out,
                    &json!({"jsonrpc":"2.0","id":id,"error":{"code":-32601,"message":"Unsupported demo request"}}),
                )?;
                continue;
            }
            _ => continue,
        };
        result(&mut out, id, value)?;
    }
    Err(io::ErrorKind::InvalidData.into())
}

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let mode = args.next();
    if args.next().is_some() {
        return ExitCode::FAILURE;
    }
    let result = match mode.as_deref().and_then(std::ffi::OsStr::to_str) {
        Some("tmux") => terminal(),
        Some("acp") => acp(io::stdin().lock(), io::stdout().lock()),
        _ => return ExitCode::FAILURE,
    };
    if result.is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
