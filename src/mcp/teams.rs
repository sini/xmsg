use std::path::Path;
use std::time::Duration;

use serde::Deserialize;
use serde_json::{json, Value};

use super::{attach_codex_meta, CodexMcpMeta, McpConfig};
use crate::backoff::{is_precommit_contention_code, jittered_backoff as backoff_delay};
use crate::mission_control::executor_wire::{exchange_line, ExchangeError};

pub(super) const NAMES: [&str; 4] = ["spawn", "status", "stop", "result"];
const MAX_FRAME: usize = 1024 * 1024;
const MAX_TEXT: usize = 256 * 1024;

pub(super) fn definitions() -> impl Iterator<Item = Value> {
    NAMES.into_iter().map(|name| {
        let mut properties = json!({
            "request_id": {"type":"string","description":"Reuse this key to check an uncertain receipt."},
            "executor": {"type":"string","description":"Target node name. Omit for the configured local executor."}
        });
        let required = if name == "spawn" {
            properties["team_id"] = json!({"type":"string"});
            properties["brief"] = json!({"type":"string"});
            properties["lead"] = json!({
                "type":"string","enum":["self"],"default":"self",
                "description":"Bind the verified calling session as the lead and brief reply recipient. Defaults to self."
            });
            vec!["request_id", "team_id", "brief"]
        } else if name == "status" {
            properties["session_id"] = json!({"type":"string"});
            properties["generation"] = json!({"type":"integer","minimum":1});
            vec!["request_id"]
        } else {
            properties["session_id"] = json!({"type":"string"});
            properties["generation"] = json!({"type":"integer","minimum":1});
            vec!["request_id", "session_id", "generation"]
        };
        let description = match name {
            "spawn" => "Dispatch a teammate with a durable replyable brief. The verified caller is the lead by default.",
            "status" => "Read an exact teammate generation's status and attention",
            "stop" => "Stop an exact teammate generation",
            _ => "Read an exact teammate generation's normalized result",
        };
        // spawn launches a harness that acts beyond the bus; stop ends a running generation.
        let (read_only, destructive, open_world) = match name {
            "spawn" => (false, false, true),
            "stop" => (false, true, false),
            _ => (true, false, false),
        };
        json!({"name": name, "description": description, "inputSchema": {
            "type":"object","properties":properties,"required":required,"additionalProperties":false
        }, "annotations": {
            "readOnlyHint": read_only, "destructiveHint": destructive,
            "idempotentHint": true, "openWorldHint": open_world
        }})
    })
}

#[derive(Deserialize)]
struct Caller {
    status: String,
    address: String,
    node: String,
    executor_launched: bool,
    #[serde(default)]
    team_brief: bool,
}

fn response(status: &str, code: &str) -> Value {
    json!({"status":status,"code":code})
}

fn token(value: &str) -> bool {
    !value.is_empty() && value.len() <= 128 && !value.chars().any(char::is_control)
}

#[derive(Clone, Copy)]
struct ExchangePolicy {
    attempt_timeout: Duration,
    max_attempts: usize,
    backoff_base: Duration,
    backoff_cap: Duration,
}

impl Default for ExchangePolicy {
    fn default() -> Self {
        Self {
            attempt_timeout: Duration::from_secs(5),
            max_attempts: 4,
            backoff_base: Duration::from_millis(100),
            backoff_cap: Duration::from_millis(800),
        }
    }
}

fn jittered_backoff(policy: ExchangePolicy, attempt: usize) -> Duration {
    backoff_delay(policy.backoff_base, policy.backoff_cap, attempt)
}

fn exchange_with_timeout(
    socket: &Path,
    value: Value,
    max_reply: usize,
    timeout: Duration,
) -> Result<Vec<u8>, ExchangeError> {
    let mut bytes = serde_json::to_vec(&value).map_err(|_| ExchangeError::MalformedRequest)?;
    bytes.push(b'\n');
    if bytes.len() > MAX_FRAME {
        return Err(ExchangeError::MalformedRequest);
    }
    exchange_line(socket, &bytes, max_reply, timeout, || true, || {})
}

fn executor_projects_briefs(socket: &Path, timeout: Duration) -> bool {
    exchange_with_timeout(socket, json!({"teams_capabilities":true}), 4096, timeout)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .is_some_and(|reply| {
            reply["status"] == "ok" && reply["result"]["brief_status_projection"] == true
        })
}

pub(super) fn call(config: &McpConfig, name: &str, args: &Value, meta: &CodexMcpMeta) -> Value {
    call_with_policy(config, name, args, meta, ExchangePolicy::default())
}

fn call_with_policy(
    config: &McpConfig,
    name: &str,
    args: &Value,
    meta: &CodexMcpMeta,
    policy: ExchangePolicy,
) -> Value {
    let string = |key| args.get(key).and_then(Value::as_str).filter(|s| token(s));
    let Some(key) = string("request_id") else {
        return response("refused", "invalid_request_id");
    };
    if args.get("executor").is_some() && string("executor").is_none() {
        return response("refused", "invalid_executor");
    }
    if args
        .get("lead")
        .is_some_and(|value| name != "spawn" || value.as_str() != Some("self"))
    {
        return response("refused", "invalid_lead");
    }
    let status_by_request_id =
        name == "status" && args.get("session_id").is_none() && args.get("generation").is_none();
    let (verb, target, parameters) = if name == "spawn" {
        let Some(team) = string("team_id") else {
            return response("refused", "invalid_team");
        };
        let Some(brief) = args["brief"]
            .as_str()
            .filter(|b| !b.is_empty() && b.len() <= MAX_TEXT)
        else {
            return response("refused", "invalid_brief");
        };
        (
            "dispatch",
            json!({"kind":"team","team_id":team}),
            json!({"brief":brief}),
        )
    } else if status_by_request_id {
        ("lookup", Value::Null, json!({}))
    } else {
        let Some((session, generation)) = string("session_id").zip(
            args["generation"]
                .as_u64()
                .filter(|g| *g > 0 && i64::try_from(*g).is_ok()),
        ) else {
            return response("refused", "invalid_execution");
        };
        let parameters = if name == "stop" {
            json!({})
        } else {
            json!({"max_events":64,"max_text_bytes":65536})
        };
        (
            name,
            json!({"kind":"execution","session_id":session,"generation":generation}),
            parameters,
        )
    };

    let mut identity =
        json!({"action":"executor_mcp_caller","schema_version":crate::surface::MCP_SCHEMA_VERSION});
    attach_codex_meta(&mut identity, meta);
    let resolve = || {
        exchange_with_timeout(
            &config.agent_sock,
            identity.clone(),
            4096,
            policy.attempt_timeout,
        )
        .ok()
        .and_then(|line| serde_json::from_slice::<Caller>(&line).ok())
        .filter(|caller| caller.status == "ok")
    };
    let caller = resolve();
    let Some(caller) = caller else {
        return response("unavailable", "caller_unresolved");
    };
    if name == "spawn"
        && (caller.executor_launched || crate::agent::own_executor_launch().is_some())
    {
        return response("refused", "managed_spawn");
    }
    if let Some(target_node) = string("executor").filter(|node| *node != caller.node) {
        return remote_call(
            config,
            name,
            &caller,
            target_node,
            key,
            args,
            policy.attempt_timeout,
        );
    }
    let Some(socket) = &config.executor_lifecycle_socket else {
        return response("unavailable", "executor_not_configured");
    };

    let request_id = crate::team_brief::scoped_request(&caller.address, key);
    let effect = matches!(name, "spawn" | "stop");
    let uncertain = || {
        if effect {
            json!({
                "status": "effect_unknown",
                "code": "executor_reply_unconfirmed",
                "request_id": request_id,
            })
        } else {
            response("unavailable", "executor_reply_unconfirmed")
        }
    };
    let send_once = |command: Value| -> Result<Value, (ExchangeError, Value)> {
        match exchange_with_timeout(socket, command, MAX_FRAME, policy.attempt_timeout) {
            Ok(line) => serde_json::from_slice::<Value>(&line)
                .map_err(|_| (ExchangeError::Ambiguous, uncertain())),
            Err(
                err @ (ExchangeError::Unreachable
                | ExchangeError::Unattested
                | ExchangeError::Withdrawn),
            ) => Err((err, response("unavailable", "executor_unreachable"))),
            Err(err @ ExchangeError::MalformedRequest) => {
                Err((err, response("refused", "request_too_large")))
            }
            Err(err @ (ExchangeError::Ambiguous | ExchangeError::NodeRefused(_))) => {
                Err((err, uncertain()))
            }
        }
    };
    let is_precommit_contention = |reply: &Value| {
        reply["status"] == "error"
            && reply["code"]
                .as_str()
                .is_some_and(is_precommit_contention_code)
    };
    let send_precommit = |command: Value| -> Result<Value, (ExchangeError, Value)> {
        let attempts = policy.max_attempts.max(1);
        for attempt in 1..=attempts {
            match send_once(command.clone()) {
                Ok(reply) if is_precommit_contention(&reply) && attempt < attempts => {
                    std::thread::sleep(jittered_backoff(policy, attempt));
                }
                other => return other,
            }
        }
        unreachable!("loop returns on final attempt")
    };
    let send_idempotent = |command: Value| -> Result<Value, Value> {
        let attempts = policy.max_attempts.max(1);
        for attempt in 1..=attempts {
            match send_once(command.clone()) {
                Ok(reply) if is_precommit_contention(&reply) && attempt < attempts => {
                    std::thread::sleep(jittered_backoff(policy, attempt));
                }
                Ok(reply) => return Ok(reply),
                Err((ExchangeError::Ambiguous, err_resp)) => {
                    if attempt == attempts {
                        return Err(err_resp);
                    }
                    std::thread::sleep(jittered_backoff(policy, attempt));
                }
                Err((_, err_resp)) => return Err(err_resp),
            }
        }
        Err(uncertain())
    };
    let initial_message = (name == "spawn").then(|| crate::team_brief::message_id(&request_id));
    let previous = if let Some(id) = &initial_message {
        let lookup = json!({"request":{
            "version":1,"request_id":request_id,"verb":"lookup",
            "args":{"request_id":request_id,"spawn":{
                "team_id":args["team_id"],"brief":args["brief"],"initial_message_id":id,
            }}
        }});
        let reply = match send_idempotent(lookup) {
            Ok(reply) => reply,
            Err(error) => return error,
        };
        if reply["status"] == "error" && reply["code"] == "not_found" {
            if !caller.team_brief {
                return response("refused", "replyable_brief_unsupported");
            }
            let mut prepare = json!({
                "action":"executor_brief_prepare","schema_version":crate::surface::MCP_SCHEMA_VERSION,
                "key":key,"team":args["team_id"],"brief":args["brief"],
            });
            attach_codex_meta(&mut prepare, meta);
            let prepared =
                exchange_with_timeout(&config.agent_sock, prepare, 4096, policy.attempt_timeout)
                    .ok()
                    .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok());
            if prepared
                .as_ref()
                .is_some_and(|reply| reply["error"] == "conflict")
            {
                return response("refused", "request_conflict");
            }
            if !prepared
                .as_ref()
                .is_some_and(|reply| reply["status"] == "ok" && reply["message_id"] == *id)
            {
                return response("refused", "executor_brief_not_prepared");
            }
            None
        } else {
            Some(reply)
        }
    } else {
        None
    };
    let mut recovered = previous.is_some();
    let project_status_brief = name == "status"
        && !status_by_request_id
        && executor_projects_briefs(socket, policy.attempt_timeout);
    let reply = if let Some(reply) = previous {
        reply
    } else if status_by_request_id {
        let lookup = json!({"request":{
            "version":1,"request_id":request_id,"verb":"lookup",
            "args":{"request_id":request_id}
        }});
        match send_idempotent(lookup) {
            Ok(reply) => reply,
            Err(error) => return error,
        }
    } else {
        let mut command = json!({"request":{
            "version":1,"request_id":request_id,"verb":verb,"target":target,"args":parameters
        }});
        if let Some(id) = &initial_message {
            command["lead_address"] = json!(caller.address);
            command["request"]["args"]["requested"] =
                json!({"initial_message":id,"replyable_brief_required":true});
        } else if project_status_brief {
            command["lead_address"] = json!(caller.address);
        }
        if name == "spawn" {
            match send_precommit(command) {
                Ok(reply) => reply,
                Err((ExchangeError::Ambiguous, _)) => {
                    // Resolve an ambiguous spawn by polling lookup with the same request_id;
                    // never replay dispatch.
                    let lookup = json!({"request":{
                        "version":1,"request_id":request_id,"verb":"lookup",
                        "args":{"request_id":request_id,"spawn":{
                            "team_id":args["team_id"],"brief":args["brief"],
                            "initial_message_id":initial_message.as_deref().unwrap_or_default(),
                        }}
                    }});
                    let attempts = policy.max_attempts.max(1);
                    let mut resolved = None;
                    for attempt in 1..=attempts {
                        std::thread::sleep(jittered_backoff(policy, attempt));
                        match send_once(lookup.clone()) {
                            Ok(reply)
                                if reply["status"] == "error" && reply["code"] == "not_found" =>
                            {
                                if attempt == attempts {
                                    return uncertain();
                                }
                            }
                            Ok(reply) => {
                                recovered = true;
                                resolved = Some(reply);
                                break;
                            }
                            Err((ExchangeError::Ambiguous, _)) => {
                                if attempt == attempts {
                                    return uncertain();
                                }
                            }
                            Err((_, err_resp)) => return err_resp,
                        }
                    }
                    let Some(reply) = resolved else {
                        return uncertain();
                    };
                    reply
                }
                Err((_, error)) => return error,
            }
        } else if name == "status" {
            match send_idempotent(command) {
                Ok(reply) => reply,
                Err(error) => return error,
            }
        } else {
            match send_precommit(command) {
                Ok(reply) => reply,
                Err((_, error)) => return error,
            }
        }
    };
    if reply["status"] == "error" {
        let Some(code) = reply["code"].as_str().filter(|code| {
            !code.is_empty()
                && code.len() <= 80
                && code.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
        }) else {
            return uncertain();
        };
        if name == "spawn" && code == "malformed_frame" {
            return response("refused", "replyable_brief_unsupported");
        }
        return response("refused", code);
    }
    let result = &reply["result"];
    let receipt = &result["receipt"];
    if reply["status"] != "ok"
        || result["request_id"] != request_id
        || receipt["request_id"] != request_id
        || (!status_by_request_id && receipt["target"] != target)
        || (status_by_request_id && !receipt["target"].is_object())
    {
        return uncertain();
    }
    let mut output = json!({
        "status":"ok","receipt":receipt,"replayed":result["replayed"],"historical":result["historical"]
    });
    if receipt["authorization"]["state"] == "denied" {
        output["status"] = json!("refused");
        output["code"] = receipt["authorization"]["code"].clone();
    }
    if let (Some(session), Some(generation)) = (
        result["dispatch"]["session_id"].as_str(),
        receipt["admission"]["generation"].as_u64(),
    ) {
        output["execution"] = json!({
            "executor":caller.node,"session_id":session,"generation":generation
        });
    }
    if name == "spawn" && output["status"] == "ok" {
        if output.get("execution").is_none()
            || (recovered && (result["replayed"] != true || result["historical"] != true))
        {
            return uncertain();
        }
        match result["initial_message_id"].as_str() {
            Some(id) if Some(id) == initial_message.as_deref() => {
                output["initial_message_id"] = json!(id);
                output["initial_brief_state"] = json!("recorded");
            }
            None if recovered && result["initial_message_id"].is_null() => {
                output["initial_brief_state"] = json!("legacy_unbound");
            }
            _ => return uncertain(),
        }
    }
    if let Some(address) = result["lead_address"].as_str() {
        let live = if result["replayed"] == true {
            resolve().is_some_and(|current| current.address == address)
        } else {
            caller.address == address
        };
        output["lead"] = json!({"address":address,"state":if live {"live"} else {"stale"}});
    }
    if let Some(status) = result["status"].as_object() {
        let mut status = status.clone();
        status.remove("attach");
        if project_status_brief && output["status"] == "ok" {
            if let Some(id) = result["initial_message_id"]
                .as_str()
                .filter(|id| crate::team_brief::is_message(id))
            {
                status.insert("initial_message_id".into(), json!(id));
            }
        }
        output["status_report"] = Value::Object(status);
    }
    if let Some(failure) = result["pre_launch_failure"].as_object() {
        let mut failure = failure.clone();
        failure.remove("detail");
        output["pre_launch_failure"] = Value::Object(failure);
    }
    if let Some(result) = result["result"].as_object() {
        let mut result = result.clone();
        if let Some(replacement) = result.get_mut("replacement") {
            // The owner receipt cannot prove which MCP caller authored the earlier brief.
            *replacement = json!({
                "from_generation":replacement["from_generation"],
                "to_generation":replacement["to_generation"],
                "reason":replacement["reason"],
            });
        }
        output["result"] = Value::Object(result);
    }
    output
}

fn remote_call(
    config: &McpConfig,
    name: &str,
    caller: &Caller,
    target_node: &str,
    key: &str,
    args: &Value,
    timeout: Duration,
) -> Value {
    let string = |k| args.get(k).and_then(Value::as_str).filter(|s| token(s));
    let request_id = crate::team_brief::scoped_request(&caller.address, key);
    let payload = match name {
        "spawn" => {
            let Some(team) = string("team_id") else {
                return response("refused", "invalid_team");
            };
            let Some(brief) = args["brief"]
                .as_str()
                .filter(|b| !b.is_empty() && b.len() <= MAX_TEXT)
            else {
                return response("refused", "invalid_brief");
            };
            let lead_address = (args.get("lead").and_then(Value::as_str) == Some("self"))
                .then(|| caller.address.clone());
            json!({
                "action": "remote_session_launch_create",
                "schema_version": crate::surface::MCP_SCHEMA_VERSION,
                "target_node": target_node,
                "operation_id": request_id,
                "template_id": team,
                "brief": brief,
                "lead_address": lead_address,
            })
        }
        "status" => {
            let Some((session, generation)) = string("session_id").zip(
                args["generation"]
                    .as_u64()
                    .filter(|g| *g > 0 && i64::try_from(*g).is_ok()),
            ) else {
                return response("refused", "invalid_execution");
            };
            json!({
                "action": "remote_session_get_execution",
                "schema_version": crate::surface::MCP_SCHEMA_VERSION,
                "target_node": target_node,
                "session_id": session,
                "generation": generation,
            })
        }
        "result" => {
            let Some((session, _generation)) = string("session_id").zip(
                args["generation"]
                    .as_u64()
                    .filter(|g| *g > 0 && i64::try_from(*g).is_ok()),
            ) else {
                return response("refused", "invalid_execution");
            };
            let from_addr = format!("{session}@{target_node}");
            let inbox = json!({
                "action": "inbox",
                "schema_version": crate::surface::MCP_SCHEMA_VERSION,
                "limit": 50,
            });
            let Ok(line) = exchange_with_timeout(&config.agent_sock, inbox, MAX_FRAME, timeout)
            else {
                return response("unavailable", "daemon_unreachable");
            };
            let Ok(reply) = serde_json::from_slice::<Value>(&line) else {
                return response("unavailable", "daemon_reply_invalid");
            };
            let items: Vec<Value> = reply["messages"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter(|m| m["from"].as_str() == Some(from_addr.as_str()))
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();
            return json!({
                "status": "ok",
                "execution": {"executor": target_node, "session_id": session},
                "messages": items,
            });
        }
        _ => return response("refused", "unsupported"),
    };

    let effect = name == "spawn";
    let line = match exchange_with_timeout(&config.agent_sock, payload, MAX_FRAME, timeout) {
        Ok(line) => line,
        Err(ExchangeError::Unreachable | ExchangeError::Unattested | ExchangeError::Withdrawn) => {
            return response("unavailable", "daemon_unreachable");
        }
        Err(_) => {
            return if effect {
                response("effect_unknown", "executor_reply_unconfirmed")
            } else {
                response("unavailable", "executor_reply_unconfirmed")
            };
        }
    };
    let Ok(reply) = serde_json::from_slice::<Value>(&line) else {
        return response("unavailable", "daemon_reply_invalid");
    };
    if reply["status"] == "error" {
        let code = match reply["code"].as_str() {
            Some(code) => code,
            None if reply["error"] == "no_listener" => "no_listener",
            None if reply["error"] == "not_found" => "not_found",
            None => "remote_failed",
        };
        return response("refused", code);
    }
    reply
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    use std::sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    };

    fn test_policy() -> ExchangePolicy {
        ExchangePolicy {
            attempt_timeout: Duration::from_millis(80),
            max_attempts: 4,
            backoff_base: Duration::from_millis(15),
            backoff_cap: Duration::from_millis(40),
        }
    }

    fn bind_private_socket(path: &Path) -> UnixListener {
        let listener = UnixListener::bind(path).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        listener
    }

    fn spawn_fake_agent(sock: &Path) -> std::thread::JoinHandle<()> {
        let listener = bind_private_socket(sock);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    continue;
                }
                let req: Value = serde_json::from_str(&line).unwrap();
                let resp = match req["action"].as_str() {
                    Some("executor_mcp_caller") => json!({
                        "status": "ok",
                        "address": "lead@sini.local",
                        "node": "sini.local",
                        "executor_launched": false,
                        "team_brief": true,
                    }),
                    Some("executor_brief_prepare") => {
                        let key = req["key"].as_str().unwrap();
                        let scoped = crate::team_brief::scoped_request("lead@sini.local", key);
                        json!({
                            "status": "ok",
                            "message_id": crate::team_brief::message_id(&scoped),
                        })
                    }
                    _ => json!({"status": "error", "code": "shutdown"}),
                };
                if req["action"] == "shutdown" {
                    let _ = writeln!(stream, "{resp}");
                    break;
                }
                let _ = writeln!(stream, "{resp}");
            }
        })
    }

    fn committed_receipt(request_id: &str, initial_msg: &str) -> Value {
        json!({
            "status": "ok",
            "result": {
                "request_id": request_id,
                "replayed": true,
                "historical": true,
                "initial_message_id": initial_msg,
                "dispatch": {"session_id": "s-1"},
                "receipt": {
                    "request_id": request_id,
                    "target": {"kind": "team", "team_id": "worker"},
                    "authorization": {"state": "allowed"},
                    "admission": {"generation": 1},
                },
            }
        })
    }

    fn spawn_fake_executor(
        sock: &Path,
        dispatch_delay: Duration,
        commit_immediately: bool,
    ) -> (
        Arc<AtomicUsize>,
        Arc<AtomicBool>,
        std::thread::JoinHandle<()>,
    ) {
        let listener = bind_private_socket(sock);
        let dispatch_count = Arc::new(AtomicUsize::new(0));
        let committed = Arc::new(AtomicBool::new(false));
        let dc = Arc::clone(&dispatch_count);
        let cm = Arc::clone(&committed);
        let handle = std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let dc = Arc::clone(&dc);
                let cm = Arc::clone(&cm);
                std::thread::spawn(move || {
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        return;
                    }
                    let req: Value = serde_json::from_str(&line).unwrap();
                    if req["action"] == "shutdown" {
                        return;
                    }
                    let verb = req["request"]["verb"].as_str().unwrap_or_default();
                    let request_id = req["request"]["request_id"]
                        .as_str()
                        .unwrap_or_default()
                        .to_owned();
                    let initial_msg = crate::team_brief::message_id(&request_id);
                    match verb {
                        "lookup" => {
                            let resp = if cm.load(Ordering::SeqCst) {
                                committed_receipt(&request_id, &initial_msg)
                            } else {
                                json!({"status": "error", "code": "not_found"})
                            };
                            let _ = writeln!(stream, "{resp}");
                        }
                        "dispatch" => {
                            dc.fetch_add(1, Ordering::SeqCst);
                            if commit_immediately {
                                cm.store(true, Ordering::SeqCst);
                            }
                            std::thread::sleep(dispatch_delay);
                            let _ = writeln!(
                                stream,
                                "{}",
                                committed_receipt(&request_id, &initial_msg)
                            );
                        }
                        _ => {
                            let _ = writeln!(
                                stream,
                                "{}",
                                json!({"status": "error", "code": "unsupported"})
                            );
                        }
                    }
                });
            }
        });
        (dispatch_count, committed, handle)
    }

    fn test_config(dir: &Path) -> McpConfig {
        let dir = dir.canonicalize().unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut config = McpConfig::new(Vec::new(), String::new());
        config.agent_sock = dir.join("agent.sock");
        config.executor_lifecycle_socket = Some(dir.join("executor.sock"));
        config
    }

    #[test]
    fn forced_contention_resolves_ambiguous_spawn_by_lookup_with_one_dispatch() {
        let dir = tempfile::tempdir().unwrap();
        let config = test_config(dir.path());
        let _agent = spawn_fake_agent(&config.agent_sock);
        let exec_sock = config.executor_lifecycle_socket.as_ref().unwrap();
        let (dispatch_count, _committed, _exec) =
            spawn_fake_executor(exec_sock, Duration::from_millis(200), true);

        let out = call_with_policy(
            &config,
            "spawn",
            &json!({"request_id": "req-1", "team_id": "worker", "brief": "do work"}),
            &CodexMcpMeta::default(),
            test_policy(),
        );
        assert_eq!(out["status"], "ok", "{out}");
        assert_eq!(out["execution"]["session_id"], "s-1", "{out}");
        assert_eq!(dispatch_count.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn never_arriving_reply_returns_effect_unknown_with_request_id_and_one_dispatch() {
        let dir = tempfile::tempdir().unwrap();
        let config = test_config(dir.path());
        let _agent = spawn_fake_agent(&config.agent_sock);
        let exec_sock = config.executor_lifecycle_socket.as_ref().unwrap();
        let (dispatch_count, _committed, _exec) =
            spawn_fake_executor(exec_sock, Duration::from_millis(200), false);

        let out = call_with_policy(
            &config,
            "spawn",
            &json!({"request_id": "req-2", "team_id": "worker", "brief": "do work"}),
            &CodexMcpMeta::default(),
            test_policy(),
        );
        assert_eq!(out["status"], "effect_unknown", "{out}");
        assert_eq!(out["code"], "executor_reply_unconfirmed", "{out}");
        assert!(out["request_id"].as_str().is_some(), "{out}");
        assert_eq!(dispatch_count.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn effect_unknown_then_late_commit_recovers_via_status_by_request_id() {
        let dir = tempfile::tempdir().unwrap();
        let config = test_config(dir.path());
        let _agent = spawn_fake_agent(&config.agent_sock);
        let exec_sock = config.executor_lifecycle_socket.as_ref().unwrap();
        let (dispatch_count, committed, _exec) =
            spawn_fake_executor(exec_sock, Duration::from_millis(200), false);

        let first = call_with_policy(
            &config,
            "spawn",
            &json!({"request_id": "req-3", "team_id": "worker", "brief": "do work"}),
            &CodexMcpMeta::default(),
            test_policy(),
        );
        assert_eq!(first["status"], "effect_unknown", "{first}");
        assert_eq!(dispatch_count.load(Ordering::SeqCst), 1);

        // Executor commits late, after the initial bounded recovery window ended.
        committed.store(true, Ordering::SeqCst);

        let recovered = call_with_policy(
            &config,
            "status",
            &json!({"request_id": "req-3"}),
            &CodexMcpMeta::default(),
            test_policy(),
        );
        assert_eq!(recovered["status"], "ok", "{recovered}");
        assert_eq!(recovered["execution"]["session_id"], "s-1", "{recovered}");
        assert_eq!(dispatch_count.load(Ordering::SeqCst), 1);
    }
}
