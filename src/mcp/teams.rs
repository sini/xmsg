use std::path::Path;
use std::time::Duration;

use serde::Deserialize;
use serde_json::{json, Value};

use super::{attach_codex_meta, CodexMcpMeta, McpConfig};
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

fn exchange(socket: &Path, value: Value, max_reply: usize) -> Result<Vec<u8>, ExchangeError> {
    let mut bytes = serde_json::to_vec(&value).map_err(|_| ExchangeError::MalformedRequest)?;
    bytes.push(b'\n');
    if bytes.len() > MAX_FRAME {
        return Err(ExchangeError::MalformedRequest);
    }
    exchange_line(
        socket,
        &bytes,
        max_reply,
        Duration::from_secs(5),
        || true,
        || {},
    )
}

fn executor_projects_briefs(socket: &Path) -> bool {
    exchange(socket, json!({"teams_capabilities":true}), 4096)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .is_some_and(|reply| {
            reply["status"] == "ok" && reply["result"]["brief_status_projection"] == true
        })
}

pub(super) fn call(config: &McpConfig, name: &str, args: &Value, meta: &CodexMcpMeta) -> Value {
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
        exchange(&config.agent_sock, identity.clone(), 4096)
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
        return remote_call(config, name, &caller, target_node, key, args);
    }
    let Some(socket) = &config.executor_lifecycle_socket else {
        return response("unavailable", "executor_not_configured");
    };

    let request_id = crate::team_brief::scoped_request(&caller.address, key);
    let effect = matches!(name, "spawn" | "stop");
    let uncertain = || {
        if effect {
            response("effect_unknown", "executor_reply_unconfirmed")
        } else {
            response("unavailable", "executor_reply_unconfirmed")
        }
    };
    let executor_call = |command| match exchange(socket, command, MAX_FRAME) {
        Ok(line) => serde_json::from_slice::<Value>(&line).map_err(|_| uncertain()),
        Err(ExchangeError::Unreachable | ExchangeError::Unattested | ExchangeError::Withdrawn) => {
            Err(response("unavailable", "executor_unreachable"))
        }
        Err(ExchangeError::MalformedRequest) => Err(response("refused", "request_too_large")),
        Err(ExchangeError::Ambiguous | ExchangeError::NodeRefused(_)) => Err(uncertain()),
    };
    let initial_message = (name == "spawn").then(|| crate::team_brief::message_id(&request_id));
    let previous = if let Some(id) = &initial_message {
        let lookup = json!({"request":{
            "version":1,"request_id":request_id,"verb":"lookup",
            "args":{"request_id":request_id,"spawn":{
                "team_id":args["team_id"],"brief":args["brief"],"initial_message_id":id,
            }}
        }});
        let reply = match executor_call(lookup) {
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
            let prepared = exchange(&config.agent_sock, prepare, 4096)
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
    let recovered = previous.is_some();
    let project_status_brief = name == "status" && executor_projects_briefs(socket);
    let reply = if let Some(reply) = previous {
        reply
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
        match executor_call(command) {
            Ok(reply) => reply,
            Err(error) => return error,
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
        || receipt["target"] != target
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
            let Ok(line) = exchange(&config.agent_sock, inbox, MAX_FRAME) else {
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
    let line = match exchange(&config.agent_sock, payload, MAX_FRAME) {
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
        let code = reply["code"].as_str().unwrap_or("remote_failed");
        return response("refused", code);
    }
    reply
}
