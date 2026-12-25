use super::{agent_attempt, attach_codex_meta, CodexMcpMeta};
use serde_json::{json, Value};
use std::path::Path;
use std::time::Duration;

fn error(code: &str, detail: &str) -> Value {
    json!({"status":"error", "error":code, "detail":detail})
}

pub(super) fn probe(socket: &Path, meta: &CodexMcpMeta) -> Result<(), Value> {
    let mut query =
        json!({"action":"capabilities","schema_version":crate::surface::MCP_SCHEMA_VERSION});
    attach_codex_meta(&mut query, meta);
    match agent_attempt(socket, &query, Duration::from_secs(2), None) {
        Ok(reply)
            if reply["status"] == "ok"
                && reply["capabilities"].as_array().is_some_and(|items| {
                    items.iter().any(|v| v == crate::client::CAP_LABEL_V2)
                }) =>
        {
            Ok(())
        }
        Err(failure) => match failure.frame {
            Some(reply)
                if matches!(
                    reply["error"].as_str(),
                    Some("denied" | "unattested" | "stale_registration" | "unavailable")
                ) =>
            {
                Err(*reply)
            }
            None => Err(error("unavailable", &failure.detail)),
            _ => Err(error(
                "unsupported",
                "The daemon does not support label_v2.",
            )),
        },
        _ => Err(error(
            "unsupported",
            "The daemon does not offer label_v2 to this caller.",
        )),
    }
}

pub fn request(
    socket: &Path,
    meta: &CodexMcpMeta,
    write: Option<(&str, Option<u64>, &str)>,
) -> Value {
    let mut frame =
        json!({"schema_version":crate::surface::MCP_SCHEMA_VERSION, "action":"label_show"});
    if let Some((label, revision, id)) = write {
        if !crate::labels::valid(label) {
            return error(
                "invalid",
                "Expected a canonical instance label of 1 to 64 characters.",
            );
        }
        frame["action"] = json!("label");
        frame["label"] = json!(label);
        frame["operation_id"] = json!(id);
        if let Some(revision) = revision {
            frame["expected_revision"] = json!(revision);
        }
    }
    if let Err(refusal) = probe(socket, meta) {
        return refusal;
    }
    attach_codex_meta(&mut frame, meta);
    let unknown = || {
        if let Some((_, _, id)) = write {
            let mut result = error("outcome_unknown", "The daemon did not confirm the label change. Check with xmsg label show before acting again.");
            result["operation_id"] = json!(id);
            result
        } else {
            error(
                "unavailable",
                "The daemon did not confirm the current label.",
            )
        }
    };
    match agent_attempt(socket, &frame, Duration::from_secs(10), None) {
        Ok(reply)
            if reply["status"] == "ok"
                && reply["address"]
                    .as_str()
                    .is_some_and(|value| !value.is_empty())
                && reply["label"].is_string()
                && write.is_none_or(|(label, _, _)| reply["label"] == label)
                && matches!(
                    reply["source"].as_str(),
                    Some("owner" | "launch" | "self" | "copy" | "cwd" | "legacy")
                )
                && (write.is_none() || reply["source"] == "self")
                && reply["revision"].is_u64()
                && reply["changed"].is_boolean() =>
        {
            reply
        }
        Ok(_) => unknown(),
        Err(failure) => match failure.frame {
            Some(reply) if reply["error"].is_string() && reply["detail"].is_string() => *reply,
            Some(_) => unknown(),
            None if failure.unconfirmed => unknown(),
            None => error("unavailable", &failure.detail),
        },
    }
}

pub(super) fn call(
    socket: &Path,
    meta: &CodexMcpMeta,
    args: &Value,
    operation_id: Option<&str>,
) -> Value {
    let reply = match (args["label"].as_str(), args.get("expected_revision")) {
        (Some(label), revision) if revision.is_none_or(Value::is_u64) => {
            let generated;
            let id = match operation_id {
                Some(id) => id,
                None => {
                    generated = ulid::Ulid::new().to_string();
                    &generated
                }
            };
            request(
                socket,
                meta,
                Some((label, revision.and_then(Value::as_u64), id)),
            )
        }
        _ => error(
            "invalid",
            "Expected a string label and an optional unsigned integer expected_revision.",
        ),
    };
    json!({"isError":reply["status"] != "ok","structuredContent":reply,
        "content":[{"type":"text","text":reply.to_string()}]})
}
