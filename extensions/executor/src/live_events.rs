//! The live-view read: a bounded, cursor-ordered page of one generation's journaled ACP events,
//! projected to user-visible rows. It writes nothing, so a poll leaves no journal trace.
//!
//! The projection is an allow-list. Agent and user message text, a tool call's ACP kind and
//! status, permission asks, turn ends and steering outcomes become rows. A tool call's `title`
//! is never read: harnesses put raw arguments there (a Bash command, a fetched URL), and a
//! truncated title is not redacted. Reasoning, tool arguments and results, permission options
//! and every other harness field are never read into a row either; an event this file does not
//! know becomes one neutral `unsupported` row.

use crate::{
    control::{ControlReply, ErrorCode},
    journal::{self, Journal},
    protocol::{
        Admission, Authorization, ControlRequest, EventsArgs, EventsPage, LiveKind, LiveRow,
        ObservedEffect, OperationReceipt, Submission, Target, Verb,
    },
};
use rusqlite::{params, TransactionBehavior};
use serde_json::Value;

/// A row's text never exceeds this many bytes, whatever the page budget.
pub(crate) const ROW_TEXT_BYTES: usize = 1024;

fn storage(_: impl std::fmt::Debug) -> ErrorCode {
    ErrorCode::Storage
}

pub(crate) fn bounded(text: &str, limit: usize) -> String {
    if text.len() <= limit {
        return text.to_owned();
    }
    let mut end = limit.saturating_sub('…'.len_utf8());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &text[..end])
}

/// A protocol word the harness chose (an update kind, a tool status), shown only if it is a
/// short lowercase token, so it cannot carry payload text.
fn token(value: Option<&Value>) -> Option<&str> {
    value.and_then(Value::as_str).filter(|v| {
        !v.is_empty()
            && v.len() <= 40
            && v.bytes()
                .all(|b| b.is_ascii_lowercase() || b == b'_' || b == b'-')
    })
}

fn row(kind: LiveKind, text: impl Into<String>) -> (LiveKind, String) {
    (kind, text.into())
}

fn unsupported(kind: Option<&str>) -> (LiveKind, String) {
    match kind {
        Some(kind) => row(
            LiveKind::Unsupported,
            format!("unsupported update ({kind})"),
        ),
        None => row(LiveKind::Unsupported, "unsupported update"),
    }
}

/// Projects one stored `execution_events.event` to a row. Pure, and total over any input.
pub(crate) fn project(stored: &str) -> (LiveKind, String) {
    let Ok(stored) = serde_json::from_str::<Value>(stored) else {
        return unsupported(None);
    };
    let native = &stored["native_event"];
    let update = &native["raw"]["update"];
    let update_kind = token(update.get("sessionUpdate"));
    match native["event"].as_str() {
        Some("content") => {
            let text = (update["content"]["type"] == "text")
                .then(|| update["content"]["text"].as_str())
                .flatten();
            match (update_kind, text) {
                (Some("agent_message_chunk"), Some(text)) => row(LiveKind::Message, text),
                (Some("user_message_chunk"), Some(text)) => row(LiveKind::User, text),
                (Some("agent_thought_chunk"), _) => row(LiveKind::Status, "reasoning (not shown)"),
                (Some("agent_message_chunk" | "user_message_chunk"), None) => {
                    row(LiveKind::Status, "non-text content (not shown)")
                }
                (kind, _) => unsupported(kind),
            }
        }
        Some("tool_update") if matches!(update_kind, Some("tool_call" | "tool_call_update")) => {
            // ACP's closed vocabularies only; `title` is deliberately never read.
            let kind = update["kind"]
                .as_str()
                .filter(|k| {
                    matches!(
                        *k,
                        "read"
                            | "edit"
                            | "delete"
                            | "move"
                            | "search"
                            | "execute"
                            | "think"
                            | "fetch"
                            | "switch_mode"
                            | "other"
                    )
                })
                .unwrap_or("tool");
            let status = update["status"]
                .as_str()
                .filter(|s| matches!(*s, "pending" | "in_progress" | "completed" | "failed"));
            row(
                LiveKind::Tool,
                match status {
                    Some(status) => format!("{kind} · {status}"),
                    None => kind.to_owned(),
                },
            )
        }
        Some("pending_permission") => row(
            LiveKind::Permission,
            "permission requested · decide in Requests",
        ),
        Some("permission_auto_cancelled") => {
            row(LiveKind::Permission, "permission request cancelled")
        }
        Some("prompt_finished") => {
            // An allow-list, not a pass-through: any other reason reads "other".
            let reason = native["stop_reason"]
                .as_str()
                .filter(|r| {
                    matches!(
                        *r,
                        "end_turn" | "max_tokens" | "max_turn_requests" | "refusal" | "cancelled"
                    )
                })
                .unwrap_or("other");
            row(LiveKind::Turn, format!("turn ended ({reason})"))
        }
        Some("steering_outcome") => {
            let outcome = native["outcome"]
                .as_str()
                .filter(|o| matches!(*o, "injected" | "prompt_required"))
                .unwrap_or("unknown");
            row(LiveKind::Turn, format!("steer {outcome}"))
        }
        Some("cancellation_submitted") => row(LiveKind::Turn, "cancellation submitted"),
        Some("initialized") => row(LiveKind::Status, "adapter initialized"),
        Some("session_ready") => row(LiveKind::Status, "session ready"),
        Some("mode_requested" | "mode_observed") => row(LiveKind::Status, "mode reported"),
        Some("model_observed") => row(LiveKind::Status, "model reported"),
        Some("native_child_observed") => row(LiveKind::Status, "child session activity"),
        Some("request_failed") => row(LiveKind::Status, "request failed"),
        Some("unsupported_request") => row(LiveKind::Status, "unsupported request"),
        _ => unsupported(update_kind),
    }
}

impl Journal {
    /// Answers `events` from one read transaction. Local reads use the current `status` grant.
    /// Remote reads use the current `events` grant and caller record.
    pub(crate) fn live_events(
        &mut self,
        principal: &crate::auth::TrustedPrincipal,
        request: &ControlRequest,
        args: &EventsArgs,
    ) -> Result<ControlReply, ErrorCode> {
        let Some(
            target @ Target::Execution {
                session_id,
                generation,
            },
        ) = &request.target
        else {
            return Err(ErrorCode::UnknownTarget);
        };
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(crate::journal::metadata_error)?;
        let configuration = journal::config(&tx)?;
        let current = journal::session(&tx, session_id)?;
        journal::profile(&configuration, &current.2)?;
        if current.0 != *generation {
            return Err(ErrorCode::StaleGeneration);
        }
        let verb = if principal.remote_caller().is_some() {
            crate::caller_admission::require_record_not_revoked(
                &tx,
                crate::caller_policy::REMOTE_RECORD,
                1,
            )?;
            Verb::Events
        } else {
            Verb::Status
        };
        if !journal::has_current_grant(&tx, &configuration, principal.id(), verb, target)? {
            return Err(ErrorCode::GrantDenied);
        }
        let generation_sql = i64::try_from(*generation).map_err(storage)?;
        let after = i64::try_from(args.after).map_err(storage)?;
        let mut query = tx
            .prepare("SELECT cursor,event FROM execution_events WHERE session_id=?1 AND generation=?2 AND cursor>?3 ORDER BY cursor LIMIT ?4")
            .map_err(crate::journal::metadata_error)?;
        let stored = query
            .query_map(
                params![
                    session_id,
                    generation_sql,
                    after,
                    i64::from(args.max_events) + 1
                ],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)),
            )
            .map_err(crate::journal::metadata_error)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(storage)?;
        let limit = ROW_TEXT_BYTES.min(args.max_text_bytes as usize);
        let mut budget = args.max_text_bytes as usize;
        let mut rows = Vec::new();
        let mut more = stored.len() > usize::from(args.max_events);
        for (cursor, event) in stored.into_iter().take(usize::from(args.max_events)) {
            let (kind, text) = project(&event);
            let text = bounded(&text, limit);
            if !rows.is_empty() && text.len() > budget {
                more = true;
                break;
            }
            budget = budget.saturating_sub(text.len());
            rows.push(LiveRow {
                cursor: u64::try_from(cursor).map_err(storage)?,
                kind,
                text,
            });
        }
        let next_after = rows.last().map_or(args.after, |r| r.cursor);
        Ok(ControlReply {
            request_id: request.request_id.clone(),
            replayed: false,
            historical: false,
            receipt: OperationReceipt {
                request_id: request.request_id.clone(),
                target: Some(target.clone()),
                authorization: Authorization::Allowed {
                    policy_revision: configuration.revision.to_string(),
                },
                admission: Admission::NotAdmitted,
                submission: Submission::NotAttempted,
                observed_effect: ObservedEffect::NotObserved,
            },
            dispatch: None,
            lead_address: None,
            initial_message_id: None,
            decision: None,
            pre_launch_failure: None,
            status: None,
            result: None,
            reconnect: None,
            turn_budget_refusal: None,
            list: None,
            handoff_receipt: None,
            choice: None,
            events: Some(EventsPage {
                session_id: session_id.clone(),
                generation: *generation,
                rows,
                next_after,
                more,
            }),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn stored(event: Value) -> String {
        json!({"observed_at":1,"transport_epoch":"e","native_event":event}).to_string()
    }
    fn update(event: &str, update: Value) -> String {
        stored(
            json!({"event":event,"native_session_id":"n","raw":{"sessionId":"n","update":update}}),
        )
    }

    /// `session/update` frames shaped as each supported adapter emits them render through the
    /// same projection; no harness has a branch of its own.
    #[test]
    fn harness_shaped_frames_render_through_one_projection() {
        let harnesses = [
            // claude-agent-acp: text chunk; tool_call with title, kind and rawInput.
            (
                json!({"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"claude says hi"}}),
                json!({"sessionUpdate":"tool_call","toolCallId":"toolu_1","title":"Read file.rs","kind":"read","status":"pending","rawInput":{"file_path":"/secret/claude-raw-input"}}),
                "claude says hi",
                "read · pending",
            ),
            // codex-acp: text chunk; tool_call_update carrying rawOutput and content.
            (
                json!({"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"codex says hi"}}),
                json!({"sessionUpdate":"tool_call_update","toolCallId":"call_1","status":"completed","title":"Run ls","rawOutput":{"stdout":"codex-raw-output"},"content":[{"type":"content","content":{"type":"text","text":"codex-tool-result"}}]}),
                "codex says hi",
                "tool · completed",
            ),
            // agy: text chunk; status-only tool_call_update.
            (
                json!({"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"agy says hi"}}),
                json!({"sessionUpdate":"tool_call_update","toolCallId":"agy-7","status":"failed"}),
                "agy says hi",
                "tool · failed",
            ),
        ];
        for (message, tool, said, shown) in harnesses {
            assert_eq!(
                project(&update("content", message)),
                (LiveKind::Message, said.into())
            );
            let (kind, text) = project(&update("tool_update", tool));
            assert_eq!((kind, text.as_str()), (LiveKind::Tool, shown));
            for raw in [
                "claude-raw-input",
                "codex-raw-output",
                "codex-tool-result",
                "/secret",
                "Read file.rs",
                "Run ls",
            ] {
                assert!(!text.contains(raw), "tool row surfaced a raw field: {text}");
            }
        }
    }

    #[test]
    fn unknown_kinds_render_one_neutral_row_and_hidden_fields_never_surface() {
        assert_eq!(
            project(&stored(
                json!({"event":"unknown_notification","method":"session/update","raw":{"sessionId":"n","update":{"sessionUpdate":"plan","entries":[{"content":"plan-secret"}]}}})
            )),
            (LiveKind::Unsupported, "unsupported update (plan)".into())
        );
        assert_eq!(
            project(&stored(
                json!({"event":"brand_new_event","raw":{"x":"payload-secret"}})
            )),
            (LiveKind::Unsupported, "unsupported update".into())
        );
        assert_eq!(
            project("not json"),
            (LiveKind::Unsupported, "unsupported update".into())
        );
        let kind_payload = stored(
            json!({"event":"unknown_notification","method":"m","raw":{"sessionId":"n","update":{"sessionUpdate":"<b>Not A Token</b>"}}}),
        );
        assert_eq!(
            project(&kind_payload),
            (LiveKind::Unsupported, "unsupported update".into())
        );
        let thought = project(&update(
            "content",
            json!({"sessionUpdate":"agent_thought_chunk","content":{"type":"text","text":"hidden-reasoning"}}),
        ));
        assert_eq!(thought, (LiveKind::Status, "reasoning (not shown)".into()));
        let permission = project(&stored(
            json!({"event":"pending_permission","request_id":1,"native_session_id":"n","turn_id":"t","tool_call_id":"c","options":[{"optionId":"o","name":"option-secret","kind":"allow_once"}],"raw":{"toolCall":{"rawInput":"perm-secret"}},"approval_required_provenance":"unproven"}),
        ));
        assert_eq!(permission.0, LiveKind::Permission);
        assert!(!permission.1.contains("secret"));
        assert_eq!(
            project(&stored(
                json!({"event":"prompt_finished","turn_id":"t","stop_reason":"<script>","quiescence_unproven":false})
            )),
            (LiveKind::Turn, "turn ended (other)".into())
        );
    }

    #[test]
    fn row_text_is_bounded_on_a_char_boundary() {
        let long = "é".repeat(ROW_TEXT_BYTES);
        let text = bounded(&long, ROW_TEXT_BYTES);
        assert!(text.len() <= ROW_TEXT_BYTES && text.ends_with('…'));
    }

    /// A raw Bash title carrying a credential-shaped token never reaches a row, whatever the
    /// tool's kind or status, and an unknown kind or status reads as a neutral word.
    #[test]
    fn a_raw_tool_title_never_reaches_a_row() {
        let secret = "ghp_rawtitleSECRET0123456789abcdefABCDEF";
        for tool in [
            json!({"sessionUpdate":"tool_call","toolCallId":"toolu_9","kind":"execute","status":"pending","title":format!("curl -H 'Authorization: token {secret}' https://x")}),
            json!({"sessionUpdate":"tool_call_update","toolCallId":"toolu_9","status":"completed","title":format!("Fetch https://x/?k={secret}")}),
            json!({"sessionUpdate":"tool_call","kind":format!("execute {secret}"),"status":format!("done {secret}"),"title":secret}),
        ] {
            let (kind, text) = project(&update("tool_update", tool));
            assert_eq!(kind, LiveKind::Tool);
            assert!(!text.contains("ghp_"), "raw title surfaced: {text}");
            assert!(
                ["execute · pending", "tool · completed", "tool"].contains(&text.as_str()),
                "{text}"
            );
        }
    }
}
