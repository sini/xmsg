//! Batched text reads: one origin's captured message bodies and exact replies in one request.
//!
//! `POST /fed/v2/observe/texts` answers each item under the same peer admission, `targets` rule
//! and capture opt-in as the single-id `message` and `reply` reads, in request order. An item
//! carries `seq` for a reply (exactly that reply of `message_id`) and omits it for a body.

use serde::{Deserialize, Serialize};

use crate::message_body::ExportMessageBody;
use crate::observe_export::ExportReplyItem;

/// Items in one request: a browser page of text rows.
pub const MAX_ITEMS: usize = 100;
/// Request body bound: `MAX_ITEMS` ids of at most 256 bytes each, plus framing.
pub const REQUEST_BYTES: usize = 40 * 1024;
/// Response bound. Items past it answer `deferred` and are asked again in a later request.
pub const RESPONSE_BYTES: usize = 1024 * 1024;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, Hash)]
#[serde(deny_unknown_fields)]
pub struct TextQuery {
    pub message_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<crate::recipient_body::Receipt>,
}

impl TextQuery {
    pub fn valid(&self) -> bool {
        !self.message_id.is_empty()
            && self.message_id.len() <= 256
            && self.message_id.bytes().all(|b| b.is_ascii_graphic())
            && self.seq.is_none_or(|seq| seq >= 1)
            && self
                .receipt
                .as_ref()
                .is_none_or(|receipt| self.seq.is_none() && receipt.valid())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TextsRequest {
    pub v: u8,
    pub items: Vec<TextQuery>,
}

impl TextsRequest {
    pub fn valid(&self) -> bool {
        self.v == 2
            && !self.items.is_empty()
            && self.items.len() <= MAX_ITEMS
            && self.items.iter().all(TextQuery::valid)
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TextStatus {
    /// Read: `body` or `reply` holds the text, or is absent when none is retained.
    Ok,
    /// Refused for this item.
    Denied,
    /// This node does not retain message bodies.
    CaptureDisabled,
    Unavailable,
    /// Not read in this request: the response or time budget ran out first.
    Deferred,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TextResult {
    pub message_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq: Option<i64>,
    pub status: TextStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<ExportMessageBody>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply: Option<ExportReplyItem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoints: Option<(String, String)>,
}

impl TextResult {
    pub fn status(query: &TextQuery, status: TextStatus) -> Self {
        Self {
            message_id: query.message_id.clone(),
            seq: query.seq,
            status,
            body: None,
            reply: None,
            endpoints: None,
        }
    }

    /// The answer belongs to `query` and carries only the text its kind allows.
    pub fn answers(&self, query: &TextQuery) -> bool {
        self.message_id == query.message_id
            && self.seq == query.seq
            && (self.status != TextStatus::CaptureDisabled || query.seq.is_none())
            && (self.status == TextStatus::Ok
                || (self.body.is_none() && self.reply.is_none() && self.endpoints.is_none()))
            && query.receipt.as_ref().is_none_or(|receipt| {
                self.status != TextStatus::Ok
                    || (self.body.is_some()
                        && self.endpoints.as_ref().is_some_and(|(from, to)| {
                            from == &receipt.sender && to == &receipt.recipient
                        }))
            })
            && match query.seq {
                None => self.reply.is_none(),
                Some(seq) => {
                    self.body.is_none() && self.reply.as_ref().is_none_or(|r| r.seq == seq)
                }
            }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TextsResponse {
    pub v: u8,
    pub node: String,
    pub items: Vec<TextResult>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{to_bytes, Body};
    use axum::http::Request;
    use serde_json::{json, Value};
    use std::sync::Arc;
    use tower::ServiceExt;

    async fn post(transcript: bool, body: &Value) -> (u16, Value, Arc<crate::fed::FedState>) {
        let fed = source(transcript);
        {
            let db = fed.db.lock().unwrap();
            crate::message_body::install(&db, Some(86_400)).unwrap();
            let now = crate::storage::now_epoch_secs();
            crate::message_body::capture(&db, "m-body", "the body", now).unwrap();
            if let Some(items) = body["items"].as_array() {
                let text = "x".repeat(crate::message_body::MAX_MESSAGE_BODY_BYTES);
                for id in items
                    .iter()
                    .filter_map(|item| item["message_id"].as_str())
                    .filter(|id| id.starts_with("m-large-"))
                {
                    crate::message_body::capture(&db, id, &text, now).unwrap();
                }
            }
            crate::storage::insert_message(
                &db,
                &crate::storage::MessageRecord {
                    id: "m-sent".into(),
                    created_at: now,
                    session_id: "to@forward.node".into(),
                    from_name: "from@forward.node".into(),
                    bytes: 4,
                    outcome: "delivered".into(),
                    recipient_harness: "codex".into(),
                    return_harness: Some("codex".into()),
                    return_session_id: Some("from@forward.node".into()),
                    thread_id: "t-1".into(),
                    return_host: None,
                },
            )
            .unwrap();
            for text in ["first reply", "second reply"] {
                crate::storage::insert_reply(&db, "m-sent", "replier-1", text, None, None).unwrap();
            }
        }
        let response = request(&fed, "POST", "/fed/v2/observe/texts", body).await;
        (response.0, response.1, fed)
    }

    fn source(transcript: bool) -> Arc<crate::fed::FedState> {
        let entry = json!({"collector":{"address":"127.0.0.1:1",
            "pin":format!("sha256:{}", "a".repeat(64)),"allow":["observe"],
            "observe_transcript":transcript}});
        let peers = Arc::new(crate::fed::PeersMap::load_from_json(&entry.to_string()).unwrap());
        crate::executor_forward::tests::state(peers)
    }

    async fn request(
        fed: &Arc<crate::fed::FedState>,
        method: &str,
        uri: &str,
        body: &Value,
    ) -> (u16, Value) {
        let router = crate::observe_fed::router(fed.clone());
        let peers = fed.current_peers();
        let config = peers.get_peer_config("collector").unwrap();
        let peer = Arc::new(crate::fed::AuthenticatedPeer {
            leaf_authority: crate::fed::LeafAuthority {
                pin: config.pin.clone().unwrap(),
                uris: vec![],
                not_after: i64::MAX,
                mode: crate::fed::AdmissionMode::Pin,
            },
            name: config.name.clone(),
            pin: config.pin.clone().unwrap(),
            uri: None,
            certificate_has_uri: false,
            user: "fixture".into(),
            remote_ip: "127.0.0.1".parse().unwrap(),
        });
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json")
            .extension(peer)
            .extension(crate::observe_fed::TlsAdmission { peers, config })
            .body(Body::from(serde_json::to_vec(body).unwrap()))
            .unwrap();
        let response = router.oneshot(request).await.unwrap();
        let status = response.status().as_u16();
        let bytes = to_bytes(response.into_body(), 2 * RESPONSE_BYTES)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn recipient_route_requires_current_transcript_peer_and_audit() {
        let fed = source(true);
        let proc_root = std::path::Path::new(crate::process::LIVE_PROC_ROOT);
        let pid = std::process::id();
        let start: i64 = crate::process::starttime(proc_root, pid)
            .unwrap()
            .parse()
            .unwrap();
        let boot = crate::process_identity::boot_id_for_proc_root(proc_root).unwrap();
        let receipt = {
            let db = fed.db.lock().unwrap();
            crate::message_body::install(&db, Some(3600)).unwrap();
            crate::recipient_body::install(&db, true).unwrap();
            db.execute(
                "INSERT OR REPLACE INTO session_activity_meta VALUES (1, ?1, 1)",
                ["0123456789abcdef0123456789abcdef"],
            )
            .unwrap();
            db.execute(
                "INSERT INTO session_activity
                 (address,harness,incarnation,owner_pid,owner_started_at,owner_boot_id,
                  state,open_correlations,changed_at,fresh_at)
                 VALUES ('worker','codex',1,?1,?2,?3,'idle','[]',1,1)",
                rusqlite::params![pid, start, boot],
            )
            .unwrap();
            let receipt = crate::recipient_body::bind(
                &db,
                proc_root,
                "from@gateway".into(),
                "worker@forward.node".into(),
                pid,
            )
            .unwrap()
            .unwrap();
            crate::recipient_body::capture(
                &db,
                proc_root,
                "inbound",
                &receipt,
                "synthetic receipt text",
            )
            .unwrap();
            receipt
        };
        let uri = "/fed/v2/observe/texts";
        let query = json!({"v":2,"items":[{"message_id":"inbound","receipt":receipt}]});
        let (status, body) = request(&fed, "POST", uri, &query).await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["items"][0]["body"]["text"], "synthetic receipt text");
        let replace_peer = |transcript| {
            let entry = json!({"collector":{"address":"127.0.0.1:1",
                "pin":format!("sha256:{}", "a".repeat(64)),"allow":["observe"],
                "observe_transcript":transcript}});
            fed.fixture_replace_initial_peers(Arc::new(
                crate::fed::PeersMap::load_from_json(&entry.to_string()).unwrap(),
            ));
        };
        replace_peer(false);
        let (status, body) = request(&fed, "POST", uri, &query).await;
        assert_eq!(status, 403, "{body}");
        assert!(!body.to_string().contains("synthetic receipt text"));
        replace_peer(true);

        {
            let db = fed.db.lock().unwrap();
            let route: String = db.query_row(
                "SELECT route FROM message_body_audit WHERE message_id='inbound' AND disposition='released'",
                [], |row| row.get(0),
            ).unwrap();
            assert_eq!(route, "recipient");
            db.execute_batch("ALTER TABLE message_body_audit RENAME TO disabled_audit")
                .unwrap();
        }
        let (status, body) = request(&fed, "POST", uri, &query).await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["items"][0]["status"], "unavailable");
        assert!(body["items"][0]["body"].is_null());
    }

    #[tokio::test]
    async fn one_batch_spends_one_text_token_and_keeps_projection_independent() {
        let mut fed = source(true);
        Arc::get_mut(&mut fed).unwrap().rate_limiter =
            Arc::new(crate::fed::RateLimiter::new(2, 2).with_observe_text_limit(3));
        let page = json!({"v":2,"items":[{"message_id":"first"},{"message_id":"second"}]});
        let project = "/fed/v2/observe/snapshot?v=2";
        let texts = "/fed/v2/observe/texts";
        assert_eq!(request(&fed, "GET", project, &Value::Null).await.0, 200);
        assert_eq!(request(&fed, "POST", texts, &page).await.0, 200);
        assert_eq!(request(&fed, "GET", project, &Value::Null).await.0, 200);
        assert_eq!(request(&fed, "GET", project, &Value::Null).await.0, 429);

        for _ in 0..2 {
            let (status, body) = request(&fed, "POST", texts, &page).await;
            assert_eq!(status, 200, "{body}");
            assert_eq!(body["items"].as_array().unwrap().len(), 2);
        }
        assert_eq!(request(&fed, "POST", texts, &page).await.0, 429);
    }

    /// One request answers bodies and exact replies in request order, under the single reads'
    /// audit; a peer without the transcript opt-in and an oversized request are refused whole.
    #[tokio::test]
    async fn real_large_bodies_fit_the_wire_bound_and_defer_the_rest() {
        let items: Vec<_> = (0..MAX_ITEMS)
            .map(|i| json!({"message_id":format!("m-large-{i}")}))
            .collect();
        let (status, body, _) = post(true, &json!({"v":2,"items":items})).await;
        assert_eq!(status, 200);
        assert!(serde_json::to_vec(&body).unwrap().len() <= RESPONSE_BYTES);
        let result: TextsResponse = serde_json::from_value(body).unwrap();
        assert_eq!(result.items.len(), MAX_ITEMS);
        assert!(result.items[0].body.is_some());
        assert!(result
            .items
            .iter()
            .any(|item| item.status == TextStatus::Deferred));
    }

    #[tokio::test]
    async fn one_request_answers_bodies_and_exact_replies_in_order() {
        let items = json!({"v":2,"items":[
            {"message_id":"m-body"},
            {"message_id":"m-none"},
            {"message_id":"m-sent","seq":2},
            {"message_id":"m-sent","seq":99},
        ]});
        let (status, body, fed) = post(true, &items).await;
        assert_eq!(status, 200, "{body}");
        let response: TextsResponse = serde_json::from_value(body).unwrap();
        assert_eq!(response.node, "forward.node");
        let got: Vec<_> = response
            .items
            .iter()
            .map(|r| {
                (
                    r.status,
                    r.body.as_ref().map(|b| b.text.as_str()),
                    r.reply.as_ref().map(|r| (r.seq, r.text.as_str())),
                )
            })
            .collect();
        assert_eq!(
            got,
            [
                (TextStatus::Ok, Some("the body"), None),
                (TextStatus::Ok, None, None),
                (TextStatus::Ok, None, Some((2, "second reply"))),
                (TextStatus::Ok, None, None),
            ]
        );
        let audited: i64 = fed
            .db
            .lock()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM message_body_audit", [], |r| r.get(0))
            .unwrap();
        assert_eq!(
            audited, 2,
            "each body item writes the single read's audit row"
        );

        let (status, _, _) = post(false, &items).await;
        assert_eq!(status, 403);
        let many: Vec<Value> = (0..=MAX_ITEMS)
            .map(|i| json!({"message_id":format!("m-{i}")}))
            .collect();
        let (status, _, _) = post(true, &json!({"v":2,"items":many})).await;
        assert_eq!(status, 400);
    }

    #[test]
    fn requests_are_bounded_and_answers_are_matched() {
        let body = TextQuery {
            receipt: None,
            message_id: "m-1".into(),
            seq: None,
        };
        let reply = TextQuery {
            receipt: None,
            message_id: "m-1".into(),
            seq: Some(2),
        };
        assert!(TextsRequest {
            v: 2,
            items: vec![body.clone(), reply.clone()]
        }
        .valid());
        assert!(!TextsRequest {
            v: 2,
            items: vec![body.clone(); MAX_ITEMS + 1]
        }
        .valid());
        assert!(!TextsRequest {
            v: 2,
            items: Vec::new()
        }
        .valid());
        assert!(!TextQuery {
            receipt: None,
            message_id: "m 1".into(),
            seq: None
        }
        .valid());
        assert!(!TextQuery {
            receipt: None,
            message_id: "m".into(),
            seq: Some(0)
        }
        .valid());
        let item = ExportReplyItem {
            seq: 2,
            message_id: "m-1".into(),
            created_at: 1,
            replier_session_id: "s".into(),
            text: "t".into(),
            truncated: false,
        };
        let mut ok = TextResult::status(&reply, TextStatus::Ok);
        ok.reply = Some(item.clone());
        assert!(ok.answers(&reply));
        assert!(!ok.answers(&body));
        let mut other = ok.clone();
        other.reply = Some(ExportReplyItem { seq: 3, ..item });
        assert!(!other.answers(&reply));
        let mut refused = TextResult::status(&reply, TextStatus::Unavailable);
        assert!(refused.answers(&reply));
        refused.reply = ok.reply;
        assert!(!refused.answers(&reply));
    }
}
