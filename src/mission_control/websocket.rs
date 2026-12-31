use std::collections::{BTreeMap, HashSet};
use std::future::poll_fn;
use std::net::TcpStream;
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

pub(crate) const REMOTE_LIVE_POLL_INTERVAL: Duration = Duration::from_secs(2);

use base64::{engine::general_purpose::STANDARD, Engine};
use futures_util::{FutureExt, Sink, SinkExt, StreamExt};
use hyper::{header, Method, Request, StatusCode};
use serde_json::{json, Value};
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;
use tokio_tungstenite::{
    tungstenite::{
        handshake::derive_accept_key,
        protocol::{
            frame::{
                coding::{CloseCode, Data, OpCode},
                Frame as RawFrame,
            },
            CloseFrame, Role, WebSocketConfig,
        },
        Error, Message,
    },
    WebSocketStream,
};

use super::admission::{self, Refusal, Route};
use super::authority::{Invalidation, InvalidationReason, Record, Scope};
use super::budgets::{Mode, Slot};
use super::cursor::Partition;
use super::hub::{Frozen, Reset, Sequenced};
use super::protocol::Projection;
use super::request::{self, Code, Request as ClientMessage};
use super::transport::{
    grants, partition_for_client, project_executor_delta, project_executor_view, SnapshotMessage,
};
use super::upstream::ReadHub;
use super::writer::SessionWriter;
use super::{response, Issuer, WebResponse};

const PATH: &str = "/v1/mission-control/session";
const PROTOCOL: &str = "xmsg.mission-control.v1";

pub(super) const SERVER_CAPABILITIES: &[&str] = &[
    "public_roster",
    "observe",
    "activity",
    "attention_no_listener",
    "attention_tools_denied",
    "executor",
    "commands",
    "label_manage_v2",
    "approval_review_detail_v1",
    "decision_decider_v1",
    "send",
    "send_attribution",
    "destination_receipts",
    "history_watch",
    "reply_transport_ids",
    "read_continuity",
    "endpoint_transcript_page",
    "endpoint_custom_title",
    "endpoint_session_metadata",
    "session_history_v1",
    #[cfg(feature = "mc-contracts")]
    "decision_history_v1",
    "live_view",
    "pane_view",
    "transcript",
    "harness_transcript",
    "harness_transcript_tail",
    "harness_live_history",
    "harness_live",
    "harness_live_errors",
    "harness_live_lane",
    "harness_live_claude",
    "harness_live_timestamps",
    "message_body",
    "text_batch",
    "body_capture_reasons",
    "recipient_body",
];

type Socket = WebSocketStream<hyper_util::rt::TokioIo<hyper::upgrade::Upgraded>>;

struct Subscription {
    scope: Scope,
    partition: Partition,
    seq: u64,
    viewer_seq: u64,
    replay_through: Option<u64>,
    masked: HashSet<String>,
    send_attribution: bool,
    reply_transport_ids: bool,
    continuity_pending: bool,
    read_continuity: bool,
    endpoint_pages: bool,
    endpoint_custom_title: bool,
    endpoint_session_metadata: bool,
}

pub(crate) fn is_session(path: &str) -> bool {
    path == PATH
}

pub(crate) async fn upgrade(
    issuer: &Arc<Issuer>,
    hub: Arc<ReadHub>,
    mut req: Request<hyper::body::Incoming>,
    abort: Option<TcpStream>,
) -> WebResponse {
    match accept(issuer, &hub, &mut req, abort).await {
        Ok((record, writer, accepted, slot)) => {
            let upgrade = hyper::upgrade::on(&mut req);
            let issuer = issuer.clone();
            tokio::spawn(async move {
                let _slot = slot;
                if let Ok(Ok(stream)) = tokio::time::timeout(
                    Duration::from_millis(writer.limits.hello_timeout_ms),
                    upgrade,
                )
                .await
                {
                    session(issuer, hub, record, writer, stream).await;
                }
            });
            accepted
        }
        Err(error) => response(
            error.status,
            "text/plain",
            "Mission Control upgrade refused\n",
        ),
    }
}

async fn accept(
    issuer: &Issuer,
    hub: &ReadHub,
    req: &mut Request<hyper::body::Incoming>,
    abort: Option<TcpStream>,
) -> Result<(Record, SessionWriter, WebResponse, Slot), Refusal> {
    let hdr = req.headers();
    let single = |name: header::HeaderName| {
        let mut values = hdr.get_all(name).iter();
        let first = values.next().and_then(|value| value.to_str().ok());
        first.filter(|_| values.next().is_none())
    };
    if req.method() != Method::GET
        || req.uri().query().is_some()
        || single(header::SEC_WEBSOCKET_VERSION) != Some("13")
        || single(header::SEC_WEBSOCKET_PROTOCOL) != Some(PROTOCOL)
        || !single(header::UPGRADE).is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
        || !single(header::CONNECTION).is_some_and(|v| {
            v.split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
        })
    {
        return Err(Refusal::INVALID);
    }
    let key = single(header::SEC_WEBSOCKET_KEY).ok_or(Refusal::INVALID)?;
    if key.len() != 24 || !STANDARD.decode(key).is_ok_and(|bytes| bytes.len() == 16) {
        return Err(Refusal::INVALID);
    }
    let record = admission::authenticate(issuer, Route::Upgrade, hdr).await?;
    let slot = hub
        .budgets
        .take(&record, Mode::Upgrade, &issuer.config.session_limits)?;
    let writer = SessionWriter::register(
        issuer,
        &record,
        abort.ok_or(Refusal::UNAVAILABLE)?,
        Duration::from_secs(issuer.config.session_limits.lease_max_secs),
    )
    .await?;
    let accepted = hyper::Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(header::UPGRADE, "websocket")
        .header(header::CONNECTION, "Upgrade")
        .header(header::SEC_WEBSOCKET_PROTOCOL, PROTOCOL)
        .header(
            header::SEC_WEBSOCKET_ACCEPT,
            derive_accept_key(key.as_bytes()),
        )
        .body(http_body_util::Full::default())
        .map_err(|_| Refusal::UNAVAILABLE)?;
    Ok((record, writer, accepted, slot))
}

async fn session(
    issuer: Arc<Issuer>,
    hub: Arc<ReadHub>,
    record: Record,
    mut writer: SessionWriter,
    stream: hyper::upgrade::Upgraded,
) {
    let limits = writer.limits.clone();
    let config = WebSocketConfig::default()
        .max_frame_size(Some(limits.max_client_frame_bytes))
        .max_message_size(Some(limits.max_client_message_bytes))
        .write_buffer_size(0)
        .max_write_buffer_size(limits.max_server_frame_bytes + 64);
    let mut socket = WebSocketStream::from_raw_socket(
        hyper_util::rt::TokioIo::new(stream),
        Role::Server,
        Some(config),
    )
    .await;
    let hello = tokio::select! {
        invalidated = writer.live.change() => {
            if let Some(invalidated) = invalidated { finish(&mut socket, invalidated).await; }
            return;
        }
        hello = tokio::time::timeout(Duration::from_millis(limits.hello_timeout_ms), socket.next()) => hello,
    };
    let Ok(Some(frame)) = hello else {
        let _ = close(&mut socket, 4400, "bad_message").await;
        return;
    };
    let (id, offered, required, protocol) = match frame {
        Ok(Message::Text(text)) => match request::decode(
            text.as_bytes(),
            limits.max_json_depth,
            limits.max_string_bytes,
        ) {
            Ok(ClientMessage::Hello {
                id,
                capabilities,
                require,
                protocol,
                ..
            }) => (id, capabilities, require, protocol),
            _ => {
                let _ = send_error(&mut socket, None, Code::BadMessage, true).await;
                let _ = close(&mut socket, 4400, "bad_message").await;
                return;
            }
        },
        other => {
            refuse_frame(&mut socket, other).await;
            return;
        }
    };
    if protocol != 1 {
        let _ = send_error(&mut socket, Some(id), Code::VersionMismatch, true).await;
        let _ = close(&mut socket, 4409, "version_mismatch").await;
        return;
    }
    let viewer = record.grants.is_coarse_projection(record.class);
    let community = record.class == super::authority::Class::Community;
    let public_roster = issuer
        .authority
        .community_capabilities(&record)
        .contains(&super::authority::CommunityCapability::PublicRoster);
    let public_messages = issuer
        .authority
        .community_capabilities(&record)
        .contains(&super::authority::CommunityCapability::PublicMessages);
    let public_transcripts = issuer
        .authority
        .community_capabilities(&record)
        .contains(&super::authority::CommunityCapability::PublicTranscripts);
    let commands = issuer.advertises_commands(&record);
    let sends = issuer.advertises_send(&record);
    let observe_executor = !viewer
        && (issuer
            .config
            .executor
            .as_ref()
            .is_some_and(|exec| exec.observe)
            || issuer
                .config
                .remote_executors
                .iter()
                .any(|remote| remote.observe));
    let live_view = issuer
        .config
        .live_view
        .clone()
        .filter(|_| super::live_view::entitled(&record));
    let remote_live = super::live_view::remote_entitled(&record)
        && issuer
            .config
            .remote_executors
            .iter()
            .any(|config| config.live_view);
    let transcript = record.class != super::authority::Class::Viewer
        && record
            .grants
            .has_permission(super::authority::Permission::ObserveFull)
        && record
            .grants
            .has_permission(super::authority::Permission::Transcript);
    let pane_config = super::pane_view::configured(&issuer, &record);
    let remote_pane_nodes = super::pane_view::configured_remote_nodes(&issuer, &record);
    let transcript_lane = offered.iter().any(|name| name == "harness_live")
        && offered
            .iter()
            .filter(|name| SERVER_CAPABILITIES.contains(&name.as_str()))
            .all(|name| matches!(name.as_str(), "harness_live" | "harness_live_errors"));
    let private_harness_transcript = !community && super::harness_transcript::entitled(&record, "");
    let private_harness_live = private_harness_transcript;
    let capabilities: Vec<_> = SERVER_CAPABILITIES
        .iter()
        .copied()
        .filter(|name| {
            if community {
                (*name == "public_roster" && public_roster)
                    || (matches!(*name, "transcript" | "message_body") && public_messages)
                    || (*name == "harness_transcript" && public_transcripts)
            } else {
                *name != "public_roster"
            }
        })
        .filter(|name| *name != "label_manage_v2" || issuer.advertises_labels(&record))
        .filter(|name| *name != "executor" || observe_executor)
        .filter(|name| !matches!(*name, "commands" | "approval_review_detail_v1") || commands)
        .filter(|name| {
            *name != "history_watch"
                || (issuer.commands.contracts() && record.grants == super::authority::Grants::Owner)
        })
        .filter(|name| *name != "send" || sends)
        .filter(|name| {
            *name != "decision_decider_v1" || offered.iter().any(|n| n == "decision_decider_v1")
        })
        .filter(|name| {
            *name != "destination_receipts"
                || (sends && issuer.commands.contracts() && offered.iter().any(|n| n == "send"))
        })
        .filter(|name| {
            !matches!(*name, "send_attribution" | "read_continuity")
                || record.class == super::authority::Class::Browser
        })
        .filter(|name| *name != "live_view" || live_view.is_some() || remote_live)
        .filter(|name| {
            *name != "pane_view" || pane_config.is_some() || !remote_pane_nodes.is_empty()
        })
        .filter(|name| !matches!(*name, "transcript" | "reply_transport_ids") || transcript)
        .filter(|name| {
            !matches!(*name, "message_body" | "recipient_body")
                || (*name == "message_body" && community && public_messages)
                || issuer.authority.allows_message_body(&record, None)
        })
        .filter(|name| {
            *name != "text_batch"
                || transcript
                || issuer.authority.allows_message_body(&record, None)
        })
        .filter(|name| {
            !matches!(*name, "harness_transcript" | "harness_transcript_tail")
                || (community && public_transcripts)
                || private_harness_transcript
        })
        .filter(|name| match *name {
            "harness_live" | "harness_live_errors" => transcript_lane && private_harness_live,
            "harness_live_claude" => {
                !transcript_lane
                    && private_harness_live
                    && record.grants == super::authority::Grants::Owner
            }
            "harness_live_lane" | "harness_live_history" | "harness_live_timestamps" => {
                !transcript_lane && private_harness_live
            }
            _ => !transcript_lane,
        })
        .filter(|name| offered.iter().any(|item| item == name))
        .collect();
    if !required
        .iter()
        .all(|item| capabilities.contains(&item.as_str()))
    {
        let _ = send_error(&mut socket, Some(id), Code::CapabilityUnavailable, true).await;
        let _ = close(&mut socket, 4409, "capability_unavailable").await;
        return;
    }
    let harness_transcript = capabilities.contains(&"harness_transcript");
    let harness_transcript_tail = capabilities.contains(&"harness_transcript_tail");
    let harness_live_history = capabilities.contains(&"harness_live_history");
    let harness_live = capabilities.contains(&"harness_live");
    let harness_live_errors = capabilities.contains(&"harness_live_errors");
    let observe_activity = capabilities.contains(&"activity");
    let observe_executor = capabilities.contains(&"executor");
    let commands = capabilities.contains(&"commands");
    let labels = capabilities.contains(&"label_manage_v2");
    writer.attention_capabilities = capabilities
        .iter()
        .copied()
        .filter(|name| name.starts_with("attention_"))
        .collect();
    writer.destination_receipts = capabilities.contains(&"destination_receipts");
    writer.decision_decider = offered.iter().any(|n| n == "decision_decider_v1")
        && capabilities.contains(&"decision_decider_v1");
    #[cfg(feature = "mc-contracts")]
    if capabilities.contains(&"history_watch") {
        let Some(edge) =
            super::grpc_read::edge::Edge::new(issuer.clone(), hub.clone(), &record, &writer)
        else {
            return;
        };
        writer.reads = Some(edge);
    }
    let mut updates = tokio::sync::mpsc::channel::<(u32, Result<(Value, Vec<String>), Code>)>(8);
    #[cfg(feature = "mc-contracts")]
    let mut watches = tokio::task::JoinSet::new();
    let send_attribution = capabilities.contains(&"send_attribution");
    let reply_transport_ids = capabilities.contains(&"reply_transport_ids");
    let live_view = live_view.filter(|_| capabilities.contains(&"live_view"));
    let remote_live = remote_live && capabilities.contains(&"live_view");
    if commands {
        let (sender, receiver) = tokio::sync::mpsc::channel(issuer.config.receipt_lane_max);
        let overloaded = Arc::new(tokio::sync::Notify::new());
        if writer
            .live
            .set_command_lane(super::command::CommandLane::new(sender, overloaded.clone()))
            .is_err()
        {
            return;
        }
        writer.commands = Some(super::writer::CommandReader {
            issuer: issuer.clone(),
            record: record.clone(),
            receiver: tokio::sync::Mutex::new(receiver),
            overloaded,
        });
    }
    let connection = ulid::Ulid::new().to_string();
    let mut hello = json!({"v":1,"type":"hello","re":id,"protocol":1,"capabilities":capabilities,
        "connection":connection,"actor":{"principal":record.principal,"display":display(&record),"class":record.class},
        "lease_expires_at":writer.lease_at,"server_at":stamp(),
        "limits":{"max_client_message_bytes":limits.max_client_message_bytes,"max_server_message_bytes":limits.max_server_message_bytes,
            "max_json_depth":limits.max_json_depth,"subscriptions_per_connection":limits.subscriptions_per_connection,"tick_interval_ms":limits.tick_interval_ms}});
    if send_attribution {
        use sha2::{Digest as _, Sha256};
        if let Ok(binding) =
            serde_json::to_vec(&(&record.record_id, record.policy_generation, &record.grants))
        {
            hello["actor"]["send_scope"] = json!(hex::encode(&Sha256::digest(binding)[..16]));
        }
        if let Some(actor) = issuer.authority.locked().ok().and_then(|state| {
            let actor = state.send_actor(&record).ok().flatten()?;
            super::send::display_actor(&record.principal, &actor)
        }) {
            hello["actor"]["send_alias"] = json!(actor.name);
        }
    }
    let read_continuity = capabilities.contains(&"read_continuity");
    let endpoint_pages = capabilities.contains(&"endpoint_transcript_page");
    let endpoint_custom_title = capabilities.contains(&"endpoint_custom_title");
    let endpoint_session_metadata = capabilities.contains(&"endpoint_session_metadata");
    if read_continuity {
        if let Some((proof, _)) = read_scope(&issuer, &hub, &record, observe_activity) {
            hello["actor"]["read_scope"] = proof;
        }
    }
    let pane_view = capabilities.contains(&"pane_view");
    if let Some(exec) = pane_config.filter(|_| pane_view) {
        hello["pane_view_node"] = json!(exec.node);
    }
    if pane_view && !remote_pane_nodes.is_empty() {
        hello["pane_view_nodes"] = json!(remote_pane_nodes);
    }
    if hello["actor"].get("read_scope").is_some()
        && hello.to_string().len() > limits.max_server_message_bytes
    {
        if let Some(actor) = hello["actor"].as_object_mut() {
            actor.remove("read_scope");
        }
    }
    if send(&mut socket, &writer, &[], None, hello.to_string())
        .await
        .is_err()
    {
        if viewer {
            finish_pending(&mut socket, &writer).await;
        }
        return;
    }

    let mut changes = hub.watch();
    let tick_interval = Duration::from_millis(limits.tick_interval_ms);
    let mut tick =
        tokio::time::interval_at(tokio::time::Instant::now() + tick_interval, tick_interval);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut client_at = tokio::time::Instant::now();
    let mut client_tokens = f64::from(limits.client_message_burst);
    let mut refused = 0;
    let ping_period = Duration::from_millis(limits.ping_interval_ms);
    let mut ping = tokio::time::interval_at(client_at + ping_period, ping_period);
    let mut pong_deadline = None;
    let public_roster = capabilities.contains(&"public_roster");
    let mut public_changes = hub.public_poll.subscribe();
    let mut public = BTreeMap::<String, super::public_projection::Roster>::new();
    let mut subscriptions = BTreeMap::<String, Subscription>::new();
    let mut live = BTreeMap::<String, LiveSubscription>::new();
    let live_period = Duration::from_millis(live_view.as_ref().map_or(1000, |l| l.poll_ms));
    let mut live_tick =
        tokio::time::interval_at(tokio::time::Instant::now() + live_period, live_period);
    live_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut pane_reads = tokio::task::JoinSet::new();
    let mut existing_pane_reads = tokio::task::JoinSet::<(
        u32,
        String,
        String,
        Result<super::pane_view::ExistingSnapshot, super::pane_view::ExistingCaptureError>,
    )>::new();
    let mut existing_policy_ops = tokio::task::JoinSet::<(
        u32,
        String,
        Option<String>,
        Result<super::pane_view::ExistingPolicy, Code>,
    )>::new();
    let mut existing_stop_ops = tokio::task::JoinSet::<(
        u32,
        String,
        Result<super::pane_view::ExistingStopReply, Code>,
    )>::new();
    type HarnessRead = (
        u32,
        String,
        String,
        Result<super::harness_transcript::Capture, Code>,
    );
    let mut harness_reads = tokio::task::JoinSet::<HarnessRead>::new();
    type HarnessLiveFrame = (
        u64,
        super::harness_transcript::LiveBinding,
        crate::observe::harness_live::Frame,
    );
    let (harness_live_out, mut harness_live_in) = mpsc::channel::<HarnessLiveFrame>(1);
    let mut harness_live_tasks = tokio::task::JoinSet::<(u64, Result<(), Code>)>::new();
    let mut harness_subscription: Option<(u64, u32, String)> = None;
    let mut harness_sequence = 0;

    let text_batch = capabilities.contains(&"text_batch");
    let body_capture_reasons = capabilities.contains(&"body_capture_reasons");
    let recipient_body = capabilities.contains(&"recipient_body");
    let mut text_batches = tokio::task::JoinSet::<()>::new();
    let (text_out, mut text_in) = mpsc::channel::<super::text_batch::Frame>(256);
    let (remote_results, mut remote_pages) =
        mpsc::channel::<RemotePage>(limits.subscriptions_per_connection.max(1));
    let mut remote_sequence = 0;
    let mut remote_nodes = HashSet::new();
    'session: loop {
        let next_remote_page = live
            .iter()
            .filter(|(_, state)| !remote_nodes.contains(&state.node))
            .filter_map(|(sub, state)| state.remote_due().map(|due| (sub, due)))
            .min_by_key(|(_, due)| *due)
            .map(|(sub, due)| (sub.clone(), due));
        let has_local_live_view = live
            .values()
            .any(|state| matches!(state.source, LiveSource::Local(_)));
        tokio::select! {
            biased;
            invalidated = writer.live.change() => {
                live.clear();
                hub.text_cache.forget_record(&record.record_id);
                if let Some(change) = invalidated { finish(&mut socket, change).await; }
                return;
            }
            _ = async { writer.commands.as_ref().unwrap().overloaded.notified().await }, if commands => {
                let _ = close(&mut socket, 4408, "slow_consumer").await;
                break;
            }
            reply = async { writer.commands.as_ref().unwrap().receiver.lock().await.recv().await }, if commands => {
                let Some(reply) = reply else { break };
                if send_command_push(&mut socket, &writer, reply).await.is_err() { break; }
            }
            Some((id,item))=updates.1.recv()=>{
                match item{
                    Ok((body,names))=>{
                        let refs:Vec<_>=names.iter().map(String::as_str).collect();
                        if send(&mut socket,&writer,&refs,None,body.to_string()).await.is_err(){break;}
                    }
                    Err(code)=>{let _=send_error(&mut socket,Some(id),code,false).await;break;}
                }
            }
            Some(Ok((id, target, result))) = pane_reads.join_next(), if !pane_reads.is_empty() => {
                let refused = match result {
                    Ok(snapshot) => match send_pane(&mut socket, &writer, &issuer, &record, id, &target, snapshot).await {
                        Ok(()) => continue,
                        Err(WriteFailure::ScopeBeforeHandoff) => Code::NotFoundOrDenied,
                        Err(WriteFailure::Ended) => break,
                    },
                    Err(code) => code,
                };
                if send_error(&mut socket, Some(id), refused, false).await.is_err() { break; }
            }
            Some(Ok((id, node, session_id, result))) = existing_pane_reads.join_next(), if !existing_pane_reads.is_empty() => {
                let (code, reason) = match result {
                    Ok(snapshot) => {
                        match send_existing_pane(&mut socket, &writer, &issuer, &record, id, &node, &session_id, snapshot).await {
                            Ok(()) => continue,
                            Err(WriteFailure::ScopeBeforeHandoff) => (Code::NotFoundOrDenied, None),
                            Err(WriteFailure::Ended) => break,
                        }
                    }
                    Err(err) => (err.code, Some(err.reason)),
                };
                if send_error_with_reason(&mut socket, Some(id), code, reason, false).await.is_err() { break; }
            }
            Some(Ok((id, node, session_id, result))) = existing_policy_ops.join_next(), if !existing_policy_ops.is_empty() => {
                match result {
                    Ok(policy) => {
                        let payload = json!({
                            "v": 1, "type": "existing_pane_policy", "re": id, "node": node,
                            "session_id": session_id, "enabled": policy.enabled,
                            "all_enabled": policy.all_enabled, "session_override": policy.session_override,
                            "unlocked_by": policy.unlocked_by
                        }).to_string();
                        if send(&mut socket, &writer, &[&node], None, payload).await.is_err() { break; }
                    }
                    Err(code) => {
                        if send_error(&mut socket, Some(id), code, false).await.is_err() { break; }
                    }
                }
            }
            Some(Ok((id, node, result))) = existing_stop_ops.join_next(), if !existing_stop_ops.is_empty() => {
                match result {
                    Ok(reply) => {
                        let payload = json!({
                            "v": 1,
                            "type": "existing_pane_stop_result",
                            "re": id,
                            "node": node,
                            "status": reply.status,
                            "request_id": reply.request_id,
                            "session_id": reply.session_id,
                            "reason": reply.reason,
                            "pane_closed": reply.pane_closed,
                            "confirm": reply.confirm,
                        }).to_string();
                        match send(&mut socket, &writer, &[&node], None, payload).await {
                            Ok(()) => {}
                            Err(WriteFailure::ScopeBeforeHandoff) => {
                                if send_error(&mut socket, Some(id), Code::NotFoundOrDenied, false).await.is_err() { break; }
                            }
                            Err(WriteFailure::Ended) => break,
                        }
                    }
                    Err(code) => {
                        if send_error(&mut socket, Some(id), code, false).await.is_err() { break; }
                    }
                }
            }
            Some((sequence, binding, frame)) = harness_live_in.recv() => {
                let Some((active, id, sub)) = harness_subscription.as_ref() else { continue; };
                if *active != sequence { continue; }
                let payload = json!({"v":1,"type":"harness_live","re":id,"sub":sub,"frame":frame}).to_string();
                match send_audited_frame(&mut socket, &writer, &[&binding.node], payload, None, true,
                    |state, bytes| binding.complete(&hub, state, &record, bytes)).await
                {
                    Ok(()) => {}
                    Err(WriteFailure::ScopeBeforeHandoff) => {
                        harness_live_tasks.abort_all();
                        let (_, id, _) = harness_subscription.take().unwrap();
                        if send_error(&mut socket, Some(id), Code::NotFoundOrDenied, false).await.is_err() { break; }
                    }
                    Err(WriteFailure::Ended) => {
                        let (code, reason) = if writer.still_live() {
                            (4408, "harness_live_resume_required")
                        } else {
                            (4403, "revoked")
                        };
                        let _ = tokio::time::timeout(Duration::from_millis(250), close(&mut socket, code, reason)).await;
                        break;
                    },
                }
            }
            Some(Ok((sequence, result))) = harness_live_tasks.join_next(), if !harness_live_tasks.is_empty() => {
                if harness_subscription.as_ref().is_some_and(|(active, _, _)| *active == sequence) {
                    let (_, id, sub) = harness_subscription.take().unwrap();
                    if let Err(code) = result {
                        let code = code.for_live_client(harness_live_errors);
                        if send_error(&mut socket, Some(id), code, false).await.is_err() { break; }
                    } else if send_value(&mut socket, &writer, json!({"v":1,"type":"harness_live_end","sub":sub})).await.is_err() {
                        break;
                    }
                }
            }
            Some(Ok((id, node, session, result))) = harness_reads.join_next(), if !harness_reads.is_empty() => {
                let refused = match result {
                    Ok(capture) => {
                        let payload = json!({
                            "v": 1, "type": "harness_transcript", "re": id,
                            "node": node, "session": session, "page": capture.page,
                        }).to_string();
                        let mut byte_refused = false;
                        match send_audited_frame(&mut socket, &writer, &[&node], payload, None, false, |state, bytes| {
                            if community {
                                match capture.complete_public(&issuer, &hub, state, &record, bytes) {
                                    Ok(()) => true,
                                    Err(refused) => {
                                        byte_refused = refused == Code::RateLimited;
                                        false
                                    }
                                }
                            } else {
                                capture.complete(&hub, state, &record, bytes)
                            }
                        }).await {
                            Ok(()) => continue,
                            Err(WriteFailure::ScopeBeforeHandoff) if byte_refused => Code::RateLimited,
                            Err(WriteFailure::ScopeBeforeHandoff) => Code::NotFoundOrDenied,
                            Err(WriteFailure::Ended) => break,
                        }
                    }
                    Err(code) => code,
                };
                if community {
                    let outcome = match refused {
                        Code::RateLimited => "rate_limited",
                        Code::Forbidden => "forbidden",
                        Code::Unavailable => "unavailable",
                        _ => "not_found_or_denied",
                    };
                    let audit_record = record.clone();
                    let audit_node = node.clone();
                    let audit_session = session.clone();
                    let _ = issuer
                        .run_authority(move |authority| {
                            authority.audit_community_read(
                                &audit_record,
                                "harness_transcript",
                                &audit_node,
                                &audit_session,
                                0,
                                outcome,
                            )
                        })
                        .await;
                }
                if send_error(&mut socket, Some(id), refused, false).await.is_err() { break; }
            }
            frame = socket.next() => {
                match frame {
                    Some(Ok(Message::Text(text))) => {
                        let now = tokio::time::Instant::now();
                        client_tokens = (client_tokens + now.duration_since(client_at).as_secs_f64() * f64::from(limits.client_messages_per_sec))
                            .min(f64::from(limits.client_message_burst));
                        client_at = now;
                        if client_tokens < 1.0 {
                            refused += 1;
                            if send_error(&mut socket, None, Code::RateLimited, refused >= 3).await.is_err() { break; }
                            if refused >= 3 {
                                let _ = close(&mut socket, 4429, "rate_limited").await;
                                break;
                            }
                            continue;
                        }
                        refused = 0;
                        client_tokens -= 1.0;
                        let decoded = request::decode_for_role_with_public(text.as_bytes(),limits.max_json_depth,limits.max_string_bytes,viewer || community,community && public_messages,community && public_transcripts);
                        if transcript_lane && decoded.as_ref().is_ok_and(|request|
                            !matches!(request, ClientMessage::HarnessLive { .. } | ClientMessage::Unsubscribe { .. })) {
                            if send_error(&mut socket, None, Code::Forbidden, false).await.is_err() { break; }
                            continue;
                        }
                        match decoded {
                            Ok(ClientMessage::Hello { id, .. }) => {
                                let _ = send_error(&mut socket,Some(id),Code::BadMessage,true).await;
                                let _ = close(&mut socket,4400,"bad_message").await;
                                break;
                            }
                            Ok(ClientMessage::Unsubscribe { id, sub, .. }) => {
                                #[cfg(feature="mc-contracts")]
                                if subscriptions.get(&sub).is_some_and(|s|s.scope==Scope::Fleet){
                                    watches.shutdown().await;
                                    while updates.1.try_recv().is_ok() {}
                                }
                                subscriptions.remove(&sub);
                                public.remove(&sub);
                                live.remove(&sub);
                                if harness_subscription.as_ref().is_some_and(|(_, _, active)| active == &sub) {
                                    harness_live_tasks.abort_all();
                                    harness_subscription = None;
                                }
                                if send_value(&mut socket,&writer,json!({"v":1,"type":"unsubscribed","re":id,"sub":sub})).await.is_err() { break; }
                            }
                            Ok(ClientMessage::PaneView { id, node, session_id, generation, .. }) => {
                                let refused = if !pane_view {
                                    Some(Code::NotFoundOrDenied)
                                } else if !pane_reads.is_empty() {
                                    Some(Code::RateLimited)
                                } else {
                                    None
                                };
                                if let Some(code) = refused {
                                    if send_error(&mut socket, Some(id), code, false).await.is_err() { break; }
                                    continue;
                                }
                                let issuer = issuer.clone();
                                let record = record.clone();
                                pane_reads.spawn(async move {
                                    let target = Scope::LiveView { node, session_id, generation };
                                    let result = super::pane_view::capture(&issuer, &record, &target).await;
                                    (id, target, result)
                                });
                            }
                            Ok(ClientMessage::ExistingPaneView { id, node, session_id, .. }) => {
                                let refused = if !pane_view {
                                    Some((Code::NotFoundOrDenied, Some("unsupported")))
                                } else if !existing_pane_reads.is_empty() {
                                    Some((Code::RateLimited, Some("rate_limited")))
                                } else {
                                    None
                                };
                                if let Some((code, reason)) = refused {
                                    if send_error_with_reason(&mut socket, Some(id), code, reason, false).await.is_err() { break; }
                                    continue;
                                }
                                let issuer = issuer.clone();
                                let record = record.clone();
                                existing_pane_reads.spawn(async move {
                                    let result = super::pane_view::existing_capture(&issuer, &record, &node, &session_id).await;
                                    (id, node, session_id, result)
                                });
                            }
                            Ok(ClientMessage::ExistingPanePolicyGet { id, node, session_id, .. }) => {
                                if !pane_view {
                                    if send_error(&mut socket, Some(id), Code::NotFoundOrDenied, false).await.is_err() { break; }
                                    continue;
                                }
                                if existing_policy_ops.len() >= 8 {
                                    if send_error(&mut socket, Some(id), Code::RateLimited, false).await.is_err() { break; }
                                    continue;
                                }
                                let issuer = issuer.clone();
                                let record = record.clone();
                                existing_policy_ops.spawn(async move {
                                    let result = super::pane_view::existing_policy_get(&issuer, &record, &node, session_id.as_deref()).await;
                                    (id, node, session_id, result)
                                });
                            }
                            Ok(ClientMessage::ExistingPanePolicySet { id, node, all, session_id, mode, .. }) => {
                                if !pane_view {
                                    if send_error(&mut socket, Some(id), Code::NotFoundOrDenied, false).await.is_err() { break; }
                                    continue;
                                }
                                if existing_policy_ops.len() >= 8 {
                                    if send_error(&mut socket, Some(id), Code::RateLimited, false).await.is_err() { break; }
                                    continue;
                                }
                                let issuer = issuer.clone();
                                let record = record.clone();
                                existing_policy_ops.spawn(async move {
                                    let result = super::pane_view::existing_policy_set(&issuer, &record, &node, all, session_id.as_deref(), mode.as_deref()).await;
                                    (id, node, session_id, result)
                                });
                            }
                            Ok(ClientMessage::ExistingPaneStop { id, node, session_id, request_id, confirmation, .. }) => {
                                if !pane_view {
                                    if send_error(&mut socket, Some(id), Code::NotFoundOrDenied, false).await.is_err() { break; }
                                    continue;
                                }
                                if existing_stop_ops.len() >= 4 {
                                    if send_error(&mut socket, Some(id), Code::RateLimited, false).await.is_err() { break; }
                                    continue;
                                }
                                let issuer = issuer.clone();
                                let record = record.clone();
                                existing_stop_ops.spawn(async move {
                                    let result = super::pane_view::existing_pane_stop(&issuer, &record, &node, &session_id, &request_id, confirmation.as_ref()).await;
                                    (id, node, result)
                                });
                            }
                            Ok(ClientMessage::ExistingPaneStopLookup { id, node, request_id, .. }) => {
                                if !pane_view {
                                    if send_error(&mut socket, Some(id), Code::NotFoundOrDenied, false).await.is_err() { break; }
                                    continue;
                                }
                                if existing_stop_ops.len() >= 8 {
                                    if send_error(&mut socket, Some(id), Code::RateLimited, false).await.is_err() { break; }
                                    continue;
                                }
                                let issuer = issuer.clone();
                                let record = record.clone();
                                existing_stop_ops.spawn(async move {
                                    let result = super::pane_view::existing_pane_stop_lookup(&issuer, &record, &node, &request_id).await;
                                    (id, node, result)
                                });
                            }
                            Ok(query @ ClientMessage::History { .. }) => {
                                #[cfg(feature="mc-contracts")]
                                let resume=match &query{ClientMessage::History{resume,..}=>resume.as_deref(),_=>None};
                                let ClientMessage::History{id,ref scope,ref before,limit,..}=query else{unreachable!()};
                                let scope=scope.clone();
                                let Ok(masked) = issuer.authority.masked_nodes() else {
                                    if send_error(&mut socket, Some(id), Code::Internal, false).await.is_err() {
                                        break;
                                    }
                                    continue;
                                };
                                let legacy=||hub.history_page(
                                    grants(&record),
                                    &scope,
                                    before.as_deref(),
                                    limit.unwrap_or(200) as usize,
                                    &masked,
                                );
                                #[cfg(not(feature="mc-contracts"))]
                                let watch_token:Option<String>=None;
                                #[cfg(feature="mc-contracts")]
                                let mut watch_token:Option<String>=None;
                                #[cfg(feature="mc-contracts")]
                                let page=if let Some(edge)=&writer.reads {
                                    if before.is_none() && scope==Scope::Fleet {
                                        watches.shutdown().await;
                                        while updates.1.try_recv().is_ok() {}
                                    }
                                    edge.page(&scope,before.as_deref(),limit.unwrap_or(200),resume,id,&mut watch_token,&mut watches,&updates.0).await
                                }else if resume.is_some(){Err(Code::Unsupported)}else{legacy()};
                                #[cfg(not(feature="mc-contracts"))]
                                let page=legacy();
                                match page {
                                    Ok(mut page) => {
                                        if !reply_transport_ids {
                                            for super::upstream::HistoryItem::Exchange { event, .. } in &mut page.items {
                                                event.pushed_id = None;
                                            }
                                        }
                                        let mut body = json!({
                                            "v": 1,
                                            "type": "history_page",
                                            "re": id,
                                            "items": page.items,
                                            "truncated": page.truncated,
                                        });
                                        if let Some(checkpoint)=watch_token{body["watch"]=json!(checkpoint);}
                                        if send_attribution {
                                            if let (Ok(authority), Some(items)) =
                                                (issuer.authority.locked(), body["items"].as_array_mut())
                                            {
                                                for (item, encoded) in page.items.iter().zip(items) {
                                                    let super::upstream::HistoryItem::Exchange { node, event } = item;
                                                    if let Some(actor) = super::send::projected_attribution(&authority, &record, node, event) {
                                                        encoded["outgoing"] = actor;
                                                    }
                                                }
                                            }
                                        }
                                        if let Some(before) = page.before {
                                            body["before"] = json!(before);
                                        }
                                        if let Some(retained_from) = page.retained_from {
                                            body["retained_from"] = json!(retained_from);
                                        }
                                        let names:Vec<_>=page.items.iter().map(|super::upstream::HistoryItem::Exchange{node,..}|node.as_str()).collect();
                                        if send(&mut socket,&writer,&names,None,body.to_string()).await.is_err() {break;}
                                    }
                                    Err(code) => {
                                        if send_error(&mut socket, Some(id), code, false).await.is_err() {
                                            break;
                                        }
                                    }
                                }
                            }
                            Ok(ClientMessage::DecisionHistory {
                                id,
                                page_size,
                                cursors,
                                sources,
                                from_unix_ms,
                                until_unix_ms,
                                ..
                            }) => {
                                #[cfg(not(feature = "mc-contracts"))]
                                {
                                    let _ = (page_size, cursors, sources, from_unix_ms, until_unix_ms);
                                    if send_error(&mut socket, Some(id), Code::Unsupported, false).await.is_err() {
                                        break;
                                    }
                                }
                                #[cfg(feature = "mc-contracts")]
                                {
                                    let mut decoded_cursors = std::collections::BTreeMap::new();
                                    let mut bad_cursor = false;
                                    for (src, token) in cursors {
                                        if let Ok(bytes) = hex::decode(token) {
                                            decoded_cursors.insert(src, bytes);
                                        } else {
                                            bad_cursor = true;
                                            break;
                                        }
                                    }
                                    if bad_cursor {
                                        if send_error(&mut socket, Some(id), Code::BadMessage, false).await.is_err() {
                                            break;
                                        }
                                        continue;
                                    }
                                    let req = super::decision_history::FleetDecisionRequest {
                                        filter: None,
                                        page_size: page_size.unwrap_or(25),
                                        cursors: decoded_cursors,
                                        sources,
                                        from_unix_ms,
                                        until_unix_ms,
                                    };
                                    match issuer.fleet_decision_history(&record.record_id, &[], req).await {
                                        Ok(resp) => {
                                            let sources_json: Vec<serde_json::Value> = resp
                                                .sources
                                                .into_iter()
                                                .map(|page| {
                                                    let facts: Vec<serde_json::Value> = page
                                                        .facts
                                                        .into_iter()
                                                        .map(|fact| {
                                                            let mut entry = json!({
                                                                "event_id": hex::encode(&fact.event_id),
                                                                "kind": fact.kind,
                                                                "outcome": fact.outcome,
                                                                "settled_unix_ms": fact.settled_unix_ms,
                                                            });
                                                            if let Some(actor) = fact.display_actor {
                                                                entry["display_actor"] = json!(actor);
                                                            }
                                                            if let Some(target) = fact.target.and_then(|t| t.selector) {
                                                                entry["target"] = match target {
                                                                    crate::session_reads::wire::decision_target::Selector::Execution(ex) => json!({
                                                                        "execution": {
                                                                            "node": ex.session.as_ref().map(|s| s.node.as_str()).unwrap_or_default(),
                                                                            "session_id": ex.session.as_ref().map(|s| s.session_id.as_str()).unwrap_or_default(),
                                                                            "generation": ex.generation,
                                                                            "turn_id": ex.turn_id,
                                                                        }
                                                                    }),
                                                                    crate::session_reads::wire::decision_target::Selector::Endpoint(ep) => json!({
                                                                        "endpoint": {
                                                                            "node": ep.node,
                                                                            "endpoint": ep.endpoint,
                                                                            "state_epoch": ep.state_epoch,
                                                                            "incarnation": ep.incarnation,
                                                                        }
                                                                    }),
                                                                };
                                                            }
                                                            entry
                                                        })
                                                        .collect();
                                                    let mut src_json = json!({
                                                        "source_id": page.source_id,
                                                        "status": page.status.as_str(),
                                                        "facts": facts,
                                                    });
                                                    if let Some(next) = page.next_cursor {
                                                        src_json["next_cursor"] = json!(hex::encode(next));
                                                    }
                                                    if let Some(retained) = page.retained_from_unix_ms {
                                                        src_json["retained_from_unix_ms"] = json!(retained);
                                                    }
                                                    src_json
                                                })
                                                .collect();
                                            let body = json!({
                                                "v": 1,
                                                "type": "decision_history_page",
                                                "re": id,
                                                "sources": sources_json,
                                            });
                                            if send(&mut socket, &writer, &[], None, body.to_string()).await.is_err() {
                                                break;
                                            }
                                        }
                                        Err(err) => {
                                            let code = if err == super::admission::Refusal::FORBIDDEN || err == super::admission::Refusal::UNAUTHENTICATED {
                                                Code::NotFoundOrDenied
                                            } else {
                                                Code::Unavailable
                                            };
                                            if send_error(&mut socket, Some(id), code, false).await.is_err() {
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                            Ok(ClientMessage::HarnessLive { id, sub, node, query, .. }) => {
                                let refused = if !harness_live {
                                    Some(Code::Forbidden)
                                } else if subscriptions.contains_key(&sub) || public.contains_key(&sub) || live.contains_key(&sub)
                                    || harness_subscription.as_ref().is_some_and(|(_, _, active)| active == &sub) {
                                    Some(Code::DuplicateSub)
                                } else if harness_subscription.is_some() {
                                    Some(Code::RateLimited)
                                } else if subscriptions.len() + live.len() + public.len() >= limits.subscriptions_per_connection {
                                    Some(Code::TooManySubscriptions)
                                } else {
                                    None
                                };
                                if let Some(code) = refused {
                                    if send_error(&mut socket, Some(id), code, false).await.is_err() { break; }
                                    continue;
                                }
                                harness_sequence += 1;
                                let sequence = harness_sequence;
                                harness_subscription = Some((sequence, id, sub));
                                let (issuer, hub, record, out) =
                                    (issuer.clone(), hub.clone(), record.clone(), harness_live_out.clone());
                                harness_live_tasks.spawn(async move {
                                    let result = async {
                                        let (binding, mut connection) =
                                            super::harness_transcript::open_live(&issuer, &hub, &record, node, query).await?;
                                        while let Some(frame) = connection.next().await.map_err(super::upstream::fetch_code)? {
                                            let ended = frame.page.gap;
                                            if frame.snapshot || ended || !frame.page.rows.is_empty() {
                                                out.try_send((sequence, binding.clone(), frame)).map_err(|_| Code::RateLimited)?;
                                            }
                                            if ended { break; }
                                        }
                                        Ok(())
                                    }.await;
                                    (sequence, result)
                                });
                            }
                            Ok(ClientMessage::HarnessTranscript { id, node, session, cursor, newest_first, live_before, .. }) => {
                                let refused = if !harness_transcript || (newest_first && !harness_transcript_tail)
                                    || (live_before.is_some() && !harness_live_history) {
                                    Some(if community {
                                        Code::NotFoundOrDenied
                                    } else {
                                        Code::Forbidden
                                    })
                                } else if !harness_reads.is_empty() {
                                    Some(Code::RateLimited)
                                } else {
                                    None
                                };
                                if let Some(code) = refused {
                                    if community {
                                        let outcome = match code {
                                            Code::RateLimited => "rate_limited",
                                            Code::Forbidden => "forbidden",
                                            _ => "not_found_or_denied",
                                        };
                                        let audit_record = record.clone();
                                        let audit_node = node.clone();
                                        let audit_session = session.clone();
                                        let _ = issuer
                                            .run_authority(move |authority| {
                                                authority.audit_community_read(
                                                    &audit_record,
                                                    "harness_transcript",
                                                    &audit_node,
                                                    &audit_session,
                                                    0,
                                                    outcome,
                                                )
                                            })
                                            .await;
                                    }
                                    if send_error(&mut socket, Some(id), code, false).await.is_err() { break; }
                                    continue;
                                }
                                let issuer = issuer.clone();
                                let hub = hub.clone();
                                let record = record.clone();
                                let lease_at = writer.lease_at;
                                harness_reads.spawn(async move {
                                    let result = if community {
                                        super::harness_transcript::capture_public(
                                            &issuer, &hub, &record, lease_at, node.clone(), session.clone(), cursor, newest_first,
                                        ).await
                                    } else {
                                        super::harness_transcript::capture(
                                            &issuer, &hub, &record, lease_at, node.clone(), session.clone(), cursor, newest_first, live_before,
                                        ).await
                                    };
                                    (id, node, session, result)
                                });
                            }
                            Ok(ClientMessage::TextBatch { id, items, .. }) => {
                                // Read outside this loop: controls, other reads and heartbeats
                                // never wait on an origin.
                                let refused = if !text_batch || (!recipient_body && items.iter().any(|item| item.receipt.is_some())) {
                                    Some(Code::Forbidden)
                                } else if text_batches.len() >= super::text_batch::BATCHES_PER_CONNECTION {
                                    Some(Code::RateLimited)
                                } else {
                                    None
                                };
                                if let Some(code) = refused {
                                    if send_error(&mut socket, Some(id), code, false).await.is_err() { break; }
                                    continue;
                                }
                                text_batches.spawn(super::text_batch::run(
                                    issuer.clone(), hub.clone(), record.clone(), limits.clone(), id, items, text_out.clone(),
                                ));
                            }
                            Ok(ClientMessage::MessageBody { id, node, message_id, .. }) if community => {
                                let refused = match send_public_message_body(
                                    &mut socket, &writer, &issuer, &hub, &record, id, &node, &message_id,
                                ).await {
                                    Ok(()) => continue,
                                    Err(WriteFailure::ScopeBeforeHandoff) => Code::NotFoundOrDenied,
                                    Err(WriteFailure::Ended) => break,
                                };
                                let audit_record = record.clone();
                                let audit_node = node.clone();
                                let audit_msg = message_id.clone();
                                let _ = issuer
                                    .run_authority(move |authority| {
                                        authority.audit_community_read(
                                            &audit_record,
                                            "message_body",
                                            &audit_node,
                                            &audit_msg,
                                            0,
                                            "not_found_or_denied",
                                        )
                                    })
                                    .await;
                                if send_error(&mut socket, Some(id), refused, false).await.is_err() { break; }
                            }
                            Ok(request @ (ClientMessage::Transcript { .. } | ClientMessage::MessageBody { .. })) => {
                                // Reply text and a captured message body share one authority path:
                                // grant, rate limit, mask, fetch, then a committed `ok` audit before
                                // any text is sent. Who may read a body is `allows_message_body` alone.
                                let (id, node, message_id, after, body_fetch) = match request {
                                    ClientMessage::Transcript { id, node, message_id, after, .. } => {
                                        (id, node, message_id, after, false)
                                    }
                                    ClientMessage::MessageBody { id, node, message_id, .. } => {
                                        (id, node, message_id, None, true)
                                    }
                                    _ => continue,
                                };
                                let audit = |bytes: usize, outcome: &'static str| {
                                    let issuer = issuer.clone();
                                    let audit_record = record.clone();
                                    let audit_node = node.clone();
                                    let audit_msg = message_id.clone();
                                    async move {
                                        issuer
                                            .run_authority(move |authority| {
                                                if body_fetch {
                                                    authority.audit_message_body_fetch(
                                                        &audit_record,
                                                        &audit_node,
                                                        &audit_msg,
                                                        outcome,
                                                    )
                                                } else if community {
                                                    authority.audit_community_read(
                                                        &audit_record,
                                                        "transcript",
                                                        &audit_node,
                                                        &audit_msg,
                                                        bytes,
                                                        outcome,
                                                    )
                                                } else {
                                                    authority.audit_transcript_fetch(
                                                        &audit_record,
                                                        &audit_node,
                                                        &audit_msg,
                                                        after,
                                                        outcome,
                                                    )
                                                }
                                            })
                                            .await
                                    }
                                };
                                let allowed = if body_fetch {
                                    issuer.authority.allows_message_body(&record, Some(&node))
                                } else if community {
                                    issuer
                                        .authority
                                        .community_capabilities(&record)
                                        .contains(&super::authority::CommunityCapability::PublicMessages)
                                } else {
                                    record.class != super::authority::Class::Viewer
                                        && record.grants.allows_transcript_node(&node)
                                };
                                if !allowed {
                                    let _ = audit(0, "forbidden").await;
                                    if send_error(&mut socket, Some(id), Code::Forbidden, false).await.is_err() {
                                        break;
                                    }
                                    continue;
                                }
                                let budget_ok = if community {
                                    hub.budgets
                                        .take_community_read(&record, &issuer.config.community)
                                } else {
                                    hub.budgets
                                        .take(&record, super::budgets::Mode::Transcript, &limits)
                                        .map(|_| ())
                                };
                                if budget_ok.is_err() {
                                    let _ = audit(0, "rate_limited").await;
                                    if send_error(&mut socket, Some(id), Code::RateLimited, false).await.is_err() {
                                        break;
                                    }
                                    continue;
                                }
                                let Ok(masked) = issuer.authority.masked_nodes() else {
                                    if send_error(&mut socket, Some(id), Code::Internal, false).await.is_err() {
                                        break;
                                    }
                                    continue;
                                };
                                if masked.contains(&node) {
                                    let _ = audit(0, "not_found_or_denied").await;
                                    if send_error(&mut socket, Some(id), Code::NotFoundOrDenied, false).await.is_err() {
                                        break;
                                    }
                                    continue;
                                }
                                let mut expected_poll: Option<Arc<super::public_projection::Poll>> =
                                    None;
                                let fetched = if body_fetch && hub.is_local_leaf(&node) {
                                    match issuer
                                        .authority
                                        .current_sender_readback_identity(&record, &node)
                                    {
                                        Ok((sender_issuer, sender_subject)) => {
                                            let resp = hub
                                                .fetch_sender_message_body(
                                                    &record.principal,
                                                    &sender_issuer,
                                                    &sender_subject,
                                                    &node,
                                                    &message_id,
                                                    "mc_sender_readback",
                                                )
                                                .await;
                                            match issuer
                                                .authority
                                                .current_sender_readback_identity(&record, &node)
                                            {
                                                Ok(_) => resp.map(|resp| {
                                                    json!({
                                                        "v": 1,
                                                        "type": "message_body",
                                                        "re": id,
                                                        "node": resp.node,
                                                        "message_id": resp.message_id,
                                                        "body": resp.body,
                                                    })
                                                }),
                                                Err(code) => Err(code),
                                            }
                                        }
                                        Err(code) => Err(code),
                                    }
                                } else if body_fetch {
                                    hub.fetch_message_body(grants(&record), &node, &message_id, &masked)
                                        .await
                                        .map(|resp| json!({
                                            "v": 1,
                                            "type": "message_body",
                                            "re": id,
                                            "node": resp.node,
                                            "message_id": resp.message_id,
                                            "body": resp.body,
                                        }))
                                } else if community {
                                    let fetched_mode = issuer.config.community.private_counterparty;
                                    let poll = Arc::clone(&*hub.public_poll.borrow());
                                    let resp = hub
                                        .fetch_public_transcript(
                                            &node,
                                            &message_id,
                                            after,
                                            fetched_mode,
                                            &masked,
                                        )
                                        .await;
                                    // Recheck entitlement, capability, source consent (public_poll), and mask at writer handoff.
                                    let has_public_source = poll.nodes.iter().any(|s| {
                                        s.node == node
                                            && s.endpoints.iter().any(|e| e.verdict.is_public())
                                    });
                                    expected_poll = Some(poll);
                                    let check_record = record.clone();
                                    let still_entitled = issuer
                                        .run_authority(move |authority| {
                                            Ok(authority.community_record_entitled(&check_record))
                                        })
                                        .await
                                        .unwrap_or(false)
                                        && issuer
                                            .authority
                                            .community_capabilities(&record)
                                            .contains(&super::authority::CommunityCapability::PublicMessages)
                                        && issuer.config.community.private_counterparty == fetched_mode
                                        && has_public_source
                                        && issuer.authority.masked_nodes().is_ok_and(|mask| !mask.contains(&node));
                                    if !still_entitled {
                                        Err(Code::NotFoundOrDenied)
                                    } else {
                                        resp.map(|resp| json!({
                                            "v": 1,
                                            "type": "transcript",
                                            "re": id,
                                            "node": resp.node,
                                            "message_id": resp.message_id,
                                            "replies": resp.replies,
                                            "has_more": resp.has_more,
                                        }))
                                    }
                                } else {
                                    hub.fetch_transcript(grants(&record), &node, &message_id, after, &masked)
                                        .await
                                        .map(|resp| json!({
                                            "v": 1,
                                            "type": "transcript",
                                            "re": id,
                                            "node": resp.node,
                                            "message_id": resp.message_id,
                                            "replies": resp.replies,
                                            "has_more": resp.has_more,
                                        }))
                                };
                                match fetched {
                                    Ok(payload) => {
                                        let wire_bytes = if community {
                                            let wire_bytes = payload.to_string().len();
                                            if hub
                                                .budgets
                                                .charge_community_bytes(
                                                    &record,
                                                    wire_bytes,
                                                    &issuer.config.community,
                                                )
                                                .is_err()
                                            {
                                                let _ = audit(0, "rate_limited").await;
                                                if send_error(
                                                    &mut socket,
                                                    Some(id),
                                                    Code::RateLimited,
                                                    false,
                                                )
                                                .await
                                                .is_err()
                                                {
                                                    break;
                                                }
                                                continue;
                                            }
                                            wire_bytes
                                        } else {
                                            0
                                        };
                                        #[cfg(test)]
                                        writer.queued_projection_gate(!body_fetch, true).await;
                                        if audit(wire_bytes, "ok").await.is_err() {
                                            if send_error(&mut socket, Some(id), Code::Internal, false)
                                                .await
                                                .is_err()
                                            {
                                                break;
                                            }
                                            continue;
                                        }
                                        if body_fetch {
                                            match send_audited_frame(
                                                &mut socket, &writer, &[&node], payload.to_string(), None, false,
                                                |state, _| state.body_release_allowed(&record, &node),
                                            ).await {
                                                Ok(()) => {},
                                                Err(WriteFailure::Ended) => break,
                                                Err(WriteFailure::ScopeBeforeHandoff) => {
                                                    if send_error(&mut socket, Some(id), Code::NotFoundOrDenied, false).await.is_err() {
                                                        break;
                                                    }
                                                }
                                            }
                                        } else {
                                            match send_audited_frame(
                                                &mut socket,
                                                &writer,
                                                &[&node],
                                                payload.to_string(),
                                                expected_poll.as_ref().map(|p| (hub.as_ref(), p)),
                                                false,
                                                |state, _| {
                                                    state.transcript_release_allowed(
                                                        &record,
                                                        &node,
                                                        community,
                                                    )
                                                },
                                            )
                                            .await
                                            {
                                                Ok(()) => {}
                                                Err(WriteFailure::Ended) => break,
                                                Err(WriteFailure::ScopeBeforeHandoff) => {
                                                    if send_error(
                                                        &mut socket,
                                                        Some(id),
                                                        Code::NotFoundOrDenied,
                                                        false,
                                                    )
                                                    .await
                                                    .is_err()
                                                    {
                                                        break;
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    Err(code) => {
                                        let outcome = match code {
                                            Code::NotFoundOrDenied => "not_found_or_denied",
                                            Code::CaptureDisabled => "capture_disabled",
                                            _ => "unavailable",
                                        };
                                        let _ = audit(0, outcome).await;
                                        let code = if code == Code::CaptureDisabled && !body_capture_reasons {
                                            Code::NotFoundOrDenied
                                        } else {
                                            code
                                        };
                                        if send_error(&mut socket, Some(id), code, false).await.is_err() {
                                            break;
                                        }
                                    }
                                }
                            }
                            Ok(ClientMessage::Subscribe { id, sub, scope, cursor, .. }) => {
                                let code = if subscriptions.contains_key(&sub) || live.contains_key(&sub) || public.contains_key(&sub)
                                    || harness_subscription.as_ref().is_some_and(|(_, _, active)| active == &sub) {
                                    Some(Code::DuplicateSub)
                                } else if subscriptions.len() + live.len() + public.len() + usize::from(harness_subscription.is_some()) >= limits.subscriptions_per_connection {
                                    Some(Code::TooManySubscriptions)
                                } else { None };
                                if let Some(code) = code {
                                    if send_error(&mut socket, Some(id), code, false).await.is_err() { break; }
                                    continue;
                                }
                                if community {
                                    if !public_roster || scope != Scope::Fleet || cursor.is_some() {
                                        if send_error(&mut socket, Some(id), Code::NotFoundOrDenied, false).await.is_err() { break; }
                                        continue;
                                    }
                                    match send_public_roster(&mut socket, &writer, &issuer, &record, &hub, &sub, Some(id), None).await {
                                        Ok(Some(roster)) => { public.insert(sub, roster); }
                                        Ok(None) => {}
                                        Err(WriteFailure::ScopeBeforeHandoff) => {
                                            if send_error(&mut socket, Some(id), Code::NotFoundOrDenied, false).await.is_err() { break; }
                                        }
                                        Err(WriteFailure::Ended) => break,
                                    }
                                    continue;
                                }
                                if let Scope::LiveView { node, session_id, generation } = scope {
                                    let source = live_view.as_ref().filter(|config| config.node == node)
                                        .map(|config| LiveSource::Local(config.lifecycle_socket.clone()))
                                        .or_else(|| (remote_live && issuer.config.remote_executors.iter()
                                            .any(|config| config.live_view && config.node == node))
                                            .then(|| LiveSource::Remote { next: Instant::now(), pending: None }));
                                    let Some(source) = source.filter(|_| issuer.authority.masked_nodes()
                                        .is_ok_and(|mask| !mask.contains(&node))) else {
                                        if send_error(&mut socket, Some(id), Code::NotFoundOrDenied, false).await.is_err() { break; }
                                        continue;
                                    };
                                    if send_value(&mut socket,&writer,json!({"v":1,"type":"subscribed","re":id,"sub":sub,"mode":"snapshot","stream_epoch":"live"})).await.is_err() { break; }
                                    let mut state = LiveSubscription { source, node, session_id, generation, after: 0, shown: None };
                                    if matches!(state.source, LiveSource::Local(_)) {
                                        match poll_local_live(&mut socket, &writer, &sub, &mut state).await {
                                            Ok(true) => {}
                                            Ok(false) => continue,
                                            Err(()) => break,
                                        }
                                    }
                                    live.insert(sub, state);
                                    continue;
                                }
                                match begin_subscription(&mut socket,&writer,&issuer,&hub,&record,&sub,scope,id,cursor,observe_activity,observe_executor,send_attribution,reply_transport_ids,read_continuity,endpoint_pages,endpoint_custom_title,endpoint_session_metadata).await {
                                    Ok(Some(state)) => { subscriptions.insert(sub,state); }
                                    Ok(None) => {}
                                    Err(()) => break,
                                }
                            }
                            Err(error) if (commands || labels) && error.code == Code::Unsupported => {
                                let command = super::command_wire::decode(
                                    text.as_bytes(), limits.max_json_depth,
                                    limits.max_string_bytes, super::command_wire::Carrier::WebSocket,
                                );
                                let command = match command {
                                    Ok(command) => command,
                                    Err(error) => {
                                        if send_error(&mut socket, error.reply, error.code, false).await.is_err() { break; }
                                        continue;
                                    }
                                };
                                let id = match &command {
                                    super::command_wire::CommandRequest::LabelSet{id,..}
                                    | super::command_wire::CommandRequest::Prepare { id, .. }
                                    | super::command_wire::CommandRequest::Commit { id, .. }
                                    | super::command_wire::CommandRequest::Lookup { id, .. }
                                    | super::command_wire::CommandRequest::ChoiceView { id, .. } => *id,
                                };
                                if !(if matches!(&command,super::command_wire::CommandRequest::LabelSet{..}) {labels} else {commands}) {
                                    if send_error(&mut socket,id,Code::CapabilityUnavailable,false).await.is_err(){break;}
                                    continue;
                                }
                                let reply = issuer.command_network(&record, &connection, command).await;
                                match reply {
                                    Ok(reply) => {
                                        match send_checked(&mut socket, &writer, &[], None, receipt_body(&writer,reply.body),
                                            Some((&issuer, &record, reply.request.as_ref())), None).await {
                                            Ok(()) => {}
                                            Err(WriteFailure::Ended) => break,
                                            Err(WriteFailure::ScopeBeforeHandoff) => {
                                                if send_error(&mut socket, id, Code::NotFoundOrDenied, false).await.is_err() { break; }
                                            }
                                        }
                                    }
                                    Err(refusal) => {
                                        if send_error(&mut socket, id, refusal.code, false).await.is_err() { break; }
                                    }
                                }
                            }
                            Err(error) => {
                                let code = if community && error.code == Code::Forbidden {
                                    Code::NotFoundOrDenied
                                } else {
                                    error.code
                                };
                                if send_error(&mut socket,error.reply,code,false).await.is_err() { break; }
                            }
                        }
                    }
                    Some(Ok(Message::Pong(body))) if body.as_ref() == b"xmsg" => { pong_deadline = None; }
                    Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(other) => { refuse_frame(&mut socket,other).await; break; }
                }
            }
            _ = public_changes.changed(), if !public.is_empty() => {
                if !update_public_rosters(&mut socket, &writer, &issuer, &record, &hub, &mut public).await {
                    break;
                }
            }
            _ = changes.changed(), if !subscriptions.is_empty() => {
                for (sub, state) in &mut subscriptions {
                    if drain(&mut socket,&writer,&issuer,&hub,&record,sub,state,observe_activity).await.is_err() {
                        break 'session;
                    }
                }
            }
            Some(RemotePage { sub, node, sequence, page, actor }) = remote_pages.recv() => {
                remote_nodes.remove(&node);
                let Some(state) = live.get_mut(&sub) else { continue };
                let LiveSource::Remote { next, pending } = &mut state.source else { continue };
                if pending.as_ref().map(|read| read.sequence) != Some(sequence) {
                    continue;
                }
                *pending = None;
                *next = Instant::now() + REMOTE_LIVE_POLL_INTERVAL;
                match send_live_page(&mut socket, &writer, &sub, state, page, actor.as_ref().map(|actor| (&record, actor))).await {
                    Ok(LivePage::Ended) => { live.remove(&sub); }
                    Ok(_) => {}
                    Err(()) => return,
                }
            }
            _ = async {
                if let Some((_, due)) = &next_remote_page {
                    tokio::time::sleep_until(*due).await;
                }
            }, if next_remote_page.is_some() => {
                let (sub, _) = next_remote_page.unwrap();
                let state = live.get_mut(&sub).unwrap();
                remote_nodes.insert(state.node.clone());
                remote_sequence += 1;
                state.start_remote(&sub, remote_sequence, &issuer, &record, remote_results.clone());
            }
            _ = live_tick.tick(), if has_local_live_view => {
                let mut ended = Vec::new();
                for (sub, state) in &mut live {
                    if !matches!(state.source, LiveSource::Local(_)) {
                        continue;
                    }
                    match poll_local_live(&mut socket, &writer, sub, state).await {
                        Ok(true) => {}
                        Ok(false) => ended.push(sub.clone()),
                        Err(()) => return,
                    }
                }
                for sub in ended { live.remove(&sub); }
            }
            _ = tokio::time::sleep_until(client_at + Duration::from_millis(limits.idle_close_ms)), if subscriptions.is_empty() && live.is_empty() && public.is_empty() => {
                let _ = close(&mut socket, 1000, "idle").await;
                break;
            }
            _ = ping.tick(), if pong_deadline.is_none() => {
                if socket.send(Message::Ping(hyper::body::Bytes::from_static(b"xmsg"))).await.is_err() { break; }
                pong_deadline = Some(tokio::time::Instant::now() + Duration::from_millis(limits.pong_timeout_ms));
            }
            _ = async {
                if let Some(deadline) = pong_deadline { tokio::time::sleep_until(deadline).await; }
                else { std::future::pending::<()>().await; }
            } => {
                let _ = close(&mut socket, 1011, "pong_timeout").await;
                break;
            }
            _ = tick.tick() => {
                if !public.is_empty() && !update_public_rosters(&mut socket, &writer, &issuer, &record, &hub, &mut public).await {
                    break;
                }
                if send_value(&mut socket,&writer,json!({"v":1,"type":"tick","server_at":stamp()})).await.is_err() { break; }
            }
            Some((node, mut payload, receipt)) = text_in.recv() => {
                if !body_capture_reasons && payload["code"] == json!(Code::CaptureDisabled) {
                    payload["code"] = json!(Code::NotFoundOrDenied);
                }
                // The mask is checked again at handoff; a node masked since the read sends no text.
                let nodes: Vec<&str> = node.as_deref().into_iter().collect();
                let text = payload.to_string();
                let body = payload.get("body").is_some() || receipt.is_some();
                let result = if let (true, Some(node), Some(message_id)) = (
                    body, node.as_deref(), payload["message_id"].as_str(),
                ) {
                    send_audited_frame(&mut socket, &writer, &nodes, text, None, false, |state, _| {
                        state.body_release_allowed(&record, node)
                            && receipt.as_ref().is_none_or(|receipt| {
                                super::text_batch::recipient_current(&hub, node, message_id, receipt)
                            })
                    }).await
                } else {
                    send(&mut socket, &writer, &nodes, None, text).await
                };
                match result {
                    Ok(()) => {}
                    Err(WriteFailure::Ended) => break,
                    Err(WriteFailure::ScopeBeforeHandoff) => {
                        if let Some(object) = payload.as_object_mut() {
                            object.remove("body");
                            object.remove("reply");
                            object.insert("code".into(), json!(Code::NotFoundOrDenied));
                        }
                        if send_value(&mut socket, &writer, payload).await.is_err() { break; }
                    }
                }
            }
            Some(_) = text_batches.join_next(), if !text_batches.is_empty() => {}
        }
    }
    live.clear();
    if viewer {
        finish_pending(&mut socket, &writer).await;
    }
}

async fn finish_pending(socket: &mut Socket, writer: &SessionWriter) {
    if let Some(Some(change)) = writer.live.change().now_or_never() {
        finish(socket, change).await;
    }
}

enum LiveSource {
    Local(std::path::PathBuf),
    Remote {
        next: Instant,
        pending: Option<PendingRemotePage>,
    },
}

struct PendingRemotePage {
    sequence: u64,
    // Dropping the subscription closes the channel and lets the read settle its audit.
    _cancel: watch::Sender<()>,
}

struct RemotePage {
    sub: String,
    node: String,
    sequence: u64,
    page: super::live_view::Read,
    actor: Option<super::executor_wire::RemoteActorConfig>,
}

struct LiveSubscription {
    source: LiveSource,
    node: String,
    session_id: String,
    generation: u64,
    after: u64,
    /// The availability last sent; an unchanged one with no rows sends nothing.
    shown: Option<String>,
}

impl LiveSubscription {
    fn remote_due(&self) -> Option<Instant> {
        match self.source {
            LiveSource::Remote {
                next,
                pending: None,
            } => Some(next),
            _ => None,
        }
    }

    fn start_remote(
        &mut self,
        sub: &str,
        sequence: u64,
        issuer: &Arc<Issuer>,
        record: &Record,
        results: mpsc::Sender<RemotePage>,
    ) {
        let LiveSource::Remote { pending, .. } = &mut self.source else {
            unreachable!();
        };
        let (cancel, cancelled) = watch::channel(());
        *pending = Some(PendingRemotePage {
            sequence,
            _cancel: cancel,
        });
        let (sub, issuer, record) = (sub.to_owned(), issuer.clone(), record.clone());
        let (node, session, generation, after) = (
            self.node.clone(),
            self.session_id.clone(),
            self.generation,
            self.after,
        );
        tokio::spawn(async move {
            let (page, actor) = super::live_view::read_remote(
                &issuer, &record, &node, &session, generation, after, cancelled,
            )
            .await;
            let _ = results
                .send(RemotePage {
                    sub,
                    node,
                    sequence,
                    page,
                    actor,
                })
                .await;
        });
    }
}

enum LivePage {
    Current,
    More,
    Ended,
}

async fn poll_local_live(
    socket: &mut Socket,
    writer: &SessionWriter,
    sub: &str,
    state: &mut LiveSubscription,
) -> Result<bool, ()> {
    let LiveSource::Local(path) = &state.source else {
        unreachable!();
    };
    let path = path.clone();
    for _ in 0..4 {
        let (path, session, generation, after) = (
            path.clone(),
            state.session_id.clone(),
            state.generation,
            state.after,
        );
        let page = tokio::task::spawn_blocking(move || {
            super::live_view::read(&path, &session, generation, after)
        })
        .await
        .unwrap_or_else(|_| super::live_view::Read::Failed("internal".into()));
        match send_live_page(socket, writer, sub, state, page, None).await? {
            LivePage::More => {}
            LivePage::Current => return Ok(true),
            LivePage::Ended => return Ok(false),
        }
    }
    Ok(true)
}

async fn send_live_page(
    socket: &mut Socket,
    writer: &SessionWriter,
    sub: &str,
    state: &mut LiveSubscription,
    page: super::live_view::Read,
    actor: Option<(&Record, &super::executor_wire::RemoteActorConfig)>,
) -> Result<LivePage, ()> {
    use super::live_view::Read;

    let available = match &page {
        Read::Rows { .. } => "ok".to_owned(),
        Read::Failed(code) => code.clone(),
        Read::Fenced | Read::Withdrawn => String::new(),
    };
    let unchanged = state.shown.as_ref() == Some(&available);
    let (message, more) = match page {
        Read::Rows {
            rows,
            next_after,
            more,
        } => {
            if rows.is_empty() && unchanged {
                return Ok(LivePage::Current);
            }
            state.after = next_after;
            (
                json!({"v":1,"type":"live_rows","sub":sub,"generation":state.generation,
                    "cursor":next_after,"available":"ok","rows":rows}),
                more,
            )
        }
        Read::Fenced | Read::Withdrawn => {
            let reason = if page == Read::Fenced {
                "generation_changed"
            } else {
                "scope_changed"
            };
            send_value(
                socket,
                writer,
                json!({"v":1,"type":"gap","sub":sub,
                "reason":reason,"unknown_loss":reason=="scope_changed","reset":true}),
            )
            .await?;
            return Ok(LivePage::Ended);
        }
        Read::Failed(_) if unchanged => return Ok(LivePage::Current),
        Read::Failed(code) => (
            json!({"v":1,"type":"live_rows","sub":sub,"generation":state.generation,
                "cursor":state.after,"available":code,"rows":[]}),
            false,
        ),
    };
    state.shown = Some(available);
    match send_checked(
        socket,
        writer,
        &[state.node.as_str()],
        None,
        message.to_string(),
        None,
        actor,
    )
    .await
    {
        Ok(()) => {}
        Err(WriteFailure::ScopeBeforeHandoff) => {
            // The node was masked or the scope moved: end the view with a content-free gap.
            send_value(
                socket,
                writer,
                json!({"v":1,"type":"gap","sub":sub,
                "reason":"scope_changed","unknown_loss":true,"reset":true}),
            )
            .await?;
            return Ok(LivePage::Ended);
        }
        Err(WriteFailure::Ended) => return Err(()),
    }
    Ok(if more {
        LivePage::More
    } else {
        LivePage::Current
    })
}

fn display(record: &Record) -> &str {
    match &record.grants {
        super::authority::Grants::Owner => "owner",
        super::authority::Grants::Machine { name, .. } => name,
        super::authority::Grants::Delegated { grant } => &grant.holder,
        super::authority::Grants::Community => "community",
        super::authority::Grants::Granted {
            preset, grant_name, ..
        } => match preset {
            Some(preset) => preset.name(),
            None => grant_name.as_str(),
        },
    }
}

async fn refuse_frame(socket: &mut Socket, frame: Result<Message, Error>) {
    let (code, reason) = match frame {
        Ok(Message::Binary(_)) => (1003, "text_only"),
        Err(Error::Capacity(_)) => (1009, "message_too_large"),
        Err(Error::Protocol(_)) => (1002, "protocol_error"),
        _ => (4400, "bad_message"),
    };
    let _ = close(socket, code, reason).await;
}

async fn finish(socket: &mut Socket, change: Invalidation) {
    let (code, reason) = match change.reason {
        InvalidationReason::LeaseExpired => (4401, "lease_expired"),
        InvalidationReason::Revoked => (4403, "revoked"),
        InvalidationReason::PolicyChanged => (4403, "policy_changed"),
    };
    let _ = tokio::time::timeout_at(change.cutoff.into(), close(socket, code, reason)).await;
}

async fn close(socket: &mut Socket, code: u16, reason: &'static str) -> Result<(), Error> {
    socket
        .send(Message::Close(Some(CloseFrame {
            code: CloseCode::from(code),
            reason: reason.into(),
        })))
        .await
}

async fn send_error(
    socket: &mut Socket,
    reply: Option<u32>,
    code: Code,
    fatal: bool,
) -> Result<(), Error> {
    send_error_with_reason(socket, reply, code, None, fatal).await
}

async fn send_error_with_reason(
    socket: &mut Socket,
    reply: Option<u32>,
    code: Code,
    reason: Option<&str>,
    fatal: bool,
) -> Result<(), Error> {
    let mut json = json!({"v":1,"type":"error","code":code,"fatal":fatal});
    if let Some(reply) = reply {
        json["re"] = json!(reply);
    }
    if let Some(reason) = reason {
        json["reason"] = json!(reason);
    }
    socket.send(Message::Text(json.to_string().into())).await
}

#[derive(Clone, Copy)]
enum WriteFailure {
    ScopeBeforeHandoff,
    Ended,
}

impl From<WriteFailure> for () {
    fn from(_: WriteFailure) {}
}

async fn send_pane(
    socket: &mut Socket,
    writer: &SessionWriter,
    issuer: &Issuer,
    record: &Record,
    id: u32,
    target: &Scope,
    snapshot: super::pane_view::Snapshot,
) -> Result<(), WriteFailure> {
    let Scope::LiveView {
        node,
        session_id,
        generation,
    } = target
    else {
        return Err(WriteFailure::ScopeBeforeHandoff);
    };
    let bytes = snapshot.text.len();
    let payload = json!({"v":1, "type":"pane_view", "re":id, "node":node,
        "session_id":session_id, "generation":generation, "text":snapshot.text,
        "truncated":snapshot.truncated})
    .to_string();
    if payload.len() > super::pane_view::MAX_FRAME {
        return Err(WriteFailure::ScopeBeforeHandoff);
    }
    send_audited_frame(socket, writer, &[node], payload, None, false, |state, _| {
        super::pane_view::complete(
            issuer,
            state,
            record,
            target,
            bytes,
            snapshot.remote.as_ref(),
        )
    })
    .await
}

#[allow(clippy::too_many_arguments)]
async fn send_existing_pane(
    socket: &mut Socket,
    writer: &SessionWriter,
    issuer: &Issuer,
    record: &Record,
    id: u32,
    node: &str,
    session_id: &str,
    snapshot: super::pane_view::ExistingSnapshot,
) -> Result<(), WriteFailure> {
    let bytes = snapshot.text.len();
    let payload = json!({
        "v": 1, "type": "existing_pane_view", "re": id, "node": node,
        "session_id": session_id, "text": snapshot.text,
        "truncated": snapshot.truncated, "unlocked_by": snapshot.unlocked_by
    })
    .to_string();
    if payload.len() > super::pane_view::MAX_FRAME {
        return Err(WriteFailure::ScopeBeforeHandoff);
    }
    send_audited_frame(socket, writer, &[node], payload, None, false, |state, _| {
        super::pane_view::existing_complete(issuer, state, record, node, session_id, bytes)
    })
    .await
}

#[allow(clippy::too_many_arguments)]
async fn send_public_message_body(
    socket: &mut Socket,
    writer: &SessionWriter,
    issuer: &Issuer,
    hub: &ReadHub,
    record: &Record,
    id: u32,
    node: &str,
    message_id: &str,
) -> Result<(), WriteFailure> {
    use super::authority::CommunityCapability::PublicMessages;
    let denied = WriteFailure::ScopeBeforeHandoff;
    let entitled = |current: &Record| {
        current.policy_generation == record.policy_generation
            && issuer
                .authority
                .community_capabilities(current)
                .contains(&PublicMessages)
    };
    let check_record = record.clone();
    let record_entitled = issuer
        .run_authority(move |authority| Ok(authority.community_record_entitled(&check_record)))
        .await
        .unwrap_or(false);
    if !record_entitled
        || !entitled(record)
        || issuer
            .authority
            .masked_nodes()
            .map_or(true, |mask| mask.contains(node))
        || hub
            .budgets
            .take_community_read(record, &issuer.config.community)
            .is_err()
    {
        return Err(denied);
    }
    let poll = hub.public_poll.borrow().clone();
    let source = poll
        .nodes
        .iter()
        .find(|source| source.node == node && source.healthy)
        .ok_or(denied)?;
    if !source
        .endpoints
        .iter()
        .any(|endpoint| endpoint.verdict.is_public())
    {
        return Err(denied);
    }
    let response = hub
        .fetch_public_message_body(node, message_id)
        .await
        .ok_or(denied)?;
    if !response.valid_for(node, message_id)
        || !source
            .endpoints
            .iter()
            .any(|endpoint| endpoint.key == response.witness && endpoint.verdict.is_public())
    {
        return Err(denied);
    }
    let payload = json!({
        "v": 1,
        "type": "message_body",
        "re": id,
        "node": node,
        "message_id": message_id,
        "body": response.body,
    })
    .to_string();
    #[cfg(test)]
    writer.queued_projection_gate(true, true).await;
    send_audited_frame(
        socket,
        writer,
        &[node],
        payload,
        Some((hub, &poll)),
        false,
        |state, bytes| {
            let Ok(current) = state.community_record(&record.record_id) else {
                return false;
            };
            entitled(&current)
                && !state.node_masked(node)
                && hub
                    .budgets
                    .charge_community_bytes(&current, bytes, &issuer.config.community)
                    .is_ok()
                && state
                    .audit_community_read(&current, "message_body", node, message_id, bytes, "ok")
                    .is_ok()
        },
    )
    .await
}

async fn send_audited_frame(
    socket: &mut Socket,
    writer: &SessionWriter,
    nodes: &[&str],
    payload: String,
    public_poll: Option<(&ReadHub, &Arc<super::public_projection::Poll>)>,
    live_harness: bool,
    complete: impl FnOnce(&super::authority::State, usize) -> bool,
) -> Result<(), WriteFailure> {
    let bytes = payload.len();
    let limit = writer
        .limits
        .max_server_frame_bytes
        .min(writer.limits.max_server_message_bytes);
    if bytes > limit {
        return Err(WriteFailure::ScopeBeforeHandoff);
    }
    #[cfg(test)]
    if public_poll.is_some() {
        writer.queued_projection_gate(!nodes.is_empty(), true).await;
    }
    tokio::time::timeout(
        Duration::from_millis(if live_harness {
            writer.limits.slow_consumer_close_ms.min(2_000)
        } else {
            writer.limits.slow_consumer_close_ms
        }),
        async {
            poll_fn(|cx| {
                match writer.handoff(nodes.iter().copied(), None, || {
                    Pin::new(&mut *socket).poll_ready(cx)
                }) {
                    Ok(poll) => poll.map_err(|_| WriteFailure::Ended),
                    Err(_) => Poll::Ready(Err(WriteFailure::ScopeBeforeHandoff)),
                }
            })
            .await?;
            let frame = RawFrame::message(payload.into_bytes(), OpCode::Data(Data::Text), true);
            {
                let held_poll = std::cell::OnceCell::new();
                writer
                    .live
                    .authorize_payload_by_state(
                        nodes.iter().copied(),
                        |state| {
                            if let Some((hub, expected)) = public_poll {
                                let current = held_poll.get_or_init(|| hub.public_poll.borrow());
                                if !Arc::ptr_eq(current, expected) {
                                    return false;
                                }
                            }
                            complete(state, bytes)
                        },
                        || {
                            Pin::new(&mut *socket)
                                .start_send(Message::Frame(frame))
                                .map_err(|_| WriteFailure::Ended)
                        },
                    )
                    .map_err(|_| WriteFailure::ScopeBeforeHandoff)??;
            }
            #[cfg(test)]
            if live_harness {
                writer.queued_projection_gate(true, false).await;
            }
            poll_fn(|cx| {
                match writer.handoff(nodes.iter().copied(), None, || {
                    Pin::new(&mut *socket).poll_flush(cx)
                }) {
                    Ok(poll) => poll.map_err(|_| WriteFailure::Ended),
                    Err(_) => Poll::Ready(Err(WriteFailure::Ended)),
                }
            })
            .await
        },
    )
    .await
    .map_err(|_| WriteFailure::Ended)?
}

#[allow(clippy::too_many_arguments)]
async fn send_public_roster(
    socket: &mut Socket,
    writer: &SessionWriter,
    issuer: &Issuer,
    record: &super::authority::Record,
    hub: &ReadHub,
    sub: &str,
    reply: Option<u32>,
    previous: Option<&super::public_projection::Roster>,
) -> Result<Option<super::public_projection::Roster>, WriteFailure> {
    let poll = hub.public_poll.borrow().clone();
    let masked = issuer
        .authority
        .masked_nodes()
        .map_err(|_| WriteFailure::Ended)?;
    let roster = poll.project(issuer.config.community.private_counterparty, &masked);
    if previous == Some(&roster) {
        return Ok(None);
    }
    let frame = if let Some(id) = reply {
        json!({"v":1,"type":"public_roster","re":id,"sub":sub,"roster":roster})
    } else {
        let removed = previous.map_or_else(Vec::new, |old| roster.removed_since(old));
        json!({"v":1,"type":"public_roster_changed","sub":sub,"removed":removed,"roster":roster})
    };
    let nodes: Vec<_> = roster.nodes().collect();
    send_audited_frame(
        socket,
        writer,
        &nodes,
        frame.to_string(),
        Some((hub, &poll)),
        false,
        |state, bytes| {
            if record.class != super::authority::Class::Community {
                return true;
            }
            state
                .audit_community_read(record, "roster", "*", "", bytes, "ok")
                .is_ok()
        },
    )
    .await?;
    Ok(Some(roster))
}

async fn update_public_rosters(
    socket: &mut Socket,
    writer: &SessionWriter,
    issuer: &Issuer,
    record: &super::authority::Record,
    hub: &ReadHub,
    subscriptions: &mut BTreeMap<String, super::public_projection::Roster>,
) -> bool {
    for (sub, previous) in subscriptions {
        match send_public_roster(
            socket,
            writer,
            issuer,
            record,
            hub,
            sub,
            None,
            Some(previous),
        )
        .await
        {
            Ok(Some(current)) => *previous = current,
            Ok(None) | Err(WriteFailure::ScopeBeforeHandoff) => {}
            Err(WriteFailure::Ended) => return false,
        }
    }
    true
}

async fn send_value(socket: &mut Socket, writer: &SessionWriter, value: Value) -> Result<(), ()> {
    send(socket, writer, &[], None, value.to_string())
        .await
        .map_err(Into::into)
}

async fn send(
    socket: &mut Socket,
    writer: &SessionWriter,
    nodes: &[&str],
    source: Option<(&ReadHub, &Sequenced)>,
    payload: String,
) -> Result<(), WriteFailure> {
    if let Some(reader) = &writer.commands {
        #[cfg(test)]
        if source.is_some() {
            reader.issuer.commands.pause_data_send_for_test().await;
        }
        for _ in 0..reader.issuer.config.receipt_lane_max {
            if reader.overloaded.notified().now_or_never().is_some() {
                let _ = close(socket, 4408, "slow_consumer").await;
                return Err(WriteFailure::Ended);
            }
            let reply = reader.receiver.lock().await.try_recv();
            let Ok(reply) = reply else { break };
            send_command_push(socket, writer, reply).await?;
        }
    }
    send_checked(socket, writer, nodes, source, payload, None, None).await
}

fn receipt_body(writer: &SessionWriter, mut body: Value) -> String {
    if !writer.destination_receipts {
        if let Some(message) = body.get_mut("message").and_then(Value::as_object_mut) {
            message.remove("commit_id");
            if message.remove("delivery").is_some_and(|v| v != "delivered") {
                body.as_object_mut().unwrap().remove("message");
                body["outcome"] = json!("effect_unknown");
                body["code"] = json!("outcome_unknown");
            }
        }
        if body["code"] == "destination_gap" {
            body["code"] = json!("outcome_unknown");
        }
    }
    body.to_string()
}

async fn send_command_push(
    socket: &mut Socket,
    writer: &SessionWriter,
    reply: super::command::Reply,
) -> Result<(), WriteFailure> {
    let reader = writer.commands.as_ref().ok_or(WriteFailure::Ended)?;
    match send_checked(
        socket,
        writer,
        &[],
        None,
        receipt_body(writer, reply.body),
        Some((&reader.issuer, &reader.record, reply.request.as_ref())),
        None,
    )
    .await
    {
        Ok(()) | Err(WriteFailure::ScopeBeforeHandoff) => Ok(()),
        Err(WriteFailure::Ended) => Err(WriteFailure::Ended),
    }
}

async fn send_checked(
    socket: &mut Socket,
    writer: &SessionWriter,
    nodes: &[&str],
    source: Option<(&ReadHub, &Sequenced)>,
    payload: String,
    command: Option<(
        &Issuer,
        &Record,
        Option<&super::command_wire::StoredCommandRequest>,
    )>,
    remote_actor: Option<(&Record, &super::executor_wire::RemoteActorConfig)>,
) -> Result<(), WriteFailure> {
    #[cfg(test)]
    if let Some((issuer, _, _)) = command {
        if issuer.commands.before_handoff().await {
            return Err(WriteFailure::Ended);
        }
    }
    #[cfg(test)]
    writer
        .queued_projection_gate(!nodes.is_empty(), source.is_none())
        .await;
    let limits = &writer.limits;
    if payload.len() > limits.max_server_message_bytes {
        return Err(WriteFailure::Ended);
    }
    let count = payload.len().div_ceil(limits.max_server_frame_bytes);
    tokio::time::timeout(
        Duration::from_millis(limits.slow_consumer_close_ms),
        async {
            for (index, chunk) in payload
                .as_bytes()
                .chunks(limits.max_server_frame_bytes)
                .enumerate()
            {
                let (guarded, cursor) = if index == 0 {
                    (nodes, source)
                } else {
                    (&[][..], None)
                };
                let refused = || {
                    if index == 0 && writer.still_live() {
                        WriteFailure::ScopeBeforeHandoff
                    } else {
                        WriteFailure::Ended
                    }
                };
                poll_fn(|cx| {
                    match writer.handoff(guarded.iter().copied(), cursor, || {
                        Pin::new(&mut *socket).poll_ready(cx)
                    }) {
                        Ok(poll) => poll.map_err(|_| WriteFailure::Ended),
                        Err(_) => Poll::Ready(Err(refused())),
                    }
                })
                .await?;
                let opcode = OpCode::Data(if index == 0 {
                    Data::Text
                } else {
                    Data::Continue
                });
                let frame = RawFrame::message(
                    hyper::body::Bytes::copy_from_slice(chunk),
                    opcode,
                    index + 1 == count,
                );
                let handoff = || Pin::new(&mut *socket).start_send(Message::Frame(frame));
                if let Some((issuer, record, request)) = command.filter(|_| index == 0) {
                    writer
                        .live
                        .authorize_payload_by_state(
                            [],
                            |state| match request {
                                Some(request) => issuer
                                    .command_entitled_stored(state, &record.record_id, request)
                                    .is_ok(),
                                None => state.command_record(&record.record_id).is_ok(),
                            },
                            handoff,
                        )
                        .map_err(|_| refused())?
                } else if let Some((record, expected)) = remote_actor.filter(|_| index == 0) {
                    let [node] = guarded else {
                        return Err(refused());
                    };
                    writer
                        .live
                        .authorize_payload_by_state(
                            [*node],
                            |state| {
                                super::live_view::actor(state, record, node).as_ref()
                                    == Some(expected)
                            },
                            handoff,
                        )
                        .map_err(|_| refused())?
                } else {
                    writer
                        .handoff(guarded.iter().copied(), cursor, handoff)
                        .map_err(|_| refused())?
                }
                .map_err(|_| WriteFailure::Ended)?;
                poll_fn(|cx| {
                    match writer.handoff([], None, || Pin::new(&mut *socket).poll_flush(cx)) {
                        Ok(poll) => poll.map_err(|_| WriteFailure::Ended),
                        Err(_) => Poll::Ready(Err(WriteFailure::Ended)),
                    }
                })
                .await?;
            }
            Ok(())
        },
    )
    .await
    .map_err(|_| WriteFailure::Ended)?
}

fn read_scope(
    issuer: &Issuer,
    hub: &ReadHub,
    record: &Record,
    activity: bool,
) -> Option<(Value, Vec<String>)> {
    let viewer = record.grants.is_coarse_projection(record.class);
    let mask = issuer.authority.masked_nodes().ok()?;
    let projection = Projection {
        reply_transport_ids: false,
        endpoint_pages: false,
        endpoint_custom_title: false,
        endpoint_session_metadata: false,
        transcript_grant: record
            .grants
            .has_permission(super::authority::Permission::Transcript),
        viewer,
        scope: &Scope::Fleet,
        grants: grants(record),
        masked: &|node| mask.contains(node),
        activity,
    };
    let (snapshot, epoch) = hub.frozen(&projection, false).ok()??;
    let peer = hub.peer_client();
    let mut sources = Vec::new();
    let mut witnesses = Vec::new();
    let mut nodes = Vec::new();
    for node in snapshot.nodes.into_iter().take(256) {
        if node.history_hidden
            || mask.contains(&node.node)
            || node.status == super::protocol::Status::RemovedRetained
        {
            continue;
        }
        let origin = peer
            .as_ref()
            .and_then(|client| client.harness_origin(&node.node));
        if !viewer && node.status == super::protocol::Status::Healthy && origin.is_some() {
            for entry in &node.endpoints {
                if witnesses.len() == 256 {
                    break;
                }
                if entry.activity_stale != Some(false)
                    || entry.descriptor.state
                        != crate::observe_export::RegistrationState::Registered
                    || !projection.endpoint_allowed(&node.node, &entry.descriptor.id)
                {
                    continue;
                }
                if let Some(activity) = &entry.activity {
                    witnesses.push(json!({
                        "endpoint": entry.descriptor.id,
                        "state_epoch": activity.state_epoch,
                        "incarnation": activity.incarnation,
                    }));
                }
            }
        }
        sources.push(json!({"node": node.node, "via_hub": node.via_hub, "origin": origin}));
        nodes.push(node.node.clone());
    }
    let observe: Vec<_> = grants(record)
        .iter()
        .filter(|scope| {
            !viewer
                && matches!(
                    scope,
                    Scope::Fleet | Scope::Node { .. } | Scope::Session { .. }
                )
        })
        .collect();
    let authority = issuer.authority.locked().ok()?;
    let body: Vec<_> = observe
        .iter()
        .filter(|scope| match scope {
            Scope::Fleet => record.grants == super::authority::Grants::Owner,
            Scope::Node { node } => authority.allows_message_body(record, Some(node)),
            _ => false,
        })
        .collect();
    let reply: Vec<_> = observe
        .iter()
        .filter(|scope| match scope {
            Scope::Fleet => record.grants == super::authority::Grants::Owner,
            Scope::Node { node } => record.grants.allows_transcript_node(node),
            _ => false,
        })
        .collect();
    Some((
        json!({
            "epoch": epoch, "sources": sources, "witnesses": witnesses,
            "observe": observe, "body": body, "reply": reply
        }),
        nodes,
    ))
}

#[allow(clippy::too_many_arguments)]
async fn begin_subscription(
    socket: &mut Socket,
    writer: &SessionWriter,
    issuer: &Issuer,
    hub: &ReadHub,
    record: &Record,
    sub: &str,
    scope: Scope,
    id: u32,
    cursor: Option<String>,
    activity: bool,
    observe_executor: bool,
    send_attribution: bool,
    reply_transport_ids: bool,
    read_continuity: bool,
    endpoint_pages: bool,
    endpoint_custom_title: bool,
    endpoint_session_metadata: bool,
) -> Result<Option<Subscription>, ()> {
    if matches!(scope, Scope::Executor { .. }) && !observe_executor {
        send_error(socket, Some(id), Code::CapabilityUnavailable, false)
            .await
            .map_err(|_| ())?;
        return Ok(None);
    }
    let mask = issuer.authority.masked_nodes().map_err(|_| ())?;
    let transcript_grant = record
        .grants
        .has_permission(super::authority::Permission::Transcript);
    let projection = Projection {
        reply_transport_ids,
        endpoint_pages,
        endpoint_custom_title,
        endpoint_session_metadata,
        transcript_grant,
        viewer: record.grants.is_coarse_projection(record.class),
        scope: &scope,
        grants: grants(record),
        masked: &|node| mask.contains(node),
        activity,
    };
    let Some((snapshot, epoch)) = hub.frozen(&projection, true)? else {
        if projection.viewer {
            send_value(
                socket,
                writer,
                json!({"v":1,"type":"error","re":id,"code":Code::NotFoundOrDenied,"fatal":false}),
            )
            .await?;
        } else {
            send_error(socket, Some(id), Code::NotFoundOrDenied, false)
                .await
                .map_err(|_| ())?;
        }
        return Ok(None);
    };
    let audit_record = record.clone();
    let audit_scope = scope.clone();
    let is_viewer = projection.viewer;
    issuer
        .run_authority(move |authority| {
            if is_viewer {
                authority.audit_viewer_subscription(&audit_record, &audit_scope)
            } else {
                authority.audit_grant_use(&audit_record, "grant_subscribe", Some(&audit_scope))
            }
        })
        .await
        .map_err(|_| ())?;
    let partition =
        partition_for_client(&scope, record, &writer.attention_capabilities).map_err(|_| ())?;
    #[cfg(feature = "mc-contracts")]
    let cursor = cursor.filter(|_| writer.reads.is_none() || scope != Scope::Fleet);
    let resume = cursor
        .as_deref()
        .map(|cursor| hub.resume(cursor, &partition));
    let mode = if matches!(resume, Some(Ok(_))) {
        "resume"
    } else {
        "snapshot"
    };
    send_value(
        socket,
        writer,
        json!({"v":1,"type":"subscribed","re":id,"sub":sub,"mode":mode,"stream_epoch":epoch}),
    )
    .await?;
    let mut subscription = Subscription {
        scope,
        partition,
        seq: snapshot.watermark,
        viewer_seq: 0,
        replay_through: None,
        masked: mask.clone(),
        send_attribution,
        reply_transport_ids,
        continuity_pending: read_continuity,
        read_continuity,
        endpoint_pages,
        endpoint_custom_title,
        endpoint_session_metadata,
    };
    let projection = Projection {
        reply_transport_ids,
        endpoint_pages,
        endpoint_custom_title,
        endpoint_session_metadata,
        transcript_grant,
        viewer: record.grants.is_coarse_projection(record.class),
        scope: &subscription.scope,
        grants: grants(record),
        masked: &|node| mask.contains(node),
        activity,
    };
    match resume {
        Some(Ok(seq)) => {
            subscription.seq = seq;
            subscription.replay_through = Some(snapshot.watermark);
        }
        Some(Err(reason)) => {
            gap(socket, writer, sub, reason).await?;
            parts(
                socket,
                writer,
                issuer,
                record,
                hub,
                sub,
                &subscription.partition,
                snapshot,
                &epoch,
                &projection,
            )
            .await?;
        }
        None => {
            parts(
                socket,
                writer,
                issuer,
                record,
                hub,
                sub,
                &subscription.partition,
                snapshot,
                &epoch,
                &projection,
            )
            .await?
        }
    }
    drain(
        socket,
        writer,
        issuer,
        hub,
        record,
        sub,
        &mut subscription,
        activity,
    )
    .await?;
    Ok(Some(subscription))
}

async fn gap(
    socket: &mut Socket,
    writer: &SessionWriter,
    sub: &str,
    reason: Reset,
) -> Result<(), ()> {
    let reason = match reason {
        Reset::CursorInvalid => "cursor_invalid",
        Reset::CursorExpired => "cursor_expired",
        Reset::EpochChanged => "epoch_changed",
        Reset::ScopeChanged => "scope_changed",
        Reset::SlowConsumer => "slow_consumer",
    };
    send_value(
        socket,
        writer,
        json!({"v":1,"type":"gap","sub":sub,"reason":reason,"unknown_loss":true,"reset":true}),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn drain(
    socket: &mut Socket,
    writer: &SessionWriter,
    issuer: &Issuer,
    hub: &ReadHub,
    record: &Record,
    sub: &str,
    state: &mut Subscription,
    activity: bool,
) -> Result<(), ()> {
    let mut scope_fenced = false;
    'batch: loop {
        let mask = issuer.authority.masked_nodes().map_err(|_| ())?;
        let projection = Projection {
            reply_transport_ids: state.reply_transport_ids,
            endpoint_pages: state.endpoint_pages,
            endpoint_custom_title: state.endpoint_custom_title,
            endpoint_session_metadata: state.endpoint_session_metadata,
            transcript_grant: record
                .grants
                .has_permission(super::authority::Permission::Transcript),
            viewer: record.grants.is_coarse_projection(record.class),
            scope: &state.scope,
            grants: grants(record),
            masked: &|node| mask.contains(node),
            activity,
        };
        if scope_fenced
            || state
                .masked
                .symmetric_difference(&mask)
                .any(|node| projection.observes_mask(node))
        {
            let (snapshot, epoch) = hub.frozen(&projection, false)?.ok_or(())?;
            gap(socket, writer, sub, Reset::ScopeChanged).await?;
            state.continuity_pending = state.read_continuity;
            state.seq = snapshot.watermark;
            state.replay_through = None;
            parts(
                socket,
                writer,
                issuer,
                record,
                hub,
                sub,
                &state.partition,
                snapshot,
                &epoch,
                &projection,
            )
            .await?;
        }
        state.masked.clone_from(&mask);
        scope_fenced = false;
        let replaying = state
            .replay_through
            .is_some_and(|through| state.seq < through);
        let batch = match hub.after(state.seq, &projection, 8, replaying) {
            Ok(events) => events,
            Err(reason) => {
                let (snapshot, epoch) = hub.frozen(&projection, false)?.ok_or(())?;
                gap(socket, writer, sub, reason).await?;
                state.continuity_pending = state.read_continuity;
                state.seq = snapshot.watermark;
                state.replay_through = None;
                parts(
                    socket,
                    writer,
                    issuer,
                    record,
                    hub,
                    sub,
                    &state.partition,
                    snapshot,
                    &epoch,
                    &projection,
                )
                .await?;
                continue;
            }
        };
        if batch.coalesced {
            send_value(socket, writer, json!({"v":1,"type":"gap","sub":sub,"reason":"coalesced","unknown_loss":false,"reset":false})).await?;
        }
        for event in batch.events {
            use super::protocol::Delta;
            if let Delta::AttentionUpserted { item }
            | Delta::AttentionCleared { removed: item, .. } = &event.delta
            {
                if !writer.supports_attention(item) {
                    continue;
                }
            }
            #[cfg(feature = "mc-contracts")]
            if writer.reads.is_some()
                && state.scope == Scope::Fleet
                && matches!(&event.delta, super::protocol::Delta::Exchange { .. })
            {
                continue;
            }
            let cursor = hub.cursor(event.seq, &state.partition)?;
            let seq = if projection.viewer {
                state.viewer_seq + 1
            } else {
                event.seq
            };
            let mut delta = project_executor_delta(issuer, record, &event.delta);
            if !writer.decision_decider {
                if let super::protocol::Delta::ExecutorChanged { view } = delta.to_mut() {
                    for session in &mut view.sessions {
                        if let Some(ld) = session.attention.last_decision.as_mut() {
                            ld.decider = None;
                        }
                    }
                }
            }
            let mut message = json!({"v":1,"type":"event","sub":sub,"seq":seq,"cursor":cursor,"at":event.at,"delta":delta});
            if state.send_attribution {
                if let super::protocol::Delta::Exchange { node, event } = delta.as_ref() {
                    if let Some(actor) = issuer.authority.locked().ok().and_then(|authority| {
                        super::send::projected_attribution(&authority, record, node, event)
                    }) {
                        message["delta"]["outgoing"] = actor;
                    }
                }
            }
            if event.repeated_exchange && message["delta"].get("outgoing").is_none() {
                continue;
            }
            if event.repeated_exchange || state.replay_through.is_some_and(|max| event.seq <= max) {
                message["replayed"] = json!(true);
            }
            let nodes: Vec<_> = delta.history_nodes().collect();
            match send(
                socket,
                writer,
                &nodes,
                Some((hub, &event)),
                message.to_string(),
            )
            .await
            {
                Ok(()) => {
                    if projection.viewer {
                        state.viewer_seq = seq;
                    }
                }
                Err(WriteFailure::ScopeBeforeHandoff) => {
                    scope_fenced = true;
                    continue 'batch;
                }
                Err(WriteFailure::Ended) => return Err(()),
            }
        }
        if state.seq == batch.through {
            if state.continuity_pending && state.scope == Scope::Fleet {
                let (proof, nodes) = read_scope(issuer, hub, record, activity).unwrap_or_default();
                let mut ready =
                    json!({"v":1, "type":"continuity_ready", "sub":sub, "read_scope":proof});
                if ready.to_string().len() > writer.limits.max_server_message_bytes {
                    ready["read_scope"] = Value::Null;
                }
                let release: Vec<_> = nodes.iter().map(String::as_str).collect();
                send(socket, writer, &release, None, ready.to_string())
                    .await
                    .map_err(|_| ())?;
                state.continuity_pending = false;
            }
            return Ok(());
        }
        state.seq = batch.through;
    }
}

#[allow(clippy::too_many_arguments)]
async fn parts(
    socket: &mut Socket,
    writer: &SessionWriter,
    issuer: &Issuer,
    record: &Record,
    hub: &ReadHub,
    sub: &str,
    partition: &Partition,
    mut snapshot: Frozen,
    epoch: &str,
    projection: &Projection<'_>,
) -> Result<(), ()> {
    if let Some(view) = &mut snapshot.executor {
        project_executor_view(issuer, record, view);
        if !writer.decision_decider {
            for session in &mut view.sessions {
                if let Some(ld) = session.attention.last_decision.as_mut() {
                    ld.decider = None;
                }
            }
        }
    }
    let cursor = hub.cursor(snapshot.watermark, partition)?;
    let server_at = stamp();
    let mut number = 0;
    let mut used = 0usize;
    let mut truncated = false;
    let format = |nodes: &[super::protocol::Node],
                  attention: Option<&[super::protocol::Attention]>,
                  executor: Option<&super::executor_wire::ExecutorView>,
                  part,
                  final_part: bool,
                  truncated| {
        serde_json::to_string(&SnapshotMessage {
            v: 1,
            r#type: "snapshot",
            sub: Some(sub),
            part,
            final_part,
            stream_epoch: epoch,
            cursor: final_part.then_some(cursor.as_str()),
            server_at,
            truncated,
            nodes,
            attention,
            executor,
        })
        .map_err(|_| ())
    };
    for node in snapshot
        .nodes
        .iter()
        .filter_map(|node| projection.project_node(node))
    {
        #[cfg(feature = "mc-contracts")]
        let node = if let Some(edge) = &writer.reads {
            if *projection.scope == Scope::Fleet
                && !node.history_hidden
                && node.status != super::protocol::Status::RemovedRetained
            {
                edge.roster(node).await?
            } else {
                node
            }
        } else {
            node
        };
        let frame = format(std::slice::from_ref(&node), None, None, number, false, None)?;
        if frame.len() > writer.limits.max_server_message_bytes
            || used.saturating_add(frame.len())
                > writer.limits.snapshot_max_bytes.saturating_sub(1024)
        {
            truncated = true;
            break;
        }
        used += frame.len();
        number += 1;
        let guards: Vec<_> = node.history_nodes().collect();
        send(socket, writer, &guards, None, frame).await?;
    }
    if let Some(items) = &mut snapshot.attention {
        items.retain(|item| writer.supports_attention(item));
    }
    let mut attention = snapshot.attention.as_deref();
    loop {
        let frame = format(
            &[],
            attention,
            snapshot.executor.as_ref(),
            number,
            true,
            Some(truncated),
        )?;
        if frame.len() <= writer.limits.max_server_message_bytes {
            let guarded: Vec<_> = attention
                .iter()
                .flat_map(|items| items.iter())
                .filter(|item| item.endpoint.is_some())
                .map(|item| item.node.as_str())
                .chain(
                    snapshot
                        .executor
                        .as_ref()
                        .and_then(super::executor_wire::ExecutorView::attach_node),
                )
                .collect();
            return send(socket, writer, &guarded, None, frame)
                .await
                .map_err(Into::into);
        }
        let items = attention.filter(|items| !items.is_empty()).ok_or(())?;
        attention = Some(&items[..items.len() / 2]);
        truncated = true;
    }
}

fn stamp() -> i64 {
    crate::storage::now_epoch_secs().saturating_mul(1000)
}

#[cfg(test)]
mod community_tests;
#[cfg(test)]
mod viewer_tests;
