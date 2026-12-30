use std::collections::{HashMap, HashSet};
use std::sync::{atomic::AtomicU64, Arc, Mutex};
use std::time::Duration;

use rustls::pki_types::CertificateDer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use xmsg::error::AppError;
use xmsg::fed::{
    ack_federated_inbox, fed_sessions_call, generate_self_signed_ed25519, get_federated_inbox,
    make_tls_acceptor, poll_federated_replies, send_federated_message, send_federated_reply,
    FedEnvelope, FedReplyEnvelope, FedState, FedTarget, PeerConfig, PeersMap, RateLimiter,
};
use xmsg::storage;

enum MockReply {
    Overrun(u16),
    MidBodyDrop(u16),
    Status413,
    SendIdempotentOrOverrun {
        seen: Arc<Mutex<HashSet<String>>>,
        delivered: Arc<Mutex<usize>>,
        first_overrun: bool,
    },
}

async fn read_http_request<S: AsyncReadExt + Unpin>(stream: &mut S) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut tmp).await.unwrap();
        assert!(n > 0, "client closed before sending HTTP headers");
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let headers = String::from_utf8_lossy(&buf[..header_end]);
    let content_len = headers
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            if k.eq_ignore_ascii_case("content-length") {
                v.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    while buf.len() < header_end + content_len {
        let n = stream.read(&mut tmp).await.unwrap();
        assert!(n > 0, "client closed before sending full HTTP body");
        buf.extend_from_slice(&tmp[..n]);
    }
    buf
}

async fn spawn_mock_peer(replies: Vec<MockReply>) -> (FedState, tokio::task::JoinHandle<()>) {
    let (client_cert, client_key, client_pin) = generate_self_signed_ed25519("sender").unwrap();
    let (peer_cert, peer_key, peer_pin) = generate_self_signed_ed25519("peer").unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let acceptor = make_tls_acceptor(
        &[CertificateDer::from(peer_cert)],
        &peer_key,
        Arc::new(PeersMap::new(HashMap::from([(
            "sender".into(),
            PeerConfig {
                name: "sender".into(),
                pin: Some(client_pin),
                allow: vec!["send".into(), "reply".into(), "list".into()],
                ..Default::default()
            },
        )]))),
    )
    .unwrap();

    let server = tokio::spawn(async move {
        for reply in replies {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let req_bytes = read_http_request(&mut tls).await;
            match reply {
                MockReply::Overrun(status) => {
                    let body = vec![b'x'; 80 * 1024];
                    let head = format!(
                        "HTTP/1.1 {status} OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n",
                        body.len()
                    );
                    let _ = tls.write_all(head.as_bytes()).await;
                    let _ = tls.write_all(&body).await;
                    let _ = tls.write_all(b"\r\n0\r\n\r\n").await;
                    let _ = tls.flush().await;
                    let _ = tls.shutdown().await;
                }
                MockReply::MidBodyDrop(status) => {
                    let head = format!(
                        "HTTP/1.1 {status} OK\r\nContent-Length: 128\r\nConnection: close\r\n\r\n{{\"partial\":"
                    );
                    let _ = tls.write_all(head.as_bytes()).await;
                    let _ = tls.flush().await;
                    drop(tls);
                }
                MockReply::Status413 => {
                    let body = b"{\"error\":\"payload_too_large\",\"detail\":\"too large\"}";
                    let head = format!(
                        "HTTP/1.1 413 Payload Too Large\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = tls.write_all(head.as_bytes()).await;
                    let _ = tls.write_all(body).await;
                    let _ = tls.flush().await;
                    let _ = tls.shutdown().await;
                }
                MockReply::SendIdempotentOrOverrun {
                    seen,
                    delivered,
                    first_overrun,
                } => {
                    let req_str = String::from_utf8_lossy(&req_bytes);
                    let body_pos = req_str.find("\r\n\r\n").unwrap() + 4;
                    let env: serde_json::Value =
                        serde_json::from_slice(&req_bytes[body_pos..]).unwrap();
                    let id = env["id"].as_str().unwrap().to_string();
                    {
                        let mut guard = seen.lock().unwrap();
                        if guard.insert(id.clone()) {
                            *delivered.lock().unwrap() += 1;
                        }
                    }
                    if first_overrun {
                        let body = vec![b'x'; 80 * 1024];
                        let head = format!(
                            "HTTP/1.1 202 Accepted\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = tls.write_all(head.as_bytes()).await;
                        let _ = tls.write_all(&body).await;
                        let _ = tls.flush().await;
                        let _ = tls.shutdown().await;
                    } else {
                        let body = format!(
                            "{{\"sessionId\":\"target\",\"fromName\":\"svc@sender\",\"bytes\":5,\"messageId\":\"{id}\",\"outcome\":\"delivered\"}}"
                        );
                        let head = format!(
                            "HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = tls.write_all(head.as_bytes()).await;
                        let _ = tls.write_all(body.as_bytes()).await;
                        let _ = tls.flush().await;
                        let _ = tls.shutdown().await;
                    }
                }
            }
        }
    });

    let db = rusqlite::Connection::open_in_memory().unwrap();
    storage::init_db(&db).unwrap();
    let (notify, _) = tokio::sync::broadcast::channel(16);
    let state = FedState {
        discovery: Default::default(),
        node_name: "sender".into(),
        peers: Arc::new(PeersMap::new(HashMap::from([(
            "peer".into(),
            PeerConfig {
                name: "peer".into(),
                address,
                pin: Some(peer_pin),
                allow: vec!["send".into(), "reply".into(), "list".into()],
                ..Default::default()
            },
        )])))
        .into(),
        cert_der: client_cert,
        cert_chain_der: vec![],
        key_der: client_key,
        rate_limiter: Arc::new(RateLimiter::new(60, 20)),
        db: Arc::new(Mutex::new(db)),
        sessions_dirs: vec![],
        agy_config: xmsg::agy::AgyConfig {
            presence_dir: Default::default(),
            proc_locks_path: Default::default(),
            proc_root: Default::default(),
            agy_bin: "agy".into(),
            trusted_agy_exes: vec![],
            brain_dir: Default::default(),
            ..Default::default()
        },
        agy_store: xmsg::agy::new_agy_store(),
        pi_store: xmsg::pi::new_pi_store(),
        pi_notify_tx: notify.clone(),
        svc_store: xmsg::svc::new_svc_store(),
        svc_notify_tx: notify.clone(),
        notify_tx: notify,
        max_body: 65536,
        max_attachment_bytes: xmsg::attachments::DEFAULT_MAX_ATTACHMENT_BYTES,
        is_leaf: false,
        leaf_principal: None,
        outbound_replies_pushed: Arc::new(AtomicU64::new(0)),
        dynamic_tls: Default::default(),
        reply_ttl: Duration::from_secs(3600),
        list_queries: Default::default(),
        plugin_snapshot_cache: Default::default(),
    };

    (state, server)
}

fn sample_envelope(id: &str) -> FedEnvelope {
    FedEnvelope {
        v: 1,
        id: id.into(),
        origin: storage::Origin::service("svc", "sender"),
        to: FedTarget {
            selection: None,
            r#ref: "target".into(),
            expires_at: None,
        },
        body: "hello".into(),
        thread_id: "thr-1".into(),
        created_at: 1,
        forwarded: None,
        attachments: vec![],
    }
}

fn sample_reply(id: &str) -> FedReplyEnvelope {
    FedReplyEnvelope {
        v: 1,
        id: id.into(),
        in_reply_to: "orig-1".into(),
        replier: storage::Origin::service("svc", "sender"),
        text: "pong".into(),
        created_at: 1,
        attachments: vec![],
    }
}

#[tokio::test]
async fn send_reply_ack_body_overrun_and_drop_are_peer_unreachable_and_413_is_payload_too_large() {
    let seen = Arc::new(Mutex::new(HashSet::new()));
    let delivered = Arc::new(Mutex::new(0usize));

    let (state, server) = spawn_mock_peer(vec![
        // 1. send_federated_message: 202 + body overrun -> PeerUnreachable (and accepted once)
        MockReply::SendIdempotentOrOverrun {
            seen: Arc::clone(&seen),
            delivered: Arc::clone(&delivered),
            first_overrun: true,
        },
        // 2. idempotent repeat with same id -> 202 ok, delivered count remains 1
        MockReply::SendIdempotentOrOverrun {
            seen: Arc::clone(&seen),
            delivered: Arc::clone(&delivered),
            first_overrun: false,
        },
        // 3. send_federated_message: 202 + mid-body drop -> PeerUnreachable
        MockReply::MidBodyDrop(202),
        // 4. send_federated_message: real HTTP 413 -> PayloadTooLarge
        MockReply::Status413,
        // 5. send_federated_reply: 202 + overrun -> PeerUnreachable
        MockReply::Overrun(202),
        // 6. send_federated_reply: 202 + mid-body drop -> PeerUnreachable
        MockReply::MidBodyDrop(202),
        // 7. ack_federated_inbox: 200 + overrun -> PeerUnreachable
        MockReply::Overrun(200),
        // 8. ack_federated_inbox: 200 + mid-body drop -> PeerUnreachable
        MockReply::MidBodyDrop(200),
    ])
    .await;

    let env1 = sample_envelope("msg-idemp-1");
    let err1 = send_federated_message(&state, "peer", &env1)
        .await
        .unwrap_err();
    assert!(
        matches!(err1, AppError::PeerUnreachable(_)),
        "202 + overrun on send must be PeerUnreachable, got {err1:?}"
    );
    let ok2 = send_federated_message(&state, "peer", &env1).await.unwrap();
    assert_eq!(ok2.outcome.as_deref(), Some("delivered"));
    assert_eq!(
        *delivered.lock().unwrap(),
        1,
        "idempotent repeat must deliver once"
    );

    let err3 = send_federated_message(&state, "peer", &sample_envelope("msg-drop"))
        .await
        .unwrap_err();
    assert!(
        matches!(err3, AppError::PeerUnreachable(_)),
        "202 + drop on send must be PeerUnreachable, got {err3:?}"
    );

    let err4 = send_federated_message(&state, "peer", &sample_envelope("msg-413"))
        .await
        .unwrap_err();
    assert!(
        matches!(err4, AppError::PayloadTooLarge { .. }),
        "real 413 on send must stay PayloadTooLarge, got {err4:?}"
    );

    let err5 = send_federated_reply(&state, "peer", &sample_reply("rep-overrun"))
        .await
        .unwrap_err();
    assert!(
        matches!(err5, AppError::PeerUnreachable(_)),
        "202 + overrun on reply must be PeerUnreachable, got {err5:?}"
    );

    let err6 = send_federated_reply(&state, "peer", &sample_reply("rep-drop"))
        .await
        .unwrap_err();
    assert!(
        matches!(err6, AppError::PeerUnreachable(_)),
        "202 + drop on reply must be PeerUnreachable, got {err6:?}"
    );

    let err7 = ack_federated_inbox(&state, "peer", "inbox-overrun")
        .await
        .unwrap_err();
    assert!(
        matches!(err7, AppError::PeerUnreachable(_)),
        "200 + overrun on ack must be PeerUnreachable, got {err7:?}"
    );

    let err8 = ack_federated_inbox(&state, "peer", "inbox-drop")
        .await
        .unwrap_err();
    assert!(
        matches!(err8, AppError::PeerUnreachable(_)),
        "200 + drop on ack must be PeerUnreachable, got {err8:?}"
    );

    server.await.unwrap();
}

#[tokio::test]
async fn read_calls_keep_payload_too_large_on_overrun_and_peer_unreachable_on_drop() {
    let (state, server) = spawn_mock_peer(vec![
        // 1. fed_sessions_call overrun -> PayloadTooLarge
        MockReply::Overrun(200),
        // 2. fed_sessions_call mid-body drop -> PeerUnreachable
        MockReply::MidBodyDrop(200),
        // 3. poll_federated_replies overrun -> PayloadTooLarge
        MockReply::Overrun(200),
        // 4. poll_federated_replies mid-body drop -> PeerUnreachable
        MockReply::MidBodyDrop(200),
        // 5. get_federated_inbox overrun -> PayloadTooLarge
        MockReply::Overrun(200),
        // 6. get_federated_inbox mid-body drop -> PeerUnreachable
        MockReply::MidBodyDrop(200),
    ])
    .await;

    let err1 = fed_sessions_call(&state, "peer", "/fed/v1/sessions", b"{}".to_vec())
        .await
        .unwrap_err();
    assert!(
        matches!(err1, AppError::PayloadTooLarge { .. }),
        "overrun on fed_sessions_call must be PayloadTooLarge, got {err1:?}"
    );

    let err2 = fed_sessions_call(&state, "peer", "/fed/v1/sessions", b"{}".to_vec())
        .await
        .unwrap_err();
    assert!(
        matches!(err2, AppError::PeerUnreachable(_)),
        "drop on fed_sessions_call must be PeerUnreachable, got {err2:?}"
    );

    let err3 = poll_federated_replies(&state, "peer", "msg-1", 0, 0)
        .await
        .unwrap_err();
    assert!(
        matches!(err3, AppError::PayloadTooLarge { .. }),
        "overrun on poll_federated_replies must be PayloadTooLarge, got {err3:?}"
    );

    let err4 = poll_federated_replies(&state, "peer", "msg-1", 0, 0)
        .await
        .unwrap_err();
    assert!(
        matches!(err4, AppError::PeerUnreachable(_)),
        "drop on poll_federated_replies must be PeerUnreachable, got {err4:?}"
    );

    let err5 = get_federated_inbox(&state, "peer", 0).await.unwrap_err();
    assert!(
        matches!(err5, AppError::PayloadTooLarge { .. }),
        "overrun on get_federated_inbox must be PayloadTooLarge, got {err5:?}"
    );

    let err6 = get_federated_inbox(&state, "peer", 0).await.unwrap_err();
    assert!(
        matches!(err6, AppError::PeerUnreachable(_)),
        "drop on get_federated_inbox must be PeerUnreachable, got {err6:?}"
    );

    server.await.unwrap();
}
