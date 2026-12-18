#[cfg(all(feature = "mc-contracts", target_os = "linux"))]
#[tokio::test]
async fn claude_hook_daemon_publishes_decides_once_and_withdraws_on_sigterm() {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};
    use std::time::Duration;
    use tokio::io::AsyncWriteExt;
    use xmsg::session_reads::wire::{
        command, command_result, policy_fact, request_change, request_frame, Approval,
        Command as ControlCommand, CommandResult, DecideRequest, Effect, OperationKey,
        PermissionDecision, RequestCapability, RequestFrame, RequestSelection, ReviewAction,
        WorkspaceRelation,
    };

    const PROBE_INPUT: &str = r#"{"session_id":"s-live","prompt_id":"p-live","hook_event_name":"PermissionRequest","tool_name":"Read","tool_input":{"file_path":"/work/a.txt"},"cwd":"/work"}"#;

    fn authed_with_principal<T>(
        msg: T,
        token: &str,
        forged_principal: Option<&str>,
    ) -> tonic::Request<T> {
        let mut req = tonic::Request::new(msg);
        req.metadata_mut()
            .insert("authorization", format!("Bearer {token}").parse().unwrap());
        if let Some(p) = forged_principal {
            req.metadata_mut().insert("x-principal", p.parse().unwrap());
        }
        req
    }

    fn authed<T>(msg: T, token: &str) -> tonic::Request<T> {
        authed_with_principal(msg, token, None)
    }

    async fn lookup(
        channel: &tonic::transport::Channel,
        token: &str,
        key: OperationKey,
        forged_principal: Option<&str>,
    ) -> CommandResult {
        let mut client = tonic::client::Grpc::new(channel.clone());
        client.ready().await.unwrap();
        let path: tonic::codegen::http::uri::PathAndQuery =
            "/xmsg.sessions.v1.Controls/Lookup".parse().unwrap();
        let codec = tonic_prost::ProstCodec::<OperationKey, CommandResult>::default();
        client
            .unary(
                authed_with_principal(key, token, forged_principal),
                path,
                codec,
            )
            .await
            .unwrap()
            .into_inner()
    }

    async fn watch_stream(
        channel: &tonic::transport::Channel,
        token: &str,
        sel: RequestSelection,
    ) -> tonic::Streaming<RequestFrame> {
        let mut client = tonic::client::Grpc::new(channel.clone());
        client.ready().await.unwrap();
        let path: tonic::codegen::http::uri::PathAndQuery =
            "/xmsg.sessions.v1.Requests/Watch".parse().unwrap();
        let codec = tonic_prost::ProstCodec::<RequestSelection, RequestFrame>::default();
        client
            .server_streaming(authed(sel, token), path, codec)
            .await
            .unwrap()
            .into_inner()
    }

    async fn prepare(
        channel: &tonic::transport::Channel,
        token: &str,
        cmd: ControlCommand,
    ) -> CommandResult {
        let mut client = tonic::client::Grpc::new(channel.clone());
        client.ready().await.unwrap();
        let path: tonic::codegen::http::uri::PathAndQuery =
            "/xmsg.sessions.v1.Controls/Prepare".parse().unwrap();
        let codec = tonic_prost::ProstCodec::<ControlCommand, CommandResult>::default();
        client
            .unary(authed(cmd, token), path, codec)
            .await
            .unwrap()
            .into_inner()
    }

    async fn commit(
        channel: &tonic::transport::Channel,
        token: &str,
        approval: Approval,
    ) -> CommandResult {
        let mut client = tonic::client::Grpc::new(channel.clone());
        client.ready().await.unwrap();
        let path: tonic::codegen::http::uri::PathAndQuery =
            "/xmsg.sessions.v1.Controls/Commit".parse().unwrap();
        let codec = tonic_prost::ProstCodec::<Approval, CommandResult>::default();
        client
            .unary(authed(approval, token), path, codec)
            .await
            .unwrap()
            .into_inner()
    }

    let tmp = tempfile::tempdir().unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let db_path = tmp.path().join("node.db");
    let agent_sock = tmp.path().join("agent.sock");
    let http_sock = tmp.path().join("http.sock");
    let token = "tok-claude-hook-stage2";

    // 0. Non-loopback --requests-grpc-listen must be refused.
    let mut non_loopback = Command::new(env!("CARGO_BIN_EXE_xmsg"));
    let non_loopback_out = non_loopback
        .env_clear()
        .args([
            "serve",
            "--db-path",
            tmp.path().join("non-loopback.db").to_str().unwrap(),
            "--agent-sock",
            tmp.path().join("nl-agent.sock").to_str().unwrap(),
            "--http-sock",
            tmp.path().join("nl-http.sock").to_str().unwrap(),
            "--requests-grpc-listen",
            "0.0.0.0:0",
            "--requests-grpc-token",
            token,
        ])
        .env("HOME", tmp.path())
        .env("XDG_RUNTIME_DIR", tmp.path())
        .output()
        .unwrap();
    assert!(
        !non_loopback_out.status.success(),
        "non-loopback requests-grpc-listen unexpectedly succeeded"
    );
    let nl_err = String::from_utf8_lossy(&non_loopback_out.stderr);
    assert!(
        nl_err.contains("loopback"),
        "expected loopback refusal, got: {nl_err}"
    );

    let mut daemon = Command::new(env!("CARGO_BIN_EXE_xmsg"));
    daemon
        .env_clear()
        .args([
            "serve",
            "--db-path",
            db_path.to_str().unwrap(),
            "--agent-sock",
            agent_sock.to_str().unwrap(),
            "--http-sock",
            http_sock.to_str().unwrap(),
            "--requests-grpc-listen",
            "127.0.0.1:0",
            "--requests-grpc-token",
            token,
        ])
        .env("HOME", tmp.path())
        .env("XDG_RUNTIME_DIR", tmp.path())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    let mut daemon = daemon.spawn().unwrap();

    struct KillOnDrop(std::process::Child);
    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let daemon_stdout = daemon.stdout.take().unwrap();
    let _daemon_guard = KillOnDrop(daemon);

    let (addr_tx, addr_rx) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        let reader = BufReader::new(daemon_stdout);
        let mut tx = Some(addr_tx);
        for line in reader.lines().map_while(Result::ok) {
            if let Some(rest) = line.strip_prefix("requests-grpc-listen=") {
                if let Some(sender) = tx.take() {
                    let _ = sender.send(rest.trim().to_owned());
                }
            }
        }
    });

    let grpc_addr = tokio::time::timeout(Duration::from_secs(10), addr_rx)
        .await
        .expect("daemon did not publish requests-grpc-listen")
        .unwrap();
    for _ in 0..50 {
        if agent_sock.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(agent_sock.exists(), "agent.sock not created");

    let channel = tonic::transport::Endpoint::from_shared(format!("http://{grpc_addr}"))
        .unwrap()
        .connect()
        .await
        .unwrap();

    // 0b. x-fixture header alone must be rejected in non-test daemon binary.
    {
        let mut client = tonic::client::Grpc::new(channel.clone());
        client.ready().await.unwrap();
        let path: tonic::codegen::http::uri::PathAndQuery =
            "/xmsg.sessions.v1.Requests/Watch".parse().unwrap();
        let codec = tonic_prost::ProstCodec::<RequestSelection, RequestFrame>::default();
        let mut req = tonic::Request::new(RequestSelection {
            source_id: xmsg::node::local_node_name(),
            scope_id: "claude-hook".into(),
            ..Default::default()
        });
        req.metadata_mut()
            .insert("x-fixture", token.parse().unwrap());
        let err = client.server_streaming(req, path, codec).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unauthenticated);
    }

    // 1. Version gate fallback: 2.1.348 publishes nothing and prints nothing.
    let mut bad_ver = tokio::process::Command::new(env!("CARGO_BIN_EXE_xmsg"))
        .args([
            "hook",
            "claude-permission",
            "--agent-sock",
            agent_sock.to_str().unwrap(),
            "--claude-version",
            "2.1.348",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    bad_ver
        .stdin
        .take()
        .unwrap()
        .write_all(PROBE_INPUT.as_bytes())
        .await
        .unwrap();
    let bad_out = tokio::time::timeout(Duration::from_secs(5), bad_ver.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    assert!(bad_out.status.success());
    assert!(
        bad_out.stdout.is_empty(),
        "version gate fallback printed stdout: {}",
        String::from_utf8_lossy(&bad_out.stdout)
    );

    // Watch the daemon's generic Requests source.
    let mut stream = watch_stream(
        &channel,
        token,
        RequestSelection {
            source_id: xmsg::node::local_node_name(),
            scope_id: "claude-hook".into(),
            ..Default::default()
        },
    )
    .await;
    let snap = tokio::time::timeout(Duration::from_secs(5), stream.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let Some(request_frame::Frame::Snapshot(s)) = snap.frame else {
        panic!("expected snapshot");
    };
    assert!(s.pending.is_empty(), "version gate leaked a request");
    let ready = tokio::time::timeout(Duration::from_secs(5), stream.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(matches!(ready.frame, Some(request_frame::Frame::Ready(_))));

    // 2. Live hook 2.1.347 -> Watch sees PendingRequest -> owner decides once -> native stdout once.
    let mut hook = tokio::process::Command::new(env!("CARGO_BIN_EXE_xmsg"))
        .args([
            "hook",
            "claude-permission",
            "--agent-sock",
            agent_sock.to_str().unwrap(),
            "--claude-version",
            "2.1.347",
            "--timeout-secs",
            "15",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    hook.stdin
        .take()
        .unwrap()
        .write_all(PROBE_INPUT.as_bytes())
        .await
        .unwrap();

    let upsert = tokio::time::timeout(Duration::from_secs(5), stream.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let Some(request_frame::Frame::Change(change)) = upsert.frame else {
        panic!("expected change upsert, got {:?}", upsert.frame);
    };
    let Some(request_change::Change::Upsert(pending)) = change.change else {
        panic!("expected upsert");
    };
    assert_eq!(pending.action(), ReviewAction::Read);
    assert_eq!(pending.capability(), RequestCapability::Decide);
    assert_eq!(
        pending.policy_facts[0].fact,
        Some(policy_fact::Fact::WorkspaceRelation(
            WorkspaceRelation::Inside.into()
        ))
    );
    let req_ref = pending.request.clone().unwrap();

    let prep = {
        let mut client = tonic::client::Grpc::new(channel.clone());
        client.ready().await.unwrap();
        let path: tonic::codegen::http::uri::PathAndQuery =
            "/xmsg.sessions.v1.Controls/Prepare".parse().unwrap();
        let codec = tonic_prost::ProstCodec::<ControlCommand, CommandResult>::default();
        let cmd = ControlCommand {
            key: Some(OperationKey {
                operation_id: "op-allow-1".into(),
            }),
            action: Some(command::Action::DecideRequest(DecideRequest {
                request: Some(req_ref.clone()),
                decision: PermissionDecision::AllowOnce.into(),
            })),
        };
        client
            .unary(
                authed_with_principal(cmd, token, Some("attacker@evil")),
                path,
                codec,
            )
            .await
            .unwrap()
            .into_inner()
    };
    let Some(command_result::Result::Prepared(approval)) = prep.result else {
        panic!("expected prepared: {prep:?}");
    };
    let committed = commit(&channel, token, approval).await;
    let Some(command_result::Result::Receipt(receipt)) = committed.result else {
        panic!("expected receipt: {committed:?}");
    };
    assert_eq!(receipt.effect(), Effect::Unknown);

    // Lookup under a different forged x-principal still finds the same receipt because
    // the principal is bound at startup from daemon identity, never from wire headers.
    let looked_up = lookup(
        &channel,
        token,
        OperationKey {
            operation_id: "op-allow-1".into(),
        },
        Some("other-attacker@evil"),
    )
    .await;
    assert_eq!(
        looked_up.result,
        Some(command_result::Result::Receipt(receipt))
    );

    let hook_out = tokio::time::timeout(Duration::from_secs(5), hook.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    assert!(hook_out.status.success());
    let stdout_str = String::from_utf8(hook_out.stdout).unwrap();
    let lines: Vec<_> = stdout_str.lines().collect();
    assert_eq!(
        lines.len(),
        1,
        "expected exactly 1 stdout line: {stdout_str}"
    );
    let reply_json: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(
        reply_json["hookSpecificOutput"]["hookEventName"],
        "PermissionRequest"
    );
    assert_eq!(
        reply_json["hookSpecificOutput"]["decision"]["behavior"],
        "allow"
    );

    // Second decision for the same request must be refused stale.
    let second_prep = prepare(
        &channel,
        token,
        ControlCommand {
            key: Some(OperationKey {
                operation_id: "op-allow-2".into(),
            }),
            action: Some(command::Action::DecideRequest(DecideRequest {
                request: Some(req_ref),
                decision: PermissionDecision::Deny.into(),
            })),
        },
    )
    .await;
    assert!(
        matches!(second_prep.result, Some(command_result::Result::Failure(_))),
        "second decision should be refused stale: {second_prep:?}"
    );

    // Drain the remove frame from the first request.
    let remove1 = tokio::time::timeout(Duration::from_secs(5), stream.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(matches!(
        remove1.frame,
        Some(request_frame::Frame::Change(ref c))
            if matches!(c.change, Some(request_change::Change::Removed(_)))
    ));

    // 3. SIGTERM before decision -> withdrawn, nothing printed, removed from Watch.
    let mut hook2 = tokio::process::Command::new(env!("CARGO_BIN_EXE_xmsg"))
        .args([
            "hook",
            "claude-permission",
            "--agent-sock",
            agent_sock.to_str().unwrap(),
            "--claude-version",
            "2.1.347",
            "--timeout-secs",
            "15",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    hook2
        .stdin
        .take()
        .unwrap()
        .write_all(PROBE_INPUT.as_bytes())
        .await
        .unwrap();
    let upsert2 = tokio::time::timeout(Duration::from_secs(5), stream.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(matches!(
        upsert2.frame,
        Some(request_frame::Frame::Change(ref c))
            if matches!(c.change, Some(request_change::Change::Upsert(_)))
    ));
    let pid = hook2.id().unwrap() as libc::pid_t;
    unsafe { libc::kill(pid, libc::SIGTERM) };
    let hook2_out = tokio::time::timeout(Duration::from_secs(5), hook2.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    assert!(
        hook2_out.stdout.is_empty(),
        "SIGTERM hook printed stdout: {}",
        String::from_utf8_lossy(&hook2_out.stdout)
    );
    let remove2 = tokio::time::timeout(Duration::from_secs(5), stream.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(matches!(
        remove2.frame,
        Some(request_frame::Frame::Change(ref c))
            if matches!(c.change, Some(request_change::Change::Removed(_)))
    ));
}
