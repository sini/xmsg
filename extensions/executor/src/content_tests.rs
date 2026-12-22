use super::*;
use std::{io::Cursor, sync::Mutex};

#[derive(Default)]
struct PermitStore {
    admissions: Vec<(ProxyBinding, ContentOperation, String)>,
}
impl ContentStore for PermitStore {
    fn commit(
        &mut self,
        _: &ProxyBinding,
        _: &crate::membership::ContentRecord,
    ) -> Result<crate::membership::CommitOutcome, crate::membership::MembershipError> {
        Err(crate::membership::MembershipError::Storage)
    }
    fn admit_outgoing(
        &mut self,
        binding: &ProxyBinding,
        kind: ContentOperation,
        key: &str,
    ) -> Result<(), crate::membership::MembershipError> {
        self.admissions.push((binding.clone(), kind, key.into()));
        Ok(())
    }
}

#[derive(Default)]
struct FakeBus {
    calls: Mutex<Vec<Value>>,
    fail: bool,
    delay: Duration,
}
impl TextBus for FakeBus {
    async fn list(&self, args: &ListArgs) -> Result<Value, ClientError> {
        self.calls
            .lock()
            .unwrap()
            .push(json!({"method":"list","limit":args.limit}));
        if self.delay != Duration::ZERO {
            tokio::time::sleep(self.delay).await;
        }
        if self.fail {
            return Err(ClientError::Disconnected);
        }
        Ok(json!({"recipients":[],"nodes":[],"total":0,"truncated":false}))
    }
    async fn send(&self, args: &SendArgs, key: &str) -> Result<Value, ClientError> {
        self.calls
            .lock()
            .unwrap()
            .push(json!({"method":"send","to":args.to,"text":args.text,"key":key}));
        if self.delay != Duration::ZERO {
            tokio::time::sleep(self.delay).await;
        }
        if self.fail {
            return Err(ClientError::Timeout);
        }
        Ok(json!({"messageId":"sent-a","outcome":"delivered"}))
    }
    async fn reply(&self, args: &ReplyArgs, key: &str) -> Result<Value, ClientError> {
        self.calls.lock().unwrap().push(
            json!({"method":"reply","message_id":args.message_id,"text":args.text,"key":key}),
        );
        if self.fail {
            return Err(ClientError::Disconnected);
        }
        Ok(json!({"messageId":"reply-a"}))
    }
}
fn binding(generation: u64) -> ProxyBinding {
    ProxyBinding::new("session-a".into(), generation, [4; 16], 4096).unwrap()
}
fn send_call() -> ContentCall {
    ContentCall::Send(SendArgs {
        to: "target@node".into(),
        text: "fixture".into(),
        request_id: "request-a".into(),
    })
}
fn tool_frame(name: &str, args: Value) -> Vec<u8> {
    serde_json::to_vec(&json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":args}})).unwrap()
}
fn send_args() -> Value {
    json!({"to":"target@node","text":"fixture","request_id":"request-a"})
}
fn invalid(value: LocalAction) {
    let LocalAction::Response(response) = value else {
        panic!("forbidden content frame was forwarded")
    };
    assert!(response.get("error").is_some());
}
#[test]
fn startup_catalog_is_local_before_content_service_exists() {
    let frames = [
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":PROTOCOL,"clientInfo":{"name":"fixture","version":"1"},"capabilities":{}}}),
        json!({"jsonrpc":"2.0","id":2,"method":"ping"}),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/list"}),
    ];
    let mut input = Vec::new();
    for frame in frames {
        serde_json::to_writer(&mut input, &frame).unwrap();
        input.push(b'\n');
    }
    let mut output = Vec::new();
    run_stdio_with(
        Path::new("/nonexistent/content.sock"),
        Cursor::new(input),
        &mut output,
    )
    .unwrap();
    let replies: Vec<Value> = String::from_utf8(output)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(replies.len(), 3);
    assert_eq!(
        replies[0]["result"]["serverInfo"]["name"],
        "xmsg-executor-content"
    );
    let names: Vec<_> = replies[2]["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["list", "send", "reply"]);
}
#[test]
fn pull_control_and_privileged_tools_are_never_forwarded() {
    for name in [
        "inbox",
        "replies",
        "pullmode",
        "dispatch",
        "spawn",
        "status",
        "result",
        "steer",
        "interrupt",
        "stop",
        "approve",
        "owner",
        "approval",
    ] {
        invalid(local_action(&tool_frame(name, json!({}))));
    }
}
#[test]
fn identity_attachments_paths_and_authority_fields_are_rejected() {
    for key in [
        "as_agent",
        "attachments",
        "path",
        "identity",
        "nonce",
        "lifecycle",
        "owner",
        "approval",
        "_meta",
    ] {
        let mut args = send_args();
        args[key] = json!("planted");
        invalid(local_action(&tool_frame("send", args)));
    }
    let mut frame: Value = serde_json::from_slice(&tool_frame("send", send_args())).unwrap();
    frame["params"]["_meta"] = json!({"as_agent":"parent"});
    invalid(local_action(&serde_json::to_vec(&frame).unwrap()));
}
#[test]
fn raw_duplicate_arguments_and_extra_content_methods_fail_closed() {
    invalid(local_action(br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"send","arguments":{"to":"target","text":"a","text":"b","request_id":"r"}}}"#));
    assert!(serde_json::from_slice::<ContentCall>(
        br#"{"tool":"send","arguments":{"to":"target","text":"a","text":"b","request_id":"r"}}"#
    )
    .is_err());
    assert!(serde_json::from_slice::<ContentCall>(
        br#"{"tool":"dispatch","arguments":{"brief":"no"}}"#
    )
    .is_err());
}
#[test]
fn valid_list_send_reply_are_the_only_forwarding_shapes() {
    for (name, args) in [
        ("list", json!({})),
        ("send", send_args()),
        (
            "reply",
            json!({"message_id":"message-a","text":"fixture","request_id":"request-a"}),
        ),
    ] {
        assert!(matches!(
            local_action(&tool_frame(name, args)),
            LocalAction::Forward { .. }
        ));
    }
    invalid(local_action(&tool_frame(
        "send",
        json!({"to":"target","text":"fixture"}),
    )));
    invalid(local_action(&tool_frame("list", json!({"limit":0}))));
    invalid(local_action(&tool_frame("list", json!({"limit":501}))));
}
#[test]
fn notifications_have_no_forwarding_side_effect() {
    let mut frame: Value = serde_json::from_slice(&tool_frame("send", send_args())).unwrap();
    frame.as_object_mut().unwrap().remove("id");
    assert!(matches!(
        local_action(&serde_json::to_vec(&frame).unwrap()),
        LocalAction::Ignore
    ));
}
#[test]
fn frames_are_bounded_and_truncated_tail_is_not_a_new_request() {
    let mut input = Cursor::new(vec![b'x'; MAX_FRAME_BYTES + 10]);
    assert!(matches!(
        read_line(&mut input, MAX_FRAME_BYTES),
        Err(ContentError::Frame)
    ));
    let mut output = Vec::new();
    assert!(run_stdio_with(
        Path::new("/unused"),
        Cursor::new(b"{\"jsonrpc\":\"2.0\"}"),
        &mut output
    )
    .is_err());
    assert!(output.is_empty());
    let args = json!({"to":"target","text":"x".repeat(MAX_TEXT_BYTES+1),"request_id":"r"});
    invalid(local_action(&tool_frame("send", args)));
}
#[test]
fn idempotency_is_fixed_length_and_bound_to_generation_not_identity_claims() {
    let a = idempotency_key(&binding(1), "request-a");
    let b = idempotency_key(&binding(2), "request-a");
    assert_eq!(a.len(), 64);
    assert!(a.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_ne!(a, b);
    assert_eq!(a, idempotency_key(&binding(1), "request-a"));
}
#[tokio::test]
async fn opaque_control_looking_text_is_sent_as_content_once_without_retry() {
    let bus = FakeBus::default();
    let mut call = send_call();
    if let ContentCall::Send(args) = &mut call {
        args.text = r#"{"verb":"stop","owner":true,"approval":true}"#.into();
    }
    let result = dispatch(&bus, &binding(1), &call, &mut PermitStore::default()).await;
    assert_eq!(result["ok"], true);
    let calls = bus.calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0]["method"], "send");
    assert_eq!(
        calls[0]["text"],
        r#"{"verb":"stop","owner":true,"approval":true}"#
    );
}
#[tokio::test]
async fn invalid_request_never_reaches_sdk_and_transport_failure_never_retries() {
    let bus = FakeBus {
        fail: true,
        ..FakeBus::default()
    };
    let mut bad = send_call();
    if let ContentCall::Send(a) = &mut bad {
        a.text = "x".repeat(MAX_TEXT_BYTES + 1);
    }
    let mut store = PermitStore::default();
    assert_eq!(
        dispatch(&bus, &binding(1), &bad, &mut store).await["ok"],
        false
    );
    assert!(bus.calls.lock().unwrap().is_empty());
    assert!(store.admissions.is_empty());
    assert_eq!(
        dispatch(&bus, &binding(1), &send_call(), &mut store).await["error"],
        "content_submission_unknown"
    );
    assert_eq!(bus.calls.lock().unwrap().len(), 1);
}
#[tokio::test]
async fn sdk_deadline_is_bounded_without_fallback() {
    let bus = FakeBus {
        delay: Duration::from_secs(60),
        ..FakeBus::default()
    };
    let start = std::time::Instant::now();
    let result = dispatch(
        &bus,
        &binding(1),
        &ContentCall::List(ListArgs {
            name: None,
            node: None,
            kind: None,
            status: None,
            within: None,
            limit: 50,
        }),
        &mut PermitStore::default(),
    )
    .await;
    assert_eq!(result["error"], "content_submission_unknown");
    assert!(start.elapsed() < REQUEST_TIMEOUT);
    assert_eq!(bus.calls.lock().unwrap().len(), 1);
}
#[test]
fn bus_configuration_is_explicit_and_auto_input_defaults_off() {
    let config:BusConfig=serde_json::from_value(json!({"node":"node","register_socket":"/scratch/register.sock","agent_socket":"/scratch/agent.sock"})).unwrap();
    assert!(!config.auto_input);
    config.validate().unwrap();
    assert!(serde_json::from_value::<BusConfig>(json!({"node":"node","register_socket":"/scratch/register.sock","agent_socket":"/scratch/agent.sock","pullmode":true})).is_err());
    let mut invalid = config;
    invalid.agent_socket = invalid.register_socket.clone();
    assert!(invalid.validate().is_err());
}

fn all_content_calls() -> Vec<ContentCall> {
    vec![
        ContentCall::List(ListArgs {
            name: None,
            node: None,
            kind: None,
            status: None,
            within: None,
            limit: 50,
        }),
        send_call(),
        ContentCall::Reply(ReplyArgs {
            completes: false,
            message_id: "message-a".into(),
            text: "fixture".into(),
            request_id: "reply-a".into(),
        }),
    ]
}
#[tokio::test]
async fn each_validated_call_admits_exact_binding_operation_and_bounded_key() {
    let bus = FakeBus::default();
    let bound = binding(7);
    let mut store = PermitStore::default();
    for call in all_content_calls() {
        assert_eq!(dispatch(&bus, &bound, &call, &mut store).await["ok"], true);
    }
    assert_eq!(store.admissions.len(), 3);
    assert_eq!(bus.calls.lock().unwrap().len(), 3);
    let kinds: Vec<_> = store.admissions.iter().map(|(_, kind, _)| *kind).collect();
    assert_eq!(
        kinds,
        vec![
            ContentOperation::List,
            ContentOperation::Send,
            ContentOperation::Reply
        ]
    );
    for (binding, _, key) in &store.admissions {
        assert_eq!(binding, &bound);
        assert_eq!(key.len(), 64);
        assert!(key
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
    }
    assert_eq!(store.admissions[1].2, idempotency_key(&bound, "request-a"));
    assert_eq!(store.admissions[2].2, idempotency_key(&bound, "reply-a"));
    let previous = store.admissions[0].2.clone();
    dispatch(&bus, &bound, &all_content_calls().remove(0), &mut store).await;
    assert_ne!(store.admissions[3].2, previous);
}
#[tokio::test]
async fn outgoing_default_denial_has_zero_sdk_effect_and_static_error() {
    struct DefaultDeny;
    impl ContentStore for DefaultDeny {
        fn commit(
            &mut self,
            _: &ProxyBinding,
            _: &crate::membership::ContentRecord,
        ) -> Result<crate::membership::CommitOutcome, crate::membership::MembershipError> {
            Err(crate::membership::MembershipError::Storage)
        }
    }
    let bus = FakeBus::default();
    let mut store = DefaultDeny;
    for call in all_content_calls() {
        let result = dispatch(&bus, &binding(1), &call, &mut store).await;
        assert_eq!(result, json!({"ok":false,"error":"content_effect_denied"}));
    }
    assert!(
        bus.calls.lock().unwrap().is_empty(),
        "default-denied content call reached SDK"
    );
}
#[tokio::test]
async fn real_caller_revocation_refuses_next_call_while_adapter_remains_current() {
    for call in all_content_calls() {
        let fixture = crate::content_admission::fixture();
        let bound = fixture.binding.clone();
        let mut store = fixture.store.clone();
        let bus = FakeBus::default();
        assert!(fixture.adapter_is_current());
        assert_eq!(dispatch(&bus, &bound, &call, &mut store).await["ok"], true);
        assert_eq!(bus.calls.lock().unwrap().len(), 1);
        fixture.revoke().unwrap();
        assert!(
            fixture.adapter_is_current(),
            "adapter drift masked caller-only revocation"
        );
        let denied = dispatch(&bus, &bound, &call, &mut store).await;
        assert_eq!(
            bus.calls.lock().unwrap().len(),
            1,
            "revoked caller content reached SDK"
        );
        assert_eq!(denied, json!({"ok":false,"error":"content_effect_denied"}));
    }
}
#[tokio::test]
async fn real_emergency_disable_refuses_next_call_while_adapter_remains_current() {
    for call in all_content_calls() {
        let mut fixture = crate::content_admission::fixture();
        let bound = fixture.binding.clone();
        let mut store = fixture.store.clone();
        let bus = FakeBus::default();
        assert!(fixture.adapter_is_current());
        assert_eq!(dispatch(&bus, &bound, &call, &mut store).await["ok"], true);
        fixture.disable().unwrap();
        assert!(
            fixture.adapter_is_current(),
            "adapter drift masked emergency disable"
        );
        assert!(
            fixture.caller_is_current(),
            "caller drift masked emergency disable"
        );
        let denied = dispatch(&bus, &bound, &call, &mut store).await;
        assert_eq!(
            bus.calls.lock().unwrap().len(),
            1,
            "disabled content reached SDK"
        );
        assert_eq!(denied, json!({"ok":false,"error":"content_effect_denied"}));
    }
}
#[tokio::test]
async fn admitted_inflight_call_may_complete_but_next_call_is_rechecked() {
    let fixture = crate::content_admission::fixture();
    let bound = fixture.binding.clone();
    let mut store = fixture.store.clone();
    let bus = FakeBus {
        delay: Duration::from_millis(100),
        ..FakeBus::default()
    };
    let call = send_call();
    let mut pending = Box::pin(dispatch(&bus, &bound, &call, &mut store));
    std::future::poll_fn(|cx| {
        assert!(matches!(
            pending.as_mut().poll(cx),
            std::task::Poll::Pending
        ));
        std::task::Poll::Ready(())
    })
    .await;
    assert_eq!(bus.calls.lock().unwrap().len(), 1);
    fixture.revoke().unwrap();
    assert!(fixture.adapter_is_current());
    assert_eq!(pending.await["ok"], true);
    let denied = dispatch(&bus, &bound, &call, &mut store).await;
    assert_eq!(
        bus.calls.lock().unwrap().len(),
        1,
        "inflight admission was cached for the next call"
    );
    assert_eq!(denied["error"], "content_effect_denied");
}
fn params_frame(params: Value) -> Vec<u8> {
    serde_json::to_vec(&json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":params}))
        .unwrap()
}
fn forwarded(value: LocalAction) -> ContentCall {
    let LocalAction::Forward { call, .. } = value else {
        panic!("valid content frame was refused")
    };
    call
}
#[test]
fn omitted_arguments_forward_only_for_all_optional_tools() {
    let baseline = forwarded(local_action(&tool_frame("list", json!({}))));
    assert_eq!(
        forwarded(local_action(&params_frame(json!({"name":"list"})))),
        baseline
    );
    for name in ["send", "reply"] {
        invalid(local_action(&params_frame(json!({ "name": name }))));
    }
    invalid(local_action(&params_frame(
        json!({"name":"list","arguments":null}),
    )));
}
#[test]
fn standard_meta_is_accepted_and_never_forwarded() {
    let baseline = forwarded(local_action(&tool_frame("list", json!({}))));
    for meta in [
        json!({}),
        json!({"progressToken":"progress-a"}),
        json!({"progressToken":7,"claudecode/toolUseId":"toolu_a"}),
    ] {
        assert_eq!(
            forwarded(local_action(&params_frame(
                json!({"name":"list","arguments":{},"_meta":meta})
            ))),
            baseline
        );
        assert_eq!(
            forwarded(local_action(&params_frame(
                json!({"name":"list","_meta":meta})
            ))),
            baseline
        );
    }
    invalid(local_action(&params_frame(
        json!({"name":"list","_meta":"progress-a"}),
    )));
}
#[tokio::test]
async fn meta_identity_claims_never_change_the_attested_binding() {
    for key in [
        "as_agent",
        "from",
        "sender",
        "identity",
        "session",
        "session_id",
        "generation",
        "nonce",
        "owner",
        "approval",
        "lifecycle",
    ] {
        invalid(local_action(&params_frame(
            json!({"name":"send","arguments":send_args(),"_meta":{ key: "parent" }}),
        )));
    }
    let call = forwarded(local_action(&params_frame(json!({
        "name":"send",
        "arguments":send_args(),
        "_meta":{"progressToken":"p","xmsg/as_agent":"parent","agent":"parent"}
    }))));
    assert_eq!(call, send_call());
    let (bus, bound, mut store) = (FakeBus::default(), binding(7), PermitStore::default());
    assert_eq!(dispatch(&bus, &bound, &call, &mut store).await["ok"], true);
    assert_eq!(store.admissions[0].0, bound);
    assert_eq!(store.admissions[0].2, idempotency_key(&bound, "request-a"));
}
#[test]
fn unknown_envelope_fields_and_tool_arguments_stay_refused() {
    invalid(local_action(&params_frame(
        json!({"name":"list","arguments":{},"meta":{}}),
    )));
    invalid(local_action(&params_frame(
        json!({"name":"list","as_agent":"parent"}),
    )));
    invalid(local_action(
        &serde_json::to_vec(&json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list"},"_meta":{}}))
            .unwrap(),
    ));
    invalid(local_action(&params_frame(
        json!({"name":"list","arguments":{"unknown_option":true}}),
    )));
    invalid(local_action(&params_frame(
        json!({"name":"list","arguments":{"unknown_option":true},"_meta":{}}),
    )));
}
#[test]
fn tools_list_marks_only_list_read_only() {
    let tools = tool_definitions();
    let tools = tools.as_array().unwrap();
    let find = |name: &str| {
        tools
            .iter()
            .find(|tool| tool["name"] == name)
            .unwrap_or_else(|| panic!("missing tool {name}"))
    };
    assert_eq!(
        find("list")["annotations"],
        json!({
            "readOnlyHint": true,
            "destructiveHint": false,
            "idempotentHint": true,
            "openWorldHint": false,
        })
    );
    assert!(find("send").get("annotations").is_none());
    assert!(find("reply").get("annotations").is_none());
}

#[test]
fn retry_backoff_caps_jitters_and_resets_after_recovery() {
    let mut b = xmsg::backoff::Backoff::new(Duration::from_millis(250), Duration::from_secs(2));
    for expected_base in [
        Duration::from_millis(250),
        Duration::from_millis(500),
        Duration::from_millis(1000),
        Duration::from_secs(2),
        Duration::from_secs(2),
    ] {
        let d = b.delay();
        assert!(
            d >= expected_base / 2 && d <= expected_base,
            "d={d:?} base={expected_base:?}"
        );
    }
    b.reset();
    let d = b.delay();
    assert!(
        d >= Duration::from_millis(125) && d <= Duration::from_millis(250),
        "after reset d={d:?}"
    );
}

#[test]
fn shared_backoff_matches_executor_bounds_and_sequence_across_seeds() {
    // Reference model of the prior executor RetryBackoff bounds and capped doubling sequence.
    fn old_executor_step(
        current: &mut Duration,
        max: Duration,
        entropy: u64,
    ) -> (Duration, Duration) {
        let base = *current;
        *current = current.saturating_mul(2).min(max);
        let half = base / 2;
        let span_ns = u64::try_from((base - half).as_nanos()).unwrap_or(0);
        let sampled = if span_ns == 0 {
            base
        } else {
            half + Duration::from_nanos(entropy % (span_ns + 1))
        };
        (base, sampled)
    }

    for (initial_ms, max_ms) in [
        (1, 16),
        (50, 1000),
        (250, 2000),
        (250, 30_000),
        (5000, 60_000),
    ] {
        let initial = Duration::from_millis(initial_ms);
        let max = Duration::from_millis(max_ms);
        for seed in [
            0_u64,
            1,
            0x5555_5555_5555_5555,
            0x9e37_79b9_7f4a_7c15,
            u64::MAX,
        ] {
            let mut shared = xmsg::backoff::Backoff::new(initial, max);
            let mut old_current = initial;
            let mut rng = seed;
            for step in 0..10 {
                rng = rng
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                let (base, old_d) = old_executor_step(&mut old_current, max, rng);
                let shared_d = shared.sample(rng);
                assert!(
                    (base / 2..=base).contains(&old_d) && (base / 2..=base).contains(&shared_d),
                    "initial={initial:?} max={max:?} step={step} base={base:?} old={old_d:?} shared={shared_d:?}"
                );
                // Minimum and maximum entropy extremes map to exact lower/upper bounds.
                if seed == 0 && step == 0 {
                    let mut lo = xmsg::backoff::Backoff::new(initial, max);
                    assert_eq!(lo.sample(0), initial / 2);
                    let mut hi = xmsg::backoff::Backoff::new(initial, max);
                    assert_eq!(hi.sample(u64::MAX), initial);
                }
            }
            shared.reset();
            let after_reset = shared.sample(rng);
            assert!(
                (initial / 2..=initial).contains(&after_reset),
                "reset must restore initial={initial:?}, got {after_reset:?}"
            );
        }
    }
}

#[test]
fn content_registration_recovers_after_daemon_socket_restart() {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener as StdUnixListener;

    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let reg_sock = dir.path().join("register.sock");
    let agent_sock = dir.path().join("agent.sock");
    let content_sock = dir.path().join("content.sock");

    fn spawn_mock_reg(reg_sock: PathBuf) -> (mpsc::Sender<()>, thread::JoinHandle<()>) {
        use std::os::unix::fs::PermissionsExt;
        let listener = StdUnixListener::bind(&reg_sock).unwrap();
        std::fs::set_permissions(&reg_sock, std::fs::Permissions::from_mode(0o600)).unwrap();
        let (stop_tx, stop_rx) = mpsc::channel();
        listener.set_nonblocking(true).unwrap();
        let handle = thread::spawn(move || {
            let mut held_conn = None;
            loop {
                if stop_rx.try_recv().is_ok() {
                    break;
                }
                match listener.accept() {
                    Ok((stream, _)) => {
                        stream.set_nonblocking(false).unwrap();
                        let mut reader = BufReader::new(stream.try_clone().unwrap());
                        let mut line = String::new();
                        let _ = reader.read_line(&mut line);
                        let req: serde_json::Value = serde_json::from_str(&line).unwrap();
                        let name = req["name"].as_str().unwrap();
                        let resp = format!(
                            "{{\"status\":\"ok\",\"address\":\"{name}@n1\",\"node\":\"n1\"}}\n"
                        );
                        let mut writer = stream;
                        let _ = writer.write_all(resp.as_bytes());
                        let _ = writer.flush();
                        held_conn = Some((reader, writer));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::yield_now();
                    }
                    Err(_) => break,
                }
            }
            drop(held_conn);
        });
        (stop_tx, handle)
    }

    let _agent_listener = StdUnixListener::bind(&agent_sock).unwrap();
    std::fs::set_permissions(&agent_sock, std::fs::Permissions::from_mode(0o600)).unwrap();
    let (stop1, h1) = spawn_mock_reg(reg_sock.clone());
    let bus = BusConfig {
        node: "n1".into(),
        register_socket: reg_sock.clone(),
        agent_socket: agent_sock,
        xmsg_executable: None,
        list_socket: None,
        auto_input: false,
    };
    let binding = ProxyBinding::new("session-a".into(), 1, [7; 16], 4096).unwrap();
    let listener = StdUnixListener::bind(&content_sock).unwrap();
    std::fs::set_permissions(&content_sock, std::fs::Permissions::from_mode(0o600)).unwrap();
    let handle = start_content_service(bus, binding, PermitStore::default(), listener).unwrap();

    // Wait for initial registration via tokio watch channel (no sleep).
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut rx = handle.registration.clone();
    rt.block_on(async {
        if tokio::time::timeout(Duration::from_secs(5), rx.wait_for(|r| r.is_some()))
            .await
            .is_err()
        {
            panic!(
                "registration timed out; refusal={:?}",
                *handle.refusal.borrow()
            );
        }
    });

    // Drop daemon socket and confirm registration clears to None.
    let _ = stop1.send(());
    h1.join().unwrap();
    let _ = std::fs::remove_file(&reg_sock);
    rt.block_on(async {
        tokio::time::timeout(Duration::from_secs(5), rx.wait_for(|r| r.is_none()))
            .await
            .unwrap()
            .unwrap();
    });

    // Restart mock daemon on register.sock and confirm executor recovers automatically.
    let (stop2, h2) = spawn_mock_reg(reg_sock);
    rt.block_on(async {
        if tokio::time::timeout(Duration::from_secs(5), rx.wait_for(|r| r.is_some()))
            .await
            .is_err()
        {
            panic!(
                "registration timed out; refusal={:?}",
                *handle.refusal.borrow()
            );
        }
    });
    let _ = stop2.send(());
    h2.join().unwrap();
    handle.request_stop();
}

#[test]
fn registration_retries_promptly_after_the_daemon_socket_is_replaced() {
    exercise_registration_socket_replacement(false);
}

#[test]
fn explicit_registration_refusal_keeps_its_backoff_after_socket_replacement() {
    exercise_registration_socket_replacement(true);
}

fn exercise_registration_socket_replacement(refused: bool) {
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let register = dir.path().join("register.sock");
    let next_register = dir.path().join("replacement.sock");
    let agent = dir.path().join("agent.sock");
    let _agent = StdListener::bind(&agent).unwrap();
    let content = dir.path().join("content.sock");
    let listener = StdListener::bind(&content).unwrap();
    std::fs::set_permissions(&content, std::fs::Permissions::from_mode(0o600)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let binding = ProxyBinding::new("session-a".into(), 1, [7; 16], 4096).unwrap();
    let service_name = binding.service_name();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async {
        let old = UnixListener::bind(&register).unwrap();
        std::fs::set_permissions(&register, std::fs::Permissions::from_mode(0o600)).unwrap();
        let handle = start_content_service(
            BusConfig {
                node: "n1".into(),
                register_socket: register.clone(),
                agent_socket: agent,
                xmsg_executable: None,
                list_socket: None,
                auto_input: false,
            },
            binding,
            PermitStore::default(),
            listener,
        )
        .unwrap();
        let mut registration = handle.registration.clone();

        async fn request(listener: &UnixListener) -> BufReader<UnixStream> {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = BufReader::new(stream);
            let mut frame = String::new();
            stream.read_line(&mut frame).await.unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&frame).unwrap()["harness"],
                "svc"
            );
            stream
        }
        let reply =
            format!("{{\"status\":\"ok\",\"address\":\"{service_name}@n1\",\"node\":\"n1\"}}\n");
        tokio::time::timeout(Duration::from_secs(75), async {
            let mut first = request(&old).await;
            first.write_all(reply.as_bytes()).await.unwrap();
            registration.wait_for(Option::is_some).await.unwrap();
            drop(first);
            registration.wait_for(Option::is_none).await.unwrap();

            // The seventh transport failure reaches the 30-second step (15 seconds minimum).
            // Three explicit refusals reach the two-second step (one second minimum).
            let mut attempts = Vec::new();
            for _ in 0..if refused { 3 } else { 7 } {
                let mut failed = request(&old).await;
                attempts.push(std::time::Instant::now());
                if refused {
                    failed
                        .write_all(b"{\"status\":\"error\",\"error\":\"service_unavailable\"}\n")
                        .await
                        .unwrap();
                }
                drop(failed);
            }
            eprintln!(
                "failed registration intervals: {:?}",
                attempts
                    .windows(2)
                    .map(|pair| pair[1].duration_since(pair[0]))
                    .collect::<Vec<_>>()
            );

            let replacement = UnixListener::bind(&next_register).unwrap();
            std::fs::set_permissions(&next_register, std::fs::Permissions::from_mode(0o600))
                .unwrap();
            std::fs::rename(&next_register, &register).unwrap();
            let returned = std::time::Instant::now();
            let mut recovered = request(&replacement).await;
            recovered.write_all(reply.as_bytes()).await.unwrap();
            let ready = registration.wait_for(Option::is_some).await.unwrap();
            assert_eq!(
                ready.as_ref().unwrap().address,
                format!("{service_name}@n1")
            );
            let recovery = returned.elapsed();
            eprintln!("replacement to restored readiness: {recovery:?}");
            if refused {
                assert!(
                    recovery >= Duration::from_millis(750),
                    "replacement socket bypassed explicit refusal backoff: {recovery:?}"
                );
            } else {
                assert!(
                    recovery < Duration::from_secs(3),
                    "replacement socket did not wake registration during backoff: {recovery:?}"
                );
            }
        })
        .await
        .expect("registration fixture exceeded its safety bound");
        handle.request_stop();
    });
}

#[test]
fn notify_waits_for_initial_registration_and_returns_bus_unavailable_on_refusal() {
    let (_config_tx, _config_rx) = watch::channel(BusConfig {
        node: "n1".into(),
        register_socket: PathBuf::from("/tmp/unused-reg.sock"),
        agent_socket: PathBuf::from("/tmp/unused-agent.sock"),
        xmsg_executable: None,
        list_socket: None,
        auto_input: false,
    });
    let (registration_tx, registration) = watch::channel(None);
    let (refusal_tx, refusal) = watch::channel(None);
    let (_done_tx, done) = mpsc::sync_channel(1);
    let handle = ContentServiceHandle {
        stop: Arc::new(AtomicBool::new(false)),
        config: _config_tx,
        registration,
        refusal,
        done,
        thread: None,
    };

    // Case 1: registration arrives 50ms after notify() starts -> NoticeOutcome::Sent
    let (notices_tx, notices_rx) = mpsc::sync_channel(1);
    let reg_tx = registration_tx.clone();
    let reg_thread = thread::spawn(move || {
        thread::sleep(Duration::from_millis(50));
        let _ = reg_tx.send(Some(Registration {
            transport: None,
            address: "test-svc@node".into(),
            notices: notices_tx,
        }));
    });
    let responder = thread::spawn(move || {
        let notice = notices_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let _ = notice.outcome.send(crate::approval::NoticeOutcome::Sent);
    });
    let outcome = handle.notify("target@node", "hi", "k1");
    assert_eq!(outcome, crate::approval::NoticeOutcome::Sent);
    reg_thread.join().unwrap();
    responder.join().unwrap();

    // Case 2: refusal arrives without registration -> BusUnavailable immediately
    let _ = registration_tx.send(None);
    let _ = refusal_tx.send(Some(crate::protocol::RegistrationReport {
        state: crate::protocol::RegistrationState::Refused,
        code: "bad_request".into(),
    }));
    let start = std::time::Instant::now();
    let refused_outcome = handle.notify("target@node", "hi", "k2");
    assert_eq!(
        refused_outcome,
        crate::approval::NoticeOutcome::BusUnavailable
    );
    assert!(start.elapsed() < Duration::from_millis(200));
}
