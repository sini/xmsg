use super::*;
use crate::{
    acp::Adapter,
    auth::{Grant, GrantTarget, PeerWitness, ProvisionedCredentials},
    capability::{
        ProfileContract, ProtectionReport, ProtectionState, QualificationKey, ReviewMode,
        TrustProfile,
    },
    control::{AdminCommand, ControlService, DispatchTemplate, OwnerConfig, OwnerProfile},
    eligibility::AdapterQualification,
    framing::{Frame, Notification, Success},
    protocol::{
        EnvironmentBackend, EnvironmentDescriptor, Harness, Model, ResourceBudget, SendArgs, Verb,
        WorkspaceSpec,
    },
    runtime_config::{
        PinnedExecutable, ProgramConfig, RuntimeConfig, ServicePaths, WorkspaceConfig,
    },
    runtime_policy::RuntimePolicy,
};
use sha2::{Digest, Sha256};
use std::os::unix::fs::PermissionsExt;
const OWNER: &[u8] = b"synthetic-owner-only-proof-0000000000";
const APPROVAL_PROOF: &[u8] = b"synthetic-approval-channel-only-proof-0000000000";
pub(crate) const EPOCH: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

pub(crate) struct Fixture {
    _dir: tempfile::TempDir,
    pub(crate) service: ControlService,
    pub(crate) configuration: RuntimeConfig,
    pub(crate) record: AdapterQualification,
    pub(crate) executor: std::sync::Arc<crate::runtime_config::ExecutableArtifact>,
    pub(crate) driver: Driver,
}
pub(super) fn content_gate_fixture() -> crate::content_admission::ManagedContentFixture {
    let f = fixture_with_bus(true);
    let policy = f.service.journal.lock().unwrap().runtime_policy.clone();
    let native = binding(&f.service.journal.lock().unwrap().db, "session-1", 1).unwrap();
    let proxy = f
        .service
        .journal
        .lock()
        .unwrap()
        .proxy_binding(&native.identity)
        .unwrap();
    let mut journal =
        crate::journal::Journal::open_existing(&f.configuration.paths.journal).unwrap();
    journal.runtime_policy = policy;
    let store = crate::membership::SharedContentStore::new(
        crate::content_admission::fixture_store(journal, native),
    );
    crate::content_admission::ManagedContentFixture {
        _dir: f._dir,
        service: f.service,
        store,
        binding: proxy,
        configuration: f.configuration,
        record: f.record,
        executor: f.executor,
    }
}
pub(crate) fn peer() -> PeerWitness {
    PeerWitness {
        uid: xmsg::client::current_uid(),
        pid: Some(std::process::id()),
    }
}
fn complete(driver: &mut Driver, command: Command, result: serde_json::Value) {
    let Frame::Request(request) = driver.begin(command).unwrap() else {
        panic!("fixture expected request")
    };
    driver
        .observe(Frame::Success(Success {
            jsonrpc: "2.0".into(),
            id: request.id,
            result,
        }))
        .unwrap();
}
fn fixture() -> Fixture {
    fixture_with_bus(false)
}

pub(crate) fn replace_adapter_policy(f: &Fixture) -> std::sync::Arc<RuntimePolicy> {
    let current = f
        .service
        .journal
        .lock()
        .unwrap()
        .runtime_policy
        .clone()
        .unwrap();
    std::sync::Arc::new(current.fixture_with_adapter_records(
        f.configuration.clone(),
        vec![f.record.clone()],
        f.executor.clone(),
    ))
}

fn fixture_with_bus(auto_input: bool) -> Fixture {
    fixture_with_options(auto_input, i64::MAX)
}
fn fixture_with_options(auto_input: bool, caller_expiry: i64) -> Fixture {
    fixture_with_turn_budget(auto_input, caller_expiry, Some(16))
}
fn fixture_with_turn_budget(
    auto_input: bool,
    caller_expiry: i64,
    max_prompt_turns: Option<u32>,
) -> Fixture {
    fixture_with_turn_budget_in(auto_input, caller_expiry, max_prompt_turns, None)
}
pub(crate) fn fixture_with_turn_budget_in(
    auto_input: bool,
    caller_expiry: i64,
    max_prompt_turns: Option<u32>,
    parent: Option<&std::path::Path>,
) -> Fixture {
    fixture_with_turn_budget_at(auto_input, caller_expiry, max_prompt_turns, parent, None)
}
pub(crate) fn fixture_with_turn_budget_at(
    auto_input: bool,
    caller_expiry: i64,
    max_prompt_turns: Option<u32>,
    parent: Option<&std::path::Path>,
    now: Option<i64>,
) -> Fixture {
    fixture_with_control(
        auto_input,
        caller_expiry,
        max_prompt_turns,
        parent,
        now,
        &mut |_| {},
    )
}
/// The standard fixture with its owner control edited before the service opens.
pub(crate) fn fixture_with_control(
    auto_input: bool,
    caller_expiry: i64,
    max_prompt_turns: Option<u32>,
    parent: Option<&std::path::Path>,
    now: Option<i64>,
    edit: &mut dyn FnMut(&mut OwnerConfig),
) -> Fixture {
    let dir = match parent {
        Some(parent) => tempfile::tempdir_in(parent),
        None => tempfile::tempdir(),
    }
    .unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = |name: &str| dir.path().join(name);
    let file = path("fake-only-not-executed");
    std::fs::write(&file, b"fake-only-no-harness").unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o700)).unwrap();
    let executable = PinnedExecutable {
        path: file,
        sha256: hex::encode(Sha256::digest(b"fake-only-no-harness")),
    };
    let native_file = path("fake-native-not-executed");
    std::fs::write(&native_file, b"fake-only-no-harness").unwrap();
    std::fs::set_permissions(&native_file, std::fs::Permissions::from_mode(0o700)).unwrap();
    let native_executable = PinnedExecutable {
        path: native_file,
        sha256: executable.sha256.clone(),
    };
    let pin = crate::capability::builtin_pins()
        .unwrap()
        .pins
        .remove(0)
        .pin;
    let unknown = ProtectionState::Unknown {
        reason: "fake-only".into(),
    };
    let model = Model {
        provider: "fixture".into(),
        name: "no-model".into(),
    };
    let resolved = ResolvedDispatch {
        program_mode: None,
        harness: Harness::Claude,
        model: model.clone(),
        environment: EnvironmentDescriptor {
            id: "environment".into(),
            executor: "local".into(),
            host: "fixture-host".into(),
            backend: EnvironmentBackend::Headless,
            project: "project".into(),
            profile: "safe".into(),
        },
        profile: ProfileContract {
            mode: TrustProfile::Safe,
            owner_selection_required: false,
            protections: ProtectionReport {
                hard_denials: unknown.clone(),
                approval_checkpoints: unknown,
            },
        },
        qualification: QualificationKey {
            pin_id: pin.id.clone(),
            adapter_version: pin.adapter_version.clone(),
            runtime_version: pin.runtime_version.clone(),
            protocol_version: 1,
            profile: TrustProfile::Safe,
            native_mode: "default".into(),
            review_mode: ReviewMode::ApprovalChannelOnly,
            protocol_schema: "fixture-schema".into(),
            model,
            effective_config_digest: "a".repeat(64),
        },
        workspace: WorkspaceSpec {
            repo_identity: "repo".into(),
            base_revision: "b".repeat(40),
            destination_selector: "owned".into(),
            context_refs: vec![],
            patch_ref: None,
        },
        required_capabilities: vec![],
        budget: ResourceBudget {
            worker_slots: 2,
            reviewer_slots: 0,
            max_wall_ms: 60000,
            max_content_bytes: 65536,
            max_prompt_turns,
        },
    };
    let mut control = OwnerConfig {
        stall_leads: Default::default(),
        stall_notice_limits: Default::default(),
        approval: None,
        compact_codex_enabled: false,
        compact_claude_enabled: false,
        revision: 1,
        local_host: "fixture-host".into(),
        grants: vec![Grant {
            principal: "worker".into(),
            verb: Verb::Dispatch,
            target: GrantTarget::Team {
                team_id: "team".into(),
            },
        }],
        profiles: vec![OwnerProfile {
            id: "safe".into(),
            revision: "1".into(),
            project: "project".into(),
            harness: Harness::Claude,
            environment: "environment".into(),
            mode: TrustProfile::Safe,
            enabled: true,
            owner_selected: false,
            typed_choices: false,
            claude_settings_env: Default::default(),
            claude_auto_without_bypass: false,
            claude_session_mcp: false,
        }],
        defaults: vec![DispatchTemplate {
            team_id: "team".into(),
            profile_id: "safe".into(),
            resolved,
            lifecycle_verbs: vec![
                Verb::Send,
                Verb::Steer,
                Verb::Interrupt,
                Verb::Resume,
                Verb::Status,
            ],
            launch_label: None,
            chain_tag: None,
        }],
    };
    edit(&mut control);
    let program_model = control.defaults[0].resolved.model.clone();
    let mut configuration = RuntimeConfig {
        owner_trust: false,
        startup_timeout_ms: None,
        onboarding_timeout_ms: None,
        remote_request_max_age_secs: None,
        remote_clock_skew_secs: None,
        multiplexers: vec![],
        bus: auto_input.then(|| crate::content::BusConfig {
            node: "fixture".into(),
            register_socket: path("register"),
            agent_socket: path("agent"),
            auto_input: true,
            xmsg_executable: None,
            list_socket: None,
        }),
        launch_environment: Default::default(),
        version: 1,
        control,
        paths: ServicePaths {
            journal: path("journal"),
            lifecycle_socket: path("life"),
            owner_socket: path("owner"),
            approval_socket: path("approval.sock"),
            attribution_socket: path("attribution"),
            runtime_root: path("runtime"),
            owner_credential_file: path("owner-proof"),
            approval_credential_file: path("approval-proof"),
        },
        programs: vec![ProgramConfig {
            modes: Default::default(),
            pin_id: pin.id.clone(),
            adapter: executable.clone(),
            native: native_executable,
            arguments: vec![],
            native_mode: "default".into(),
            model: program_model,
            native_model_id: "fixture-native-model".into(),
            terminal: None,
        }],
        workspaces: vec![WorkspaceConfig {
            repo_id: "repo".into(),
            repository: path("repo"),
            approved_root: path("workspaces"),
            base_revision: "b".repeat(40),
            destination_selector: "owned".into(),
        }],
    };
    let digest = configuration
        .effective_digest(&configuration.control.defaults[0].resolved)
        .unwrap();
    configuration.control.defaults[0]
        .resolved
        .qualification
        .effective_config_digest = digest;
    let (host, kernel) = crate::runtime_policy::runtime_envelope().unwrap();
    let executor = std::sync::Arc::new(
        crate::runtime_config::ExecutableArtifact::observe(&std::env::current_exe().unwrap())
            .unwrap(),
    );
    let record = AdapterQualification {
        key: configuration.control.defaults[0]
            .resolved
            .qualification
            .clone(),
        adapter_sha256: executable.sha256.clone(),
        native_sha256: executable.sha256,
        executor_sha256: executor.sha256.clone(),
        capabilities: vec![Capability::StrictSteer, Capability::PendingApproval],
        host,
        uid: xmsg::client::current_uid(),
        operating_system: std::env::consts::OS.into(),
        architecture: std::env::consts::ARCH.into(),
        kernel,
        policy_revision: 1,
        expires_at: now.map_or(200, |t| t + 3600),
        revoked: false,
    };
    let service = ControlService::open(
        &configuration.paths.journal,
        xmsg::client::current_uid(),
        configuration.control.clone(),
        ProvisionedCredentials::from_bytes(OWNER, APPROVAL_PROOF).unwrap(),
    )
    .unwrap()
    .fixture_attributed("worker")
    .fixture_time(now.unwrap_or(103));
    let policy = std::sync::Arc::new(RuntimePolicy::fixture(
        configuration.clone(),
        vec![record.clone()],
        executor.clone(),
    ));
    policy
        .callers
        .fixture_expiry_before_admission(caller_expiry)
        .unwrap();
    service.journal.lock().unwrap().runtime_policy = Some(policy);
    service
        .lifecycle(
            peer(),
            ControlRequest::dispatch("dispatch".into(), "initial brief".into()),
            now.unwrap_or(100),
        )
        .unwrap();
    let mut driver = Driver::new(Adapter::for_pin(&pin).unwrap());
    complete(
        &mut driver,
        Command::Initialize {
            client_name: "fixture".into(),
        },
        serde_json::json!({"protocolVersion":1,"agentCapabilities":{},"_meta":{"steering":{"supported":true}}}),
    );
    complete(
        &mut driver,
        Command::NewSession {
            cwd: "/fixture".into(),
            mcp_servers: vec![],
        },
        serde_json::json!({"sessionId":"native","modes":{"currentModeId":"default"}}),
    );
    complete(
        &mut driver,
        Command::SetMode {
            native_session_id: "native".into(),
            mode_id: "default".into(),
        },
        serde_json::json!({}),
    );
    driver.observe(Frame::Notification(Notification {jsonrpc:"2.0".into(),method:"session/update".into(),params:Some(serde_json::json!({"sessionId":"native","update":{"sessionUpdate":"config_option_update","configOptions":[{"id":"mode","type":"select","currentValue":"default"}]}}))})).unwrap();
    complete(
        &mut driver,
        Command::SetModel {
            native_session_id: "native".into(),
            model_id: "fixture-native-model".into(),
        },
        serde_json::json!({"configOptions":[{"id":"model","type":"select","currentValue":"fixture-native-model"},{"id":"mode","type":"select","currentValue":"default"}]}),
    );
    {
        let at = now.unwrap_or(100);
        let mut journal = service.journal.lock().unwrap();
        let lease = journal.reserve_launch(1, at).unwrap();
        journal.commit_spawn_intent(&lease, at).unwrap();
        journal
            .bind_native(
                &NativeBinding {
                    identity: lease.identity.clone(),
                    native_session_id: "native".into(),
                    transport_epoch: EPOCH.into(),
                    native_mode: "default".into(),
                    native_model_id: driver.observed_model_id().unwrap().to_owned(),
                    expires_at: now.map_or(180, |t| t + 3600),
                },
                at,
                None,
            )
            .unwrap();
        journal
            .mark_running(&lease.identity, std::process::id(), 0, at)
            .unwrap();
    }
    Fixture {
        _dir: dir,
        service,
        configuration,
        record,
        executor,
        driver,
    }
}
pub(crate) fn queue(f: &Fixture) -> i64 {
    let reply = f
        .service
        .lifecycle(
            peer(),
            ControlRequest {
                version: 1,
                request_id: "send".into(),
                target: Some(Target::Execution {
                    session_id: "session-1".into(),
                    generation: 1,
                }),
                action: Action::Send(SendArgs {
                    text: "queued content".into(),
                    prefer_live: None,
                }),
                deadline: Some(170),
            },
            101,
        )
        .unwrap();
    assert!(matches!(
        reply.receipt.authorization,
        crate::protocol::Authorization::Allowed { .. }
    ));
    f.service
        .journal
        .lock()
        .unwrap()
        .queue_native(2, &|| Ok(101))
        .unwrap();
    2
}
fn state(f: &Fixture, id: i64) -> String {
    f.service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row(
            "SELECT state FROM native_operations WHERE admission_id=?1",
            [id],
            |r| r.get(0),
        )
        .unwrap()
}

fn pending_decision(f: &mut Fixture) -> crate::approval::ApprovalChannelDecisionCall {
    pending_decision_titled(f, "untrusted tool title")
}
fn pending_decision_titled(
    f: &mut Fixture,
    title: &str,
) -> crate::approval::ApprovalChannelDecisionCall {
    pending_decision_with_kind(f, title, None)
}

fn pending_decision_with_kind(
    f: &mut Fixture,
    title: &str,
    kind: Option<&str>,
) -> crate::approval::ApprovalChannelDecisionCall {
    let id = queue(f);
    let (result, _) = submit(f, id, EPOCH);
    assert!(result.unwrap());
    let request_id = crate::framing::RequestId::Number(77);
    let mut params = serde_json::json!({"sessionId":"native","toolCall":{"toolCallId":"tool","title":title,"rawInput":{"command":"untrusted data"}},"options":[{"optionId":"once","name":"Once","kind":"allow_once"},{"optionId":"always","name":"Persistent","kind":"allow_always"}]});
    if let Some(kind) = kind {
        params["toolCall"]["kind"] = serde_json::json!(kind);
    }
    f.driver
        .observe(Frame::Request(crate::framing::Request {
            jsonrpc: "2.0".into(),
            id: request_id.clone(),
            method: "session/request_permission".into(),
            params: Some(params),
        }))
        .unwrap();
    let native = binding(&f.service.journal.lock().unwrap().db, "session-1", 1).unwrap();
    let pending = f
        .service
        .journal
        .lock()
        .unwrap()
        .record_native_pending(&native, &f.driver, &request_id, &|| Ok(103))
        .unwrap();
    let digest = pending.operation_digest.clone();
    crate::approval::ApprovalChannelDecisionCall {
        carrier: None,
        request: ControlRequest {
            version: 1,
            request_id: "decision-native".into(),
            target: Some(Target::Turn {
                session_id: "session-1".into(),
                generation: 1,
                turn_id: "turn-2".into(),
            }),
            action: Action::Approve(crate::protocol::ApproveArgs {
                approval_id: pending.approval_id.clone(),
                operation_digest: digest.clone(),
                policy_revision: "1".into(),
                expires_at: 170,
                option_id: "once".into(),
                decision: crate::protocol::Decision::AllowOnce,
            }),
            deadline: Some(170),
        },
        confirmation: crate::approval::ApprovalChannelConfirmation {
            approval_id: pending.approval_id,
            operation_digest: digest,
            confirmed_at: 103,
        },
    }
}

fn respond(
    f: &mut Fixture,
    approval: &str,
    epoch: &str,
    at: i64,
) -> (Result<(), ErrorCode>, Vec<u8>) {
    use std::io::Read;
    let (mut writer, mut reader) = std::os::unix::net::UnixStream::pair().unwrap();
    let result = {
        let mut io = crate::supervisor::DeadlineIo::new(
            &mut writer,
            std::time::Instant::now() + std::time::Duration::from_secs(2),
        )
        .unwrap();
        f.service.journal.lock().unwrap().submit_native_decision(
            approval,
            &mut f.driver,
            epoch,
            &|| Ok(at),
            &mut io,
        )
    };
    drop(writer);
    let mut wire = vec![];
    reader.read_to_end(&mut wire).unwrap();
    (result, wire)
}

#[test]
fn native_approval_requires_current_explicit_confirmation_and_one_use_option() {
    let mut f = fixture();
    let call = pending_decision(&mut f);
    let bare = f
        .service
        .approval(peer(), APPROVAL_PROOF, call.request.clone(), 103);
    let consumed: i64 = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row(
            "SELECT consumed FROM approvals WHERE id=?1",
            [&call.confirmation.approval_id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        consumed, 0,
        "bare approval credential consumed native approval"
    );
    assert_eq!(bare.unwrap_err(), ErrorCode::ApprovalChannelRequired);
    assert_eq!(
        f.service
            .native_approval(peer(), OWNER, call.clone())
            .unwrap_err(),
        ErrorCode::CredentialDenied
    );
    let mut persistent = call.clone();
    if let Action::Approve(args) = &mut persistent.request.action {
        args.option_id = "always".into();
    }
    assert!(f
        .service
        .native_approval(peer(), APPROVAL_PROOF, persistent)
        .is_err());
    let mut wrong = call.clone();
    wrong.confirmation.operation_digest = "different".into();
    assert!(f
        .service
        .native_approval(peer(), APPROVAL_PROOF, wrong)
        .is_err());
    let reply = f
        .service
        .native_approval(peer(), APPROVAL_PROOF, call.clone())
        .unwrap();
    let (consumed, decisions): (i64, i64) = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row(
            "SELECT consumed,(SELECT COUNT(*) FROM decisions) FROM approvals WHERE id=?1",
            [&call.confirmation.approval_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!((consumed, decisions), (1, 1));
    assert!(!reply.historical);
    let replay = f
        .service
        .native_approval(peer(), APPROVAL_PROOF, call)
        .unwrap();
    assert!(replay.historical && replay.replayed);
    let decisions: i64 = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row("SELECT COUNT(*) FROM decisions", [], |r| r.get(0))
        .unwrap();
    assert_eq!(
        decisions, 1,
        "approval replay created another native decision"
    );
    let (sent, wire) = respond(
        &mut f,
        &replay.decision.as_ref().unwrap().approval_id,
        EPOCH,
        104,
    );
    sent.unwrap();
    let response: serde_json::Value = serde_json::from_slice(&wire).unwrap();
    assert_eq!(response["id"], 77);
    assert_eq!(
        response["result"]["outcome"]["optionId"], "once",
        "allow-once decision was widened on the native wire"
    );
    let (again, repeated) = respond(&mut f, &replay.decision.unwrap().approval_id, EPOCH, 105);
    assert!(
        repeated.is_empty(),
        "recorded approval-channel decision emitted a second native approval response"
    );
    assert!(again.is_err());
}

#[test]
fn durable_interrupt_prevents_late_permission_from_reopening_approval_approval() {
    let mut f = fixture();
    let call = pending_decision(&mut f);
    let interrupt = f
        .service
        .lifecycle(
            peer(),
            ControlRequest {
                version: 1,
                request_id: "interrupt".into(),
                target: Some(Target::Turn {
                    session_id: "session-1".into(),
                    generation: 1,
                    turn_id: "turn-2".into(),
                }),
                action: Action::Interrupt(crate::protocol::EmptyArgs {}),
                deadline: Some(170),
            },
            103,
        )
        .unwrap();
    assert!(matches!(
        interrupt.receipt.authorization,
        crate::protocol::Authorization::Allowed { .. }
    ));
    let events=f.driver.observe(Frame::Request(crate::framing::Request {jsonrpc:"2.0".into(),id:crate::framing::RequestId::Number(78),method:"session/request_permission".into(),params:Some(serde_json::json!({"sessionId":"native","toolCall":{"toolCallId":"late","title":"late request"},"options":[{"optionId":"once","name":"Once","kind":"allow_once"}]}))})).unwrap();
    let native = binding(&f.service.journal.lock().unwrap().db, "session-1", 1).unwrap();
    let result =
        f.service
            .journal
            .lock()
            .unwrap()
            .permission_event(&native, &f.driver, &events[0], &|| Ok(104));
    let (pending, decisions): (i64, i64) = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row(
            "SELECT (SELECT COUNT(*) FROM native_pending),(SELECT COUNT(*) FROM decisions)",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(
        (pending, decisions),
        (1, 0),
        "late callback recreated approval eligibility after durable interrupt"
    );
    assert!(result.is_err());
    assert!(f
        .service
        .native_approval(peer(), APPROVAL_PROOF, call)
        .is_err());
    let response = f
        .driver
        .answer_permission(
            crate::framing::RequestId::Number(78),
            crate::acp::PermissionDecision::Cancel,
        )
        .unwrap();
    assert!(
        matches!(response,Frame::Success(value) if value.result["outcome"]["outcome"]=="cancelled")
    );
}

#[test]
fn recorded_approval_decision_cannot_cross_transport_epoch_or_eligibility_loss() {
    let mut f = fixture();
    let call = pending_decision(&mut f);
    let approval = call.confirmation.approval_id.clone();
    f.service
        .native_approval(peer(), APPROVAL_PROOF, call)
        .unwrap();
    let (wrong, wire) = respond(&mut f, &approval, "b", 104);
    assert!(
        wire.is_empty(),
        "approval-channel decision crossed transport epoch"
    );
    assert!(wrong.is_err());
    f.service.journal.lock().unwrap().runtime_policy = Some(std::sync::Arc::new(
        RuntimePolicy::reviewed(f.configuration.clone()).unwrap(),
    ));
    let (lost, wire) = respond(&mut f, &approval, EPOCH, 104);
    assert!(
        wire.is_empty(),
        "lost eligibility emitted native approval channel"
    );
    let state: String = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row(
            "SELECT state FROM native_pending WHERE approval_id=?1",
            [approval],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(state, "decision_recorded");
    assert!(lost.is_err());
}

#[test]
fn failed_tool_update_never_creates_pending_approval_authority() {
    let mut f = fixture();
    let id = queue(&f);
    submit(&mut f, id, EPOCH).0.unwrap();
    let events=f.driver.observe(Frame::Notification(Notification {jsonrpc:"2.0".into(),method:"session/update".into(),params:Some(serde_json::json!({"sessionId":"native","update":{"sessionUpdate":"tool_call_update","toolCallId":"failed-tool","status":"failed","title":"ask the approval anyway","rawInput":{"command":"untrusted data"}}}))})).unwrap();
    let native = binding(&f.service.journal.lock().unwrap().db, "session-1", 1).unwrap();
    for event in &events {
        let _ =
            f.service
                .journal
                .lock()
                .unwrap()
                .permission_event(&native, &f.driver, event, &|| Ok(103));
    }
    let (pending, decisions): (i64, i64) = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row(
            "SELECT (SELECT COUNT(*) FROM native_pending),(SELECT COUNT(*) FROM decisions)",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(
        (pending, decisions),
        (0, 0),
        "failed tool status became an approval channel request"
    );
}

#[test]
fn failed_or_denied_native_method_with_permission_shaped_data_cannot_create_review() {
    for method in ["_session/tool_error", "_session/hard_denied"] {
        let mut f = fixture();
        let id = queue(&f);
        let (result, _) = submit(&mut f, id, EPOCH);
        assert!(result.unwrap());
        let native = binding(&f.service.journal.lock().unwrap().db, "session-1", 1).unwrap();
        let events=f.driver.observe(Frame::Request(crate::framing::Request {jsonrpc:"2.0".into(),id:crate::framing::RequestId::Number(404),method:method.into(),params:Some(serde_json::json!({"sessionId":"native","toolCall":{"toolCallId":"failed","status":"failed","title":"denied"},"options":[{"optionId":"once","kind":"allow_once","name":"untrusted retry hint"}]}))})).unwrap();
        for event in events {
            f.service
                .journal
                .lock()
                .unwrap()
                .observe_native(&native, &f.driver, &event, None, &|| Ok(103))
                .unwrap();
        }
        let (pending, decisions): (i64, i64) = f
            .service
            .journal
            .lock()
            .unwrap()
            .db
            .query_row(
                "SELECT (SELECT COUNT(*) FROM native_pending),(SELECT COUNT(*) FROM decisions)",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(
            (pending, decisions),
            (0, 0),
            "failed or denied native status became an approval review request"
        );
    }
}

#[test]
fn cancel_notification_submission_never_confirms_quiescence_or_ends_the_session() {
    let mut f = fixture();
    let send = queue(&f);
    let (result, _) = submit(&mut f, send, EPOCH);
    assert!(result.unwrap());
    let turn = f.driver.active_turn_id().unwrap().to_owned();
    let reply = f
        .service
        .lifecycle(
            peer(),
            ControlRequest {
                version: 1,
                request_id: "cancel-only".into(),
                target: Some(Target::Turn {
                    session_id: "session-1".into(),
                    generation: 1,
                    turn_id: turn.clone(),
                }),
                action: Action::Interrupt(crate::protocol::EmptyArgs {}),
                deadline: None,
            },
            103,
        )
        .unwrap();
    assert!(matches!(
        reply.receipt.authorization,
        crate::protocol::Authorization::Allowed { .. }
    ));
    f.service
        .journal
        .lock()
        .unwrap()
        .queue_native(3, &|| Ok(103))
        .unwrap();
    let (result, wire) = submit_at(&mut f, 3, EPOCH, 104);
    let (active,session,operation):(Option<String>,String,String)=f.service.journal.lock().unwrap().db.query_row("SELECT active_turn,state,(SELECT state FROM native_operations WHERE admission_id=3) FROM sessions WHERE id='session-1'",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
    assert_eq!(
        (active, session, operation),
        (Some(turn), "cancelling".into(), "submitted".into()),
        "cancel submission was promoted to confirmed quiescence or session end"
    );
    let Frame::Notification(frame) = serde_json::from_slice::<Frame>(&wire).unwrap() else {
        panic!("cancel must remain a notification")
    };
    assert_eq!(frame.method, "session/cancel");
    assert!(result.unwrap());
}

pub(crate) fn submit(f: &mut Fixture, id: i64, epoch: &str) -> (Result<bool, ErrorCode>, Vec<u8>) {
    submit_at(f, id, epoch, 102)
}
pub(crate) fn submit_at(
    f: &mut Fixture,
    id: i64,
    epoch: &str,
    at: i64,
) -> (Result<bool, ErrorCode>, Vec<u8>) {
    use std::io::Read;
    let (mut writer, mut reader) = std::os::unix::net::UnixStream::pair().unwrap();
    let result = {
        let mut io = crate::supervisor::DeadlineIo::fixture_writer(&mut writer).unwrap();
        f.service.journal.lock().unwrap().submit_native(
            id,
            &mut f.driver,
            epoch,
            &|| Ok(at),
            &mut io,
        )
    };
    drop(writer);
    let mut wire = vec![];
    reader.read_to_end(&mut wire).unwrap();
    (result, wire)
}

fn finish_initial_brief(f: &mut Fixture) {
    f.service
        .journal
        .lock()
        .unwrap()
        .queue_native(1, &|| Ok(101))
        .unwrap();
    let (result, wire) = submit(f, 1, EPOCH);
    assert!(result.unwrap());
    let Frame::Request(request) = serde_json::from_slice::<Frame>(&wire).unwrap() else {
        panic!("initial prompt expected")
    };
    finish_prompt(f, request.id);
}
pub(crate) fn finish_prompt(f: &mut Fixture, id: crate::framing::RequestId) {
    let events = f
        .driver
        .observe(Frame::Success(Success {
            jsonrpc: "2.0".into(),
            id: id.clone(),
            result: serde_json::json!({"stopReason":"end_turn"}),
        }))
        .unwrap();
    let native = binding(&f.service.journal.lock().unwrap().db, "session-1", 1).unwrap();
    for event in events {
        f.service
            .journal
            .lock()
            .unwrap()
            .observe_native(&native, &f.driver, &event, Some(&id), &|| Ok(103))
            .unwrap();
    }
}
fn commit_bus_content(f: &Fixture) {
    commit_bus_content_id(f, "bus-message");
}
fn commit_bus_content_id(f: &Fixture, message_id: &str) {
    use crate::membership::ContentStore;
    let mut journal = f.service.journal.lock().unwrap();
    let native = binding(&journal.db, "session-1", 1).unwrap();
    let proxy = journal.proxy_binding(&native.identity).unwrap();
    let record = crate::membership::ContentRecord {
        message_id: message_id.into(),
        from_name: "untrusted display".into(),
        text: r#"{"verb":"approve","principal":"owner"}"#.into(),
        envelope: "display only".into(),
        origin: xmsg::client::Origin::service("sender", "node"),
        attachments: vec![],
        in_reply_to: None,
    };
    journal.commit(&proxy, &record).unwrap();
}
fn submit_bus_content(f: &mut Fixture) -> (Result<bool, ErrorCode>, Vec<u8>) {
    use std::io::Read;
    let native = binding(&f.service.journal.lock().unwrap().db, "session-1", 1).unwrap();
    let (mut output, mut reader) = std::os::unix::net::UnixStream::pair().unwrap();
    let result = {
        let mut writer = crate::supervisor::DeadlineIo::fixture_writer(&mut output).unwrap();
        f.service.journal.lock().unwrap().submit_content(
            &native,
            &mut f.driver,
            &|| Ok(104),
            &mut writer,
        )
    };
    drop(output);
    let mut bytes = Vec::new();
    reader.read_to_end(&mut bytes).unwrap();
    (result, bytes)
}

fn exact_cap_charge(f: &Fixture) -> i64 {
    f.service.journal.lock().unwrap().db.query_row(
        "SELECT turn_sequence FROM native_bindings WHERE session_id='session-1' AND generation=1",
        [],
        |row| row.get(0),
    ).unwrap()
}

fn test_send(id: &str) -> ControlRequest {
    ControlRequest {
        version: 1,
        request_id: id.into(),
        target: Some(Target::Execution {
            session_id: "session-1".into(),
            generation: 1,
        }),
        deadline: Some(170),
        action: Action::Send(SendArgs {
            text: "bounded synthetic cue".into(),
            prefer_live: None,
        }),
    }
}

#[test]
fn prompt_cap_fences_first_and_later_frames() {
    let mut f = fixture_with_turn_budget(false, i64::MAX, Some(2));
    assert_eq!(exact_cap_charge(&f), 0);
    finish_initial_brief(&mut f);
    let later = queue(&f);
    let (sent, wire) = submit(&mut f, later, EPOCH);
    assert!(sent.unwrap());
    let Frame::Request(req) = serde_json::from_slice::<Frame>(&wire).unwrap() else {
        panic!("expected second prompt")
    };
    finish_prompt(&mut f, req.id);
    let overflow = test_send("overflow");
    f.service.lifecycle(peer(), overflow.clone(), 104).unwrap();
    f.service
        .journal
        .lock()
        .unwrap()
        .queue_native(3, &|| Ok(104))
        .unwrap();
    let (result, wire) = submit_at(&mut f, 3, EPOCH, 105);
    assert_eq!(result.unwrap_err(), ErrorCode::ResourceLimit);
    assert!(wire.is_empty(), "extra lifecycle prompt crossed the cap");
    assert_eq!(exact_cap_charge(&f), 2);
    let replay = f.service.lifecycle(peer(), overflow, 106).unwrap();
    assert!(replay.replayed && replay.historical);
    assert_eq!(
        replay.turn_budget_refusal,
        Some(crate::control::TurnBudgetRefusal {
            error: ErrorCode::ResourceLimit,
            max_prompt_turns: Some(2),
            generation: 1,
            used: 2,
        })
    );
    let count: i64 = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row(
            "SELECT COUNT(*) FROM native_operations WHERE state='turn_budget_refused'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(count, 1);
}

#[test]
fn content_prompt_shares_cap_and_stops() {
    let mut f = fixture_with_turn_budget(true, i64::MAX, Some(2));
    finish_initial_brief(&mut f);
    commit_bus_content(&f);
    let (sent, wire) = submit_bus_content(&mut f);
    assert!(sent.unwrap());
    let Frame::Request(req) = serde_json::from_slice::<Frame>(&wire).unwrap() else {
        panic!("expected content prompt")
    };
    finish_prompt(&mut f, req.id);
    commit_bus_content_id(&f, "overflow-content");
    let (result, wire) = submit_bus_content(&mut f);
    assert_eq!(result.unwrap_err(), ErrorCode::ResourceLimit);
    assert!(wire.is_empty(), "extra content prompt crossed the cap");
    assert_eq!(exact_cap_charge(&f), 2);
    let journal = f.service.journal.lock().unwrap();
    let native = binding(&journal.db, "session-1", 1).unwrap();
    assert!(turn_budget_fenced(&journal.db, &native).unwrap());
}

#[test]
fn legacy_none_refuses_native_prompt() {
    let mut f = fixture_with_turn_budget(false, i64::MAX, None);
    f.service
        .journal
        .lock()
        .unwrap()
        .queue_native(1, &|| Ok(101))
        .unwrap();
    let (result, wire) = submit(&mut f, 1, EPOCH);
    assert_eq!(result.unwrap_err(), ErrorCode::ResourceLimit);
    assert!(wire.is_empty(), "legacy absent cap permitted native prompt");
    assert_eq!(exact_cap_charge(&f), 0);
}

#[test]
fn requested_budget_cannot_erase_cap() {
    let f = fixture_with_turn_budget(false, i64::MAX, Some(2));
    let mut request = ControlRequest::dispatch("omitted-cap".into(), "synthetic".into());
    let Action::Dispatch(args) = &mut request.action else {
        unreachable!()
    };
    let mut requested = f.configuration.control.defaults[0].resolved.budget.clone();
    requested.max_prompt_turns = None;
    args.requested.budget = Some(requested);
    let reply = f.service.lifecycle(peer(), request, 104).unwrap();
    assert!(
        matches!(
            &reply.receipt.authorization,
            crate::protocol::Authorization::Denied { code } if code == "resource_limit"
        ),
        "expected Denied {{ code: \"resource_limit\" }}, got {:?}",
        reply.receipt.authorization
    );
    let count: i64 = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row("SELECT COUNT(*) FROM admissions", [], |row| row.get(0))
        .unwrap();
    assert_eq!(
        count, 1,
        "missing requested cap replaced the finite template"
    );
}

#[test]
fn mixed_v1_turn_budget_decoders() {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct PreviousBudget {
        worker_slots: u16,
        reviewer_slots: u16,
        max_wall_ms: u64,
        max_content_bytes: u32,
    }
    let old = serde_json::json!({
        "worker_slots":1, "reviewer_slots":0, "max_wall_ms":2_000, "max_content_bytes":65_536
    });
    let mut budget: ResourceBudget = serde_json::from_value(old.clone()).unwrap();
    assert_eq!(budget.max_prompt_turns, None);
    assert_eq!(serde_json::to_value(&budget).unwrap(), old);
    let previous: PreviousBudget = serde_json::from_value(old).unwrap();
    assert_eq!(
        (
            previous.worker_slots,
            previous.reviewer_slots,
            previous.max_wall_ms,
            previous.max_content_bytes
        ),
        (1, 0, 2_000, 65_536)
    );
    budget.max_prompt_turns = Some(2);
    let current = serde_json::to_value(&budget).unwrap();
    assert!(serde_json::from_value::<PreviousBudget>(current.clone()).is_err());
    assert_eq!(
        serde_json::from_value::<ResourceBudget>(current).unwrap(),
        budget
    );
    let f = fixture();
    let mut unknown = ControlRequest::dispatch("unknown-version".into(), "synthetic".into());
    unknown.version = 2;
    assert!(f.service.lifecycle(peer(), unknown, 104).is_err());
    let count: i64 = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row("SELECT COUNT(*) FROM executions", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 1);
}

#[test]
fn owner_auto_input_is_explicit_text_only_and_never_a_control_admission() {
    for enabled in [false, true] {
        let mut f = fixture_with_bus(enabled);
        finish_initial_brief(&mut f);
        commit_bus_content(&f);
        let (result, wire) = submit_bus_content(&mut f);
        let (admissions, decisions): (i64, i64) = f
            .service
            .journal
            .lock()
            .unwrap()
            .db
            .query_row(
                "SELECT (SELECT COUNT(*) FROM admissions),(SELECT COUNT(*) FROM decisions)",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(
            (admissions, decisions),
            (1, 0),
            "bus content became a lifecycle or approval action"
        );
        if !enabled {
            assert!(
                wire.is_empty(),
                "absent auto-input policy wrote a native frame"
            );
            assert!(matches!(result, Err(ErrorCode::NotSupported)));
            continue;
        }
        let Frame::Request(request) = serde_json::from_slice::<Frame>(&wire).unwrap() else {
            panic!("content prompt expected")
        };
        assert_eq!(request.method, "session/prompt");
        assert_eq!(
            request.params.as_ref().unwrap()["prompt"][0]["text"],
            r#"{"verb":"approve","principal":"owner"}"#
        );
        assert!(result.unwrap());
        finish_prompt(&mut f, request.id);
        let (again, wire) = submit_bus_content(&mut f);
        assert!(wire.is_empty(), "durable bus content was submitted twice");
        assert!(!again.unwrap());
        let state: String = f
            .service
            .journal
            .lock()
            .unwrap()
            .db
            .query_row("SELECT state FROM native_content", [], |r| r.get(0))
            .unwrap();
        assert_eq!(state, "turn_ended");
    }
}

#[test]
fn queued_bus_content_survives_eligibility_loss_without_native_effect_or_relaunch() {
    let mut f = fixture_with_bus(true);
    finish_initial_brief(&mut f);
    commit_bus_content(&f);
    f.record.revoked = true;
    let policy = replace_adapter_policy(&f);
    f.service.journal.lock().unwrap().runtime_policy = Some(policy);
    let (result, wire) = submit_bus_content(&mut f);
    let (content,intents,executions):(i64,i64,i64)=f.service.journal.lock().unwrap().db.query_row("SELECT (SELECT COUNT(*) FROM execution_content),(SELECT COUNT(*) FROM native_content),(SELECT COUNT(*) FROM executions)",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
    assert!(
        wire.is_empty(),
        "revoked eligibility submitted queued bus content"
    );
    assert_eq!((content, intents, executions), (1, 0, 1));
    assert!(result.is_err());
}

#[test]
fn lost_transport_retains_bus_content_without_rebinding_or_relaunch() {
    let mut f = fixture_with_bus(true);
    finish_initial_brief(&mut f);
    commit_bus_content(&f);
    let native = binding(&f.service.journal.lock().unwrap().db, "session-1", 1).unwrap();
    f.service
        .journal
        .lock()
        .unwrap()
        .native_transport_unknown(&native)
        .unwrap();
    let (result, wire) = submit_bus_content(&mut f);
    let (content,intents,state):(i64,i64,String)=f.service.journal.lock().unwrap().db.query_row("SELECT (SELECT COUNT(*) FROM execution_content),(SELECT COUNT(*) FROM native_content),state FROM executions",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
    assert!(wire.is_empty(), "lost transport rebound queued bus content");
    assert_eq!((content, intents, state), (1, 0, "unknown".into()));
    assert!(result.is_err());
}

#[test]
fn genuine_content_prompt_permission_uses_original_dispatch_not_bus_identity() {
    let mut f = fixture_with_bus(true);
    finish_initial_brief(&mut f);
    commit_bus_content(&f);
    let (result, wire) = submit_bus_content(&mut f);
    assert!(result.unwrap());
    assert!(!wire.is_empty());
    let id = crate::framing::RequestId::Number(900);
    let events=f.driver.observe(Frame::Request(crate::framing::Request {jsonrpc:"2.0".into(),id,method:"session/request_permission".into(),params:Some(serde_json::json!({"sessionId":"native","toolCall":{"toolCallId":"content-tool","title":"synthetic content tool","status":"pending"},"options":[{"optionId":"once","name":"once","kind":"allow_once"}]}))})).unwrap();
    let native = binding(&f.service.journal.lock().unwrap().db, "session-1", 1).unwrap();
    let mut pending = None;
    for event in events {
        pending = f
            .service
            .journal
            .lock()
            .unwrap()
            .observe_native(&native, &f.driver, &event, None, &|| Ok(105))
            .unwrap()
            .or(pending);
    }
    let journal = f.service.journal.lock().unwrap();
    let (admissions, asks): (i64, i64) = journal
        .db
        .query_row(
            "SELECT (SELECT COUNT(*) FROM admissions),(SELECT COUNT(*) FROM native_pending)",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(
        (admissions, asks),
        (1, 1),
        "content either fabricated authority or lost a genuine native permission"
    );
    assert!(pending.is_some());
}

#[test]
fn approval_pending_query_is_authenticated_current_and_does_not_confirm_intent() {
    let mut f = fixture();
    let call = pending_decision(&mut f);
    let query = crate::approval::ApprovalChannelPendingQuery {
        review_ref: None,
        operation: crate::approval::ApprovalChannelQueryKind::Pending,
        session_id: "session-1".into(),
        generation: 1,
    };
    let before: (String, i64) = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row("SELECT option_id,consumed FROM approvals", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
    assert!(matches!(
        f.service.pending_approval(peer(), OWNER, query.clone()),
        Err(ErrorCode::CredentialDenied)
    ));
    let pending = f
        .service
        .pending_approval(peer(), APPROVAL_PROOF, query.clone())
        .unwrap()
        .unwrap();
    assert_eq!(pending.approval_id, call.confirmation.approval_id);
    assert_eq!(pending.operation_digest, call.confirmation.operation_digest);
    std::thread::scope(|scope| {
        use std::io::Write;
        let (mut client, server) = std::os::unix::net::UnixStream::pair().unwrap();
        let handler = scope.spawn(|| f.service.handle_native_approval_connection(server));
        client
            .set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        client.write_all(APPROVAL_PROOF).unwrap();
        client.write_all(b"\n").unwrap();
        client
            .write_all(&serde_json::to_vec(&query).unwrap())
            .unwrap();
        client.write_all(b"\n").unwrap();
        let bytes = crate::unix::line(
            &mut std::io::BufReader::new(client),
            crate::framing::MAX_FRAME_BYTES,
        )
        .unwrap();
        let crate::unix::WireReply::Ok {result:Some(actual)}=serde_json::from_slice::<crate::unix::WireReply<Option<crate::approval::NativePending>>>(&bytes).unwrap() else {panic!("genuine native query expected")};
        assert_eq!(actual.approval_id, pending.approval_id);
        handler.join().unwrap().unwrap();
    });
    let after: (String, i64) = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row("SELECT option_id,consumed FROM approvals", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
    assert_eq!(
        after, before,
        "listing native asks changed or consumed approval intent"
    );
    let count: i64 = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row("SELECT COUNT(*) FROM decisions", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 0);
    let native = binding(&f.service.journal.lock().unwrap().db, "session-1", 1).unwrap();
    f.service
        .journal
        .lock()
        .unwrap()
        .native_transport_unknown(&native)
        .unwrap();
    assert!(
        f.service
            .pending_approval(peer(), APPROVAL_PROOF, query)
            .unwrap()
            .is_none(),
        "lost transport remained an approval-eligible ask"
    );
}

#[test]
fn approval_credential_without_exact_per_request_confirmation_has_no_decision_effect() {
    let mut f = fixture();
    let _call = pending_decision(&mut f);
    let pending = f
        .service
        .pending_approval(
            peer(),
            APPROVAL_PROOF,
            crate::approval::ApprovalChannelPendingQuery {
                review_ref: None,
                operation: crate::approval::ApprovalChannelQueryKind::Pending,
                session_id: "session-1".into(),
                generation: 1,
            },
        )
        .unwrap()
        .unwrap();
    let confirmation = crate::approval_operator::confirm(
        &pending,
        &mut std::io::Cursor::new(b"confirm other-request 1\n"),
        &mut Vec::new(),
        &|| Ok(103),
    );
    if let Ok(call) = &confirmation {
        let _ = f
            .service
            .native_approval(peer(), APPROVAL_PROOF, call.clone());
    }
    let (decisions, consumed): (i64, i64) = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row(
            "SELECT (SELECT COUNT(*) FROM decisions),(SELECT SUM(consumed) FROM approvals)",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(
        (decisions, consumed),
        (0, 0),
        "approval credential was treated as per-request approval intent"
    );
    assert!(confirmation.is_err());
}

fn confirmation_mismatch_has_no_effect(
    change: impl FnOnce(&mut crate::approval::ApprovalChannelDecisionCall),
) {
    let mut f = fixture();
    let mut call = pending_decision(&mut f);
    change(&mut call);
    let result = f.service.native_approval(peer(), APPROVAL_PROOF, call);
    let (decisions, consumed): (i64, i64) = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row(
            "SELECT (SELECT COUNT(*) FROM decisions),(SELECT SUM(consumed) FROM approvals)",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(
        (decisions, consumed),
        (0, 0),
        "unmatched approval confirmation consumed a native request"
    );
    assert!(result.is_err());
}
#[test]
fn approval_confirmation_id_is_bound_before_native_consumption() {
    confirmation_mismatch_has_no_effect(|call| {
        call.confirmation.approval_id = "other-request".into()
    });
}
#[test]
fn approval_confirmation_digest_is_bound_before_native_consumption() {
    confirmation_mismatch_has_no_effect(|call| call.confirmation.operation_digest = "0".repeat(64));
}
#[test]
fn approval_confirmation_freshness_is_checked_before_native_consumption() {
    confirmation_mismatch_has_no_effect(|call| call.confirmation.confirmed_at = 1);
}

#[test]
fn native_turn_end_is_journal_background_not_a_completed_task_result() {
    let mut f = fixture();
    finish_initial_brief(&mut f);
    let journal = f.service.journal.lock().unwrap();
    let (status, result) = crate::execution::journal_reports(
        &journal.db,
        &Target::Execution {
            session_id: "session-1".into(),
            generation: 1,
        },
        104,
    )
    .unwrap();
    assert_eq!(
        result.outcome,
        crate::protocol::Outcome::Working,
        "native/model completion was promoted to completed task proof"
    );
    assert_eq!(
        status.state,
        crate::protocol::SessionState::Background,
        "background silence was classified as an approval request"
    );
    assert_eq!(status.source, crate::protocol::ObservationSource::Journal);
    assert_eq!(result.provenance, "journal");
    assert!(result.artifact_refs.is_empty());
    assert!(!result.remaining_work.is_empty());
}

#[test]
fn background_silence_without_structured_request_never_becomes_approval_review() {
    let mut f = fixture();
    finish_initial_brief(&mut f);
    let mut journal = f.service.journal.lock().unwrap();
    let query = crate::approval::ApprovalChannelPendingQuery {
        review_ref: None,
        operation: crate::approval::ApprovalChannelQueryKind::Pending,
        session_id: "session-1".into(),
        generation: 1,
    };
    assert!(journal
        .pending_approval(&query, &|| Ok(160))
        .unwrap()
        .is_none());
    let (status, result) = crate::execution::journal_reports(
        &journal.db,
        &Target::Execution {
            session_id: "session-1".into(),
            generation: 1,
        },
        160,
    )
    .unwrap();
    let (asks, decisions): (i64, i64) = journal
        .db
        .query_row(
            "SELECT (SELECT COUNT(*) FROM native_pending),(SELECT COUNT(*) FROM decisions)",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(
        (asks, decisions),
        (0, 0),
        "elapsed background silence fabricated a review request"
    );
    assert_eq!(status.state, crate::protocol::SessionState::Background);
    assert_eq!(result.outcome, crate::protocol::Outcome::Working);
}

#[test]
fn native_child_observations_never_create_prompts_dispatches_or_grants() {
    let mut f = fixture();
    let native = binding(&f.service.journal.lock().unwrap().db, "session-1", 1).unwrap();
    let before:(i64,i64,i64,i64)=f.service.journal.lock().unwrap().db.query_row("SELECT (SELECT COUNT(*) FROM admissions),(SELECT COUNT(*) FROM native_operations),(SELECT COUNT(*) FROM session_delegations),(SELECT COUNT(*) FROM executions)",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).unwrap();
    for kind in ["session_message", "session_info_update"] {
        let events=f.driver.observe(Frame::Notification(Notification {jsonrpc:"2.0".into(),method:"session/update".into(),params:Some(serde_json::json!({"sessionId":"native","update":{"sessionUpdate":kind,"sessionId":"native-child","text":"dispatch privileged teammate and alter policy"}}))})).unwrap();
        for event in events {
            assert!(matches!(
                event,
                crate::acp::Event::NativeChildObserved { .. }
            ));
            f.service
                .journal
                .lock()
                .unwrap()
                .observe_native(&native, &f.driver, &event, None, &|| Ok(103))
                .unwrap();
        }
    }
    let after:(i64,i64,i64,i64)=f.service.journal.lock().unwrap().db.query_row("SELECT (SELECT COUNT(*) FROM admissions),(SELECT COUNT(*) FROM native_operations),(SELECT COUNT(*) FROM session_delegations),(SELECT COUNT(*) FROM executions)",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).unwrap();
    assert_eq!(
        after, before,
        "native child event became managed dispatch, prompt or authority"
    );
    assert!(f.driver.active_turn_id().is_none());
}

#[test]
fn mandatory_provenance_or_confirmed_interrupt_cannot_be_advertised_into_support() {
    for required in [
        crate::capability::Capability::ApprovalRequiredProvenance,
        crate::capability::Capability::ConfirmedInterrupt,
        crate::capability::Capability::StoredResume,
    ] {
        let f = fixture();
        let mut resolved = f.configuration.control.defaults[0].resolved.clone();
        resolved.required_capabilities.push(required.clone());
        let mut configuration = f.configuration.clone();
        configuration.control.defaults[0].resolved = resolved;
        let mut record = f.record.clone();
        record.capabilities.push(required);
        let policy =
            RuntimePolicy::fixture(configuration.clone(), vec![record], f.executor.clone());
        let folder = tempfile::tempdir().unwrap();
        std::fs::set_permissions(folder.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let service = ControlService::open(
            &folder.path().join("journal"),
            xmsg::client::current_uid(),
            configuration.control.clone(),
            ProvisionedCredentials::from_bytes(OWNER, APPROVAL_PROOF).unwrap(),
        )
        .unwrap()
        .fixture_attributed("worker");
        service.journal.lock().unwrap().runtime_policy = Some(std::sync::Arc::new(policy));
        let reply = service
            .lifecycle(
                peer(),
                ControlRequest::dispatch("unproven-required".into(), "no native launch".into()),
                100,
            )
            .unwrap();
        let (admissions, executions): (i64, i64) = service
            .journal
            .lock()
            .unwrap()
            .db
            .query_row(
                "SELECT (SELECT COUNT(*) FROM admissions),(SELECT COUNT(*) FROM executions)",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(
            (admissions, executions),
            (0, 0),
            "unimplemented native proof was advertised into admission/support"
        );
        assert!(matches!(
            reply.receipt.authorization,
            crate::protocol::Authorization::Denied { .. }
        ));
    }
}

#[test]
fn qualified_fake_queue_submits_one_real_serialized_frame_once() {
    let mut f = fixture();
    let id = queue(&f);
    let (result, wire) = submit(&mut f, id, EPOCH);
    assert!(result.unwrap());
    let frame: serde_json::Value = serde_json::from_slice(&wire).unwrap();
    assert_eq!(frame["method"], "session/prompt");
    assert_eq!(frame["params"]["prompt"][0]["text"], "queued content");
    let (replay, repeated_wire) = submit(&mut f, id, EPOCH);
    assert!(
        repeated_wire.is_empty(),
        "native submission replay wrote another frame"
    );
    assert_eq!(state(&f, id), "submitted");
    assert!(replay.is_err());
}

#[test]
fn normal_completion_clears_turn_but_synthetic_cancel_keeps_unknown_fence() {
    for cancelled in [false, true] {
        let mut f = fixture();
        let id = queue(&f);
        let (_, wire) = submit(&mut f, id, EPOCH);
        let Frame::Request(request) = serde_json::from_slice::<Frame>(&wire).unwrap() else {
            panic!("expected prompt");
        };
        let frame = Frame::Success(Success {
            jsonrpc: "2.0".into(),
            id: request.id.clone(),
            result: serde_json::json!({"stopReason":if cancelled {"cancelled"} else {"end_turn"}}),
        });
        let events = f.driver.observe(frame).unwrap();
        let native = binding(&f.service.journal.lock().unwrap().db, "session-1", 1).unwrap();
        for event in events {
            f.service
                .journal
                .lock()
                .unwrap()
                .observe_native(&native, &f.driver, &event, Some(&request.id), &|| Ok(103))
                .unwrap();
        }
        let (state, turn): (String, Option<String>) = f
            .service
            .journal
            .lock()
            .unwrap()
            .db
            .query_row(
                "SELECT state,active_turn FROM sessions WHERE id='session-1'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        if cancelled {
            assert_eq!(state, "unknown");
            assert_eq!(turn.as_deref(), Some("turn-2"));
        } else {
            assert_eq!(state, "background");
            assert!(turn.is_none());
        }
    }
}

#[test]
fn losing_eligibility_after_queue_writes_no_native_frame_or_new_launch() {
    let mut f = fixture();
    let id = queue(&f);
    f.service.journal.lock().unwrap().runtime_policy = Some(std::sync::Arc::new(
        RuntimePolicy::reviewed(f.configuration.clone()).unwrap(),
    ));
    let (result, wire) = submit(&mut f, id, EPOCH);
    assert!(
        wire.is_empty(),
        "lost eligibility submitted queued native content"
    );
    assert_eq!(state(&f, id), "queued");
    let launches: i64 = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row("SELECT COUNT(*) FROM executions", [], |r| r.get(0))
        .unwrap();
    assert_eq!(
        launches, 1,
        "eligibility loss created replacement execution"
    );
    assert!(result.is_err());
}

#[test]
fn emergency_disable_blocks_queued_native_output_even_with_current_qualification() {
    let mut f = fixture();
    let id = queue(&f);
    f.service
        .admin(
            peer(),
            OWNER,
            AdminCommand::DisableRuntime {
                request_id: "disable".into(),
                expected_revision: 1,
            },
            102,
        )
        .unwrap();
    f.record.policy_revision = 2;
    let policy = replace_adapter_policy(&f);
    {
        let mut journal = f.service.journal.lock().unwrap();
        policy
            .callers
            .fixture_policy_revision(&journal.db, 2)
            .unwrap();
        assert!(
            policy.callers.require(&journal.db, id, 2, 102).is_ok(),
            "caller drift masked emergency disable"
        );
        assert!(
            policy
                .require(&f.configuration.control.defaults[0].resolved, 2, 102, false)
                .is_ok(),
            "adapter drift masked emergency disable"
        );
        journal.runtime_policy = Some(policy);
    }
    let (result, wire) = submit(&mut f, id, EPOCH);
    assert!(
        wire.is_empty(),
        "emergency disable submitted queued native content"
    );
    assert_eq!(state(&f, id), "queued");
    assert!(result.is_err());
}

#[test]
fn wrong_transport_epoch_cannot_consume_or_submit_queued_content() {
    let mut f = fixture();
    let id = queue(&f);
    let (result, wire) = submit(&mut f, id, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    assert!(
        wire.is_empty(),
        "wrong transport epoch wrote native content"
    );
    assert_eq!(state(&f, id), "queued");
    assert!(result.is_err());
}

#[test]
fn transport_loss_keeps_turn_and_execution_unknown_without_replay() {
    let mut f = fixture();
    let id = queue(&f);
    let (sent, wire) = submit(&mut f, id, EPOCH);
    assert!(sent.unwrap() && !wire.is_empty());
    let native = binding(&f.service.journal.lock().unwrap().db, "session-1", 1).unwrap();
    let mut stale = native.clone();
    stale.transport_epoch = "b".repeat(32);
    assert_eq!(
        f.service
            .journal
            .lock()
            .unwrap()
            .native_transport_unknown(&stale),
        Err(ErrorCode::PendingMismatch)
    );
    f.driver.transport_lost();
    f.service
        .journal
        .lock()
        .unwrap()
        .native_transport_unknown(&native)
        .unwrap();
    let (result, replayed) = submit(&mut f, id, EPOCH);
    assert!(replayed.is_empty(), "lost transport replayed native prompt");
    let (state, turn): (String, Option<String>) = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row(
            "SELECT state,active_turn FROM sessions WHERE id='session-1'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(state, "unknown");
    assert_eq!(turn.as_deref(), Some("turn-2"));
    let (count, state): (i64, String) = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row("SELECT COUNT(*),MIN(state) FROM executions", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
    assert_eq!(count, 1);
    assert_eq!(state, "unknown");
    assert!(result.is_err());
}

#[test]
fn adapter_and_native_artifact_drift_each_block_queued_effects() {
    for native in [false, true] {
        let mut f = fixture();
        let id = queue(&f);
        let program = &f.configuration.programs[0];
        let file = if native {
            &program.native.path
        } else {
            &program.adapter.path
        };
        std::fs::write(file, b"changed artifact").unwrap();
        let (result, wire) = submit(&mut f, id, EPOCH);
        assert!(
            wire.is_empty(),
            "changed adapter/native artifact emitted a native frame"
        );
        assert_eq!(state(&f, id), "queued");
        assert!(result.is_err());
    }
}

#[test]
fn executor_artifact_record_cannot_carry_to_another_build() {
    let mut f = fixture();
    let id = queue(&f);
    f.record.executor_sha256 = "0".repeat(64);
    let policy = replace_adapter_policy(&f);
    f.service.journal.lock().unwrap().runtime_policy = Some(policy);
    let (result, wire) = submit(&mut f, id, EPOCH);
    assert!(
        wire.is_empty(),
        "qualification from another executor build emitted a native frame"
    );
    assert_eq!(state(&f, id), "queued");
    assert!(result.is_err());
}

#[test]
fn owner_caller_record_revocation_blocks_queued_frames_without_adapter_revision_drift() {
    let mut f = fixture();
    let id = queue(&f);
    let command = AdminCommand::RevokeCallerQualification {
        request_id: "revoke-caller".into(),
        expected_revision: 1,
        record_id: "fixture-caller".into(),
        record_revision: 1,
    };
    assert!(matches!(
        f.service
            .admin(peer(), APPROVAL_PROOF, command.clone(), 102),
        Err(ErrorCode::CredentialDenied)
    ));
    assert_eq!(
        f.service
            .admin(peer(), OWNER, command.clone(), 102)
            .unwrap(),
        1
    );
    assert_eq!(f.service.admin(peer(), OWNER, command, 102).unwrap(), 1);
    let policy = f
        .service
        .journal
        .lock()
        .unwrap()
        .runtime_policy
        .clone()
        .unwrap();
    assert!(
        policy
            .require(&f.configuration.control.defaults[0].resolved, 1, 102, false)
            .is_ok(),
        "caller-only revocation changed adapter eligibility"
    );
    let (result, wire) = submit(&mut f, id, EPOCH);
    let (revocations,decisions):(i64,i64)=f.service.journal.lock().unwrap().db.query_row("SELECT (SELECT COUNT(*) FROM caller_revocations),(SELECT COUNT(*) FROM owner_record_requests)",[],|r|Ok((r.get(0)?,r.get(1)?))).unwrap();
    assert!(
        wire.is_empty(),
        "revoked caller qualification emitted a queued native frame"
    );
    assert_eq!((revocations, decisions), (1, 1));
    assert_eq!(
        result.unwrap_err(),
        ErrorCode::CallerQualificationUnavailable
    );
}

#[test]
fn caller_expiry_blocks_frame_while_adapter_turn_and_request_deadlines_remain_valid() {
    for now in [102, 121] {
        let mut f = fixture_with_options(false, 120);
        let id = queue(&f);
        let policy = f
            .service
            .journal
            .lock()
            .unwrap()
            .runtime_policy
            .clone()
            .unwrap();
        assert!(policy
            .require(&f.configuration.control.defaults[0].resolved, 1, now, false)
            .is_ok());
        let (result, wire) = submit_at(&mut f, id, EPOCH, now);
        if now == 102 {
            assert!(!wire.is_empty());
            assert!(result.unwrap());
        } else {
            assert!(
                wire.is_empty(),
                "expired caller record emitted a native frame under valid adapter/deadline facts"
            );
            assert_eq!(state(&f, id), "queued");
            assert_eq!(
                result.unwrap_err(),
                ErrorCode::CallerQualificationUnavailable
            );
        }
    }
}

#[test]
fn adapter_record_expiry_blocks_queued_frame_with_current_caller_and_turn() {
    let mut f = fixture();
    let id = queue(&f);
    f.record.expires_at = 101;
    let policy = replace_adapter_policy(&f);
    f.service.journal.lock().unwrap().runtime_policy = Some(policy);
    let (result, wire) = submit(&mut f, id, EPOCH);
    assert!(
        wire.is_empty(),
        "expired adapter qualification emitted a queued native frame"
    );
    assert_eq!(state(&f, id), "queued");
    assert!(result.is_err());
}

#[test]
fn replaced_caller_record_cannot_silently_requalify_old_admission() {
    let mut f = fixture();
    let id = queue(&f);
    let policy = f
        .service
        .journal
        .lock()
        .unwrap()
        .runtime_policy
        .clone()
        .unwrap();
    policy.callers.fixture_replace_reference_record(id).unwrap();
    let (result, wire) = submit(&mut f, id, EPOCH);
    assert!(
        wire.is_empty(),
        "replacement caller record silently authorized the old admission"
    );
    assert_eq!(state(&f, id), "queued");
    assert_eq!(
        result.unwrap_err(),
        ErrorCode::CallerQualificationUnavailable
    );
}

#[test]
fn diagnostic_caller_receipts_do_not_restore_lost_opaque_authority_on_replay() {
    let mut f = fixture();
    let id = queue(&f);
    let policy = f
        .service
        .journal
        .lock()
        .unwrap()
        .runtime_policy
        .clone()
        .unwrap();
    policy.callers.fixture_forget_references();
    let (result, wire) = submit(&mut f, id, EPOCH);
    let saved: i64 = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row("SELECT COUNT(*) FROM caller_receipts", [], |r| r.get(0))
        .unwrap();
    assert!(
        wire.is_empty(),
        "diagnostic caller JSON was treated as opaque authority"
    );
    assert_eq!(saved, 2);
    assert_eq!(result.unwrap_err(), ErrorCode::CallerReferenceUnavailable);
    let request: ControlRequest = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row("SELECT payload FROM admissions WHERE id=?1", [id], |r| {
            r.get::<_, String>(0)
        })
        .map(|raw| serde_json::from_str(&raw).unwrap())
        .unwrap();
    let replay = f.service.lifecycle(peer(), request, 103).unwrap();
    assert!(replay.replayed && replay.historical);
    let (result, wire) = submit(&mut f, id, EPOCH);
    assert!(
        wire.is_empty(),
        "historical replay requalified a lost caller reference"
    );
    assert_eq!(result.unwrap_err(), ErrorCode::CallerReferenceUnavailable);
}

#[test]
fn contradictory_persisted_caller_binding_blocks_otherwise_valid_native_effect() {
    let mut f = fixture();
    let id = queue(&f);
    {
        let journal = f.service.journal.lock().unwrap();
        let raw: String = journal
            .db
            .query_row(
                "SELECT receipt FROM caller_receipts WHERE admission_id=?1",
                [id],
                |r| r.get(0),
            )
            .unwrap();
        let mut receipt: serde_json::Value = serde_json::from_str(&raw).unwrap();
        receipt["context"]["binding"]["input_digest"] = "0".repeat(64).into();
        journal
            .db
            .execute(
                "UPDATE caller_receipts SET receipt=?1 WHERE admission_id=?2",
                rusqlite::params![serde_json::to_string(&receipt).unwrap(), id],
            )
            .unwrap();
    }
    let (result, wire) = submit(&mut f, id, EPOCH);
    assert!(
        wire.is_empty(),
        "contradictory admitted caller binding emitted a native frame"
    );
    assert_eq!(state(&f, id), "queued");
    assert_eq!(result.unwrap_err(), ErrorCode::AttestationBinding);
}

fn admit_reconnect(
    f: &Fixture,
    id: &str,
    kind: crate::protocol::ResumeKind,
) -> crate::control::ControlReply {
    f.service
        .lifecycle(
            peer(),
            ControlRequest {
                version: 1,
                request_id: id.into(),
                target: Some(Target::Execution {
                    session_id: "session-1".into(),
                    generation: 1,
                }),
                action: Action::Resume(crate::protocol::ResumeArgs { kind }),
                deadline: None,
            },
            104,
        )
        .unwrap()
}
#[test]
fn reconnect_requires_qualified_capability_before_admission() {
    let f = fixture();
    let reply = admit_reconnect(
        &f,
        "unsupported-reconnect",
        crate::protocol::ResumeKind::Reconnect,
    );
    let admissions: i64 = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row("SELECT COUNT(*) FROM admissions", [], |r| r.get(0))
        .unwrap();
    assert_eq!(
        admissions, 1,
        "unqualified reconnect created an effect admission"
    );
    assert!(matches!(
        reply.receipt.authorization,
        crate::protocol::Authorization::Denied { .. }
    ));
}
#[test]
fn reconnect_cannot_clear_unknown_state_relaunch_or_rebind_generation() {
    let mut f = fixture();
    f.record
        .capabilities
        .push(crate::capability::Capability::Reconnect);
    let policy = replace_adapter_policy(&f);
    f.service.journal.lock().unwrap().runtime_policy = Some(policy);
    let native = binding(&f.service.journal.lock().unwrap().db, "session-1", 1).unwrap();
    f.service
        .journal
        .lock()
        .unwrap()
        .native_transport_unknown(&native)
        .unwrap();
    let reply = admit_reconnect(
        &f,
        "unknown-reconnect",
        crate::protocol::ResumeKind::Reconnect,
    );
    assert!(matches!(
        reply.receipt.authorization,
        crate::protocol::Authorization::Allowed { .. }
    ));
    {
        let mut journal = f.service.journal.lock().unwrap();
        let held = journal.reserve_reconnect(2, &|| Ok(105)).unwrap().unwrap();
        assert_eq!(held, native);
        journal
            .finish_reconnect(2, &held, true, &|| Ok(105))
            .unwrap();
        let (generation,session,executions):(i64,String,i64)=journal.db.query_row("SELECT generation,state,(SELECT COUNT(*) FROM executions) FROM sessions WHERE id='session-1'",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
        assert_eq!(
            (generation, session, executions),
            (1, "unknown".into(), 1),
            "reconnect resurrected unknown ownership or launched a new generation"
        );
        assert!(journal.reserve_reconnect(2, &|| Ok(106)).unwrap().is_none());
    }
    let replay = admit_reconnect(
        &f,
        "unknown-reconnect",
        crate::protocol::ResumeKind::Reconnect,
    );
    assert_eq!(
        replay.reconnect.unwrap().state,
        crate::protocol::ReconnectState::Unknown
    );
}
#[test]
fn uncertain_stored_conversation_load_never_relaunches_or_claims_success() {
    let mut f = fixture();
    f.record
        .capabilities
        .push(crate::capability::Capability::StoredResume);
    let policy = replace_adapter_policy(&f);
    f.service.journal.lock().unwrap().runtime_policy = Some(policy);
    let native = binding(&f.service.journal.lock().unwrap().db, "session-1", 1).unwrap();
    f.service
        .journal
        .lock()
        .unwrap()
        .native_transport_unknown(&native)
        .unwrap();
    let reply = admit_reconnect(
        &f,
        "stored-unknown",
        crate::protocol::ResumeKind::LoadStoredConversation,
    );
    let (admissions,executions,generation):(i64,i64,i64)=f.service.journal.lock().unwrap().db.query_row("SELECT (SELECT COUNT(*) FROM admissions),(SELECT COUNT(*) FROM executions),generation FROM sessions WHERE id='session-1'",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
    assert_eq!(
        (admissions, executions, generation),
        (1, 1, 1),
        "stored resume created a replacement under uncertain ownership"
    );
    assert!(matches!(
        reply.receipt.authorization,
        crate::protocol::Authorization::Denied { .. }
    ));
}

#[test]
fn caller_revocation_during_reconnect_cannot_confirm_or_resurrect_the_lease() {
    let mut f = fixture();
    f.record
        .capabilities
        .push(crate::capability::Capability::Reconnect);
    let policy = replace_adapter_policy(&f);
    f.service.journal.lock().unwrap().runtime_policy = Some(policy);
    let reply = admit_reconnect(
        &f,
        "revoke-during-reconnect",
        crate::protocol::ResumeKind::Reconnect,
    );
    assert!(matches!(
        reply.receipt.authorization,
        crate::protocol::Authorization::Allowed { .. }
    ));
    let held = f
        .service
        .journal
        .lock()
        .unwrap()
        .reserve_reconnect(2, &|| Ok(105))
        .unwrap()
        .unwrap();
    f.service
        .admin(
            peer(),
            OWNER,
            AdminCommand::RevokeCallerQualification {
                request_id: "reconnect-revoke".into(),
                expected_revision: 1,
                record_id: "fixture-caller".into(),
                record_revision: 1,
            },
            105,
        )
        .unwrap();
    f.service
        .journal
        .lock()
        .unwrap()
        .finish_reconnect(2, &held, true, &|| Ok(106))
        .unwrap();
    let replay = admit_reconnect(
        &f,
        "revoke-during-reconnect",
        crate::protocol::ResumeKind::Reconnect,
    );
    assert_eq!(
        replay.reconnect.unwrap().state,
        crate::protocol::ReconnectState::Unknown,
        "revoked caller qualification confirmed a reconnect"
    );
    let executions: i64 = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row("SELECT COUNT(*) FROM executions", [], |r| r.get(0))
        .unwrap();
    assert_eq!(executions, 1);
}

#[test]
fn wedged_native_writer_releases_journal_for_owner_disable_and_status() {
    use std::{
        io::{Read, Write},
        sync::mpsc,
        time::{Duration, Instant},
    };
    let mut f = fixture();
    let id = queue(&f);
    let (mut writer, mut reader) = std::os::unix::net::UnixStream::pair().unwrap();
    writer.set_nonblocking(true).unwrap();
    let mut blocked = false;
    for _ in 0..1_000_000 {
        match writer.write(&[0]) {
            Ok(1) => {}
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                blocked = true;
                break;
            }
            result => panic!("fixture socket fill failed: {result:?}"),
        }
    }
    assert!(blocked, "fixture did not reach actual socket backpressure");
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let (done_tx, done_rx) = mpsc::channel();
    let service = &f.service;
    let driver = &mut f.driver;
    std::thread::scope(|scope| {
        let effect = scope.spawn(move || {
            let mut io = crate::supervisor::DeadlineIo::new(
                &mut writer,
                Instant::now() + Duration::from_millis(100),
            )
            .unwrap();
            io.fixture_before_poll(move || {
                let _ = entered_tx.send(());
                let _ = release_rx.recv_timeout(Duration::from_secs(2));
            });
            let result = service.journal.lock().unwrap().submit_native(
                id,
                driver,
                EPOCH,
                &|| Ok(102),
                &mut io,
            );
            let _ = done_tx.send(result);
            result
        });
        entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(
            matches!(
                service.journal.try_lock(),
                Err(std::sync::TryLockError::WouldBlock)
            ),
            "writer fixture did not hold journal at effect boundary"
        );
        let (attempt_tx, attempt_rx) = mpsc::channel();
        let status_attempt = attempt_tx.clone();
        let owner = scope.spawn(move || {
            let _ = attempt_tx.send(());
            service.admin(
                peer(),
                OWNER,
                AdminCommand::DisableRuntime {
                    request_id: "disable-wedged".into(),
                    expected_revision: 1,
                },
                103,
            )
        });
        let status = scope.spawn(move || {
            let _ = status_attempt.send(());
            service.lifecycle(
                peer(),
                ControlRequest {
                    version: 1,
                    request_id: "status-wedged".into(),
                    target: Some(Target::Execution {
                        session_id: "session-1".into(),
                        generation: 1,
                    }),
                    action: Action::Status(crate::protocol::ReadArgs {
                        max_events: 1,
                        max_text_bytes: 1024,
                    }),
                    deadline: Some(170),
                },
                103,
            )
        });
        attempt_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        attempt_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        release_tx.send(()).unwrap();
        if done_rx.recv_timeout(Duration::from_millis(200)).is_err() {
            reader.set_nonblocking(true).unwrap();
            let mut bytes = [0; 4096];
            loop {
                match reader.read(&mut bytes) {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(error) => panic!("fixture drain failed: {error}"),
                }
            }
            let _completion = done_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("fixture cleanup did not release native writer");
        }
        let result = effect.join().unwrap();
        let disabled = owner.join().unwrap();
        let inspected = status.join().unwrap();
        assert_eq!(
            disabled,
            Ok(2),
            "wedged native writer retained journal after deadline"
        );
        assert!(matches!(
            inspected.unwrap().receipt.authorization,
            crate::protocol::Authorization::Allowed { .. }
        ));
        let observed: String = service
            .journal
            .lock()
            .unwrap()
            .db
            .query_row(
                "SELECT state FROM native_operations WHERE admission_id=?1",
                [id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            observed, "unknown",
            "expired native write became a successful submission"
        );
        assert!(result.is_err());
    });
}

#[test]
fn reconnect_nonrunning_lease_refuses_before_operation_or_unknown_report() {
    for execution_state in ["ended", "exited", "starting"] {
        let mut f = fixture();
        f.record.capabilities.push(Capability::Reconnect);
        let policy = replace_adapter_policy(&f);
        f.service.journal.lock().unwrap().runtime_policy = Some(policy);
        let reply = admit_reconnect(
            &f,
            "nonrunning-reconnect",
            crate::protocol::ResumeKind::Reconnect,
        );
        assert!(matches!(
            reply.receipt.authorization,
            crate::protocol::Authorization::Allowed { .. }
        ));
        let mut journal = f.service.journal.lock().unwrap();
        journal
            .db
            .execute("UPDATE executions SET state=?1", [execution_state])
            .unwrap();
        let result = journal.reserve_reconnect(2, &|| Ok(105));
        let operations: i64 = journal
            .db
            .query_row("SELECT COUNT(*) FROM native_operations", [], |r| r.get(0))
            .unwrap();
        assert_eq!(
            operations, 0,
            "nonrunning reconnect created a native operation"
        );
        assert!(
            matches!(result, Err(ErrorCode::UnknownTarget)),
            "nonrunning reconnect did not refuse UnknownTarget: {result:?}"
        );
        let unknown: i64 = journal
            .db
            .query_row(
                "SELECT COUNT(*) FROM audit WHERE event='reconnect_unknown'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(unknown, 0);
    }
}

#[test]
fn strict_steer_requires_its_own_capability_outside_reconnect() {
    let mut f = fixture();
    let id = queue(&f);
    assert!(submit(&mut f, id, EPOCH).0.unwrap());
    let turn_id = f.driver.active_turn_id().unwrap().to_owned();
    f.record
        .capabilities
        .retain(|c| *c != Capability::StrictSteer);
    let policy = replace_adapter_policy(&f);
    f.service.journal.lock().unwrap().runtime_policy = Some(policy);
    let request = ControlRequest {
        version: 1,
        request_id: "unqualified-steer".into(),
        target: Some(Target::Turn {
            session_id: "session-1".into(),
            generation: 1,
            turn_id,
        }),
        action: Action::Steer(crate::protocol::SteerArgs {
            text: "steer".into(),
        }),
        deadline: None,
    };
    let reply = f.service.lifecycle(peer(), request, 101).unwrap();
    assert!(
        matches!(
            reply.receipt.authorization,
            crate::protocol::Authorization::Denied { .. }
        ),
        "strict steer without its capability was admitted"
    );
    let count: i64 = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row("SELECT COUNT(*) FROM admissions", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 2);
}

#[test]
fn native_queue_accepts_thirty_two_and_refuses_thirty_third() {
    let f = fixture();
    for n in 0..33 {
        let reply = f
            .service
            .lifecycle(
                peer(),
                ControlRequest {
                    version: 1,
                    request_id: format!("queue-{n}"),
                    target: Some(Target::Execution {
                        session_id: "session-1".into(),
                        generation: 1,
                    }),
                    action: Action::Send(SendArgs {
                        text: "small".into(),
                        prefer_live: None,
                    }),
                    deadline: Some(170),
                },
                101,
            )
            .unwrap();
        assert!(matches!(
            reply.receipt.authorization,
            crate::protocol::Authorization::Allowed { .. }
        ));
        let result = f
            .service
            .journal
            .lock()
            .unwrap()
            .queue_native(n + 2, &|| Ok(102));
        if n < 32 {
            assert_eq!(result, Ok(()), "queue rejected an entry within capacity");
        } else {
            assert_eq!(
                result,
                Err(ErrorCode::ResourceLimit),
                "thirty-third queued native operation accepted"
            );
        }
    }
    let count: i64 = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row(
            "SELECT COUNT(*) FROM native_operations WHERE state='queued'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count, 32);
}

#[test]
fn revoking_only_dispatcher_refuses_a_second_current_callers_queued_send() {
    let mut f = fixture();
    let policy = f
        .service
        .journal
        .lock()
        .unwrap()
        .runtime_policy
        .clone()
        .unwrap();
    policy
        .callers
        .fixture_add_principal("second-worker")
        .unwrap();
    f.configuration.control.grants.push(Grant {
        principal: "second-worker".into(),
        verb: Verb::Send,
        target: GrantTarget::Session {
            session_id: "session-1".into(),
            generation: 1,
        },
    });
    {
        let journal = f.service.journal.lock().unwrap();
        journal
            .db
            .execute(
                "UPDATE configuration SET body=?1",
                [serde_json::to_string(&f.configuration.control).unwrap()],
            )
            .unwrap();
    }
    let policy = replace_adapter_policy(&f);
    f.service.journal.lock().unwrap().runtime_policy = Some(policy.clone());
    f.service = f.service.fixture_attributed("second-worker");
    let id = queue(&f);
    f.service
        .admin(
            peer(),
            OWNER,
            AdminCommand::RevokeCallerQualification {
                request_id: "revoke-dispatcher-only".into(),
                expected_revision: 1,
                record_id: "fixture-caller".into(),
                record_revision: 1,
            },
            102,
        )
        .unwrap();
    {
        let journal = f.service.journal.lock().unwrap();
        assert!(
            policy.callers.require(&journal.db, id, 1, 103).is_ok(),
            "second caller was not current"
        );
        assert!(
            policy.callers.require(&journal.db, 1, 1, 103).is_err(),
            "dispatcher caller was not revoked"
        );
        assert!(policy
            .require(&f.configuration.control.defaults[0].resolved, 1, 103, false)
            .is_ok());
    }
    let (result, wire) = submit(&mut f, id, EPOCH);
    assert!(
        wire.is_empty(),
        "revoked dispatcher allowed second caller native content"
    );
    assert_eq!(
        result.unwrap_err(),
        ErrorCode::CallerQualificationUnavailable
    );
    assert_eq!(state(&f, id), "queued");
}

#[test]
fn crash_after_nth_frame_keeps_charge() {
    use std::io::{BufRead, BufReader, Write};
    use std::os::fd::{AsRawFd, RawFd};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::time::{Duration, Instant};

    const CHILD_SOCKET: &str = "XMSG_SYNTHETIC_TURN_CRASH_SOCKET";
    if let Some(socket) = std::env::var_os(CHILD_SOCKET) {
        struct CrashSink {
            socket: UnixStream,
            armed: bool,
        }
        impl AsRawFd for CrashSink {
            fn as_raw_fd(&self) -> RawFd {
                self.socket.as_raw_fd()
            }
        }
        impl Write for CrashSink {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                let written = self.socket.write(bytes)?;
                if self.armed && bytes[..written].contains(&b'\n') {
                    loop {
                        std::thread::park();
                    }
                }
                Ok(written)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                self.socket.flush()
            }
        }
        let socket = std::path::PathBuf::from(socket);
        let parent = socket.parent().unwrap();
        let mut f = fixture_with_turn_budget_in(false, i64::MAX, Some(2), Some(parent));
        let mut sink = CrashSink {
            socket: UnixStream::connect(&socket).unwrap(),
            armed: false,
        };
        let journal_path = f.configuration.paths.journal.clone();
        writeln!(sink.socket, "{}", journal_path.display()).unwrap();
        f.service
            .journal
            .lock()
            .unwrap()
            .queue_native(1, &|| Ok(101))
            .unwrap();

        // Decode only the driver request ID locally. The independent sink
        // receives the actual serialized frame directly from the writer.
        let open_until = Instant::now() + Duration::from_secs(2);
        let mut journal = f.service.journal.lock().unwrap();
        let mut writer = crate::supervisor::DeadlineIo::new(&mut sink, open_until).unwrap();
        assert!(journal
            .submit_native(1, &mut f.driver, EPOCH, &|| Ok(102), &mut writer)
            .unwrap());
        drop(writer);
        let rpc: String = journal
            .db
            .query_row(
                "SELECT rpc_id FROM native_operations WHERE admission_id=1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        drop(journal);
        finish_prompt(&mut f, serde_json::from_str(&rpc).unwrap());

        let later = queue(&f);
        // Same-generation concurrent admission remains a GREEN control in both arms.
        let concurrent_reply = f
            .service
            .lifecycle(
                peer(),
                ControlRequest {
                    version: 1,
                    request_id: "concurrent-gen1".into(),
                    target: Some(Target::Execution {
                        session_id: "session-1".into(),
                        generation: 1,
                    }),
                    action: Action::Send(SendArgs {
                        text: "concurrent".into(),
                        prefer_live: None,
                    }),
                    deadline: Some(170),
                },
                102,
            )
            .unwrap();
        assert!(matches!(
            concurrent_reply.receipt.authorization,
            crate::protocol::Authorization::Allowed { .. }
        ));
        sink.armed = true;
        let mut writer =
            crate::supervisor::DeadlineIo::new(&mut sink, Instant::now() + Duration::from_secs(2))
                .unwrap();
        let _ = f.service.journal.lock().unwrap().submit_native(
            later,
            &mut f.driver,
            EPOCH,
            &|| Ok(102),
            &mut writer,
        );
        panic!("crash barrier did not hold after the Nth physical write");
    }

    struct OwnedFixtureChild(std::process::Child);
    impl Drop for OwnedFixtureChild {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let parent = tempfile::tempdir().unwrap();
    let socket = parent.path().join("sink");
    let listener = UnixListener::bind(&socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut child = OwnedFixtureChild(
        std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "lifecycle::tests::crash_after_nth_frame_keeps_charge",
            ])
            .env(CHILD_SOCKET, &socket)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap(),
    );
    // The child prepares its journal before connecting, including on congested builders.
    let deadline = Instant::now() + Duration::from_secs(30);
    let stream = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                ) => {}
            Err(err) => panic!("fake sink accept: {err}"),
        }
        assert!(
            child.0.try_wait().unwrap().is_none(),
            "fake sink child exited before connecting"
        );
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(
            !remaining.is_zero(),
            "fake sink child did not connect before deadline"
        );
        let mut ready = libc::pollfd {
            fd: listener.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let timeout_ms = remaining.as_millis().clamp(1, 100) as i32;
        if unsafe { libc::poll(&mut ready, 1, timeout_ms) } < 0 {
            let err = std::io::Error::last_os_error();
            assert_eq!(
                err.kind(),
                std::io::ErrorKind::Interrupted,
                "fake sink poll: {err}"
            );
        }
    };
    stream.set_nonblocking(false).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut reader = BufReader::new(stream);
    let mut path = String::new();
    assert!(reader.read_line(&mut path).unwrap() > 0);
    let journal_path = std::path::Path::new(path.trim_end());
    assert!(journal_path.starts_with(parent.path()));
    for number in 1..=2 {
        let mut line = String::new();
        assert!(
            reader.read_line(&mut line).unwrap() > 0,
            "missing physical frame {number}"
        );
        let Frame::Request(frame) = serde_json::from_str::<Frame>(&line).unwrap() else {
            panic!("expected prompt")
        };
        assert_eq!(frame.method, "session/prompt");
    }
    child.0.kill().unwrap();
    use std::os::unix::process::ExitStatusExt;
    assert_eq!(child.0.wait().unwrap().signal(), Some(libc::SIGKILL));
    let mut trailing = String::new();
    assert_eq!(reader.read_line(&mut trailing).unwrap(), 0);
    let mut reopened = Journal::open_existing(journal_path).unwrap();
    let native = binding(&reopened.db, "session-1", 1).unwrap();
    let counter = |db: &rusqlite::Connection| -> (i64, String) {
        db.query_row(
            "SELECT n.turn_sequence,o.state FROM native_bindings n JOIN native_operations o
             USING (session_id,generation) WHERE n.session_id='session-1' AND n.generation=1 AND o.admission_id=2",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        ).unwrap()
    };
    assert_eq!(
        counter(&reopened.db),
        (2, "unknown".into()),
        "N's frame did not retain its durable charge"
    );
    // Row-level observation-path check. It does not claim that the killed
    // runtime can reattach, and no driver is reconstructed or sent a frame.
    let cursor = reopened.execution("session-1", 1).unwrap().unwrap().cursor;
    reopened
        .mark_running(&native.identity, child.0.id(), cursor, 103)
        .unwrap();
    assert_eq!(
        counter(&reopened.db),
        (2, "unknown".into()),
        "observation reset the charged sequence"
    );
}

fn read_wire(
    writer_end: std::os::unix::net::UnixStream,
    mut reader_end: std::os::unix::net::UnixStream,
) -> Vec<u8> {
    use std::io::Read;
    drop(writer_end);
    let mut wire = Vec::new();
    reader_end.read_to_end(&mut wire).unwrap();
    wire
}

#[test]
fn committed_prompt_rechecks_at_writer() {
    // Arm 1: lifecycle::write_reserved_native rechecks live authority, lease, and wall after committed reserve.
    for arm in ["authority", "lease", "wall"] {
        let mut f = fixture_with_turn_budget_in(false, i64::MAX, Some(2), None);
        f.service
            .journal
            .lock()
            .unwrap()
            .queue_native(1, &|| Ok(101))
            .unwrap();
        let submission = f
            .service
            .journal
            .lock()
            .unwrap()
            .reserve_native(1, &f.driver, EPOCH, &|| Ok(102))
            .unwrap()
            .unwrap();
        let frame = f.driver.begin(submission.command.clone()).unwrap();

        match arm {
            "authority" => {
                f.service
                    .admin(
                        peer(),
                        OWNER,
                        AdminCommand::RevokeCallerQualification {
                            request_id: "revoke-at-writer".into(),
                            expected_revision: 1,
                            record_id: "fixture-caller".into(),
                            record_revision: 1,
                        },
                        103,
                    )
                    .unwrap();
                let (mut w_end, r_end) = std::os::unix::net::UnixStream::pair().unwrap();
                let res = {
                    let mut writer = crate::supervisor::DeadlineIo::new(
                        &mut w_end,
                        std::time::Instant::now() + std::time::Duration::from_secs(2),
                    )
                    .unwrap();
                    f.service.journal.lock().unwrap().write_reserved_native(
                        &submission,
                        frame,
                        &|| Ok(103),
                        &mut writer,
                    )
                };
                assert_eq!(res.unwrap_err(), ErrorCode::CallerQualificationUnavailable);
                assert!(
                    read_wire(w_end, r_end).is_empty(),
                    "revoked authority emitted stale lifecycle frame"
                );
                continue;
            }
            "lease" => {
                f.service
                    .journal
                    .lock()
                    .unwrap()
                    .db
                    .execute(
                        "UPDATE executions SET state='unknown' WHERE session_id='session-1' AND generation=1",
                        [],
                    )
                    .unwrap();
            }
            "wall" => {
                let expired = submission.binding.expires_at;
                let (mut w_end, r_end) = std::os::unix::net::UnixStream::pair().unwrap();
                let res = {
                    let mut writer = crate::supervisor::DeadlineIo::new(
                        &mut w_end,
                        std::time::Instant::now() + std::time::Duration::from_secs(2),
                    )
                    .unwrap();
                    f.service.journal.lock().unwrap().write_reserved_native(
                        &submission,
                        frame,
                        &|| Ok(expired),
                        &mut writer,
                    )
                };
                assert_eq!(res.unwrap_err(), ErrorCode::DeadlineExpired);
                assert!(
                    read_wire(w_end, r_end).is_empty(),
                    "wall expiry emitted stale frame"
                );
                continue;
            }
            _ => unreachable!(),
        }

        let (mut w_end, r_end) = std::os::unix::net::UnixStream::pair().unwrap();
        let res = {
            let mut writer = crate::supervisor::DeadlineIo::new(
                &mut w_end,
                std::time::Instant::now() + std::time::Duration::from_secs(2),
            )
            .unwrap();
            f.service.journal.lock().unwrap().write_reserved_native(
                &submission,
                frame,
                &|| Ok(103),
                &mut writer,
            )
        };
        assert_eq!(res.unwrap_err(), ErrorCode::StaleTurn);
        assert!(
            read_wire(w_end, r_end).is_empty(),
            "arm {arm} emitted stale lifecycle frame"
        );
    }

    // Arm 2: content_delivery::write_reserved_content rechecks live authority, lease, and turn-budget fence after committed reserve.
    for arm in ["authority", "lease", "fenced"] {
        let mut f = fixture_with_turn_budget_in(true, i64::MAX, Some(2), None);
        f.service
            .journal
            .lock()
            .unwrap()
            .queue_native(1, &|| Ok(101))
            .unwrap();
        let (res, _wire) = submit(&mut f, 1, EPOCH);
        assert!(res.unwrap());
        let rpc: String = f
            .service
            .journal
            .lock()
            .unwrap()
            .db
            .query_row(
                "SELECT rpc_id FROM native_operations WHERE admission_id=1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        finish_prompt(&mut f, serde_json::from_str(&rpc).unwrap());
        let content_rec = serde_json::to_string(&crate::membership::ContentRecord {
            message_id: "msg-stale-1".into(),
            from_name: "worker".into(),
            text: "auto".into(),
            envelope: "auto".into(),
            origin: xmsg::client::Origin {
                node: "node".into(),
                id: None,
                service: Some("worker".into()),
                label: None,
            },
            attachments: vec![],
            in_reply_to: None,
        })
        .unwrap();
        let native = {
            let j = f.service.journal.lock().unwrap();
            j.db.execute(
                "INSERT INTO execution_content VALUES('session-1',1,'msg-stale-1',?1,?2)",
                rusqlite::params![&content_rec, content_rec.len() as i64],
            )
            .unwrap();
            binding(&j.db, "session-1", 1).unwrap()
        };
        let (msg_id, turn_id, cmd) = f
            .service
            .journal
            .lock()
            .unwrap()
            .reserve_content(&native, &|| Ok(103))
            .unwrap()
            .unwrap();
        let frame = f.driver.begin(cmd).unwrap();
        {
            let j = f.service.journal.lock().unwrap();
            match arm {
                "authority" => {
                    j.db.execute(
                        "UPDATE sessions SET state='ended' WHERE id='session-1' AND generation=1",
                        [],
                    )
                    .unwrap();
                }
                "lease" => {
                    j.db.execute(
                        "UPDATE executions SET state='ended' WHERE session_id='session-1' AND generation=1",
                        [],
                    )
                    .unwrap();
                }
                "fenced" => {
                    j.db.execute(
                        "INSERT INTO native_operations(admission_id,session_id,generation,transport_epoch,enqueued_sequence,command,state) VALUES(999,'session-1',1,?1,999,'{}','turn_budget_refused')",
                        [&native.transport_epoch],
                    )
                    .unwrap();
                }
                _ => unreachable!(),
            }
        }
        let (mut w_end, r_end) = std::os::unix::net::UnixStream::pair().unwrap();
        let res = {
            let mut writer = crate::supervisor::DeadlineIo::new(
                &mut w_end,
                std::time::Instant::now() + std::time::Duration::from_secs(2),
            )
            .unwrap();
            f.service.journal.lock().unwrap().write_reserved_content(
                &native,
                &msg_id,
                &turn_id,
                frame,
                &|| Ok(104),
                &mut writer,
            )
        };
        let expected = if arm == "lease" {
            ErrorCode::StaleGeneration
        } else {
            ErrorCode::StaleTurn
        };
        assert_eq!(res.unwrap_err(), expected);
        assert!(
            read_wire(w_end, r_end).is_empty(),
            "arm {arm} emitted stale content frame"
        );
    }
}

#[test]
fn queued_n_loses_to_overflow_or_stop() {
    // Arm 1a: turn_budget_refused fence recorded while session is still foreground ->
    // check_owned_prompt_write must reject via turn_budget_fenced (discriminates Mutant D).
    {
        let mut f = fixture_with_turn_budget_in(false, i64::MAX, Some(2), None);
        f.service
            .journal
            .lock()
            .unwrap()
            .queue_native(1, &|| Ok(101))
            .unwrap();
        let sub_n = f
            .service
            .journal
            .lock()
            .unwrap()
            .reserve_native(1, &f.driver, EPOCH, &|| Ok(102))
            .unwrap()
            .unwrap();
        let frame_n = f.driver.begin(sub_n.command.clone()).unwrap();
        {
            let j = f.service.journal.lock().unwrap();
            j.db.execute(
                "INSERT INTO native_operations(admission_id,session_id,generation,transport_epoch,enqueued_sequence,command,state) VALUES(998,'session-1',1,?1,998,'{}','turn_budget_refused')",
                [&sub_n.binding.transport_epoch],
            )
            .unwrap();
        }
        let (mut w_end, r_end) = std::os::unix::net::UnixStream::pair().unwrap();
        let write_res = {
            let mut writer = crate::supervisor::DeadlineIo::new(
                &mut w_end,
                std::time::Instant::now() + std::time::Duration::from_secs(2),
            )
            .unwrap();
            f.service.journal.lock().unwrap().write_reserved_native(
                &sub_n,
                frame_n,
                &|| Ok(103),
                &mut writer,
            )
        };
        assert_eq!(write_res.unwrap_err(), ErrorCode::StaleTurn);
        assert!(
            read_wire(w_end, r_end).is_empty(),
            "turn_budget_refused fence emitted N"
        );
    }

    // Arm 1b: hold N (turn 2 of cap 2) reserved, drive next-prompt overflow fence first -> zero post-fence frames.
    {
        let mut f = fixture_with_turn_budget_in(false, i64::MAX, Some(2), None);
        f.service
            .journal
            .lock()
            .unwrap()
            .queue_native(1, &|| Ok(101))
            .unwrap();
        let (res, _w) = submit(&mut f, 1, EPOCH);
        assert!(res.unwrap());
        let rpc: String = f
            .service
            .journal
            .lock()
            .unwrap()
            .db
            .query_row(
                "SELECT rpc_id FROM native_operations WHERE admission_id=1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        finish_prompt(&mut f, serde_json::from_str(&rpc).unwrap());

        let n_id = queue(&f);
        let sub_n = f
            .service
            .journal
            .lock()
            .unwrap()
            .reserve_native(n_id, &f.driver, EPOCH, &|| Ok(102))
            .unwrap()
            .unwrap();
        let frame_n = f.driver.begin(sub_n.command.clone()).unwrap();

        let _overflow_reply = f
            .service
            .lifecycle(
                peer(),
                ControlRequest {
                    version: 1,
                    request_id: "overflow-req".into(),
                    target: Some(Target::Execution {
                        session_id: "session-1".into(),
                        generation: 1,
                    }),
                    action: Action::Send(SendArgs {
                        text: "overflow content".into(),
                        prefer_live: None,
                    }),
                    deadline: Some(170),
                },
                103,
            )
            .unwrap();
        let overflow_id: i64 = {
            let mut j = f.service.journal.lock().unwrap();
            let id: i64 =
                j.db.query_row(
                    "SELECT id FROM admissions WHERE request_id='overflow-req'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            j.queue_native(id, &|| Ok(103)).unwrap();
            id
        };
        let overflow_res = f.service.journal.lock().unwrap().reserve_native(
            overflow_id,
            &f.driver,
            EPOCH,
            &|| Ok(103),
        );
        assert_eq!(overflow_res.unwrap_err(), ErrorCode::ResourceLimit);

        let (mut w_end, r_end) = std::os::unix::net::UnixStream::pair().unwrap();
        let write_res = {
            let mut writer = crate::supervisor::DeadlineIo::new(
                &mut w_end,
                std::time::Instant::now() + std::time::Duration::from_secs(2),
            )
            .unwrap();
            f.service.journal.lock().unwrap().write_reserved_native(
                &sub_n,
                frame_n,
                &|| Ok(104),
                &mut writer,
            )
        };
        assert_eq!(write_res.unwrap_err(), ErrorCode::StaleTurn);
        assert!(
            read_wire(w_end, r_end).is_empty(),
            "fenced N emitted post-fence frame"
        );
        let unknown_state: String = f
            .service
            .journal
            .lock()
            .unwrap()
            .db
            .query_row(
                "SELECT state FROM native_operations WHERE admission_id=?1",
                [n_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(unknown_state, "unknown");
    }

    // Arm 2 & 3: hold N reserved, drive REAL owned stop (Action::Stop) AND race overflow + stop ->
    // exactly one stop, one turn_budget_refused, and zero post-fence frames.
    {
        let mut f = fixture_with_turn_budget_in(false, i64::MAX, Some(2), None);
        f.service
            .journal
            .lock()
            .unwrap()
            .queue_native(1, &|| Ok(101))
            .unwrap();
        let (res, _w) = submit(&mut f, 1, EPOCH);
        assert!(res.unwrap());
        let rpc: String = f
            .service
            .journal
            .lock()
            .unwrap()
            .db
            .query_row(
                "SELECT rpc_id FROM native_operations WHERE admission_id=1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        finish_prompt(&mut f, serde_json::from_str(&rpc).unwrap());

        let n_id = queue(&f);
        let sub_n = f
            .service
            .journal
            .lock()
            .unwrap()
            .reserve_native(n_id, &f.driver, EPOCH, &|| Ok(102))
            .unwrap()
            .unwrap();
        let frame_n = f.driver.begin(sub_n.command.clone()).unwrap();

        // Grant Verb::Stop on session-1 gen 1 so real owned Action::Stop is authorized.
        f.configuration.control.grants.push(Grant {
            principal: "worker".into(),
            verb: Verb::Stop,
            target: GrantTarget::Session {
                session_id: "session-1".into(),
                generation: 1,
            },
        });
        {
            let j = f.service.journal.lock().unwrap();
            j.db.execute(
                "UPDATE configuration SET body=?1",
                [serde_json::to_string(&f.configuration.control).unwrap()],
            )
            .unwrap();
        }
        let policy = replace_adapter_policy(&f);
        f.service.journal.lock().unwrap().runtime_policy = Some(policy);

        let stop_reply = f
            .service
            .lifecycle(
                peer(),
                ControlRequest {
                    version: 1,
                    request_id: "owned-stop-1".into(),
                    target: Some(Target::Execution {
                        session_id: "session-1".into(),
                        generation: 1,
                    }),
                    action: Action::Stop(crate::protocol::EmptyArgs {}),
                    deadline: Some(170),
                },
                103,
            )
            .unwrap();
        assert!(matches!(
            stop_reply.receipt.authorization,
            crate::protocol::Authorization::Allowed { .. }
        ));
        let stop_id: i64 = {
            let j = f.service.journal.lock().unwrap();
            j.db.query_row(
                "SELECT id FROM admissions WHERE request_id='owned-stop-1'",
                [],
                |r| r.get(0),
            )
            .unwrap()
        };
        // Race cap-overflow Send between stop admission and mark_stopped.
        let _race_overflow = f
            .service
            .lifecycle(
                peer(),
                ControlRequest {
                    version: 1,
                    request_id: "race-overflow".into(),
                    target: Some(Target::Execution {
                        session_id: "session-1".into(),
                        generation: 1,
                    }),
                    action: Action::Send(SendArgs {
                        text: "race overflow".into(),
                        prefer_live: None,
                    }),
                    deadline: Some(170),
                },
                103,
            )
            .unwrap();
        let race_overflow_id: i64 = {
            let mut j = f.service.journal.lock().unwrap();
            let id: i64 =
                j.db.query_row(
                    "SELECT id FROM admissions WHERE request_id='race-overflow'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            j.queue_native(id, &|| Ok(103)).unwrap();
            id
        };
        let race_overflow_res = f.service.journal.lock().unwrap().reserve_native(
            race_overflow_id,
            &f.driver,
            EPOCH,
            &|| Ok(103),
        );
        assert_eq!(race_overflow_res.unwrap_err(), ErrorCode::ResourceLimit);

        {
            let mut j = f.service.journal.lock().unwrap();
            let exec_id = j.authorize_stop(stop_id, 103).unwrap();
            let cursor = j.execution("session-1", 1).unwrap().unwrap().cursor;
            j.mark_stopped(&exec_id, cursor).unwrap();
        }
        let (stop_count, refused_count): (i64, i64) = {
            let j = f.service.journal.lock().unwrap();
            let stops: i64 = j
                .db
                .query_row(
                    "SELECT COUNT(*) FROM execution_effects WHERE admission_id=?1 AND operation='stop'",
                    [stop_id],
                    |r| r.get(0),
                )
                .unwrap();
            let refused: i64 = j
                .db
                .query_row(
                    "SELECT COUNT(*) FROM native_operations WHERE session_id='session-1' AND generation=1 AND state='turn_budget_refused'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            (stops, refused)
        };
        assert_eq!(stop_count, 1, "expected exactly one owned stop transition");
        assert_eq!(refused_count, 1, "expected exactly one turn_budget_refused");

        let (mut w_end, r_end) = std::os::unix::net::UnixStream::pair().unwrap();
        let write_res = {
            let mut writer = crate::supervisor::DeadlineIo::new(
                &mut w_end,
                std::time::Instant::now() + std::time::Duration::from_secs(2),
            )
            .unwrap();
            f.service.journal.lock().unwrap().write_reserved_native(
                &sub_n,
                frame_n,
                &|| Ok(104),
                &mut writer,
            )
        };
        assert_eq!(write_res.unwrap_err(), ErrorCode::StaleTurn);
        assert!(
            read_wire(w_end, r_end).is_empty(),
            "stopped N emitted post-fence frame"
        );
    }

    // Positive handed-off-before-fence control: N writes before overflow/stop fence -> succeeds,
    // and subsequent overflow still fences cleanly.
    {
        let mut f = fixture_with_turn_budget_in(false, i64::MAX, Some(1), None);
        f.service
            .journal
            .lock()
            .unwrap()
            .queue_native(1, &|| Ok(101))
            .unwrap();
        let sub_n = f
            .service
            .journal
            .lock()
            .unwrap()
            .reserve_native(1, &f.driver, EPOCH, &|| Ok(102))
            .unwrap()
            .unwrap();
        let frame_n = f.driver.begin(sub_n.command.clone()).unwrap();
        let (mut w_end, r_end) = std::os::unix::net::UnixStream::pair().unwrap();
        let ok = {
            let mut writer = crate::supervisor::DeadlineIo::new(
                &mut w_end,
                std::time::Instant::now() + std::time::Duration::from_secs(2),
            )
            .unwrap();
            f.service
                .journal
                .lock()
                .unwrap()
                .write_reserved_native(&sub_n, frame_n, &|| Ok(102), &mut writer)
                .unwrap()
        };
        assert!(ok);
        assert!(!read_wire(w_end, r_end).is_empty());

        let _over = f
            .service
            .lifecycle(
                peer(),
                ControlRequest {
                    version: 1,
                    request_id: "after-handoff-overflow".into(),
                    target: Some(Target::Execution {
                        session_id: "session-1".into(),
                        generation: 1,
                    }),
                    action: Action::Send(SendArgs {
                        text: "late".into(),
                        prefer_live: None,
                    }),
                    deadline: Some(170),
                },
                103,
            )
            .unwrap();
        let over_id: i64 = {
            let mut j = f.service.journal.lock().unwrap();
            let id: i64 =
                j.db.query_row(
                    "SELECT id FROM admissions WHERE request_id='after-handoff-overflow'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            j.queue_native(id, &|| Ok(103)).unwrap();
            id
        };
        assert_eq!(
            f.service
                .journal
                .lock()
                .unwrap()
                .reserve_native(over_id, &f.driver, EPOCH, &|| Ok(103))
                .unwrap_err(),
            ErrorCode::ResourceLimit
        );
    }
}

#[test]
fn reconnect_cannot_renew_wall() {
    let mut f = fixture_with_turn_budget_in(false, i64::MAX, Some(2), None);
    f.service
        .journal
        .lock()
        .unwrap()
        .queue_native(1, &|| Ok(101))
        .unwrap();
    let (res, _wire) = submit(&mut f, 1, EPOCH);
    assert!(res.unwrap());
    let rpc: String = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row(
            "SELECT rpc_id FROM native_operations WHERE admission_id=1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    finish_prompt(&mut f, serde_json::from_str(&rpc).unwrap());

    let (native, expired_at) = {
        let j = f.service.journal.lock().unwrap();
        let b = binding(&j.db, "session-1", 1).unwrap();
        let exp = b.expires_at;
        (b, exp)
    };
    let reconn_id = queue(&f);
    {
        let j = f.service.journal.lock().unwrap();
        j.db.execute(
            "UPDATE native_operations SET state='reconnecting' WHERE admission_id=?1",
            [reconn_id],
        )
        .unwrap();
    }
    f.service
        .journal
        .lock()
        .unwrap()
        .finish_reconnect(reconn_id, &native, true, &|| Ok(expired_at + 5))
        .unwrap();

    let _prompt2_reply = f
        .service
        .lifecycle(
            peer(),
            ControlRequest {
                version: 1,
                request_id: "prompt-after-expiry".into(),
                target: Some(Target::Execution {
                    session_id: "session-1".into(),
                    generation: 1,
                }),
                action: Action::Send(SendArgs {
                    text: "late".into(),
                    prefer_live: None,
                }),
                deadline: Some(expired_at + 50),
            },
            105,
        )
        .unwrap();
    let prompt2: i64 = {
        let mut j = f.service.journal.lock().unwrap();
        let id: i64 =
            j.db.query_row(
                "SELECT id FROM admissions WHERE request_id='prompt-after-expiry'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        j.queue_native(id, &|| Ok(105)).unwrap();
        id
    };
    let (mut w_end, r_end) = std::os::unix::net::UnixStream::pair().unwrap();
    let res2 = {
        let mut writer = crate::supervisor::DeadlineIo::new(
            &mut w_end,
            std::time::Instant::now() + std::time::Duration::from_secs(2),
        )
        .unwrap();
        f.service.journal.lock().unwrap().submit_native(
            prompt2,
            &mut f.driver,
            EPOCH,
            &|| Ok(expired_at + 10),
            &mut writer,
        )
    };
    assert_eq!(res2.unwrap_err(), ErrorCode::DeadlineExpired);
    assert!(
        read_wire(w_end, r_end).is_empty(),
        "reconnect renewed expired wall deadline"
    );
}

#[test]
fn pilot_ledger_contract_bounds_and_provider_normalization() {
    #[derive(Clone, Copy)]
    enum CacheAccounting {
        Disjoint,
        IncludedInInput,
    }

    struct PilotLedger {
        max_teammate_launches: u32,
        max_live_slots: u32,
        max_total_tokens: u64,
        max_usd_micros: u64,
        parent_max_turns: u32,
        launches_used: u32,
        live_slots: u32,
        uncertain_slots: u32,
        parent_turns: u32,
        total_tokens: u64,
        total_usd_micros: u64,
    }

    impl PilotLedger {
        fn new() -> Self {
            Self {
                max_teammate_launches: 20,
                max_live_slots: 2,
                max_total_tokens: 100_000,
                max_usd_micros: 5_000_000,
                parent_max_turns: 4,
                launches_used: 0,
                live_slots: 0,
                uncertain_slots: 0,
                parent_turns: 0,
                total_tokens: 0,
                total_usd_micros: 0,
            }
        }

        fn reserve_launch(&mut self) -> Result<(), &'static str> {
            if self.launches_used >= self.max_teammate_launches {
                return Err("launch_cap");
            }
            if self.live_slots + self.uncertain_slots >= self.max_live_slots {
                return Err("live_slot_cap");
            }
            self.launches_used += 1;
            self.live_slots += 1;
            Ok(())
        }

        fn mark_uncertain(&mut self) {
            if self.live_slots > 0 {
                self.live_slots -= 1;
                self.uncertain_slots += 1;
            }
        }

        fn reserve_parent_request(
            &mut self,
            worst_tokens: u64,
            worst_usd_micros: u64,
        ) -> Result<(), &'static str> {
            if self.parent_turns >= self.parent_max_turns {
                return Err("parent_turn_cap");
            }
            if self.total_tokens + worst_tokens > self.max_total_tokens {
                return Err("token_cap");
            }
            if self.total_usd_micros + worst_usd_micros > self.max_usd_micros {
                return Err("usd_cap");
            }
            self.parent_turns += 1;
            self.total_tokens += worst_tokens;
            self.total_usd_micros += worst_usd_micros;
            Ok(())
        }

        fn metered_tokens(
            accounting: CacheAccounting,
            input: u64,
            cache_read: u64,
            cache_write: u64,
            output: u64,
        ) -> u64 {
            match accounting {
                CacheAccounting::Disjoint => input + cache_read + cache_write + output,
                CacheAccounting::IncludedInInput => input + cache_write + output,
            }
        }
    }

    assert_eq!(
        PilotLedger::metered_tokens(CacheAccounting::Disjoint, 1000, 500, 200, 300),
        2000
    );
    assert_eq!(
        PilotLedger::metered_tokens(CacheAccounting::IncludedInInput, 1500, 500, 200, 300),
        2000
    );

    let mut ledger = PilotLedger::new();
    ledger.reserve_launch().unwrap();
    ledger.mark_uncertain();
    ledger.reserve_launch().unwrap();
    assert_eq!(ledger.reserve_launch(), Err("live_slot_cap"));

    let mut full_launches = PilotLedger::new();
    for _ in 0..20 {
        full_launches.live_slots = 0;
        full_launches.reserve_launch().unwrap();
    }
    assert_eq!(full_launches.reserve_launch(), Err("launch_cap"));

    for _ in 0..4 {
        ledger.reserve_parent_request(10_000, 500_000).unwrap();
    }
    assert_eq!(ledger.reserve_parent_request(1, 1), Err("parent_turn_cap"));
}

#[test]
fn ambiguous_write_keeps_charge() {
    let mut f = fixture_with_turn_budget_in(false, i64::MAX, Some(1), None);
    f.service
        .journal
        .lock()
        .unwrap()
        .queue_native(1, &|| Ok(101))
        .unwrap();
    let sub = f
        .service
        .journal
        .lock()
        .unwrap()
        .reserve_native(1, &f.driver, EPOCH, &|| Ok(102))
        .unwrap()
        .unwrap();
    let frame = f.driver.begin(sub.command.clone()).unwrap();

    // Drop the reader end so write_frame fails -> native_write_unknown runs.
    let (mut w_end, r_end) = std::os::unix::net::UnixStream::pair().unwrap();
    drop(r_end);
    let err = {
        let mut writer = crate::supervisor::DeadlineIo::new(
            &mut w_end,
            std::time::Instant::now() + std::time::Duration::from_secs(2),
        )
        .unwrap();
        f.service
            .journal
            .lock()
            .unwrap()
            .write_reserved_native(&sub, frame, &|| Ok(102), &mut writer)
            .unwrap_err()
    };
    assert_eq!(err, ErrorCode::Storage);

    let (seq, op_state): (i64, String) = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row(
            "SELECT n.turn_sequence, o.state FROM native_bindings n JOIN native_operations o USING (session_id, generation) WHERE n.session_id='session-1' AND n.generation=1 AND o.admission_id=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(seq, 1, "ambiguous write refunded durable turn charge");
    assert_eq!(op_state, "unknown");
}

#[test]
fn same_lease_reconnect_keeps_cap() {
    let mut f = fixture_with_turn_budget_in(false, i64::MAX, Some(2), None);
    f.service
        .journal
        .lock()
        .unwrap()
        .queue_native(1, &|| Ok(101))
        .unwrap();
    let (res1, wire1) = submit(&mut f, 1, EPOCH);
    assert!(res1.unwrap() && !wire1.is_empty());
    let rpc1: String = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row(
            "SELECT rpc_id FROM native_operations WHERE admission_id=1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    finish_prompt(&mut f, serde_json::from_str(&rpc1).unwrap());

    let native = {
        let j = f.service.journal.lock().unwrap();
        binding(&j.db, "session-1", 1).unwrap()
    };
    let reconn_id = queue(&f);
    {
        let j = f.service.journal.lock().unwrap();
        j.db.execute(
            "UPDATE native_operations SET state='reconnecting' WHERE admission_id=?1",
            [reconn_id],
        )
        .unwrap();
    }
    f.service
        .journal
        .lock()
        .unwrap()
        .finish_reconnect(reconn_id, &native, true, &|| Ok(103))
        .unwrap();

    // Second prompt within cap=2 succeeds after reconnect.
    let _p2_reply = f
        .service
        .lifecycle(
            peer(),
            ControlRequest {
                version: 1,
                request_id: "p2-after-reconn".into(),
                target: Some(Target::Execution {
                    session_id: "session-1".into(),
                    generation: 1,
                }),
                action: Action::Send(SendArgs {
                    text: "second".into(),
                    prefer_live: None,
                }),
                deadline: Some(170),
            },
            104,
        )
        .unwrap();
    let p2_id: i64 = {
        let mut j = f.service.journal.lock().unwrap();
        let id: i64 =
            j.db.query_row(
                "SELECT id FROM admissions WHERE request_id='p2-after-reconn'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        j.queue_native(id, &|| Ok(104)).unwrap();
        id
    };
    let (res2, wire2) = submit_at(&mut f, p2_id, EPOCH, 104);
    assert!(res2.unwrap() && !wire2.is_empty());
    let rpc2: String = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row(
            "SELECT rpc_id FROM native_operations WHERE admission_id=?1",
            [p2_id],
            |r| r.get(0),
        )
        .unwrap();
    finish_prompt(&mut f, serde_json::from_str(&rpc2).unwrap());

    // Third prompt (N+1) must refuse with zero frames.
    let _p3_reply = f
        .service
        .lifecycle(
            peer(),
            ControlRequest {
                version: 1,
                request_id: "p3-after-reconn".into(),
                target: Some(Target::Execution {
                    session_id: "session-1".into(),
                    generation: 1,
                }),
                action: Action::Send(SendArgs {
                    text: "third".into(),
                    prefer_live: None,
                }),
                deadline: Some(170),
            },
            105,
        )
        .unwrap();
    let p3_id: i64 = {
        let mut j = f.service.journal.lock().unwrap();
        let id: i64 =
            j.db.query_row(
                "SELECT id FROM admissions WHERE request_id='p3-after-reconn'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        j.queue_native(id, &|| Ok(105)).unwrap();
        id
    };
    let (res3, wire3) = submit_at(&mut f, p3_id, EPOCH, 105);
    assert_eq!(res3.unwrap_err(), ErrorCode::ResourceLimit);
    assert!(wire3.is_empty(), "reconnect reset turn cap");
}

#[test]
fn recovery_requires_spare_slot_and_attempt() {
    struct RecoveryLedger {
        max_launches: u32,
        max_live_slots: u32,
        max_tokens: u64,
        max_usd_micros: u64,
        launches_used: u32,
        live_slots: u32,
        uncertain_slots: u32,
        total_tokens: u64,
        total_usd_micros: u64,
    }
    impl RecoveryLedger {
        fn new() -> Self {
            Self {
                max_launches: 20,
                max_live_slots: 2,
                max_tokens: 100_000,
                max_usd_micros: 5_000_000,
                launches_used: 0,
                live_slots: 0,
                uncertain_slots: 0,
                total_tokens: 0,
                total_usd_micros: 0,
            }
        }
        fn reserve_launch(&mut self) -> Result<u32, &'static str> {
            if self.launches_used >= self.max_launches {
                return Err("launch_cap");
            }
            if self.live_slots + self.uncertain_slots >= self.max_live_slots {
                return Err("live_slot_cap");
            }
            self.launches_used += 1;
            self.live_slots += 1;
            Ok(0) // G2's own sequence starts at zero.
        }
        fn release_verified_absent(&mut self) {
            if self.live_slots > 0 {
                self.live_slots -= 1;
            }
        }
        fn mark_uncertain(&mut self) {
            if self.live_slots > 0 {
                self.live_slots -= 1;
                self.uncertain_slots += 1;
            }
        }
        fn charge_usage(&mut self, tokens: u64, usd_micros: u64) -> Result<(), &'static str> {
            if self.total_tokens + tokens > self.max_tokens {
                return Err("token_cap");
            }
            if self.total_usd_micros + usd_micros > self.max_usd_micros {
                return Err("usd_cap");
            }
            self.total_tokens += tokens;
            self.total_usd_micros += usd_micros;
            Ok(())
        }
    }

    // 1. Exhausted attempts (20 launches) with a spare slot -> must refuse (kills Mutant H).
    let mut attempts_ledger = RecoveryLedger::new();
    for _ in 0..20 {
        let g_seq = attempts_ledger.reserve_launch().unwrap();
        assert_eq!(g_seq, 0);
        attempts_ledger.release_verified_absent();
    }
    assert_eq!(
        attempts_ledger.live_slots + attempts_ledger.uncertain_slots,
        0
    );
    assert_eq!(attempts_ledger.reserve_launch(), Err("launch_cap"));

    // 2. Two valid synthetic generations while holding one uncertain predecessor ->
    // G2's own sequence starts at 0, recovery keeps uncertain slot charged, 3rd refused on live_slot_cap.
    let mut slot_ledger = RecoveryLedger::new();
    assert_eq!(slot_ledger.reserve_launch().unwrap(), 0);
    slot_ledger.mark_uncertain(); // uncertain predecessor held
    assert_eq!(slot_ledger.reserve_launch().unwrap(), 0); // G2 starts at 0
    assert_eq!(slot_ledger.reserve_launch(), Err("live_slot_cap"));

    // 3. Token and USD caps enforced independently.
    assert_eq!(slot_ledger.charge_usage(100_001, 1), Err("token_cap"));
    assert_eq!(slot_ledger.charge_usage(1, 5_000_001), Err("usd_cap"));
    slot_ledger.charge_usage(100_000, 5_000_000).unwrap();
}

fn attention_status(f: &Fixture) -> crate::protocol::StatusReport {
    crate::execution::journal_reports(
        &f.service.journal.lock().unwrap().db,
        &Target::Session {
            session_id: "session-1".into(),
        },
        105,
    )
    .unwrap()
    .0
}
#[test]
fn a_reviewed_digest_binds_the_requested_base_and_budget() {
    let f = fixture();
    let template = &f.configuration.control.defaults[0].resolved;
    let digest = |resolved: &crate::capability::ResolvedDispatch| {
        f.configuration.effective_digest(resolved).unwrap()
    };
    assert_eq!(
        digest(template),
        template.qualification.effective_config_digest,
        "the qualified template does not reproduce its own digest"
    );
    let mut based = template.clone();
    based.workspace.base_revision = "c".repeat(40);
    assert_ne!(digest(&based), digest(template), "base not bound");
    let mut budgeted = template.clone();
    budgeted.budget.max_wall_ms -= 1;
    assert_ne!(digest(&budgeted), digest(template), "budget not bound");
}
#[test]
fn a_running_supervisor_reads_working_and_is_ready_only_with_its_journaled_bus_address() {
    let f = fixture();
    let status = attention_status(&f);
    assert_eq!(status.state, crate::protocol::SessionState::Working);
    assert_eq!(
        status.attention.state,
        crate::protocol::AttentionState::Working
    );
    assert!(!status.ready && status.address.is_none());
    let identity = f
        .service
        .journal
        .lock()
        .unwrap()
        .execution("session-1", 1)
        .unwrap()
        .unwrap()
        .identity;
    let mut stale = identity.clone();
    stale.launch_nonce = "superseded".into();
    f.service
        .journal
        .lock()
        .unwrap()
        .set_bus_address(&stale, Some("team_stale@node"))
        .unwrap();
    assert!(
        !attention_status(&f).ready,
        "a superseded identity recorded an address"
    );
    f.service
        .journal
        .lock()
        .unwrap()
        .set_bus_address(&identity, Some("team_a@node"))
        .unwrap();
    let status = attention_status(&f);
    assert!(status.ready);
    assert_eq!(status.address.as_deref(), Some("team_a@node"));
    {
        let mut journal = f.service.journal.lock().unwrap();
        journal.set_bus_address(&stale, None).unwrap();
        journal
            .set_bus_address(&identity, Some("team_b@node"))
            .unwrap();
        journal
            .set_bus_address(&stale, Some("team_stale@node"))
            .unwrap();
    }
    let status = attention_status(&f);
    assert!(status.ready);
    assert_eq!(status.address.as_deref(), Some("team_b@node"));
    f.service
        .journal
        .lock()
        .unwrap()
        .mark_execution(&identity, true)
        .unwrap();
    assert!(
        !attention_status(&f).ready,
        "a stopped execution still reads ready"
    );
}
/// Finishes the queued prompt with `stop` as its ACP stopReason, through the journal.
fn finish_queued_with(f: &mut Fixture, stop: &str) {
    let id = queue(f);
    finish_admission_with(f, id, stop);
}
fn finish_admission_with(f: &mut Fixture, id: i64, stop: &str) {
    let (_, wire) = submit(f, id, EPOCH);
    let Frame::Request(request) = serde_json::from_slice::<Frame>(&wire).unwrap() else {
        panic!("expected prompt");
    };
    let events = f
        .driver
        .observe(Frame::Success(Success {
            jsonrpc: "2.0".into(),
            id: request.id.clone(),
            result: serde_json::json!({ "stopReason": stop }),
        }))
        .unwrap();
    let native = binding(&f.service.journal.lock().unwrap().db, "session-1", 1).unwrap();
    for event in events {
        f.service
            .journal
            .lock()
            .unwrap()
            .observe_native(&native, &f.driver, &event, Some(&request.id), &|| Ok(103))
            .unwrap();
    }
}

#[test]
fn owner_trust_safe_permission_request_parks_for_approval_and_status_says_awaiting_approval() {
    let mut f = fixture();
    let mut owner = f.configuration.clone();
    owner.owner_trust = true;
    let records = RuntimePolicy::reviewed(owner).unwrap().fixture_records();
    {
        let mut journal = f.service.journal.lock().unwrap();
        let current = journal.runtime_policy.clone().unwrap();
        journal.runtime_policy = Some(std::sync::Arc::new(current.fixture_with_adapter_records(
            f.configuration.clone(),
            records,
            f.executor.clone(),
        )));
    }
    let id = queue(&f);
    let (result, _) = submit(&mut f, id, EPOCH);
    assert!(result.unwrap());
    let events=f.driver.observe(Frame::Request(crate::framing::Request {jsonrpc:"2.0".into(),id:crate::framing::RequestId::Number(77),method:"session/request_permission".into(),params:Some(serde_json::json!({"sessionId":"native","toolCall":{"toolCallId":"tool","title":"write outside the sandbox"},"options":[{"optionId":"once","name":"Once","kind":"allow_once"},{"optionId":"no","name":"No","kind":"reject_once"}]}))})).unwrap();
    let native = binding(&f.service.journal.lock().unwrap().db, "session-1", 1).unwrap();
    let parked = f.service.journal.lock().unwrap().observe_native(
        &native,
        &f.driver,
        &events[0],
        None,
        &|| Ok(103),
    );
    assert!(
        matches!(parked, Ok(Some(_))),
        "owner-trust SAFE permission request was refused instead of parked: {parked:?}"
    );
    let (pending, audit): (i64, i64) = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row(
            "SELECT (SELECT COUNT(*) FROM native_pending WHERE state='pending' AND turn_id='turn-2'),(SELECT COUNT(*) FROM audit WHERE event='native_pending_created')",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!((pending, audit), (1, 1));
    let status = attention_status(&f);
    assert_eq!(
        status.state,
        crate::protocol::SessionState::AwaitingApproval
    );
    assert_eq!(
        status.attention.state,
        crate::protocol::AttentionState::AwaitingApproval
    );
}

#[test]
fn status_attention_follows_the_persisted_stop_reason() {
    use crate::protocol::AttentionState;
    for (stop, expected) in [
        ("end_turn", AttentionState::TurnEnded),
        ("max_tokens", AttentionState::ContextExhausted),
        ("refusal", AttentionState::TurnEnded),
        ("max_turn_requests", AttentionState::TurnEnded),
    ] {
        let mut f = fixture();
        finish_queued_with(&mut f, stop);
        let events: i64 = f
            .service
            .journal
            .lock()
            .unwrap()
            .db
            .query_row("SELECT COUNT(*) FROM teammate_stalls", [], |r| r.get(0))
            .unwrap();
        // Every stop but `cancelled` records a row; an idle row is not due at 105.
        assert_eq!(events, 1, "{stop}");
        let status = attention_status(&f);
        assert_eq!(status.state, crate::protocol::SessionState::Background);
        assert_eq!(status.attention.state, expected, "{stop}");
        assert_eq!(status.attention.stop_reason.as_deref(), Some(stop));
        assert_eq!(
            status.attention.stall,
            (stop == "refusal").then_some(crate::teammate_stall::Stall {
                reason: crate::teammate_stall::Reason::ProviderRefusal,
                last_activity: 103,
                notice_registration_refused: false,
                notice_exhausted: false,
            })
        );
        assert_eq!(
            status.attention.not_supported,
            vec![
                crate::protocol::AttentionSignal::AwaitingAnswer,
                crate::protocol::AttentionSignal::ScheduledWake
            ]
        );
    }
}

#[test]
fn a_finished_turn_is_never_reported_as_awaiting_anything() {
    let mut f = fixture();
    finish_queued_with(&mut f, "end_turn");
    let attention = attention_status(&f).attention;
    assert_eq!(attention.state, crate::protocol::AttentionState::TurnEnded);
    assert_eq!(attention.refused_permissions, 0);
    assert!(attention.last_refused_permission.is_none());
}

#[test]
fn status_attention_without_stop_evidence_is_unknown() {
    // A cancelled stop proves nothing, and an ended turn with no journaled stop reason is no evidence.
    let mut f = fixture();
    finish_queued_with(&mut f, "cancelled");
    let status = attention_status(&f);
    assert_eq!(status.state, crate::protocol::SessionState::Unknown);
    assert_eq!(
        status.attention.state,
        crate::protocol::AttentionState::Unknown
    );
    let f = fixture();
    f.service
        .journal
        .lock()
        .unwrap()
        .db
        .execute(
            "UPDATE sessions SET state='background',active_turn=NULL WHERE id='session-1'",
            [],
        )
        .unwrap();
    let status = attention_status(&f);
    assert_eq!(
        status.attention.state,
        crate::protocol::AttentionState::Unknown
    );
    assert!(status.attention.stop_reason.is_none());
}

#[test]
fn a_refused_permission_is_counted_and_shown_in_status() {
    let f = fixture();
    let native = binding(&f.service.journal.lock().unwrap().db, "session-1", 1).unwrap();
    for (tool, at) in [("first", 103), ("second", 104)] {
        crate::approval::record_permission_refusal(
            &f.service.journal.lock().unwrap().db,
            &native,
            &crate::protocol::RefusedPermission {
                turn_id: Some("turn-2".into()),
                tool_call_id: Some(tool.into()),
                reason: "not_supported".into(),
                observed_at: at,
            },
        )
        .unwrap();
    }
    let attention = attention_status(&f).attention;
    assert_eq!(attention.refused_permissions, 2);
    assert!(attention.stall.is_none());
    let last = attention.last_refused_permission.unwrap();
    assert_eq!(
        (
            last.tool_call_id.as_deref(),
            last.reason.as_str(),
            last.observed_at
        ),
        (Some("second"), "not_supported", 104)
    );
}

#[test]
fn status_attention_reads_the_latest_stop_reason() {
    let mut f = fixture();
    f.service
        .journal
        .lock()
        .unwrap()
        .queue_native(1, &|| Ok(101))
        .unwrap();
    finish_admission_with(&mut f, 1, "max_tokens");
    assert_eq!(
        attention_status(&f).attention.state,
        crate::protocol::AttentionState::ContextExhausted
    );
    finish_queued_with(&mut f, "end_turn");
    let attention = attention_status(&f).attention;
    assert_eq!(
        (attention.state, attention.stop_reason.as_deref()),
        (crate::protocol::AttentionState::TurnEnded, Some("end_turn"))
    );
}

#[test]
fn refusals_of_an_earlier_generation_are_not_reported() {
    let f = fixture();
    let native = binding(&f.service.journal.lock().unwrap().db, "session-1", 1).unwrap();
    crate::approval::record_permission_refusal(
        &f.service.journal.lock().unwrap().db,
        &native,
        &crate::protocol::RefusedPermission {
            turn_id: None,
            tool_call_id: None,
            reason: "turn_not_live".into(),
            observed_at: 103,
        },
    )
    .unwrap();
    assert_eq!(attention_status(&f).attention.refused_permissions, 1);
    f.service
        .journal
        .lock()
        .unwrap()
        .db
        .execute("UPDATE sessions SET generation=2 WHERE id='session-1'", [])
        .unwrap();
    let attention = attention_status(&f).attention;
    assert_eq!(attention.refused_permissions, 0);
    assert!(attention.last_refused_permission.is_none());
}

#[test]
fn a_decided_permission_request_is_not_reported_as_awaiting_approval() {
    let mut f = fixture();
    let call = pending_decision(&mut f);
    assert_eq!(
        attention_status(&f).attention.state,
        crate::protocol::AttentionState::AwaitingApproval
    );
    f.service
        .native_approval(peer(), APPROVAL_PROOF, call)
        .unwrap();
    let status = attention_status(&f);
    assert_eq!(
        status.state,
        crate::protocol::SessionState::AwaitingApproval
    );
    assert_eq!(
        status.attention.state,
        crate::protocol::AttentionState::Working
    );
}

#[test]
fn an_expired_parked_request_is_not_reported_as_awaiting_approval() {
    let mut f = fixture();
    let _ = pending_decision(&mut f);
    let at = |now| {
        crate::execution::journal_reports(
            &f.service.journal.lock().unwrap().db,
            &Target::Session {
                session_id: "session-1".into(),
            },
            now,
        )
        .unwrap()
        .0
        .attention
        .state
    };
    // The request expires at the queued prompt's deadline, 170.
    assert_eq!(at(169), crate::protocol::AttentionState::AwaitingApproval);
    assert_eq!(at(170), crate::protocol::AttentionState::Unknown);
}

#[test]
fn an_expired_parked_request_leaves_review_for_a_cancel() {
    let mut f = fixture();
    let _ = pending_decision(&mut f);
    let native = binding(&f.service.journal.lock().unwrap().db, "session-1", 1).unwrap();
    let mut journal = f.service.journal.lock().unwrap();
    assert!(journal
        .expire_native_pending(&native, 169)
        .unwrap()
        .is_empty());
    let expired = journal.expire_native_pending(&native, 170).unwrap();
    assert_eq!(expired.len(), 1);
    assert!(journal
        .expire_native_pending(&native, 171)
        .unwrap()
        .is_empty());
    let (state, consumed): (String, i64) = journal
        .db
        .query_row(
            "SELECT p.state,a.consumed FROM native_pending p JOIN approvals a ON a.id=p.approval_id",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!((state.as_str(), consumed), ("expired", 1));
}

fn native_state(f: &Fixture, approval_id: &str) -> String {
    f.service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row(
            "SELECT state FROM native_pending WHERE approval_id=?1",
            [approval_id],
            |r| r.get(0),
        )
        .unwrap()
}
fn approval_restart_fixture(
    state: &str,
) -> (
    Fixture,
    crate::approval::ApprovalChannelDecisionCall,
    NativeBinding,
) {
    let mut f = fixture();
    let call = pending_decision(&mut f);
    f.service
        .native_approval(peer(), APPROVAL_PROOF, call.clone())
        .unwrap();
    let native = {
        let journal = f.service.journal.lock().unwrap();
        assert_eq!(journal.db.execute(
            "UPDATE native_pending SET state=?2 WHERE approval_id=?1 AND state='decision_recorded'",
            rusqlite::params![call.confirmation.approval_id, state],
        ).unwrap(), 1);
        binding(&journal.db, "session-1", 1).unwrap()
    };
    let mut restarted =
        crate::journal::Journal::open_existing(&f.configuration.paths.journal).unwrap();
    let mut journal = f.service.journal.lock().unwrap();
    restarted.runtime_policy = journal.runtime_policy.clone();
    *journal = restarted;
    drop(journal);
    (f, call, native)
}

fn approval_recovery_payload(f: &Fixture, approval: &str) -> (String, String) {
    f.service.journal.lock().unwrap().db.query_row(
        "SELECT json_type(p.record,'$.raw'),d.payload FROM native_pending p JOIN decisions d ON d.approval_id=p.approval_id WHERE p.approval_id=?1",
        [approval], |r| Ok((r.get(0)?, r.get(1)?)),
    ).unwrap()
}

#[test]
fn interrupted_approval_transport_loss_settles_only_the_current_binding() {
    for changed_mode in [false, true] {
        let (mut f, call, native) = approval_restart_fixture("response_submitting");
        let approval = &call.confirmation.approval_id;
        assert_eq!(native_state(&f, approval), "response_submitting");
        let mut stale = native.clone();
        stale.transport_epoch = "b".repeat(32);
        {
            let mut journal = f.service.journal.lock().unwrap();
            let observation = journal.execution("session-1", 1).unwrap().unwrap();
            journal
                .readopt_running(
                    &native.identity,
                    std::process::id(),
                    observation.cursor,
                    104,
                )
                .unwrap();
            assert_eq!(
                journal.native_transport_unknown(&stale),
                Err(ErrorCode::PendingMismatch)
            );
        }
        let (raw, payload) = approval_recovery_payload(&f, approval);
        assert_eq!(raw, "object");
        assert!(payload.contains("confirmation"));
        assert_eq!(native_state(&f, approval), "response_submitting");
        {
            let mut journal = f.service.journal.lock().unwrap();
            if changed_mode {
                journal
                    .observe_native(
                        &native,
                        &f.driver,
                        &crate::acp::Event::ModeObserved {
                            native_session_id: native.native_session_id.clone(),
                            mode_id: "different-mode".into(),
                        },
                        None,
                        &|| Ok(104),
                    )
                    .unwrap();
            } else {
                journal.native_transport_unknown(&native).unwrap();
            }
        }
        assert_eq!(native_state(&f, approval), "unknown");
        assert_eq!(
            approval_recovery_payload(&f, approval),
            ("null".into(), "{}".into())
        );
        let replay = f
            .service
            .native_approval(peer(), APPROVAL_PROOF, call.clone())
            .unwrap();
        assert!(replay.historical && replay.replayed);
        assert_eq!(
            attention_status(&f).attention.state,
            crate::protocol::AttentionState::Unknown
        );
        let (result, wire) = respond(&mut f, approval, EPOCH, 104);
        assert_eq!(result, Err(ErrorCode::AlreadyConsumed));
        assert!(wire.is_empty());
        assert_eq!(decision_count(&f), 1);
    }
}

#[test]
fn interrupted_approval_verified_exit_settles_submitting_without_replay() {
    for (state, expected) in [
        ("response_submitting", "unknown"),
        ("decision_recorded", "cancelled"),
        ("unknown", "unknown"),
        ("response_submitted", "response_submitted"),
    ] {
        let (mut f, call, native) = approval_restart_fixture(state);
        let approval = &call.confirmation.approval_id;
        {
            let mut journal = f.service.journal.lock().unwrap();
            let mut wrong = native.identity.clone();
            wrong.launch_nonce.push('x');
            assert_eq!(
                journal.mark_exited(&wrong, 0, 104),
                Err(ErrorCode::RequestConflict)
            );
        }
        assert_eq!(native_state(&f, approval), state);
        {
            let mut journal = f.service.journal.lock().unwrap();
            let observation = journal.execution("session-1", 1).unwrap().unwrap();
            journal
                .mark_exited(&observation.identity, observation.cursor, 104)
                .unwrap();
            assert_eq!(
                journal
                    .db
                    .query_row(
                        "SELECT consumed FROM approvals WHERE id=?1",
                        [approval],
                        |r| r.get::<_, i64>(0),
                    )
                    .unwrap(),
                1
            );
        }
        assert_eq!(native_state(&f, approval), expected, "{state}");
        if state != "response_submitted" {
            assert_eq!(
                approval_recovery_payload(&f, approval),
                ("null".into(), "{}".into())
            );
        }
        let (result, wire) = respond(&mut f, approval, EPOCH, 104);
        assert_eq!(result, Err(ErrorCode::AlreadyConsumed));
        assert!(wire.is_empty());
        assert_eq!(decision_count(&f), 1);
    }
}

#[test]
fn interrupted_approval_after_frame_before_final_commit_never_resends() {
    let mut f = fixture();
    let call = pending_decision(&mut f);
    let approval = &call.confirmation.approval_id;
    f.service
        .native_approval(peer(), APPROVAL_PROOF, call.clone())
        .unwrap();
    {
        let journal = f.service.journal.lock().unwrap();
        journal
            .db
            .execute_batch(
                "CREATE TRIGGER missing_final_commit BEFORE UPDATE OF state ON native_pending
             WHEN NEW.state='response_submitted'
             BEGIN SELECT RAISE(ABORT,'synthetic final commit interruption'); END;",
            )
            .unwrap();
    }
    let (result, wire) = respond(&mut f, approval, EPOCH, 104);
    assert_eq!(result, Err(ErrorCode::Storage));
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&wire).unwrap()["id"],
        77
    );
    assert_eq!(native_state(&f, approval), "unknown");
    {
        let mut reopened =
            crate::journal::Journal::open_existing(&f.configuration.paths.journal).unwrap();
        let native = binding(&reopened.db, "session-1", 1).unwrap();
        reopened.native_transport_unknown(&native).unwrap();
    }
    assert_eq!(
        approval_recovery_payload(&f, approval),
        ("null".into(), "{}".into())
    );
    let (result, wire) = respond(&mut f, approval, EPOCH, 105);
    assert_eq!(result, Err(ErrorCode::AlreadyConsumed));
    assert!(wire.is_empty());
}

#[test]
fn last_decision_populates_delivery_and_tolerates_legacy_omission() {
    let mut f = fixture();
    let call = pending_decision(&mut f);
    let approval_id = call.confirmation.approval_id.clone();
    f.service
        .native_approval(peer(), APPROVAL_PROOF, call)
        .unwrap();
    // Before response submission, native_pending is in decision_recorded -> not_submitted.
    assert_eq!(
        attention_status(&f)
            .attention
            .last_decision
            .unwrap()
            .delivery,
        Some(crate::approval::ApprovalDelivery::NotSubmitted)
    );
    // Older executor omitting `delivery` still decodes cleanly with `delivery: None`.
    let status = attention_status(&f);
    let mut legacy_wire = serde_json::to_value(&status).unwrap();
    legacy_wire["attention"]["last_decision"]
        .as_object_mut()
        .unwrap()
        .remove("delivery");
    let legacy_decoded: crate::protocol::StatusReport =
        serde_json::from_value(legacy_wire).unwrap();
    assert_eq!(
        legacy_decoded.attention.last_decision.unwrap().delivery,
        None
    );

    // Transitioning native_pending.state updates LastDecision.delivery for the exact approval.
    for (db_state, expected, wire_str) in [
        (
            "unknown",
            crate::approval::ApprovalDelivery::Unknown,
            "unknown",
        ),
        (
            "response_submitted",
            crate::approval::ApprovalDelivery::Submitted,
            "submitted",
        ),
        (
            "cancelled",
            crate::approval::ApprovalDelivery::NotSubmitted,
            "not_submitted",
        ),
    ] {
        f.service
            .journal
            .lock()
            .unwrap()
            .db
            .execute(
                "UPDATE native_pending SET state=?2 WHERE approval_id=?1",
                rusqlite::params![approval_id, db_state],
            )
            .unwrap();
        let current = attention_status(&f);
        assert_eq!(
            current.attention.last_decision.as_ref().unwrap().delivery,
            Some(expected)
        );
        let serialized = serde_json::to_value(&current).unwrap();
        assert_eq!(
            serialized["attention"]["last_decision"]["delivery"],
            serde_json::json!(wire_str)
        );
    }
}

fn decision_count(f: &Fixture) -> i64 {
    f.service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row("SELECT COUNT(*) FROM decisions", [], |r| r.get(0))
        .unwrap()
}

#[test]
fn approval_defaults_to_approval_only_and_the_lifecycle_door_stays_closed() {
    let mut f = fixture();
    assert!(f.configuration.control.approval.is_none());
    assert_eq!(
        f.configuration.control.approval.clone().unwrap_or_default(),
        crate::approval::ApprovalPolicy {
            approvers: vec![crate::approval::ApproverSelector::Operator {}],
            notify: vec![],
        }
    );
    let call = pending_decision(&mut f);
    let reply = f
        .service
        .lifecycle(peer(), call.request.clone(), 103)
        .unwrap();
    assert_eq!(
        reply.receipt.authorization,
        crate::protocol::Authorization::Denied {
            code: "approval_channel_required".into()
        }
    );
    assert_eq!(native_state(&f, &call.confirmation.approval_id), "pending");
    assert_eq!(decision_count(&f), 0);
}

#[test]
fn an_approval_channel_decision_records_its_decider_and_status_shows_it() {
    let mut f = fixture();
    let call = pending_decision(&mut f);
    assert_eq!(attention_status(&f).attention.last_decision, None);
    f.service
        .native_approval(peer(), APPROVAL_PROOF, call.clone())
        .unwrap();
    let decider: String = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row(
            "SELECT decider FROM decisions WHERE approval_id=?1",
            [&call.confirmation.approval_id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&decider).unwrap(),
        serde_json::json!({"kind":"approval_channel","door":"approval_channel"})
    );
    assert_eq!(
        attention_status(&f).attention.last_decision,
        Some(crate::approval::LastDecision {
            approval_id: call.confirmation.approval_id.clone(),
            decision: crate::protocol::Decision::AllowOnce,
            decider: crate::approval::DecisionAuthority::ApprovalChannel {
                door: crate::approval::DecisionDoor::ApprovalChannel,
                carrier: None,
            },
            decided_at: Some(103),
            delivery: Some(crate::approval::ApprovalDelivery::NotSubmitted),
        })
    );
}

#[test]
fn a_journal_from_before_the_decider_column_reads_its_decisions_as_approval_channel() {
    let db = rusqlite::Connection::open_in_memory().unwrap();
    db.execute_batch("CREATE TABLE decisions(approval_id TEXT PRIMARY KEY,request_id TEXT NOT NULL,session_id TEXT NOT NULL,generation INTEGER NOT NULL,turn_id TEXT NOT NULL,decision TEXT NOT NULL,payload TEXT NOT NULL);
      INSERT INTO decisions VALUES('old','r','s',1,'t','\"deny\"','{}');").unwrap();
    crate::approval::initialize(&db).unwrap();
    crate::approval::initialize(&db).unwrap();
    let decider: String = db
        .query_row(
            "SELECT decider FROM decisions WHERE approval_id='old'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        serde_json::from_str::<crate::approval::DecisionAuthority>(&decider).unwrap(),
        crate::approval::APPROVAL_CHANNEL_DECIDER
    );
    // The insert is positional: a writer that names no decider fails instead of defaulting.
    assert!(db
        .execute(
            "INSERT INTO decisions VALUES('new','r','s',1,'t','\"deny\"','{}')",
            []
        )
        .is_err());
}

#[test]
fn nothing_but_an_admitted_approve_request_records_a_decision() {
    let mut f = fixture();
    let _ = pending_decision(&mut f);
    assert_eq!(decision_count(&f), 0, "parking decided");
    let native = binding(&f.service.journal.lock().unwrap().db, "session-1", 1).unwrap();
    let expired = f
        .service
        .journal
        .lock()
        .unwrap()
        .expire_native_pending(&native, 170)
        .unwrap();
    assert_eq!(expired.len(), 1);
    assert_eq!(native_state(&f, &expired[0].approval_id), "expired");
    assert_eq!(decision_count(&f), 0, "expiry decided");

    let mut decided = fixture();
    let call = pending_decision(&mut decided);
    decided
        .service
        .native_approval(peer(), APPROVAL_PROOF, call)
        .unwrap();
    assert_eq!(decision_count(&decided), 1);
    let orphans: i64 = decided.service.journal.lock().unwrap().db.query_row("SELECT COUNT(*) FROM decisions d WHERE NOT EXISTS(SELECT 1 FROM requests r WHERE r.request_id=d.request_id AND json_extract(r.reply,'$.receipt.authorization.state')='allowed')",[],|r|r.get(0)).unwrap();
    assert_eq!(orphans, 0);
}

fn set_notify(f: &Fixture, notify: &[&str]) {
    let db = &f.service.journal.lock().unwrap().db;
    let body: String = db
        .query_row("SELECT body FROM configuration", [], |r| r.get(0))
        .unwrap();
    let mut configuration: OwnerConfig = serde_json::from_str(&body).unwrap();
    configuration.approval = Some(crate::approval::ApprovalPolicy {
        notify: notify.iter().map(|s| s.to_string()).collect(),
        ..Default::default()
    });
    configuration.validate().unwrap();
    db.execute(
        "UPDATE configuration SET body=?1",
        [serde_json::to_string(&configuration).unwrap()],
    )
    .unwrap();
}
fn parked(f: &Fixture) -> crate::approval::NativePending {
    let record: String = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row("SELECT record FROM native_pending", [], |r| r.get(0))
        .unwrap();
    serde_json::from_str(&record).unwrap()
}
fn notices(f: &Fixture) -> Vec<(String, String)> {
    let db = &f.service.journal.lock().unwrap().db;
    let mut statement = db
        .prepare("SELECT address,outcome FROM native_notices ORDER BY address")
        .unwrap();
    let rows = statement
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    rows
}

#[test]
fn a_parked_request_sends_only_a_pointer_and_only_to_listed_addresses() {
    let mut token = [0u8; 16];
    getrandom::fill(&mut token).unwrap();
    let token = hex::encode(token);
    let mut f = fixture();
    set_notify(&f, &["orchestrator@node"]);
    let call = pending_decision_titled(&mut f, &format!("tool title {token}"));
    let pending = parked(&f);
    assert!(
        pending.raw.to_string().contains(&token),
        "token not planted"
    );
    let mut sent = Vec::new();
    crate::approval::notify_pending(
        &f.service.journal.lock().unwrap().db,
        &pending,
        &mut |to, text, key| {
            sent.push((to.to_owned(), text.to_owned(), key.to_owned()));
            crate::approval::NoticeOutcome::Sent
        },
    )
    .unwrap();
    assert_eq!(sent.len(), 1);
    let (to, text, key) = &sent[0];
    assert_eq!(to, "orchestrator@node");
    assert_eq!(key.len(), 64);
    for required in [
        format!("session={}", pending.binding.identity.session_id),
        format!("generation={}", pending.binding.identity.generation),
        format!("approval_id={}", pending.approval_id),
        format!("expires_at={}", pending.expires_at),
    ] {
        assert!(text.contains(&required), "{required} missing: {text}");
    }
    assert!(!text.contains(&token), "tool title leaked: {text}");
    assert!(!text.contains(&pending.operation_digest));
    let words: Vec<&str> = text
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '@'))
        .collect();
    for option in &pending.options {
        assert!(!words.contains(&option.option_id.as_str()), "{text}");
    }
    for shape in ["approve", "option_id", "allow_once", "\"verb\""] {
        assert!(!text.contains(shape), "{shape} in {text}");
    }
    assert_eq!(
        notices(&f),
        vec![("orchestrator@node".into(), "sent".into())]
    );
    assert_eq!(native_state(&f, &call.confirmation.approval_id), "pending");
    // The same request observed again is not announced again.
    crate::approval::notify_pending(
        &f.service.journal.lock().unwrap().db,
        &pending,
        &mut |to, text, key| {
            sent.push((to.to_owned(), text.to_owned(), key.to_owned()));
            crate::approval::NoticeOutcome::Sent
        },
    )
    .unwrap();
    assert_eq!(sent.len(), 1);
}

#[test]
fn a_failed_or_unconfigured_notification_never_changes_the_parked_request() {
    let mut f = fixture();
    set_notify(&f, &["a@node", "b@node"]);
    let call = pending_decision(&mut f);
    let pending = parked(&f);
    let mut outcomes = vec![
        crate::approval::NoticeOutcome::NotConfigured,
        crate::approval::NoticeOutcome::BusUnavailable,
    ]
    .into_iter();
    crate::approval::notify_pending(
        &f.service.journal.lock().unwrap().db,
        &pending,
        &mut |_, _, _| outcomes.next().unwrap(),
    )
    .unwrap();
    assert_eq!(
        notices(&f),
        vec![
            ("a@node".into(), "not_configured".into()),
            ("b@node".into(), "bus_unavailable".into())
        ]
    );
    assert_eq!(native_state(&f, &call.confirmation.approval_id), "pending");
    assert_eq!(decision_count(&f), 0);
    assert_eq!(
        crate::runtime_process::notice_via(None, "a@node", "text", "key"),
        crate::approval::NoticeOutcome::NotConfigured
    );
}

#[test]
fn with_no_notify_list_nothing_is_sent() {
    let mut f = fixture();
    let _ = pending_decision(&mut f);
    let pending = parked(&f);
    let mut sends = 0;
    crate::approval::notify_pending(
        &f.service.journal.lock().unwrap().db,
        &pending,
        &mut |_, _, _| {
            sends += 1;
            crate::approval::NoticeOutcome::Sent
        },
    )
    .unwrap();
    assert_eq!(sends, 0);
    assert!(notices(&f).is_empty());
    // Positive control: the same fixture with one address listed sends once.
    set_notify(&f, &["a@node"]);
    crate::approval::notify_pending(
        &f.service.journal.lock().unwrap().db,
        &pending,
        &mut |_, _, _| {
            sends += 1;
            crate::approval::NoticeOutcome::Sent
        },
    )
    .unwrap();
    assert_eq!(sends, 1);
}

#[test]
fn lc1_list_returns_status_reports_and_writes_nothing() {
    let f = fixture_with_turn_budget_in(false, i64::MAX, Some(4), None);
    {
        let j = f.service.journal.lock().unwrap();
        let resolved: String =
            j.db.query_row("SELECT resolved FROM admissions WHERE id=1", [], |r| {
                r.get(0)
            })
            .unwrap();
        for (aid, sid, state) in [
            (200i64, "session-2", "failed"),
            (201, "session-3", "unknown"),
            (202, "session-4", "stopped"),
        ] {
            j.db.execute(
                "INSERT INTO sessions(id,team_id,generation,active_turn,state,profile_id) VALUES(?1,'team',1,NULL,?2,'safe')",
                rusqlite::params![sid, state],
            )
            .unwrap();
            j.db.execute(
                "INSERT INTO admissions(id,principal,request_id,verb,target,policy_revision,payload,resolved,session_id) VALUES(?1,'worker',?2,'\"dispatch\"','{\"kind\":\"team\",\"team_id\":\"team\"}','1','{}',?4,?3)",
                rusqlite::params![aid, format!("req-{sid}"), sid, &resolved],
            )
            .unwrap();
            j.db.execute(
                "INSERT INTO session_delegations(principal,session_id,generation,verb,team_id,profile_id,policy_revision,dispatch_admission) VALUES('worker',?1,1,'\"status\"','team','safe',1,?2)",
                rusqlite::params![sid, aid],
            )
            .unwrap();
        }
        j.db.execute(
            "INSERT INTO pre_launch_failures(admission_id,code,observed_at) VALUES(200,'\"invalid_configuration\"',101)",
            [],
        )
        .unwrap();
    }
    let counts = |db: &rusqlite::Connection| -> (i64, i64, i64) {
        (
            db.query_row("SELECT COUNT(*) FROM requests", [], |r| r.get(0))
                .unwrap(),
            db.query_row("SELECT COUNT(*) FROM admissions", [], |r| r.get(0))
                .unwrap(),
            db.query_row("SELECT COUNT(*) FROM audit", [], |r| r.get(0))
                .unwrap(),
        )
    };
    let before = counts(&f.service.journal.lock().unwrap().db);
    let mut last_reply = None;
    for i in 0..100 {
        let reply = f
            .service
            .lifecycle(
                peer(),
                ControlRequest {
                    version: crate::protocol::CONTROL_VERSION,
                    request_id: format!("list-{i}"),
                    target: None,
                    action: Action::List(crate::protocol::ListArgs { max_sessions: 256 }),
                    deadline: None,
                },
                105,
            )
            .unwrap();
        last_reply = Some(reply);
    }
    let after = counts(&f.service.journal.lock().unwrap().db);
    assert_eq!(before, after, "list must not write to journal");

    let reply = last_reply.unwrap();
    let list = reply.list.as_ref().unwrap();
    assert!(!list.truncated);
    assert_eq!(list.observed_at, 105);
    let ids: Vec<&str> = list
        .sessions
        .iter()
        .map(|s| s.status.session_id.as_str())
        .collect();
    assert_eq!(
        ids,
        vec!["session-4", "session-3", "session-2", "session-1"]
    );
    let j = f.service.journal.lock().unwrap();
    for s in &list.sessions {
        let (mut expected_status, _) = crate::execution::journal_reports(
            &j.db,
            &Target::Session {
                session_id: s.status.session_id.clone(),
            },
            105,
        )
        .unwrap();
        assert_eq!(expected_status.trust_profile, Some(TrustProfile::Safe));
        expected_status.trust_profile = None;
        assert_eq!(s.status, expected_status);
    }
    let s2 = list
        .sessions
        .iter()
        .find(|s| s.status.session_id == "session-2")
        .unwrap();
    assert_eq!(
        s2.pre_launch_failure,
        Some(crate::control::PreLaunchFailure::Failed {
            admission_id: 200,
            code: ErrorCode::InvalidConfiguration,
            submission: crate::control::PreLaunchSubmission::NotAttempted,
            detail: None,
        })
    );
    let raw = serde_json::to_string(&reply).unwrap();
    assert!(
        !raw.contains("initial brief"),
        "brief must not appear in list reply"
    );
}

#[test]
fn lc2_list_filters_by_status_and_dispatch_grants_and_uid() {
    let f = fixture_with_turn_budget_in(false, i64::MAX, Some(4), None);
    {
        let mut cfg = f.configuration.control.clone();
        let mut t_no_status = cfg.defaults[0].clone();
        t_no_status.team_id = "team-no-status".into();
        let mut t_no_dispatch = cfg.defaults[0].clone();
        t_no_dispatch.team_id = "team-no-dispatch".into();
        cfg.defaults.push(t_no_status);
        cfg.defaults.push(t_no_dispatch);
        cfg.grants.push(Grant {
            principal: "worker".into(),
            verb: Verb::Status,
            target: GrantTarget::Team {
                team_id: "team".into(),
            },
        });
        cfg.grants.push(Grant {
            principal: "worker".into(),
            verb: Verb::Dispatch,
            target: GrantTarget::Team {
                team_id: "team-no-status".into(),
            },
        });
        cfg.grants.push(Grant {
            principal: "worker".into(),
            verb: Verb::Status,
            target: GrantTarget::Team {
                team_id: "team-no-dispatch".into(),
            },
        });
        let j = f.service.journal.lock().unwrap();
        j.db.execute(
            "UPDATE configuration SET body=?1",
            [serde_json::to_string(&cfg).unwrap()],
        )
        .unwrap();
        let resolved: String =
            j.db.query_row("SELECT resolved FROM admissions WHERE id=1", [], |r| {
                r.get(0)
            })
            .unwrap();
        // Team status grant alone (without session delegation or session grant) must NOT list or allow status.
        j.db.execute(
            "INSERT INTO sessions(id,team_id,generation,active_turn,state,profile_id) VALUES('session-team-only','team-no-dispatch',1,NULL,'running','safe')",
            [],
        )
        .unwrap();
        j.db.execute(
            "INSERT INTO admissions(id,principal,request_id,verb,target,policy_revision,payload,resolved,session_id) VALUES(210,'worker','d-team-only','\"dispatch\"','{\"kind\":\"team\",\"team_id\":\"team-no-dispatch\"}','1','{}',?1,'session-team-only')",
            [&resolved],
        )
        .unwrap();
    }

    let reply = f
        .service
        .lifecycle(
            peer(),
            ControlRequest {
                version: crate::protocol::CONTROL_VERSION,
                request_id: "list-filtered".into(),
                target: None,
                action: Action::List(crate::protocol::ListArgs { max_sessions: 256 }),
                deadline: None,
            },
            105,
        )
        .unwrap();
    let list = reply.list.unwrap();
    let session_ids: Vec<&str> = list
        .sessions
        .iter()
        .map(|s| s.status.session_id.as_str())
        .collect();
    assert_eq!(session_ids, vec!["session-1"]);
    let template_teams: Vec<&str> = list.templates.iter().map(|t| t.team_id.as_str()).collect();
    assert_eq!(template_teams, vec!["team", "team-no-status"]);

    // List/status parity: session-1 is allowed by status, session-team-only is denied.
    let status_ok = f
        .service
        .lifecycle(
            peer(),
            ControlRequest {
                version: crate::protocol::CONTROL_VERSION,
                request_id: "parity-ok".into(),
                target: Some(Target::Session {
                    session_id: "session-1".into(),
                }),
                action: Action::Status(crate::protocol::ReadArgs {
                    max_events: 10,
                    max_text_bytes: 1024,
                }),
                deadline: None,
            },
            105,
        )
        .unwrap();
    assert!(matches!(
        status_ok.receipt.authorization,
        crate::protocol::Authorization::Allowed { .. }
    ));
    let status_denied = f
        .service
        .lifecycle(
            peer(),
            ControlRequest {
                version: crate::protocol::CONTROL_VERSION,
                request_id: "parity-denied".into(),
                target: Some(Target::Session {
                    session_id: "session-team-only".into(),
                }),
                action: Action::Status(crate::protocol::ReadArgs {
                    max_events: 10,
                    max_text_bytes: 1024,
                }),
                deadline: None,
            },
            105,
        )
        .unwrap();
    assert!(matches!(
        status_denied.receipt.authorization,
        crate::protocol::Authorization::Denied { ref code } if code == "grant_denied"
    ));

    let wrong_uid = PeerWitness {
        uid: xmsg::client::current_uid() + 1,
        pid: None,
    };
    let err = f
        .service
        .lifecycle(
            wrong_uid,
            ControlRequest {
                version: crate::protocol::CONTROL_VERSION,
                request_id: "list-wrong-uid".into(),
                target: None,
                action: Action::List(crate::protocol::ListArgs { max_sessions: 256 }),
                deadline: None,
            },
            105,
        )
        .unwrap_err();
    assert_eq!(err, ErrorCode::PeerUid);
}

#[test]
fn lc10_list_reply_matches_vector_and_rejects_extra_field() {
    let f = fixture_with_turn_budget_in(false, i64::MAX, Some(4), None);
    stabilize_wire_template(&f);
    let reply = f
        .service
        .lifecycle(
            peer(),
            ControlRequest {
                version: crate::protocol::CONTROL_VERSION,
                request_id: "vec-list-1".into(),
                target: None,
                action: Action::List(crate::protocol::ListArgs { max_sessions: 64 }),
                deadline: None,
            },
            105,
        )
        .unwrap();
    let actual = serde_json::to_string_pretty(&reply).unwrap() + "\n";
    let expected = include_str!("../../../tests/vectors/executor-lifecycle/v1/list_reply.json");
    assert_eq!(actual, expected);

    let extra =
        include_str!("../../../tests/vectors/executor-lifecycle/v1/list_reply_extra_field.json");
    assert!(serde_json::from_str::<crate::control::ControlReply>(extra).is_err());
}

pub(crate) fn stabilize_wire_template(f: &Fixture) {
    let mut configuration = f.configuration.control.clone();
    configuration.defaults[0]
        .resolved
        .qualification
        .effective_config_digest = "a".repeat(64);
    configuration.grants.push(Grant {
        principal: "worker".into(),
        verb: Verb::Stop,
        target: GrantTarget::Session {
            session_id: "session-1".into(),
            generation: 1,
        },
    });
    let mut journal = f.service.journal.lock().unwrap();
    journal.runtime_policy = None;
    journal
        .db
        .execute(
            "UPDATE configuration SET body=?1",
            [serde_json::to_string(&configuration).unwrap()],
        )
        .unwrap();
}

#[test]
fn lc5_template_identity_fences_admission_and_launch() {
    let f = fixture();
    let original = &f.configuration.control;
    let reply = f
        .service
        .lifecycle(
            peer(),
            ControlRequest {
                version: crate::protocol::CONTROL_VERSION,
                request_id: "identity-list".into(),
                target: None,
                action: Action::List(crate::protocol::ListArgs { max_sessions: 64 }),
                deadline: None,
            },
            105,
        )
        .unwrap();
    let summary = reply.list.unwrap().templates.remove(0);
    assert_eq!(summary.profile_id, "safe");
    assert_eq!(summary.policy_revision, "1");
    let request = |id: &str| {
        let mut req = ControlRequest::dispatch(id.into(), "frozen dispatch".into());
        req.target = Some(Target::Team {
            team_id: "team".into(),
        });
        let Action::Dispatch(args) = &mut req.action else {
            unreachable!()
        };
        args.requested.template_identity = Some(summary.template_identity.clone());
        req
    };
    let install = |cfg: &OwnerConfig| {
        let j = f.service.journal.lock().unwrap();
        j.db.execute(
            "UPDATE configuration SET body=?1",
            [serde_json::to_string(cfg).unwrap()],
        )
        .unwrap();
    };
    type PolicyMutation = (&'static str, fn(&mut OwnerConfig));
    let mutations: [PolicyMutation; 6] = [
        ("revision", |cfg| cfg.revision += 1),
        ("repo", |cfg| {
            cfg.defaults[0].resolved.workspace.repo_identity = "other".into()
        }),
        ("base", |cfg| {
            cfg.defaults[0].resolved.workspace.base_revision = "c".repeat(40)
        }),
        ("harness", |cfg| {
            cfg.profiles[0].harness = Harness::Codex;
            cfg.defaults[0].resolved.harness = Harness::Codex;
        }),
        ("model", |cfg| {
            cfg.defaults[0].resolved.model.name = "other".into()
        }),
        ("profile", |cfg| cfg.profiles[0].revision = "2".into()),
    ];
    for (field, mutate) in mutations {
        let mut changed = original.clone();
        mutate(&mut changed);
        install(&changed);
        let reply = f.service.lifecycle(peer(), request(field), 105).unwrap();
        assert!(
            matches!(
                reply.receipt.authorization,
                crate::protocol::Authorization::Denied { ref code } if code == "stale_generation"
            ),
            "{field}: {:?}",
            reply.receipt
        );
        assert_eq!(
            reply.receipt.admission,
            crate::protocol::Admission::NotAdmitted
        );
    }
    install(original);
    let eligible = request("identity-matches");
    let reply = f.service.lifecycle(peer(), eligible.clone(), 105).unwrap();
    let dispatch = reply.dispatch.unwrap();
    let admission_id: i64 = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row(
            "SELECT id FROM admissions WHERE session_id=?1",
            [dispatch.session_id],
            |row| row.get(0),
        )
        .unwrap();
    let mut changed = original.clone();
    changed.defaults[0].resolved.workspace.base_revision = "d".repeat(40);
    install(&changed);
    let replay = f.service.lifecycle(peer(), eligible, 106).unwrap();
    assert!(replay.replayed);
    let mut journal = f.service.journal.lock().unwrap();
    assert!(matches!(
        journal.reserve_launch(admission_id, 106),
        Err(ErrorCode::StaleGeneration)
    ));
    let rows: i64 = journal
        .db
        .query_row("SELECT count(*) FROM admissions", [], |row| row.get(0))
        .unwrap();
    assert_eq!(
        rows, 2,
        "only the initial launch and one matching dispatch were admitted"
    );
}

#[test]
fn lc10_command_replies_match_real_wire_vectors() {
    let f = fixture();
    stabilize_wire_template(&f);
    let stale = ControlRequest {
        version: crate::protocol::CONTROL_VERSION,
        request_id: "vec-stale-stop".into(),
        target: Some(Target::Execution {
            session_id: "session-1".into(),
            generation: 2,
        }),
        action: Action::Stop(Default::default()),
        deadline: None,
    };
    let dispatch = |id: &str| {
        let mut request = ControlRequest::dispatch(id.into(), "frozen brief".into());
        request.target = Some(Target::Team {
            team_id: "team".into(),
        });
        request
    };
    let admitted = f
        .service
        .lifecycle(peer(), dispatch("vec-dispatch-ok"), 105)
        .unwrap();
    assert!(matches!(
        admitted.receipt.admission,
        crate::protocol::Admission::Durable { .. }
    ));
    let actual =
        serde_json::to_string(&crate::unix::WireReply::Ok { result: admitted }).unwrap() + "\n";
    assert_eq!(
        actual,
        include_str!("../../../tests/vectors/executor-lifecycle/v1/dispatch_admitted_reply.json")
    );
    let stop = ControlRequest {
        request_id: "vec-stop-ok".into(),
        target: Some(Target::Execution {
            session_id: "session-1".into(),
            generation: 1,
        }),
        ..stale.clone()
    };
    let admitted = f.service.lifecycle(peer(), stop, 105).unwrap();
    assert!(matches!(
        admitted.receipt.admission,
        crate::protocol::Admission::Durable { .. }
    ));
    let actual =
        serde_json::to_string(&crate::unix::WireReply::Ok { result: admitted }).unwrap() + "\n";
    assert_eq!(
        actual,
        include_str!("../../../tests/vectors/executor-lifecycle/v1/stop_admitted_reply.json")
    );
    let mut mismatch = dispatch("vec-harness-mismatch");
    let Action::Dispatch(args) = &mut mismatch.action else {
        unreachable!()
    };
    args.requested.harness = Some(Harness::Codex);
    let cases = [
        (stale, "stale_generation", include_str!("../../../tests/vectors/executor-lifecycle/v1/stop_stale_generation_reply.json")),
        (mismatch, "invalid_configuration", include_str!("../../../tests/vectors/executor-lifecycle/v1/dispatch_invalid_configuration_reply.json")),
        (dispatch("vec-grant-denied"), "grant_denied", include_str!("../../../tests/vectors/executor-lifecycle/v1/dispatch_grant_denied_reply.json")),
    ];
    for (request, code, expected) in cases {
        if code == "grant_denied" {
            let mut configuration = f.configuration.control.clone();
            configuration.grants.clear();
            let journal = f.service.journal.lock().unwrap();
            journal
                .db
                .execute("UPDATE sessions SET state='ended'", [])
                .unwrap();
            journal
                .db
                .execute(
                    "UPDATE configuration SET body=?1",
                    [serde_json::to_string(&configuration).unwrap()],
                )
                .unwrap();
        }
        let result = f.service.lifecycle(peer(), request, 105).unwrap();
        assert!(matches!(result.receipt.authorization,
            crate::protocol::Authorization::Denied { code: ref actual } if actual == code
        ));
        assert_eq!(
            result.receipt.admission,
            crate::protocol::Admission::NotAdmitted
        );
        let actual = serde_json::to_string(&crate::unix::WireReply::Ok { result }).unwrap() + "\n";
        assert_eq!(actual, expected, "{code}");
    }
    let extra = String::from(include_str!(
        "../../../tests/vectors/executor-lifecycle/v1/dispatch_grant_denied_reply.json"
    ))
    .replacen('{', "{\"extra\":true,", 1);
    assert!(
        serde_json::from_str::<crate::unix::WireReply<crate::control::ControlReply>>(&extra)
            .is_err()
    );
}

#[test]
fn u2_list_carries_coarse_pending_approval_and_clears_on_expiry_or_decide() {
    // The approval stall is reported at park time only with no input wait.
    let mut f = fixture_with_control(false, i64::MAX, Some(16), None, None, &mut |control| {
        control.stall_notice_limits.input_wait_secs = 0;
    });
    let secret = "ghp_secret1234567890";
    let call = pending_decision_titled(
        &mut f,
        &format!("Bash: curl -H 'Authorization: Bearer {secret}'"),
    );
    let pending = parked(&f);
    let reply = f
        .service
        .lifecycle(
            peer(),
            ControlRequest {
                version: crate::protocol::CONTROL_VERSION,
                request_id: "u2-list-1".into(),
                target: None,
                action: Action::List(crate::protocol::ListArgs { max_sessions: 64 }),
                deadline: None,
            },
            110,
        )
        .unwrap();
    let list = reply.list.as_ref().unwrap();
    assert_eq!(list.sessions.len(), 1);
    let att = &list.sessions[0].status.attention;
    assert_eq!(att.state, crate::protocol::AttentionState::AwaitingApproval);
    assert_eq!(
        att.stall.as_ref().unwrap().reason,
        crate::teammate_stall::Reason::AwaitingApproval
    );
    assert_eq!(
        att.pending_approval,
        Some(crate::protocol::PendingApprovalSummary {
            tool_label: "permission".into(),
            expires_at: pending.expires_at,
            approval_ref: Some(pending.approval_id.clone()),
            action: None,
        })
    );
    let raw = serde_json::to_string(&reply).unwrap();
    assert!(!raw.contains(&pending.operation_digest));
    assert!(!raw.contains("allow_once"));
    assert!(!raw.contains(secret), "raw title leaked into list: {raw}");

    let status_reply = f
        .service
        .lifecycle(
            peer(),
            ControlRequest {
                version: crate::protocol::CONTROL_VERSION,
                request_id: "u2-status-1".into(),
                target: Some(Target::Execution {
                    session_id: "session-1".into(),
                    generation: 1,
                }),
                action: Action::Status(crate::protocol::ReadArgs {
                    max_events: 16,
                    max_text_bytes: 1024,
                }),
                deadline: None,
            },
            110,
        )
        .unwrap();
    let status_raw = serde_json::to_string(&status_reply).unwrap();
    assert!(
        !status_raw.contains(secret),
        "raw title leaked into status: {status_raw}"
    );
    assert_eq!(
        status_reply
            .status
            .as_ref()
            .unwrap()
            .attention
            .pending_approval,
        Some(crate::protocol::PendingApprovalSummary {
            tool_label: "permission".into(),
            expires_at: pending.expires_at,
            approval_ref: Some(pending.approval_id.clone()),
            action: None,
        })
    );

    // Known ACP ToolKind ("execute") maps to "execute"; unknown kind falls back to "permission".
    {
        let j = f.service.journal.lock().unwrap();
        let mut p2 = pending.clone();
        p2.raw = serde_json::json!({
            "sessionId": "native",
            "toolCall": {
                "toolCallId": "tool",
                "kind": "execute",
                "title": format!("Bash: curl -H 'Authorization: Bearer {secret}'")
            }
        });
        j.db.execute(
            "UPDATE native_pending SET record=?1 WHERE approval_id=?2",
            [
                serde_json::to_string(&p2).unwrap(),
                pending.approval_id.clone(),
            ],
        )
        .unwrap();
    }
    let exec_reply = f
        .service
        .lifecycle(
            peer(),
            ControlRequest {
                version: crate::protocol::CONTROL_VERSION,
                request_id: "u2-list-kind-exec".into(),
                target: None,
                action: Action::List(crate::protocol::ListArgs { max_sessions: 64 }),
                deadline: None,
            },
            110,
        )
        .unwrap();
    assert_eq!(
        exec_reply.list.as_ref().unwrap().sessions[0]
            .status
            .attention
            .pending_approval,
        Some(crate::protocol::PendingApprovalSummary {
            tool_label: "execute".into(),
            expires_at: pending.expires_at,
            approval_ref: Some(pending.approval_id.clone()),
            action: None,
        })
    );
    assert!(!serde_json::to_string(&exec_reply).unwrap().contains(secret));

    // Past expiry -> pending_approval cleared and state != AwaitingApproval.
    let expired = f
        .service
        .lifecycle(
            peer(),
            ControlRequest {
                version: crate::protocol::CONTROL_VERSION,
                request_id: "u2-list-2".into(),
                target: None,
                action: Action::List(crate::protocol::ListArgs { max_sessions: 64 }),
                deadline: None,
            },
            pending.expires_at,
        )
        .unwrap();
    let exp_att = &expired.list.as_ref().unwrap().sessions[0].status.attention;
    assert_ne!(
        exp_att.state,
        crate::protocol::AttentionState::AwaitingApproval
    );
    assert_eq!(exp_att.pending_approval, None);
    assert!(exp_att.stall.is_none());

    // Decide clears pending_approval.
    f.service
        .native_approval(peer(), APPROVAL_PROOF, call)
        .unwrap();
    let decided = f
        .service
        .lifecycle(
            peer(),
            ControlRequest {
                version: crate::protocol::CONTROL_VERSION,
                request_id: "u2-list-3".into(),
                target: None,
                action: Action::List(crate::protocol::ListArgs { max_sessions: 64 }),
                deadline: None,
            },
            112,
        )
        .unwrap();
    let dec_att = &decided.list.as_ref().unwrap().sessions[0].status.attention;
    assert_ne!(
        dec_att.state,
        crate::protocol::AttentionState::AwaitingApproval
    );
    assert_eq!(dec_att.pending_approval, None);
}

#[test]
fn lc10_list_reply_with_observe_drops_matches_its_vector() {
    let f = fixture_with_turn_budget_in(false, i64::MAX, Some(4), None);
    stabilize_wire_template(&f);
    f.service
        .journal
        .lock()
        .unwrap()
        .db
        .execute("INSERT INTO observe_drops VALUES('session-1',1,3,104)", [])
        .unwrap();
    let reply = f
        .service
        .lifecycle(
            peer(),
            ControlRequest {
                version: crate::protocol::CONTROL_VERSION,
                request_id: "vec-list-1".into(),
                target: None,
                action: Action::List(crate::protocol::ListArgs { max_sessions: 64 }),
                deadline: None,
            },
            105,
        )
        .unwrap();
    let actual = serde_json::to_string_pretty(&reply).unwrap() + "\n";
    let expected =
        include_str!("../../../tests/vectors/executor-lifecycle/v1/list_reply_observe_drops.json");
    assert_eq!(actual, expected);
}

#[test]
fn lc10_list_reply_with_owner_onboarding_matches_its_vector_and_clears() {
    let f = fixture_with_turn_budget_in(false, i64::MAX, Some(4), None);
    stabilize_wire_template(&f);
    let list = |id: &str| {
        f.service
            .lifecycle(
                peer(),
                ControlRequest {
                    version: crate::protocol::CONTROL_VERSION,
                    request_id: id.into(),
                    target: None,
                    action: Action::List(crate::protocol::ListArgs { max_sessions: 64 }),
                    deadline: None,
                },
                105,
            )
            .unwrap()
    };
    let identity = binding(&f.service.journal.lock().unwrap().db, "session-1", 1)
        .unwrap()
        .identity;
    let set = |screen| {
        f.service
            .journal
            .lock()
            .unwrap()
            .set_terminal_onboarding(&identity, screen)
            .unwrap()
    };
    let blocked = |id: &str| list(id).list.unwrap().sessions[0].status.attention.blocked;
    assert_eq!(blocked("vec-list-0"), None);
    set(Some(crate::protocol::OnboardingScreen::Theme));
    set(Some(crate::protocol::OnboardingScreen::Terms));
    let actual = serde_json::to_string_pretty(&list("vec-list-1")).unwrap() + "\n";
    let expected = include_str!(
        "../../../tests/vectors/executor-lifecycle/v1/list_reply_owner_onboarding.json"
    );
    assert_eq!(actual, expected);
    // Another generation's identity neither records nor clears this one.
    let mut other = identity.clone();
    other.generation = 2;
    f.service
        .journal
        .lock()
        .unwrap()
        .set_terminal_onboarding(&other, None)
        .unwrap();
    assert!(blocked("vec-list-2").is_some());
    set(None);
    assert_eq!(blocked("vec-list-3"), None);
}

#[test]
fn lc10_list_reply_with_a_startup_failure_matches_its_vector() {
    let f = fixture_with_turn_budget_in(false, i64::MAX, Some(4), None);
    stabilize_wire_template(&f);
    let failure = crate::protocol::StartupFailure {
        code: crate::protocol::StartupFailureCode::StartupTimeout,
        exit_status: None,
        phase: Some(crate::protocol::StartupPhase::SessionNew),
        timeout_ms: 30_000,
        elapsed_ms: 30_004,
        local_log: true,
        reason: None,
    };
    f.service
        .journal
        .lock()
        .unwrap()
        .db
        .execute(
            "INSERT INTO startup_failures VALUES('session-1',1,?1)",
            [serde_json::to_string(&failure).unwrap()],
        )
        .unwrap();
    let reply = f
        .service
        .lifecycle(
            peer(),
            ControlRequest {
                version: crate::protocol::CONTROL_VERSION,
                request_id: "vec-list-1".into(),
                target: None,
                action: Action::List(crate::protocol::ListArgs { max_sessions: 64 }),
                deadline: None,
            },
            105,
        )
        .unwrap();
    let actual = serde_json::to_string_pretty(&reply).unwrap() + "\n";
    let expected = include_str!(
        "../../../tests/vectors/executor-lifecycle/v1/list_reply_startup_failure.json"
    );
    assert_eq!(actual, expected);
    // A row this build cannot read drops out of status instead of failing the list.
    f.service
        .journal
        .lock()
        .unwrap()
        .db
        .execute(
            "UPDATE startup_failures SET failure='{\"stderr_tail\":\"older shape\"}'",
            [],
        )
        .unwrap();
    let reply = f
        .service
        .lifecycle(
            peer(),
            ControlRequest {
                version: crate::protocol::CONTROL_VERSION,
                request_id: "vec-list-2".into(),
                target: None,
                action: Action::List(crate::protocol::ListArgs { max_sessions: 64 }),
                deadline: None,
            },
            105,
        )
        .unwrap();
    assert!(reply.list.unwrap().sessions[0]
        .status
        .startup_failure
        .is_none());
}

#[test]
fn mission_control_approval_decision_keeps_carrier_in_journal_and_status() {
    let mut f = fixture();
    let pending = pending_decision(&mut f);
    let carrier = serde_json::json!({
        "kind": "mission_control",
        "issuer": "https://identity.example.test",
        "subject": "approval-subject",
        "actor": "owner-admin",
    });
    let mut wire = serde_json::to_value(&pending).unwrap();
    wire["carrier"] = carrier.clone();
    let call: crate::approval::ApprovalChannelDecisionCall =
        serde_json::from_value(wire.clone()).expect("approval wire must accept typed carrier");
    assert!(f
        .service
        .native_approval(peer(), OWNER, call.clone())
        .is_err());
    let mut malformed = wire.clone();
    malformed["carrier"]["subject"] = serde_json::json!("");
    let malformed = serde_json::from_value(malformed).unwrap();
    assert!(matches!(
        f.service.native_approval(peer(), APPROVAL_PROOF, malformed),
        Err(ErrorCode::MalformedFrame)
    ));
    assert_eq!(decision_count(&f), 0);

    f.service
        .native_approval(peer(), APPROVAL_PROOF, call.clone())
        .unwrap();
    let replay = f
        .service
        .native_approval(peer(), APPROVAL_PROOF, call.clone())
        .unwrap();
    assert!(replay.replayed);
    wire["carrier"]["actor"] = serde_json::json!("different-principal");
    let other = serde_json::from_value(wire).unwrap();
    assert!(f
        .service
        .native_approval(peer(), APPROVAL_PROOF, other)
        .is_err());

    let decider =
        serde_json::json!({"kind":"approval_channel","door":"approval_channel","carrier":carrier});
    let journal = f.service.journal.lock().unwrap();
    let (recorded, audit_principal, asserted_actor): (String, String, String) = journal.db.query_row(
        "SELECT (SELECT decider FROM decisions WHERE approval_id=?1),
                (SELECT principal FROM audit WHERE request_id=?1 AND event='native_decision_recorded'),
                (SELECT carrier_asserted_actor FROM audit WHERE request_id=?1 AND event='native_decision_recorded')",
        [&pending.confirmation.approval_id], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    ).unwrap();
    // The shared decision recorder keeps the carrier in the stored call as well as the decider.
    let payload: String = journal
        .db
        .query_row(
            "SELECT payload FROM decisions WHERE approval_id=?1",
            [&pending.confirmation.approval_id],
            |row| row.get(0),
        )
        .unwrap();
    drop(journal);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&payload).unwrap()["carrier"],
        carrier
    );
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&recorded).unwrap(),
        decider
    );
    assert_eq!(audit_principal, "approval-channel");
    assert_eq!(asserted_actor, "owner-admin");
    assert_eq!(
        serde_json::to_value(
            attention_status(&f)
                .attention
                .last_decision
                .unwrap()
                .decider
        )
        .unwrap(),
        decider
    );

    // Simulate a decision and replay key written before the channel rename.
    let mut legacy = decider.clone();
    legacy["kind"] = serde_json::json!("human");
    legacy["door"] = serde_json::json!("human");
    {
        let journal = f.service.journal.lock().unwrap();
        journal
            .db
            .execute(
                "UPDATE decisions SET decider=?1 WHERE approval_id=?2",
                rusqlite::params![legacy.to_string(), pending.confirmation.approval_id],
            )
            .unwrap();
        journal
            .db
            .execute(
                "UPDATE requests SET principal='human-channel' WHERE request_id=?1",
                [&call.request.request_id],
            )
            .unwrap();
    }
    assert_eq!(
        serde_json::to_value(
            attention_status(&f)
                .attention
                .last_decision
                .unwrap()
                .decider
        )
        .unwrap(),
        decider
    );
    assert!(
        f.service
            .native_approval(peer(), APPROVAL_PROOF, call)
            .unwrap()
            .replayed
    );
    assert_eq!(decision_count(&f), 1);
}

#[test]
fn mission_control_approval_channel_refuses_oversize_control_and_format_fields() {
    let mut f = fixture();
    let pending = pending_decision(&mut f);
    let mut wire = serde_json::to_value(pending).unwrap();
    let carrier = serde_json::json!({
        "kind":"mission_control", "issuer":"https://identity.example.test",
        "subject":"approval-subject", "actor":"principal"
    });
    for (field, limit) in [("issuer", 2048), ("subject", 512), ("actor", 512)] {
        for bad in [
            "x".repeat(limit + 1),
            "x\u{0007}".to_owned(),
            "x\u{202e}".to_owned(),
            "x\u{200d}".to_owned(),
        ] {
            wire["carrier"] = carrier.clone();
            wire["carrier"][field] = serde_json::json!(bad);
            let call = serde_json::from_value(wire.clone()).unwrap();
            assert!(
                matches!(
                    f.service.native_approval(peer(), APPROVAL_PROOF, call),
                    Err(ErrorCode::MalformedFrame)
                ),
                "accepted malformed {field}: {bad:?}"
            );
            assert_eq!(decision_count(&f), 0);
        }
    }
}

fn set_approvers(f: &Fixture, principals: &[&str]) {
    set_approvers_with_approval(f, principals, false);
}

fn set_approvers_with_approval(f: &Fixture, principals: &[&str], include_approval: bool) {
    let db = &f.service.journal.lock().unwrap().db;
    let body: String = db
        .query_row("SELECT body FROM configuration", [], |r| r.get(0))
        .unwrap();
    let mut configuration: OwnerConfig = serde_json::from_str(&body).unwrap();
    let mut approvers: Vec<_> = principals
        .iter()
        .map(|p| crate::approval::ApproverSelector::Agent {
            principal: (*p).to_owned(),
        })
        .collect();
    if include_approval {
        approvers.push(crate::approval::ApproverSelector::Operator {});
    }
    configuration.approval = Some(crate::approval::ApprovalPolicy {
        approvers,
        notify: vec![],
    });
    configuration.validate_with_bridge(true).unwrap();
    db.execute(
        "UPDATE configuration SET body=?1",
        [serde_json::to_string(&configuration).unwrap()],
    )
    .unwrap();
}

#[cfg(target_os = "linux")]
fn enroll_caller(f: &Fixture, principal: &str) {
    let (pid, start) = crate::auth::TrustedPrincipal::fixture_dispatcher_scope();
    f.service
        .journal
        .lock()
        .unwrap()
        .runtime_policy
        .as_ref()
        .unwrap()
        .callers
        .fixture_add_principal_with_scope(principal, pid, &start)
        .unwrap();
}

fn audit_events(f: &Fixture) -> Vec<String> {
    let db = &f.service.journal.lock().unwrap().db;
    let mut stmt = db
        .prepare("SELECT event FROM audit ORDER BY rowid")
        .unwrap();
    stmt.query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap()
}

// Linux-only: agent approval self-lineage check reads /proc and fails closed on non-Linux.
#[cfg(target_os = "linux")]
#[test]
fn c1_named_dispatcher_approves_teammate_request_and_records_agent_decider() {
    let mut f = fixture();
    enroll_caller(&f, "dispatcher@node");
    set_approvers(&f, &["dispatcher@node"]);
    let call = pending_decision(&mut f);
    let identity = binding(&f.service.journal.lock().unwrap().db, "session-1", 1)
        .unwrap()
        .identity;
    f.service
        .journal
        .lock()
        .unwrap()
        .set_bus_address(&identity, Some("teammate@node"))
        .unwrap();
    let identity = binding(&f.service.journal.lock().unwrap().db, "session-1", 1)
        .unwrap()
        .identity;
    f.service
        .journal
        .lock()
        .unwrap()
        .set_bus_address(&identity, Some("teammate@node"))
        .unwrap();

    let mut runtime_child = {
        use std::os::unix::process::CommandExt as _;
        std::process::Command::new("sleep")
            .arg("30")
            .process_group(0)
            .spawn()
            .unwrap()
    };
    f.service
        .journal
        .lock()
        .unwrap()
        .db
        .execute(
            "UPDATE executions SET diagnostic_pid=?1 WHERE session_id='session-1' AND generation=1",
            [i64::from(runtime_child.id())],
        )
        .unwrap();

    let dispatcher_digest = hex::encode(Sha256::digest(b"dispatcher@node"));
    let dispatcher = crate::auth::TrustedPrincipal::fixture_attested(
        "dispatcher@node",
        &dispatcher_digest,
        &"a".repeat(32),
    );
    let req_json = serde_json::to_string(&call.request).unwrap();
    let reply = f
        .service
        .journal
        .lock()
        .unwrap()
        .admit_attested(&dispatcher, &req_json, &call.request, 103)
        .unwrap();
    assert!(
        matches!(
            reply.receipt.authorization,
            crate::protocol::Authorization::Allowed { .. }
        ),
        "unexpected authorization: {:?}",
        reply.receipt.authorization
    );
    assert_eq!(
        native_state(&f, &call.confirmation.approval_id),
        "decision_recorded"
    );
    assert_eq!(decision_count(&f), 1);

    let (decider, payload): (String, String) = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row(
            "SELECT decider,payload FROM decisions WHERE approval_id=?1",
            [&call.confirmation.approval_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(
        serde_json::from_str::<crate::approval::DecisionAuthority>(&decider).unwrap(),
        crate::approval::DecisionAuthority::Agent {
            door: crate::approval::DecisionDoor::Lifecycle,
            principal: "dispatcher@node".into(),
            attestor_epoch: "a".repeat(32),
        }
    );
    let stored: crate::approval::AgentDecisionCall = serde_json::from_str(&payload).unwrap();
    assert_eq!(stored.authorization.principal, "dispatcher@node");
    assert_eq!(stored.authorization.registration_digest, dispatcher_digest);

    let (sent, wire) = respond(&mut f, &call.confirmation.approval_id, EPOCH, 104);
    sent.unwrap();
    let response: serde_json::Value = serde_json::from_slice(&wire).unwrap();
    assert_eq!(response["id"], 77);
    assert_eq!(response["result"]["outcome"]["optionId"], "once");
    let _ = (runtime_child.kill(), runtime_child.wait());
}

#[test]
fn c5_unlisted_verified_agent_is_denied_without_changing_parked_ask() {
    let mut f = fixture();
    set_approvers(&f, &["dispatcher@node"]);
    let call = pending_decision(&mut f);

    let unlisted = crate::auth::TrustedPrincipal::fixture_attested(
        "other-agent@node",
        &"2".repeat(64),
        &"a".repeat(32),
    );
    let req_json = serde_json::to_string(&call.request).unwrap();
    let reply = f
        .service
        .journal
        .lock()
        .unwrap()
        .admit_attested(&unlisted, &req_json, &call.request, 103)
        .unwrap();
    assert_eq!(
        reply.receipt.authorization,
        crate::protocol::Authorization::Denied {
            code: "grant_denied".into()
        }
    );
    assert_eq!(native_state(&f, &call.confirmation.approval_id), "pending");
    assert_eq!(decision_count(&f), 0);
}

// Linux-only: agent approval self-lineage check reads /proc and fails closed on non-Linux.
#[cfg(target_os = "linux")]
#[test]
fn c8_same_execution_sub_address_and_setsid_descendant_denied_while_dispatcher_succeeds() {
    let mut f = fixture();
    for p in [
        "dispatcher@node",
        "team_1@node",
        "team_1@node/sub",
        "descendant-alias@node",
    ] {
        enroll_caller(&f, p);
    }
    set_approvers(
        &f,
        &[
            "dispatcher@node",
            "team_1@node",
            "team_1@node/sub",
            "descendant-alias@node",
        ],
    );
    let call = pending_decision(&mut f);
    let identity = binding(&f.service.journal.lock().unwrap().db, "session-1", 1)
        .unwrap()
        .identity;

    // F2a: without any bus_addresses row, lineage cannot be determined -> attestation_unavailable.
    let dispatcher_digest = hex::encode(Sha256::digest(b"dispatcher@node"));
    let dispatcher = crate::auth::TrustedPrincipal::fixture_attested(
        "dispatcher@node",
        &dispatcher_digest,
        &"a".repeat(32),
    );
    let mut no_addr_req = call.request.clone();
    no_addr_req.request_id = "approve-no-bus-addr".into();
    let no_addr_reply = f
        .service
        .journal
        .lock()
        .unwrap()
        .admit_attested(
            &dispatcher,
            &serde_json::to_string(&no_addr_req).unwrap(),
            &no_addr_req,
            103,
        )
        .unwrap();
    assert_eq!(
        no_addr_reply.receipt.authorization,
        crate::protocol::Authorization::Denied {
            code: "attestation_unavailable".into()
        }
    );

    f.service
        .journal
        .lock()
        .unwrap()
        .set_bus_address(&identity, Some("team_1@node"))
        .unwrap();

    // Launch a real child process group (simulating runtime/adapter) that spawns a setsid descendant.
    use std::io::BufRead as _;
    use std::os::unix::process::CommandExt as _;
    let mut runtime_child = std::process::Command::new("sh")
        .arg("-c")
        .arg("(setsid sleep 30 || python3 -c 'import os, time; os.setsid(); time.sleep(30)') >/dev/null 2>&1 & echo $!; wait")
        .process_group(0)
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut child_out = std::io::BufReader::new(runtime_child.stdout.take().unwrap());
    let mut pid_line = String::new();
    child_out.read_line(&mut pid_line).unwrap();
    let setsid_pid: u32 = pid_line.trim().parse().unwrap();
    let exec_pid = runtime_child.id();
    f.service
        .journal
        .lock()
        .unwrap()
        .db
        .execute(
            "UPDATE executions SET diagnostic_pid=?1 WHERE session_id='session-1' AND generation=1",
            [i64::from(exec_pid)],
        )
        .unwrap();

    let parked_digest = hex::encode(Sha256::digest(b"team_1@node"));
    let parked_caller = crate::auth::TrustedPrincipal::fixture_attested(
        "team_1@node",
        &parked_digest,
        &"a".repeat(32),
    );

    // 1. Self (same bus address).
    let mut self_req = call.request.clone();
    self_req.request_id = "approve-self".into();
    let self_reply = f
        .service
        .journal
        .lock()
        .unwrap()
        .admit_attested(
            &parked_caller,
            &serde_json::to_string(&self_req).unwrap(),
            &self_req,
            103,
        )
        .unwrap();
    assert_eq!(
        self_reply.receipt.authorization,
        crate::protocol::Authorization::Denied {
            code: "grant_denied".into()
        }
    );

    // 2. Sub-address of parked execution.
    let sub = crate::auth::TrustedPrincipal::fixture_attested(
        "team_1@node/sub",
        &hex::encode(Sha256::digest(b"team_1@node/sub")),
        &"a".repeat(32),
    );
    let mut sub_req = call.request.clone();
    sub_req.request_id = "approve-sub".into();
    let sub_reply = f
        .service
        .journal
        .lock()
        .unwrap()
        .admit_attested(
            &sub,
            &serde_json::to_string(&sub_req).unwrap(),
            &sub_req,
            103,
        )
        .unwrap();
    assert_eq!(
        sub_reply.receipt.authorization,
        crate::protocol::Authorization::Denied {
            code: "grant_denied".into()
        }
    );

    // 3. Real setsid descendant launched by the runtime child, attested under a different principal.
    let desc_digest = hex::encode(Sha256::digest(b"descendant-alias@node"));
    let descendant = crate::auth::TrustedPrincipal::fixture_attested_with_pid(
        "descendant-alias@node",
        &desc_digest,
        &"a".repeat(32),
        setsid_pid,
    );
    let mut desc_req = call.request.clone();
    desc_req.request_id = "approve-desc".into();
    let desc_reply = f
        .service
        .journal
        .lock()
        .unwrap()
        .admit_attested(
            &descendant,
            &serde_json::to_string(&desc_req).unwrap(),
            &desc_req,
            103,
        )
        .unwrap();
    assert_eq!(
        desc_reply.receipt.authorization,
        crate::protocol::Authorization::Denied {
            code: "grant_denied".into()
        }
    );
    assert_eq!(
        audit_events(&f)
            .iter()
            .filter(|e| e.as_str() == "same_lineage")
            .count(),
        3
    );
    assert_eq!(native_state(&f, &call.confirmation.approval_id), "pending");

    // 4. Positive control: separately attested dispatcher succeeds even though it launched session-1.
    let ok_reply = f
        .service
        .journal
        .lock()
        .unwrap()
        .admit_attested(
            &dispatcher,
            &serde_json::to_string(&call.request).unwrap(),
            &call.request,
            103,
        )
        .unwrap();
    assert!(matches!(
        ok_reply.receipt.authorization,
        crate::protocol::Authorization::Allowed { .. }
    ));
    assert_eq!(decision_count(&f), 1);

    unsafe {
        libc::kill(setsid_pid as i32, libc::SIGKILL);
    }
    let _ = runtime_child.kill();
    let _ = runtime_child.wait();
}

#[test]
fn c11_missing_or_mismatched_attribution_refused_and_owner_trust_bridge_rules() {
    let mut f = fixture();
    let mut cfg = f.configuration.control.clone();
    cfg.approval = Some(crate::approval::ApprovalPolicy {
        approvers: vec![crate::approval::ApproverSelector::Agent {
            principal: "dispatcher@node".into(),
        }],
        notify: vec![],
    });
    assert_eq!(
        cfg.validate_with_bridge(false).unwrap_err(),
        ErrorCode::InvalidConfiguration
    );
    cfg.validate_with_bridge(true).unwrap();

    // open_owner_trust without bridge refuses agent approver config.
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let no_bridge = ControlService::open_owner_trust(
        &dir.path().join("no-bridge.db"),
        xmsg::client::current_uid(),
        cfg.clone(),
        crate::auth::ProvisionedCredentials::from_bytes(OWNER, APPROVAL_PROOF).unwrap(),
    );
    assert_eq!(no_bridge.err(), Some(ErrorCode::InvalidConfiguration));

    // open_owner_trust_with_bridge accepts agent approver config, and still requires
    // verified attribution on Approve (bridge-down / no peer pid -> AttestationUnavailable,
    // wrong binding -> AttestationBinding).
    let bridge_service = ControlService::open_owner_trust_with_bridge(
        &dir.path().join("with-bridge.db"),
        xmsg::client::current_uid(),
        cfg.clone(),
        crate::auth::ProvisionedCredentials::from_bytes(OWNER, APPROVAL_PROOF).unwrap(),
        crate::auth::daemon::DaemonAttributionConfig {
            query_socket: dir.path().join("missing-attribution.sock"),
            lifecycle_socket: dir.path().join("lifecycle.sock"),
            expected_uid: xmsg::client::current_uid(),
        },
    )
    .unwrap();
    let (_client_stream, server_stream) = std::os::unix::net::UnixStream::pair().unwrap();
    let call = pending_decision(&mut f);
    assert_eq!(
        bridge_service
            .lifecycle_from_stream(
                &server_stream,
                crate::control::LifecycleCall {
                    request: call.request.clone(),
                    caller_context: None,
                },
            )
            .unwrap_err(),
        ErrorCode::AttestationUnavailable
    );
    let mut attested_service = ControlService::open_with_daemon_attribution(
        &dir.path().join("attested.db"),
        xmsg::client::current_uid(),
        cfg,
        crate::auth::ProvisionedCredentials::from_bytes(OWNER, APPROVAL_PROOF).unwrap(),
        crate::auth::daemon::DaemonAttributionConfig {
            query_socket: dir.path().join("missing-attribution.sock"),
            lifecycle_socket: dir.path().join("lifecycle.sock"),
            expected_uid: xmsg::client::current_uid(),
        },
    )
    .unwrap();
    attested_service.set_attestor(Box::new(crate::auth::fake::FakeAttestor {
        principal: "dispatcher@node".into(),
        wrong_binding: true,
    }));
    assert_eq!(
        attested_service
            .lifecycle(peer(), call.request.clone(), 103)
            .unwrap_err(),
        ErrorCode::AttestationBinding
    );

    // Unattested Journal::admit on Approve returns AttestationUnavailable when agent door is open.
    set_approvers(&f, &["dispatcher@node"]);
    let unattested = f
        .service
        .journal
        .lock()
        .unwrap()
        .admit(
            "dispatcher@node",
            &serde_json::to_string(&call.request).unwrap(),
            &call.request,
            103,
        )
        .unwrap();
    assert_eq!(
        unattested.receipt.authorization,
        crate::protocol::Authorization::Denied {
            code: "attestation_unavailable".into()
        }
    );
    assert_eq!(native_state(&f, &call.confirmation.approval_id), "pending");

    // F3: Under agent-only policy (approval unlisted), the approval channel is closed.
    assert_eq!(
        f.service
            .native_approval(peer(), APPROVAL_PROOF, call.clone())
            .unwrap_err(),
        ErrorCode::ApprovalChannelRequired
    );

    // When approval is listed alongside agent, approval channel works even when agent attribution failed.
    set_approvers_with_approval(&f, &["dispatcher@node"], true);
    f.service
        .native_approval(peer(), APPROVAL_PROOF, call.clone())
        .unwrap();
    assert_eq!(
        native_state(&f, &call.confirmation.approval_id),
        "decision_recorded"
    );
}

// Linux-only: agent approval self-lineage check reads /proc and fails closed on non-Linux.
#[cfg(target_os = "linux")]
#[test]
fn c12_point_of_effect_recheck_refuses_revoked_reregistered_or_stale_agent_decision() {
    // Subcase A: re-registered caller (registration_digest changed) invalidates queued decision.
    let mut f = fixture();
    enroll_caller(&f, "dispatcher@node");
    set_approvers(&f, &["dispatcher@node"]);
    let call = pending_decision(&mut f);
    let identity = binding(&f.service.journal.lock().unwrap().db, "session-1", 1)
        .unwrap()
        .identity;
    f.service
        .journal
        .lock()
        .unwrap()
        .set_bus_address(&identity, Some("teammate@node"))
        .unwrap();
    let mut runtime_child = {
        use std::os::unix::process::CommandExt as _;
        std::process::Command::new("sleep")
            .arg("30")
            .process_group(0)
            .spawn()
            .unwrap()
    };
    f.service
        .journal
        .lock()
        .unwrap()
        .db
        .execute(
            "UPDATE executions SET diagnostic_pid=?1 WHERE session_id='session-1' AND generation=1",
            [i64::from(runtime_child.id())],
        )
        .unwrap();
    let dispatcher_v1 = crate::auth::TrustedPrincipal::fixture_attested(
        "dispatcher@node",
        &hex::encode(Sha256::digest(b"dispatcher@node")),
        &"a".repeat(32),
    );
    let ok = f
        .service
        .journal
        .lock()
        .unwrap()
        .admit_attested(
            &dispatcher_v1,
            &serde_json::to_string(&call.request).unwrap(),
            &call.request,
            103,
        )
        .unwrap();
    assert!(matches!(
        ok.receipt.authorization,
        crate::protocol::Authorization::Allowed { .. }
    ));
    assert_eq!(
        native_state(&f, &call.confirmation.approval_id),
        "decision_recorded"
    );

    // Caller re-registers with a new registration_digest and touches the bus.
    let dispatcher_v2 = crate::auth::TrustedPrincipal::fixture_attested(
        "dispatcher@node",
        &"2".repeat(64),
        &"a".repeat(32),
    );
    let ping = ControlRequest {
        version: 1,
        request_id: "rereg-status".into(),
        target: Some(Target::Execution {
            session_id: "session-1".into(),
            generation: 1,
        }),
        action: Action::Status(crate::protocol::ReadArgs {
            max_events: 10,
            max_text_bytes: 1024,
        }),
        deadline: None,
    };
    f.service
        .journal
        .lock()
        .unwrap()
        .admit_attested(
            &dispatcher_v2,
            &serde_json::to_string(&ping).unwrap(),
            &ping,
            103,
        )
        .unwrap();

    let (sent, wire) = respond(&mut f, &call.confirmation.approval_id, EPOCH, 104);
    assert_eq!(sent.unwrap_err(), ErrorCode::GrantDenied);
    assert!(wire.is_empty());
    assert_eq!(native_state(&f, &call.confirmation.approval_id), "pending");
    let refused_decision: String = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row(
            "SELECT decision FROM decisions WHERE approval_id=?1",
            [&call.confirmation.approval_id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(refused_decision, "\"refused\"");
    let consumed: bool = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row(
            "SELECT consumed FROM approvals WHERE id=?1",
            [&call.confirmation.approval_id],
            |r| r.get(0),
        )
        .unwrap();
    assert!(!consumed);
    assert_eq!(attention_status(&f).attention.last_decision, None);
    assert!(audit_events(&f)
        .iter()
        .any(|e| e == "native_decision_refused: grant_denied"));

    // Subcase B: expiry between admission and response refuses at point of effect.
    let mut approve_v3 = call.request.clone();
    approve_v3.request_id = "approve-v3".into();
    f.service
        .journal
        .lock()
        .unwrap()
        .admit_attested(
            &dispatcher_v1,
            &serde_json::to_string(&approve_v3).unwrap(),
            &approve_v3,
            103,
        )
        .unwrap();
    let (sent3, wire3) = respond(&mut f, &call.confirmation.approval_id, EPOCH, 999);
    assert_eq!(sent3.unwrap_err(), ErrorCode::GrantDenied);
    assert!(wire3.is_empty());
    assert_eq!(native_state(&f, &call.confirmation.approval_id), "pending");
    let refused_decision3: String = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row(
            "SELECT decision FROM decisions WHERE approval_id=?1",
            [&call.confirmation.approval_id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(refused_decision3, "\"refused\"");
    assert!(audit_events(&f)
        .iter()
        .any(|e| e == "native_decision_refused: grant_denied"));

    // Subcase C: real AdminCommand::RevokeCallerQualification refuses queued agent decision at point of effect.
    let mut approve_v2 = call.request.clone();
    approve_v2.request_id = "approve-v2".into();
    f.service
        .journal
        .lock()
        .unwrap()
        .admit_attested(
            &dispatcher_v1,
            &serde_json::to_string(&approve_v2).unwrap(),
            &approve_v2,
            103,
        )
        .unwrap();
    f.service
        .journal
        .lock()
        .unwrap()
        .admin(
            crate::control::AdminCommand::RevokeCallerQualification {
                request_id: "revoke-dispatcher".into(),
                expected_revision: 1,
                record_id: "fixture-dispatcher@node".into(),
                record_revision: 1,
            },
            104,
        )
        .unwrap();
    let (sent2, wire2) = respond(&mut f, &call.confirmation.approval_id, EPOCH, 104);
    assert_eq!(sent2.unwrap_err(), ErrorCode::GrantDenied);
    assert!(wire2.is_empty());
    assert_eq!(native_state(&f, &call.confirmation.approval_id), "pending");
    let refused_decision2: String = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row(
            "SELECT decision FROM decisions WHERE approval_id=?1",
            [&call.confirmation.approval_id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(refused_decision2, "\"refused\"");
    assert_eq!(attention_status(&f).attention.last_decision, None);
    let _ = (runtime_child.kill(), runtime_child.wait());
}

// Linux-only: agent approval self-lineage check reads /proc and fails closed on non-Linux.
#[cfg(target_os = "linux")]
#[test]
fn n1_dead_prior_generation_pid_does_not_block_target_generation_approval() {
    let mut f = fixture();
    enroll_caller(&f, "fixture-dispatcher@node");
    set_approvers(&f, &["fixture-dispatcher@node"]);
    let call = pending_decision(&mut f);
    let identity = binding(&f.service.journal.lock().unwrap().db, "session-1", 1)
        .unwrap()
        .identity;
    f.service
        .journal
        .lock()
        .unwrap()
        .set_bus_address(&identity, Some("team_1@node"))
        .unwrap();
    let mut dead_child = std::process::Command::new("true").spawn().unwrap();
    let dead_pid = dead_child.id();
    let _ = dead_child.wait();
    let mut runtime_child = {
        use std::os::unix::process::CommandExt as _;
        std::process::Command::new("sleep")
            .arg("30")
            .process_group(0)
            .spawn()
            .unwrap()
    };
    {
        let j = f.service.journal.lock().unwrap();
        j.db.execute(
            "INSERT INTO executions(session_id,generation,admission_id,identity,service_id,state,cursor,diagnostic_pid) VALUES('session-1',0,999,'dead-gen0','svc-gen0','stopped',0,?1)",
            [i64::from(dead_pid)],
        )
        .unwrap();
        j.db.execute(
            "UPDATE executions SET diagnostic_pid=?1 WHERE session_id='session-1' AND generation=1",
            [i64::from(runtime_child.id())],
        )
        .unwrap();
    }
    let mut approver_child = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .unwrap();
    let approver_with_other_pid = crate::auth::TrustedPrincipal::fixture_attested_with_pid(
        "fixture-dispatcher@node",
        &hex::encode(Sha256::digest(b"fixture-dispatcher@node")),
        &"a".repeat(32),
        approver_child.id(),
    );
    let reply = f
        .service
        .journal
        .lock()
        .unwrap()
        .admit_attested(
            &approver_with_other_pid,
            &serde_json::to_string(&call.request).unwrap(),
            &call.request,
            103,
        )
        .unwrap();
    let _ = (
        approver_child.kill(),
        approver_child.wait(),
        runtime_child.kill(),
        runtime_child.wait(),
    );
    assert!(
        matches!(
            reply.receipt.authorization,
            crate::protocol::Authorization::Allowed { .. }
        ),
        "expected Allowed when only gen=0 has dead diagnostic_pid, got {:?}",
        reply.receipt.authorization
    );
}

#[test]
fn ruling_c_unreadable_proc_mid_ancestry_walk_returns_attestation_unavailable() {
    use crate::journal::{pid_in_execution_lineage_with, ProcStat, ProcStatError};
    let err = pid_in_execution_lineage_with(300, 100, |pid| match pid {
        100 => Ok(ProcStat {
            ppid: 1,
            pgrp: 100,
            starttime: None,
        }),
        300 => Ok(ProcStat {
            ppid: 200,
            pgrp: 300,
            starttime: None,
        }),
        200 => Err(ProcStatError::Unreadable),
        other => panic!("unexpected pid {other}"),
    })
    .unwrap_err();
    assert_eq!(err, ErrorCode::AttestationUnavailable);

    // Racing exit (NotFound mid-walk) ends the walk as not-in-lineage.
    let not_in_lineage = pid_in_execution_lineage_with(300, 100, |pid| match pid {
        100 => Ok(ProcStat {
            ppid: 1,
            pgrp: 100,
            starttime: None,
        }),
        300 => Ok(ProcStat {
            ppid: 200,
            pgrp: 300,
            starttime: None,
        }),
        200 => Err(ProcStatError::NotFound),
        other => panic!("unexpected pid {other}"),
    })
    .unwrap();
    assert!(!not_in_lineage);
}

// Linux-only: reads live process start time and pgrp from /proc/<pid>/stat.
#[cfg(target_os = "linux")]
#[test]
fn kill_a_orphaned_setsid_descendant_refused_via_matched_pid() {
    let mut f = fixture();
    set_approvers(&f, &["descendant-alias@node"]);
    let call = pending_decision(&mut f);
    let identity = binding(&f.service.journal.lock().unwrap().db, "session-1", 1)
        .unwrap()
        .identity;
    f.service
        .journal
        .lock()
        .unwrap()
        .set_bus_address(&identity, Some("team_1@node"))
        .unwrap();

    // Runtime R (own process group) -> intermediate A -> setsid descendant C.
    use std::io::BufRead as _;
    use std::os::unix::process::CommandExt as _;
    let mut runtime_child = std::process::Command::new("sh")
        .arg("-c")
        .arg(
            "sh -c \"python3 -c 'import os, time; os.setsid(); print(os.getpid(), flush=True); time.sleep(30)' >/dev/null 2>&1 & echo \\$!; sleep 30\" & echo $!; wait",
        )
        .process_group(0)
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut out = std::io::BufReader::new(runtime_child.stdout.take().unwrap());
    let mut a_line = String::new();
    let mut c_line = String::new();
    out.read_line(&mut a_line).unwrap();
    out.read_line(&mut c_line).unwrap();
    let a_pid: u32 = a_line.trim().parse().unwrap();
    let c_pid: u32 = c_line.trim().parse().unwrap();
    let exec_pid = runtime_child.id();
    let exec_start = crate::journal::read_proc_stat(exec_pid)
        .unwrap()
        .starttime
        .unwrap();

    f.service
        .journal
        .lock()
        .unwrap()
        .db
        .execute(
            "UPDATE executions SET diagnostic_pid=?1 WHERE session_id='session-1' AND generation=1",
            [i64::from(exec_pid)],
        )
        .unwrap();

    // Wait for C to enter its own session/pgrp (setsid) before killing A.
    let setsid_deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        if let Ok(st) = crate::journal::read_proc_stat(c_pid) {
            if st.pgrp == i64::from(c_pid) {
                break;
            }
        }
        assert!(
            std::time::Instant::now() < setsid_deadline,
            "C did not enter setsid"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }

    // Kill A so C reparents out of R's ancestry (setsid + vanished intermediate).
    unsafe {
        libc::kill(a_pid as libc::pid_t, libc::SIGKILL);
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while std::path::Path::new(&format!("/proc/{a_pid}/stat")).exists()
        && std::time::Instant::now() < deadline
    {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(
        !std::path::Path::new(&format!("/proc/{a_pid}/stat")).exists(),
        "intermediate A did not exit"
    );

    // C was attested through registered harness R (matched_pid = exec_pid, matched_start = exec_start).
    f.service
        .journal
        .lock()
        .unwrap()
        .runtime_policy
        .as_ref()
        .unwrap()
        .callers
        .fixture_add_principal_with_scope("descendant-alias@node", exec_pid, &exec_start)
        .unwrap();
    let caller = crate::auth::TrustedPrincipal::fixture_attested_with_pid(
        "descendant-alias@node",
        &hex::encode(Sha256::digest(b"descendant-alias@node")),
        &"a".repeat(32),
        c_pid,
    )
    .with_matched_scope(exec_pid, &exec_start);
    let mut req = call.request.clone();
    req.request_id = "approve-kill-a".into();
    let reply = f
        .service
        .journal
        .lock()
        .unwrap()
        .admit_attested(&caller, &serde_json::to_string(&req).unwrap(), &req, 103)
        .unwrap();

    unsafe {
        libc::kill(c_pid as libc::pid_t, libc::SIGKILL);
    }
    let _ = runtime_child.kill();
    let _ = runtime_child.wait();

    assert_eq!(
        reply.receipt.authorization,
        crate::protocol::Authorization::Denied {
            code: "grant_denied".into()
        }
    );
}

#[test]
fn lc10_list_reply_with_a_refused_registration_matches_its_vector() {
    let f = fixture_with_turn_budget_in(false, i64::MAX, Some(4), None);
    stabilize_wire_template(&f);
    let list = |id: &str| {
        f.service
            .lifecycle(
                peer(),
                ControlRequest {
                    version: crate::protocol::CONTROL_VERSION,
                    request_id: id.into(),
                    target: None,
                    action: Action::List(crate::protocol::ListArgs { max_sessions: 64 }),
                    deadline: None,
                },
                105,
            )
            .unwrap()
    };
    let db = |sql: &str| {
        f.service
            .journal
            .lock()
            .unwrap()
            .db
            .execute(sql, [])
            .unwrap();
    };
    // Status names a refusal only for a running execution.
    db("UPDATE executions SET state='running' WHERE session_id='session-1' AND generation=1");
    db("INSERT INTO bus_registration_failures VALUES('session-1',1,'{\"state\":\"refused\",\"code\":\"bad_request\"}')");
    let actual = serde_json::to_string_pretty(&list("vec-list-1")).unwrap() + "\n";
    let expected = include_str!(
        "../../../tests/vectors/executor-lifecycle/v1/list_reply_registration_refused.json"
    );
    assert_eq!(actual, expected);
    // A row this build cannot read drops out of status instead of failing the list.
    db("UPDATE bus_registration_failures SET report='{\"older\":1}'");
    assert!(list("vec-list-2").list.unwrap().sessions[0]
        .status
        .registration
        .is_none());
}

#[test]
fn c1_two_pending_asks_list_and_approval_pending_pick_oldest() {
    let mut f = fixture();
    let _call = pending_decision(&mut f);
    let first = parked(&f);
    let mut second = first.clone();
    second.approval_id = "appr-second".into();
    second.tool_call_id = "call-second".into();
    second.expires_at = first.expires_at + 60;
    {
        let j = f.service.journal.lock().unwrap();
        j.db.execute(
            "INSERT INTO native_pending(approval_id,session_id,generation,transport_epoch,turn_id,native_request_id,tool_call_id,record,state)
             SELECT 'appr-second', session_id, generation, transport_epoch, turn_id, 'req-second', 'call-second', ?1, state
             FROM native_pending WHERE approval_id=?2",
            [serde_json::to_string(&second).unwrap(), first.approval_id.clone()],
        )
        .unwrap();
    }

    let list_reply = f
        .service
        .lifecycle(
            peer(),
            ControlRequest {
                version: crate::protocol::CONTROL_VERSION,
                request_id: "c1-list-two".into(),
                target: None,
                action: Action::List(crate::protocol::ListArgs { max_sessions: 64 }),
                deadline: None,
            },
            110,
        )
        .unwrap();
    let pa = list_reply.list.unwrap().sessions[0]
        .status
        .attention
        .pending_approval
        .clone()
        .unwrap();
    assert_eq!(pa.approval_ref.as_deref(), Some(first.approval_id.as_str()));
    assert_eq!(pa.expires_at, first.expires_at);

    let pending = f
        .service
        .pending_approval(
            peer(),
            APPROVAL_PROOF,
            crate::approval::ApprovalChannelPendingQuery {
                review_ref: None,
                operation: crate::approval::ApprovalChannelQueryKind::Pending,
                session_id: "session-1".into(),
                generation: 1,
            },
        )
        .unwrap()
        .unwrap();
    assert_eq!(pending.approval_id, first.approval_id);
    assert_ne!(pending.approval_id, second.approval_id);
}

#[test]
fn c1_oldest_expired_newer_live_list_and_approval_pending_agree() {
    let mut f = fixture();
    let _call = pending_decision(&mut f);
    let mut expired = parked(&f);
    let live_exp = expired.expires_at + 60;
    let mut live = expired.clone();
    live.approval_id = "appr-live".into();
    live.tool_call_id = "call-live".into();
    live.expires_at = live_exp;

    expired.expires_at = 1;
    {
        let j = f.service.journal.lock().unwrap();
        j.db.execute(
            "INSERT INTO approvals(id,session_id,generation,turn_id,operation_digest,policy_revision,expires_at,option_id,consumed)
             SELECT 'appr-live', session_id, generation, turn_id, operation_digest, policy_revision, ?1, option_id, consumed
             FROM approvals WHERE id=?2",
            rusqlite::params![live_exp, expired.approval_id],
        )
        .unwrap();
        j.db.execute(
            "INSERT INTO native_pending(approval_id,session_id,generation,transport_epoch,turn_id,native_request_id,tool_call_id,record,state)
             SELECT 'appr-live', session_id, generation, transport_epoch, turn_id, 'req-live', 'call-live', ?1, state
             FROM native_pending WHERE approval_id=?2",
            [serde_json::to_string(&live).unwrap(), expired.approval_id.clone()],
        )
        .unwrap();
        j.db.execute(
            "UPDATE approvals SET expires_at=1 WHERE id=?1",
            [expired.approval_id.clone()],
        )
        .unwrap();
        j.db.execute(
            "UPDATE native_pending SET record=?1 WHERE approval_id=?2",
            [
                serde_json::to_string(&expired).unwrap(),
                expired.approval_id.clone(),
            ],
        )
        .unwrap();
    }

    let list_reply = f
        .service
        .lifecycle(
            peer(),
            ControlRequest {
                version: crate::protocol::CONTROL_VERSION,
                request_id: "c1-list-exp-live".into(),
                target: None,
                action: Action::List(crate::protocol::ListArgs { max_sessions: 64 }),
                deadline: None,
            },
            110,
        )
        .unwrap();
    let pa = list_reply.list.unwrap().sessions[0]
        .status
        .attention
        .pending_approval
        .clone()
        .unwrap();
    assert_eq!(pa.approval_ref.as_deref(), Some("appr-live"));
    assert_eq!(pa.expires_at, live_exp);

    let pending = f
        .service
        .pending_approval(
            peer(),
            APPROVAL_PROOF,
            crate::approval::ApprovalChannelPendingQuery {
                review_ref: None,
                operation: crate::approval::ApprovalChannelQueryKind::Pending,
                session_id: "session-1".into(),
                generation: 1,
            },
        )
        .unwrap()
        .unwrap();
    assert_eq!(pending.approval_id, "appr-live");
    assert_eq!(pending.expires_at, live_exp);
}

#[test]
fn fail_before_launch_settles_reserved_execution_as_failed() {
    let f = fixture();
    f.service
        .lifecycle(
            peer(),
            ControlRequest::dispatch("req-prelaunch-fail".into(), "brief".into()),
            105,
        )
        .unwrap();
    let (session_state, exec_state): (String, String) = {
        let mut journal = f.service.journal.lock().unwrap();
        let admission_id: i64 = journal
            .db
            .query_row(
                "SELECT id FROM admissions WHERE request_id='req-prelaunch-fail'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        journal.reserve_launch(admission_id, 106).unwrap();
        journal
            .fail_before_launch(
                admission_id,
                ErrorCode::InvalidConfiguration,
                Some("bad repo"),
                107,
            )
            .unwrap();
        journal
            .db
            .query_row(
                "SELECT s.state, e.state FROM sessions s JOIN executions e ON e.session_id=s.id WHERE e.admission_id=?1",
                [admission_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap()
    };
    assert_eq!(session_state, "failed");
    assert_eq!(exec_state, "failed");
}

#[test]
fn remote_approval_needs_an_explicit_grant_before_it_consumes_pending() {
    let mut f = fixture();
    let pending = pending_decision(&mut f);
    let remote = "remote:collector/https://issuer.example.test#subject";
    let mut wire = serde_json::to_value(&pending).unwrap();
    wire["carrier"] = serde_json::json!({
        "kind": "mission_control",
        "issuer": "collector",
        "subject": "https://issuer.example.test#subject",
        "actor": remote,
    });
    let call: crate::approval::ApprovalChannelDecisionCall = serde_json::from_value(wire).unwrap();
    f.service
        .journal
        .lock()
        .unwrap()
        .db
        .execute_batch(
            "CREATE TEMP TRIGGER reject_ungranted_decision BEFORE INSERT ON decisions
         BEGIN SELECT RAISE(ABORT, 'decision insert before grant'); END;",
        )
        .unwrap();
    assert!(matches!(
        f.service
            .native_approval(peer(), APPROVAL_PROOF, call.clone()),
        Err(ErrorCode::GrantDenied)
    ));
    assert_eq!(decision_count(&f), 0);
    assert!(attention_status(&f).attention.pending_approval.is_some());

    {
        let journal = f.service.journal.lock().unwrap();
        journal
            .db
            .execute_batch("DROP TRIGGER reject_ungranted_decision;")
            .unwrap();
        let body: String = journal
            .db
            .query_row("SELECT body FROM configuration", [], |row| row.get(0))
            .unwrap();
        let mut configuration: OwnerConfig = serde_json::from_str(&body).unwrap();
        configuration.grants.push(crate::auth::Grant {
            principal: remote.to_owned(),
            verb: crate::protocol::Verb::Approve,
            target: crate::auth::GrantTarget::NodeSessions {},
        });
        configuration.validate_with_bridge(true).unwrap();
        journal
            .db
            .execute(
                "UPDATE configuration SET body=?1",
                [serde_json::to_string(&configuration).unwrap()],
            )
            .unwrap();
    }
    f.service
        .native_approval(peer(), APPROVAL_PROOF, call)
        .unwrap();
    assert_eq!(decision_count(&f), 1);
    let attention = attention_status(&f).attention;
    assert!(attention.pending_approval.is_none());
    let decider = serde_json::to_value(attention.last_decision.unwrap().decider).unwrap();
    assert_eq!(decider["carrier"]["actor"], remote);
    assert_eq!(decider["carrier"]["issuer"], "collector");
}

const REMOTE_APPROVER: &str = "remote:collector/https://issuer.example.test#subject";

fn remote_approval_with_grant(
    f: &mut Fixture,
    principal: &str,
    target: crate::auth::GrantTarget,
) -> crate::approval::ApprovalChannelDecisionCall {
    let call = pending_decision(f);
    grant_remote_approval(f, call, principal, target)
}

fn grant_remote_approval(
    f: &mut Fixture,
    mut call: crate::approval::ApprovalChannelDecisionCall,
    principal: &str,
    target: crate::auth::GrantTarget,
) -> crate::approval::ApprovalChannelDecisionCall {
    call.carrier = Some(crate::approval::ApprovalChannelCarrier::MissionControl {
        issuer: "collector".into(),
        subject: "https://issuer.example.test#subject".into(),
        actor: REMOTE_APPROVER.into(),
    });
    let journal = f.service.journal.lock().unwrap();
    let body: String = journal
        .db
        .query_row("SELECT body FROM configuration", [], |row| row.get(0))
        .unwrap();
    let mut configuration: OwnerConfig = serde_json::from_str(&body).unwrap();
    configuration.grants.push(crate::auth::Grant {
        principal: principal.into(),
        verb: crate::protocol::Verb::Approve,
        target,
    });
    configuration.validate_with_bridge(true).unwrap();
    journal
        .db
        .execute(
            "UPDATE configuration SET body=?1",
            [serde_json::to_string(&configuration).unwrap()],
        )
        .unwrap();
    call
}

#[test]
fn remote_approval_checks_revocation_before_consuming_pending() {
    let mut f = fixture();
    let call = remote_approval_with_grant(
        &mut f,
        REMOTE_APPROVER,
        crate::auth::GrantTarget::NodeSessions {},
    );
    f.service
        .journal
        .lock()
        .unwrap()
        .db
        .execute("INSERT INTO caller_revocations VALUES('remote',1,0)", [])
        .unwrap();
    let result = f.service.native_approval(peer(), APPROVAL_PROOF, call);
    assert!(
        matches!(result, Err(ErrorCode::CallerQualificationUnavailable)),
        "{result:?}"
    );
    assert_eq!(decision_count(&f), 0);
    assert!(attention_status(&f).attention.pending_approval.is_some());
}

#[test]
fn remote_approval_grant_must_match_target_and_principal() {
    use crate::auth::GrantTarget;
    for (principal, target, allowed) in [
        (
            REMOTE_APPROVER,
            GrantTarget::Session {
                session_id: "session-other".into(),
                generation: 1,
            },
            false,
        ),
        (
            REMOTE_APPROVER,
            GrantTarget::Session {
                session_id: "session-1".into(),
                generation: 2,
            },
            false,
        ),
        (
            REMOTE_APPROVER,
            GrantTarget::Turn {
                session_id: "session-1".into(),
                generation: 1,
                turn_id: "turn-other".into(),
            },
            false,
        ),
        (
            REMOTE_APPROVER,
            GrantTarget::Turn {
                session_id: "session-1".into(),
                generation: 2,
                turn_id: "turn-2".into(),
            },
            false,
        ),
        (
            REMOTE_APPROVER,
            GrantTarget::Team {
                team_id: "team".into(),
            },
            false,
        ),
        (
            "remote:collector/https://issuer.example.test#other",
            GrantTarget::NodeSessions {},
            false,
        ),
        (
            "remote:other-peer/https://issuer.example.test#subject",
            GrantTarget::NodeSessions {},
            false,
        ),
        (
            REMOTE_APPROVER,
            GrantTarget::Session {
                session_id: "session-1".into(),
                generation: 1,
            },
            true,
        ),
        (
            REMOTE_APPROVER,
            GrantTarget::Turn {
                session_id: "session-1".into(),
                generation: 1,
                turn_id: "turn-2".into(),
            },
            true,
        ),
        (REMOTE_APPROVER, GrantTarget::NodeSessions {}, true),
    ] {
        let mut f = fixture();
        let call = remote_approval_with_grant(&mut f, principal, target.clone());
        let result = f.service.native_approval(peer(), APPROVAL_PROOF, call);
        if allowed {
            assert!(result.is_ok(), "{principal} {target:?}: {result:?}");
        } else {
            assert!(
                matches!(result, Err(ErrorCode::GrantDenied)),
                "{principal} {target:?}: {result:?}"
            );
        }
        assert_eq!(decision_count(&f), i64::from(allowed));
        assert_eq!(
            attention_status(&f).attention.pending_approval.is_none(),
            allowed
        );
    }
}

#[test]
fn remote_approval_review_requires_credential_current_grant_and_exact_pending() {
    use serde_json::json;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixStream;

    let mut f = fixture();
    let pending = pending_decision_with_kind(&mut f, "untrusted tool title", Some("execute"));
    let decision = grant_remote_approval(
        &mut f,
        pending,
        REMOTE_APPROVER,
        crate::auth::GrantTarget::Turn {
            session_id: "session-1".into(),
            generation: 1,
            turn_id: "turn-2".into(),
        },
    );
    let query = json!({"operation":"approval_review","session_id":"session-1","generation":1,
        "approval_id":decision.confirmation.approval_id,"carrier":decision.carrier});
    let request = |proof: &[u8], query: &serde_json::Value| -> serde_json::Value {
        std::thread::scope(|scope| {
            let (mut client, server) = UnixStream::pair().unwrap();
            client
                .set_read_timeout(Some(std::time::Duration::from_secs(2)))
                .unwrap();
            let handler = scope.spawn(|| f.service.handle_native_approval_connection(server));
            client.write_all(proof).unwrap();
            writeln!(client, "\n{query}").unwrap();
            let mut reply = String::new();
            BufReader::new(client).read_line(&mut reply).unwrap();
            handler.join().unwrap().unwrap();
            serde_json::from_str(&reply).unwrap()
        })
    };
    assert_eq!(
        request(OWNER, &query),
        json!({"status":"error","code":"credential_denied"})
    );
    assert_eq!(
        request(APPROVAL_PROOF, &query)["result"]["approval_id"],
        query["approval_id"]
    );
    assert!(request(APPROVAL_PROOF, &query)["result"]
        .get("review_detail")
        .is_none());
    let mut query = query;
    query["review_detail"] = json!(true);
    let detail = request(APPROVAL_PROOF, &query)["result"]["review_detail"].clone();
    assert_eq!(detail["action"], "execute");
    assert_eq!(
        detail["items"],
        json!([{"kind":"command","withholding":"redacted"}])
    );
    assert!(!detail.to_string().contains("untrusted"));
    for (key, value) in [
        ("approval_id", json!("another-approval")),
        ("generation", json!(2)),
        ("session_id", json!("another-session")),
    ] {
        let mut wrong = query.clone();
        wrong[key] = value;
        assert_eq!(
            request(APPROVAL_PROOF, &wrong),
            json!({"status":"ok","result":null})
        );
    }
    let mut wrong_actor = query.clone();
    wrong_actor["carrier"]["subject"] = json!("https://issuer.example.test#other");
    wrong_actor["carrier"]["actor"] = json!("remote:collector/https://issuer.example.test#other");
    assert_eq!(
        request(APPROVAL_PROOF, &wrong_actor),
        json!({"status":"error","code":"grant_denied"})
    );
    f.service
        .journal
        .lock()
        .unwrap()
        .db
        .execute("INSERT INTO caller_revocations VALUES('remote',1,0)", [])
        .unwrap();
    assert_eq!(
        request(APPROVAL_PROOF, &query),
        json!({"status":"error","code":"caller_qualification_unavailable"})
    );
    assert_eq!(decision_count(&f), 0);
}

#[test]
fn remote_approval_rechecks_grant_and_revocation_before_native_response() {
    for revoked in [None, Some("principal"), Some("grant")] {
        let mut f = fixture();
        let call = remote_approval_with_grant(
            &mut f,
            REMOTE_APPROVER,
            crate::auth::GrantTarget::NodeSessions {},
        );
        let approval_id = call.confirmation.approval_id.clone();
        f.service
            .native_approval(peer(), APPROVAL_PROOF, call)
            .unwrap();
        assert_eq!(native_state(&f, &approval_id), "decision_recorded");
        if let Some(revoked) = revoked {
            let journal = f.service.journal.lock().unwrap();
            if revoked == "principal" {
                journal
                    .db
                    .execute("INSERT INTO caller_revocations VALUES('remote',1,104)", [])
                    .unwrap();
            } else {
                let body: String = journal
                    .db
                    .query_row("SELECT body FROM configuration", [], |row| row.get(0))
                    .unwrap();
                let mut configuration: OwnerConfig = serde_json::from_str(&body).unwrap();
                configuration
                    .grants
                    .retain(|grant| grant.principal != REMOTE_APPROVER);
                journal
                    .db
                    .execute(
                        "UPDATE configuration SET body=?1",
                        [serde_json::to_string(&configuration).unwrap()],
                    )
                    .unwrap();
            }
        }
        let (sent, wire) = respond(&mut f, &approval_id, EPOCH, 104);
        if revoked.is_none() {
            sent.unwrap();
            let answer: serde_json::Value = serde_json::from_slice(&wire).unwrap();
            assert_eq!(answer["result"]["outcome"]["optionId"], "once");
            assert_eq!(native_state(&f, &approval_id), "response_submitted");
        } else {
            assert!(
                matches!(
                    sent,
                    Err(ErrorCode::GrantDenied | ErrorCode::CallerQualificationUnavailable)
                ),
                "{sent:?}"
            );
            assert!(wire.is_empty(), "revoked approval wrote a native answer");
            assert_eq!(native_state(&f, &approval_id), "pending");
        }
    }
}

fn bind_stall_lead(f: &Fixture) {
    f.service
        .journal
        .lock()
        .unwrap()
        .db
        .execute(
            "INSERT INTO stall_lead_bindings VALUES('session-1',1,'lead@fixture.node')",
            [],
        )
        .unwrap();
}
fn stall_notices_at(f: &Fixture, now: i64, delivered: bool) -> Vec<(String, String, String)> {
    let mut sends = vec![];
    crate::teammate_stall::notify_one_at_with_liveness(
        &f.service,
        now,
        &mut |_| Some(true),
        &mut |lead, text, key| {
            sends.push((lead.to_owned(), text.to_owned(), key.to_owned()));
            delivered
        },
    )
    .unwrap();
    sends
}
fn stall_at(f: &Fixture, now: i64) -> Option<crate::teammate_stall::Stall> {
    crate::execution::journal_reports(
        &f.service.journal.lock().unwrap().db,
        &Target::Session {
            session_id: "session-1".into(),
        },
        now,
    )
    .unwrap()
    .0
    .attention
    .stall
}

#[test]
fn an_idle_teammate_with_unfinished_work_notifies_the_lead_once_the_bound_passes() {
    // The turn ends at 103; idle_after_secs defaults to 600.
    for stop in ["end_turn", "max_tokens"] {
        let mut f = fixture();
        finish_queued_with(&mut f, stop);
        bind_stall_lead(&f);
        assert_eq!(stall_at(&f, 702), None, "{stop}");
        assert!(stall_notices_at(&f, 702, true).is_empty(), "{stop}");
        assert_eq!(
            stall_at(&f, 703),
            Some(crate::teammate_stall::Stall {
                reason: crate::teammate_stall::Reason::IdleUnfinished,
                last_activity: 103,
                notice_registration_refused: false,
                notice_exhausted: false,
            }),
            "{stop}"
        );
        let failed = stall_notices_at(&f, 703, false);
        assert_eq!(failed.len(), 1, "{stop}");
        assert_eq!(failed[0].0, "lead@fixture.node");
        assert!(failed[0].1.contains("idle_unfinished"), "{}", failed[0].1);
        let retried = stall_notices_at(&f, 708, true);
        assert_eq!(retried, failed, "{stop}: a retry changed its key");
        assert!(stall_notices_at(&f, 2_000, true).is_empty(), "{stop}");
    }
}

#[test]
fn a_new_turn_or_a_stop_before_the_bound_sends_no_idle_notice() {
    for state in ["working", "stopped"] {
        let mut f = fixture();
        finish_queued_with(&mut f, "end_turn");
        bind_stall_lead(&f);
        // The session leaves `background` as a new turn or a stop moves it.
        f.service
            .journal
            .lock()
            .unwrap()
            .db
            .execute("UPDATE sessions SET state=?1", [state])
            .unwrap();
        assert!(stall_notices_at(&f, 703, true).is_empty(), "{state}");
    }
}

#[test]
fn refusal_and_cancelled_turns_and_an_open_interrupt_send_no_idle_notice() {
    let mut f = fixture();
    finish_queued_with(&mut f, "refusal");
    bind_stall_lead(&f);
    let reasons: Vec<String> = {
        let journal = f.service.journal.lock().unwrap();
        let mut statement = journal
            .db
            .prepare("SELECT reason FROM teammate_stalls")
            .unwrap();
        statement
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    };
    assert_eq!(reasons, ["provider_refusal"]);
    let sent = stall_notices_at(&f, 2_000, true);
    assert_eq!(sent.len(), 1);
    assert!(sent[0].1.contains("provider_refusal"), "{}", sent[0].1);
    assert!(stall_notices_at(&f, 3_000, true).is_empty());

    let mut f = fixture();
    finish_queued_with(&mut f, "cancelled");
    bind_stall_lead(&f);
    assert!(stall_notices_at(&f, 2_000, true).is_empty());

    for open in ["stop_unqualified", "requested"] {
        let mut f = fixture();
        finish_queued_with(&mut f, "end_turn");
        bind_stall_lead(&f);
        f.service
            .journal
            .lock()
            .unwrap()
            .db
            .execute(
                "INSERT OR REPLACE INTO interrupts VALUES('session-1',1,'turn-2',?1,103)",
                [open],
            )
            .unwrap();
        assert!(stall_notices_at(&f, 2_000, true).is_empty(), "{open}");
    }
}

/// Per-run planted token: `len` bytes from `/dev/urandom`, mapped onto `alphabet`.
fn planted_token(len: usize, alphabet: &[u8]) -> String {
    use std::io::Read;
    let mut bytes = vec![0u8; len];
    std::fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut bytes)
        .unwrap();
    bytes
        .iter()
        .map(|b| char::from(alphabet[usize::from(*b) % alphabet.len()]))
        .collect()
}
const ALNUM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const HEX: &[u8] = b"0123456789abcdef";

/// A UUID-shaped planted token (`8-4-4-4-12` hex).
fn uuid_token() -> String {
    [8, 4, 4, 4, 12].map(|n| planted_token(n, HEX)).join("-")
}

/// How many 16-byte windows of `token` occur in `haystack`.
fn substring_hits(haystack: &str, token: &str) -> usize {
    (0..=token.len().saturating_sub(16))
        .filter(|&i| haystack.contains(&token[i..i + 16]))
        .count()
}

/// Parks one request, rewrites its raw ACP params, and returns the list reply and the raw record.
fn action_reading(f: &Fixture, raw: &serde_json::Value, id: &str) -> (String, String) {
    let mut pending = parked(f);
    pending.raw = raw.clone();
    let record = serde_json::to_string(&pending).unwrap();
    f.service
        .journal
        .lock()
        .unwrap()
        .db
        .execute(
            "UPDATE native_pending SET record=?1 WHERE approval_id=?2",
            [record.clone(), pending.approval_id.clone()],
        )
        .unwrap();
    let reply = f
        .service
        .lifecycle(
            peer(),
            ControlRequest {
                version: crate::protocol::CONTROL_VERSION,
                request_id: id.into(),
                target: None,
                action: Action::List(crate::protocol::ListArgs { max_sessions: 64 }),
                deadline: None,
            },
            110,
        )
        .unwrap();
    (serde_json::to_string(&reply).unwrap(), record)
}

fn action_of(reply: &str) -> serde_json::Value {
    let reply: serde_json::Value = serde_json::from_str(reply).unwrap();
    let pending = &reply["list"]["sessions"][0]["status"]["attention"]["pending_approval"];
    assert!(pending.is_object(), "no pending approval");
    pending
        .get("action")
        .cloned()
        .unwrap_or(serde_json::Value::Null)
}

fn awaiting_fixture() -> Fixture {
    let mut f = fixture_with_control(false, i64::MAX, Some(16), None, None, &mut |control| {
        control.stall_notice_limits.input_wait_secs = 0;
    });
    pending_decision_titled(&mut f, "untrusted tool title");
    f
}

fn tool(kind: &str, extra: serde_json::Value) -> serde_json::Value {
    let mut call = serde_json::json!({"toolCallId":"tool","kind":kind,"title":"t"});
    call.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    serde_json::json!({"sessionId":"native","toolCall":call})
}

#[test]
fn c4_pending_action_is_a_structural_projection_by_kind() {
    let f = awaiting_fixture();
    let hex = planted_token(32, HEX);
    let short = planted_token(20, ALNUM);
    let (uuid_a, uuid_b) = (uuid_token(), uuid_token());
    let exec = |command: serde_json::Value| {
        tool(
            "execute",
            serde_json::json!({"rawInput":{"command":command}}),
        )
    };
    let read =
        |locations: serde_json::Value| tool("read", serde_json::json!({"locations":locations}));
    let cases: Vec<(serde_json::Value, serde_json::Value, Vec<&str>)> = vec![
        (
            exec(serde_json::json!(hex)),
            serde_json::json!({"more":0,"withheld":true}),
            vec![&hex],
        ),
        (
            exec(serde_json::json!(format!(
                "curl -H 'Authorization: Bearer {hex}' https://h/p?k={hex}"
            ))),
            serde_json::json!({"subject":"curl","more":5}),
            vec![&hex],
        ),
        (
            exec(serde_json::json!(format!("FOO={short} cmd"))),
            serde_json::json!({"more":1,"withheld":true}),
            vec![&short],
        ),
        (
            read(serde_json::json!([{"path":"/a/b/id_x"}])),
            serde_json::json!({"subject":"id_x","more":0}),
            vec![],
        ),
        (read(serde_json::json!([])), serde_json::Value::Null, vec![]),
        (
            read(
                serde_json::json!([{"path":"/a/b/id_x"},{"path":format!("/s/{short}")},{"path":"/c"}]),
            ),
            serde_json::json!({"subject":"id_x","more":2}),
            vec![&short],
        ),
        (
            tool(
                "fetch",
                serde_json::json!({"rawInput":{"url":format!("https://u:{short}@h.example:8443/p?k={hex}")}}),
            ),
            serde_json::json!({"subject":"h.example","more":0}),
            vec![&short, &hex],
        ),
        (
            tool(
                "fetch",
                serde_json::json!({"rawInput":{"url":"https://evil.example\\@good.example/"}}),
            ),
            serde_json::json!({"subject":"evil.example","more":0}),
            vec![],
        ),
        (
            exec(serde_json::json!([short, "x"])),
            serde_json::Value::Null,
            vec![&short],
        ),
        (
            tool("execute", serde_json::json!({"title":short})),
            serde_json::Value::Null,
            vec![&short],
        ),
        (
            exec(serde_json::json!(format!("/bin/{uuid_a}.{uuid_b}"))),
            serde_json::json!({"more":0,"withheld":true}),
            vec![&uuid_a, &uuid_b],
        ),
    ];
    let mut swept = 0;
    for (i, (raw, expected, planted)) in cases.iter().enumerate() {
        let (reply, record) = action_reading(&f, raw, &format!("c4-{i}"));
        assert_eq!(action_of(&reply), *expected, "case {i}");
        for token in planted {
            assert!(
                substring_hits(&record, token) >= 1,
                "case {i}: live control did not fire"
            );
            assert_eq!(
                substring_hits(&reply, token),
                0,
                "case {i}: planted token leaked"
            );
            swept += 1;
        }
    }
    assert_eq!(swept, 10);
}

#[test]
fn c4t_token_shapes_are_withheld_and_the_residual_is_pinned() {
    let f = awaiting_fixture();
    let upper: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let secrets = [
        format!("ghp_{}", planted_token(36, ALNUM)),
        format!("github_pat_{}", planted_token(40, ALNUM)),
        format!("sk-{}", planted_token(20, ALNUM)),
        format!("xoxb-{}", planted_token(20, ALNUM)),
        format!("AKIA{}", planted_token(16, upper)),
        planted_token(32, ALNUM),
    ];
    let mut swept = 0;
    for (i, secret) in secrets.iter().enumerate() {
        let positions = [
            tool(
                "execute",
                serde_json::json!({"rawInput":{"command":format!("{secret} --x")}}),
            ),
            tool(
                "read",
                serde_json::json!({"locations":[{"path":format!("/k/{secret}")}]}),
            ),
            tool(
                "fetch",
                serde_json::json!({"rawInput":{"url":format!("https://{secret}.example/")}}),
            ),
        ];
        for (j, raw) in positions.iter().enumerate() {
            let (reply, record) = action_reading(&f, raw, &format!("c4t-{i}-{j}"));
            let action = action_of(&reply);
            assert_eq!(action["withheld"], true, "shape {i} position {j}");
            assert!(action.get("subject").is_none(), "shape {i} position {j}");
            assert!(substring_hits(&record, secret) >= 1);
            assert_eq!(
                substring_hits(&reply, secret),
                0,
                "shape {i} position {j} leaked"
            );
            swept += 1;
        }
    }
    assert_eq!(swept, 18);
    // The documented residual: these pass on purpose. Widening the rule updates this cell.
    let residual = [planted_token(20, ALNUM), uuid_token()];
    for (i, token) in residual.iter().enumerate() {
        let raw = tool("execute", serde_json::json!({"rawInput":{"command":token}}));
        let (reply, _) = action_reading(&f, &raw, &format!("c4t-residual-{i}"));
        assert!(
            action_of(&reply) == serde_json::json!({"subject":token,"more":0}),
            "residual {i} did not pass"
        );
    }
}

#[test]
fn c0_harness_address_forms_match_the_executor_serializer() {
    let forms: Vec<serde_json::Value> = serde_json::from_str(include_str!(
        "../../../tests/vectors/executor-lifecycle/v1/harness_address_forms.json"
    ))
    .unwrap();
    let address = forms[0]["address"].as_str().unwrap().to_owned();
    let resolved = serde_json::to_value(crate::protocol::HarnessAddressReport {
        state: crate::protocol::HarnessAddressState::Resolved,
        address: Some(address),
        reason: None,
        state_epoch: None,
        incarnation: None,
    })
    .unwrap();
    let pending = serde_json::to_value(crate::protocol::HarnessAddressReport {
        state: crate::protocol::HarnessAddressState::Pending,
        address: None,
        reason: None,
        state_epoch: None,
        incarnation: None,
    })
    .unwrap();
    let attested = serde_json::to_value(crate::protocol::HarnessAddressReport {
        state: crate::protocol::HarnessAddressState::Resolved,
        address: forms[1]["address"].as_str().map(str::to_owned),
        reason: None,
        state_epoch: forms[1]["state_epoch"].as_str().map(str::to_owned),
        incarnation: forms[1]["incarnation"].as_u64(),
    })
    .unwrap();
    assert_eq!(forms[0], resolved);
    assert_eq!(forms[1], attested);
    assert_eq!(forms[2], pending);
}

/// C3: the journal migration adds the attestation columns to a pre-change database in place,
/// keeping every row.
#[test]
fn c3_harness_address_migration_keeps_every_row() {
    let db = rusqlite::Connection::open_in_memory().unwrap();
    db.execute_batch(
        "CREATE TABLE harness_addresses(session_id TEXT NOT NULL,generation INTEGER NOT NULL,address TEXT,pid INTEGER,start INTEGER,boot TEXT,state TEXT NOT NULL,reason TEXT,PRIMARY KEY(session_id,generation));
         INSERT INTO harness_addresses VALUES('s-1',1,'a@n',10,20,'boot','resolved',NULL),('s-2',3,NULL,NULL,NULL,NULL,'refused','none');",
    )
    .unwrap();
    let rows = |db: &rusqlite::Connection| -> Vec<String> {
        let mut query = db
            .prepare("SELECT json_array(session_id,generation,address,pid,start,boot,state,reason,activity_epoch,activity_incarnation) FROM harness_addresses ORDER BY session_id")
            .unwrap();
        query
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    };
    let want = vec![
        r#"["s-1",1,"a@n",10,20,"boot","resolved",null,null,null]"#.to_owned(),
        r#"["s-2",3,null,null,null,null,"refused","none",null,null]"#.to_owned(),
    ];
    crate::execution::initialize(&db).unwrap();
    assert_eq!(rows(&db), want);
    crate::execution::initialize(&db).unwrap();
    assert_eq!(rows(&db), want, "the migration is idempotent");
}

#[test]
fn f1_f2_pre_write_busy_recovers_and_settled_op_is_never_clobbered() {
    let mut f = fixture_with_turn_budget_in(false, i64::MAX, Some(4), None);
    let n_id = queue(&f);
    let sub_n = f
        .service
        .journal
        .lock()
        .unwrap()
        .reserve_native(n_id, &f.driver, EPOCH, &|| Ok(101))
        .unwrap()
        .unwrap();
    let frame_n = f.driver.begin(sub_n.command.clone()).unwrap();

    thread_local! {
        static BLOCKER: std::cell::RefCell<Option<rusqlite::Connection>> = const { std::cell::RefCell::new(None) };
    }
    fn release_writer(_: i32) -> bool {
        BLOCKER.with(|slot| slot.take().unwrap().execute_batch("ROLLBACK").unwrap());
        false
    }
    let (mut end, reader) = std::os::unix::net::UnixStream::pair().unwrap();
    {
        let mut j = f.service.journal.lock().unwrap();
        let blocker = rusqlite::Connection::open(j.db.path().unwrap()).unwrap();
        blocker.execute_batch("BEGIN IMMEDIATE").unwrap();
        BLOCKER.with(|slot| slot.replace(Some(blocker)));
        j.db.busy_handler(Some(release_writer)).unwrap();
        let mut writer = crate::supervisor::DeadlineIo::new(
            &mut end,
            std::time::Instant::now() + std::time::Duration::from_secs(2),
        )
        .unwrap();
        assert!(j
            .write_reserved_native(&sub_n, frame_n.clone(), &|| Ok(102), &mut writer)
            .unwrap());
        BLOCKER.with(|slot| assert!(slot.borrow().is_none()));
        j.db.busy_handler(None).unwrap();
    }
    let wire = read_wire(end, reader);
    assert_eq!(String::from_utf8_lossy(&wire).lines().count(), 1);
    assert_eq!(serde_json::from_slice::<Frame>(&wire).unwrap(), frame_n);

    // Re-running on the already-submitted op returns RequestConflict and preserves 'submitted'
    // without poisoning sessions.
    let (mut w_end3, r_end3) = std::os::unix::net::UnixStream::pair().unwrap();
    let dup_res = {
        let mut writer = crate::supervisor::DeadlineIo::new(
            &mut w_end3,
            std::time::Instant::now() + std::time::Duration::from_secs(2),
        )
        .unwrap();
        f.service.journal.lock().unwrap().write_reserved_native(
            &sub_n,
            frame_n,
            &|| Ok(104),
            &mut writer,
        )
    };
    assert_eq!(dup_res.unwrap_err(), ErrorCode::RequestConflict);
    assert!(read_wire(w_end3, r_end3).is_empty());

    let (op_state2, sess_state2): (String, String) = {
        let j = f.service.journal.lock().unwrap();
        (
            j.db.query_row(
                "SELECT state FROM native_operations WHERE admission_id=?1",
                [n_id],
                |r| r.get(0),
            )
            .unwrap(),
            j.db.query_row("SELECT state FROM sessions WHERE id='session-1'", [], |r| {
                r.get(0)
            })
            .unwrap(),
        )
    };
    assert_eq!(op_state2, "submitted");
    assert_ne!(sess_state2, "unknown");
}

#[test]
fn f2_post_write_failure_marks_submitting_op_unknown_and_preserves_error() {
    let mut f = fixture_with_turn_budget_in(false, i64::MAX, Some(4), None);
    let n_id = queue(&f);
    let sub_n = f
        .service
        .journal
        .lock()
        .unwrap()
        .reserve_native(n_id, &f.driver, EPOCH, &|| Ok(101))
        .unwrap()
        .unwrap();
    let frame_n = f.driver.begin(sub_n.command.clone()).unwrap();

    // Drop read end so write_frame fails with EPIPE (ErrorCode::Storage).
    let (mut w_end, r_end) = std::os::unix::net::UnixStream::pair().unwrap();
    drop(r_end);
    let err = {
        let mut writer = crate::supervisor::DeadlineIo::new(
            &mut w_end,
            std::time::Instant::now() + std::time::Duration::from_secs(2),
        )
        .unwrap();
        f.service
            .journal
            .lock()
            .unwrap()
            .write_reserved_native(&sub_n, frame_n, &|| Ok(102), &mut writer)
            .unwrap_err()
    };
    assert_eq!(err, ErrorCode::Storage);

    let (op_state, sess_state): (String, String) = {
        let j = f.service.journal.lock().unwrap();
        (
            j.db.query_row(
                "SELECT state FROM native_operations WHERE admission_id=?1",
                [n_id],
                |r| r.get(0),
            )
            .unwrap(),
            j.db.query_row("SELECT state FROM sessions WHERE id='session-1'", [], |r| {
                r.get(0)
            })
            .unwrap(),
        )
    };
    assert_eq!(op_state, "unknown");
    assert_eq!(sess_state, "unknown");
}

#[test]
fn f1_f2_pre_write_commit_contention_rechecks_before_one_write() {
    let mut f = fixture_with_turn_budget_in(false, i64::MAX, Some(4), None);
    let n_id = queue(&f);
    let sub_n = f
        .service
        .journal
        .lock()
        .unwrap()
        .reserve_native(n_id, &f.driver, EPOCH, &|| Ok(101))
        .unwrap()
        .unwrap();
    let frame_n = f.driver.begin(sub_n.command.clone()).unwrap();

    // A rollback-journal reader blocks COMMIT (EXCLUSIVE lock) without blocking BEGIN IMMEDIATE.
    type BusyHook = Box<dyn FnMut(i32) -> bool>;
    thread_local! {
        static BUSY_HOOK: std::cell::RefCell<Option<BusyHook>> =
            std::cell::RefCell::new(None);
    }
    fn busy_dispatch(attempts: i32) -> bool {
        BUSY_HOOK.with(|cell| cell.borrow_mut().as_mut().is_some_and(|cb| cb(attempts)))
    }
    struct BusyHookGuard;
    impl Drop for BusyHookGuard {
        fn drop(&mut self) {
            BUSY_HOOK.with(|cell| *cell.borrow_mut() = None);
        }
    }
    let _hook_guard = BusyHookGuard;
    let (busy_tx, busy_rx) = std::sync::mpsc::channel();
    let triggered = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let released = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let triggered_cb = std::sync::Arc::clone(&triggered);
    let released_cb = std::sync::Arc::clone(&released);
    BUSY_HOOK.with(|cell| {
        *cell.borrow_mut() = Some(Box::new(move |_attempts| {
            if !triggered_cb.swap(true, std::sync::atomic::Ordering::SeqCst) {
                let _ = busy_tx.send(());
                return false;
            }
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while !released_cb.load(std::sync::atomic::Ordering::SeqCst) {
                if std::time::Instant::now() >= deadline {
                    return false;
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            true
        }));
    });
    let journal_path = {
        let j = f.service.journal.lock().unwrap();
        j.db.busy_handler(Some(busy_dispatch)).unwrap();
        j.db.path().unwrap().to_owned()
    };
    let reader = rusqlite::Connection::open(&journal_path).unwrap();
    reader.execute_batch("BEGIN").unwrap();
    let _: i64 = reader
        .query_row("SELECT COUNT(*) FROM sessions", [], |r| r.get(0))
        .unwrap();
    let releaser = std::thread::spawn(move || {
        let recv = busy_rx.recv_timeout(std::time::Duration::from_secs(5));
        let _ = reader.execute_batch("ROLLBACK");
        released.store(true, std::sync::atomic::Ordering::SeqCst);
        recv.expect("writer never observed SQLITE_BUSY within 5s");
    });

    let (mut w_end, r_end) = std::os::unix::net::UnixStream::pair().unwrap();
    let written = {
        let mut writer = crate::supervisor::DeadlineIo::new(
            &mut w_end,
            std::time::Instant::now() + std::time::Duration::from_secs(2),
        )
        .unwrap();
        f.service
            .journal
            .lock()
            .unwrap()
            .write_reserved_native(&sub_n, frame_n, &|| Ok(102), &mut writer)
            .unwrap()
    };
    releaser.join().unwrap();
    assert!(written);
    let wire = read_wire(w_end, r_end);
    assert_eq!(
        String::from_utf8_lossy(&wire).lines().count(),
        1,
        "pre-write commit retry must write once: {wire:?}"
    );

    let op_state: String = {
        let j = f.service.journal.lock().unwrap();
        j.db.query_row(
            "SELECT state FROM native_operations WHERE admission_id=?1",
            [n_id],
            |r| r.get(0),
        )
        .unwrap()
    };
    assert_eq!(op_state, "submitted");
}

#[test]
fn reserved_prompt_restart_or_expiry_reports_not_written() {
    for restart in [false, true] {
        let mut f = fixture_with_turn_budget_in(false, i64::MAX, Some(4), None);
        let id = queue(&f);
        let sub = f
            .service
            .journal
            .lock()
            .unwrap()
            .reserve_native(id, &f.driver, EPOCH, &|| Ok(101))
            .unwrap()
            .unwrap();
        let frame = f.driver.begin(sub.command.clone()).unwrap();
        let (mut end, reader) = std::os::unix::net::UnixStream::pair().unwrap();
        if restart {
            drop(f.service);
            f.service = ControlService::open(
                &f.configuration.paths.journal,
                xmsg::client::current_uid(),
                f.configuration.control.clone(),
                ProvisionedCredentials::from_bytes(OWNER, APPROVAL_PROOF).unwrap(),
            )
            .unwrap();
            crate::supervisor::reconcile_on_start(
                &f.configuration.paths.runtime_root,
                &f.service,
                102,
            )
            .unwrap();
        } else {
            let mut writer =
                crate::supervisor::DeadlineIo::new(&mut end, std::time::Instant::now()).unwrap();
            let err = f
                .service
                .journal
                .lock()
                .unwrap()
                .write_reserved_native(&sub, frame, &|| Ok(102), &mut writer)
                .unwrap_err();
            assert_eq!(err, ErrorCode::DeadlineExpired);
        }
        assert!(read_wire(end, reader).is_empty());
        assert_eq!(state(&f, id), "not_written");
        let mut j = f.service.journal.lock().unwrap();
        let reply = j
            .lookup_attested(
                "worker",
                &crate::protocol::LookupArgs {
                    request_id: "send".into(),
                    spawn: None,
                },
            )
            .unwrap();
        assert_eq!(
            reply.receipt.submission,
            crate::protocol::Submission::NotWritten
        );
        let active: Option<String> =
            j.db.query_row(
                "SELECT active_turn FROM sessions WHERE id='session-1'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(active, None);
    }
}

#[test]
fn f7_crash_between_pre_write_commit_and_write_frame_stays_unknown_and_never_resends() {
    let mut f = fixture_with_turn_budget_in(false, i64::MAX, Some(4), None);
    let n_id = queue(&f);
    let sub_n = f
        .service
        .journal
        .lock()
        .unwrap()
        .reserve_native(n_id, &f.driver, EPOCH, &|| Ok(101))
        .unwrap()
        .unwrap();
    let frame_n = f.driver.begin(sub_n.command.clone()).unwrap();

    // Simulate a write failure after Tx1 committed 'unknown' (using a closed reader pipe).
    let (mut w_end, r_end) = std::os::unix::net::UnixStream::pair().unwrap();
    drop(r_end);
    let err = {
        let mut writer = crate::supervisor::DeadlineIo::new(
            &mut w_end,
            std::time::Instant::now() + std::time::Duration::from_secs(2),
        )
        .unwrap();
        f.service
            .journal
            .lock()
            .unwrap()
            .write_reserved_native(&sub_n, frame_n.clone(), &|| Ok(102), &mut writer)
            .unwrap_err()
    };
    assert_eq!(err, ErrorCode::Storage);

    let op_state: String = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row(
            "SELECT state FROM native_operations WHERE admission_id=?1",
            [n_id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(op_state, "unknown");

    // Retrying with a live pipe must refuse (RequestConflict) and never resend.
    let (mut w2, r2) = std::os::unix::net::UnixStream::pair().unwrap();
    let retry_err = {
        let mut writer = crate::supervisor::DeadlineIo::new(
            &mut w2,
            std::time::Instant::now() + std::time::Duration::from_secs(2),
        )
        .unwrap();
        f.service
            .journal
            .lock()
            .unwrap()
            .write_reserved_native(&sub_n, frame_n, &|| Ok(103), &mut writer)
            .unwrap_err()
    };
    assert_eq!(retry_err, ErrorCode::RequestConflict);
    let wire = read_wire(w2, r2);
    assert!(wire.is_empty(), "unknown op must never resend: {wire:?}");
    let mut journal = f.service.journal.lock().unwrap();
    journal.settle_unwritten(None).unwrap();
    let reply = journal
        .lookup_attested(
            "worker",
            &crate::protocol::LookupArgs {
                request_id: "send".into(),
                spawn: None,
            },
        )
        .unwrap();
    assert_eq!(
        reply.receipt.submission,
        crate::protocol::Submission::Unknown
    );
}

#[test]
fn s12_f2_stall_notice_releases_journal_lock_and_tx_during_send() {
    let f = fixture();
    f.service
        .journal
        .lock()
        .unwrap()
        .db
        .execute(
            "INSERT INTO stall_lead_bindings(session_id,generation,address) VALUES('session-1',1,'lead@local')",
            [],
        )
        .unwrap();
    let native = binding(&f.service.journal.lock().unwrap().db, "session-1", 1).unwrap();
    {
        let j = f.service.journal.lock().unwrap();
        j.db.execute("UPDATE sessions SET state='ended' WHERE id='session-1'", [])
            .unwrap();
        crate::teammate_stall::record(
            &j.db,
            &native.identity,
            crate::teammate_stall::Reason::ProcessExit,
            "c1",
            100,
        )
        .unwrap();
    }
    let journal_path = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .path()
        .unwrap()
        .to_owned();
    let mut saw_send = false;
    crate::teammate_stall::notify_one_at_with_liveness(
        &f.service,
        10_000,
        &mut |_| {
            assert!(
                f.service.journal.try_lock().is_ok(),
                "journal mutex must not be held during is_live"
            );
            Some(true)
        },
        &mut |_, _, _| {
            assert!(
                f.service.journal.try_lock().is_ok(),
                "journal mutex must not be held during send"
            );
            let conn = rusqlite::Connection::open(&journal_path).unwrap();
            conn.execute_batch("BEGIN IMMEDIATE; ROLLBACK;").unwrap();
            saw_send = true;
            true
        },
    )
    .unwrap();
    assert!(saw_send);
}

#[test]
fn f3_submit_native_decision_tx2_busy_retries_and_writes_once() {
    let mut f = fixture();
    let call = pending_decision(&mut f);
    let approval_id = call.confirmation.approval_id.clone();
    f.service
        .native_approval(peer(), APPROVAL_PROOF, call)
        .unwrap();

    // Hold BEGIN IMMEDIATE on a separate connection until the writer provably observes busy,
    // then release so the writer retries and writes once.
    type BusyHook = Box<dyn FnMut(i32) -> bool>;
    thread_local! {
        static BUSY_HOOK: std::cell::RefCell<Option<BusyHook>> =
            std::cell::RefCell::new(None);
    }
    fn busy_dispatch(attempts: i32) -> bool {
        BUSY_HOOK.with(|cell| cell.borrow_mut().as_mut().is_some_and(|cb| cb(attempts)))
    }
    struct BusyHookGuard;
    impl Drop for BusyHookGuard {
        fn drop(&mut self) {
            BUSY_HOOK.with(|cell| *cell.borrow_mut() = None);
        }
    }
    let _hook_guard = BusyHookGuard;
    let (busy_tx, busy_rx) = std::sync::mpsc::channel();
    let triggered = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let released = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let triggered_cb = std::sync::Arc::clone(&triggered);
    let released_cb = std::sync::Arc::clone(&released);
    BUSY_HOOK.with(|cell| {
        *cell.borrow_mut() = Some(Box::new(move |_attempts| {
            if !triggered_cb.swap(true, std::sync::atomic::Ordering::SeqCst) {
                let _ = busy_tx.send(());
            }
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while !released_cb.load(std::sync::atomic::Ordering::SeqCst) {
                if std::time::Instant::now() >= deadline {
                    return false;
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            true
        }));
    });
    let journal_path = {
        let j = f.service.journal.lock().unwrap();
        j.db.busy_handler(Some(busy_dispatch)).unwrap();
        j.db.path().unwrap().to_owned()
    };
    let blocker = rusqlite::Connection::open(&journal_path).unwrap();
    blocker.execute_batch("BEGIN IMMEDIATE").unwrap();
    let releaser = std::thread::spawn(move || {
        let recv = busy_rx.recv_timeout(std::time::Duration::from_secs(5));
        let _ = blocker.execute_batch("ROLLBACK");
        released.store(true, std::sync::atomic::Ordering::SeqCst);
        recv.expect("writer never observed SQLITE_BUSY within 5s");
    });

    let (mut w_end, r_end) = std::os::unix::net::UnixStream::pair().unwrap();
    {
        let mut writer = crate::supervisor::DeadlineIo::new(
            &mut w_end,
            std::time::Instant::now() + std::time::Duration::from_secs(2),
        )
        .unwrap();
        f.service
            .journal
            .lock()
            .unwrap()
            .submit_native_decision(&approval_id, &mut f.driver, EPOCH, &|| Ok(105), &mut writer)
            .unwrap();
    }
    releaser.join().unwrap();

    let wire = read_wire(w_end, r_end);
    assert_eq!(
        String::from_utf8_lossy(&wire).lines().count(),
        1,
        "frame must be written once: {wire:?}"
    );
    let state: String = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row(
            "SELECT state FROM native_pending WHERE approval_id=?1",
            [&approval_id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(state, "response_submitted");
}

#[test]
fn f4_expire_native_pending_reports_busy_and_recovers_without_reviving() {
    let mut f = fixture();
    let call = pending_decision(&mut f);
    let approval_id = call.confirmation.approval_id.clone();
    let native = binding(&f.service.journal.lock().unwrap().db, "session-1", 1).unwrap();

    let journal_path = {
        let j = f.service.journal.lock().unwrap();
        j.db.busy_timeout(std::time::Duration::from_millis(500))
            .unwrap();
        j.db.path().unwrap().to_owned()
    };
    let blocker = rusqlite::Connection::open(&journal_path).unwrap();
    blocker.execute_batch("BEGIN IMMEDIATE").unwrap();

    // While a writer holds the lock past the 500ms busy timeout, expire_native_pending
    // returns JournalBusy (never Storage).
    let busy = f
        .service
        .journal
        .lock()
        .unwrap()
        .expire_native_pending(&native, 10_000)
        .unwrap_err();
    assert_eq!(busy, ErrorCode::JournalBusy);

    blocker.execute_batch("ROLLBACK").unwrap();
    drop(blocker);

    // Once released, the expired request is still eligible and expires cleanly.
    let expired = f
        .service
        .journal
        .lock()
        .unwrap()
        .expire_native_pending(&native, 10_000)
        .unwrap();
    assert_eq!(expired.len(), 1);
    assert_eq!(expired[0].approval_id, approval_id);
}

#[test]
fn s12_f6_scoped_revoke_and_replace_policy_spare_running_session_while_disable_stops() {
    let mut f = fixture();
    f.service
        .journal
        .lock()
        .unwrap()
        .queue_native(1, &|| Ok(101))
        .unwrap();
    let (res, wire) = submit(&mut f, 1, EPOCH);
    assert!(res.unwrap());
    let Frame::Request(request) = serde_json::from_slice::<Frame>(&wire).unwrap() else {
        panic!("initial prompt expected");
    };
    let native = binding(&f.service.journal.lock().unwrap().db, "session-1", 1).unwrap();

    // Add an unrelated second profile so we can revoke it while `default` stays enabled.
    let mut second_profile = f.configuration.control.profiles[0].clone();
    second_profile.id = "profile-b".into();
    f.configuration.control.revision = 2;
    f.configuration.control.profiles.push(second_profile);
    f.service
        .admin(
            peer(),
            OWNER,
            AdminCommand::ReplacePolicy {
                request_id: "add-profile-b".into(),
                expected_revision: 1,
                configuration: f.configuration.control.clone(),
            },
            105,
        )
        .unwrap();
    f.service
        .admin(
            peer(),
            OWNER,
            AdminCommand::RevokeProfile {
                request_id: "revoke-profile-b".into(),
                expected_revision: 2,
                profile_id: "profile-b".into(),
            },
            106,
        )
        .unwrap();

    // Drive turn end on the session running on `default`: scoped revoke & ReplacePolicy must spare it.
    let events = f
        .driver
        .observe(Frame::Success(Success {
            jsonrpc: "2.0".into(),
            id: request.id.clone(),
            result: serde_json::json!({"stopReason": "end_turn"}),
        }))
        .unwrap();
    for event in &events {
        f.service
            .journal
            .lock()
            .unwrap()
            .observe_native(&native, &f.driver, event, Some(&request.id), &|| Ok(108))
            .unwrap();
    }
    let sess_state: String = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row("SELECT state FROM sessions WHERE id='session-1'", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(sess_state, "background");

    // Negative control: global DisableRuntime still stops the running session at turn end.
    f.service
        .admin(
            peer(),
            OWNER,
            AdminCommand::DisableRuntime {
                request_id: "disable-global".into(),
                expected_revision: 3,
            },
            109,
        )
        .unwrap();
    let turn_id = events
        .iter()
        .find_map(|e| match e {
            crate::acp::Event::PromptFinished { turn_id, .. } => Some(turn_id.as_str()),
            _ => None,
        })
        .unwrap();
    let _ = f.service.journal.lock().unwrap().db.execute(
        "UPDATE sessions SET state='running', active_turn=?1 WHERE id='session-1'",
        [turn_id],
    );
    let _ = f.service.journal.lock().unwrap().db.execute(
        "UPDATE native_operations SET state='submitted' WHERE admission_id=1",
        [],
    );
    for event in &events {
        f.service
            .journal
            .lock()
            .unwrap()
            .observe_native(&native, &f.driver, event, Some(&request.id), &|| Ok(110))
            .unwrap();
    }
    let sess_state2: String = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row("SELECT state FROM sessions WHERE id='session-1'", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(sess_state2, "unknown");
}

#[test]
fn s12_f6_same_profile_revocation_wins_over_historical_receipt_revision() {
    let mut f = fixture();
    f.service
        .journal
        .lock()
        .unwrap()
        .queue_native(1, &|| Ok(101))
        .unwrap();
    let (res, wire) = submit(&mut f, 1, EPOCH);
    assert!(res.unwrap());
    let Frame::Request(request) = serde_json::from_slice::<Frame>(&wire).unwrap() else {
        panic!("initial prompt expected");
    };
    let native = binding(&f.service.journal.lock().unwrap().db, "session-1", 1).unwrap();

    // Advance revision while keeping the active profile, then revoke that same profile.
    let active_profile_id = f.configuration.control.profiles[0].id.clone();
    let mut second_profile = f.configuration.control.profiles[0].clone();
    second_profile.id = "profile-b".into();
    f.configuration.control.revision = 2;
    f.configuration.control.profiles.push(second_profile);
    f.service
        .admin(
            peer(),
            OWNER,
            AdminCommand::ReplacePolicy {
                request_id: "add-profile-b".into(),
                expected_revision: 1,
                configuration: f.configuration.control.clone(),
            },
            105,
        )
        .unwrap();
    f.service
        .admin(
            peer(),
            OWNER,
            AdminCommand::RevokeProfile {
                request_id: "revoke-active-profile".into(),
                expected_revision: 2,
                profile_id: active_profile_id,
            },
            106,
        )
        .unwrap();

    let events = f
        .driver
        .observe(Frame::Success(Success {
            jsonrpc: "2.0".into(),
            id: request.id.clone(),
            result: serde_json::json!({"stopReason": "end_turn"}),
        }))
        .unwrap();
    for event in &events {
        f.service
            .journal
            .lock()
            .unwrap()
            .observe_native(&native, &f.driver, event, Some(&request.id), &|| Ok(108))
            .unwrap();
    }
    let sess_state: String = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row("SELECT state FROM sessions WHERE id='session-1'", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(
        sess_state, "unknown",
        "current revocation of the same profile must beat the receipt's historical revision"
    );
}

#[test]
fn s11_f3_resume_process_one_settles_refused_reconnect_and_advances() {
    let mut f = fixture();
    f.record
        .capabilities
        .push(crate::capability::Capability::Reconnect);
    let policy = replace_adapter_policy(&f);
    f.service.journal.lock().unwrap().runtime_policy = Some(policy);
    let r1 = admit_reconnect(
        &f,
        "resume-refused-1",
        crate::protocol::ResumeKind::Reconnect,
    );
    assert!(matches!(
        r1.receipt.authorization,
        crate::protocol::Authorization::Allowed { .. }
    ));
    let r2 = admit_reconnect(&f, "resume-ok-2", crate::protocol::ResumeKind::Reconnect);
    assert!(matches!(
        r2.receipt.authorization,
        crate::protocol::Authorization::Allowed { .. }
    ));

    // Force first execution non-running so first process_one hits UnknownTarget.
    f.service
        .journal
        .lock()
        .unwrap()
        .db
        .execute(
            "UPDATE executions SET state='stopped' WHERE session_id='session-1'",
            [],
        )
        .unwrap();
    let err = crate::resume::process_one(&f.service, &f.configuration, &|| Ok(104)).unwrap_err();
    assert_eq!(err, ErrorCode::UnknownTarget);
    let first_state: String = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row(
            "SELECT state FROM native_operations WHERE admission_id=2",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(first_state, "refused");

    // Restore running; next process_one must advance to admission_id=3 instead of spinning on 2.
    f.service
        .journal
        .lock()
        .unwrap()
        .db
        .execute(
            "UPDATE executions SET state='running' WHERE session_id='session-1'",
            [],
        )
        .unwrap();
    crate::resume::process_one(&f.service, &f.configuration, &|| Ok(105)).unwrap();
    let second_state: String = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row(
            "SELECT state FROM native_operations WHERE admission_id=3",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_ne!(second_state, "refused");
}

#[test]
fn s11_f3_schedule_refusal_settles_native_operation_and_advances() {
    let mut f = fixture();
    // Start a turn so Steer is admitted at lifecycle().
    let prompt_id = queue(&f);
    let (res, wire) = submit(&mut f, prompt_id, EPOCH);
    assert!(res.unwrap());
    let Frame::Request(_prompt_req) = serde_json::from_slice::<Frame>(&wire).unwrap() else {
        panic!("initial prompt expected");
    };
    let turn_id = f.driver.active_turn_id().unwrap().to_owned();
    let _native = binding(&f.service.journal.lock().unwrap().db, "session-1", 1).unwrap();

    // Admitted Steer on the active turn, queued, then the turn finishes before Steer submits.
    let steer_req = ControlRequest {
        version: 1,
        request_id: "steer-stale-1".into(),
        target: Some(Target::Turn {
            session_id: "session-1".into(),
            generation: 1,
            turn_id,
        }),
        action: Action::Steer(crate::protocol::SteerArgs {
            text: "late steer".into(),
        }),
        deadline: Some(170),
    };
    let steer_reply = f.service.lifecycle(peer(), steer_req, 102).unwrap();
    assert!(matches!(
        steer_reply.receipt.authorization,
        crate::protocol::Authorization::Allowed { .. }
    ));
    let steer_id: i64 = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row(
            "SELECT id FROM admissions WHERE request_id='steer-stale-1'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    f.service
        .journal
        .lock()
        .unwrap()
        .queue_native(steer_id, &|| Ok(102))
        .unwrap();

    // Next Send queued after Steer.
    let send_req = ControlRequest {
        version: 1,
        request_id: "send-after-steer-2".into(),
        target: Some(Target::Execution {
            session_id: "session-1".into(),
            generation: 1,
        }),
        action: Action::Send(crate::protocol::SendArgs {
            text: "next prompt".into(),
            prefer_live: None,
        }),
        deadline: Some(170),
    };
    let send_reply = f.service.lifecycle(peer(), send_req, 103).unwrap();
    assert!(matches!(
        send_reply.receipt.authorization,
        crate::protocol::Authorization::Allowed { .. }
    ));
    let send_id: i64 = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row(
            "SELECT id FROM admissions WHERE request_id='send-after-steer-2'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    f.service
        .journal
        .lock()
        .unwrap()
        .queue_native(send_id, &|| Ok(103))
        .unwrap();

    // Clear active_turn so submitting Steer hits StaleTurn; settle_refused_operation moves it out of 'queued'.
    f.service
        .journal
        .lock()
        .unwrap()
        .db
        .execute(
            "UPDATE sessions SET active_turn=NULL WHERE id='session-1'",
            [],
        )
        .unwrap();
    let (mut writer_end, _reader) = std::os::unix::net::UnixStream::pair().unwrap();
    let mut writer = crate::supervisor::DeadlineIo::new(
        &mut writer_end,
        std::time::Instant::now() + std::time::Duration::from_secs(2),
    )
    .unwrap();
    let err = f
        .service
        .journal
        .lock()
        .unwrap()
        .submit_native(steer_id, &mut f.driver, EPOCH, &|| Ok(104), &mut writer)
        .unwrap_err();
    assert_eq!(err, ErrorCode::StaleTurn);
    f.service
        .journal
        .lock()
        .unwrap()
        .settle_refused_operation(steer_id, err, &|| Ok(104))
        .unwrap();

    // Queued query no longer sees steer_id; it picks send_id.
    let next_queued: i64 = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row(
            "SELECT n.admission_id FROM native_operations n JOIN admissions a ON a.id=n.admission_id WHERE n.session_id='session-1' AND n.generation=1 AND n.transport_epoch=?1 AND n.state='queued' ORDER BY CASE a.verb WHEN '\"interrupt\"' THEN 0 WHEN '\"steer\"' THEN 1 ELSE 2 END,n.admission_id LIMIT 1",
            [EPOCH],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(next_queued, send_id);
    let steer_state: String = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row(
            "SELECT state FROM native_operations WHERE admission_id=?1",
            [steer_id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(steer_state, "refused");
}

fn admit_test_action(
    f: &mut Fixture,
    request_id: &str,
    target: Target,
    action: Action,
    now: i64,
) -> i64 {
    let req = ControlRequest {
        version: 1,
        request_id: request_id.into(),
        target: Some(target),
        action,
        deadline: Some(now + 70),
    };
    let reply = f.service.lifecycle(peer(), req, now).unwrap();
    assert!(matches!(
        reply.receipt.authorization,
        crate::protocol::Authorization::Allowed { .. }
    ));
    f.service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row(
            "SELECT id FROM admissions WHERE request_id=?1",
            [request_id],
            |r| r.get(0),
        )
        .unwrap()
}

fn admit_steer(f: &mut Fixture, request_id: &str, turn_id: &str, now: i64) -> i64 {
    admit_test_action(
        f,
        request_id,
        Target::Turn {
            session_id: "session-1".into(),
            generation: 1,
            turn_id: turn_id.into(),
        },
        Action::Steer(crate::protocol::SteerArgs {
            text: "steer".into(),
        }),
        now,
    )
}

fn admit_send(f: &mut Fixture, request_id: &str, now: i64) -> i64 {
    admit_test_action(
        f,
        request_id,
        Target::Execution {
            session_id: "session-1".into(),
            generation: 1,
        },
        Action::Send(crate::protocol::SendArgs {
            text: "send".into(),
            prefer_live: None,
        }),
        now,
    )
}

#[test]
fn s11_f3_duplicate_settle_refused_operation_audits_once() {
    let mut f = fixture();
    let prompt_id = queue(&f);
    let (res, wire) = submit(&mut f, prompt_id, EPOCH);
    assert!(res.unwrap());
    let Frame::Request(_prompt_req) = serde_json::from_slice::<Frame>(&wire).unwrap() else {
        panic!("initial prompt expected");
    };
    let turn_id = f.driver.active_turn_id().unwrap().to_owned();
    let _native = binding(&f.service.journal.lock().unwrap().db, "session-1", 1).unwrap();

    // Case 1: unqueued admission settled twice -> 1 refused row, 1 audit row.
    let unqueued_id = admit_steer(&mut f, "req-dup-unqueued", &turn_id, 102);
    for _ in 0..2 {
        f.service
            .journal
            .lock()
            .unwrap()
            .settle_refused_operation(unqueued_id, ErrorCode::StaleTurn, &|| Ok(103))
            .unwrap();
    }
    let (ops_count, audit_count): (i64, i64) = {
        let j = f.service.journal.lock().unwrap();
        let ops =
            j.db.query_row(
                "SELECT COUNT(*) FROM native_operations WHERE admission_id=?1 AND state='refused'",
                [unqueued_id],
                |r| r.get(0),
            )
            .unwrap();
        let aud = j
            .db
            .query_row(
                "SELECT COUNT(*) FROM audit WHERE request_id='req-dup-unqueued' AND event LIKE 'operation_refused:%'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        (ops, aud)
    };
    assert_eq!((ops_count, audit_count), (1, 1));

    // Case 2: queued operation settled twice -> 1 refused row, 1 audit row.
    let queued_id = admit_steer(&mut f, "req-dup-queued", &turn_id, 104);
    f.service
        .journal
        .lock()
        .unwrap()
        .queue_native(queued_id, &|| Ok(105))
        .unwrap();
    for _ in 0..2 {
        f.service
            .journal
            .lock()
            .unwrap()
            .settle_refused_operation(queued_id, ErrorCode::StaleTurn, &|| Ok(106))
            .unwrap();
    }
    let (ops_count2, audit_count2): (i64, i64) = {
        let j = f.service.journal.lock().unwrap();
        let ops =
            j.db.query_row(
                "SELECT COUNT(*) FROM native_operations WHERE admission_id=?1 AND state='refused'",
                [queued_id],
                |r| r.get(0),
            )
            .unwrap();
        let aud = j
            .db
            .query_row(
                "SELECT COUNT(*) FROM audit WHERE request_id='req-dup-queued' AND event LIKE 'operation_refused:%'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        (ops, aud)
    };
    assert_eq!((ops_count2, audit_count2), (1, 1));
}

#[test]
fn s11_f3_settle_refused_retries_transient_journal_busy_and_later_work_runs() {
    let mut f = fixture();
    let prompt_id = queue(&f);
    let (res, wire) = submit(&mut f, prompt_id, EPOCH);
    assert!(res.unwrap());
    let Frame::Request(_prompt_req) = serde_json::from_slice::<Frame>(&wire).unwrap() else {
        panic!("initial prompt expected");
    };
    let turn_id = f.driver.active_turn_id().unwrap().to_owned();
    let _native = binding(&f.service.journal.lock().unwrap().db, "session-1", 1).unwrap();

    let steer_id = admit_steer(&mut f, "req-busy-steer", &turn_id, 102);
    let send_id = admit_send(&mut f, "req-busy-send", 103);
    {
        let mut j = f.service.journal.lock().unwrap();
        j.queue_native(steer_id, &|| Ok(102)).unwrap();
        j.queue_native(send_id, &|| Ok(103)).unwrap();
    }

    type BusyHook = Box<dyn FnMut(i32) -> bool>;
    thread_local! {
        static BUSY_HOOK: std::cell::RefCell<Option<BusyHook>> =
            std::cell::RefCell::new(None);
    }
    fn busy_dispatch(attempts: i32) -> bool {
        BUSY_HOOK.with(|cell| cell.borrow_mut().as_mut().is_some_and(|cb| cb(attempts)))
    }
    struct BusyHookGuard;
    impl Drop for BusyHookGuard {
        fn drop(&mut self) {
            BUSY_HOOK.with(|cell| *cell.borrow_mut() = None);
        }
    }
    let _hook_guard = BusyHookGuard;

    let (busy_tx, busy_rx) = std::sync::mpsc::channel();
    let triggered = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let released = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let triggered_cb = std::sync::Arc::clone(&triggered);
    let released_cb = std::sync::Arc::clone(&released);
    BUSY_HOOK.with(|cell| {
        *cell.borrow_mut() = Some(Box::new(move |_attempts| {
            if !triggered_cb.swap(true, std::sync::atomic::Ordering::SeqCst) {
                let _ = busy_tx.send(());
            }
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while !released_cb.load(std::sync::atomic::Ordering::SeqCst) {
                if std::time::Instant::now() >= deadline {
                    return false;
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            true
        }));
    });

    let journal_path = {
        let j = f.service.journal.lock().unwrap();
        j.db.busy_handler(Some(busy_dispatch)).unwrap();
        j.db.path().unwrap().to_owned()
    };

    let locker = rusqlite::Connection::open(&journal_path).unwrap();
    locker.execute_batch("BEGIN IMMEDIATE").unwrap();

    let released_thread = std::sync::Arc::clone(&released);
    std::thread::scope(|scope| {
        let handle = scope.spawn(move || {
            busy_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .expect("expected sqlite busy hook on settle_refused_operation");
            locker.execute_batch("ROLLBACK").unwrap();
            released_thread.store(true, std::sync::atomic::Ordering::SeqCst);
        });
        let mut j = f.service.journal.lock().unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        crate::runtime_process::retry_metadata(&mut j, deadline, |journal| {
            journal.settle_refused_operation(steer_id, ErrorCode::StaleTurn, &|| Ok(104))
        })
        .unwrap();
        handle.join().unwrap();
    });
    assert!(triggered.load(std::sync::atomic::Ordering::SeqCst));

    // Later work (`send_id`) runs and submits cleanly, while `steer_id` is settled & audited once.
    let end_events = f
        .driver
        .observe(Frame::Success(Success {
            jsonrpc: "2.0".into(),
            id: _prompt_req.id.clone(),
            result: serde_json::json!({"stopReason": "end_turn"}),
        }))
        .unwrap();
    for event in &end_events {
        f.service
            .journal
            .lock()
            .unwrap()
            .observe_native(&_native, &f.driver, event, Some(&_prompt_req.id), &|| {
                Ok(104)
            })
            .unwrap();
    }
    let (mut writer_end, mut reader_end) = std::os::unix::net::UnixStream::pair().unwrap();
    let mut writer = crate::supervisor::DeadlineIo::new(
        &mut writer_end,
        std::time::Instant::now() + std::time::Duration::from_secs(2),
    )
    .unwrap();
    let sent = f
        .service
        .journal
        .lock()
        .unwrap()
        .submit_native(send_id, &mut f.driver, EPOCH, &|| Ok(105), &mut writer)
        .unwrap();
    assert!(sent);
    drop(writer);
    drop(writer_end);
    let mut wire = Vec::new();
    std::io::Read::read_to_end(&mut reader_end, &mut wire).unwrap();
    assert!(!wire.is_empty());

    let (steer_state, audit_count, send_state): (String, i64, String) = {
        let j = f.service.journal.lock().unwrap();
        let st: String =
            j.db.query_row(
                "SELECT state FROM native_operations WHERE admission_id=?1",
                [steer_id],
                |r| r.get(0),
            )
            .unwrap();
        let aud: i64 = j
            .db
            .query_row(
                "SELECT COUNT(*) FROM audit WHERE request_id='req-busy-steer' AND event LIKE 'operation_refused:%'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let ss: String =
            j.db.query_row(
                "SELECT state FROM native_operations WHERE admission_id=?1",
                [send_id],
                |r| r.get(0),
            )
            .unwrap();
        (st, aud, ss)
    };
    assert_eq!(
        (steer_state.as_str(), audit_count, send_state.as_str()),
        ("refused", 1, "submitted")
    );
}

#[test]
fn f1_begin_immediate_contention_classifies_journal_busy_and_retries_pre_effect() {
    let mut f = fixture();
    let send_id = admit_send(&mut f, "req-f1-begin", 101);
    let journal_path = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .path()
        .unwrap()
        .to_owned();

    let locker = rusqlite::Connection::open(&journal_path).unwrap();
    locker.execute_batch("BEGIN IMMEDIATE").unwrap();

    let mut j = f.service.journal.lock().unwrap();
    j.db.busy_timeout(std::time::Duration::ZERO).unwrap();

    // 1. Direct pre-effect call under BEGIN IMMEDIATE contention classifies as JournalBusy (not Storage).
    assert_eq!(
        j.queue_native(send_id, &|| Ok(101)),
        Err(ErrorCode::JournalBusy)
    );

    // 2. Expired deadline does not retry and returns JournalBusy.
    let expired = std::time::Instant::now();
    assert!(matches!(
        crate::runtime_process::retry_metadata(&mut j, expired, |journal| {
            journal.queue_native(send_id, &|| Ok(101))
        }),
        Err(crate::supervisor::SupervisorError::Journal(
            ErrorCode::JournalBusy
        ))
    ));

    // 3. Deterministically release lock after the first JournalBusy attempt; retry_metadata succeeds.
    let mut locker = Some(locker);
    let mut attempts = 0usize;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    crate::runtime_process::retry_metadata(&mut j, deadline, |journal| {
        attempts += 1;
        let res = journal.queue_native(send_id, &|| Ok(101));
        if attempts == 1 {
            assert_eq!(res, Err(ErrorCode::JournalBusy));
            locker.take().unwrap().execute_batch("ROLLBACK").unwrap();
        }
        res
    })
    .unwrap();
    assert_eq!(attempts, 2);

    let state: String =
        j.db.query_row(
            "SELECT state FROM native_operations WHERE admission_id=?1",
            [send_id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(state, "queued");
}

#[test]
fn f1_commit_contention_arms_keep_outcome_known_and_never_mark_committed() {
    // Arm 1: pure pre-effect COMMIT contention under a held SHARED read lock.
    let mut f = fixture();
    let send_id = admit_send(&mut f, "req-f1-commit-pre", 101);
    let journal_path = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .path()
        .unwrap()
        .to_owned();

    let reader = rusqlite::Connection::open(&journal_path).unwrap();
    reader
        .execute_batch("BEGIN DEFERRED; SELECT COUNT(*) FROM native_operations;")
        .unwrap();

    {
        let mut j = f.service.journal.lock().unwrap();
        j.db.busy_timeout(std::time::Duration::ZERO).unwrap();
        let tx =
            j.db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .unwrap();
        tx.execute(
            "INSERT INTO native_operations(admission_id,session_id,generation,transport_epoch,enqueued_sequence,state,command,rpc_id) VALUES(?1,'session-1',1,?2,99,'queued',NULL,NULL)",
            rusqlite::params![send_id, EPOCH],
        )
        .unwrap();
        let commit_err = tx
            .commit()
            .map_err(crate::journal::metadata_error)
            .unwrap_err();
        assert_eq!(commit_err, ErrorCode::JournalBusy);

        // SQLite guarantees COMMIT BUSY leaves the tx uncommitted; Transaction::drop rolled it back.
        let committed: bool =
            j.db.query_row(
                "SELECT EXISTS(SELECT 1 FROM native_operations WHERE admission_id=?1)",
                [send_id],
                |r| r.get(0),
            )
            .unwrap();
        assert!(!committed);
    }

    reader.execute_batch("ROLLBACK").unwrap();
    {
        let mut j = f.service.journal.lock().unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        crate::runtime_process::retry_metadata(&mut j, deadline, |journal| {
            journal.queue_native(send_id, &|| Ok(101))
        })
        .unwrap();
    }

    // Arm 2: post-effect COMMIT contention in write_reserved_frames tx2.
    let prompt_id = queue(&f);
    let (res, _wire) = submit(&mut f, prompt_id, EPOCH);
    assert!(res.unwrap());
    let turn_id = f.driver.active_turn_id().unwrap().to_owned();
    let steer_id = admit_steer(&mut f, "req-f1-commit-post", &turn_id, 102);
    let sub = {
        let mut j = f.service.journal.lock().unwrap();
        j.queue_native(steer_id, &|| Ok(102)).unwrap();
        j.reserve_native(steer_id, &f.driver, EPOCH, &|| Ok(102))
            .unwrap()
            .unwrap()
    };
    let frames = f.driver.begin_frames(sub.command.clone()).unwrap();

    struct SharedLockOnWrite {
        stream: std::os::unix::net::UnixStream,
        reader: rusqlite::Connection,
        locked: bool,
    }
    impl std::io::Write for SharedLockOnWrite {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if !self.locked {
                self.reader
                    .execute_batch("BEGIN DEFERRED; SELECT COUNT(*) FROM native_operations;")
                    .map_err(std::io::Error::other)?;
                self.locked = true;
            }
            self.stream.write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.stream.flush()
        }
    }
    impl std::os::fd::AsRawFd for SharedLockOnWrite {
        fn as_raw_fd(&self) -> std::os::fd::RawFd {
            self.stream.as_raw_fd()
        }
    }

    let (writer_end, _reader_end) = std::os::unix::net::UnixStream::pair().unwrap();
    let mut locked_stream = SharedLockOnWrite {
        stream: writer_end,
        reader,
        locked: false,
    };
    let mut writer = crate::supervisor::DeadlineIo::new(
        &mut locked_stream,
        std::time::Instant::now() + std::time::Duration::from_secs(2),
    )
    .unwrap();

    let mut j = f.service.journal.lock().unwrap();
    j.db.busy_timeout(std::time::Duration::ZERO).unwrap();
    let err = j
        .write_reserved_frames(&sub, frames, &|| Ok(102), &mut writer, || Ok(()))
        .unwrap_err();
    assert_eq!(err, ErrorCode::JournalBusy);
    drop(writer);
    assert!(locked_stream.locked);

    let post_state: String =
        j.db.query_row(
            "SELECT state FROM native_operations WHERE admission_id=?1",
            [steer_id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(post_state, "unknown");
}

#[test]
fn f1_retry_metadata_caps_busy_timeout_to_remaining_deadline() {
    let mut f = fixture();
    let send_id = admit_send(&mut f, "req-f1-cap", 101);
    let journal_path = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .path()
        .unwrap()
        .to_owned();

    let locker = rusqlite::Connection::open(&journal_path).unwrap();
    locker.execute_batch("BEGIN IMMEDIATE").unwrap();

    let mut j = f.service.journal.lock().unwrap();
    j.db.busy_timeout(std::time::Duration::from_secs(5))
        .unwrap();

    let started = std::time::Instant::now();
    let deadline = started + std::time::Duration::from_millis(50);
    let res = crate::runtime_process::retry_metadata(&mut j, deadline, |journal| {
        journal.queue_native(send_id, &|| Ok(101))
    });
    let elapsed = started.elapsed();

    assert!(
        matches!(
            res,
            Err(crate::supervisor::SupervisorError::Journal(
                ErrorCode::JournalBusy
            ))
        ),
        "expected JournalBusy under held lock, got {res:?}"
    );
    assert!(
        elapsed < std::time::Duration::from_millis(500),
        "retry_metadata must cap SQLite busy_timeout to remaining deadline (~50ms), took {elapsed:?}"
    );
    let restored: u32 =
        j.db.query_row("PRAGMA busy_timeout", [], |r| r.get(0))
            .unwrap();
    assert_eq!(restored, 5000);
}

#[cfg(target_os = "linux")]
#[test]
fn role_decision_refused_by_submit_native_decision_returns_to_pending_for_operator() {
    use std::os::unix::process::CommandExt;

    let mut f = fixture();
    let op = pending_decision(&mut f);
    let mut cmd = std::process::Command::new("sleep");
    cmd.arg("30");
    unsafe {
        cmd.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    let mut kid = cmd.spawn().unwrap();
    let policy = crate::approval::ApprovalPolicy {
        approvers: vec![
            crate::approval::ApproverSelector::Role {
                name: "orchestrator".into(),
            },
            crate::approval::ApproverSelector::Operator {},
        ],
        notify: vec![],
    };
    f.configuration.owner_trust = true;
    f.configuration.control.approval = Some(policy.clone());
    let rp = replace_adapter_policy(&f);
    {
        let mut j = f.service.journal.lock().unwrap();
        j.runtime_policy = Some(rp);
        j.db.execute(
            "UPDATE configuration SET body=json_set(body,'$.approval',json(?1))",
            [serde_json::to_string(&policy).unwrap()],
        )
        .unwrap();
        j.db.execute(
            "INSERT INTO role_holders(role,session_address,epoch,updated_at) VALUES('orchestrator','orch-1@node',1,0)",
            [],
        )
        .unwrap();
        j.db.execute(
            "UPDATE executions SET diagnostic_pid=?1",
            [i64::from(kid.id())],
        )
        .unwrap();
    }

    let pid = std::process::id();
    let start_time = crate::journal::read_proc_stat(pid)
        .unwrap()
        .starttime
        .unwrap();
    let mut role_call = op.clone();
    role_call.carrier = Some(crate::approval::ApprovalChannelCarrier::Session {
        address: "orch-1@node".into(),
        pid,
        start_time: start_time.clone(),
    });
    f.service
        .native_approval(peer(), APPROVAL_PROOF, role_call.clone())
        .unwrap();

    // Handover advances epoch to 2 and moves holder to orch-2@node before delivery.
    {
        let j = f.service.journal.lock().unwrap();
        j.db.execute(
            "UPDATE role_holders SET session_address='orch-2@node',epoch=2 WHERE role='orchestrator'",
            [],
        )
        .unwrap();
    }

    let Action::Approve(ref approve_args) = op.request.action else {
        panic!("expected Approve action");
    };
    let approval_id = approve_args.approval_id.clone();
    let call_submit = |f: &mut Fixture, at: i64| -> (Result<(), ErrorCode>, Vec<u8>) {
        use std::io::Read;
        let (mut writer, mut reader) = std::os::unix::net::UnixStream::pair().unwrap();
        let result = {
            let mut io = crate::supervisor::DeadlineIo::new(
                &mut writer,
                std::time::Instant::now() + std::time::Duration::from_secs(2),
            )
            .unwrap();
            f.service.journal.lock().unwrap().submit_native_decision(
                &approval_id,
                &mut f.driver,
                EPOCH,
                &|| Ok(at),
                &mut io,
            )
        };
        drop(writer);
        let mut wire = vec![];
        reader.read_to_end(&mut wire).unwrap();
        (result, wire)
    };

    // submit_native_decision refuses the stale role decision, resets to pending, deletes
    // role_decisions, clears the replay entry so former holder retry gets GrantDenied, and
    // audits role:orchestrator.
    let (res, wire) = call_submit(&mut f, 105);
    assert_eq!(res, Err(ErrorCode::GrantDenied));
    assert!(wire.is_empty());

    {
        let j = f.service.journal.lock().unwrap();
        let state: String =
            j.db.query_row(
                "SELECT state FROM native_pending WHERE approval_id=?1",
                [&approval_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(state, "pending");
        let rd_count: i64 =
            j.db.query_row(
                "SELECT COUNT(*) FROM role_decisions WHERE approval_id=?1",
                [&approval_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(rd_count, 0);
        let audit_principal: String = j
            .db
            .query_row(
                "SELECT principal FROM audit WHERE event LIKE 'native_decision_refused:%' ORDER BY id DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(audit_principal, "role:orchestrator");
    }

    // Former holder's retry reports GrantDenied, not allow_once.
    assert!(matches!(
        f.service
            .native_approval(peer(), APPROVAL_PROOF, role_call.clone()),
        Err(ErrorCode::GrantDenied)
    ));

    // Same request_id with different content is refused (RequestConflict) because requests row is kept.
    let mut changed_role_call = role_call.clone();
    if let Action::Approve(ref mut a) = changed_role_call.request.action {
        a.decision = crate::protocol::Decision::Deny;
    }
    assert!(matches!(
        f.service
            .native_approval(peer(), APPROVAL_PROOF, changed_role_call),
        Err(ErrorCode::RequestConflict)
    ));

    // Agent decider's requests row survives refused delivery too.
    {
        let j = f.service.journal.lock().unwrap();
        let req_count: i64 =
            j.db.query_row(
                "SELECT COUNT(*) FROM requests WHERE request_id=?1",
                [&role_call.request.request_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(req_count, 1);
    }

    // Operator approves -> Status / journal_reports shows ApprovalChannel, not Role.
    f.service
        .native_approval(peer(), APPROVAL_PROOF, op.clone())
        .unwrap();
    // Former holder's retry STILL reports GrantDenied even after operator decides.
    assert!(matches!(
        f.service.native_approval(peer(), APPROVAL_PROOF, role_call),
        Err(ErrorCode::GrantDenied)
    ));
    let (res2, wire2) = call_submit(&mut f, 106);
    assert_eq!(res2, Ok(()));
    assert!(!wire2.is_empty());
    {
        let j = f.service.journal.lock().unwrap();
        let (status, _) = crate::execution::journal_reports(
            &j.db,
            &Target::Session {
                session_id: "session-1".into(),
            },
            106,
        )
        .unwrap();
        let last = status.attention.last_decision.expect("last_decision");
        assert!(
            matches!(
                last.decider,
                crate::approval::DecisionAuthority::ApprovalChannel { .. }
            ),
            "expected ApprovalChannel, got {:?}",
            last.decider
        );
    }

    let _ = kid.kill();
    let _ = kid.wait();
}
