// Most cases and their helpers are Linux-only (lineage admission); the rest run everywhere.
#![cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports))]

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;

use rusqlite::params;
use serde_json::json;

use crate::auth::{ProvisionedCredentials, OWNER_PRINCIPAL};
use crate::content::BusConfig;
use crate::control::{ControlReply, ControlService, DispatchTemplate, ErrorCode, LifecycleCall};
use crate::lifecycle::tests::{fixture_with_turn_budget_at, Fixture};
use crate::protocol::{
    Action, ControlRequest, ExecRef, HandoffVerdict, Target, VerifyHandoffArgs, VerifyHandoffPhase,
};
use crate::runtime_config::RuntimeConfig;
use crate::supervisor::{boot_id, process_start};

const OWNER_PROOF: &[u8] = b"handoff-test-owner-proof-00000000000";
const APPROVAL_PROOF: &[u8] = b"handoff-test-approval-proof-00000000000";
const BASE_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const BASE_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const BASE_C: &str = "cccccccccccccccccccccccccccccccccccccccc";

struct FakeDaemon {
    socket_path: PathBuf,
    hits: Arc<AtomicUsize>,
    last_query: Arc<std::sync::Mutex<Option<String>>>,
    stop: Arc<std::sync::atomic::AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl FakeDaemon {
    fn start(
        dir: &std::path::Path,
        responder: impl Fn(&str) -> (u16, serde_json::Value) + Send + Sync + 'static,
    ) -> Self {
        let socket_path = dir.join("list.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let last_query = Arc::new(std::sync::Mutex::new(None));
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));

        let hits_c = Arc::clone(&hits);
        let query_c = Arc::clone(&last_query);
        let stop_c = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            while !stop_c.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let mut buf = [0u8; 4096];
                        if let Ok(n) = stream.read(&mut buf) {
                            let req = String::from_utf8_lossy(&buf[..n]);
                            let first_line = req.lines().next().unwrap_or("").to_owned();
                            let path = first_line
                                .split_whitespace()
                                .nth(1)
                                .unwrap_or("")
                                .to_owned();
                            *query_c.lock().unwrap() = Some(path.clone());
                            hits_c.fetch_add(1, Ordering::SeqCst);
                            let (status, body) = responder(&path);
                            let body_str = serde_json::to_string(&body).unwrap();
                            let status_text = if status == 200 { "OK" } else { "Error" };
                            let resp = format!(
                                "HTTP/1.1 {status} {status_text}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body_str.len(),
                                body_str
                            );
                            let _ = stream.write_all(resp.as_bytes());
                            let _ = stream.flush();
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            socket_path,
            hits,
            last_query,
            stop,
            handle: Some(handle),
        }
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }

    fn last_query(&self) -> Option<String> {
        self.last_query.lock().unwrap().clone()
    }
}

impl Drop for FakeDaemon {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = UnixStream::connect(&self.socket_path);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn spawn_isolated_sleep() -> ChildGuard {
    let mut cmd = Command::new("sleep");
    cmd.arg("60");
    unsafe {
        cmd.pre_exec(|| {
            libc::setpgid(0, 0);
            Ok(())
        });
    }
    ChildGuard(cmd.spawn().unwrap())
}

fn spawn_and_reap_pid() -> (u32, u64) {
    let mut child = Command::new("true");
    unsafe {
        child.pre_exec(|| {
            libc::setpgid(0, 0);
            Ok(())
        });
    }
    let mut spawned = child.spawn().unwrap();
    let pid = spawned.id();
    let start = process_start(pid).unwrap_or(1);
    let _ = spawned.wait();
    (pid, start)
}

fn setup_service(
    list_socket: Option<PathBuf>,
    chain_tag: Option<&str>,
) -> (Fixture, RuntimeConfig, ControlService) {
    let f = fixture_with_turn_budget_at(false, i64::MAX, Some(16), None, None);
    let mut c = f.configuration.clone();
    c.owner_trust = true;
    c.paths.journal = c.paths.journal.with_file_name("handoff-journal");
    c.control.grants[0].principal = OWNER_PRINCIPAL.into();
    c.control.defaults[0].chain_tag = chain_tag.map(str::to_owned);
    c.control.defaults.push(DispatchTemplate {
        team_id: "team-other".into(),
        profile_id: c.control.defaults[0].profile_id.clone(),
        resolved: c.control.defaults[0].resolved.clone(),
        lifecycle_verbs: c.control.defaults[0].lifecycle_verbs.clone(),
        launch_label: None,
        chain_tag: chain_tag.map(str::to_owned),
    });
    let bus_dir = c.paths.journal.parent().unwrap();
    c.bus = Some(BusConfig {
        node: "node-local".into(),
        register_socket: bus_dir.join("register.sock"),
        agent_socket: bus_dir.join("agent.sock"),
        auto_input: false,
        xmsg_executable: None,
        list_socket,
    });
    let service = ControlService::open_owner_trust(
        &c.paths.journal,
        xmsg::client::current_uid(),
        c.control.clone(),
        ProvisionedCredentials::from_bytes(OWNER_PROOF, APPROVAL_PROOF).unwrap(),
    )
    .unwrap()
    .with_runtime_configuration(c.clone())
    .unwrap();
    (f, c, service)
}

#[allow(clippy::too_many_arguments)]
fn seed_session(
    service: &ControlService,
    c: &RuntimeConfig,
    session_id: &str,
    generation: u64,
    team_id: &str,
    repo_identity: &str,
    destination_selector: &str,
    base_revision: &str,
    exec_state: &str,
    session_state: &str,
    pid: Option<u32>,
    start: Option<u64>,
    boot: Option<&str>,
    multiplexer: bool,
) {
    let mut resolved = c.control.defaults[0].resolved.clone();
    resolved.workspace.repo_identity = repo_identity.into();
    resolved.workspace.destination_selector = destination_selector.into();
    resolved.workspace.base_revision = base_revision.into();
    if multiplexer {
        resolved.environment.backend = crate::protocol::EnvironmentBackend::Multiplexer {
            adapter: crate::protocol::MultiplexerKind::Tmux,
        };
    }
    let resolved_json = serde_json::to_string(&resolved).unwrap();
    let identity_json = serde_json::to_string(&crate::execution::ExecutionIdentity {
        session_id: session_id.into(),
        generation,
        launch_nonce: format!("nonce-{session_id}-{generation}"),
        policy_revision: 1,
        protocol_version: 1,
        build_version: "0.1.0".into(),
    })
    .unwrap();
    let admission_id: i64 = (generation as i64) * 1000
        + session_id
            .bytes()
            .fold(0i64, |acc, b| acc.wrapping_mul(31).wrapping_add(b as i64))
            .abs()
            % 900;

    let journal = service.journal.lock().unwrap();
    journal
        .db
        .execute(
            "INSERT OR REPLACE INTO admissions(id,principal,request_id,verb,target,policy_revision,payload,resolved,session_id) VALUES(?1,'owner',?2,'\"dispatch\"','{}',1,'{}',?3,?4)",
            params![
                admission_id,
                format!("seed-{session_id}-{generation}"),
                resolved_json,
                session_id
            ],
        )
        .unwrap();
    journal
        .db
        .execute(
            "INSERT OR REPLACE INTO sessions(id,team_id,generation,active_turn,state,profile_id) VALUES(?1,?2,?3,NULL,?4,?5)",
            params![
                session_id,
                team_id,
                generation as i64,
                session_state,
                c.control.defaults[0].profile_id
            ],
        )
        .unwrap();
    journal
        .db
        .execute(
            "INSERT OR REPLACE INTO executions(session_id,generation,admission_id,identity,service_id,state,cursor,diagnostic_pid,workspace,diagnostic_start,diagnostic_boot) VALUES(?1,?2,?3,?4,'svc',?5,1,?6,NULL,?7,?8)",
            params![
                session_id,
                generation as i64,
                admission_id,
                identity_json,
                exec_state,
                pid.map(i64::from),
                start.map(|s| s as i64),
                boot
            ],
        )
        .unwrap();
    journal
        .db
        .execute(
            "INSERT OR REPLACE INTO bus_addresses(session_id,generation,address) VALUES(?1,?2,?3)",
            params![
                session_id,
                generation as i64,
                format!("team_{session_id}@node-local")
            ],
        )
        .unwrap();
}

#[allow(clippy::too_many_arguments)]
fn seed_harness_address(
    service: &ControlService,
    session_id: &str,
    generation: u64,
    state: &str,
    address: Option<&str>,
    pid: Option<u32>,
    start: Option<u64>,
    boot: Option<&str>,
    reason: Option<&str>,
) {
    let journal = service.journal.lock().unwrap();
    journal
        .db
        .execute(
            "INSERT OR REPLACE INTO harness_addresses(session_id,generation,address,pid,start,boot,state,reason) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
            params![
                session_id,
                generation as i64,
                address,
                pid.map(i64::from),
                start.map(|s| s as i64),
                boot,
                state,
                reason
            ],
        )
        .unwrap();
}

fn verify_req(
    request_id: &str,
    handoff_id: &str,
    pred: (&str, u64),
    succ: (&str, u64),
    expected_base: &str,
    phase: VerifyHandoffPhase,
) -> ControlRequest {
    ControlRequest {
        version: 1,
        request_id: request_id.into(),
        target: Some(Target::Execution {
            session_id: succ.0.into(),
            generation: succ.1,
        }),
        action: Action::VerifyHandoff(VerifyHandoffArgs {
            handoff_id: handoff_id.into(),
            predecessor: ExecRef {
                session_id: pred.0.into(),
                generation: pred.1,
            },
            successor: ExecRef {
                session_id: succ.0.into(),
                generation: succ.1,
            },
            expected_base: expected_base.into(),
            phase,
        }),
        deadline: None,
    }
}

fn send_verify(
    service: &ControlService,
    request: ControlRequest,
) -> Result<ControlReply, ErrorCode> {
    let (ours, mut theirs) = UnixStream::pair().unwrap();
    let mut body = serde_json::to_vec(&LifecycleCall {
        request,
        caller_context: None,
    })
    .unwrap();
    body.push(b'\n');
    theirs.write_all(&body).unwrap();
    service.handle_lifecycle_connection(ours)?;
    let mut line = String::new();
    BufReader::new(theirs).read_line(&mut line).unwrap();
    let v: serde_json::Value = serde_json::from_str(&line).unwrap();
    if v.get("status").and_then(|s| s.as_str()) == Some("ok") {
        Ok(serde_json::from_value(v.get("result").cloned().unwrap()).unwrap())
    } else {
        Err(serde_json::from_value(v.get("code").cloned().unwrap()).unwrap())
    }
}

fn list_ok_json(address: &str, node: &str) -> serde_json::Value {
    json!({
        "recipients": [{
            "address": address,
            "kind": "instance",
            "harness": "claude",
            "label": "succ",
            "status": "live",
            "node": node,
            "user": "sini",
            "registered_at": 100
        }],
        "nodes": [{ "node": node, "status": "ok" }],
        "total": 1,
        "truncated": false,
        "coverage": {
            "complete": true,
            "unanswered": [],
            "tag_incapable": []
        }
    })
}

#[cfg(target_os = "linux")]
#[test]
fn a1_pre_exit_passes_with_distinct_predecessor_base_and_live_evidence() {
    let tmp = tempfile::tempdir().unwrap();
    let succ_addr = "inst-succ@node-local";
    let daemon = FakeDaemon::start(tmp.path(), move |_| {
        (200, list_ok_json(succ_addr, "node-local"))
    });
    let (_f, c, service) = setup_service(Some(daemon.socket_path.clone()), Some("chain-alpha"));

    let self_pid = std::process::id();
    let self_start = process_start(self_pid).unwrap();
    let boot = boot_id().unwrap();
    let succ_child = spawn_isolated_sleep();
    let succ_pid = succ_child.0.id();
    let succ_start = process_start(succ_pid).unwrap();

    // N's base (BASE_A) differs from N+1's base (BASE_B).
    seed_session(
        &service,
        &c,
        "sess-n",
        1,
        &c.control.defaults[0].team_id,
        "repo-1",
        "dest-1",
        BASE_A,
        "running",
        "background",
        Some(self_pid),
        Some(self_start),
        Some(&boot),
        false,
    );
    seed_session(
        &service,
        &c,
        "sess-n1",
        1,
        &c.control.defaults[0].team_id,
        "repo-1",
        "dest-1",
        BASE_B,
        "running",
        "background",
        Some(succ_pid),
        Some(succ_start),
        Some(&boot),
        false,
    );
    seed_harness_address(
        &service,
        "sess-n1",
        1,
        "resolved",
        Some(succ_addr),
        Some(succ_pid),
        Some(succ_start),
        Some(&boot),
        None,
    );

    let reply = send_verify(
        &service,
        verify_req(
            "req-a1",
            "handoff-a1",
            ("sess-n", 1),
            ("sess-n1", 1),
            BASE_B,
            VerifyHandoffPhase::PreExit,
        ),
    )
    .unwrap();
    let receipt = reply.handoff_receipt.unwrap();
    assert_eq!(receipt.verdict, HandoffVerdict::Pass);
    assert_eq!(receipt.failed_check, None);
    assert_eq!(receipt.successor_base.as_deref(), Some(BASE_B));
    assert_eq!(
        receipt.successor_harness_address.as_deref(),
        Some(succ_addr)
    );
    assert_eq!(receipt.list_total, Some(1));
    assert_eq!(receipt.list_truncated, Some(false));
    assert!(receipt.list_coverage.as_ref().unwrap().complete);
    assert_eq!(receipt.list_entry.as_ref().unwrap().address, succ_addr);
    assert_eq!(daemon.hits(), 1);
}

#[cfg(target_os = "linux")]
#[test]
fn a2_shared_binding_checks_run_in_both_phases() {
    let tmp = tempfile::tempdir().unwrap();
    let succ_addr = "inst-succ@node-local";
    let daemon = FakeDaemon::start(tmp.path(), move |_| {
        (200, list_ok_json(succ_addr, "node-local"))
    });
    let (_f, c, service) = setup_service(Some(daemon.socket_path.clone()), Some("chain-alpha"));
    let self_pid = std::process::id();
    let self_start = process_start(self_pid).unwrap();
    let boot = boot_id().unwrap();
    let (dead_pid, dead_start) = spawn_and_reap_pid();

    // Test binding_team, binding_workspace, and binding_base in both pre_exit and after_exit.
    for (idx, (team_n1, repo_n1, exp_base, expected_err)) in [
        ("team-other", "repo-1", BASE_B, "binding_team"),
        (
            &c.control.defaults[0].team_id,
            "repo-2",
            BASE_B,
            "binding_workspace",
        ),
        (
            &c.control.defaults[0].team_id,
            "repo-1",
            BASE_C,
            "binding_base",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        // pre_exit: caller in N's lineage
        let n = format!("n-pre-{idx}");
        let n1 = format!("n1-pre-{idx}");
        seed_session(
            &service,
            &c,
            &n,
            1,
            &c.control.defaults[0].team_id,
            "repo-1",
            "dest-1",
            BASE_A,
            "running",
            "background",
            Some(self_pid),
            Some(self_start),
            Some(&boot),
            false,
        );
        seed_session(
            &service,
            &c,
            &n1,
            1,
            team_n1,
            repo_n1,
            "dest-1",
            BASE_B,
            "running",
            "background",
            Some(self_pid),
            Some(self_start),
            Some(&boot),
            false,
        );
        let r_pre = send_verify(
            &service,
            verify_req(
                &format!("req-pre-{idx}"),
                &format!("h-pre-{idx}"),
                (&n, 1),
                (&n1, 1),
                exp_base,
                VerifyHandoffPhase::PreExit,
            ),
        )
        .unwrap()
        .handoff_receipt
        .unwrap();
        assert_eq!(r_pre.verdict, HandoffVerdict::Fail);
        assert_eq!(r_pre.failed_check.as_deref(), Some(expected_err));

        // after_exit: caller in N+1's lineage, N dead
        let na = format!("n-aft-{idx}");
        let n1a = format!("n1-aft-{idx}");
        seed_session(
            &service,
            &c,
            &na,
            1,
            &c.control.defaults[0].team_id,
            "repo-1",
            "dest-1",
            BASE_A,
            "stopped",
            "ended",
            Some(dead_pid),
            Some(dead_start),
            Some(&boot),
            false,
        );
        seed_session(
            &service,
            &c,
            &n1a,
            1,
            team_n1,
            repo_n1,
            "dest-1",
            BASE_B,
            "running",
            "background",
            Some(self_pid),
            Some(self_start),
            Some(&boot),
            false,
        );
        let r_aft = send_verify(
            &service,
            verify_req(
                &format!("req-aft-{idx}"),
                &format!("h-aft-{idx}"),
                (&na, 1),
                (&n1a, 1),
                exp_base,
                VerifyHandoffPhase::AfterExit,
            ),
        )
        .unwrap()
        .handoff_receipt
        .unwrap();
        assert_eq!(r_aft.verdict, HandoffVerdict::Fail);
        assert_eq!(r_aft.failed_check.as_deref(), Some(expected_err));
    }
}

#[test]
fn a3_contract_refusals_reject_same_session_and_unknown_fields() {
    let same = verify_req(
        "req-1",
        "h-1",
        ("same", 1),
        ("same", 1),
        BASE_A,
        VerifyHandoffPhase::PreExit,
    );
    assert!(same.validate().is_err());

    let extra_field = json!({
        "version": 1,
        "request_id": "req-2",
        "target": { "kind": "execution", "session_id": "succ", "generation": 1 },
        "verb": "verify_handoff",
        "args": {
            "handoff_id": "h-1",
            "predecessor": { "session_id": "pred", "generation": 1 },
            "successor": { "session_id": "succ", "generation": 1 },
            "expected_base": BASE_A,
            "phase": "pre_exit",
            "tag": "extra"
        }
    });
    assert!(serde_json::from_value::<ControlRequest>(extra_field).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn a4_pre_exit_fails_when_predecessor_not_live() {
    let tmp = tempfile::tempdir().unwrap();
    let succ_addr = "inst-succ@node-local";
    let daemon = FakeDaemon::start(tmp.path(), move |_| {
        (200, list_ok_json(succ_addr, "node-local"))
    });
    let (_f, c, service) = setup_service(Some(daemon.socket_path.clone()), Some("chain-alpha"));
    let self_pid = std::process::id();
    let self_start = process_start(self_pid).unwrap();
    let boot = boot_id().unwrap();
    let other_child = spawn_isolated_sleep();
    let other_pid = other_child.0.id();

    // N has state='running' but diagnostic_start is mismatched (row 4 reused pid) while bus_addresses admits principal?
    // Or simpler: diagnostic_pid is self_pid, diagnostic_start is self_start + 999 (row 4)!
    // Wait: in pre_exit lineage check, in_execution_lineage checks diagnostic_pid, which walks self_pid -> true,
    // and then evaluate_checks checks eval_identity_table -> Row4Reused -> fails predecessor_live!
    seed_session(
        &service,
        &c,
        "n-reused",
        1,
        &c.control.defaults[0].team_id,
        "repo-1",
        "dest-1",
        BASE_A,
        "running",
        "background",
        Some(self_pid),
        Some(self_start + 999),
        Some(&boot),
        false,
    );
    seed_session(
        &service,
        &c,
        "n1-live",
        1,
        &c.control.defaults[0].team_id,
        "repo-1",
        "dest-1",
        BASE_B,
        "running",
        "background",
        Some(other_pid),
        process_start(other_pid),
        Some(&boot),
        false,
    );
    seed_harness_address(
        &service,
        "n1-live",
        1,
        "resolved",
        Some(succ_addr),
        Some(other_pid),
        process_start(other_pid),
        Some(&boot),
        None,
    );

    let r = send_verify(
        &service,
        verify_req(
            "req-a4",
            "h-a4",
            ("n-reused", 1),
            ("n1-live", 1),
            BASE_B,
            VerifyHandoffPhase::PreExit,
        ),
    )
    .unwrap()
    .handoff_receipt
    .unwrap();
    assert_eq!(r.verdict, HandoffVerdict::Fail);
    assert_eq!(r.failed_check.as_deref(), Some("predecessor_live"));
}

#[cfg(target_os = "linux")]
#[test]
fn a5_a6_lineage_enforcement_and_lineage_before_key() {
    let tmp = tempfile::tempdir().unwrap();
    let succ_addr = "inst-succ@node-local";
    let daemon = FakeDaemon::start(tmp.path(), move |_| {
        (200, list_ok_json(succ_addr, "node-local"))
    });
    let (_f, c, service) = setup_service(Some(daemon.socket_path.clone()), Some("chain-alpha"));
    let self_pid = std::process::id();
    let self_start = process_start(self_pid).unwrap();
    let boot = boot_id().unwrap();
    let isolated_n = spawn_isolated_sleep();
    let n_pid = isolated_n.0.id();
    let n_start = process_start(n_pid).unwrap();

    // 1. pre_exit from outside N's lineage -> AttestationBinding, and key ("h-a6", pre_exit) stays unused!
    seed_session(
        &service,
        &c,
        "n-iso",
        1,
        &c.control.defaults[0].team_id,
        "repo-1",
        "dest-1",
        BASE_A,
        "running",
        "background",
        Some(n_pid),
        Some(n_start),
        Some(&boot),
        false,
    );
    seed_session(
        &service,
        &c,
        "n1-iso",
        1,
        &c.control.defaults[0].team_id,
        "repo-1",
        "dest-1",
        BASE_B,
        "running",
        "background",
        Some(self_pid),
        Some(self_start),
        Some(&boot),
        false,
    );
    seed_harness_address(
        &service,
        "n1-iso",
        1,
        "resolved",
        Some(succ_addr),
        Some(self_pid),
        Some(self_start),
        Some(&boot),
        None,
    );

    let err = send_verify(
        &service,
        verify_req(
            "req-a6-bad",
            "h-a6",
            ("n-iso", 1),
            ("n1-iso", 1),
            BASE_B,
            VerifyHandoffPhase::PreExit,
        ),
    )
    .unwrap_err();
    assert_eq!(err, ErrorCode::AttestationBinding);
    assert_eq!(daemon.hits(), 0);

    // Now move N's diagnostic_pid to self_pid (right caller) and submit with same (handoff_id="h-a6", phase=pre_exit) -> admitted & passes!
    service
        .journal
        .lock()
        .unwrap()
        .db
        .execute(
            "UPDATE executions SET diagnostic_pid=?1, diagnostic_start=?2 WHERE session_id='n-iso'",
            params![i64::from(self_pid), self_start as i64],
        )
        .unwrap();
    let ok = send_verify(
        &service,
        verify_req(
            "req-a6-good",
            "h-a6",
            ("n-iso", 1),
            ("n1-iso", 1),
            BASE_B,
            VerifyHandoffPhase::PreExit,
        ),
    )
    .unwrap()
    .handoff_receipt
    .unwrap();
    assert_eq!(ok.verdict, HandoffVerdict::Pass);
    assert_eq!(daemon.hits(), 1);

    // 2. after_exit from N's lineage while N is alive (row 5) -> AttestationBinding
    let err2 = send_verify(
        &service,
        verify_req(
            "req-a5-same",
            "h-a5-same",
            ("n-iso", 1),
            ("n1-iso", 1),
            BASE_B,
            VerifyHandoffPhase::AfterExit,
        ),
    )
    .unwrap_err();
    assert_eq!(err2, ErrorCode::AttestationBinding);

    // 3. after_exit from N+1's lineage after N's leader is gone (row 3) -> admitted (D1)!
    let (dead_pid, dead_start) = spawn_and_reap_pid();
    seed_session(
        &service,
        &c,
        "n-dead",
        1,
        &c.control.defaults[0].team_id,
        "repo-1",
        "dest-1",
        BASE_A,
        "stopped",
        "ended",
        Some(dead_pid),
        Some(dead_start),
        Some(&boot),
        false,
    );
    let aft = send_verify(
        &service,
        verify_req(
            "req-a5-aft",
            "h-a5-aft",
            ("n-dead", 1),
            ("n1-iso", 1),
            BASE_B,
            VerifyHandoffPhase::AfterExit,
        ),
    )
    .unwrap()
    .handoff_receipt
    .unwrap();
    assert_eq!(aft.verdict, HandoffVerdict::Pass);
}

#[cfg(target_os = "linux")]
#[test]
fn a7_listing_failures_and_query_parameters() {
    let mode = Arc::new(AtomicUsize::new(0));
    let mode_c = Arc::clone(&mode);
    let tmp = tempfile::tempdir().unwrap();
    let succ_addr = "inst-succ@node-local";
    let daemon = FakeDaemon::start(tmp.path(), move |_| {
        let m = mode_c.load(Ordering::SeqCst);
        let body = match m {
            0 => {
                json!({ "recipients": [list_ok_json(succ_addr, "node-local")["recipients"][0]], "nodes": [], "total": 1, "truncated": true, "coverage": { "complete": true, "unanswered": [], "tag_incapable": [] } })
            }
            1 => {
                json!({ "recipients": [list_ok_json(succ_addr, "node-local")["recipients"][0]], "nodes": [], "total": 1, "truncated": false, "coverage": { "complete": false, "unanswered": ["peer"], "tag_incapable": [] } })
            }
            2 => {
                json!({ "recipients": [], "nodes": [], "total": 0, "truncated": false, "coverage": { "complete": true, "unanswered": [], "tag_incapable": [] } })
            }
            3 => {
                json!({ "recipients": [list_ok_json(succ_addr, "node-local")["recipients"][0], list_ok_json("other@node-local", "node-local")["recipients"][0]], "nodes": [], "total": 2, "truncated": false, "coverage": { "complete": true, "unanswered": [], "tag_incapable": [] } })
            }
            4 => list_ok_json(succ_addr, "node-remote"),
            _ => list_ok_json("inst-sucd@node-local", "node-local"),
        };
        (200, body)
    });
    let (_f, c, service) = setup_service(Some(daemon.socket_path.clone()), Some("chain-alpha"));
    let self_pid = std::process::id();
    let self_start = process_start(self_pid).unwrap();
    let boot = boot_id().unwrap();
    let (dead_pid, dead_start) = spawn_and_reap_pid();

    let expected = [
        (0usize, "tag_incomplete"),
        (1, "tag_incomplete"),
        (2, "tag_holders"),
        (3, "tag_holders"),
        (4, "tag_not_local"),
        (5, "tag_mismatch"),
    ];
    for (m, err_name) in expected {
        mode.store(m, Ordering::SeqCst);
        let n = format!("n-a7-{m}");
        let n1 = format!("n1-a7-{m}");
        seed_session(
            &service,
            &c,
            &n,
            1,
            &c.control.defaults[0].team_id,
            "repo-1",
            "dest-1",
            BASE_A,
            "stopped",
            "ended",
            Some(dead_pid),
            Some(dead_start),
            Some(&boot),
            false,
        );
        seed_session(
            &service,
            &c,
            &n1,
            1,
            &c.control.defaults[0].team_id,
            "repo-1",
            "dest-1",
            BASE_B,
            "running",
            "background",
            Some(self_pid),
            Some(self_start),
            Some(&boot),
            false,
        );
        seed_harness_address(
            &service,
            &n1,
            1,
            "resolved",
            Some(succ_addr),
            Some(self_pid),
            Some(self_start),
            Some(&boot),
            None,
        );

        let r = send_verify(
            &service,
            verify_req(
                &format!("req-a7-{m}"),
                &format!("h-a7-{m}"),
                (&n, 1),
                (&n1, 1),
                BASE_B,
                VerifyHandoffPhase::AfterExit,
            ),
        )
        .unwrap()
        .handoff_receipt
        .unwrap();
        assert_eq!(r.verdict, HandoffVerdict::Fail);
        assert_eq!(r.failed_check.as_deref(), Some(err_name), "mode {m}");
    }
    let q = daemon.last_query().unwrap();
    assert!(q.contains("tag=chain-alpha"));
    assert!(q.contains("node=node-local"));
    assert!(q.contains("limit=500"));
}

#[cfg(target_os = "linux")]
#[test]
fn a8_a9_a10_immutable_replay_conflicts_and_phase_order() {
    let tmp = tempfile::tempdir().unwrap();
    let succ_addr = "inst-succ@node-local";
    let daemon = FakeDaemon::start(tmp.path(), move |_| {
        (200, list_ok_json(succ_addr, "node-local"))
    });
    let (_f, c, service) = setup_service(Some(daemon.socket_path.clone()), Some("chain-alpha"));
    let self_pid = std::process::id();
    let self_start = process_start(self_pid).unwrap();
    let boot = boot_id().unwrap();

    // N is still running; after_exit fails with predecessor_not_terminal (a10)
    let iso_n = spawn_isolated_sleep();
    let n_pid = iso_n.0.id();
    let n_start = process_start(n_pid).unwrap();
    seed_session(
        &service,
        &c,
        "n-run",
        1,
        &c.control.defaults[0].team_id,
        "repo-1",
        "dest-1",
        BASE_A,
        "running",
        "background",
        Some(n_pid),
        Some(n_start),
        Some(&boot),
        false,
    );
    seed_session(
        &service,
        &c,
        "n1-run",
        1,
        &c.control.defaults[0].team_id,
        "repo-1",
        "dest-1",
        BASE_B,
        "running",
        "background",
        Some(self_pid),
        Some(self_start),
        Some(&boot),
        false,
    );
    seed_harness_address(
        &service,
        "n1-run",
        1,
        "resolved",
        Some(succ_addr),
        Some(self_pid),
        Some(self_start),
        Some(&boot),
        None,
    );

    let req1 = verify_req(
        "req-1",
        "h-a10",
        ("n-run", 1),
        ("n1-run", 1),
        BASE_B,
        VerifyHandoffPhase::AfterExit,
    );
    let r1 = send_verify(&service, req1.clone()).unwrap();
    assert_eq!(
        r1.handoff_receipt.as_ref().unwrap().verdict,
        HandoffVerdict::Fail
    );
    assert_eq!(
        r1.handoff_receipt.as_ref().unwrap().failed_check.as_deref(),
        Some("predecessor_not_terminal")
    );
    assert_eq!(daemon.hits(), 1);

    // Even after N exits, replaying req-1 returns the immutable fail without hitting the daemon again (a8, a10)!
    drop(iso_n);
    service
        .journal
        .lock()
        .unwrap()
        .db
        .execute(
            "UPDATE executions SET state='stopped' WHERE session_id='n-run'",
            [],
        )
        .unwrap();
    let r1_replay = send_verify(&service, req1).unwrap();
    assert!(r1_replay.replayed);
    assert_eq!(r1_replay.handoff_receipt, r1.handoff_receipt);
    assert_eq!(daemon.hits(), 1);

    // Same request_id with changed input -> RequestConflict (a9)
    let changed = verify_req(
        "req-1",
        "h-a10",
        ("n-run", 1),
        ("n1-run", 1),
        BASE_A,
        VerifyHandoffPhase::AfterExit,
    );
    assert_eq!(
        send_verify(&service, changed).unwrap_err(),
        ErrorCode::RequestConflict
    );
    assert_eq!(daemon.hits(), 1);

    // Second request_id for same (handoff_id, phase) -> RequestConflict in Tx 1 (daemon hits stay 1!) (a9, a10)
    let second_req = verify_req(
        "req-2",
        "h-a10",
        ("n-run", 1),
        ("n1-run", 1),
        BASE_B,
        VerifyHandoffPhase::AfterExit,
    );
    assert_eq!(
        send_verify(&service, second_req).unwrap_err(),
        ErrorCode::RequestConflict
    );
    assert_eq!(daemon.hits(), 1);
}

#[cfg(target_os = "linux")]
#[test]
fn a11_a12_a13_a14_a15_after_exit_identity_multiplexer_and_harness_address() {
    let tmp = tempfile::tempdir().unwrap();
    let succ_addr = "inst-succ@node-local";
    let daemon = FakeDaemon::start(tmp.path(), move |_| {
        (200, list_ok_json(succ_addr, "node-local"))
    });
    let (_f, c, service) = setup_service(Some(daemon.socket_path.clone()), Some("chain-alpha"));
    let self_pid = std::process::id();
    let self_start = process_start(self_pid).unwrap();
    let boot = boot_id().unwrap();
    let (dead_pid, dead_start) = spawn_and_reap_pid();

    // a11: reused pid (row 4) -> identity_ambiguous
    let live_reused = spawn_isolated_sleep();
    let reused_pid = live_reused.0.id();
    let actual_start = process_start(reused_pid).unwrap();
    seed_session(
        &service,
        &c,
        "n-a11",
        1,
        &c.control.defaults[0].team_id,
        "repo-1",
        "dest-1",
        BASE_A,
        "stopped",
        "ended",
        Some(reused_pid),
        Some(actual_start + 123),
        Some(&boot),
        false,
    );
    seed_session(
        &service,
        &c,
        "n1-a11",
        1,
        &c.control.defaults[0].team_id,
        "repo-1",
        "dest-1",
        BASE_B,
        "running",
        "background",
        Some(self_pid),
        Some(self_start),
        Some(&boot),
        false,
    );
    let r11 = send_verify(
        &service,
        verify_req(
            "req-11",
            "h-11",
            ("n-a11", 1),
            ("n1-a11", 1),
            BASE_B,
            VerifyHandoffPhase::AfterExit,
        ),
    )
    .unwrap()
    .handoff_receipt
    .unwrap();
    assert_eq!(r11.failed_check.as_deref(), Some("identity_ambiguous"));
    assert_eq!(r11.identity_row, Some(4));

    // a12: terminal state 'stopped' but group still has live member -> group_alive
    let live_member = spawn_isolated_sleep();
    let live_pid = live_member.0.id();
    let live_start = process_start(live_pid).unwrap();
    seed_session(
        &service,
        &c,
        "n-a12",
        1,
        &c.control.defaults[0].team_id,
        "repo-1",
        "dest-1",
        BASE_A,
        "stopped",
        "ended",
        Some(live_pid),
        Some(live_start),
        Some(&boot),
        false,
    );
    let r12 = send_verify(
        &service,
        verify_req(
            "req-12",
            "h-12",
            ("n-a12", 1),
            ("n1-a11", 1),
            BASE_B,
            VerifyHandoffPhase::AfterExit,
        ),
    )
    .unwrap()
    .handoff_receipt
    .unwrap();
    assert_eq!(r12.failed_check.as_deref(), Some("group_alive"));

    // a13: self-exit, no execution_closes row, row 3 gone -> pass with close_kind="stopped"
    seed_session(
        &service,
        &c,
        "n-a13",
        1,
        &c.control.defaults[0].team_id,
        "repo-1",
        "dest-1",
        BASE_A,
        "stopped",
        "ended",
        Some(dead_pid),
        Some(dead_start),
        Some(&boot),
        false,
    );
    seed_harness_address(
        &service,
        "n1-a11",
        1,
        "resolved",
        Some(succ_addr),
        Some(self_pid),
        Some(self_start),
        Some(&boot),
        None,
    );
    let r13 = send_verify(
        &service,
        verify_req(
            "req-13",
            "h-13",
            ("n-a13", 1),
            ("n1-a11", 1),
            BASE_B,
            VerifyHandoffPhase::AfterExit,
        ),
    )
    .unwrap()
    .handoff_receipt
    .unwrap();
    assert_eq!(r13.verdict, HandoffVerdict::Pass);
    assert_eq!(r13.close_kind.as_deref(), Some("stopped"));
    assert_eq!(r13.identity_row, Some(3));

    // a14: multiplexer predecessor -> multiplexer_predecessor
    seed_session(
        &service,
        &c,
        "n-a14",
        1,
        &c.control.defaults[0].team_id,
        "repo-1",
        "dest-1",
        BASE_A,
        "stopped",
        "ended",
        Some(dead_pid),
        Some(dead_start),
        Some(&boot),
        true,
    );
    let r14 = send_verify(
        &service,
        verify_req(
            "req-14",
            "h-14",
            ("n-a14", 1),
            ("n1-a11", 1),
            BASE_B,
            VerifyHandoffPhase::AfterExit,
        ),
    )
    .unwrap()
    .handoff_receipt
    .unwrap();
    assert_eq!(r14.failed_check.as_deref(), Some("multiplexer_predecessor"));

    // a15: harness_addresses refused / missing / dead pid / changed start -> successor_harness_address (bus_addresses never used)
    seed_harness_address(
        &service,
        "n1-a11",
        1,
        "refused",
        None,
        None,
        None,
        None,
        Some("none"),
    );
    let r15a = send_verify(
        &service,
        verify_req(
            "req-15a",
            "h-15a",
            ("n-a13", 1),
            ("n1-a11", 1),
            BASE_B,
            VerifyHandoffPhase::AfterExit,
        ),
    )
    .unwrap()
    .handoff_receipt
    .unwrap();
    assert_eq!(
        r15a.failed_check.as_deref(),
        Some("successor_harness_address")
    );

    seed_harness_address(
        &service,
        "n1-a11",
        1,
        "resolved",
        Some(succ_addr),
        Some(dead_pid),
        Some(dead_start),
        Some(&boot),
        None,
    );
    let r15b = send_verify(
        &service,
        verify_req(
            "req-15b",
            "h-15b",
            ("n-a13", 1),
            ("n1-a11", 1),
            BASE_B,
            VerifyHandoffPhase::AfterExit,
        ),
    )
    .unwrap()
    .handoff_receipt
    .unwrap();
    assert_eq!(
        r15b.failed_check.as_deref(),
        Some("successor_harness_address")
    );

    seed_harness_address(
        &service,
        "n1-a11",
        1,
        "resolved",
        Some(succ_addr),
        Some(self_pid),
        Some(self_start + 7),
        Some(&boot),
        None,
    );
    let r15c = send_verify(
        &service,
        verify_req(
            "req-15c",
            "h-15c",
            ("n-a13", 1),
            ("n1-a11", 1),
            BASE_B,
            VerifyHandoffPhase::AfterExit,
        ),
    )
    .unwrap()
    .handoff_receipt
    .unwrap();
    assert_eq!(
        r15c.failed_check.as_deref(),
        Some("successor_harness_address")
    );
}

#[cfg(target_os = "linux")]
#[test]
fn a16_missing_chain_tag_or_list_socket_returns_not_supported_and_leaves_key_unused() {
    let self_pid = std::process::id();
    let self_start = process_start(self_pid).unwrap();
    let boot = boot_id().unwrap();
    let (dead_pid, dead_start) = spawn_and_reap_pid();

    // Missing list_socket
    let (_f1, c1, s1) = setup_service(None, Some("chain-alpha"));
    seed_session(
        &s1,
        &c1,
        "n-16",
        1,
        &c1.control.defaults[0].team_id,
        "repo-1",
        "dest-1",
        BASE_A,
        "stopped",
        "ended",
        Some(dead_pid),
        Some(dead_start),
        Some(&boot),
        false,
    );
    seed_session(
        &s1,
        &c1,
        "n1-16",
        1,
        &c1.control.defaults[0].team_id,
        "repo-1",
        "dest-1",
        BASE_B,
        "running",
        "background",
        Some(self_pid),
        Some(self_start),
        Some(&boot),
        false,
    );
    let err1 = send_verify(
        &s1,
        verify_req(
            "req-16a",
            "h-16",
            ("n-16", 1),
            ("n1-16", 1),
            BASE_B,
            VerifyHandoffPhase::AfterExit,
        ),
    )
    .unwrap_err();
    assert_eq!(err1, ErrorCode::NotSupported);
    let count: i64 = s1
        .journal
        .lock()
        .unwrap()
        .db
        .query_row("SELECT COUNT(*) FROM handoff_receipts", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 0);

    // Missing chain_tag
    let tmp = tempfile::tempdir().unwrap();
    let (_f2, c2, s2) = setup_service(Some(tmp.path().join("list.sock")), None);
    seed_session(
        &s2,
        &c2,
        "n-16b",
        1,
        &c2.control.defaults[0].team_id,
        "repo-1",
        "dest-1",
        BASE_A,
        "stopped",
        "ended",
        Some(dead_pid),
        Some(dead_start),
        Some(&boot),
        false,
    );
    seed_session(
        &s2,
        &c2,
        "n1-16b",
        1,
        &c2.control.defaults[0].team_id,
        "repo-1",
        "dest-1",
        BASE_B,
        "running",
        "background",
        Some(self_pid),
        Some(self_start),
        Some(&boot),
        false,
    );
    let err2 = send_verify(
        &s2,
        verify_req(
            "req-16b",
            "h-16",
            ("n-16b", 1),
            ("n1-16b", 1),
            BASE_B,
            VerifyHandoffPhase::AfterExit,
        ),
    )
    .unwrap_err();
    assert_eq!(err2, ErrorCode::NotSupported);
}

#[test]
fn a16_old_bus_config_without_list_socket_still_parses() {
    let bus: BusConfig = serde_json::from_value(json!({
        "node": "node",
        "register_socket": "/scratch/register.sock",
        "agent_socket": "/scratch/agent.sock"
    }))
    .unwrap();
    assert!(bus.list_socket.is_none());
}

#[test]
fn lookup_returns_admitted_dispatch_read_only_refuses_missing_with_not_found_and_preserves_replay_conflict(
) {
    let (_f, _c, service) = setup_service(None, None);

    let mut dispatch_req = ControlRequest::dispatch("disp-1".into(), "original brief".into());
    dispatch_req.target = Some(Target::Team {
        team_id: _c.control.defaults[0].team_id.clone(),
    });
    let dispatched = send_verify(&service, dispatch_req).unwrap();
    let expected_dispatch = dispatched.dispatch.clone().unwrap();

    let table_counts = || -> (i64, i64, i64, i64, i64) {
        let j = service.journal.lock().unwrap();
        let reqs: i64 =
            j.db.query_row("SELECT COUNT(*) FROM requests", [], |r| r.get(0))
                .unwrap();
        let adms: i64 =
            j.db.query_row("SELECT COUNT(*) FROM admissions", [], |r| r.get(0))
                .unwrap();
        let auds: i64 =
            j.db.query_row("SELECT COUNT(*) FROM audit", [], |r| r.get(0))
                .unwrap();
        let sess: i64 =
            j.db.query_row("SELECT COUNT(*) FROM sessions", [], |r| r.get(0))
                .unwrap();
        let execs: i64 =
            j.db.query_row("SELECT COUNT(*) FROM executions", [], |r| r.get(0))
                .unwrap();
        (reqs, adms, auds, sess, execs)
    };
    let counts_before = table_counts();

    // Cell 1: lookup of an admitted dispatch returns the stored reply with replayed/historical and 0 new rows.
    let lookup_req = ControlRequest {
        version: 1,
        request_id: "lookup-call-1".into(),
        target: None,
        action: Action::Lookup(crate::protocol::LookupArgs {
            request_id: "disp-1".into(),
            spawn: None,
        }),
        deadline: None,
    };
    let looked_up = send_verify(&service, lookup_req.clone()).unwrap();
    assert!(looked_up.replayed);
    assert!(looked_up.historical);
    let got_dispatch = looked_up.dispatch.unwrap();
    assert_eq!(got_dispatch.session_id, expected_dispatch.session_id);
    assert_eq!(
        got_dispatch.resolved.environment.backend,
        expected_dispatch.resolved.environment.backend
    );
    assert_eq!(
        got_dispatch.resolved.harness,
        expected_dispatch.resolved.harness
    );
    assert_eq!(
        got_dispatch.resolved.qualification.pin_id,
        expected_dispatch.resolved.qualification.pin_id
    );
    assert_eq!(table_counts(), counts_before);

    // Cell 2: lookup of a missing request_id returns NotFound and writes 0 rows.
    let missing_req = ControlRequest {
        version: 1,
        request_id: "lookup-call-2".into(),
        target: None,
        action: Action::Lookup(crate::protocol::LookupArgs {
            request_id: "disp-typo".into(),
            spawn: None,
        }),
        deadline: None,
    };
    assert_eq!(
        send_verify(&service, missing_req).unwrap_err(),
        ErrorCode::NotFound
    );
    assert_eq!(table_counts(), counts_before);

    // L2: lookup remains available after disable_runtime because it is read-only.
    service
        .journal
        .lock()
        .unwrap()
        .db
        .execute(
            "UPDATE runtime_control SET disabled=1 WHERE singleton=1",
            [],
        )
        .unwrap();
    let after_disable = send_verify(&service, lookup_req).unwrap();
    assert!(after_disable.replayed);
    assert_eq!(table_counts(), counts_before);
    service
        .journal
        .lock()
        .unwrap()
        .db
        .execute(
            "UPDATE runtime_control SET disabled=0 WHERE singleton=1",
            [],
        )
        .unwrap();

    // Cell 3: dispatch replay with mismatched input still returns RequestConflict.
    let mut mismatched = ControlRequest::dispatch("disp-1".into(), "changed brief".into());
    mismatched.target = Some(Target::Team {
        team_id: _c.control.defaults[0].team_id.clone(),
    });
    assert_eq!(
        send_verify(&service, mismatched).unwrap_err(),
        ErrorCode::RequestConflict
    );
}

#[cfg(target_os = "linux")]
#[test]
fn a12_dead_leader_with_live_group_member_fails_group_alive() {
    struct GroupGuard(i32);
    impl Drop for GroupGuard {
        fn drop(&mut self) {
            unsafe {
                libc::kill(-self.0, libc::SIGKILL);
            }
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let succ_addr = "inst-succ@node-local";
    let daemon = FakeDaemon::start(tmp.path(), move |_| {
        (200, list_ok_json(succ_addr, "node-local"))
    });
    let (_f, c, service) = setup_service(Some(daemon.socket_path.clone()), Some("chain-alpha"));
    let self_pid = std::process::id();
    let self_start = process_start(self_pid).unwrap();
    let boot = boot_id().unwrap();

    let mut leader_cmd = Command::new("sh");
    leader_cmd
        .args(["-c", "sleep 60 >/dev/null 2>&1 </dev/null &"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    unsafe {
        leader_cmd.pre_exec(|| {
            libc::setpgid(0, 0);
            Ok(())
        });
    }
    let mut leader_child = leader_cmd.spawn().unwrap();
    let leader_pid = leader_child.id();
    let leader_start = process_start(leader_pid).unwrap();
    let _group_guard = GroupGuard(leader_pid as i32);
    let _ = leader_child.wait().unwrap();
    assert!(
        process_start(leader_pid).is_none(),
        "leader must be dead and reaped (row 3)"
    );

    seed_session(
        &service,
        &c,
        "n-row3-alive",
        1,
        &c.control.defaults[0].team_id,
        "repo-1",
        "dest-1",
        BASE_A,
        "stopped",
        "ended",
        Some(leader_pid),
        Some(leader_start),
        Some(&boot),
        false,
    );
    seed_session(
        &service,
        &c,
        "n1-row3-alive",
        1,
        &c.control.defaults[0].team_id,
        "repo-1",
        "dest-1",
        BASE_B,
        "running",
        "background",
        Some(self_pid),
        Some(self_start),
        Some(&boot),
        false,
    );
    seed_harness_address(
        &service,
        "n1-row3-alive",
        1,
        "resolved",
        Some(succ_addr),
        Some(self_pid),
        Some(self_start),
        Some(&boot),
        None,
    );

    let r = send_verify(
        &service,
        verify_req(
            "req-f2",
            "h-f2",
            ("n-row3-alive", 1),
            ("n1-row3-alive", 1),
            BASE_B,
            VerifyHandoffPhase::AfterExit,
        ),
    )
    .unwrap()
    .handoff_receipt
    .unwrap();
    assert_eq!(r.verdict, HandoffVerdict::Fail);
    assert_eq!(r.identity_row, Some(3));
    assert_eq!(r.failed_check.as_deref(), Some("group_alive"));
}

#[cfg(target_os = "linux")]
#[test]
fn f1_real_scratch_daemon_listing_verifies_pass_mismatch_and_two_holders() {
    use sha2::{Digest, Sha256};

    struct DaemonGuard(Child);
    impl Drop for DaemonGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let binary = PathBuf::from(
        std::env::var_os("XMSG_EXECUTOR_FIXTURE_DAEMON")
            .expect("required scratch daemon missing: run extensions/executor/scripts/check.sh"),
    );
    let expected = std::env::var("XMSG_EXECUTOR_FIXTURE_DAEMON_SHA256")
        .expect("required candidate daemon provenance digest missing");
    assert_eq!(
        hex::encode(Sha256::digest(std::fs::read(&binary).unwrap())),
        expected,
        "candidate scratch daemon digest mismatch"
    );

    let root = tempfile::tempdir().unwrap();
    let bus_dir = root.path().join("bus");
    std::fs::create_dir(&bus_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&bus_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let register_sock = bus_dir.join("register.sock");
    let agent_sock = bus_dir.join("agent.sock");
    let http_sock = bus_dir.join("http.sock");
    let exe = std::env::current_exe().unwrap();

    let mut daemon = DaemonGuard(
        Command::new(&binary)
            .env_clear()
            .env("HOME", root.path())
            .env("XDG_RUNTIME_DIR", &bus_dir)
            .args(["serve", "--db-path"])
            .arg(root.path().join("bus.db"))
            .arg("--sessions-dir")
            .arg(root.path().join("bus-sessions"))
            .arg("--http-sock")
            .arg(&http_sock)
            .arg("--register-sock")
            .arg(&register_sock)
            .arg("--agent-sock")
            .arg(&agent_sock)
            .arg("--svc-exe")
            .arg(format!("svc-one={}", exe.display()))
            .arg("--svc-exe")
            .arg(format!("svc-two={}", exe.display()))
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap(),
    );

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while UnixStream::connect(&register_sock).is_err()
        || UnixStream::connect(&agent_sock).is_err()
        || UnixStream::connect(&http_sock).is_err()
    {
        assert!(
            std::time::Instant::now() < deadline,
            "scratch daemon readiness bound"
        );
        assert!(
            daemon.0.try_wait().unwrap().is_none(),
            "scratch daemon exited"
        );
        thread::sleep(std::time::Duration::from_millis(10));
    }

    let sessions_dir = root.path().join("bus-sessions");
    std::fs::create_dir_all(&sessions_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&sessions_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    let spawn_tagged_holder = |_label: &str, conv_id: &str| -> (DaemonGuard, String) {
        let mut child = Command::new("/bin/sh")
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", root.path())
            .env("XDG_RUNTIME_DIR", &bus_dir)
            .env("CONV_ID", conv_id)
            .env("XMSG_BIN", &binary)
            .env("AGT_SOCK", &agent_sock)
            .args([
                "-c",
                "read _go && { printf '%s\\n' '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2024-11-05\",\"capabilities\":{},\"clientInfo\":{\"name\":\"claude-code\",\"version\":\"1.0\"}}}'; printf '%s\\n' '{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}'; printf '%s\\n' '{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"list\",\"arguments\":{}}}'; printf '%s\\n' '{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"tag\",\"arguments\":{\"add\":\"chain-alpha\"}}}'; } | \"$XMSG_BIN\" mcp --agent-sock \"$AGT_SOCK\" && exec sleep 60",
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id();
        let start = process_start(pid).unwrap().to_string();
        let entry = json!({
            "pid": pid,
            "sessionId": conv_id,
            "cwd": "/",
            "status": "idle",
            "kind": "interactive",
            "startedAt": 1700000000000u64,
            "updatedAt": 1700000000000u64,
            "procStart": start,
            "messagingSocketPath": bus_dir.join(format!("session-{pid}.sock")).to_string_lossy(),
        });
        std::fs::write(
            sessions_dir.join(format!("{pid}.json")),
            serde_json::to_vec(&entry).unwrap(),
        )
        .unwrap();
        let _ = crate::handoff::query_daemon_list(&http_sock, "chain-alpha", "local", 100);
        {
            let mut stdin = child.stdin.take().unwrap();
            stdin.write_all(b"go\n").unwrap();
        }
        let stdout = child.stdout.take().unwrap();
        let mut reader = BufReader::new(stdout);
        let mut addr = None;
        for _ in 0..4 {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap() == 0 {
                break;
            }
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(line.trim()) {
                if v.get("id").and_then(|i| i.as_i64()) == Some(3) {
                    let text = v
                        .pointer("/result/content/0/text")
                        .and_then(|t| t.as_str())
                        .unwrap_or_else(|| panic!("unexpected mcp tag reply: {v}"));
                    let parsed: serde_json::Value = serde_json::from_str(text)
                        .unwrap_or_else(|e| panic!("mcp tag text not json ({e}): {text}"));
                    addr = parsed
                        .get("address")
                        .and_then(|a| a.as_str())
                        .map(str::to_owned);
                    break;
                }
            }
        }
        (DaemonGuard(child), addr.expect("mcp tag address"))
    };

    let (_h1, addr1) = spawn_tagged_holder("inst-one", "00000000-0000-4000-8000-000000000001");
    let node = addr1.split_once('@').unwrap().1.to_owned();

    let (_f, mut cfg, _svc) = setup_service(Some(http_sock.clone()), Some("chain-alpha"));
    if let Some(ref mut bus) = cfg.bus {
        bus.node = node.clone();
        bus.register_socket = register_sock.clone();
        bus.agent_socket = agent_sock.clone();
    }
    cfg.paths.journal = cfg.paths.journal.with_file_name("handoff-f1-journal");
    let service = ControlService::open_owner_trust(
        &cfg.paths.journal,
        xmsg::client::current_uid(),
        cfg.control.clone(),
        ProvisionedCredentials::from_bytes(OWNER_PROOF, APPROVAL_PROOF).unwrap(),
    )
    .unwrap()
    .with_runtime_configuration(cfg.clone())
    .unwrap();

    let self_pid = std::process::id();
    let self_start = process_start(self_pid).unwrap();
    let boot = boot_id().unwrap();
    let (dead_pid, dead_start) = spawn_and_reap_pid();

    seed_session(
        &service,
        &cfg,
        "n-real-1",
        1,
        &cfg.control.defaults[0].team_id,
        "repo-1",
        "dest-1",
        BASE_A,
        "stopped",
        "ended",
        Some(dead_pid),
        Some(dead_start),
        Some(&boot),
        false,
    );
    seed_session(
        &service,
        &cfg,
        "n1-real-1",
        1,
        &cfg.control.defaults[0].team_id,
        "repo-1",
        "dest-1",
        BASE_B,
        "running",
        "background",
        Some(self_pid),
        Some(self_start),
        Some(&boot),
        false,
    );
    seed_harness_address(
        &service,
        "n1-real-1",
        1,
        "resolved",
        Some(&addr1),
        Some(self_pid),
        Some(self_start),
        Some(&boot),
        None,
    );

    // 1. total == 1, local node, byte-equal address -> Pass against real xmsg serve!
    let pass = send_verify(
        &service,
        verify_req(
            "req-f1-pass",
            "h-f1-pass",
            ("n-real-1", 1),
            ("n1-real-1", 1),
            BASE_B,
            VerifyHandoffPhase::AfterExit,
        ),
    )
    .unwrap()
    .handoff_receipt
    .unwrap();
    assert_eq!(pass.verdict, HandoffVerdict::Pass);
    assert_eq!(pass.list_total, Some(1));
    assert_eq!(pass.list_truncated, Some(false));
    assert!(pass.list_coverage.as_ref().unwrap().complete);
    assert_eq!(pass.list_entry.as_ref().unwrap().address, addr1);
    assert_eq!(pass.list_entry.as_ref().unwrap().node, node);

    // 2. Different harness_addresses address -> tag_mismatch against real xmsg serve!
    let wrong_addr = format!("wrong-inst@{node}");
    seed_harness_address(
        &service,
        "n1-real-1",
        1,
        "resolved",
        Some(&wrong_addr),
        Some(self_pid),
        Some(self_start),
        Some(&boot),
        None,
    );
    let mismatch = send_verify(
        &service,
        verify_req(
            "req-f1-mis",
            "h-f1-mis",
            ("n-real-1", 1),
            ("n1-real-1", 1),
            BASE_B,
            VerifyHandoffPhase::AfterExit,
        ),
    )
    .unwrap()
    .handoff_receipt
    .unwrap();
    assert_eq!(mismatch.verdict, HandoffVerdict::Fail);
    assert_eq!(mismatch.failed_check.as_deref(), Some("tag_mismatch"));

    // 3. Register second holder with chain-alpha -> total == 2 -> tag_holders against real xmsg serve!
    seed_harness_address(
        &service,
        "n1-real-1",
        1,
        "resolved",
        Some(&addr1),
        Some(self_pid),
        Some(self_start),
        Some(&boot),
        None,
    );
    let (_h2, _addr2) = spawn_tagged_holder("inst-two", "00000000-0000-4000-8000-000000000002");

    let two = send_verify(
        &service,
        verify_req(
            "req-f1-two",
            "h-f1-two",
            ("n-real-1", 1),
            ("n1-real-1", 1),
            BASE_B,
            VerifyHandoffPhase::AfterExit,
        ),
    )
    .unwrap()
    .handoff_receipt
    .unwrap();
    assert_eq!(two.verdict, HandoffVerdict::Fail);
    assert_eq!(two.failed_check.as_deref(), Some("tag_holders"));
    assert_eq!(two.list_total, Some(2));
}

#[test]
fn lost_dispatch_reply_recovers_only_by_lookup_under_the_original_principal() {
    use std::os::unix::fs::PermissionsExt;
    use std::time::{Duration, Instant};
    let (_fixture, config, service) = setup_service(None, None);
    let root = tempfile::tempdir_in("/tmp").unwrap();
    std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let socket = root.path().join("broker.sock");
    let listener = crate::unix::bind_private_socket(&socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut request = ControlRequest::dispatch("lost".into(), "brief".into());
    request.target = Some(Target::Team {
        team_id: config.control.defaults[0].team_id.clone(),
    });
    let call = LifecycleCall {
        request,
        caller_context: None,
    };
    let end = Instant::now() + Duration::from_secs(5);
    let recovered = thread::scope(|scope| {
        let client = scope.spawn(|| {
            crate::approval_operator::lifecycle_request_with_timeout(
                &socket,
                &call,
                Duration::from_secs(5),
            )
        });
        let mut admitted = None;
        for index in 0..3 {
            let mut stream = loop {
                assert!(Instant::now() < end, "missing frame {index}");
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2))
                    }
                    Err(e) => panic!("{e}"),
                }
            };
            let mut io = crate::supervisor::DeadlineIo::new(&mut stream, end).unwrap();
            let bytes = crate::unix::line(
                &mut BufReader::new(&mut io),
                crate::framing::MAX_FRAME_BYTES,
            )
            .unwrap();
            let frame: LifecycleCall = serde_json::from_slice(&bytes).unwrap();
            if index == 0 {
                assert_eq!(frame.request, call.request);
                admitted = send_verify(&service, frame.request).unwrap().dispatch;
                continue;
            }
            assert!(frame.request.target.is_none());
            let Action::Lookup(args) = &frame.request.action else {
                panic!("mutation replay")
            };
            assert_eq!(args.request_id, "lost");
            let reply = if index == 1 {
                let err = service
                    .journal
                    .lock()
                    .unwrap()
                    .lookup_attested("other", args)
                    .unwrap_err();
                assert_eq!(err, ErrorCode::NotFound);
                crate::unix::WireReply::Error { code: err }
            } else {
                crate::unix::WireReply::Ok {
                    result: send_verify(&service, frame.request).unwrap(),
                }
            };
            serde_json::to_writer(&mut io, &reply).unwrap();
            io.write_all(b"\n").unwrap();
        }
        let recovered = client.join().unwrap().unwrap();
        assert_eq!(
            recovered.dispatch.as_ref().unwrap().session_id,
            admitted.unwrap().session_id
        );
        recovered
    });
    assert!(recovered.replayed && recovered.historical);
    assert_eq!(recovered.receipt.request_id, "lost");
    let count: i64 = service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row(
            "SELECT count(*) FROM admissions WHERE request_id='lost'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(count, 1);
}
