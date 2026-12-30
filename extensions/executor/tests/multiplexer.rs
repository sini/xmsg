//! The multiplexer environment end to end through the built executor: `serve` launches a fake
//! TUI into a tmux session on a private socket, `call` reads Status and stops it, and tmux itself
//! is asked what exists. The cases that need tmux skip where it is not installed, unless
//! `XMSG_EXECUTOR_REQUIRE_TMUX` is set (the nix check sets it), when a missing tmux fails them.
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
use xmsg_executor::{
    auth::{Grant, GrantTarget},
    capability::{
        builtin_pins, ProfileContract, ProtectionReport, ProtectionState, QualificationKey,
        ResolvedDispatch, ReviewMode, TrustProfile,
    },
    control::{DispatchTemplate, OwnerConfig, OwnerProfile},
    protocol::{
        EnvironmentBackend, EnvironmentDescriptor, Harness, Model, MultiplexerKind, ResourceBudget,
        Verb, WorkspaceSpec,
    },
    runtime_config::{
        MultiplexerConfig, PinnedExecutable, ProgramConfig, RuntimeConfig, ServicePaths,
        TerminalProgram, WorkspaceConfig,
    },
};

const EXECUTOR: &str = env!("CARGO_BIN_EXE_xmsg-executor");
/// A TUI stand-in: it prints a ready line with a token from its launch environment and whether
/// it inherited `XMSG_TEST_MARKER` (it never should), echoes what
/// is typed, and exits on `/exit` (status 0) or `/quit7` (status 7). Shell builtins only, so it
/// runs with the launch environment's empty search path.
const FAKE_TUI: &str = r#"#!/bin/sh
printf 'fake-tui ready %s\n' "$FAKE_TUI_TOKEN"
printf 'marker=%s\n' "${XMSG_TEST_MARKER:-absent}"
while IFS= read -r line; do
  case "$line" in
    /exit) exit 0 ;;
    /quit7) exit 7 ;;
  esac
  printf 'echo: %s\n' "$line"
done
"#;

fn find(program: &str) -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths)
            .map(|dir| dir.join(program))
            .find(|candidate| candidate.is_file())
    })
}

fn on_path(program: &str) -> PathBuf {
    find(program)
        .unwrap_or_else(|| panic!("{program} is not on PATH"))
        .canonicalize()
        .unwrap()
}

fn tmux() -> Option<PathBuf> {
    match find("tmux") {
        Some(path) => Some(path.canonicalize().unwrap()),
        None if std::env::var_os("XMSG_EXECUTOR_REQUIRE_TMUX").is_some() => {
            panic!("tmux is required here (XMSG_EXECUTOR_REQUIRE_TMUX) but is not on PATH")
        }
        None => {
            eprintln!("skipped: tmux is not on PATH");
            None
        }
    }
}

fn pinned(path: PathBuf) -> PinnedExecutable {
    PinnedExecutable {
        sha256: hex(&std::fs::read(&path).unwrap()),
        path,
    }
}

fn hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn private_dir(path: &Path) {
    std::fs::create_dir_all(path).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
}

fn git(repo: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).unwrap().trim().into()
}

struct Fixture {
    // Held so the scratch directory outlives the serve and the tmux server.
    _dir: tempfile::TempDir,
    config: PathBuf,
    configuration: RuntimeConfig,
    tmux: PathBuf,
    socket: PathBuf,
    token: String,
    serve: Option<Child>,
    pane_budget: Option<Duration>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(mut serve) = self.serve.take() {
            let _ = serve.kill();
            let _ = serve.wait();
        }
        let _ = Command::new(&self.tmux)
            .arg("-S")
            .arg(&self.socket)
            .arg("kill-server")
            .stderr(Stdio::null())
            .status();
    }
}

/// A configuration whose one team launches the fake TUI into tmux on a private socket.
fn configuration(root: &Path, tmux: PinnedExecutable, quit_keys: Vec<String>) -> RuntimeConfig {
    let pin = builtin_pins().unwrap().pins.remove(0).pin;
    let repo = root.join("repo");
    let worktrees = root.join("worktrees");
    for dir in [&repo, &worktrees, &root.join("runtime")] {
        private_dir(dir);
    }
    git(&repo, &["init", "-q"]);
    std::fs::write(repo.join("tracked.txt"), b"base\n").unwrap();
    git(&repo, &["add", "tracked.txt"]);
    git(
        &repo,
        &[
            "-c",
            "user.name=fixture",
            "-c",
            "user.email=fixture@invalid",
            "commit",
            "-qm",
            "base",
        ],
    );
    let base = git(&repo, &["rev-parse", "HEAD"]);
    let tui = root.join("fake-tui");
    std::fs::write(&tui, FAKE_TUI).unwrap();
    std::fs::set_permissions(&tui, std::fs::Permissions::from_mode(0o700)).unwrap();
    // Never run: a multiplexer launch starts the native TUI, not the ACP adapter.
    let adapter = root.join("adapter-not-run");
    std::fs::write(&adapter, b"not run").unwrap();
    std::fs::set_permissions(&adapter, std::fs::Permissions::from_mode(0o700)).unwrap();
    let model = Model {
        provider: "fixture".into(),
        name: "no-model".into(),
    };
    let unknown = ProtectionState::Unknown {
        reason: "fixture".into(),
    };
    let resolved = ResolvedDispatch {
        program_mode: None,
        harness: Harness::Claude,
        model: model.clone(),
        environment: EnvironmentDescriptor {
            id: "terminal".into(),
            executor: "local".into(),
            host: "fixture-host".into(),
            backend: EnvironmentBackend::Multiplexer {
                adapter: MultiplexerKind::Tmux,
            },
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
            model: model.clone(),
            effective_config_digest: "a".repeat(64),
        },
        workspace: WorkspaceSpec {
            repo_identity: "repo".into(),
            base_revision: base.clone(),
            destination_selector: "owned".into(),
            context_refs: vec![],
            patch_ref: None,
        },
        required_capabilities: vec![],
        budget: ResourceBudget {
            worker_slots: 1,
            reviewer_slots: 0,
            max_wall_ms: 600_000,
            max_content_bytes: 65536,
            max_prompt_turns: None,
        },
    };
    RuntimeConfig {
        version: 1,
        control: OwnerConfig {
            stall_leads: Default::default(),
            stall_notice_limits: Default::default(),
            approval: None,
            compact_codex_enabled: false,
            compact_claude_enabled: false,
            revision: 1,
            local_host: "fixture-host".into(),
            grants: vec![Grant {
                principal: "owner".into(),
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
                environment: "terminal".into(),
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
                    Verb::Stop,
                    Verb::Status,
                ],
                launch_label: None,
                chain_tag: None,
            }],
        },
        paths: ServicePaths {
            journal: root.join("journal"),
            lifecycle_socket: root.join("life.sock"),
            owner_socket: root.join("owner.sock"),
            approval_socket: root.join("approval.sock"),
            attribution_socket: root.join("attribution.sock"),
            runtime_root: root.join("runtime"),
            owner_credential_file: root.join("owner-proof"),
            approval_credential_file: root.join("approval-proof"),
        },
        programs: vec![ProgramConfig {
            modes: Default::default(),
            pin_id: pin.id,
            adapter: pinned(adapter),
            native: pinned(tui),
            arguments: vec![],
            native_mode: "default".into(),
            model,
            native_model_id: "fixture-native-model".into(),
            terminal: Some(TerminalProgram {
                starter: false,
                agy_xmsg_mcp_allow: false,
                arguments: vec![],
                quit_keys,
            }),
        }],
        workspaces: vec![WorkspaceConfig {
            repo_id: "repo".into(),
            repository: repo,
            approved_root: worktrees,
            base_revision: base,
            destination_selector: "owned".into(),
        }],
        // The runtime recovers its worktree with git, found on this search path.
        launch_environment: serde_json::from_value(json!({
            "search_path": [on_path("git").parent().unwrap()],
            "pass_env": ["FAKE_TUI_TOKEN"],
        }))
        .unwrap(),
        bus: None,
        owner_trust: true,
        startup_timeout_ms: None,
        onboarding_timeout_ms: None,
        remote_request_max_age_secs: None,
        remote_clock_skew_secs: None,
        multiplexers: vec![MultiplexerConfig {
            observe_pane: false,
            adapter: MultiplexerKind::Tmux,
            executable: tmux,
            socket: Some(root.join("tmux.sock")),
            session: None,
            workspace: None,
            session_prefix: "xmsg".into(),
            systemd_run: None,
        }],
    }
}

fn write_private(path: &Path, bytes: &[u8]) {
    std::fs::write(path, bytes).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn write_config(dir: &Path, configuration: &RuntimeConfig) -> PathBuf {
    let config = dir.join("config.json");
    write_private(&config, &serde_json::to_vec(configuration).unwrap());
    config
}

/// Starts `serve` on a fresh configuration and waits until its lifecycle socket answers.
fn start(quit_keys: &[&str]) -> Option<Fixture> {
    start_with(quit_keys, |_, _, _| {})
}

/// [`start`], where `prepare` runs with the real tmux, the configured socket and the
/// configuration before `serve` starts, and may change the configuration.
fn start_with(
    quit_keys: &[&str],
    prepare: impl FnOnce(&Path, &Path, &mut RuntimeConfig),
) -> Option<Fixture> {
    start_with_budget(quit_keys, None, prepare)
}

fn start_with_budget(
    quit_keys: &[&str],
    pane_budget: Option<Duration>,
    prepare: impl FnOnce(&Path, &Path, &mut RuntimeConfig),
) -> Option<Fixture> {
    let tmux = tmux()?;
    // /tmp keeps every socket path inside sun_path.
    let dir = tempfile::Builder::new()
        .prefix("xm-")
        .tempdir_in("/tmp")
        .unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let root = dir.path().canonicalize().unwrap();
    let mut configuration = configuration(
        &root,
        pinned(tmux.clone()),
        quit_keys.iter().map(|k| (*k).into()).collect(),
    );
    let socket = configuration.multiplexers[0].socket.clone().unwrap();
    prepare(&tmux, &socket, &mut configuration);
    write_private(&configuration.paths.owner_credential_file, &[b'o'; 40]);
    write_private(&configuration.paths.approval_credential_file, &[b'h'; 40]);
    let config = write_config(&root, &configuration);
    let mut nonce = [0u8; 8];
    getrandom::fill(&mut nonce).unwrap();
    let token = format!("tok{}", &hex(&nonce)[..16]);
    let mut fixture = Fixture {
        socket,
        _dir: dir,
        config,
        configuration,
        tmux,
        token,
        serve: None,
        pane_budget,
    };
    fixture.serve();
    Some(fixture)
}

impl Fixture {
    /// Starts `serve` and waits until its lifecycle socket answers.
    fn serve(&mut self) {
        self.serve_with(Path::new(EXECUTOR));
    }

    fn serve_with(&mut self, executable: &Path) {
        let mut command = Command::new(executable);
        command
            .args(["serve", "--config"])
            .arg(&self.config)
            .env("FAKE_TUI_TOKEN", &self.token)
            .env_remove("XMSG_EXECUTOR_TEST_PANE_BUDGET_MS")
            .stdin(Stdio::null());
        if let Some(budget) = self.pane_budget {
            command.env(
                "XMSG_EXECUTOR_TEST_PANE_BUDGET_MS",
                budget.as_millis().to_string(),
            );
        }
        let serve = command.spawn().unwrap();
        self.serve = Some(serve);
        let until = Instant::now() + Duration::from_secs(20);
        while std::os::unix::net::UnixStream::connect(&self.configuration.paths.lifecycle_socket)
            .is_err()
        {
            assert!(Instant::now() < until, "serve did not start");
            assert!(
                self.serve.as_mut().unwrap().try_wait().unwrap().is_none(),
                "serve exited"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Kills `serve` the way a service restart ends its main process, then starts it again.
    fn restart_serve(&mut self) {
        self.restart_serve_with(Path::new(EXECUTOR));
    }

    fn restart_serve_with(&mut self, executable: &Path) {
        let mut serve = self.serve.take().unwrap();
        serve.kill().unwrap();
        serve.wait().unwrap();
        self.serve_with(executable);
    }
}

impl Fixture {
    fn call_once(&self, request: &Value) -> std::process::Output {
        let mut child = Command::new(EXECUTOR)
            .args(["call", "--config"])
            .arg(&self.config)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(&serde_json::to_vec(request).unwrap())
            .unwrap();
        child.wait_with_output().unwrap()
    }

    /// Retry a loaded host's uncertain reply or explicit journal contention with the same ID.
    fn call(&self, id: &str, verb: &str, target: Value, args: Value) -> Value {
        call_with_runner(id, verb, target, args, |req| self.call_once(req))
    }

    /// A fresh Status read. Each call gets its own request id: a repeated id is answered with
    /// the earlier receipt (`historical_replay`), an old Status.
    fn status(&self, n: usize) -> Value {
        static READS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let read = READS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.call(
            &format!("status-{n}-{read}"),
            "status",
            json!({"kind":"session","session_id":"session-1"}),
            json!({"max_events":1,"max_text_bytes":1024}),
        )["status"]
            .clone()
    }

    /// Polls Status until `done` holds, and returns that Status.
    fn status_until(&self, what: &str, done: impl Fn(&Value) -> bool) -> Value {
        let until = Instant::now() + Duration::from_secs(30);
        for n in 0.. {
            let status = self.status(n);
            if done(&status) {
                return status;
            }
            if Instant::now() >= until || status["startup_failure"].is_object() {
                let logs: Vec<String> = walk(&self.configuration.paths.runtime_root)
                    .iter()
                    .filter(|p| p.ends_with("stderr.log"))
                    .map(|p| std::fs::read_to_string(p).unwrap_or_default())
                    .collect();
                panic!("{what}: last status {status}; runtime logs {logs:?}");
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        unreachable!()
    }

    fn tmux(&self, args: &[&str]) -> (bool, String) {
        let output = Command::new(&self.tmux)
            .arg("-S")
            .arg(&self.socket)
            .args(args)
            .stderr(Stdio::null())
            .output()
            .unwrap();
        (
            output.status.success(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
        )
    }

    fn screen(&self, session: &str) -> String {
        self.tmux(&["capture-pane", "-p", "-t", &format!("={session}:")])
            .1
    }

    fn dispatch(&self) -> Value {
        let reply = self.call(
            "dispatch",
            "dispatch",
            json!({"kind":"team","team_id":"team"}),
            json!({"brief":"attachable teammate"}),
        );
        assert_eq!(
            reply["receipt"]["authorization"]["state"], "allowed",
            "{reply}"
        );
        self.status_until("running with an attach point", |s| s["attach"].is_object())
    }

    fn stop(&self, args: Value) {
        let reply = self.call(
            "stop",
            "stop",
            json!({"kind":"execution","session_id":"session-1","generation":1}),
            args,
        );
        assert_eq!(
            reply["receipt"]["authorization"]["state"], "allowed",
            "{reply}"
        );
    }

    fn handoff_left(&self) -> bool {
        walk(&self.configuration.paths.runtime_root)
            .iter()
            .any(|p| p.ends_with("terminal-exec.json"))
    }
}

fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut found = vec![];
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let path = entry.path();
        if path.is_dir() {
            found.extend(walk(&path));
        }
        found.push(path);
    }
    found
}

fn alive(pid: u64) -> bool {
    unsafe { libc::kill(pid as i32, 0) == 0 }
}

fn wait_gone(pid: u64) -> bool {
    wait_gone_within(pid, Duration::from_secs(5))
}

fn wait_gone_within(pid: u64, timeout: Duration) -> bool {
    let until = Instant::now() + timeout;
    while alive(pid) {
        if Instant::now() >= until {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    true
}

const REMOTE_PRINCIPAL: &str = "remote:collector.fixture/https://issuer.fixture#subject-1";

fn remote_call(f: &Fixture, id: &str, verb: &str, target: Value, args: Value) -> Value {
    use std::{os::unix::net::UnixStream, time::SystemTime};

    let requested_at = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let frame = json!({
        "request":{"version":1,"request_id":id,"verb":verb,"target":target,"args":args},
        "remote":{"principal":REMOTE_PRINCIPAL,"peer":"collector.fixture","requested_at":requested_at},
    });
    for _ in 0..10 {
        let mut stream = UnixStream::connect(&f.configuration.paths.lifecycle_socket).unwrap();
        writeln!(stream, "{frame}").unwrap();
        let line = read_line_with_poll(stream, Duration::from_secs(30));
        let reply: Value = serde_json::from_str(&line).unwrap();
        if reply["code"] != "journal_busy" && reply["code"] != "outcome_unknown" {
            assert_eq!(reply["status"], "ok", "{reply}");
            return reply["result"]["receipt"].clone();
        }
    }
    panic!("{verb}: no reply after 10 attempts");
}

fn assert_remote_effect_receipt(f: &Fixture, id: &str) {
    let journal = rusqlite::Connection::open(&f.configuration.paths.journal).unwrap();
    journal.busy_timeout(Duration::from_secs(5)).unwrap();
    let (principal, receipt): (String, String) = journal
        .query_row(
            "SELECT a.principal, c.receipt FROM admissions a
             JOIN caller_receipts c ON a.id=c.admission_id WHERE a.request_id=?1",
            [id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    let receipt: Value = serde_json::from_str(&receipt).unwrap();
    assert_eq!(principal, REMOTE_PRINCIPAL);
    assert_eq!(
        receipt["context"]["principal"], REMOTE_PRINCIPAL,
        "{receipt}"
    );
    assert_eq!(receipt["record_id"], "remote", "{receipt}");
    assert_eq!(
        receipt["context"]["scope"],
        json!({"source":"remote","peer":"collector.fixture"}),
        "{receipt}"
    );
}

#[test]
fn multiplexer_remote_unsafe_dispatch_requires_its_own_grant_and_launches() {
    for explicit in [false, true] {
        let Some(f) = start_with(&[], |_, _, c| {
            let profile = &mut c.control.profiles[0];
            profile.id = "unsafe".into();
            profile.mode = TrustProfile::Unsafe;
            profile.owner_selected = true;
            let template = &mut c.control.defaults[0];
            template.profile_id = "unsafe".into();
            let resolved = &mut template.resolved;
            resolved.environment.profile = "unsafe".into();
            resolved.profile.mode = TrustProfile::Unsafe;
            resolved.profile.owner_selection_required = true;
            resolved.qualification.profile = TrustProfile::Unsafe;
            c.programs[0].terminal.as_mut().unwrap().arguments =
                vec!["--dangerously-skip-permissions".into()];
            if explicit {
                c.control.grants.extend([
                    Grant {
                        principal: "owner".into(),
                        verb: Verb::Status,
                        target: GrantTarget::NodeSessions {},
                    },
                    Grant {
                        principal: "owner".into(),
                        verb: Verb::Result,
                        target: GrantTarget::NodeSessions {},
                    },
                    Grant {
                        principal: REMOTE_PRINCIPAL.into(),
                        verb: Verb::Dispatch,
                        target: GrantTarget::Team {
                            team_id: "team".into(),
                        },
                    },
                ]);
            }
        }) else {
            return;
        };
        let receipt = remote_call(
            &f,
            "remote-dispatch",
            "dispatch",
            json!({"kind":"team","team_id":"team"}),
            json!({"brief":"remote fixture"}),
        );
        if explicit {
            assert_eq!(receipt["authorization"]["state"], "allowed", "{receipt}");
            assert_remote_effect_receipt(&f, "remote-dispatch");
            let status = f.status_until("remote launch with an attach point", |s| {
                s["attach"].is_object()
            });
            for verb in ["status", "result"] {
                let report = f.call(
                    &format!("unsafe-{verb}"),
                    verb,
                    json!({"kind":"execution","session_id":"session-1","generation":1}),
                    json!({"max_events":1,"max_text_bytes":1024}),
                );
                assert_eq!(report[verb]["trust_profile"], "unsafe", "{report}");
            }
            let session = status["attach"]["session"].as_str().unwrap();
            let until = Instant::now() + Duration::from_secs(10);
            while !f.screen(session).contains(&f.token) {
                assert!(
                    Instant::now() < until,
                    "remote launch never ran the fixture TUI"
                );
                std::thread::sleep(Duration::from_millis(50));
            }
        } else {
            assert_eq!(
                receipt["authorization"]["code"], "grant_denied",
                "{receipt}"
            );
            assert_eq!(receipt["admission"]["state"], "not_admitted", "{receipt}");
            assert!(!f.tmux(&["has-session", "-t", "=xmsg-team-session-1-g1"]).0);
        }
    }
}

#[test]
fn multiplexer_teams_stop_releases_the_exact_execution() {
    use std::os::fd::AsRawFd;
    const LEAD: &str = "018fc333-5c8b-7b11-98da-30b40f022999@collector.fixture";
    const OTHER: &str = "018fc333-5c8b-7b11-98da-30b40f022998@collector.fixture";
    let Some(f) = start_with(&[], |_, socket, config| {
        config.bus = Some(xmsg_executor::content::BusConfig {
            node: "fixture-host".into(),
            register_socket: socket.with_file_name("register.sock"),
            agent_socket: socket.with_file_name("agent.sock"),
            auto_input: false,
            xmsg_executable: None,
            list_socket: None,
        });
        config.control.grants.push(Grant {
            principal: format!("agent:{LEAD}"),
            verb: Verb::Dispatch,
            target: GrantTarget::Team {
                team_id: "team".into(),
            },
        });
        for principal in ["owner".to_owned(), format!("agent:{OTHER}")] {
            for verb in [Verb::Stop, Verb::Status] {
                config.control.grants.push(Grant {
                    principal: principal.clone(),
                    verb,
                    target: GrantTarget::NodeSessions {},
                });
            }
        }
    }) else {
        return;
    };
    let remote = |address: &str| {
        json!({
            "principal":format!("agent:{address}"),"peer":"collector.fixture",
            "requested_at":std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as i64
        })
    };
    let control = |address: &str, op: Value| {
        let reply = pane_frame(&f, json!({"remote":remote(address),"session_control":op}));
        assert_eq!(reply["status"], "ok", "{reply}");
        reply["result"].clone()
    };
    let key = format!("mcp:{}", hex(b"teams-fixture"));
    let brief = format!("team-brief-{}", &hex(key.as_bytes())[..32]);
    let launch = pane_frame(
        &f,
        json!({
            "request":{"version":1,"request_id":key,"verb":"dispatch",
                "target":{"kind":"team","team_id":"team"},
                "args":{"brief":"native assignment","requested":{"initial_message":brief,"replyable_brief_required":true}}},
            "remote":remote(LEAD),"lead_address":LEAD
        }),
    );
    assert_eq!(
        launch["result"]["receipt"]["authorization"]["state"], "allowed",
        "{launch}"
    );
    assert_eq!(launch["result"]["initial_message_id"], brief);
    assert_eq!(launch["result"]["lead_address"], LEAD);
    let recovery = pane_frame(
        &f,
        json!({
            "request":{"version":1,"request_id":format!("lookup:{key}"),"verb":"lookup",
                "target":null,"args":{"request_id":key}},
            "remote":remote(LEAD)
        }),
    );
    assert_eq!(recovery["result"]["initial_message_id"], brief);
    assert_eq!(recovery["result"]["dispatch"], launch["result"]["dispatch"]);
    let started = f.status_until("Teams agent fixture launched", |s| s["attach"].is_object());
    let pid = started["attach"]["pid"].as_u64().unwrap();
    let session = started["attach"]["session"].as_str().unwrap();
    let journal = rusqlite::Connection::open(&f.configuration.paths.journal).unwrap();
    journal.busy_timeout(Duration::from_secs(5)).unwrap();
    let supervisor: u32 = journal
        .query_row(
            "SELECT diagnostic_pid FROM executions
         WHERE session_id='session-1' AND generation=1 AND state='running'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let lock_path = walk(&f.configuration.paths.runtime_root)
        .into_iter()
        .find(|p| p.ends_with("execution.lock"))
        .unwrap();
    let lease = std::fs::File::open(lock_path).unwrap();
    let try_lease = || unsafe { libc::flock(lease.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    let stop = |id: &str, generation: u64| {
        json!({"prepare":{"operation_id":id,"action":{"stop":{
            "node":"fixture-host","session_id":"session-1","generation":generation,"turn_id":null
        }}}})
    };
    assert_eq!(control(LEAD, stop("stale", 2))["failure"], "stale");
    assert_eq!(control(OTHER, stop("foreign", 1))["failure"], "denied");
    assert!(alive(pid) && alive(supervisor.into()));
    assert_ne!(try_lease(), 0, "live execution has no lease");
    let prepared = control(LEAD, stop("exact", 1));
    let approval = prepared
        .get("prepared")
        .unwrap_or_else(|| panic!("{prepared}"));
    let lookup = json!({"lookup":{"operation_id":"exact"}});
    assert_eq!(control(OTHER, lookup.clone())["failure"], "not_found");
    let committed = control(LEAD, json!({"commit":approval}));
    assert_eq!(committed["receipt"]["effect"], "admitted", "{committed}");
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let result = control(LEAD, lookup.clone());
        if result["receipt"]["effect"] == "confirmed" {
            assert_eq!(result["receipt"]["command"], approval["command"]);
            break;
        }
        assert!(
            Instant::now() < deadline,
            "Teams Stop was never confirmed: {result}"
        );
        std::thread::sleep(Duration::from_millis(40));
    }
    let stopped = f.status_until("exact Teams execution stopped", |s| s["state"] == "stopped");
    assert!(
        stopped.get("attach").is_none() && stopped["address"].is_null(),
        "{stopped}"
    );
    assert!(wait_gone(pid), "Teams Stop left the pane alive");
    assert!(
        wait_gone(supervisor.into()),
        "Teams Stop left the supervisor alive"
    );
    assert!(!f.tmux(&["has-session", "-t", &format!("={session}")]).0);
    assert_eq!(try_lease(), 0, "Teams Stop left the execution lease held");
}

#[test]
fn multiplexer_remote_stop_requires_node_sessions_and_the_current_generation() {
    for explicit in [false, true] {
        let Some(f) = start_with(&[], |_, _, c| {
            if explicit {
                c.control.grants.push(Grant {
                    principal: REMOTE_PRINCIPAL.into(),
                    verb: Verb::Stop,
                    target: GrantTarget::NodeSessions {},
                });
            }
        }) else {
            return;
        };
        let status = f.dispatch();
        let pid = status["attach"]["pid"].as_u64().unwrap();
        let session = status["attach"]["session"].as_str().unwrap();
        if explicit {
            let stale = remote_call(
                &f,
                "remote-stop-stale",
                "stop",
                json!({"kind":"execution","session_id":"session-1","generation":2}),
                json!({}),
            );
            assert_eq!(
                stale["authorization"]["code"], "stale_generation",
                "{stale}"
            );
            assert_eq!(stale["admission"]["state"], "not_admitted", "{stale}");
            assert!(f.tmux(&["has-session", "-t", &format!("={session}")]).0);
        }
        let receipt = remote_call(
            &f,
            "remote-stop",
            "stop",
            json!({"kind":"execution","session_id":"session-1","generation":1}),
            json!({}),
        );
        if explicit {
            assert_eq!(receipt["authorization"]["state"], "allowed", "{receipt}");
            assert_remote_effect_receipt(&f, "remote-stop");
            f.status_until("stopped by the remote principal", |s| {
                s["state"] == "stopped"
            });
            assert!(
                wait_gone(pid),
                "the remote stop left the pane process alive"
            );
            assert!(!f.tmux(&["has-session", "-t", &format!("={session}")]).0);
        } else {
            assert_eq!(
                receipt["authorization"]["code"], "grant_denied",
                "{receipt}"
            );
            assert_eq!(receipt["admission"]["state"], "not_admitted", "{receipt}");
            assert!(f.tmux(&["has-session", "-t", &format!("={session}")]).0);
        }
    }
}

#[test]
fn multiplexer_launch_reports_attach_and_stop_removes_the_session() {
    let Some(f) = start(&[]) else { return };
    let status = f.dispatch();
    let attach = &status["attach"];
    let session = "xmsg-team-session-1-g1";
    assert_eq!(status["state"], "working", "{status}");
    assert_eq!(attach["kind"], "tmux");
    assert_eq!(attach["session"], session);
    let command = format!("tmux -S {} attach -t {session}", f.socket.display());
    assert_eq!(attach["command"], command.as_str());
    // No ACP channel and no registration lookup in this mode: never reported ready.
    assert_eq!(status["ready"], false, "{status}");
    assert!(f.tmux(&["has-session", "-t", &format!("={session}")]).0);
    let (_, panes) = f.tmux(&[
        "list-panes",
        "-t",
        &format!("={session}:"),
        "-F",
        "#{pane_id} #{pane_pid}",
    ]);
    let pid = attach["pid"].as_u64().unwrap();
    assert_eq!(
        panes.trim(),
        format!("{} {pid}", attach["pane"].as_str().unwrap())
    );
    // The pane runs the pinned TUI with its launch environment, handed over off the command line.
    let until = Instant::now() + Duration::from_secs(10);
    while !f
        .screen(session)
        .contains(&format!("fake-tui ready {}", f.token))
    {
        assert!(Instant::now() < until, "screen: {}", f.screen(session));
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        !f.handoff_left(),
        "the environment hand-off was left on disk"
    );
    // The server this launch started holds none of the launch environment.
    let (ok, global) = f.tmux(&["show-environment", "-g"]);
    assert!(ok);
    assert_eq!(global.matches(&f.token).count(), 0, "{global}");
    assert_eq!(global.matches("PATH=").count(), 0, "{global}");
    f.stop(json!({}));
    let stopped = f.status_until("stopped", |s| s["state"] == "stopped");
    assert!(stopped["attention"].get("stall").is_none(), "{stopped}");
    assert!(stopped.get("attach").is_none(), "{stopped}");
    assert!(!f.tmux(&["has-session", "-t", &format!("={session}")]).0);
    assert!(wait_gone(pid), "the pane's process outlived the stop");
}

#[test]
fn multiplexer_tui_exit_settles_the_generation() {
    let Some(f) = start(&[]) else { return };
    let status = f.dispatch();
    let pid = status["attach"]["pid"].as_u64().unwrap();
    let session = "xmsg-team-session-1-g1";
    // The owner, attached, quits the TUI with status 7.
    assert!(
        f.tmux(&[
            "send-keys",
            "-t",
            &format!("={session}:"),
            "/quit7",
            "Enter"
        ])
        .0
    );
    let settled = f.status_until("settled", |s| s["state"] == "stopped");
    assert!(settled.get("attach").is_none(), "{settled}");
    assert_eq!(
        settled["attention"]["stall"]["reason"], "process_exit",
        "{settled}"
    );
    assert!(
        settled["attention"]["stall"]["last_activity"]
            .as_i64()
            .unwrap()
            > 0
    );
    assert!(settled.get("exit_code").is_none(), "{settled}");
    assert!(!f.tmux(&["has-session", "-t", &format!("={session}")]).0);
    assert!(wait_gone(pid));
}

#[test]
fn multiplexer_graceful_stop_sends_the_quit_keys_and_records_the_exit() {
    let Some(f) = start(&["/exit", "Enter"]) else {
        return;
    };
    let list = f.call(
        "list-ready",
        "list",
        Value::Null,
        json!({"max_sessions":64}),
    );
    let template = &list["list"]["templates"][0];
    assert_eq!(template["backend"], "tmux", "{list}");
    let launch = f.call(
        "launch-listed-template",
        "dispatch",
        json!({"kind":"team","team_id":template["team_id"]}),
        json!({
            "brief":"attachable teammate",
            "requested":{"template_identity":template["template_identity"]}
        }),
    );
    assert_eq!(
        launch["receipt"]["authorization"]["state"], "allowed",
        "{launch}"
    );
    let status = f.status_until("running with an attach point", |s| s["attach"].is_object());
    let pid = status["attach"]["pid"].as_u64().unwrap();
    let list = f.call(
        "list-running",
        "list",
        Value::Null,
        json!({"max_sessions":64}),
    );
    let row = &list["list"]["sessions"][0];
    assert_eq!(row["backend"], "tmux", "{list}");
    assert_eq!(row["status"]["attach"], status["attach"], "{list}");
    f.stop(json!({"mode":"graceful"}));
    let closed = f.status_until("closed", |s| s["state"] == "closed");
    assert_eq!(closed["exit_code"], 0, "{closed}");
    assert!(closed.get("close_fallback").is_none(), "{closed}");
    assert!(!f.tmux(&["has-session", "-t", "=xmsg-team-session-1-g1"]).0);
    assert!(wait_gone(pid));
    let list = f.call(
        "list-closed",
        "list",
        Value::Null,
        json!({"max_sessions":64}),
    );
    let row = &list["list"]["sessions"][0];
    assert_eq!(row["backend"], "tmux", "{list}");
    assert!(row["status"].get("attach").is_none(), "{list}");
}

#[test]
fn multiplexer_graceful_stop_falls_back_when_the_tui_stays_open() {
    let Some(f) = start(&["stay-open", "Enter"]) else {
        return;
    };
    let status = f.dispatch();
    let pid = status["attach"]["pid"].as_u64().unwrap();
    f.stop(json!({"mode":"graceful","timeout_ms":200}));
    let stopped = f.status_until("graceful stop fallback", |s| s["state"] == "stopped");
    assert_eq!(stopped["close_fallback"], "stop", "{stopped}");
    assert!(!f.tmux(&["has-session", "-t", "=xmsg-team-session-1-g1"]).0);
    assert!(wait_gone(pid));
}

/// `check-config` on a written configuration: its exit and its stderr.
fn check(config: &Path) -> (bool, String) {
    let output = Command::new(EXECUTOR)
        .args(["check-config", "--config"])
        .arg(config)
        .output()
        .unwrap();
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn check_config_selects_two_codex_modes_under_one_pin() {
    use xmsg_executor::runtime_config::ProgramMode;
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    private_dir(dir.path());
    let root = dir.path().canonicalize().unwrap();
    let stand_in = root.join("tmux-stand-in");
    std::fs::write(&stand_in, b"stand-in").unwrap();
    std::fs::set_permissions(&stand_in, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut config = configuration(&root, pinned(stand_in), vec![]);
    let pin = builtin_pins()
        .unwrap()
        .pins
        .into_iter()
        .find(|p| p.pin.harness == Harness::Codex)
        .unwrap()
        .pin;
    config.programs[0].pin_id = pin.id.clone();
    for (name, native_mode, sandbox, profile) in [
        ("prompting", "agent", "workspace-write", TrustProfile::Safe),
        (
            "full-access",
            "agent-full-access",
            "danger-full-access",
            TrustProfile::Unsafe,
        ),
    ] {
        config.programs[0].modes.insert(
            name.into(),
            ProgramMode {
                native_mode: native_mode.into(),
                profile,
                terminal: TerminalProgram {
                    arguments: vec!["--sandbox".into(), sandbox.into()],
                    quit_keys: vec![],
                    starter: false,
                    agy_xmsg_mcp_allow: false,
                },
            },
        );
    }
    let template = &mut config.control.defaults[0];
    template.resolved.harness = Harness::Codex;
    template.resolved.program_mode = Some("prompting".into());
    let q = &mut template.resolved.qualification;
    q.pin_id = pin.id;
    q.adapter_version = pin.adapter_version;
    q.runtime_version = pin.runtime_version;
    q.protocol_version = pin.protocol_version;
    q.native_mode = "agent".into();
    config.control.profiles[0].harness = Harness::Codex;
    let mut full = template.clone();
    full.team_id = "full".into();
    full.profile_id = "unsafe".into();
    full.resolved.environment.profile = "unsafe".into();
    full.resolved.program_mode = Some("full-access".into());
    full.resolved.profile.mode = TrustProfile::Unsafe;
    full.resolved.profile.owner_selection_required = true;
    full.resolved.qualification.profile = TrustProfile::Unsafe;
    full.resolved.qualification.native_mode = "agent-full-access".into();
    config.control.defaults.push(full);
    let mut profile = config.control.profiles[0].clone();
    profile.id = "unsafe".into();
    profile.mode = TrustProfile::Unsafe;
    profile.owner_selected = true;
    config.control.profiles.push(profile);
    let (ok, stderr) = check(&write_config(&root, &config));
    assert!(ok, "{stderr}");

    let mut wrong_metadata = config.clone();
    wrong_metadata.control.defaults[1]
        .resolved
        .qualification
        .native_mode = "agent".into();
    let (ok, stderr) = check(&write_config(&root, &wrong_metadata));
    assert!(!ok);
    assert!(stderr.contains("control.defaults[1].resolved"), "{stderr}");

    config.programs[0]
        .modes
        .get_mut("full-access")
        .unwrap()
        .terminal
        .arguments
        .push("--permission-mode=manual".into());
    let (ok, stderr) = check(&write_config(&root, &config));
    assert!(!ok);
    assert!(
        stderr.contains(
            "programs[0].modes.full-access.terminal.arguments: contains a flag for another harness"
        ),
        "{stderr}"
    );
}

#[test]
fn check_config_requires_the_pinned_multiplexer_and_names_unimplemented_adapters() {
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let root = dir.path().canonicalize().unwrap();
    // Any pinned file stands in for tmux: check-config checks presence and bytes, never runs it.
    let stand_in = root.join("tmux-stand-in");
    std::fs::write(&stand_in, b"stand-in").unwrap();
    std::fs::set_permissions(&stand_in, std::fs::Permissions::from_mode(0o700)).unwrap();
    let good = configuration(&root, pinned(stand_in.clone()), vec![]);
    let (ok, stderr) = check(&write_config(&root, &good));
    assert!(ok, "{stderr}");

    let mut missing = good.clone();
    missing.multiplexers[0].executable.path = root.join("no-tmux-here");
    let (ok, stderr) = check(&write_config(&root, &missing));
    assert!(!ok);
    assert!(
        stderr.contains("multiplexer tmux is unavailable"),
        "{stderr}"
    );

    let mut changed = good.clone();
    changed.multiplexers[0].executable.sha256 = "0".repeat(64);
    let (ok, stderr) = check(&write_config(&root, &changed));
    assert!(!ok);
    assert!(stderr.contains("not the pinned sha256"), "{stderr}");

    let mut zellij = good.clone();
    zellij.multiplexers[0].adapter = MultiplexerKind::Zellij;
    zellij.control.defaults[0].resolved.environment.backend = EnvironmentBackend::Multiplexer {
        adapter: MultiplexerKind::Zellij,
    };
    let (ok, stderr) = check(&write_config(&root, &zellij));
    assert!(!ok);
    assert!(
        stderr.contains("multiplexer adapter zellij is not implemented"),
        "{stderr}"
    );

    let mut herdr = good.clone();
    herdr.multiplexers[0].adapter = MultiplexerKind::Herdr;
    herdr.control.defaults[0].resolved.environment.backend = EnvironmentBackend::Multiplexer {
        adapter: MultiplexerKind::Herdr,
    };
    let (ok, stderr) = check(&write_config(&root, &herdr));
    assert!(ok, "herdr config should validate cleanly: {stderr}");

    let mut unnamed = good.clone();
    unnamed.control.defaults[0].team_id = "team:one".into();
    unnamed.control.grants[0].target = GrantTarget::Team {
        team_id: "team:one".into(),
    };
    let (ok, stderr) = check(&write_config(&root, &unnamed));
    assert!(!ok);
    assert!(
        stderr.contains("cannot name a multiplexer session"),
        "{stderr}"
    );

    let mut no_terminal = good.clone();
    no_terminal.programs[0].terminal = None;
    let (ok, stderr) = check(&write_config(&root, &no_terminal));
    assert!(!ok);
    assert!(stderr.contains("has no terminal command"), "{stderr}");

    let mut unconfigured = good;
    unconfigured.multiplexers.clear();
    let (ok, stderr) = check(&write_config(&root, &unconfigured));
    assert!(!ok);
    assert!(stderr.contains("which is not configured"), "{stderr}");
}

fn denial(reply: &Value) -> Option<&str> {
    (reply["receipt"]["authorization"]["state"] == "denied")
        .then(|| reply["receipt"]["authorization"]["code"].as_str())
        .flatten()
}

#[test]
fn multiplexer_prompt_verbs_are_refused_not_supported() {
    let Some(f) = start(&[]) else { return };
    f.dispatch();
    let exec = json!({"kind":"execution","session_id":"session-1","generation":1});
    let turn = json!({"kind":"turn","session_id":"session-1","generation":1,"turn_id":"t1"});
    for (verb, target, args) in [
        ("send", exec, json!({"text":"hi","prefer_live":null})),
        ("steer", turn.clone(), json!({"text":"hi"})),
        ("interrupt", turn, json!({})),
        (
            "resume",
            json!({"kind":"session","session_id":"session-1"}),
            json!({"kind":"reconnect"}),
        ),
    ] {
        let reply = f.call(&format!("verb-{verb}"), verb, target, args);
        assert_eq!(denial(&reply), Some("not_supported"), "{verb}: {reply}");
    }
}

#[test]
fn multiplexer_pane_does_not_inherit_the_tmux_server_environment() {
    let session = "xmsg-team-session-1-g1";
    // The owner's server is already running, with a variable of its own.
    let Some(f) = start_with(&[], |tmux, socket, _| {
        let status = Command::new(tmux)
            .arg("-S")
            .arg(socket)
            .args(["new-session", "-d", "-s", "owner-shell"])
            .env("XMSG_TEST_MARKER", "inherited")
            .status()
            .unwrap();
        assert!(status.success());
    }) else {
        return;
    };
    f.dispatch();
    let until = Instant::now() + Duration::from_secs(10);
    while !f.screen(session).contains("marker=") {
        assert!(Instant::now() < until, "screen: {}", f.screen(session));
        std::thread::sleep(Duration::from_millis(50));
    }
    let screen = f.screen(session);
    assert!(screen.contains("marker=absent"), "{screen}");
    assert!(
        screen.contains(&format!("fake-tui ready {}", f.token)),
        "{screen}"
    );
}

/// Polls Status until the launch records a startup failure.
fn startup_failure(f: &Fixture) -> Value {
    let until = Instant::now() + Duration::from_secs(30);
    for n in 0.. {
        let status = f.status(1000 + n);
        if status["startup_failure"].is_object() {
            return status;
        }
        assert!(Instant::now() < until, "no startup failure: {status}");
        std::thread::sleep(Duration::from_millis(100));
    }
    unreachable!()
}

#[test]
fn multiplexer_cold_server_uses_the_configured_startup_budget() {
    let Some(f) = start_with(&[], |tmux, socket, configuration| {
        let wrapper = socket.with_file_name("cold-tmux");
        std::fs::write(
            &wrapper,
            format!(
                "#!/bin/sh\ncase \" $* \" in *' new-session '*) \"{}\" 4 ;; esac\nexec \"{}\" \"$@\"\n",
                find("sleep").expect("sleep on PATH").display(),
                tmux.display(),
            ),
        ).unwrap();
        std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o700)).unwrap();
        configuration.multiplexers[0].executable = pinned(wrapper);
    }) else {
        return;
    };
    let status = f.dispatch();
    assert_eq!(status["attach"]["session"], "xmsg-team-session-1-g1");
    f.stop(json!({}));
    f.status_until("cold session stopped", |s| s["state"] == "stopped");
    assert!(!f.tmux(&["has-session", "-t", "=xmsg-team-session-1-g1"]).0);
}

#[test]
fn multiplexer_late_launch_removes_the_session_it_could_not_supervise() {
    let session = "xmsg-team-session-1-g1";
    let Some(f) = start_with(&[], |tmux, socket, configuration| {
        configuration.startup_timeout_ms = Some(5_000);
        // tmux that creates the session, then answers after the launch bound.
        let wrapper = socket.with_file_name("slow-tmux");
        std::fs::write(
            &wrapper,
            format!(
                "#!/bin/sh\n\"{}\" \"$@\"\nrc=$?\ncase \"$*\" in *new-session*) \"{}\" 6 ;; esac\nexit $rc\n",
                tmux.display(),
                // Not canonicalized: coreutils' sleep is often a link to a multi-call binary.
                find("sleep").expect("sleep on PATH").display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o700)).unwrap();
        configuration.multiplexers[0].executable = pinned(wrapper);
    }) else {
        return;
    };
    let reply = f.call(
        "dispatch",
        "dispatch",
        json!({"kind":"team","team_id":"team"}),
        json!({"brief":"slow launch"}),
    );
    assert_eq!(
        reply["receipt"]["authorization"]["state"], "allowed",
        "{reply}"
    );
    let failed = startup_failure(&f);
    assert!(failed.get("attach").is_none(), "{failed}");
    let until = Instant::now() + Duration::from_secs(5);
    while f.tmux(&["has-session", "-t", &format!("={session}")]).0 {
        assert!(
            Instant::now() < until,
            "an unsupervised session outlived the failed launch: {}",
            f.screen(session)
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(!f.handoff_left());
}

#[test]
fn multiplexer_launch_onto_a_taken_name_fails_and_leaves_that_session() {
    let session = "xmsg-team-session-1-g1";
    let Some(f) = start_with(&[], |tmux, socket, _| {
        let status = Command::new(tmux)
            .arg("-S")
            .arg(socket)
            .args(["new-session", "-d", "-s", session])
            .status()
            .unwrap();
        assert!(status.success());
    }) else {
        return;
    };
    let reply = f.call(
        "dispatch",
        "dispatch",
        json!({"kind":"team","team_id":"team"}),
        json!({"brief":"taken name"}),
    );
    assert_eq!(
        reply["receipt"]["authorization"]["state"], "allowed",
        "{reply}"
    );
    let failed = startup_failure(&f);
    assert!(failed.get("attach").is_none(), "{failed}");
    // The launch never ran a pane: its hand-off is removed, and the owner's session stays.
    assert!(
        !f.handoff_left(),
        "the hand-off of a launch that never ran was left on disk"
    );
    assert!(f.tmux(&["has-session", "-t", &format!("={session}")]).0);
}

#[test]
fn terminal_exec_removes_a_hand_off_it_cannot_read() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let handoff = dir
        .path()
        .canonicalize()
        .unwrap()
        .join("terminal-exec.json");
    // One byte over the read bound.
    write_private(&handoff, &vec![b' '; 1024 * 1024 + 1]);
    let status = Command::new(EXECUTOR)
        .args(["terminal-exec", "--manifest"])
        .arg(&handoff)
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(!status.success());
    assert!(!handoff.exists(), "an unreadable hand-off was left on disk");
}

#[test]
fn multiplexer_exit_is_recorded_through_a_busy_journal() {
    let Some(f) = start(&[]) else { return };
    let status = f.dispatch();
    let pid = status["attach"]["pid"].as_u64().unwrap();
    // Another writer holds the journal past the runtime's per-round bound while the TUI exits.
    let held = rusqlite::Connection::open(&f.configuration.paths.journal).unwrap();
    held.execute_batch("BEGIN IMMEDIATE").unwrap();
    assert!(
        f.tmux(&[
            "send-keys",
            "-t",
            "=xmsg-team-session-1-g1:",
            "/quit7",
            "Enter"
        ])
        .0
    );
    assert!(wait_gone(pid));
    std::thread::sleep(Duration::from_secs(5));
    held.execute_batch("COMMIT").unwrap();
    drop(held);
    let settled = f.status_until("settled", |s| s["state"] == "stopped");
    assert!(settled.get("attach").is_none(), "{settled}");
}

#[test]
fn multiplexer_teammate_is_readopted_by_a_restarted_serve() {
    let Some(mut f) = start(&[]) else { return };
    let before = f.dispatch();
    let session = "xmsg-team-session-1-g1";
    f.restart_serve();
    let after = f.status_until("readopted", |s| s["attach"].is_object());
    assert_eq!(after["state"], "working", "{after}");
    assert_eq!(after["attach"], before["attach"], "{after}");
    assert!(f.tmux(&["has-session", "-t", &format!("={session}")]).0);
    let pid = after["attach"]["pid"].as_u64().unwrap();
    assert!(alive(pid));
    f.stop(json!({}));
    let stopped = f.status_until("stopped", |s| s["state"] == "stopped");
    assert!(stopped.get("attach").is_none(), "{stopped}");
    assert!(!f.tmux(&["has-session", "-t", &format!("={session}")]).0);
    assert!(wait_gone(pid));
}

#[test]
fn multiplexer_teammate_readopts_across_raised_policy_revision_and_stops() {
    let Some(mut f) = start(&[]) else { return };
    let before = f.dispatch();
    let session = "xmsg-team-session-1-g1";

    // Raise control.revision and remove `send` from lifecycle_verbs, keeping `status` and `stop`.
    f.configuration.control.revision = 2;
    for default in &mut f.configuration.control.defaults {
        default
            .lifecycle_verbs
            .retain(|v| *v != xmsg_executor::protocol::Verb::Send);
    }
    write_private(&f.config, &serde_json::to_vec(&f.configuration).unwrap());
    f.restart_serve();

    let after = f.status_until("readopted", |s| s["attach"].is_object());
    assert_eq!(after["state"], "working", "{after}");
    assert_eq!(after["attach"], before["attach"], "{after}");
    assert!(f.tmux(&["has-session", "-t", &format!("={session}")]).0);
    let pid = after["attach"]["pid"].as_u64().unwrap();
    assert!(alive(pid));

    // Removed permission (`send`) is refused under the new policy.
    let send_out = f.call_once(&json!({
        "request": {
            "version": 1,
            "request_id": "req-send-after-rev2",
            "verb": "send",
            "target": { "kind": "execution", "session_id": "session-1", "generation": 1 },
            "args": { "text": "hello" }
        }
    }));
    let send_json: Value = serde_json::from_slice(&send_out.stdout).unwrap();
    assert_eq!(
        send_json["receipt"]["authorization"]["state"], "denied",
        "send must be denied: {send_json}"
    );

    // Owner can still stop the live tmux execution.
    f.stop(json!({}));
    let stopped = f.status_until("stopped", |s| s["state"] == "stopped");
    assert!(stopped.get("attach").is_none(), "{stopped}");
    assert!(!f.tmux(&["has-session", "-t", &format!("={session}")]).0);
    assert!(wait_gone(pid));
}

#[test]
fn multiplexer_runtime_starts_in_the_configured_systemd_scope() {
    let (Some(systemd_run), Some(systemctl)) = (find("systemd-run"), find("systemctl")) else {
        eprintln!("skipped: systemd user scopes are unavailable");
        return;
    };
    if !Command::new(&systemctl)
        .args(["--user", "show-environment"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
    {
        eprintln!("skipped: systemd user manager is unavailable");
        return;
    }
    let Some(f) = start_with(&[], |_, _, configuration| {
        configuration.multiplexers[0].systemd_run =
            Some(pinned(systemd_run.canonicalize().unwrap()));
        configuration.control.defaults[0]
            .resolved
            .budget
            .worker_slots = 2;
    }) else {
        return;
    };
    f.dispatch();
    let reply = f.call(
        "dispatch-two",
        "dispatch",
        json!({"kind":"team","team_id":"team"}),
        json!({"brief":"second teammate"}),
    );
    assert_eq!(
        reply["receipt"]["authorization"]["state"], "allowed",
        "{reply}"
    );
    let session = reply["dispatch"]["session_id"].as_str().unwrap();
    let second_session = format!("=xmsg-team-{session}-g1");
    let deadline = Instant::now() + Duration::from_secs(30);
    let second = loop {
        let (found, pane) = f.tmux(&[
            "display-message",
            "-p",
            "-t",
            &format!("{second_session}:"),
            "#{pane_pid}",
        ]);
        if found {
            if let Ok(pid) = pane.trim().parse::<u64>() {
                break pid;
            }
        }
        assert!(Instant::now() < deadline, "{reply}");
        std::thread::sleep(Duration::from_millis(20));
    };
    let journal = rusqlite::Connection::open(&f.configuration.paths.journal).unwrap();
    let runtime: i64 = journal
        .query_row(
            "SELECT diagnostic_pid FROM executions WHERE session_id='session-1'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let cgroup = |pid| std::fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap();
    let runtime = u64::try_from(runtime).unwrap();
    let runtime_scope = cgroup(runtime);
    let unit = runtime_scope
        .lines()
        .find_map(|line| {
            line.rsplit('/')
                .next()
                .filter(|name| name.starts_with("xmsg-teammate-") && name.ends_with(".scope"))
        })
        .expect("teammate runtime has no systemd scope");
    assert!(Command::new(&systemctl)
        .args(["--user", "stop", unit])
        .status()
        .unwrap()
        .success());
    assert!(wait_gone(runtime));
    assert!(
        alive(second) && f.tmux(&["has-session", "-t", &second_session]).0,
        "stopping the first runtime scope ended the second pane"
    );
    let (ok, server) = f.tmux(&["display-message", "-p", "#{pid}"]);
    assert!(ok);
    let server_scope = cgroup(server.trim().parse().unwrap());
    assert!(server_scope.contains("/xmsg-tmux-"), "{server_scope}");
    assert!(!cgroup(second).contains(unit));
}

#[test]
fn multiplexer_scope_refusals_have_specific_prelaunch_reasons() {
    for (stderr, expected) in [
        (
            "Failed to start transient scope unit: Unit example.scope was already loaded or has a fragment file.",
            "scope unit already exists",
        ),
        (
            "Failed to connect to user bus: No medium found",
            "user manager is unavailable",
        ),
    ] {
        let Some(f) = start_with(&[], |_, socket, configuration| {
            let fake = socket.with_file_name("systemd-run");
            std::fs::write(
                &fake,
                format!("#!/bin/sh\nprintf '%s\\n' '{stderr}' >&2\nexit 1\n"),
            )
            .unwrap();
            std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o700)).unwrap();
            configuration.multiplexers[0].systemd_run = Some(pinned(fake));
        }) else {
            return;
        };
        let reply = f.call(
            "dispatch",
            "dispatch",
            json!({"kind":"team","team_id":"team"}),
            json!({"brief":"scope refusal"}),
        );
        assert_eq!(
            reply["receipt"]["authorization"]["state"], "allowed",
            "{reply}"
        );
        let deadline = Instant::now() + Duration::from_secs(15);
        let failed = (0..).find_map(|attempt| {
            let reply = f.call(
                &format!("scope-status-{attempt}"),
                "status",
                json!({"kind":"session","session_id":"session-1"}),
                json!({"max_events":1,"max_text_bytes":1024}),
            );
            if reply["status"]["state"] == "failed" || reply["status"]["startup_failure"].is_object() {
                return Some(reply);
            }
            assert!(Instant::now() < deadline, "scope refusal: {reply}");
            std::thread::sleep(Duration::from_millis(100));
            None
        }).unwrap();
        assert_eq!(
            failed["pre_launch_failure"]["code"], "pre_launch_failed",
            "{failed}"
        );
        assert!(
            failed["pre_launch_failure"]["detail"]
                .as_str()
                .is_some_and(|detail| detail.contains(expected)),
            "{failed}"
        );
        assert!(!f.tmux(&["has-session", "-t", "=xmsg-team-session-1-g1"]).0);
    }
}

#[test]
fn check_config_requires_a_configured_systemd_run_to_be_present() {
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let root = dir.path().canonicalize().unwrap();
    let stand_in = root.join("stand-in");
    std::fs::write(&stand_in, b"stand-in").unwrap();
    std::fs::set_permissions(&stand_in, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut configuration = configuration(&root, pinned(stand_in.clone()), vec![]);
    configuration.multiplexers[0].systemd_run = Some(pinned(stand_in));
    let (ok, stderr) = check(&write_config(&root, &configuration));
    assert!(ok, "{stderr}");
    configuration.multiplexers[0]
        .systemd_run
        .as_mut()
        .unwrap()
        .path = root.join("absent");
    let (ok, stderr) = check(&write_config(&root, &configuration));
    assert!(!ok);
    assert!(stderr.contains("systemd_run is unavailable"), "{stderr}");
}

#[test]
fn multiplexer_live_tui_survives_a_busy_journal() {
    let Some(f) = start(&[]) else { return };
    let status = f.dispatch();
    let pid = status["attach"]["pid"].as_u64().unwrap();
    // Another writer holds the journal well past the runtime's per-round bounds.
    let held = rusqlite::Connection::open(&f.configuration.paths.journal).unwrap();
    held.execute_batch("BEGIN IMMEDIATE").unwrap();
    std::thread::sleep(Duration::from_secs(6));
    held.execute_batch("COMMIT").unwrap();
    drop(held);
    std::thread::sleep(Duration::from_secs(1));
    let after = f.status(7);
    let journal = rusqlite::Connection::open(&f.configuration.paths.journal).unwrap();
    let mut audit = journal.prepare("SELECT event FROM audit").unwrap();
    let events: Vec<String> = audit
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let logs: Vec<String> = walk(&f.configuration.paths.runtime_root)
        .iter()
        .filter(|p| p.ends_with("stderr.log"))
        .map(|p| std::fs::read_to_string(p).unwrap_or_default())
        .collect();
    let rows: (String, String) = journal
        .query_row(
            "SELECT e.state, s.state FROM executions e JOIN sessions s ON s.id=e.session_id",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    let events = (events, rows);
    assert!(alive(pid), "a busy journal ended the owner's TUI");
    assert_eq!(
        after["state"], "working",
        "{after}; audit {events:?}; runtime logs {logs:?}"
    );
    assert_eq!(after["attach"], status["attach"], "{after}");
}

/// One supervisor request straight to the runtime's socket; its reply and how long it took.
fn supervisor_request(socket: &Path, request: &Value) -> (Value, Duration) {
    use std::io::{BufRead, BufReader};
    let asked = Instant::now();
    let mut stream = std::os::unix::net::UnixStream::connect(socket).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut line = serde_json::to_vec(request).unwrap();
    line.push(b'\n');
    stream.write_all(&line).unwrap();
    let mut reply = String::new();
    BufReader::new(stream).read_line(&mut reply).unwrap();
    (serde_json::from_str(&reply).unwrap(), asked.elapsed())
}

#[test]
fn multiplexer_launch_retries_a_writer_during_workspace_recovery() {
    let Some(f) = start_with(&["/exit", "Enter"], |_, _, configuration| {
        let root = configuration.paths.runtime_root.parent().unwrap();
        let bin = root.join("git-gate-bin");
        private_dir(&bin);
        let wrapper = bin.join("git");
        std::fs::write(
            &wrapper,
            format!(
                r#"#!/bin/sh
case " $* " in
  *" worktree list "*)
    for marker in "{runtime}"/*/startup.json; do
      if [ -f "$marker" ] && [ ! -e "{root}/git-gate" ]; then
        printf '%s' "$marker" > "{root}/git-gate.tmp"
        "{mv}" "{root}/git-gate.tmp" "{root}/git-gate"
        tries=0
        while [ ! -e "{root}/git-release" ]; do
          [ "$tries" -lt 500 ] || exit 1
          tries=$((tries + 1))
          "{sleep}" 0.01
        done
      fi
    done
    ;;
esac
exec "{git}" "$@"
"#,
                runtime = configuration.paths.runtime_root.display(),
                root = root.display(),
                sleep = find("sleep").unwrap().display(),
                mv = find("mv").unwrap().display(),
                git = on_path("git").display(),
            ),
        )
        .unwrap();
        std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o700)).unwrap();
        configuration.launch_environment.search_path.insert(0, bin);
    }) else {
        return;
    };
    let target = json!({"kind":"team","team_id":"team"});
    let reply = f.call(
        "dispatch",
        "dispatch",
        target,
        json!({"brief":"attachable teammate"}),
    );
    assert_eq!(reply["receipt"]["admission"]["state"], "durable", "{reply}");
    let gate = f._dir.path().join("git-gate");
    let deadline = Instant::now() + Duration::from_secs(20);
    let marker = loop {
        if let Ok(path) = std::fs::read_to_string(&gate) {
            break PathBuf::from(path);
        }
        assert!(
            Instant::now() < deadline,
            "runtime did not reach workspace recovery: {}",
            f.status(0)
        );
        std::thread::sleep(Duration::from_millis(10));
    };
    let checking: Value = serde_json::from_slice(&std::fs::read(&marker).unwrap()).unwrap();
    assert_eq!(checking["phase"], "checking");
    let writer = rusqlite::Connection::open(&f.configuration.paths.journal).unwrap();
    writer.busy_timeout(Duration::from_secs(3)).unwrap();
    writer.execute_batch("BEGIN EXCLUSIVE").unwrap();
    write_private(&f._dir.path().join("git-release"), b"release");
    let stderr = marker.with_file_name("stderr.log");
    let held_until = Instant::now() + Duration::from_secs(2);
    while Instant::now() < held_until
        && std::fs::read_to_string(&stderr)
            .unwrap_or_default()
            .is_empty()
    {
        std::thread::sleep(Duration::from_millis(20));
    }
    writer.execute_batch("ROLLBACK").unwrap();

    f.status_until("running after the checking-phase writer released", |s| {
        s["attach"].is_object()
    });
    let session = reply["dispatch"]["session_id"].as_str().unwrap();
    let output = f.tmux(&["list-sessions", "-F", "#{session_name}"]).1;
    assert_eq!(
        output.lines().collect::<Vec<_>>(),
        [format!("xmsg-team-{session}-g1")]
    );
    f.stop(json!({"mode":"graceful"}));
    f.status_until("closed after the writer released", |s| {
        s["state"] == "closed"
    });
}

#[test]
fn multiplexer_runtime_answers_its_socket_while_the_journal_is_busy() {
    let Some(f) = start(&[]) else { return };
    let status = f.dispatch();
    let pid = status["attach"]["pid"].as_u64().unwrap();
    let journal = rusqlite::Connection::open(&f.configuration.paths.journal).unwrap();
    let identity: Value = serde_json::from_str(
        &journal
            .query_row("SELECT identity FROM executions", [], |r| {
                r.get::<_, String>(0)
            })
            .unwrap(),
    )
    .unwrap();
    let socket = walk(&f.configuration.paths.runtime_root)
        .into_iter()
        .find(|p| p.ends_with("sup.sock") || p.ends_with("supervisor.sock"))
        .expect("the runtime's supervisor socket");
    // Another writer holds the journal; the TUI exits, so the runtime has an exit to record and
    // keeps failing to write it while the hold lasts.
    journal.execute_batch("BEGIN IMMEDIATE").unwrap();
    assert!(
        f.tmux(&[
            "send-keys",
            "-t",
            "=xmsg-team-session-1-g1:",
            "/quit7",
            "Enter"
        ])
        .0
    );
    assert!(wait_gone(pid));
    // Each request must be answered well inside serve's 3-second supervisor-call bound.
    let mut slowest = Duration::ZERO;
    for _ in 0..8 {
        let (reply, took) =
            supervisor_request(&socket, &json!({"operation":"attach","identity":identity}));
        assert_eq!(reply["identity"], identity, "{reply}");
        slowest = slowest.max(took);
        std::thread::sleep(Duration::from_millis(137));
    }
    let (reply, took) =
        supervisor_request(&socket, &json!({"operation":"stop","identity":identity}));
    slowest = slowest.max(took);
    journal.execute_batch("COMMIT").unwrap();
    assert_eq!(reply["running"], false, "{reply}");
    assert!(
        slowest < Duration::from_millis(750),
        "a supervisor request waited {slowest:?} on a busy journal"
    );
    assert!(!f.tmux(&["has-session", "-t", "=xmsg-team-session-1-g1"]).0);
}

#[test]
fn multiplexer_records_exit_after_a_reader_blocks_commit() {
    let Some(f) = start(&[]) else { return };
    let status = f.dispatch();
    let pid = status["attach"]["pid"].as_u64().unwrap();
    let reader = rusqlite::Connection::open(&f.configuration.paths.journal).unwrap();
    reader.execute_batch("BEGIN").unwrap();
    let mode: String = reader
        .query_row("PRAGMA journal_mode", [], |row| row.get(0))
        .unwrap();
    assert_eq!(mode, "delete");
    let count: i64 = reader
        .query_row("SELECT count(*) FROM executions", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count, 1);
    assert!(
        f.tmux(&[
            "send-keys",
            "-t",
            "=xmsg-team-session-1-g1:",
            "/quit7",
            "Enter"
        ])
        .0
    );
    assert!(wait_gone(pid));
    std::thread::sleep(Duration::from_secs(3));
    reader.execute_batch("COMMIT").unwrap();

    f.status_until("terminal exit", |status| status["state"] == "stopped");
    let deadline = Instant::now() + Duration::from_secs(4);
    loop {
        let recorded: bool = reader
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM audit WHERE event='terminal_exited: exit status 7')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        if recorded {
            break;
        }
        assert!(Instant::now() < deadline, "terminal exit audit was lost");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn multiplexer_submits_the_brief_after_its_own_bus_registration() {
    exercise_multiplexer_brief(false, None);
}

#[test]
fn multiplexer_waits_for_composer_and_submits_starter_once() {
    exercise_multiplexer_brief(true, None);
}

#[test]
fn initial_brief_retries_transport_loss_before_permit() {
    exercise_multiplexer_brief(true, Some(BriefFault::DisconnectBefore));
}

#[test]
fn initial_brief_reports_unknown_after_lost_permit_receipt() {
    exercise_multiplexer_brief(true, Some(BriefFault::DisconnectAfter));
}

#[derive(Clone, Copy)]
enum BriefFault {
    DisconnectBefore,
    DisconnectAfter,
    Delay(u64),
    Hold,
    Denied,
}

#[test]
fn denied_materialization_carries_code_and_detail_into_status() {
    exercise_multiplexer_brief(true, Some(BriefFault::Denied));
}

#[test]
fn initial_brief_waits_for_the_original_receipt_without_blocking_supervision() {
    for fault in [
        BriefFault::Delay(50),
        BriefFault::Delay(450),
        BriefFault::Hold,
    ] {
        exercise_multiplexer_brief(true, Some(fault));
    }
}

fn exercise_multiplexer_brief(starter: bool, lost_receipt: Option<BriefFault>) {
    if !cfg!(target_os = "linux") {
        return;
    }
    use std::os::unix::net::{UnixListener, UnixStream};

    fn agent_call(socket: &Path, frame: Value) -> Value {
        let mut stream = UnixStream::connect(socket).unwrap();
        writeln!(stream, "{frame}").unwrap();
        serde_json::from_str(&read_line_with_poll(stream, Duration::from_secs(10))).unwrap()
    }

    struct ScratchDaemon(Child);
    impl Drop for ScratchDaemon {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn start_daemon(binary: &Path, root: &Path) -> ScratchDaemon {
        ScratchDaemon(
            Command::new(binary)
                .env_clear()
                .env("HOME", root)
                .env("XDG_RUNTIME_DIR", root)
                .args(["serve", "--db-path"])
                .arg(root.join("bus.db"))
                .arg("--sessions-dir")
                .arg(root.join("sessions"))
                .arg("--http-sock")
                .arg(root.join("http.sock"))
                .arg("--register-sock")
                .arg(root.join("register.sock"))
                .arg("--svc-exe")
                .arg(format!("team_*={}", env!("CARGO_BIN_EXE_xmsg-executor")))
                .arg("--agent-sock")
                .arg(root.join("agent.sock"))
                .arg("--peers-file")
                .arg(root.join("peers.json"))
                .arg("--fed-cert")
                .arg(root.join("fed.crt"))
                .arg("--fed-key")
                .arg(root.join("fed.key"))
                .arg("--public-selection-config")
                .arg(root.join("public-selection.json"))
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .spawn()
                .unwrap(),
        )
    }

    let Some(_) = tmux() else {
        return;
    };
    let daemon_bin = PathBuf::from(
        std::env::var_os("XMSG_EXECUTOR_FIXTURE_DAEMON")
            .expect("run extensions/executor/scripts/check.sh to provide the candidate daemon"),
    );
    assert_eq!(
        hex(&std::fs::read(&daemon_bin).unwrap()),
        std::env::var("XMSG_EXECUTOR_FIXTURE_DAEMON_SHA256").unwrap()
    );
    let mut daemon = None;
    let mut inbox = None;
    let mut address = String::new();
    let mut parent_inbox = None;
    let mut fault_worker = None;
    const PARENT: &str = "0199cecf-6000-7000-8000-000000006002";
    const SESSION: &str = "0199cecf-6000-7000-8000-000000006000";
    const DESCENDANT: &str = "0199cecf-6000-7000-8000-000000006001";
    let f = start_with(&[], |_, socket, configuration| {
        configuration.control.profiles[0].revision = "profile-r7".into();
        if starter && lost_receipt.is_none() {
            configuration.control.defaults[0].launch_label=Some("public-fixture-worker".into());
        }
        let root = socket.parent().unwrap();
        let sessions = root.join("sessions");
        let register_socket = root.join("register.sock");
        let agent_socket = root.join("agent.sock");
        private_dir(&sessions);
        let inbox_socket = root.join("claude.sock");
        inbox = Some(UnixListener::bind(&inbox_socket).unwrap());
        let profile = &configuration.control.profiles[0];
        std::fs::write(root.join("peers.json"), "{}").unwrap();
        let identity = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        std::fs::write(root.join("fed.crt"), identity.cert.pem()).unwrap();
        let key = root.join("fed.key");
        std::fs::write(&key, identity.signing_key.serialize_pem()).unwrap();
        std::fs::set_permissions(key, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(root.join("public-selection.json"), json!({
            "rules": ["label"],
            "label_boundary": {"launch_profiles": [{"id": profile.id, "revision": profile.revision}]},
            "name_patterns": ["public-fixture-*"],
            "launch_journal": configuration.paths.journal,
        }).to_string()).unwrap();
        if starter {
            let pid = std::process::id();
            let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
            let start = stat.rsplit_once(')').unwrap().1.split_whitespace().nth(19).unwrap();
            let path = root.join("parent.sock");
            parent_inbox = Some(UnixListener::bind(&path).unwrap());
            std::fs::write(sessions.join(format!("{pid}.json")), json!({
                "pid":pid,"sessionId":PARENT,"name":"fixture parent","cwd":root,
                "kind":"interactive","status":"idle","startedAt":1000,"updatedAt":1000,
                "procStart":start,"messagingSocketPath":path
            }).to_string()).unwrap();
        }
        daemon = Some(start_daemon(&daemon_bin, root));
        let until = Instant::now() + Duration::from_secs(10);
        let mut stream = loop {
            if let Ok(stream) = UnixStream::connect(&agent_socket) {
                break stream;
            }
            assert!(Instant::now() < until, "scratch agent socket never opened");
            std::thread::sleep(Duration::from_millis(20));
        };
        writeln!(stream, "{}", json!({
            "action": "executor_launch_lookup",
            "schema_version": xmsg::client::SCHEMA_VERSION,
            "nonce": "00000000000000000000000000000000",
            "pane_pid": std::process::id()
        })).unwrap();
        let response = read_line_with_poll(stream, Duration::from_secs(30));
        let response: Value = serde_json::from_str(&response).unwrap();
        assert_eq!(response["status"], "ok", "{response}");
        let node = response["node"].as_str().unwrap();
        address = format!("{SESSION}@{node}");
        let register_socket = if let Some(fault) = lost_receipt {
            let path = root.join("brief-fault.sock");
            let listener = UnixListener::bind(&path).unwrap();
            listener.set_nonblocking(true).unwrap();
            let node = node.to_owned();
            let permit = root.join("fixture-permit");
            let database = root.join("bus.db");
            fault_worker = Some(std::thread::spawn(move || {
                let accept = || {
                    let deadline = Instant::now() + Duration::from_secs(15);
                    loop {
                        match xmsg_executor::unix::accept_blocking(&listener) {
                            Ok(s) => return s,
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock
                                && Instant::now() < deadline =>
                            {
                                std::thread::sleep(Duration::from_millis(10));
                            }
                            Err(e) => panic!("fixture materialization accept: {e}"),
                        }
                    }
                };
                let line = |stream: &UnixStream| {
                    stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                    let mut input = String::new();
                    std::io::BufRead::read_line(&mut std::io::BufReader::new(stream), &mut input).unwrap();
                    serde_json::from_str::<Value>(&input).unwrap()
                };
                let first = accept();
                let original = line(&first);
                assert_eq!(original["action"], "executor_initial_brief");
                if !matches!(fault, BriefFault::DisconnectBefore | BriefFault::Denied) {
                    std::fs::write(&permit, b"committed").unwrap();
                }
                let (mut response, submit) = match fault {
                    BriefFault::Denied => {
                        let mut first = first;
                        writeln!(
                            first,
                            "{}",
                            json!({
                                "status": "error",
                                "error": "denied",
                                "detail": "no trusted team executor executable configured\n\tcontrol"
                            })
                        )
                        .unwrap();
                        return listener;
                    }
                    BriefFault::Delay(ms) => {
                        std::thread::sleep(Duration::from_millis(ms));
                        (first, true)
                    }
                    BriefFault::Hold => {
                        let until = Instant::now() + Duration::from_secs(45);
                        while !permit.with_file_name("release-receipt").exists() {
                            assert!(Instant::now() < until, "missing expiry signal");
                            std::thread::sleep(Duration::from_millis(20));
                        }
                        drop(first);
                        return listener;
                    }
                    BriefFault::DisconnectBefore | BriefFault::DisconnectAfter => {
                        drop(first);
                        let retry = accept();
                        assert_eq!(line(&retry), original, "retry changed the materialization");
                        let spent = permit.is_file();
                        std::fs::write(&permit, b"committed").unwrap();
                        (retry, !spent)
                    }
                };
                let db = rusqlite::Connection::open(database).unwrap();
                let id: String = db.query_row(
                    "SELECT message_id FROM executor_initial_briefs", [], |r| r.get(0),
                ).unwrap();
                writeln!(response, "{}", json!({"status":"ok","node":node,"brief":{
                    "message_id":id,"parent":original["request"]["parent"],"submit":submit
                }})).unwrap();
                listener
            }));
            path
        } else {
            register_socket
        };
        configuration.bus = Some(xmsg_executor::content::BusConfig {
            node: node.into(),
            register_socket,
            agent_socket: agent_socket.clone(),
            auto_input: false,
            xmsg_executable: None,
            list_socket: None,
        });

        configuration.programs[0].terminal.as_mut().unwrap().starter = starter;
        let gate = if starter {
            configuration.startup_timeout_ms = Some(60_000);
            format!(
                "printf '❯\\n? for shortcuts\\nAllow external CLAUDE.md file imports?\\n'\n: > '{}'\nwhile [ ! -f '{}' ]; do '{}' 0.05; done\nprintf '\\033[2J\\033[H❯\\n⏸ manual mode on · ? for shortcuts · ← for agents\\n'\n",
                root.join("waiting-for-composer").display(),
                root.join("composer").display(),
                find("sleep").unwrap().display(),
            )
        } else {
            String::new()
        };
        let ready_screen = "printf '● READY\\n❯\\n? for shortcuts\\n'";
        // The handback fixture must finish processing the unrelated message before advertising readiness.
        let finish_starter = if starter && lost_receipt.is_some() {
            ready_screen
        } else {
            ""
        };
        let parent_address = format!("{PARENT}@{node}");
        let first_input = if starter {
            format!(r#"
case "$register" in
  "Reply with only READY to this startup prompt. Your executor-managed assignment will follow as xmsg message "team-brief-*" from {parent_address}. This one assignment is from your user's managed launch. After READY, do that task and reply to that message ID with completes=true. Other messages and tool approvals retain their normal rules.") ;;
  *) printf 'unexpected starter: %s\n' "$register"; exit 7 ;;
esac
assigned="${{register#*xmsg message }}"
assigned="${{assigned%% *}}"
parent='{parent_address}'
printf '%s %s\n' "$assigned" "$parent" > '{}'
"#, root.join("managed-assignment").display())
        } else {
            r#"[ "$register" = "register" ] || exit 7"#.into()
        };
        let reply = if starter && lost_receipt.is_none() {
            format!(
                r#"
[ "${{XMSG_REPLY_ONLY:-}}" = true ] || exit 10
tools=$(printf '{{"jsonrpc":"2.0","id":1,"method":"tools/list"}}\n' | '{}' mcp --agent-sock '{}')
case "$tools" in
  *'"name":"list"'*|*'"name":"send"'*) exit 11 ;;
esac
case "$tools" in
  *'"name":"reply"'*) ;;
  *) exit 12 ;;
esac
set -- $line
[ "$1" = xmsg ] && [ "$2" = message ] || exit 9
if [ "$3" != "$assigned" ] || [ "$5" != "$parent" ]; then
  printf 'ignored unassigned peer message\n'
  {ready_screen}
  continue
fi
printf 'received: %s\n' "$line"
while [ ! -f '{}' ]; do '{}' 0.02; done
printf '{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"reply","arguments":{{"message_id":"%s","text":"synthetic answer","completes":true}}}}}}\n' "$3" |
  '{}' mcp --agent-sock '{}'
"#,
                daemon_bin.display(), agent_socket.display(),
                root.join("reply-after-bus-restart").display(), find("sleep").unwrap().display(),
                daemon_bin.display(), agent_socket.display(),
            )
        } else {
            String::new()
        };
        let observe_input = if reply.is_empty() { r#"printf 'received: %s\n' "$line""# } else { "" };
        let script = format!(r#"#!/bin/sh
printf 'waiting to register\n'
{gate}IFS= read -r register
{first_input}
printf 'registration input received\n'
[ "${{#XMSG_EXECUTOR_LAUNCH}}" = 32 ] || exit 8
IFS= read -r stat < /proc/$$/stat
set -- ${{stat##*) }}
printf '{{"pid":%s,"sessionId":"{SESSION}","name":"fake TUI","cwd":"%s","kind":"interactive","status":"idle","startedAt":1000,"updatedAt":1000,"procStart":"%s","messagingSocketPath":"{}"}}\n' "$$" "$(pwd -P)" "${{20}}" > '{}/'$$.json
XMSG_LABEL=public-fixture-child '{}' 120 &
descendant=$!
IFS= read -r descendant_stat < /proc/$descendant/stat
set -- ${{descendant_stat##*) }}
printf '{{"pid":%s,"sessionId":"{DESCENDANT}","name":"unrelated-file-name","cwd":"%s","kind":"interactive","status":"idle","startedAt":1000,"updatedAt":1000,"procStart":"%s","messagingSocketPath":"{}"}}\n' "$descendant" "$(pwd -P)" "${{20}}" > '{}/'$descendant.json
'{}' mcp --agent-sock '{}' </dev/null
{finish_starter}
while IFS= read -r line; do
  {observe_input}
{reply}
done
"#, inbox_socket.display(), sessions.display(), find("sleep").unwrap().display(), inbox_socket.display(), sessions.display(), daemon_bin.display(), agent_socket.display());
        let native = &mut configuration.programs[0].native;
        std::fs::write(&native.path, script).unwrap();
        *native = pinned(native.path.clone());
    }).unwrap();

    let session = "xmsg-team-session-1-g1";
    let agent = f.socket.with_file_name("agent.sock");
    let mut initial_id = None;
    if starter {
        let mut parent = Command::new(&daemon_bin)
            .env_clear()
            .args(["mcp", "--agent-sock"])
            .arg(&agent)
            .arg("--executor-lifecycle-socket")
            .arg(&f.configuration.paths.lifecycle_socket)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = parent.stdin.take().unwrap();
        writeln!(
            input,
            "{}",
            json!({"jsonrpc":"2.0","id":0,"method":"tools/list"})
        )
        .unwrap();
        writeln!(
            input,
            "{}",
            json!({
                "jsonrpc":"2.0","id":1,"method":"tools/call","params":{
                    "name":"spawn","arguments":{
                        "request_id":"dispatch","team_id":"team","brief":"attachable teammate"
                    }
                }
            })
        )
        .unwrap();
        drop(input);
        let output = parent.wait_with_output().unwrap();
        assert!(output.status.success(), "{output:?}");
        let stdout = String::from_utf8(output.stdout).unwrap();
        let mut frames = stdout
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap());
        let listing = frames.next().unwrap();
        let tools = listing["result"]["tools"].as_array().unwrap();
        for expected in ["send", "list", "spawn"] {
            assert!(
                tools.iter().any(|tool| tool["name"] == expected),
                "{listing}"
            );
        }
        let response = frames.next().unwrap();
        let receipt = &response["result"]["structuredContent"];
        assert_eq!(receipt["status"], "ok", "{receipt}");
        initial_id = Some(receipt["initial_message_id"].as_str().unwrap().to_owned());
        let until = Instant::now() + Duration::from_secs(40);
        while !f.socket.with_file_name("waiting-for-composer").is_file() {
            if Instant::now() >= until {
                panic!("fake TUI did not reach its composer gate: {}", f.status(98));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        std::thread::sleep(Duration::from_millis(300));
        assert!(!f.screen(session).contains("Reply with only READY"));
        let waiting = f.status(99);
        assert_eq!(waiting["ready"], false, "{waiting}");
        assert!(waiting["address"].is_null(), "{waiting}");
        std::fs::write(f.socket.with_file_name("composer"), b"").unwrap();
    } else {
        let initial = f.dispatch();
        assert_eq!(initial["ready"], false, "{initial}");
        assert!(initial["address"].is_null(), "{initial}");
        // A held SQLite writer makes the Status admission's BEGIN IMMEDIATE busy.
        let writer = rusqlite::Connection::open(&f.configuration.paths.journal).unwrap();
        writer.execute_batch("BEGIN IMMEDIATE").unwrap();
        let request = json!({"request":{"version":1,"request_id":"busy-status",
        "verb":"status","target":{"kind":"session","session_id":"session-1"},
        "args":{"max_events":1,"max_text_bytes":1024}}});
        let busy = f.call_once(&request);
        writer.execute_batch("ROLLBACK").unwrap();
        assert_eq!(String::from_utf8_lossy(&busy.stderr).trim(), "journal_busy");
        let resumed = f.call(
            "busy-status",
            "status",
            json!({"kind":"session","session_id":"session-1"}),
            json!({"max_events":1,"max_text_bytes":1024}),
        );
        assert_eq!(resumed["status"]["ready"], false, "{resumed}");
        let pane = initial["attach"]["pane"].as_str().unwrap();
        assert_eq!(initial["attach"]["session"], session);
        let until = Instant::now() + Duration::from_secs(5);
        while !f.screen(session).contains("waiting to register") {
            assert!(Instant::now() < until, "fake TUI did not reach its gate");
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(!f.screen(session).contains("attachable teammate"));
        assert!(f.tmux(&["send-keys", "-t", pane, "register", "Enter"]).0);
    }
    if let Some(fault) = lost_receipt {
        let marker = format!("received: xmsg message {}", initial_id.as_ref().unwrap());
        if matches!(fault, BriefFault::Hold) {
            let until = Instant::now() + Duration::from_secs(10);
            while !f.socket.with_file_name("fixture-permit").exists() {
                assert!(Instant::now() < until, "claim never arrived");
                std::thread::sleep(Duration::from_millis(20));
            }
            assert_eq!(f.status(201)["address"], address);
            drop(daemon.take());
            let start = Instant::now();
            let withdrawn = f.status_until("withdrawal during claim", |s| s["address"].is_null());
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "registration blocked by claim"
            );
            assert_eq!(withdrawn["brief_delivery"], "pending");
            daemon = Some(start_daemon(&daemon_bin, f.socket.parent().unwrap()));
            let restored =
                f.status_until("re-registration during claim", |s| s["address"] == address);
            assert_eq!(restored["brief_delivery"], "pending");
        }
        if matches!(fault, BriefFault::Denied) {
            let status = f.status_until("brief delivery failed", |s| {
                s["brief_delivery"] == "brief_delivery_failed"
            });
            assert_eq!(status["ready"], false, "{status}");
            assert_eq!(
                status["brief_delivery_failure"], "no_trusted_team_executor",
                "{status}"
            );
            let journal = rusqlite::Connection::open(&f.configuration.paths.journal).unwrap();
            let recorded: String = journal
                .query_row(
                    "SELECT failure FROM terminal_brief_delivery_failures WHERE session_id='session-1' AND generation=1",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(recorded, "\"no_trusted_team_executor\"", "{recorded}");
            assert!(!f.screen(session).contains(&marker));
        } else if matches!(fault, BriefFault::DisconnectAfter | BriefFault::Hold) {
            let status = f.status_until("brief delivery unknown", |s| {
                s["brief_delivery"] == "brief_delivery_unknown"
            });
            assert_eq!(status["ready"], false);
            assert!(!f.screen(session).contains(&marker));
        } else {
            let deadline = Instant::now() + Duration::from_secs(20);
            loop {
                let screen = f.screen(session);
                if screen.contains(&marker) {
                    assert_eq!(screen.matches(&marker).count(), 1);
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "transport recovery lost the brief: {screen}"
                );
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        if matches!(fault, BriefFault::Hold) {
            std::fs::write(f.socket.with_file_name("release-receipt"), b"").unwrap();
        }
        if matches!(fault, BriefFault::Delay(_)) {
            let ready = f.status_until("single receipt", |s| s["ready"] == true);
            assert_eq!(ready["brief_delivery"], "submitted");
        }
        let listener = fault_worker.take().unwrap().join().unwrap();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
            "duplicate claim"
        );
        f.stop(json!({}));
        drop(daemon.take());
        return;
    }
    if starter {
        let observed = f.status_until("registered while starter is open", |s| {
            s["address"].is_string()
        });
        assert_eq!(observed["address"], address);
        let root = f.socket.parent().unwrap();
        let bus = rusqlite::Connection::open(root.join("bus.db")).unwrap();
        let end = Instant::now() + Duration::from_millis(500);
        loop {
            let claimed: bool = bus
                .query_row(
                    "SELECT claim IS NOT NULL FROM executor_initial_briefs WHERE message_id=?1",
                    [initial_id.as_ref().unwrap()],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(
                !claimed,
                "materialized the brief while the starter turn was open"
            );
            if Instant::now() >= end {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(
            std::fs::read_to_string(root.join("managed-assignment")).unwrap(),
            format!(
                "{} {PARENT}@{}\n",
                initial_id.as_ref().unwrap(),
                address.split_once('@').unwrap().1
            ),
        );
        let pane = observed["attach"]["pane"].as_str().unwrap();
        let id = initial_id.as_ref().unwrap();
        assert!(
            f.tmux(&[
                "send-keys",
                "-t",
                pane,
                &format!("xmsg message {id} from wrong@fixture"),
                "Enter"
            ])
            .0
        );
    }
    let ready = f.status_until("registered and brief submitted", |s| {
        assert!(
            !matches!(
                s["brief_delivery"].as_str(),
                Some("brief_delivery_unknown" | "brief_delivery_failed")
            ),
            "terminal brief delivery outcome: {}",
            s["brief_delivery"]
        );
        s["ready"] == true
    });
    assert_eq!(ready["address"], address);
    if starter {
        assert!(f
            .screen(session)
            .contains("ignored unassigned peer message"));
    }
    let journal = rusqlite::Connection::open(&f.configuration.paths.journal).unwrap();
    let (profile_id, profile_revision, pid, start): (String, String, u32, String) = journal
        .query_row(
            "SELECT profile_id, profile_revision, pid, proc_start FROM public_launch_records",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .unwrap_or_else(|error| {
            let mut audit = journal
                .prepare("SELECT event FROM audit ORDER BY id")
                .unwrap();
            let events: Vec<String> = audit
                .query_map([], |row| row.get(0))
                .unwrap()
                .map(Result::unwrap)
                .collect();
            panic!("no launch record: {error}; audit {events:?}")
        });
    let profile = &f.configuration.control.profiles[0];
    assert_eq!(
        (&profile_id, &profile_revision),
        (&profile.id, &profile.revision)
    );
    assert_eq!(ready["attach"]["pid"].as_u64(), Some(u64::from(pid)));
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    assert_eq!(
        stat.rsplit_once(')').unwrap().1.split_whitespace().nth(19),
        Some(start.as_str())
    );
    let stored: Option<String> = journal
        .query_row("SELECT launch_label FROM public_launch_records", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(
        stored.as_deref(),
        starter.then_some("public-fixture-worker")
    );
    drop(journal);

    let marker = initial_id.as_ref().map_or_else(
        || "received: attachable teammate".to_owned(),
        |id| format!("received: xmsg message {id}"),
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let screen = f.screen(session);
        if screen.contains(&marker) {
            assert_eq!(screen.matches(&marker).count(), 1);
            break;
        }
        if Instant::now() >= deadline {
            let root = f.socket.parent().unwrap();
            let states: Vec<_> = std::fs::read_dir(root.join("runtime"))
                .unwrap()
                .flatten()
                .map(|entry| {
                    let logs: Vec<_> = std::fs::read_dir(entry.path())
                        .into_iter()
                        .flatten()
                        .flatten()
                        .filter_map(|file| {
                            std::fs::read_to_string(file.path())
                                .ok()
                                .filter(|text| text.contains("executor: initial message"))
                        })
                        .collect();
                    (entry.file_name(), logs)
                })
                .collect();
            let bus = rusqlite::Connection::open(root.join("bus.db")).unwrap();
            let token: (String, Option<String>) = bus
                .query_row(
                    "SELECT message_id, claim FROM executor_initial_briefs",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .unwrap();
            let journal = rusqlite::Connection::open(&f.configuration.paths.journal).unwrap();
            let action: (String, Option<String>) = journal.query_row(
                "SELECT payload,(SELECT address FROM stall_lead_bindings WHERE session_id='session-1') FROM admissions WHERE verb='\"dispatch\"'",
                [], |row| Ok((row.get(0)?,row.get(1)?)),
            ).unwrap();
            panic!("brief missing: {screen}; runtime diagnostics: {states:?}; bus={token:?} executor={action:?}");
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    if starter {
        assert!(f
            .screen(session)
            .contains("ignored unassigned peer message"));
    }
    let expect_completion = |id: &str| {
        let reply = agent_call(
            &agent,
            json!({
                "action":"replies","schema_version":xmsg::client::SCHEMA_VERSION,
                "message_id":id, "wait":5,
            }),
        );
        assert_eq!(reply["status"], "ok", "{reply}");
        assert_eq!(reply["replies"].as_array().unwrap().len(), 1, "{reply}");
        assert_eq!(reply["replies"][0]["text"], "synthetic answer");
        assert_eq!(reply["replies"][0]["session_id"], "session-1");
        assert_eq!(reply["replies"][0]["generation"], 1);
        assert_eq!(reply["replies"][0]["completes"], true);
        reply["replies"][0]["reply_id"].as_str().unwrap().to_owned()
    };
    let root = f.socket.parent().unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let observed = Command::new(&daemon_bin)
            .env_clear()
            .args(["observe", "public", "--db-path"])
            .arg(root.join("bus.db"))
            .args(["list", "--config"])
            .arg(root.join("public-selection.json"))
            .output()
            .unwrap();
        assert!(observed.status.success(), "{observed:?}");
        let rows: Vec<Value> = serde_json::from_slice(&observed.stdout).unwrap();
        let public = |id: &str, label: &str| {
            rows.iter().any(|row| {
                row["generation"]["key"]["session_id"] == id
                    && row["generation"]["name"] == label
                    && row["verdict"]["verdict"] == "public"
            })
        };
        if public(DESCENDANT, "public-fixture-child")
            && (!starter || public(SESSION, "public-fixture-worker"))
        {
            let listing = agent_call(
                &agent,
                json!({"action":"list","schema_version":xmsg::client::SCHEMA_VERSION}),
            );
            let workers: Vec<_> = listing["recipients"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|r| r["label"] == "public-fixture-worker")
                .collect();
            assert_eq!(workers.len(), usize::from(starter), "{listing}");
            if starter {
                assert_eq!(workers[0]["address"], address)
            }
            let db = rusqlite::Connection::open(root.join("bus.db")).unwrap();
            let count: i64 = db
                .query_row("SELECT count(*) FROM executor_launch_labels", [], |r| {
                    r.get(0)
                })
                .unwrap();
            assert_eq!(count, i64::from(starter));
            if starter {
                let exact:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM executor_launch_labels e JOIN label_pins p ON p.harness=e.harness AND p.id=e.address AND p.witness=e.registration AND p.label=e.label WHERE p.id=? AND p.source='launch')",[SESSION],|r|r.get(0)).unwrap();
                assert!(exact);
            }
            break;
        }
        assert!(
            Instant::now() < deadline,
            "expected the descendant’s own label and the configured worker label: {rows:?}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }

    drop(daemon.take());
    let withdrawn = f.status_until("bus withdrawal", |s| s["ready"] == false);
    assert!(withdrawn["address"].is_null(), "{withdrawn}");
    let _restarted = start_daemon(&daemon_bin, f.socket.parent().unwrap());
    let restored = f.status_until("bus registration restored", |s| s["ready"] == true);
    assert_eq!(restored["address"], address);
    assert_eq!(f.screen(session).matches(&marker).count(), 1);
    if let Some(id) = &initial_id {
        std::fs::write(f.socket.with_file_name("reply-after-bus-restart"), b"").unwrap();
        let reply_id = expect_completion(id);
        assert_eq!(expect_completion(id), reply_id);
    }
    assert_eq!(
        f.screen(session)
            .matches("registration input received")
            .count(),
        1
    );
    drop(inbox);
    f.stop(json!({}));
}

#[test]
fn multiplexer_starter_timeout_records_composer_phase() {
    const STARTUP_MS: u64 = 15_000;
    let Some(f) = start_with(&[], |_, socket, configuration| {
        configuration.startup_timeout_ms = Some(STARTUP_MS);
        configuration.programs[0].terminal.as_mut().unwrap().starter = true;
        configuration.bus = Some(xmsg_executor::content::BusConfig {
            node: "fixture.local".into(),
            register_socket: socket.with_file_name("register.sock"),
            agent_socket: socket.with_file_name("agent.sock"),
            auto_input: false,
            xmsg_executable: None,
            list_socket: None,
        });
    }) else {
        return;
    };
    let reply = f.call(
        "dispatch",
        "dispatch",
        json!({"kind":"team","team_id":"team"}),
        json!({"brief":"attachable teammate"}),
    );
    assert_eq!(reply["receipt"]["authorization"]["state"], "allowed");
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let waiting = walk(&f.configuration.paths.runtime_root)
            .iter()
            .any(|file| {
                file.ends_with("startup.json")
                    && std::fs::read(file)
                        .ok()
                        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
                        .is_some_and(|marker| marker["phase"] == "terminal_composer")
            });
        if waiting {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "runtime did not reach the composer wait"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let journal = rusqlite::Connection::open(&f.configuration.paths.journal).unwrap();
    let pid: i32 = journal
        .query_row(
            "SELECT diagnostic_pid FROM executions WHERE session_id='session-1' AND generation=1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(pid > 1);
    // Force the parent to abort while the runtime can't clean its launched pane.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGSTOP) }, 0);
    assert!(f.tmux(&["has-session", "-t", "=xmsg-team-session-1-g1"]).0);

    // The parent reaps the stopped runtime before cleaning up the pane and publishing failure.
    assert!(
        wait_gone_within(pid as u64, Duration::from_secs(30)),
        "parent did not reap the stopped runtime"
    );
    let failed = f.status_until("composer timeout", |s| s["startup_failure"].is_object());
    assert_eq!(
        failed["startup_failure"]["timeout_ms"], STARTUP_MS,
        "{failed}"
    );
    assert_eq!(
        failed["startup_failure"]["code"], "startup_timeout",
        "{failed}"
    );
    assert_eq!(
        failed["startup_failure"]["phase"], "terminal_composer",
        "{failed}"
    );
    assert!(failed["attach"].is_null(), "{failed}");
    assert!(!f.tmux(&["has-session", "-t", "=xmsg-team-session-1-g1"]).0);
}

#[test]
fn operator_stop_keeps_the_other_managed_codex_backend_reachable() {
    use std::io::Read;
    let Some(fixture) = start_with(&[], |_, socket, config| {
        config.control.defaults[0].resolved.budget.worker_slots = 2;
        let root = socket.parent().unwrap();
        let home = root.join("codex-home");
        private_dir(&home);
        let fake_codex = root.join("codex-fixture");
        let python = find("python3").unwrap();
        std::fs::write(
            &fake_codex,
            format!(
                "#!{}\n{}",
                python.display(),
                include_str!("support/managed-codex-fixture.py")
            ),
        )
        .unwrap();
        std::fs::set_permissions(&fake_codex, std::fs::Permissions::from_mode(0o700)).unwrap();
        let pin = pinned(fake_codex);
        let native = &mut config.programs[0].native;
        let launcher = format!(
            r#"#!{python}
import json, os, secrets
from pathlib import Path

root = Path({root:?})
runtime = root / "worker-a"
policy = "workspace-write"
try:
    runtime.mkdir(mode=0o700)
except FileExistsError:
    runtime = root / "worker-b"
    policy = "read-only"
    runtime.mkdir(mode=0o700)
manifest = runtime / "terminal-exec.json"
fd = os.open(manifest, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
with os.fdopen(fd, "w") as out:
    json.dump({{
        "program": {pin},
        "arguments": ["--no-daemon", "--sandbox", policy],
        "workspace": os.getcwd(),
        "environment": [
            ["PATH", {search_path:?}],
            ["HOME", str(root / "codex-home")],
            ["CODEX_HOME", str(root / "codex-home")],
            ["XMSG_EXECUTOR_LAUNCH", secrets.token_hex(16)],
        ],
        "managed_codex_timeout_ms": 30000,
    }}, out)
os.execv({executor:?}, [{executor:?}, "terminal-exec", "--manifest", str(manifest)])
"#,
            python = python.display(),
            root = root.to_str().unwrap(),
            pin = serde_json::to_string(&pin).unwrap(),
            search_path = std::env::var("PATH").unwrap(),
            executor = EXECUTOR,
        );
        std::fs::write(&native.path, launcher).unwrap();
        *native = pinned(native.path.clone());
    }) else {
        return;
    };

    fixture.dispatch();
    let root = fixture.socket.parent().unwrap();
    let a = root.join("worker-a");
    let b = root.join("worker-b");
    let wait_for_tui = |runtime: &Path, policy: &str| {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if std::fs::read_to_string(runtime.join("policy")).is_ok_and(|actual| actual == policy)
            {
                break;
            }
            assert!(Instant::now() < deadline, "TUI did not attach: {runtime:?}");
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    wait_for_tui(&a, "workspace-write");
    let reply = fixture.call(
        "dispatch-second-managed-worker",
        "dispatch",
        json!({"kind":"team","team_id":"team"}),
        json!({"brief":"second backend"}),
    );
    assert_eq!(
        reply["receipt"]["authorization"]["state"], "allowed",
        "{reply}"
    );
    let session_b = reply["dispatch"]["session_id"].as_str().unwrap().to_owned();
    wait_for_tui(&b, "read-only");

    let send = |runtime: &Path, message: &str| {
        let mut stream =
            std::os::unix::net::UnixStream::connect(runtime.join("codex.sock")).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        stream.write_all(message.as_bytes()).unwrap();
        let mut result = String::new();
        stream.read_to_string(&mut result).unwrap();
        result
    };
    assert_eq!(send(&a, "before-a"), "worker-a:before-a");
    assert_eq!(send(&b, "before-b"), "worker-b:before-b");

    fixture.stop(json!({}));
    fixture.status_until("first execution stopped", |status| {
        status["state"] == "stopped"
    });
    assert!(std::os::unix::net::UnixStream::connect(a.join("codex.sock")).is_err());
    assert_eq!(send(&b, "after-stop"), "worker-b:after-stop");
    let journal = rusqlite::Connection::open(&fixture.configuration.paths.journal).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        use rusqlite::OptionalExtension;
        let cleanup: Option<(String, String)> = journal.query_row(
            "SELECT outcome,destination FROM workspace_cleanups WHERE session_id='session-1' AND generation=1",
            [], |row| Ok((row.get(0)?, row.get(1)?)),
        ).optional().unwrap();
        if let Some((outcome, destination)) = cleanup {
            assert_eq!(outcome, "removed");
            assert!(!Path::new(&destination).exists());
            break;
        }
        assert!(
            Instant::now() < deadline,
            "first execution workspace cleanup"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(send(&b, "after-cleanup"), "worker-b:after-cleanup");

    let reply = fixture.call(
        "stop-second-managed-worker",
        "stop",
        json!({"kind":"execution","session_id":session_b,"generation":1}),
        json!({}),
    );
    assert_eq!(
        reply["receipt"]["authorization"]["state"], "allowed",
        "{reply}"
    );
}

fn read_line_with_poll(mut stream: std::os::unix::net::UnixStream, timeout: Duration) -> String {
    use std::{io::Read, os::fd::AsRawFd};
    let deadline = Instant::now() + timeout;
    stream.set_nonblocking(true).unwrap();
    let mut line = Vec::new();
    let mut chunk = [0; 4096];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(!remaining.is_zero(), "timed out waiting for socket reply");
        match stream.read(&mut chunk) {
            Ok(0) => panic!("socket closed before reply newline"),
            Ok(n) => {
                if let Some(end) = chunk[..n].iter().position(|&b| b == b'\n') {
                    line.extend_from_slice(&chunk[..=end]);
                    return String::from_utf8(line).unwrap();
                }
                line.extend_from_slice(&chunk[..n]);
                continue;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(e) => panic!("socket read: {e}"),
        }
        let mut ready = libc::pollfd {
            fd: stream.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let timeout_ms = remaining.as_millis().clamp(1, i32::MAX as u128) as i32;
        let rc = unsafe { libc::poll(&mut ready, 1, timeout_ms) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            assert_eq!(
                err.kind(),
                std::io::ErrorKind::Interrupted,
                "socket poll: {err}"
            );
        }
    }
}

#[test]
fn pane_reply_reads_complete_line_after_peer_close() {
    use std::os::unix::net::UnixStream;
    let (client, mut server) = UnixStream::pair().unwrap();
    server.write_all(b"reply\ntrailing").unwrap();
    drop(server);
    assert_eq!(
        read_line_with_poll(client, Duration::from_secs(2)),
        "reply\n"
    );
}

fn read_pane(f: &Fixture, generation: u64) -> Value {
    pane_frame(
        f,
        json!({"pane_view":{"session_id":"session-1","generation":generation}}),
    )
}

fn pane_frame(f: &Fixture, frame: Value) -> Value {
    use std::os::unix::net::UnixStream;
    let mut stream = UnixStream::connect(&f.configuration.paths.lifecycle_socket).unwrap();
    writeln!(stream, "{frame}").unwrap();
    let line = read_line_with_poll(stream, Duration::from_secs(30));
    serde_json::from_str(&line).unwrap()
}

const REMOTE_PANE_ACTOR: &str = "remote:collector/issuer#reader";

fn remote_pane(f: &Fixture, session: &str, generation: u64, actor: &str) -> Value {
    pane_frame(
        f,
        json!({
            "pane_view":{"session_id":session,"generation":generation},
            "remote":{"principal":actor,"peer":"collector","requested_at":1},
            "request_id":"remote-pane-fixture"
        }),
    )
}

#[test]
fn remote_pane_requires_an_exact_grant_and_audits_the_remote_actor() {
    let Some(f) = start_with_budget(&[], Some(Duration::from_secs(3)), |_, _, config| {
        config.multiplexers[0].observe_pane = true;
        for principal in ["owner", REMOTE_PANE_ACTOR] {
            config.control.grants.push(Grant {
                principal: principal.into(),
                verb: Verb::Pane,
                target: GrantTarget::Session {
                    session_id: "session-1".into(),
                    generation: 1,
                },
            });
        }
    }) else {
        return;
    };
    f.dispatch();
    assert_eq!(
        remote_pane(&f, "session-1", 1, "remote:collector/issuer#other")["code"],
        "grant_denied"
    );
    assert_eq!(
        remote_pane(&f, "session-1", 2, REMOTE_PANE_ACTOR)["code"],
        "grant_denied"
    );
    assert_eq!(
        remote_pane(&f, "other", 1, REMOTE_PANE_ACTOR)["code"],
        "grant_denied"
    );
    assert_eq!(
        remote_pane(&f, "session-1", 1, "remote:wrong/issuer#reader")["code"],
        "malformed_frame"
    );
    let result = remote_pane(&f, "session-1", 1, REMOTE_PANE_ACTOR);
    assert_eq!(result["status"], "ok", "{result}");
    let db = rusqlite::Connection::open(&f.configuration.paths.journal).unwrap();
    let audited: i64 = db.query_row(
        "SELECT COUNT(*) FROM audit WHERE request_id='remote-pane-fixture' AND principal=?1 AND (event='pane_view_intent' OR event LIKE 'pane_view_success:%')",
        [REMOTE_PANE_ACTOR], |row| row.get(0),
    ).unwrap();
    assert_eq!(audited, 2);
    for event in ["pane_view_intent", "pane_view_success:%"] {
        db.execute_batch(&format!(
            "CREATE TRIGGER reject_remote_pane_audit BEFORE INSERT ON audit WHEN NEW.event LIKE '{event}' BEGIN SELECT RAISE(ABORT, 'test audit fault'); END;"
        )).unwrap();
        assert_eq!(
            remote_pane(&f, "session-1", 1, REMOTE_PANE_ACTOR),
            json!({"status":"error","code":"storage"})
        );
        db.execute_batch("DROP TRIGGER reject_remote_pane_audit")
            .unwrap();
    }
}

fn grant_remote_node_pane(config: &mut RuntimeConfig) {
    config.control.grants.push(Grant {
        principal: REMOTE_PANE_ACTOR.into(),
        verb: Verb::Pane,
        target: GrantTarget::NodeSessions {},
    });
}

#[test]
fn remote_pane_requires_owner_trust_and_source_opt_in() {
    let Some(f) = start_with(&[], |_, _, config| grant_remote_node_pane(config)) else {
        return;
    };
    assert_eq!(
        remote_pane(&f, "session-1", 1, REMOTE_PANE_ACTOR)["code"],
        "not_supported"
    );
    drop(f);

    let f = start_with(&[], |_, _, config| {
        grant_remote_node_pane(config);
        config.multiplexers[0].observe_pane = true;
        config.owner_trust = false;
    })
    .unwrap();
    assert_eq!(
        remote_pane(&f, "session-1", 1, REMOTE_PANE_ACTOR)["code"],
        "attestation_unavailable"
    );
}

#[test]
fn remote_pane_rechecks_the_grant_and_record_before_releasing_text() {
    for (sql, denied) in [
        (
            "UPDATE configuration SET body=json_remove(body, '$.grants[1]')",
            "grant_denied",
        ),
        (
            "INSERT INTO caller_revocations VALUES('remote', 1, 1)",
            "caller_qualification_unavailable",
        ),
    ] {
        // The stall test covers the production deadline. This barrier tests revocation during capture.
        let Some(f) = start_pane_capture_fixture_with(
            Some(Duration::from_secs(15)),
            r#"content=$('TMUX_BIN' "$@") || exit
            : > 'SOCKET.captured'
            while [ ! -f 'SOCKET.release' ]; do :; done
            printf '%s\n' "$content"
            exit 0"#,
            grant_remote_node_pane,
        ) else {
            return;
        };
        f.dispatch();
        let db = rusqlite::Connection::open(&f.configuration.paths.journal).unwrap();
        let captured = f.socket.with_extension("sock.captured");
        let release = f.socket.with_extension("sock.release");
        assert_eq!(
            remote_pane(&f, "session-1", 1, "remote:collector/issuer#other")["code"],
            "grant_denied"
        );
        assert!(!captured.exists());
        let denied_result = std::thread::scope(|scope| {
            let capture = scope.spawn(|| remote_pane(&f, "session-1", 1, REMOTE_PANE_ACTOR));
            let deadline = Instant::now() + Duration::from_secs(15);
            while !captured.exists() {
                assert!(
                    !capture.is_finished(),
                    "the granted capture exited before starting: {}",
                    capture.join().unwrap()
                );
                assert!(
                    Instant::now() < deadline,
                    "the granted capture never started"
                );
                std::thread::sleep(Duration::from_millis(1));
            }
            db.execute_batch(sql).unwrap();
            std::fs::write(&release, []).unwrap();
            capture.join().unwrap()
        });
        assert_eq!(denied_result, json!({"status":"error","code":denied}));
        assert_eq!(
            remote_pane(&f, "session-1", 1, REMOTE_PANE_ACTOR)["code"],
            denied
        );
        let recorded: i64 = db.query_row(
            "SELECT COUNT(*) FROM audit WHERE principal=?1 AND request_id='remote-pane-fixture' AND event=?2",
            rusqlite::params![REMOTE_PANE_ACTOR, format!("pane_view_{denied}:0")],
            |row| row.get(0),
        ).unwrap();
        assert_eq!(recorded, 1);
        let local = read_pane(&f, 1);
        assert_eq!(
            local["status"], "ok",
            "local control code={}",
            local["code"]
        );
    }
}

#[test]
fn pane_view_requires_source_consent_and_a_recorded_live_binding() {
    let Some(off) = start(&[]) else { return };
    assert_eq!(
        read_pane(&off, 1),
        json!({"status":"error","code":"not_supported"})
    );
    drop(off);
    let f = start_with_budget(&[], Some(Duration::from_secs(3)), |_, _, config| {
        config.multiplexers[0].observe_pane = true
    })
    .unwrap();
    let status = f.dispatch();
    let session = status["attach"]["session"].as_str().unwrap();
    let until = Instant::now() + Duration::from_secs(10);
    while !f.screen(session).contains(&f.token) {
        assert!(Instant::now() < until);
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(f.tmux(&["new-session", "-d", "-s", "other"]).0);
    let view = read_pane(&f, 1);
    assert_eq!(view["status"], "ok", "{view}");
    assert!(view["result"]["text"].as_str().unwrap().contains(&f.token));
    assert_eq!(read_pane(&f, 2)["code"], "stale_generation");

    let db = rusqlite::Connection::open(&f.configuration.paths.journal).unwrap();
    let rows: i64 = db.query_row(
        "SELECT COUNT(*) FROM audit WHERE request_id LIKE 'session-1:1:%' AND principal LIKE 'local-collector:uid=%' AND event LIKE 'pane_view_%'",
        [],
        |row| row.get(0),
    ).unwrap();
    assert_eq!(rows, 2);
    let retained: i64 = db
        .query_row(
            "SELECT COUNT(*) FROM audit WHERE instr(event, ?1) > 0",
            [&f.token],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(retained, 0);

    for event in ["pane_view_intent", "pane_view_success:%"] {
        db.execute_batch(&format!(
            "CREATE TRIGGER reject_pane_audit BEFORE INSERT ON audit WHEN NEW.event LIKE '{event}' BEGIN SELECT RAISE(ABORT, 'test audit fault'); END;"
        )).unwrap();
        assert_eq!(read_pane(&f, 1)["code"], "storage");
        db.execute_batch("DROP TRIGGER reject_pane_audit").unwrap();
    }
    let target = format!("{session}:");
    assert!(
        f.tmux(&["resize-window", "-t", &target, "-x", "161", "-y", "51"])
            .0
    );
    assert_eq!(read_pane(&f, 1)["code"], "resource_limit");
    assert!(
        f.tmux(&["resize-window", "-t", &target, "-x", "160", "-y", "50"])
            .0
    );
    assert_eq!(read_pane(&f, 1)["status"], "ok");
    let pane = status["attach"]["pane"].as_str().unwrap();
    assert!(f.tmux(&["rename-session", "-t", session, "moved"]).0);
    assert!(
        f.tmux(&["display-message", "-p", "-t", pane, "#{pane_id}"])
            .0
    );
    assert_eq!(read_pane(&f, 1)["code"], "stale_generation");
}

fn start_pane_capture_fixture(action: &str) -> Option<Fixture> {
    start_pane_capture_fixture_with(None, action, |_| {})
}

fn start_pane_capture_fixture_with(
    budget: Option<Duration>,
    action: &str,
    configure: impl FnOnce(&mut RuntimeConfig),
) -> Option<Fixture> {
    start_with_budget(&[], budget, |tmux, socket, config| {
        let wrapper = socket.with_file_name("capture-tmux");
        std::fs::write(
            &wrapper,
            format!(
                r#"#!/bin/sh
case " $* " in
    *" capture-pane "*)
        {action}
        ;;
esac
exec '{}' "$@"
"#,
                tmux.display(),
                action = action
                    .replace("TMUX_BIN", tmux.to_str().unwrap())
                    .replace("SOCKET", socket.to_str().unwrap()),
            ),
        )
        .unwrap();
        std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o700)).unwrap();
        config.multiplexers[0].observe_pane = true;
        config.multiplexers[0].executable = pinned(wrapper);
        configure(config);
    })
}

#[test]
fn pane_view_rechecks_binding_after_capturing_text() {
    let Some(f) = start_pane_capture_fixture_with(
        Some(Duration::from_secs(3)),
        r#"content=$('TMUX_BIN' "$@") || exit
        case "$content" in
            *"fake-tui ready "*) ;;
            *) exit 1 ;;
        esac
        'TMUX_BIN' -S 'SOCKET' rename-session -t '=xmsg-team-session-1-g1' moved || exit
        printf '%s\n' "$content"
        exit 0"#,
        |_| {},
    ) else {
        return;
    };
    let status = f.dispatch();
    let pane = status["attach"]["pane"].as_str().unwrap();
    let session = status["attach"]["session"].as_str().unwrap();
    let until = Instant::now() + Duration::from_secs(10);
    while !f.screen(session).contains(&f.token) {
        assert!(Instant::now() < until);
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(
        read_pane(&f, 1),
        json!({"status":"error","code":"stale_generation"})
    );
    let (ok, name) = f.tmux(&["display-message", "-p", "-t", pane, "#{session_name}"]);
    assert!(ok);
    assert_eq!(name.trim(), "moved");
}

#[test]
fn pane_view_stall_is_reaped_without_blocking_stop_admission() {
    let Some(f) = start_pane_capture_fixture(
        r#"printf '%s\n' "$$" > 'SOCKET.capture-pid'
        while :; do :; done"#,
    ) else {
        return;
    };
    f.dispatch();
    let marker = f.socket.with_extension("sock.capture-pid");
    std::thread::scope(|scope| {
        let capture = scope.spawn(|| read_pane(&f, 1));
        let until = Instant::now() + Duration::from_secs(3);
        let pid = loop {
            if let Ok(text) = std::fs::read_to_string(&marker) {
                if let Ok(pid) = text.trim().parse::<u64>() {
                    break pid;
                }
            }
            assert!(
                Instant::now() < until,
                "the capture never reached the stall"
            );
            std::thread::sleep(Duration::from_millis(1));
        };
        assert!(alive(pid), "the capture must be stalled when Stop starts");
        f.stop(json!({}));
        assert!(alive(pid), "Stop admission waited for the stalled capture");
        assert_eq!(
            capture.join().unwrap(),
            json!({"status":"error","code":"deadline_expired"})
        );
        assert!(!alive(pid), "the executor failed to reap the capture");
    });
    f.status_until("stopped after capture stall", |s| s["state"] == "stopped");
}

#[cfg(target_os = "linux")]
fn pane_runtime_is_suspended(pid: i32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|stat| {
        stat.rsplit_once(')')
            .is_some_and(|(_, fields)| fields.split_whitespace().next() == Some("T"))
    })
}

#[cfg(target_os = "macos")]
fn pane_runtime_is_suspended(pid: i32) -> bool {
    let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::uninit();
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as i32;
    let bytes = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            info.as_mut_ptr().cast(),
            size,
        )
    };
    bytes == size && unsafe { info.assume_init() }.pbi_status == libc::SSTOP
}

#[test]
fn pane_view_refuses_replaced_generation_after_capture() {
    let Some(f) = start_pane_capture_fixture_with(
        Some(Duration::from_secs(3)),
        r#"content=$('TMUX_BIN' "$@") || exit
        : > 'SOCKET.captured'
        while [ ! -f 'SOCKET.release' ]; do :; done
        printf '%s\n' "$content"
        exit 0"#,
        |_| {},
    ) else {
        return;
    };
    let status = f.dispatch();
    let pane = status["attach"]["pane"].as_str().unwrap();
    let session = status["attach"]["session"].as_str().unwrap();
    let until = Instant::now() + Duration::from_secs(10);
    while !f.screen(session).contains(&f.token) {
        assert!(Instant::now() < until);
        std::thread::sleep(Duration::from_millis(20));
    }
    let mut journal = rusqlite::Connection::open(&f.configuration.paths.journal).unwrap();
    let pid: i32 = journal
        .query_row(
            "SELECT diagnostic_pid FROM executions WHERE session_id='session-1' AND generation=1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    struct ResumeRuntime(i32);
    impl Drop for ResumeRuntime {
        fn drop(&mut self) {
            unsafe { libc::kill(self.0, libc::SIGCONT) };
        }
    }
    let captured = f.socket.with_extension("sock.captured");
    let release = f.socket.with_extension("sock.release");
    let resume = std::thread::scope(|scope| {
        let read = scope.spawn(|| read_pane(&f, 1));
        let until = Instant::now() + Duration::from_secs(3);
        while !captured.exists() {
            if read.is_finished() {
                panic!(
                    "capture did not reach its barrier (early reply: {})",
                    read.join().unwrap()
                );
            }
            assert!(
                Instant::now() < until,
                "capture did not reach its barrier (early reply: none)"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        // Pause only after the capture intent has committed, while no runtime
        // transaction can hold a SQLite lock.
        let tx = journal
            .transaction_with_behavior(rusqlite::TransactionBehavior::Exclusive)
            .unwrap();
        assert!(pid > 1);
        assert_eq!(unsafe { libc::kill(pid, libc::SIGSTOP) }, 0);
        let resume = ResumeRuntime(pid);
        let until = Instant::now() + Duration::from_secs(3);
        while !pane_runtime_is_suspended(pid) {
            assert!(
                Instant::now() < until,
                "pane fixture runtime did not suspend"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            tx.execute(
                "UPDATE sessions SET generation=2 WHERE id='session-1' AND generation=1",
                [],
            )
            .unwrap(),
            1
        );
        tx.commit().unwrap();
        std::fs::write(release, []).unwrap();
        assert_eq!(
            read.join().unwrap(),
            json!({"status":"error","code":"stale_generation"})
        );
        resume
    });
    assert_eq!(
        f.tmux(&["display-message", "-p", "-t", pane, "#{pane_dead}"])
            .1
            .trim(),
        "0"
    );
    assert_eq!(
        journal
            .execute(
                "UPDATE sessions SET generation=1 WHERE id='session-1' AND generation=2",
                []
            )
            .unwrap(),
        1
    );
    drop(resume);
}

#[test]
fn pane_view_refuses_a_pane_moved_to_another_window() {
    let Some(f) = start_with_budget(&[], Some(Duration::from_secs(3)), |_, _, config| {
        config.multiplexers[0].observe_pane = true
    }) else {
        return;
    };
    let status = f.dispatch();
    let attach = &status["attach"];
    let pane = attach["pane"].as_str().unwrap();
    let session = attach["session"].as_str().unwrap();
    let identity = [
        "display-message",
        "-p",
        "-t",
        pane,
        "#{session_id} #{window_id} #{pane_pid}",
    ];
    let (ok, before) = f.tmux(&identity);
    assert!(ok);
    assert_eq!(read_pane(&f, 1)["status"], "ok");
    assert!(f.tmux(&["split-window", "-d", "-t", pane]).0);
    assert!(
        f.tmux(&["break-pane", "-d", "-s", pane, "-t", &format!("{session}:")])
            .0
    );
    let (ok, after) = f.tmux(&identity);
    assert!(ok);
    let before: Vec<_> = before.split_whitespace().collect();
    let after: Vec<_> = after.split_whitespace().collect();
    assert_eq!(before[0], after[0], "session id");
    assert_ne!(before[1], after[1], "window id");
    assert_eq!(before[2], after[2], "pane pid");
    assert_eq!(
        read_pane(&f, 1),
        json!({"status":"error","code":"stale_generation"})
    );
}

#[test]
fn pane_view_excludes_scrollback() {
    let Some(f) = start_with_budget(&[], Some(Duration::from_secs(3)), |_, _, config| {
        config.multiplexers[0].observe_pane = true
    }) else {
        return;
    };
    let status = f.dispatch();
    let attach = &status["attach"];
    let pane = attach["pane"].as_str().unwrap();
    let session = attach["session"].as_str().unwrap();
    let until = Instant::now() + Duration::from_secs(10);
    while !f.screen(session).contains(&f.token) {
        assert!(Instant::now() < until);
        std::thread::sleep(Duration::from_millis(20));
    }
    let mut keys = vec!["send-keys", "-t", pane];
    keys.extend(std::iter::repeat_n("Enter", 100));
    assert!(f.tmux(&keys).0);
    let until = Instant::now() + Duration::from_secs(10);
    while f.screen(session).contains(&f.token) {
        assert!(Instant::now() < until);
        std::thread::sleep(Duration::from_millis(20));
    }
    let (ok, history) = f.tmux(&["capture-pane", "-p", "-t", pane, "-S", "-200"]);
    assert!(
        ok && history.contains(&f.token),
        "canary must still be in scrollback"
    );
    let view = read_pane(&f, 1);
    assert_eq!(view["status"], "ok", "{view}");
    assert!(!view["result"]["text"].as_str().unwrap().contains(&f.token));
    assert_eq!(view["result"]["truncated"], false);
}

fn demo_config(config: &mut RuntimeConfig, headless: bool) {
    let executable = pinned(PathBuf::from(env!("CARGO_BIN_EXE_xmsg-executor-demo")));
    let model = Model {
        provider: "xmsg".into(),
        name: "demo-v1".into(),
    };
    let workspace = &mut config.workspaces[0];
    git(&workspace.repository, &["rm", "-f", "tracked.txt"]);
    git(
        &workspace.repository,
        &[
            "-c",
            "user.name=fixture",
            "-c",
            "user.email=fixture@invalid",
            "commit",
            "-qm",
            "empty",
        ],
    );
    workspace.base_revision = git(&workspace.repository, &["rev-parse", "HEAD"]);
    workspace.repo_id = "xmsg-demo".into();
    let resolved = &mut config.control.defaults[0].resolved;
    resolved
        .workspace
        .base_revision
        .clone_from(&workspace.base_revision);
    resolved
        .workspace
        .repo_identity
        .clone_from(&workspace.repo_id);
    resolved.harness = Harness::Demo;
    config.control.profiles[0].harness = Harness::Demo;
    resolved.model = model.clone();
    resolved.qualification.pin_id = "demo-v1".into();
    resolved.qualification.native_mode = "review".into();
    resolved.qualification.adapter_version = "1".into();
    resolved.qualification.runtime_version = "1".into();
    resolved.qualification.model = model.clone();
    resolved.budget.max_wall_ms = 120_000;
    resolved.budget.max_prompt_turns = Some(1);
    if headless {
        resolved.environment.backend = EnvironmentBackend::Headless;
    } else {
        config.multiplexers[0].observe_pane = true;
    }
    config.launch_environment.pass_env.clear();
    config.programs = vec![ProgramConfig {
        modes: Default::default(),
        pin_id: "demo-v1".into(),
        adapter: executable.clone(),
        native: executable,
        arguments: vec!["acp".into()],
        native_mode: "review".into(),
        model,
        native_model_id: "demo-v1".into(),
        terminal: Some(TerminalProgram {
            arguments: vec!["tmux".into()],
            quit_keys: vec!["C-c".into()],
            starter: false,
            agy_xmsg_mcp_allow: false,
        }),
    }];
}

#[test]
fn demo_tmux_prints_and_closes_without_inheriting_a_token() {
    let Some(f) = start_with_budget(&[], Some(Duration::from_secs(3)), |_, _, cfg| {
        demo_config(cfg, false);
        cfg.bus = Some(xmsg_executor::content::BusConfig {
            node: "fixture.node".into(),
            register_socket: cfg.paths.journal.with_file_name("register.sock"),
            agent_socket: cfg.paths.journal.with_file_name("agent.sock"),
            auto_input: false,
            xmsg_executable: None,
            list_socket: None,
        });

        let mut ungranted = cfg.control.defaults[0].clone();
        ungranted.team_id = "ungranted".into();
        cfg.control.defaults.push(ungranted);
        cfg.control
            .grants
            .extend([Verb::Status, Verb::Stop].map(|verb| Grant {
                principal: "owner".into(),
                verb,
                target: GrantTarget::NodeSessions {},
            }));
        cfg.control.grants.push(Grant {
            principal: REMOTE_PRINCIPAL.into(),
            verb: Verb::Dispatch,
            target: GrantTarget::Team {
                team_id: "team".into(),
            },
        });
    }) else {
        return;
    };
    for (team, authorized) in [("ungranted", false), ("team", true)] {
        let receipt = remote_call(
            &f,
            team,
            "dispatch",
            json!({"kind":"team","team_id":team}),
            json!({"brief":"print demo"}),
        );
        if authorized {
            assert_eq!(receipt["authorization"]["state"], "allowed", "{receipt}");
        } else {
            assert_eq!(
                receipt["authorization"]["code"], "grant_denied",
                "{receipt}"
            );
            assert_eq!(receipt["admission"]["state"], "not_admitted", "{receipt}");
        }
    }
    let status = f.status_until("demo tmux attach point", |s| s["attach"].is_object());
    let name = status["attach"]["session"].as_str().unwrap();
    let until = Instant::now() + Duration::from_secs(5);
    loop {
        let pane = f.screen(name);
        if pane.contains("Mission Control demo ready") {
            assert!(!pane.contains(&f.token));
            break;
        }
        assert!(Instant::now() < until, "{pane}");
        std::thread::sleep(Duration::from_millis(20));
    }
    #[cfg(target_os = "linux")]
    {
        let pid = status["attach"]["pid"].as_u64().unwrap();
        let environ = std::fs::read(format!("/proc/{pid}/environ")).unwrap();
        for entry in environ
            .split(|byte| *byte == 0)
            .filter(|entry| !entry.is_empty())
        {
            let key = entry.split(|byte| *byte == b'=').next().unwrap();
            assert!(matches!(
                key,
                b"TERM" | b"COLORTERM" | b"TMUX" | b"TMUX_PANE"
            ));
        }
        assert!(!environ
            .windows(f.token.len())
            .any(|window| window == f.token.as_bytes()));
    }
    let pane = read_pane(&f, 1);
    assert!(
        pane.to_string().contains("Mission Control demo ready"),
        "{pane}"
    );
    f.stop(json!({"mode":"graceful"}));
    let closed = f.status_until("demo pane closed", |s| s["state"] == "closed");
    assert_eq!(closed["exit_code"], 0, "{closed}");
    assert!(closed["close_fallback"].is_null(), "{closed}");
}

fn demo_approval(f: &Fixture, payload: Value) -> Value {
    let mut socket =
        std::os::unix::net::UnixStream::connect(&f.configuration.paths.approval_socket).unwrap();
    writeln!(socket, "{}", "h".repeat(40)).unwrap();
    writeln!(socket, "{payload}").unwrap();
    let line = read_line_with_poll(socket, Duration::from_secs(5));
    serde_json::from_str(&line).unwrap()
}

#[test]
fn demo_acp_uses_real_approval_socket_for_both_decisions() {
    for (brief, decision) in [
        ("demo approval ", None),
        ("demo approval", Some(("once", "allow_once"))),
        ("demo approval", Some(("reject", "deny"))),
    ] {
        let Some(f) = start_with(&[], |_, _, cfg| demo_config(cfg, true)) else {
            return;
        };
        let reply = f.call(
            "demo",
            "dispatch",
            json!({"kind":"team","team_id":"team"}),
            json!({"brief":brief}),
        );
        assert_eq!(
            reply["receipt"]["authorization"]["state"], "allowed",
            "{reply}"
        );
        let Some((option, decision)) = decision else {
            f.status_until("print-only demo turn settled", |s| {
                s["attention"]["state"] == "turn_ended"
            });
            let pending = demo_approval(
                &f,
                json!({"operation":"pending","session_id":"session-1","generation":1}),
            );
            assert_eq!(pending["status"], "ok", "{pending}");
            assert!(pending["result"].is_null(), "{pending}");
            f.stop(json!({"mode":"graceful"}));
            continue;
        };
        f.status_until("demo awaiting approval", |s| {
            s["attention"]["state"] == "awaiting_approval"
        });
        #[cfg(target_os = "linux")]
        {
            let journal = rusqlite::Connection::open(&f.configuration.paths.journal).unwrap();
            let supervisor: u32 = journal.query_row(
                "SELECT diagnostic_pid FROM executions WHERE session_id='session-1' AND generation=1",
                [], |row| row.get(0),
            ).unwrap();
            let children =
                std::fs::read_to_string(format!("/proc/{supervisor}/task/{supervisor}/children"))
                    .unwrap();
            let adapter = children
                .split_whitespace()
                .find(|pid| {
                    std::fs::read_link(format!("/proc/{pid}/exe"))
                        .is_ok_and(|exe| exe.ends_with("xmsg-executor-demo"))
                })
                .expect("live demo adapter");
            assert!(std::fs::read(format!("/proc/{adapter}/environ"))
                .unwrap()
                .is_empty());
        }
        let pending = demo_approval(
            &f,
            json!({"operation":"pending","session_id":"session-1","generation":1}),
        );
        let record = &pending["result"];
        assert!(record["approval_id"].is_string(), "{pending}");
        let response = demo_approval(
            &f,
            json!({
                "request":{"version":1,"request_id":"confirm-demo","verb":"approve",
                    "target":{"kind":"turn","session_id":"session-1","generation":1,"turn_id":record["turn_id"]},
                    "args":{"approval_id":record["approval_id"],"operation_digest":record["operation_digest"],
                            "policy_revision":record["policy_revision"].to_string(),"expires_at":record["expires_at"],
                            "option_id":option,"decision":decision}},
                "confirmation":{"approval_id":record["approval_id"],"operation_digest":record["operation_digest"],
                                "confirmed_at":std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()}
            }),
        );
        assert_eq!(response["status"], "ok", "{response}");
        f.status_until("demo turn settled", |s| {
            s["attention"]["state"] == "turn_ended"
        });
        f.stop(json!({"mode":"graceful"}));
    }
}

#[test]
fn demo_configuration_refuses_custom_launch_inputs() {
    let Some(tmux) = tmux() else {
        return;
    };
    let dir = tempfile::Builder::new().tempdir_in("/tmp").unwrap();
    let root = dir.path().canonicalize().unwrap();
    let mut cfg = configuration(&root, pinned(tmux), vec![]);
    demo_config(&mut cfg, false);
    assert!(cfg.validate().is_ok());
    for (field, value) in [
        ("/programs/0/arguments", json!(["acp", "extra"])),
        ("/programs/0/terminal/arguments", json!(["tmux", "extra"])),
        ("/launch_environment/pass_env", json!(["SSH_AUTH_SOCK"])),
        (
            "/control/defaults/0/resolved/budget/max_prompt_turns",
            json!(2),
        ),
        (
            "/control/defaults/0/resolved/budget/max_wall_ms",
            json!(120_001),
        ),
    ] {
        let mut config = serde_json::to_value(&cfg).unwrap();
        let (parent, key) = field.rsplit_once('/').unwrap();
        config.pointer_mut(parent).unwrap()[key] = value;
        let candidate: RuntimeConfig = serde_json::from_value(config).unwrap();
        assert!(candidate.validate().is_err(), "{field} accepted");
    }

    let mut unsafe_config = cfg.clone();
    unsafe_config.control.profiles[0].mode = TrustProfile::Unsafe;
    unsafe_config.control.profiles[0].owner_selected = true;
    let resolved = &mut unsafe_config.control.defaults[0].resolved;
    resolved.profile.mode = TrustProfile::Unsafe;
    resolved.profile.owner_selection_required = true;
    resolved.qualification.profile = TrustProfile::Unsafe;
    assert!(
        unsafe_config.validate().is_err(),
        "consistent unsafe profile accepted"
    );

    let mut other_repo = cfg.clone();
    other_repo.workspaces[0].repo_id = "other".into();
    other_repo.control.defaults[0]
        .resolved
        .workspace
        .repo_identity = "other".into();
    assert!(
        other_repo.validate().is_err(),
        "other matching repo identity accepted"
    );

    let mut starter = cfg.clone();
    starter.bus = Some(xmsg_executor::content::BusConfig {
        node: "fixture.node".into(),
        register_socket: root.join("register.sock"),
        agent_socket: root.join("agent.sock"),
        auto_input: false,
        xmsg_executable: None,
        list_socket: None,
    });
    starter.programs[0].terminal.as_mut().unwrap().starter = true;
    assert!(starter.validate().is_err(), "starter accepted");

    let mut other_binary = cfg.clone();
    let other_file = root.join("another-program");
    std::fs::copy(&other_binary.programs[0].native.path, &other_file).unwrap();
    other_binary.programs[0].native = pinned(other_file);
    other_binary.programs[0].adapter = other_binary.programs[0].native.clone();
    assert!(
        other_binary.validate().is_err(),
        "other executable name accepted"
    );

    let mut nonempty = cfg;
    let repo = &nonempty.workspaces[0].repository;
    std::fs::write(repo.join("tracked.txt"), b"synthetic fixture").unwrap();
    git(repo, &["add", "tracked.txt"]);
    git(
        repo,
        &[
            "-c",
            "user.name=fixture",
            "-c",
            "user.email=fixture@invalid",
            "commit",
            "-qm",
            "nonempty",
        ],
    );
    let next = git(repo, &["rev-parse", "HEAD"]);
    nonempty.workspaces[0].base_revision.clone_from(&next);
    nonempty.control.defaults[0]
        .resolved
        .workspace
        .base_revision = next;
    assert!(
        nonempty.validate().is_err(),
        "non-empty demo commit accepted"
    );
}

#[test]
fn demo_dispatch_refuses_a_replaced_pin_and_workspace_inputs() {
    let Some(f) = start_with(&[], |_, _, cfg| {
        demo_config(cfg, false);
        let dir = cfg.paths.journal.parent().unwrap();
        let copy = dir.join("xmsg-executor-demo");
        std::fs::copy(&cfg.programs[0].native.path, &copy).unwrap();
        cfg.programs[0].native = pinned(copy);
        cfg.programs[0].adapter = cfg.programs[0].native.clone();
    }) else {
        return;
    };
    let target = json!({"kind":"team","team_id":"team"});
    for (id, requested) in [
        (
            "base",
            json!({"base_revision":f.configuration.workspaces[0].base_revision}),
        ),
        (
            "workspace",
            json!({"workspace":f.configuration.control.defaults[0].resolved.workspace}),
        ),
    ] {
        let refused = f.call(
            id,
            "dispatch",
            target.clone(),
            json!({
                "brief":"demo approval","requested":requested
            }),
        );
        assert_eq!(
            refused["receipt"]["admission"]["state"], "not_admitted",
            "{refused}"
        );
    }
    let path = &f.configuration.programs[0].native.path;
    let replacement = path.with_extension("replacement");
    std::fs::write(&replacement, b"not the pinned demo").unwrap();
    std::fs::set_permissions(&replacement, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::rename(replacement, path).unwrap();
    let refused = f.call(
        "replaced",
        "dispatch",
        target,
        json!({"brief":"demo approval"}),
    );
    assert_eq!(
        refused["receipt"]["admission"]["state"], "not_admitted",
        "{refused}"
    );
    assert!(!f.tmux(&["has-session", "-t", "=xmsg-team-session-1-g1"]).0);
}

// This fixture writes a live Claude registration using the Linux process start token.
#[cfg(target_os = "linux")]
#[test]
fn teams_mcp_drives_the_owner_lifecycle_socket() {
    use std::io::{BufRead, BufReader};

    let Some(mut f) = start_with(&[], |_, _, configuration| {
        configuration.control.defaults[0]
            .lifecycle_verbs
            .push(Verb::Result);
        configuration.control.defaults[0]
            .resolved
            .budget
            .worker_slots = 2;
        let mut other_team = configuration.control.defaults[0].clone();
        other_team.team_id = "foreign".into();
        configuration.control.defaults.push(other_team);
    }) else {
        return;
    };
    let root = f.socket.parent().unwrap().to_path_buf();
    let sessions = root.join("team-sessions");
    private_dir(&sessions);
    let inbox = root.join("team-inbox.sock");
    let _inbox = std::os::unix::net::UnixListener::bind(&inbox).unwrap();
    let pid = std::process::id();
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    let start = stat
        .rsplit_once(')')
        .unwrap()
        .1
        .split_whitespace()
        .nth(19)
        .unwrap();
    std::fs::write(
        sessions.join(format!("{pid}.json")),
        json!({"pid":pid,"sessionId":"0199cecf-6000-7000-8000-000000006100",
               "name":"fixture parent","cwd":root,"kind":"interactive","status":"idle",
               "startedAt":1000,"updatedAt":1000,"procStart":start,"messagingSocketPath":inbox})
        .to_string(),
    )
    .unwrap();
    let binary = PathBuf::from(std::env::var_os("XMSG_EXECUTOR_FIXTURE_DAEMON").unwrap());
    assert_eq!(
        hex(&std::fs::read(&binary).unwrap()),
        std::env::var("XMSG_EXECUTOR_FIXTURE_DAEMON_SHA256").unwrap()
    );
    struct ChildGuard(Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let agent = root.join("team-agent.sock");
    let mut daemon = ChildGuard(
        Command::new(&binary)
            .env_clear()
            .env("HOME", &root)
            .env("XDG_RUNTIME_DIR", &root)
            .args(["serve", "--db-path"])
            .arg(root.join("team-bus.db"))
            .arg("--sessions-dir")
            .arg(&sessions)
            .arg("--agent-sock")
            .arg(&agent)
            .arg("--register-sock")
            .arg(root.join("team-reg.sock"))
            .arg("--http-sock")
            .arg(root.join("team-http.sock"))
            .stdout(Stdio::null())
            .stdin(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(15);
    while std::os::unix::net::UnixStream::connect(&agent).is_err() {
        assert!(daemon.0.try_wait().unwrap().is_none() && Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(20));
    }
    let mut mcp = ChildGuard(
        Command::new(&binary)
            .env_clear()
            .env("HOME", &root)
            .env("XDG_RUNTIME_DIR", &root)
            .arg("mcp")
            .arg("--agent-sock")
            .arg(&agent)
            .arg("--executor-lifecycle-socket")
            .arg(&f.configuration.paths.lifecycle_socket)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut input = mcp.0.stdin.take().unwrap();
    let reader = BufReader::new(mcp.0.stdout.take().unwrap());
    let (send, recv) = std::sync::mpsc::channel();
    let reads = std::thread::spawn(move || {
        for line in reader.lines() {
            if send.send(line).is_err() {
                break;
            }
        }
    });
    let mut call = |name: &str, args: Value| -> Value {
        let request = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":args}});
        writeln!(input, "{request}").unwrap();
        let line = recv.recv_timeout(Duration::from_secs(20)).unwrap().unwrap();
        let reply: Value = serde_json::from_str(&line).unwrap();
        reply["result"]["structuredContent"].clone()
    };
    let launch = json!({"request_id":"spawn","team_id":"team","brief":"fixture"});
    let refused = call(
        "spawn",
        json!({"request_id":"no-bus","team_id":"team","brief":"fixture"}),
    );
    assert_eq!(refused["code"], "replyable_brief_unsupported", "{refused}");
    let journal = rusqlite::Connection::open(&f.configuration.paths.journal).unwrap();
    assert_eq!(
        journal
            .query_row("SELECT COUNT(*) FROM sessions", [], |row| row
                .get::<_, u32>(0))
            .unwrap(),
        0
    );
    drop(journal);
    f.configuration.bus = Some(teams_fixture_bus(&root, "team-reg.sock", "team-agent.sock"));
    f.config = write_config(&root, &f.configuration);
    f.restart_serve();
    let spawned = call("spawn", launch.clone());
    assert_eq!(spawned["status"], "ok", "{spawned}");
    let initial_message_id = spawned["initial_message_id"].as_str().unwrap();
    assert!(initial_message_id.starts_with("team-brief-"));
    let bus = rusqlite::Connection::open(root.join("team-bus.db")).unwrap();
    let body: String = bus
        .query_row(
            "SELECT body FROM executor_initial_briefs WHERE message_id=?1",
            [initial_message_id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(body, "fixture");
    let exec = spawned["execution"].as_object().unwrap();
    assert_eq!(exec["generation"], 1);
    f.status_until("running with an attach point", |s| s["attach"].is_object());
    f.restart_serve();
    let replay = call("spawn", launch.clone());
    assert_eq!(replay["replayed"], true);
    assert_eq!(replay["initial_message_id"], initial_message_id);
    let mut changed = launch;
    changed["brief"] = json!("different brief");
    let conflict = call("spawn", changed);
    assert_eq!(conflict["code"], "request_conflict", "{conflict}");
    bus.execute(
        "UPDATE executor_initial_briefs SET expires=0 WHERE message_id=?1",
        [initial_message_id],
    )
    .unwrap();
    let expired = call(
        "spawn",
        json!({"request_id":"spawn","team_id":"team","brief":"fixture"}),
    );
    assert_eq!(
        expired["replayed"], true,
        "expired brief must preserve the spawn receipt: {expired}"
    );
    assert_eq!(expired["initial_message_id"], initial_message_id);
    bus.execute(
        "DELETE FROM executor_initial_briefs WHERE message_id=?1",
        [initial_message_id],
    )
    .unwrap();
    let collected = call(
        "spawn",
        json!({"request_id":"spawn","team_id":"team","brief":"fixture"}),
    );
    assert_eq!(
        collected["replayed"], true,
        "collected brief must preserve the spawn receipt: {collected}"
    );
    assert_eq!(collected["initial_message_id"], initial_message_id);
    assert_eq!(
        bus.query_row(
            "SELECT COUNT(*) FROM executor_initial_briefs WHERE message_id=?1",
            [initial_message_id],
            |row| row.get::<_, u32>(0)
        )
        .unwrap(),
        0,
        "replay must not recreate an expired brief"
    );
    let denied = call(
        "spawn",
        json!({"request_id":"other","team_id":"foreign","brief":"fixture"}),
    );
    assert_eq!(denied["code"], "grant_denied", "{denied}");
    let mut stale = exec.clone();
    stale.insert("request_id".into(), json!("stale-stop"));
    stale.insert("generation".into(), json!(2));
    let stale = call("stop", Value::Object(stale));
    assert_eq!(stale["code"], "stale_generation", "{stale}");

    for name in ["status", "result", "stop"] {
        let mut args = exec.clone();
        args.insert("request_id".into(), json!(name));
        let reply = call(name, Value::Object(args));
        assert_eq!(
            reply["receipt"]["authorization"]["state"], "allowed",
            "{reply}"
        );
        if name == "status" {
            assert_eq!(reply["status_report"]["generation"], 1);
            assert_eq!(
                reply["status_report"]["initial_message_id"],
                initial_message_id
            );
            assert_eq!(reply["status_report"]["trust_profile"], "safe");
            assert!(reply["status_report"].get("attach").is_none());
        } else if name == "result" {
            assert_eq!(reply["result"]["generation"], 1);
            assert_eq!(reply["result"]["trust_profile"], "safe");
        }
    }
    f.status_until("stopped", |s| s["state"] == "stopped");

    let parent = spawned["lead"]["address"].as_str().unwrap();
    let legacy_request = format!(
        "mcp:{}",
        hex(&serde_json::to_vec(&("xmsg-teams-mcp-v1", parent, "legacy-paste")).unwrap())
    );
    let legacy = f.call(
        &legacy_request,
        "dispatch",
        json!({"kind":"team","team_id":"team"}),
        json!({"brief":"legacy brief"}),
    );
    let legacy_execution = legacy["dispatch"]["session_id"].as_str().unwrap();
    let legacy_reply = call(
        "spawn",
        json!({"request_id":"legacy-paste","team_id":"team","brief":"legacy brief"}),
    );
    assert_eq!(legacy_reply["replayed"], true, "{legacy_reply}");
    assert_eq!(legacy_reply["execution"]["session_id"], legacy_execution);
    assert_eq!(legacy_reply["initial_brief_state"], "legacy_unbound");
    assert!(legacy_reply.get("initial_message_id").is_none());
    let stopped = call(
        "stop",
        json!({"request_id":"stop-legacy","session_id":legacy_execution,"generation":1}),
    );
    assert_eq!(stopped["status"], "ok", "{stopped}");

    if let Some(old) = std::env::var_os("XMSG_EXECUTOR_FIXTURE_OLD_BIN") {
        f.restart_serve_with(Path::new(&old));
        let status = call(
            "status",
            json!({"request_id":"old-status","session_id":exec["session_id"],"generation":1}),
        );
        assert_eq!(status["status"], "ok", "old executor Status: {status}");
        assert_eq!(status["status_report"]["state"], "stopped");
        assert!(status["status_report"].get("initial_message_id").is_none());
        let old_spawn = call(
            "spawn",
            json!({"request_id":"old-spawn","team_id":"team","brief":"fixture"}),
        );
        assert_eq!(
            old_spawn["code"], "replyable_brief_unsupported",
            "{old_spawn}"
        );
        eprintln!("real old executor: Status succeeded without projection and spawn was refused");
    }

    let journal = rusqlite::Connection::open(&f.configuration.paths.journal).unwrap();
    let (count, owners): (u32, u32) = journal
        .query_row(
            "SELECT COUNT(*),SUM(principal='owner') FROM admissions WHERE verb='\"dispatch\"'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!((count, owners), (2, 2));
    let mut tag = std::os::unix::net::UnixStream::connect(&agent).unwrap();
    let registration =
        json!({"action":"mcp_start","executor_launch":"0123456789abcdef0123456789abcdef"});
    writeln!(tag, "{registration}").unwrap();
    let tagged: Value =
        serde_json::from_str(&read_line_with_poll(tag, Duration::from_secs(5))).unwrap();
    assert_eq!(tagged["status"], "ok", "{tagged}");
    let denied = call(
        "spawn",
        json!({"request_id":"managed","team_id":"team","brief":"fixture"}),
    );
    assert_eq!(denied["code"], "managed_spawn", "{denied}");
    let after: u32 = journal
        .query_row(
            "SELECT COUNT(*) FROM admissions WHERE verb='\"dispatch\"'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(after, count, "managed spawn changed the admission count");

    drop(input);
    mcp.0.wait().unwrap();
    reads.join().unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn teams_mcp_synthetic_codex_parent() {
    exercise_teams_parent("codex");
}

#[cfg(target_os = "linux")]
#[test]
fn teams_mcp_synthetic_agy_parent() {
    exercise_teams_parent("agy");
}

#[cfg(target_os = "linux")]
fn teams_fixture_bus(
    root: &Path,
    register: &str,
    agent: &str,
) -> xmsg_executor::content::BusConfig {
    xmsg_executor::content::BusConfig {
        node: "fixture-host".into(),
        register_socket: root.join(register),
        agent_socket: root.join(agent),
        auto_input: false,
        xmsg_executable: None,
        list_socket: None,
    }
}

#[cfg(target_os = "linux")]
fn exercise_teams_parent(harness: &str) {
    use std::io::{BufRead, BufReader};

    struct Process(Child);
    impl Drop for Process {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    struct Parent {
        process: Process,
        replies: std::sync::mpsc::Receiver<String>,
    }
    impl Parent {
        fn ask(&mut self, request: Value) -> Value {
            writeln!(self.process.0.stdin.as_mut().unwrap(), "{request}").unwrap();
            let reply = self.replies.recv_timeout(Duration::from_secs(20)).unwrap();
            serde_json::from_str(&reply).unwrap()
        }
        fn call(&mut self, tool: &str, args: Value) -> Value {
            self.ask(json!({"action":"call","tool":tool,"args":args}))
        }

        fn wait_for_working(&mut self, execution: &Value) {
            let deadline = Instant::now() + Duration::from_secs(15);
            for read in 0.. {
                let mut args = execution.clone();
                args["request_id"] = json!(format!(
                    "startup-{}-{}-{read}",
                    execution["session_id"], execution["generation"]
                ));
                let reply = self.call("status", args);
                if reply["status_report"]["state"] == "working"
                    && reply["status_report"]["generation"] == execution["generation"]
                {
                    return;
                }
                assert!(
                    reply["pre_launch_failure"].is_null() && Instant::now() < deadline,
                    "fixture launch did not reach working: {reply}"
                );
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }

    let f = start_with(&[], |_, socket, config| {
        config.bus = Some(teams_fixture_bus(
            socket.parent().unwrap(),
            "pr-reg.sock",
            "pr-parent.sock",
        ));
        let policy = &mut config.control.defaults[0];
        policy.lifecycle_verbs.push(Verb::Result);
        policy.resolved.budget.worker_slots = 2;
        config.control.grants.push(Grant {
            principal: "owner".into(),
            verb: Verb::Replace,
            target: GrantTarget::Session {
                session_id: "session-1".into(),
                generation: 1,
            },
        });
    })
    .expect("synthetic teams cells require tmux");
    let root = f.socket.parent().unwrap();
    let binary = PathBuf::from(std::env::var_os("XMSG_EXECUTOR_FIXTURE_DAEMON").unwrap());
    assert_eq!(
        hex(&std::fs::read(&binary).unwrap()),
        std::env::var("XMSG_EXECUTOR_FIXTURE_DAEMON_SHA256").unwrap()
    );
    let python = PathBuf::from(std::env::var_os("XMSG_EXECUTOR_FIXTURE_PYTHON").unwrap())
        .canonicalize()
        .unwrap();
    let agent = root.join("pr-parent.sock");
    let bus_db = root.join("pr-bus.db");
    let mut daemon = Command::new(&binary);
    daemon
        .env_clear()
        .env("HOME", root)
        .env("XDG_RUNTIME_DIR", root)
        .env("XMSG_AGY_PRESENCE_DIR", root.join("presence"))
        .args(["serve", "--db-path"])
        .arg(&bus_db)
        .arg("--sessions-dir")
        .arg(root.join("pr-sessions"))
        .arg("--agent-sock")
        .arg(&agent)
        .arg("--register-sock")
        .arg(root.join("pr-reg.sock"))
        .arg("--http-sock")
        .arg(root.join("pr-http.sock"))
        .stdin(Stdio::null())
        .stdout(Stdio::null());
    private_dir(&root.join("pr-sessions"));
    daemon
        .arg(format!("--{harness}-exe"))
        .arg(&python)
        .arg(format!("--{harness}-exe-strict"));
    if harness == "codex" {
        daemon.arg("--codex-home").arg(root.join(".codex"));
    }
    let mut daemon = Process(daemon.spawn().unwrap());
    let deadline = Instant::now() + Duration::from_secs(15);
    while std::os::unix::net::UnixStream::connect(&agent).is_err() {
        assert!(daemon.0.try_wait().unwrap().is_none() && Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(20));
    }

    let parent_script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/support/teams_parent.py");
    let spawn_parent = |session| {
        let mut process = Process(
            Command::new(&python)
                .env_clear()
                .env("HOME", root)
                .env("XDG_RUNTIME_DIR", root)
                .arg(&parent_script)
                .arg(harness)
                .arg(session)
                .arg(root)
                .arg(&binary)
                .arg(&agent)
                .arg(&f.configuration.paths.lifecycle_socket)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let stdout = BufReader::new(process.0.stdout.take().unwrap());
        let (send, replies) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for line in stdout.lines().map_while(Result::ok) {
                if send.send(line).is_err() {
                    break;
                }
            }
        });
        Parent { process, replies }
    };
    const FIRST: &str = "0199cecf-6000-7000-8000-000000006101";
    const SECOND: &str = "0199cecf-6000-7000-8000-000000006102";
    let mut first = spawn_parent(FIRST);
    let mut second = spawn_parent(SECOND);
    let launch = json!({"request_id":"spawn","team_id":"team","brief":"qualification fixture","lead":"self"});
    let refused = first.call("spawn", launch.clone());
    assert_eq!(refused["code"], "caller_unresolved", "{harness}: {refused}");
    for (parent, expected) in [(&mut first, FIRST), (&mut second, SECOND)] {
        let registered = parent.ask(json!({"action":"register"}));
        assert_eq!(registered["status"], "ok", "{harness}: {registered}");
        let caller = parent.ask(json!({"action":"identity"}));
        let node = caller["node"].as_str().unwrap();
        assert_eq!(caller["address"], format!("{expected}@{node}"));
        assert_eq!(caller["executor_launched"], false);
    }
    if harness == "codex" {
        for invalid in [
            json!({"action":"call","tool":"spawn","args":launch,"metadata":"missing"}),
            json!({"action":"call","tool":"spawn","args":launch,"thread":SECOND}),
        ] {
            let denied = first.ask(invalid);
            assert_eq!(denied["code"], "caller_unresolved", "{denied}");
        }
    }

    let admitted = first.call("spawn", launch.clone());
    assert_eq!(admitted["status"], "ok", "{harness}: {admitted}");
    let execution = admitted["execution"].as_object().unwrap();
    first.wait_for_working(&admitted["execution"]);
    assert_eq!(execution["generation"], 1);
    let replay = first.call("spawn", launch.clone());
    assert_eq!(replay["replayed"], true, "{replay}");
    assert_eq!(replay["receipt"], admitted["receipt"]);
    assert_eq!(replay["lead"], admitted["lead"]);
    let mut changed = launch.clone();
    changed.as_object_mut().unwrap().remove("lead");
    let implicit_replay = first.call("spawn", changed);
    assert_eq!(implicit_replay["replayed"], true, "{implicit_replay}");
    assert_eq!(
        implicit_replay["initial_message_id"],
        admitted["initial_message_id"]
    );
    let distinct = second.call("spawn", launch);
    assert_eq!(distinct["status"], "ok", "{distinct}");
    assert_ne!(distinct["execution"]["session_id"], execution["session_id"]);
    assert_ne!(
        distinct["receipt"]["request_id"],
        admitted["receipt"]["request_id"]
    );

    let mut foreign_status_args = execution.clone();
    foreign_status_args.insert("request_id".into(), json!("foreign-status"));
    let foreign_status = second.call("status", Value::Object(foreign_status_args));
    assert_eq!(foreign_status["status"], "ok", "{foreign_status}");
    assert!(
        foreign_status["status_report"]
            .get("initial_message_id")
            .is_none(),
        "{foreign_status}"
    );

    let mut args = execution.clone();
    args.insert("request_id".into(), json!("stale"));
    args.insert("generation".into(), json!(2));
    let stale = first.call("stop", Value::Object(args));
    assert_eq!(stale["code"], "stale_generation", "{stale}");
    for tool in ["status", "result"] {
        let mut args = execution.clone();
        args.insert("request_id".into(), json!(tool));
        let reply = first.call(tool, Value::Object(args));
        assert_eq!(
            reply["receipt"]["authorization"]["state"], "allowed",
            "{reply}"
        );
        if tool == "status" {
            assert_eq!(reply["status_report"]["generation"], 1);
            assert_eq!(reply["status_report"]["state"], "working");
            assert_eq!(
                reply["status_report"]["initial_message_id"],
                admitted["initial_message_id"]
            );
        }
        if tool == "result" {
            assert_eq!(reply["result"]["generation"], 1);
            assert_eq!(reply["result"]["outcome"], "working");
        }
    }
    let replaced = f.call(
        "replace-bound",
        "replace",
        json!({"kind":"execution","session_id":execution["session_id"],"generation":1}),
        json!({"reason":"context_exhausted"}),
    );
    assert_eq!(
        replaced["receipt"]["authorization"]["state"], "allowed",
        "{replaced}"
    );
    let mut successor = admitted["execution"].clone();
    successor["generation"] = json!(2);
    first.wait_for_working(&successor);
    let mut old = admitted["execution"].clone();
    old["request_id"] = json!("stop-prior-generation");
    let stale = first.call("stop", old);
    assert_eq!(stale["code"], "stale_generation", "{stale}");
    successor["request_id"] = json!("stop-replacement");
    let stopped = first.call("stop", successor);
    assert_eq!(stopped["status"], "ok", "{stopped}");
    f.status_until("first execution stopped", |status| {
        status["state"] == "stopped"
    });
    let mut cleanup = distinct["execution"].as_object().unwrap().clone();
    cleanup.insert("request_id".into(), json!("stop-second"));
    let stopped = second.call("stop", Value::Object(cleanup));
    assert_eq!(stopped["status"], "ok", "{stopped}");

    let implicit = second.call(
        "spawn",
        json!({
            "request_id":"implicit","team_id":"team","brief":"default-lead control",
        }),
    );
    assert_eq!(implicit["status"], "ok", "{implicit}");
    assert_eq!(implicit["lead"], distinct["lead"]);
    assert!(implicit["initial_message_id"]
        .as_str()
        .unwrap()
        .starts_with("team-brief-"));
    second.wait_for_working(&implicit["execution"]);
    let mut cleanup = implicit["execution"].clone();
    cleanup["request_id"] = json!("stop-implicit");
    let stopped = second.call("stop", cleanup);
    assert_eq!(stopped["status"], "ok", "{stopped}");

    let tagged = first.ask(json!({"action":"tag"}));
    assert_eq!(tagged["status"], "ok", "{tagged}");
    assert_eq!(
        first.ask(json!({"action":"identity"}))["executor_launched"],
        true
    );
    let refusal = first.call(
        "spawn",
        json!({
            "request_id":"managed","team_id":"team","brief":"managed caller control",
        }),
    );
    assert_eq!(refusal["code"], "managed_spawn", "{refusal}");
    if harness == "agy" {
        drop(first);
        let mut unregistered = spawn_parent(FIRST);
        let denied = unregistered.call(
            "spawn",
            json!({
                "request_id":"lost-lock","team_id":"team","brief":"unregistered incarnation",
            }),
        );
        assert_eq!(denied["code"], "caller_unresolved", "{denied}");
    }
    let journal = rusqlite::Connection::open(&f.configuration.paths.journal).unwrap();
    let counts: (u32, u32) = journal
        .query_row(
            "SELECT COUNT(*),SUM(principal='owner') FROM admissions WHERE verb='\"dispatch\"'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(
        counts,
        (3, 3),
        "{harness}: refused or replayed requests changed owner admissions"
    );
    let binding_count: u32 = journal
        .query_row("SELECT COUNT(*) FROM stall_lead_bindings", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(binding_count, 3);
    for (spawn, root_id) in [(&admitted, FIRST), (&distinct, SECOND), (&implicit, SECOND)] {
        let execution = &spawn["execution"];
        let node = execution["executor"].as_str().unwrap();
        let address = format!("{root_id}@{node}");
        assert_eq!(spawn["lead"], json!({"address":address,"state":"live"}));
        let bound: String = journal
            .query_row(
                "SELECT address FROM stall_lead_bindings WHERE session_id=?1 AND generation=?2",
                rusqlite::params![execution["session_id"].as_str().unwrap(), 1],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(bound, address);
    }
}

#[test]
fn profile_revocation_leaves_another_template_launchable() {
    use std::io::{BufRead, BufReader};

    let Some(mut f) = start_with(&[], |_, _, c| {
        let mut profile = c.control.profiles[0].clone();
        profile.id = "other".into();
        let mut template = c.control.defaults[0].clone();
        template.team_id = "other".into();
        template.resolved.budget.worker_slots = 2;
        template.profile_id = profile.id.clone();
        template.resolved.environment.profile = profile.id.clone();
        c.control.profiles.push(profile);
        c.control.defaults.push(template);
        c.control.grants.push(Grant {
            principal: "owner".into(),
            verb: Verb::Dispatch,
            target: GrantTarget::Team {
                team_id: "other".into(),
            },
        });
    }) else {
        return;
    };

    f.dispatch();
    let mut owner =
        std::os::unix::net::UnixStream::connect(&f.configuration.paths.owner_socket).unwrap();
    owner
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    owner.write_all(&[b'o'; 40]).unwrap();
    writeln!(
        owner,
        "\n{}",
        json!({"command":"revoke_profile","request_id":"revoke","expected_revision":1,"profile_id":"safe"})
    )
    .unwrap();
    let mut reply = String::new();
    BufReader::new(owner).read_line(&mut reply).unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&reply).unwrap(),
        json!({"status":"ok","result":2})
    );

    let deadline = Instant::now() + Duration::from_secs(20);
    while f.tmux(&["has-session", "-t", "=xmsg-team-session-1-g1"]).0 {
        assert!(Instant::now() < deadline, "revoked pane stayed live");
        std::thread::sleep(Duration::from_millis(50));
    }
    let admitted = f.call(
        "untouched",
        "dispatch",
        json!({"kind":"team","team_id":"other"}),
        json!({"brief":"untouched fixture"}),
    );
    assert_eq!(
        admitted["receipt"]["authorization"]["state"], "allowed",
        "{admitted}"
    );
    let session = &admitted["dispatch"]["session_id"];
    assert!(session.is_string());
    let until = Instant::now() + Duration::from_secs(20);
    for read in 0.. {
        let report = f.call(
            &format!("untouched-status-{read}"),
            "status",
            json!({"kind":"execution","session_id":session,"generation":1}),
            json!({"max_events":1,"max_text_bytes":1024}),
        );
        if report["status"]["state"] == "working" && report["status"]["attach"].is_object() {
            break;
        }
        assert!(
            report["pre_launch_failure"].is_null()
                && report["status"]["startup_failure"].is_null()
                && Instant::now() < until,
            "untouched template failed to launch: {report}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let assert_revoked = |f: &Fixture, request_id| {
        let reply = f.call(
            request_id,
            "dispatch",
            json!({"kind":"team","team_id":"team"}),
            json!({"brief":"revoked fixture"}),
        );
        assert_eq!(
            reply["receipt"]["authorization"]["code"], "profile_denied",
            "{reply}"
        );
    };
    assert_revoked(&f, "revoked-after-untouched");
    f.configuration.control.revision = 2;
    f.configuration.control.profiles[0].enabled = false;
    write_config(f.socket.parent().unwrap(), &f.configuration);
    f.restart_serve();
    assert_revoked(&f, "revoked-after-restart");
}

fn call_with_runner(
    id: &str,
    verb: &str,
    target: Value,
    args: Value,
    run: impl FnMut(&Value) -> std::process::Output,
) -> Value {
    call_with_runner_budget(id, verb, target, args, Duration::from_secs(15), run)
}

fn call_with_runner_budget(
    id: &str,
    verb: &str,
    target: Value,
    args: Value,
    budget: Duration,
    mut run: impl FnMut(&Value) -> std::process::Output,
) -> Value {
    let mut current_verb = verb.to_owned();
    let mut current_request =
        json!({"request":{"version":1,"request_id":id,"verb":verb,"target":target,"args":args}});
    let deadline = Instant::now() + budget;
    let mut attempt = 0u64;
    loop {
        attempt += 1;
        let output = run(&current_request);
        if output.status.success() {
            return serde_json::from_slice(&output.stdout).unwrap();
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        let trimmed = stderr.trim();
        if stderr.contains("outcome_unknown") {
            if matches!(current_verb.as_str(), "dispatch" | "stop") {
                current_verb = "lookup".to_owned();
                current_request = json!({"request":{
                    "version":1,"request_id":id,"verb":"lookup","args":{"request_id":id}
                }});
            }
        } else if matches!(trimmed, "journal_busy" | "deadline_expired") {
            // ControlService returns JournalBusy / DeadlineExpired strictly pre-commit
            // (control.rs:878-881 before journal.admit_attested_bound); safe to retry.
        } else {
            panic!("{current_verb}: {output:?}");
        }
        let now = Instant::now();
        if now >= deadline {
            panic!("{verb}: no reply within {budget:?} ({attempt} attempts)");
        }
        std::thread::sleep(Duration::from_millis((20 * attempt).min(100)).min(deadline - now));
    }
}

#[test]
fn retry_call_with_budget_stops_at_deadline_and_recovers_after_ten_transient_errors() {
    use std::os::unix::process::ExitStatusExt;
    use std::process::Output;

    let mut attempts = 0usize;
    let started = Instant::now();
    let reply = call_with_runner_budget(
        "budget-1",
        "status",
        json!({}),
        json!({}),
        Duration::from_secs(3),
        |_| {
            attempts += 1;
            if attempts <= 12 {
                Output {
                    status: std::process::ExitStatus::from_raw(1 << 8),
                    stdout: Vec::new(),
                    stderr: b"journal_busy\n".to_vec(),
                }
            } else {
                Output {
                    status: std::process::ExitStatus::from_raw(0),
                    stdout: br#"{"status":"ok"}"#.to_vec(),
                    stderr: Vec::new(),
                }
            }
        },
    );
    assert_eq!(attempts, 13);
    assert_eq!(reply["status"], "ok");
    assert!(
        started.elapsed() >= Duration::from_millis(200),
        "expected backoff sleep, elapsed={:?}",
        started.elapsed()
    );

    let timed_out = std::panic::catch_unwind(|| {
        call_with_runner_budget(
            "budget-2",
            "status",
            json!({}),
            json!({}),
            Duration::from_millis(80),
            |_| Output {
                status: std::process::ExitStatus::from_raw(1 << 8),
                stdout: Vec::new(),
                stderr: b"journal_busy\n".to_vec(),
            },
        )
    });
    assert!(
        timed_out.is_err(),
        "persistent transient error must stop at budget"
    );
}

#[test]
fn fixture_call_retries_deadline_expired_on_stop_and_recovers_outcome_unknown_by_lookup() {
    use std::os::unix::process::ExitStatusExt;
    use std::process::Output;

    let mut step = 0usize;
    let mut verbs_seen = Vec::new();
    let reply = call_with_runner(
        "stop-1",
        "stop",
        json!({"kind":"execution","session_id":"session-1","generation":1}),
        json!({}),
        |req| {
            let verb = req["request"]["verb"].as_str().unwrap().to_owned();
            verbs_seen.push(verb.clone());
            step += 1;
            match step {
                1 => Output {
                    status: std::process::ExitStatus::from_raw(1 << 8),
                    stdout: Vec::new(),
                    stderr: b"deadline_expired\n".to_vec(),
                },
                2 => Output {
                    status: std::process::ExitStatus::from_raw(1 << 8),
                    stdout: Vec::new(),
                    stderr: b"no reply in time: outcome_unknown\n".to_vec(),
                },
                _ => {
                    assert_eq!(verb, "lookup", "must recover outcome_unknown via lookup");
                    Output {
                        status: std::process::ExitStatus::from_raw(0),
                        stdout: serde_json::to_vec(&json!({
                            "request_id": "stop-1",
                            "replayed": true
                        }))
                        .unwrap(),
                        stderr: Vec::new(),
                    }
                }
            }
        },
    );
    assert_eq!(reply["request_id"], "stop-1");
    assert_eq!(verbs_seen, vec!["stop", "stop", "lookup"]);
}

// Asserted via catch_unwind rather than #[should_panic]: the executor census counts only plain "... ok" results.
#[test]
fn fixture_call_refuses_non_retryable_error() {
    use std::os::unix::process::ExitStatusExt;
    use std::process::Output;

    let panic = std::panic::catch_unwind(|| {
        call_with_runner(
            "bad-1",
            "stop",
            json!({"kind":"execution","session_id":"session-1","generation":1}),
            json!({}),
            |_| Output {
                status: std::process::ExitStatus::from_raw(1 << 8),
                stdout: Vec::new(),
                stderr: b"invalid_configuration\n".to_vec(),
            },
        );
    })
    .expect_err("a non-retryable error must not be retried or succeed");
    let message = panic
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| panic.downcast_ref::<&str>().map(|s| s.to_string()))
        .unwrap_or_default();
    assert!(
        message.contains("invalid_configuration"),
        "unexpected panic: {message}"
    );
}

fn herdr() -> Option<PathBuf> {
    match find("herdr") {
        Some(path) => Some(path.canonicalize().unwrap()),
        None if std::env::var_os("XMSG_EXECUTOR_REQUIRE_HERDR").as_deref()
            == Some("1".as_ref()) =>
        {
            panic!("herdr is required here (XMSG_EXECUTOR_REQUIRE_HERDR) but is not on PATH")
        }
        None => {
            eprintln!("skipped: herdr is not on PATH");
            None
        }
    }
}

struct HerdrServerGuard {
    exe: PathBuf,
    session: String,
    env: Vec<(String, PathBuf)>,
}

impl Drop for HerdrServerGuard {
    fn drop(&mut self) {
        let mut cmd = Command::new(&self.exe);
        for (k, v) in &self.env {
            if k != "XDG_CONFIG_HOME" {
                cmd.env(k, v);
            }
        }
        cmd.env_remove("XDG_CONFIG_HOME");
        let _ = cmd
            .args(["--session", &self.session, "server", "stop"])
            .output();
        if self.exe.file_name().and_then(|n| n.to_str()) == Some("herdr")
            && !std::thread::panicking()
        {
            let mut status = Command::new(&self.exe);
            for (k, v) in &self.env {
                if k != "XDG_CONFIG_HOME" {
                    status.env(k, v);
                }
            }
            status.env_remove("XDG_CONFIG_HOME");
            let out = status
                .args(["--session", &self.session, "status", "server", "--json"])
                .output()
                .expect("herdr status server");
            let val: serde_json::Value =
                serde_json::from_slice(&out.stdout).expect("herdr status json");
            assert!(
                !val["running"].as_bool().unwrap_or(true),
                "HerdrServerGuard left server running for session {}: {}",
                self.session,
                String::from_utf8_lossy(&out.stdout)
            );
        }
    }
}

fn start_herdr_with(
    herdr_exe: &Path,
    prepare: impl FnOnce(&Path, &Path, &str, &[(String, PathBuf)], &mut RuntimeConfig),
) -> Option<(Fixture, HerdrServerGuard)> {
    let dir = tempfile::Builder::new()
        .prefix("xm-h-")
        .tempdir_in("/tmp")
        .unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let root = dir.path().canonicalize().unwrap();
    let home = root.join("h-home");
    let xdg_rt = root.join("h-rt");
    let xdg_cfg = root.join("h-cfg");
    let xdg_state = root.join("h-state");
    let xdg_data = root.join("h-data");
    for p in [&home, &xdg_rt, &xdg_cfg, &xdg_state, &xdg_data] {
        private_dir(p);
    }
    static HERDR_SESS_SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let seq = HERDR_SESS_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let session = format!("e2e-herdr-{}-{seq}", std::process::id());
    let socket = home
        .join(".config")
        .join("herdr")
        .join("sessions")
        .join(&session)
        .join("herdr.sock");
    let env_vars = vec![
        ("HOME".to_owned(), home),
        ("XDG_RUNTIME_DIR".to_owned(), xdg_rt),
        ("XDG_CONFIG_HOME".to_owned(), xdg_cfg),
        ("XDG_STATE_HOME".to_owned(), xdg_state),
        ("XDG_DATA_HOME".to_owned(), xdg_data),
    ];

    let mut configuration = configuration(&root, pinned(herdr_exe.to_path_buf()), Vec::new());
    configuration.control.defaults[0]
        .resolved
        .environment
        .backend = EnvironmentBackend::Multiplexer {
        adapter: MultiplexerKind::Herdr,
    };
    configuration.multiplexers = vec![MultiplexerConfig {
        observe_pane: false,
        adapter: MultiplexerKind::Herdr,
        executable: pinned(herdr_exe.to_path_buf()),
        socket: Some(socket.clone()),
        session: Some(session.clone()),
        workspace: Some("e2e-ws".into()),
        session_prefix: "xmsg".into(),
        systemd_run: None,
    }];
    prepare(&root, &socket, &session, &env_vars, &mut configuration);
    write_private(&configuration.paths.owner_credential_file, &[b'o'; 40]);
    write_private(&configuration.paths.approval_credential_file, &[b'h'; 40]);
    let config = write_config(&root, &configuration);
    let mut nonce = [0u8; 8];
    getrandom::fill(&mut nonce).unwrap();
    let token = format!("tok{}", &hex(&nonce)[..16]);

    let guard = HerdrServerGuard {
        exe: herdr_exe.to_path_buf(),
        session,
        env: env_vars.clone(),
    };
    let mut command = Command::new(EXECUTOR);
    command
        .args(["serve", "--config"])
        .arg(&config)
        .env("FAKE_TUI_TOKEN", &token)
        .env_remove("XMSG_EXECUTOR_TEST_PANE_BUDGET_MS")
        .stdin(Stdio::null());
    for (k, v) in &env_vars {
        command.env(k, v);
    }
    let serve = command.spawn().unwrap();
    let mut fixture = Fixture {
        socket,
        _dir: dir,
        config,
        configuration,
        tmux: herdr_exe.to_path_buf(),
        token,
        serve: Some(serve),
        pane_budget: None,
    };
    let until = Instant::now() + Duration::from_secs(20);
    while std::os::unix::net::UnixStream::connect(&fixture.configuration.paths.lifecycle_socket)
        .is_err()
    {
        assert!(Instant::now() < until, "serve did not start");
        assert!(
            fixture
                .serve
                .as_mut()
                .unwrap()
                .try_wait()
                .unwrap()
                .is_none(),
            "serve exited"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    Some((fixture, guard))
}

struct HerdrScratchDaemon(Child);
impl Drop for HerdrScratchDaemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn setup_herdr_scratch_bus(
    root: &Path,
    config: &mut RuntimeConfig,
    lead_id: &str,
) -> (
    HerdrScratchDaemon,
    std::os::unix::net::UnixListener,
    PathBuf,
    PathBuf,
    String,
    String,
) {
    let daemon_bin = PathBuf::from(
        std::env::var_os("XMSG_EXECUTOR_FIXTURE_DAEMON")
            .expect("run extensions/executor/scripts/check.sh to provide the candidate daemon"),
    );
    assert_eq!(
        hex(&std::fs::read(&daemon_bin).unwrap()),
        std::env::var("XMSG_EXECUTOR_FIXTURE_DAEMON_SHA256").unwrap()
    );
    let sessions = root.join("sessions");
    private_dir(&sessions);
    let register_socket = root.join("register.sock");
    let agent_socket = root.join("agent.sock");
    let profile = &mut config.control.profiles[0];
    profile.revision = "profile-r7".into();
    config.control.defaults[0].launch_label = Some("public-fixture-worker".into());
    std::fs::write(root.join("peers.json"), "{}").unwrap();
    let identity = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    std::fs::write(root.join("fed.crt"), identity.cert.pem()).unwrap();
    let key = root.join("fed.key");
    std::fs::write(&key, identity.signing_key.serialize_pem()).unwrap();
    std::fs::set_permissions(key, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(
        root.join("public-selection.json"),
        json!({
            "rules": ["label"],
            "label_boundary": {"launch_profiles": [{"id": profile.id, "revision": profile.revision}]},
            "name_patterns": ["public-fixture-*"],
            "launch_journal": config.paths.journal,
        })
        .to_string(),
    )
    .unwrap();

    let mut d_cmd = Command::new(&daemon_bin);
    d_cmd
        .env_clear()
        .env("HOME", root)
        .env("XDG_RUNTIME_DIR", root)
        .args(["serve", "--db-path"])
        .arg(root.join("bus.db"))
        .arg("--sessions-dir")
        .arg(&sessions)
        .arg("--http-sock")
        .arg(root.join("http.sock"))
        .arg("--register-sock")
        .arg(&register_socket)
        .arg("--svc-exe")
        .arg(format!("team_*={}", env!("CARGO_BIN_EXE_xmsg-executor")))
        .arg("--agent-sock")
        .arg(&agent_socket)
        .arg("--peers-file")
        .arg(root.join("peers.json"))
        .arg("--fed-cert")
        .arg(root.join("fed.crt"))
        .arg("--fed-key")
        .arg(root.join("fed.key"))
        .arg("--public-selection-config")
        .arg(root.join("public-selection.json"))
        .stdin(Stdio::null())
        .stdout(Stdio::null());
    let daemon = HerdrScratchDaemon(d_cmd.spawn().unwrap());
    let until = Instant::now() + Duration::from_secs(10);
    let mut stream = loop {
        if let Ok(stream) = std::os::unix::net::UnixStream::connect(&agent_socket) {
            break stream;
        }
        assert!(Instant::now() < until, "scratch agent socket never opened");
        std::thread::sleep(Duration::from_millis(20));
    };
    writeln!(
        stream,
        "{}",
        json!({
            "action": "executor_launch_lookup",
            "schema_version": xmsg::client::SCHEMA_VERSION,
            "nonce": "00000000000000000000000000000000",
            "pane_pid": std::process::id()
        })
    )
    .unwrap();
    let response: Value =
        serde_json::from_str(&read_line_with_poll(stream, Duration::from_secs(30))).unwrap();
    assert_eq!(response["status"], "ok", "{response}");
    let node = response["node"].as_str().unwrap().to_owned();
    let lead = format!("{lead_id}@{node}");
    let pid = std::process::id();
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    let start = stat
        .rsplit_once(')')
        .unwrap()
        .1
        .split_whitespace()
        .nth(19)
        .unwrap();
    let parent_sock = root.join("parent.sock");
    let _ = std::fs::remove_file(&parent_sock);
    let parent_inbox = std::os::unix::net::UnixListener::bind(&parent_sock).unwrap();
    std::fs::write(
        sessions.join(format!("{pid}.json")),
        json!({
            "pid": pid,
            "sessionId": lead_id,
            "name": "fixture parent",
            "cwd": root,
            "kind": "interactive",
            "status": "idle",
            "startedAt": 1000,
            "updatedAt": 1000,
            "procStart": start,
            "messagingSocketPath": parent_sock
        })
        .to_string(),
    )
    .unwrap();
    config.control.grants.push(Grant {
        principal: format!("agent:{lead}"),
        verb: Verb::Dispatch,
        target: GrantTarget::Team {
            team_id: "team".into(),
        },
    });
    config.control.grants.push(Grant {
        principal: format!("agent:{lead}"),
        verb: Verb::Compact,
        target: GrantTarget::Team {
            team_id: "team".into(),
        },
    });
    for verb in [Verb::Status, Verb::Stop] {
        config.control.grants.push(Grant {
            principal: "owner".into(),
            verb,
            target: GrantTarget::NodeSessions {},
        });
    }
    config.control.grants.push(Grant {
        principal: "owner".into(),
        verb: Verb::Compact,
        target: GrantTarget::Team {
            team_id: "team".into(),
        },
    });
    config.bus = Some(xmsg_executor::content::BusConfig {
        node: node.clone(),
        register_socket: register_socket.clone(),
        agent_socket: agent_socket.clone(),
        auto_input: false,
        xmsg_executable: None,
        list_socket: None,
    });
    (daemon, parent_inbox, sessions, agent_socket, node, lead)
}

fn spawn_via_mcp(
    daemon_bin: &Path,
    agent_socket: &Path,
    lifecycle_socket: &Path,
    request_id: &str,
    brief: &str,
) {
    let mut parent = Command::new(daemon_bin)
        .env_clear()
        .args(["mcp", "--agent-sock"])
        .arg(agent_socket)
        .arg("--executor-lifecycle-socket")
        .arg(lifecycle_socket)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = parent.stdin.take().unwrap();
    writeln!(
        input,
        "{}",
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "spawn",
                "arguments": {
                    "request_id": request_id,
                    "team_id": "team",
                    "brief": brief
                }
            }
        })
    )
    .unwrap();
    drop(input);
    let output = parent.wait_with_output().unwrap();
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let resp: Value = serde_json::from_str(stdout.lines().next().unwrap()).unwrap();
    assert_eq!(
        resp["result"]["structuredContent"]["status"], "ok",
        "{resp}"
    );
}

#[test]
fn herdr_e2e_launch_register_brief_exit_and_stop() {
    if !cfg!(target_os = "linux") {
        return;
    }
    let Some(herdr_exe) = herdr() else { return };
    let daemon_bin = PathBuf::from(
        std::env::var_os("XMSG_EXECUTOR_FIXTURE_DAEMON")
            .expect("run extensions/executor/scripts/check.sh to provide the candidate daemon"),
    );
    let mut daemon: Option<(HerdrScratchDaemon, std::os::unix::net::UnixListener)> = None;
    let mut brief_log = PathBuf::new();
    let mut exit_flag = PathBuf::new();
    let mut agent_sock_path = PathBuf::new();
    const LEAD_ID: &str = "0199cecf-7000-7000-8000-000000007002";
    const SESSION: &str = "0199cecf-7000-7000-8000-000000007000";

    let Some((f, h_guard)) = start_herdr_with(&herdr_exe, |root, _, _, _, config| {
        brief_log = root.join("brief.log");
        exit_flag = root.join("exit-now");
        let (d, p_inbox, sessions, agent_socket, _, _) =
            setup_herdr_scratch_bus(root, config, LEAD_ID);
        daemon = Some((d, p_inbox));
        agent_sock_path = agent_socket.clone();

        let inbox_socket = root.join("claude.sock");
        let _inbox = std::os::unix::net::UnixListener::bind(&inbox_socket).unwrap();
        let fake_claude = root.join("claude");
        let sleep_bin = find("sleep").unwrap();
        let sh_script = format!(
            r#"#!/bin/sh
set -eu
printf '❯\n? for shortcuts\n'
IFS= read -r register
IFS= read -r stat < /proc/$$/stat
set -- ${{stat##*) }}
printf '{{"pid":%s,"sessionId":"{SESSION}","name":"herdr-e2e-worker","cwd":"%s","kind":"interactive","status":"idle","startedAt":1000,"updatedAt":1000,"procStart":"%s","messagingSocketPath":"{inbox}"}}\n' "$$" "$(pwd -P)" "${{20}}" > '{sessions}/'$$.json
{daemon_bin:?} mcp --agent-sock {agent_socket:?} </dev/null
printf '● READY\n❯\n? for shortcuts\n'
IFS= read -r starter_line
printf '%s\n' "$starter_line" > {brief_log:?}
while [ ! -f {exit_flag:?} ]; do
  {sleep_bin:?} 0.05
done
exit 7
"#,
            SESSION = SESSION,
            inbox = inbox_socket.display(),
            sessions = sessions.display(),
            daemon_bin = daemon_bin,
            agent_socket = agent_socket,
            brief_log = brief_log,
            exit_flag = exit_flag,
            sleep_bin = sleep_bin,
        );
        std::fs::write(&fake_claude, sh_script).unwrap();
        std::fs::set_permissions(&fake_claude, std::fs::Permissions::from_mode(0o700)).unwrap();

        config.programs[0].native = pinned(fake_claude);
        config.startup_timeout_ms = Some(15_000);
        config.programs[0].terminal = Some(TerminalProgram {
            starter: true,
            agy_xmsg_mcp_allow: false,
            arguments: vec![],
            quit_keys: vec![],
        });
        let git_dir = on_path("git").parent().unwrap().to_path_buf();
        config.launch_environment = serde_json::from_value(json!({
            "search_path": [git_dir],
            "pass_env": ["FAKE_TUI_TOKEN"],
        }))
        .unwrap();
    }) else {
        return;
    };

    spawn_via_mcp(
        &daemon_bin,
        &agent_sock_path,
        &f.configuration.paths.lifecycle_socket,
        "herdr-e2e-dispatch",
        "herdr e2e assignment",
    );

    // Must become ready via bus registration (requires worker_pid == child pid, not terminal-exec pid).
    let ready = f.status_until("herdr ready", |s| s["ready"] == true);
    assert_eq!(ready["attach"]["kind"], "herdr", "{ready}");
    assert_eq!(
        ready["attach"]["command"],
        format!("{} session attach {}", herdr_exe.display(), h_guard.session),
        "{ready}"
    );

    // Brief delivered once, containing the assigned team-brief message.
    let wait_brief = Instant::now() + Duration::from_secs(10);
    // The shell creates the file before it writes the line.
    while Instant::now() < wait_brief
        && !std::fs::read_to_string(&brief_log).is_ok_and(|text| text.ends_with('\n'))
    {
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(brief_log.exists(), "starter brief was never delivered");
    let delivered = std::fs::read_to_string(&brief_log).unwrap();
    assert!(
        delivered.contains("xmsg message team-brief-") && delivered.contains(" from "),
        "unexpected brief content: {delivered:?}"
    );

    // Exit with code 7 -> settles cleanly and records exit_status_path.
    std::fs::write(&exit_flag, "1").unwrap();
    let settled = f.status_until("herdr settled", |s| s["state"] == "stopped");
    assert_eq!(
        settled["attention"]["stall"]["reason"], "process_exit",
        "{settled}"
    );
    let exit_codes: Vec<String> = walk(&f.configuration.paths.runtime_root)
        .into_iter()
        .filter(|p| p.file_name().and_then(|n| n.to_str()) == Some("terminal-exit-status"))
        .filter_map(|p| std::fs::read_to_string(p).ok())
        .collect();
    assert!(
        exit_codes.iter().any(|c| c.trim() == "7"),
        "expected exit status 7, got {exit_codes:?}"
    );
    drop(daemon);
}

#[test]
fn herdr_stop_one_teammate_keeps_second_alive() {
    if !cfg!(target_os = "linux") {
        return;
    }
    let Some(herdr_exe) = herdr() else { return };
    let Some((f, _g)) = start_herdr_with(&herdr_exe, |_, _, _, _, config| {
        config.control.defaults[0].resolved.budget.worker_slots = 2;
    }) else {
        return;
    };
    let first = f.dispatch();
    let r2 = f.call(
        "dispatch-2",
        "dispatch",
        json!({"kind":"team","team_id":"team"}),
        json!({"brief":"second"}),
    );
    assert_eq!(r2["receipt"]["authorization"]["state"], "allowed", "{r2}");
    let sid2 = {
        let text = r2.to_string();
        let at = text.find("\"session_id\":\"").expect(&text) + 14;
        text[at..].split('"').next().unwrap().to_owned()
    };
    let until = Instant::now() + Duration::from_secs(20);
    let mut n = 0usize;
    let second = loop {
        n += 1;
        let s = f.call(
            &format!("status-two-{n}"),
            "status",
            json!({"kind":"session","session_id":sid2}),
            json!({"max_events":1,"max_text_bytes":1024}),
        )["status"]
            .clone();
        if s["attach"].is_object() {
            break s;
        }
        if Instant::now() >= until {
            let logs: Vec<_> = walk(&f.configuration.paths.runtime_root)
                .into_iter()
                .filter(|p| p.ends_with("stderr.log"))
                .map(|p| (p.clone(), std::fs::read_to_string(&p).ok()))
                .collect();
            panic!("second never attached: {s}; logs={logs:?}");
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let p1 = first["attach"]["pid"].as_u64().unwrap();
    let p2 = second["attach"]["pid"].as_u64().unwrap();
    assert!(alive(p1) && alive(p2));
    f.stop(json!({}));
    f.status_until("stopped", |s| s["state"] == "stopped");
    assert!(wait_gone(p1), "first teammate survived stop");
    assert!(alive(p2), "stopping first teammate killed second teammate");
    let s2_after = f.call(
        "status-two-after",
        "status",
        json!({"kind":"session","session_id":sid2}),
        json!({"max_events":1,"max_text_bytes":1024}),
    )["status"]
        .clone();
    assert_eq!(s2_after["state"], "working", "{s2_after}");
}

#[test]
fn herdr_managed_codex_compact_e2e() {
    if !cfg!(target_os = "linux") {
        return;
    }
    let Some(herdr_exe) = herdr() else { return };
    let Some(python) = find("python3") else {
        return;
    };
    let daemon_bin = PathBuf::from(
        std::env::var_os("XMSG_EXECUTOR_FIXTURE_DAEMON")
            .expect("run extensions/executor/scripts/check.sh to provide the candidate daemon"),
    );
    let mut daemon: Option<(HerdrScratchDaemon, std::os::unix::net::UnixListener)> = None;
    let mut compact_seen = PathBuf::new();
    let mut agent_sock_path = PathBuf::new();
    let mut node_id = String::new();
    let mut lead_addr = String::new();
    const LEAD_ID: &str = "0199cecf-7000-7000-8000-000000007003";
    const SESSION: &str = "0199cecf-7000-7000-8000-000000007001";

    let Some((f, _h_guard)) = start_herdr_with(&herdr_exe, |root, _, _, _, config| {
        compact_seen = root.join("compact-seen");
        let (d, p_inbox, sessions, agent_socket, node, lead) =
            setup_herdr_scratch_bus(root, config, LEAD_ID);
        daemon = Some((d, p_inbox));
        agent_sock_path = agent_socket.clone();
        node_id = node;
        lead_addr = lead;
        let inbox_socket = root.join("codex.sock");
        let _inbox = std::os::unix::net::UnixListener::bind(&inbox_socket).unwrap();
        let fake_codex = root.join("codex");
        let err_log = root.join("codex-err.log");
        let py_script = format!(
            r#"#!{python}
import base64, hashlib, json, os, socket, struct, subprocess, sys, threading, time, traceback
from pathlib import Path

try:
    args = sys.argv[1:]
    if args and args[0] == "app-server":
        listen = args[args.index("--listen") + 1]
        assert listen.startswith("unix://")
        sock_path = listen[len("unix://"):]
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(sock_path)
        os.chmod(sock_path, 0o600)
        srv.listen(8)

        def recv_frame(conn):
            h = conn.recv(2)
            if len(h) < 2:
                return None
            masked = (h[1] & 0x80) != 0
            ln = h[1] & 0x7f
            if ln == 126:
                ln = struct.unpack("!H", conn.recv(2))[0]
            elif ln == 127:
                ln = struct.unpack("!Q", conn.recv(8))[0]
            mask = conn.recv(4) if masked else b""
            data = bytearray()
            while len(data) < ln:
                chunk = conn.recv(ln - len(data))
                if not chunk:
                    return None
                data.extend(chunk)
            if masked:
                for i in range(len(data)):
                    data[i] ^= mask[i % 4]
            return data.decode()

        def send_frame(conn, obj):
            payload = json.dumps(obj).encode()
            hdr = bytearray([0x81])
            if len(payload) < 126:
                hdr.append(len(payload))
            else:
                hdr.append(126)
                hdr.extend(struct.pack("!H", len(payload)))
            conn.sendall(bytes(hdr) + payload)

        def handle_conn(conn):
            req = b""
            while b"\r\n\r\n" not in req:
                c = conn.recv(1024)
                if not c:
                    break
                req += c
            key = ""
            for line in req.decode(errors="ignore").split("\r\n"):
                if line.lower().startswith("sec-websocket-key:"):
                    key = line.split(":", 1)[1].strip()
            acc = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
            conn.sendall(f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {{acc}}\r\n\r\n".encode())
            while True:
                txt = recv_frame(conn)
                if txt is None:
                    break
                msg = json.loads(txt)
                mid = msg.get("id")
                meth = msg.get("method")
                if meth == "initialize":
                    send_frame(conn, {{"id": mid, "result": {{"userAgent": "fake-codex"}}}})
                elif meth == "thread/list":
                    send_frame(conn, {{"id": mid, "result": {{"data": [{{"id": "thr-herdr-1"}}]}}}})
                elif meth == "thread/turns/list":
                    send_frame(conn, {{"id": mid, "result": {{"data": [{{"id": "turn-0"}}]}}}})
                elif meth == "thread/resume":
                    send_frame(conn, {{"id": mid, "result": {{"thread": {{"id": "thr-herdr-1"}}}}}})
                    send_frame(conn, {{"method": "thread/started", "params": {{"thread": {{"id": "thr-title", "ephemeral": True, "parentThreadId": None, "threadSource": "thread_title"}}}}}})
                elif meth == "thread/start":
                    send_frame(conn, {{"id": mid, "result": {{"thread": {{"id": "thr-herdr-1"}}}}}})
                elif meth == "turn/start":
                    send_frame(conn, {{"id": mid, "result": {{"turn": {{"id": "turn-1"}}}}}})
                    send_frame(conn, {{"method": "turn/completed", "params": {{"threadId": "thr-herdr-1", "turn": {{"id": "turn-1"}}}}}})
                elif meth == "thread/compact/start":
                    Path({compact_seen:?}).write_text("1")
                    send_frame(conn, {{"id": mid, "result": {{}}}})
                    send_frame(conn, {{"method": "turn/started", "params": {{"threadId": "thr-herdr-1", "turn": {{"id": "cmp-t", "items": [], "status": "inProgress"}}}}}})
                    send_frame(conn, {{"method": "item/started", "params": {{"threadId": "thr-herdr-1", "turnId": "cmp-t", "item": {{"id": "cmp-1", "type": "contextCompaction", "startedAtMs": 1798605519619, "completedAtMs": None}}}}}})
                    time.sleep(0.25)
                    send_frame(conn, {{"method": "item/completed", "params": {{"threadId": "thr-herdr-1", "turnId": "cmp-t", "item": {{"id": "cmp-1", "type": "contextCompaction", "startedAtMs": 1798605519619, "completedAtMs": 1798605519900}}}}}})
                    time.sleep(0.25)
                    send_frame(conn, {{"method": "turn/completed", "params": {{"threadId": "thr-herdr-1", "turn": {{"id": "cmp-t", "items": [], "status": "completed"}}}}}})
                elif mid is not None:
                    send_frame(conn, {{"id": mid, "result": {{}}}})

        stat = Path(f"/proc/{{os.getpid()}}/stat").read_text().rsplit(")", 1)[1].split()
        Path({sessions:?}).joinpath(f"{{os.getpid()}}.json").write_text(json.dumps({{
            "pid": os.getpid(),
            "sessionId": {SESSION:?},
            "name": "herdr-codex-worker",
            "cwd": os.getcwd(),
            "kind": "interactive",
            "status": "idle",
            "startedAt": 1000,
            "updatedAt": 1000,
            "procStart": stat[19],
            "messagingSocketPath": {inbox_socket:?},
        }}))
        subprocess.run([{daemon_bin:?}, "mcp", "--agent-sock", {agent_socket:?}], stdin=subprocess.DEVNULL, check=True)
        while True:
            conn, _ = srv.accept()
            threading.Thread(target=handle_conn, args=(conn,), daemon=True).start()
    else:
        print("› Ask Codex to do anything\n? for shortcuts\n", flush=True)
        sys.stdin.readline()
        print("• READY\n› Ask Codex to do anything\n? for shortcuts\n", flush=True)
        while True:
            time.sleep(0.1)
except Exception:
    Path({err_log:?}).write_text(traceback.format_exc())
    raise
"#,
            python = python.display(),
            compact_seen = compact_seen,
            err_log = err_log.to_str().unwrap(),
            sessions = sessions.to_str().unwrap(),
            SESSION = SESSION,
            inbox_socket = inbox_socket.to_str().unwrap(),
            daemon_bin = daemon_bin.to_str().unwrap(),
            agent_socket = agent_socket.to_str().unwrap(),
        );
        std::fs::write(&fake_codex, py_script).unwrap();
        std::fs::set_permissions(&fake_codex, std::fs::Permissions::from_mode(0o700)).unwrap();
        let pin = builtin_pins()
            .unwrap()
            .pins
            .into_iter()
            .find(|p| p.pin.harness == xmsg_executor::protocol::Harness::Codex)
            .unwrap()
            .pin;
        config.programs[0].pin_id = pin.id.clone();
        config.programs[0].native = pinned(fake_codex);
        config.control.profiles[0].harness = xmsg_executor::protocol::Harness::Codex;
        config.control.defaults[0].resolved.harness = xmsg_executor::protocol::Harness::Codex;
        let q = &mut config.control.defaults[0].resolved.qualification;
        q.pin_id = pin.id;
        q.adapter_version = pin.adapter_version;
        q.runtime_version = pin.runtime_version;
        q.protocol_version = pin.protocol_version;
        config.programs[0].terminal = Some(TerminalProgram {
            starter: true,
            agy_xmsg_mcp_allow: false,
            arguments: vec![],
            quit_keys: vec![],
        });
        config.control.compact_codex_enabled = true;
        config.control.defaults[0]
            .lifecycle_verbs
            .push(Verb::Compact);
        let python_dir = python.parent().unwrap().to_path_buf();
        let git_dir = on_path("git").parent().unwrap().to_path_buf();
        config.launch_environment = serde_json::from_value(json!({
            "search_path": [git_dir, python_dir],
            "pass_env": ["FAKE_TUI_TOKEN"],
        }))
        .unwrap();
    }) else {
        return;
    };

    spawn_via_mcp(
        &daemon_bin,
        &agent_sock_path,
        &f.configuration.paths.lifecycle_socket,
        "herdr-codex-dispatch",
        "codex herdr",
    );
    let ready = f.status_until("herdr codex compact supported", |s| {
        s["context"]["compact"]["supported"] == true
    });
    assert_eq!(ready["attach"]["kind"], "herdr", "{ready}");

    let prepared = pane_frame(
        &f,
        json!({
            "session_control": {
                "prepare": {
                    "operation_id": "herdr-compact-1",
                    "action": {
                        "compact": {
                            "execution": {
                                "node": "fixture-host",
                                "session_id": "session-1",
                                "generation": 1,
                                "turn_id": null
                            },
                            "expected_context_epoch": ready["context"]["epoch"],
                            "capability_revision": ready["context"]["compact"]["capability_revision"],
                            "reason": "e2e"
                        }
                    }
                }
            }
        }),
    );
    assert_eq!(prepared["status"], "ok", "{prepared}");
    let approval = prepared["result"]["prepared"].clone();
    assert!(approval.is_object(), "{prepared}");
    let committed = pane_frame(
        &f,
        json!({
            "session_control": { "commit": approval }
        }),
    );
    assert_eq!(committed["status"], "ok", "{committed}");
    assert_eq!(
        committed["result"]["compaction"]["effect"], "submitted",
        "{committed}"
    );
    let wait_cmp = Instant::now() + Duration::from_secs(10);
    while Instant::now() < wait_cmp && !compact_seen.exists() {
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(compact_seen.exists(), "thread/compact/start was not called");
    let compacted = f.status_until("herdr codex compacted", |s| {
        s["context"]["epoch"].as_u64() == Some(2)
    });
    assert_eq!(compacted["context"]["epoch"], 2, "{compacted}");

    f.stop(json!({}));
    let stopped = f.status_until("herdr codex stopped", |s| s["state"] == "stopped");
    assert_eq!(stopped["state"], "stopped", "{stopped}");
    drop(daemon);
}

// A stand-in for herdr: no real herdr runs. It owns the processes it starts and ends them, through
// their Popen handles, when its stdin closes.
const RV_FAKE: &str = r#"#!PYTHON
import json, os, socket, sqlite3, subprocess, sys, threading, time
root = os.path.dirname(os.path.abspath(__file__))
if sys.argv[1] != "rvserve":
    if "status" in sys.argv:
        print(json.dumps({"running": True, "compatible": True, "endpoint_compatible": True, "protocol": 22}))
    sys.exit(0)
sock, journal, mode, HOLD = sys.argv[2], sys.argv[3], sys.argv[4], float(sys.argv[5])
os.makedirs(os.path.dirname(sock), mode=0o700, exist_ok=True)
s = socket.socket(socket.AF_UNIX); s.bind(sock); s.listen(64)
log = open(root + "/rpc.log", "a", buffering=1)
kids = {}
held = threading.Event()
def hold():
    db = sqlite3.connect(journal, isolation_level=None, timeout=60)
    db.execute("BEGIN"); db.execute("SELECT count(*) FROM executions").fetchall()
    log.write("journal held\n"); held.set()
    time.sleep(HOLD); db.execute("ROLLBACK")
def serve(c):
    f = c.makefile("rwb"); q = json.loads(f.readline()); m = q["method"]; p = q["params"]; r = {}
    log.write(m + "\n")
    if m == "workspace.list": r = {"workspaces": [{"workspace_id": "w1", "label": "e2e-ws"}]}
    elif m == "layout.apply":
        if mode == "hang": time.sleep(600)
        k = subprocess.Popen(p["root"]["command"], cwd=p["root"]["cwd"], start_new_session=True, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        i = "w1:p%d" % (len(kids) + 1); kids[i] = k
        if mode == "busy" and len(kids) == 1:
            threading.Thread(target=hold, daemon=True).start(); held.wait()
        r = {"layout": {"root": {"pane_id": i}}}
    elif m == "pane.process_info": r = {"process_info": {"shell_pid": kids[p["pane_id"]].pid}}
    elif m == "pane.close":
        k = kids.get(p["pane_id"])
        if k and k.poll() is None: k.terminate()
    elif m == "tab.list": r = {"tabs": []}
    f.write((json.dumps({"id": "1", "result": r}) + "\n").encode()); f.flush(); c.close()
def loop():
    while True:
        c, _ = s.accept(); threading.Thread(target=serve, args=(c,), daemon=True).start()
threading.Thread(target=loop, daemon=True).start()
def watch():
    while True:
        for k in list(kids.values()): k.poll()
        with open(root + "/live.new", "w") as f: f.write(str(sum(k.returncode is None for k in kids.values())))
        os.replace(root + "/live.new", root + "/live")
        time.sleep(0.1)
threading.Thread(target=watch, daemon=True).start()
sys.stdin.read()
for k in kids.values():
    if k.poll() is None: k.terminate()
time.sleep(0.5)
for k in kids.values():
    if k.poll() is None: k.kill()
"#;

struct RvServer(Child, tempfile::TempDir);
impl Drop for RvServer {
    fn drop(&mut self) {
        drop(self.0.stdin.take());
        let _ = self.0.wait();
    }
}
impl RvServer {
    fn count(&self, method: &str) -> usize {
        std::fs::read_to_string(self.1.path().join("rpc.log"))
            .unwrap_or_default()
            .lines()
            .filter(|l| *l == method)
            .count()
    }
    fn live(&self) -> String {
        std::fs::read_to_string(self.1.path().join("live")).unwrap_or_default()
    }
}

fn rv_start(mode: &str, hold: &str, timeout: u64) -> (Fixture, HerdrServerGuard, RvServer) {
    let scratch = tempfile::Builder::new()
        .prefix("rv-f-")
        .tempdir_in("/tmp")
        .unwrap();
    let fake = scratch.path().join("fake-herdr");
    let py = find("python3").unwrap().canonicalize().unwrap();
    std::fs::write(&fake, RV_FAKE.replace("PYTHON", py.to_str().unwrap())).unwrap();
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut server = None;
    let (f, g) = start_herdr_with(&fake, |_, sock, _, _, c| {
        c.startup_timeout_ms = Some(timeout);
        server = Some(
            Command::new(&fake)
                .arg("rvserve")
                .arg(sock)
                .arg(&c.paths.journal)
                .args([mode, hold])
                .stdin(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let until = Instant::now() + Duration::from_secs(5);
        while !sock.exists() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(20));
        }
    })
    .unwrap();
    let r = f.call(
        "dispatch",
        "dispatch",
        json!({"kind":"team","team_id":"team"}),
        json!({"brief":"x"}),
    );
    assert_eq!(r["receipt"]["authorization"]["state"], "allowed", "{r}");
    (f, g, RvServer(server.unwrap(), scratch))
}

#[test]
fn rv_commit_busy_once_launches_once() {
    let (_f, _g, s) = rv_start("busy", "1.5", 20_000);
    std::thread::sleep(Duration::from_secs(8));
    assert_eq!(s.count("journal held"), 1, "the commit was never blocked");
    assert_eq!(
        s.count("layout.apply"),
        1,
        "one admitted launch applied the layout more than once"
    );
}

#[test]
fn rv_commit_failure_leaves_no_teammate() {
    let (_f, _g, s) = rv_start("busy", "12", 6_000);
    std::thread::sleep(Duration::from_secs(16));
    let until = Instant::now() + Duration::from_secs(20);
    while s.live() != "0" && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(s.count("journal held"), 1, "the commit was never blocked");
    assert_eq!(s.live(), "0", "teammate left alive after commit failure");
}

#[test]
fn rv_hung_layout_apply_does_not_block_other_calls() {
    let (f, _g, s) = rv_start("hang", "0", 20_000);
    let until = Instant::now() + Duration::from_secs(10);
    while s.count("layout.apply") == 0 && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(50));
    }
    let t = Instant::now();
    for n in 0.. {
        let out = f.call_once(&json!({"request":{"version":1,"request_id":format!("rv-w-{n}"),"verb":"dispatch","target":{"kind":"team","team_id":"team"},"args":{"brief":"y"}}}));
        let so = String::from_utf8_lossy(&out.stdout).into_owned();
        if out.status.success() && so.contains("receipt") || t.elapsed() > Duration::from_secs(25) {
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    assert!(
        t.elapsed() < Duration::from_secs(3),
        "journal writers blocked {:?}",
        t.elapsed()
    );
}

#[test]
fn rv_control_quiet_journal_launches_once() {
    let (f, _g, s) = rv_start("none", "0", 20_000);
    let st = f.status_until("attach", |s| s["attach"].is_object());
    assert_eq!(s.count("layout.apply"), 1, "{st}");
}
