use super::{TerminalExec, TERMINAL_ENV};
use crate::{control::ErrorCode, supervisor::SupervisorError};
use serde::{Deserialize, Serialize};
use std::{
    fs::OpenOptions,
    io::{ErrorKind, Write},
    os::unix::{fs::OpenOptionsExt, net::UnixStream},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

const RECORD: &str = "codex-backend.json";

#[derive(Serialize, Deserialize)]
struct BackendIdentity {
    pid: u32,
    start: u64,
    boot: String,
    nonce: String,
}

impl BackendIdentity {
    fn current(pid: u32, nonce: String) -> Result<Self, SupervisorError> {
        Ok(Self {
            pid,
            start: crate::supervisor::process_start(pid).ok_or(SupervisorError::Unknown)?,
            boot: crate::supervisor::launch_boot_id().ok_or(SupervisorError::Unknown)?,
            nonce,
        })
    }

    fn is_live(&self, nonce: &str) -> bool {
        self.nonce == nonce
            && crate::supervisor::launch_boot_id().as_deref() == Some(&self.boot)
            && crate::supervisor::process_start(self.pid) == Some(self.start)
    }
}

pub(super) fn backend_pid(directory: &Path, nonce: &str) -> Option<u32> {
    let bytes = crate::runtime_config::private_bytes(&directory.join(RECORD), 4096).ok()?;
    let identity: BackendIdentity = serde_json::from_slice(&bytes).ok()?;
    identity.is_live(nonce).then_some(identity.pid)
}

struct OwnedChild(Child);

impl OwnedChild {
    fn stop(&mut self) -> Result<(), SupervisorError> {
        if self.0.try_wait()?.is_some() {
            return Ok(());
        }
        let pid = i32::try_from(self.0.id()).map_err(|_| SupervisorError::Unknown)?;
        if unsafe { libc::kill(pid, libc::SIGTERM) } != 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) {
                return Err(error.into());
            }
        }
        let deadline = Instant::now() + Duration::from_millis(500);
        while self.0.try_wait()?.is_none() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok(())
    }
}

impl Drop for OwnedChild {
    fn drop(&mut self) {
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            let _ = self.0.kill();
        }
        let _ = self.0.wait();
    }
}

fn codex_config_overrides(arguments: &[String]) -> Vec<&str> {
    let mut overrides = Vec::new();
    let mut i = 0;
    while i + 1 < arguments.len() {
        if arguments[i] == "-c" || arguments[i] == "--config" {
            overrides.push("-c");
            overrides.push(arguments[i + 1].as_str());
            i += 2;
        } else {
            i += 1;
        }
    }
    overrides
}

fn pinned_socket(directory: &Path) -> Result<PathBuf, SupervisorError> {
    let candidate = directory.join("codex.sock");
    let socket = crate::unix::private_parent(&candidate, xmsg::client::current_uid())?;
    crate::supervisor::validate_socket_path(&socket)?;
    match socket.symlink_metadata() {
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(socket),
        _ => Err(SupervisorError::Directory),
    }
}

pub(super) fn run(
    handoff: TerminalExec,
    directory: &Path,
    timeout_ms: u64,
) -> Result<i32, SupervisorError> {
    let nonce = handoff
        .environment
        .iter()
        .find_map(|(name, value)| (name == "XMSG_EXECUTOR_LAUNCH").then_some(value))
        .filter(|nonce| xmsg::client::valid_executor_launch_nonce(nonce))
        .ok_or(SupervisorError::Protocol)?;
    let socket = pinned_socket(directory)?;
    let listen = format!(
        "unix://{}",
        socket.to_str().ok_or(SupervisorError::Directory)?
    );

    let mut backend = Command::new(&handoff.program.path);
    backend
        .env_clear()
        .envs(handoff.environment.iter().cloned())
        .env(xmsg::client::MANAGED_CONTROL_SOCKET_ENV, &socket)
        .args(["app-server", "--listen", &listen])
        .args(codex_config_overrides(&handoff.arguments))
        .current_dir(&handoff.workspace)
        .stdin(Stdio::null())
        .stdout(Stdio::null());
    let mut backend = OwnedChild(backend.spawn()?);
    let identity = BackendIdentity::current(backend.0.id(), nonce.clone())?;
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    loop {
        if let Ok(stream) = UnixStream::connect(&socket) {
            let peer = crate::unix::peer(&stream)?;
            if peer.uid != xmsg::client::current_uid()
                || peer.pid != Some(identity.pid)
                || !identity.is_live(nonce)
            {
                return Err(ErrorCode::PeerUid.into());
            }
            break;
        }
        if backend.0.try_wait()?.is_some() || Instant::now() >= deadline {
            return Err(SupervisorError::BackendUnavailable);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let mut record = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(directory.join(RECORD))?;
    record.write_all(&serde_json::to_vec(&identity).map_err(std::io::Error::other)?)?;

    let mut tui = Command::new(&handoff.program.path);
    tui.env_clear().envs(handoff.environment);
    for name in TERMINAL_ENV {
        if let Some(value) = std::env::var_os(name) {
            tui.env(name, value);
        }
    }
    tui.args(["--remote", &listen])
        .args(handoff.arguments.iter().filter(|arg| *arg != "--no-daemon"))
        .current_dir(handoff.workspace);
    let mut tui = OwnedChild(tui.spawn()?);
    loop {
        if let Some(status) = tui.0.try_wait()? {
            backend.stop()?;
            return Ok(status.code().unwrap_or(1));
        }
        if backend.0.try_wait()?.is_some() {
            return Err(SupervisorError::BackendUnavailable);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn managed_backends_share_home_and_stop_independently() {
        let dir = tempfile::Builder::new()
            .prefix("mcb-")
            .tempdir_in("/tmp")
            .unwrap();
        let home = dir.path().join("home");
        std::fs::create_dir(&home).unwrap();
        let fake_codex = dir.path().join("codex");
        let python = Command::new("python3")
            .args(["-c", "import sys; print(sys.executable)"])
            .output()
            .unwrap();
        assert!(python.status.success());
        let python = String::from_utf8(python.stdout).unwrap();
        std::fs::write(
            &fake_codex,
            format!(
                "#!{}\n{}",
                python.trim(),
                include_str!("../../tests/support/managed-codex-fixture.py")
            ),
        )
        .unwrap();
        std::fs::set_permissions(&fake_codex, std::fs::Permissions::from_mode(0o700)).unwrap();

        let launch = |name: &str, mode: &str, nonce: &str| {
            let workspace = dir.path().canonicalize().unwrap().join(name);
            std::fs::create_dir(&workspace).unwrap();
            std::fs::set_permissions(&workspace, std::fs::Permissions::from_mode(0o700)).unwrap();
            let handoff = TerminalExec {
                program: crate::runtime_config::PinnedExecutable {
                    path: fake_codex.clone(),
                    sha256: String::new(),
                },
                arguments: vec!["--no-daemon".into(), "--sandbox".into(), mode.into()],
                workspace: workspace.clone(),
                environment: vec![
                    ("PATH".into(), std::env::var("PATH").unwrap()),
                    ("HOME".into(), home.to_str().unwrap().into()),
                    ("CODEX_HOME".into(), home.to_str().unwrap().into()),
                    ("XMSG_EXECUTOR_LAUNCH".into(), nonce.into()),
                ],
                managed_codex_timeout_ms: Some(3000),
            };
            let thread_directory = workspace.clone();
            (
                workspace,
                std::thread::spawn(move || run(handoff, &thread_directory, 3000)),
            )
        };
        let nonce_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let nonce_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let (a, run_a) = launch("worker-a", "workspace-write", nonce_a);
        let (b, run_b) = launch("worker-b", "read-only", nonce_b);
        let deadline = Instant::now() + Duration::from_secs(5);
        while !(a.join("policy").exists() && b.join("policy").exists()) {
            if run_a.is_finished() || run_b.is_finished() || Instant::now() >= deadline {
                std::fs::write(a.join("exit"), []).unwrap();
                std::fs::write(b.join("exit"), []).unwrap();
                panic!(
                    "both TUIs must attach: A={:?}, B={:?}",
                    run_a.join(),
                    run_b.join()
                );
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(
            std::fs::read_to_string(a.join("policy")).unwrap(),
            "workspace-write"
        );
        assert_eq!(
            std::fs::read_to_string(b.join("policy")).unwrap(),
            "read-only"
        );
        let pid_a = backend_pid(&a, nonce_a).unwrap();
        let pid_b = backend_pid(&b, nonce_b).unwrap();
        assert_ne!(pid_a, pid_b);
        assert_eq!(backend_pid(&a, nonce_b), None);

        std::fs::write(a.join("exit"), []).unwrap();
        assert_eq!(run_a.join().unwrap().unwrap(), 0);
        assert_eq!(backend_pid(&a, nonce_a), None);
        assert_eq!(backend_pid(&b, nonce_b), Some(pid_b));

        std::fs::write(b.join("exit"), []).unwrap();
        assert_eq!(run_b.join().unwrap().unwrap(), 0);
        assert_eq!(backend_pid(&b, nonce_b), None);
    }

    #[test]
    fn codex_config_overrides_extracts_mcp_env_flags_only() {
        let args = vec![
            "--no-daemon".to_owned(),
            "-c".to_owned(),
            r#"mcp_servers.xmsg.env.XMSG_AGENT_SOCK="/pilot/agent.sock""#.to_owned(),
            "--sandbox".to_owned(),
            "workspace-write".to_owned(),
            "--config".to_owned(),
            r#"mcp_servers.xmsg.env.XMSG_REGISTER_SOCK="/pilot/register.sock""#.to_owned(),
        ];
        assert_eq!(
            codex_config_overrides(&args),
            vec![
                "-c",
                r#"mcp_servers.xmsg.env.XMSG_AGENT_SOCK="/pilot/agent.sock""#,
                "-c",
                r#"mcp_servers.xmsg.env.XMSG_REGISTER_SOCK="/pilot/register.sock""#,
            ]
        );
    }
}
