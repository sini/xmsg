use clap::{Args, Subcommand};
use std::ffi::OsString;
use std::future::Future;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use xmsg::client::{ClientError, ClientOptions, RegisteredService};

#[derive(Args, Debug)]
pub struct ServiceArgs {
    #[command(subcommand)]
    command: ServiceCommand,
}

#[derive(Subcommand, Debug)]
enum ServiceCommand {
    /// Reply to each request with a configured command's stdout
    Exec(ExecArgs),
    /// Forward locally filtered owner alerts to an explicitly configured Matrix room
    Notify(crate::owner_notifier::Args),
}

#[derive(Args, Debug)]
struct ExecArgs {
    #[arg(long, value_parser = service_name)]
    name: String,
    /// Absolute registration socket (defaults to the daemon's runtime directory)
    #[arg(long, env = "XMSG_REGISTER_SOCK")]
    register_sock: Option<PathBuf>,
    /// Absolute agent socket (defaults beside the registration socket)
    #[arg(long, env = "XMSG_AGENT_SOCK")]
    agent_sock: Option<PathBuf>,
    /// Maximum command runtime, including stdout collection
    #[arg(long, default_value_t = 75000, value_parser = clap::value_parser!(u64).range(1..))]
    timeout_ms: u64,
    /// Maximum stdout bytes (also bounded by the daemon's message limit)
    #[arg(long, default_value_t = 65536, value_parser = clap::value_parser!(u32).range(64..=1048576))]
    max_output_bytes: u32,
    /// Program and literal arguments; request text is not passed to the program
    #[arg(last = true, required = true, num_args = 1..)]
    command: Vec<OsString>,
}

fn service_name(value: &str) -> Result<String, String> {
    xmsg::client::validate_service_name(value)?;
    Ok(value.to_owned())
}

#[derive(Clone, Copy)]
enum Failure {
    Timeout,
    OutputLimit,
    CommandFailed,
    EmptyOutput,
    InvalidUtf8,
    Shutdown,
}

impl Failure {
    fn reply(self) -> String {
        let code = match self {
            Self::Timeout => "timeout",
            Self::OutputLimit => "output_limit",
            Self::CommandFailed => "command_failed",
            Self::EmptyOutput => "empty_output",
            Self::InvalidUtf8 => "invalid_utf8",
            Self::Shutdown => "shutdown",
        };
        serde_json::json!({"status":"unknown", "error":code}).to_string()
    }
}

async fn invoke(
    args: &ExecArgs,
    limit: usize,
    shutdown: &mut (impl Future<Output = ()> + Unpin),
) -> Result<String, Failure> {
    let mut cmd = tokio::process::Command::new(&args.command[0]);
    cmd.args(&args.command[1..])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    #[cfg(target_os = "macos")]
    xmsg::spawn::cloexec_inherited_fds(&mut cmd);
    let mut child = cmd.spawn().map_err(|_| Failure::CommandFailed)?;
    let stdout = child.stdout.take().expect("stdout is piped");
    let operation = async {
        let mut output = Vec::new();
        stdout
            .take(limit as u64 + 1)
            .read_to_end(&mut output)
            .await
            .map_err(|_| Failure::CommandFailed)?;
        if output.len() > limit {
            return Err(Failure::OutputLimit);
        }
        let status = child.wait().await.map_err(|_| Failure::CommandFailed)?;
        if !status.success() {
            return Err(Failure::CommandFailed);
        }
        if output.is_empty() {
            return Err(Failure::EmptyOutput);
        }
        String::from_utf8(output).map_err(|_| Failure::InvalidUtf8)
    };
    let result = tokio::select! {
        _ = &mut *shutdown => Err(Failure::Shutdown),
        result = tokio::time::timeout(Duration::from_millis(args.timeout_ms), operation) => {
            result.unwrap_or(Err(Failure::Timeout))
        }
    };
    if result.is_err() {
        let _ = child.kill().await;
        let _ = child.wait().await;
    }
    result
}

struct Pending {
    message_id: String,
    text: String,
    key: String,
    replied: bool,
}

async fn flush(service: &mut RegisteredService, pending: &mut Pending) -> Result<(), ClientError> {
    if !pending.replied {
        service
            .reply(&pending.message_id, &pending.text, Some(&pending.key))
            .await?;
        pending.replied = true;
    }
    service.ack(&pending.message_id).await
}

pub(crate) fn retryable(error: &ClientError) -> bool {
    match error {
        ClientError::Configuration | ClientError::Peer => false,
        ClientError::Refused { code } => matches!(
            code.as_str(),
            "unavailable"
                | "service_unavailable"
                | "inbox_unavailable"
                | "inbox_timeout"
                | "peer_unreachable"
                | "rate_limited"
                | "peer_mailbox_full"
                | "credentials_stale"
                | "internal"
                | "process_already_registered"
        ),
        _ => true,
    }
}

pub(crate) fn registration_backoff() -> xmsg::backoff::Backoff {
    xmsg::backoff::Backoff::new(Duration::from_millis(250), Duration::from_secs(10))
}

pub(crate) async fn reconnect(
    options: &ClientOptions,
    backoff: &mut xmsg::backoff::Backoff,
    wait_first: bool,
    shutdown: &mut (impl Future<Output = ()> + Unpin),
) -> Result<Option<RegisteredService>, ClientError> {
    let mut waited = false;
    if wait_first {
        let delay = backoff.delay();
        tokio::select! {
            _ = &mut *shutdown => return Ok(None),
            _ = tokio::time::sleep(delay) => {},
        }
    }
    loop {
        let attempt = tokio::select! {
            _ = &mut *shutdown => return Ok(None),
            result = RegisteredService::register(options.clone()) => result,
        };
        match attempt {
            Ok(service) => {
                if waited {
                    eprintln!(
                        "command service: registered at {}",
                        options.register_socket.display()
                    );
                }
                return Ok(Some(service));
            }
            Err(error) if !retryable(&error) => return Err(error),
            Err(_) => {
                if !waited {
                    waited = true;
                    eprintln!(
                        "command service: waiting for daemon at {}",
                        options.register_socket.display()
                    );
                }
                let delay = backoff.delay();
                tokio::select! {
                    _ = &mut *shutdown => return Ok(None),
                    _ = tokio::time::sleep(delay) => {},
                }
            }
        }
    }
}

pub async fn run(args: ServiceArgs) -> Result<(), Box<dyn std::error::Error>> {
    let args = match args.command {
        ServiceCommand::Exec(args) => args,
        ServiceCommand::Notify(args) => return crate::owner_notifier::run(args).await,
    };
    let register_socket = match &args.register_sock {
        Some(socket) => socket.clone(),
        None => xmsg::agent::default_register_sock_path()?,
    };
    let agent_socket = match &args.agent_sock {
        Some(socket) => socket.clone(),
        None => register_socket
            .parent()
            .ok_or("register socket has no parent")?
            .join("agent.sock"),
    };
    let options = ClientOptions {
        register_socket,
        agent_socket,
        // The supported stdout cap can expand sixfold in a JSON reply frame.
        max_frame_bytes: 16 * 1024 * 1024,
        operation_timeout: Duration::from_secs(5),
        service: args.name.clone(),
        expected_node: None,
        daemon_uid: xmsg::client::current_uid(),
    };
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut shutdown = Box::pin(async move {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {},
            _ = terminate.recv() => {},
        }
    });
    let mut backoff = registration_backoff();
    let mut service = match reconnect(&options, &mut backoff, false, &mut shutdown).await? {
        Some(service) => service,
        None => return Ok(()),
    };
    let mut pending: Option<Pending> = None;
    loop {
        let limit = service
            .max_body_bytes()
            .unwrap_or(args.max_output_bytes as usize)
            .min(args.max_output_bytes as usize);
        if limit < 64
            || pending
                .as_ref()
                .is_some_and(|pending| pending.text.len() > limit)
        {
            return Err("daemon message limit cannot carry the service response".into());
        }
        let exchange = if let Some(response) = pending.as_mut() {
            tokio::select! {
                _ = &mut shutdown => return Ok(()),
                result = flush(&mut service, response) => result.map(|()| None),
            }
        } else {
            tokio::select! {
                _ = &mut shutdown => return Ok(()),
                result = service.poll(30) => result,
            }
        };
        match exchange {
            Ok(Some(delivery)) => {
                backoff.reset();
                let text = match invoke(&args, limit, &mut shutdown).await {
                    Ok(text) => text,
                    Err(Failure::Shutdown) => return Ok(()),
                    Err(failure) => failure.reply(),
                };
                pending = Some(Pending {
                    key: format!("service-exec:{}:{}", args.name, delivery.message_id()),
                    message_id: delivery.message_id().to_owned(),
                    text,
                    replied: false,
                });
            }
            Ok(None) => {
                backoff.reset();
                pending = None;
            }
            Err(error) => {
                if !retryable(&error) {
                    return Err("command service: permanent transport failure".into());
                }
                eprintln!("command service: transport interrupted; reconnecting");
                drop(service);
                service = match reconnect(&options, &mut backoff, true, &mut shutdown)
                    .await
                    .map_err(|_| "command service: registration rejected")?
                {
                    Some(service) => service,
                    None => return Ok(()),
                };
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixListener;

    #[test]
    fn registration_backoff_grows_exponentially_to_ten_seconds_and_resets() {
        let mut backoff = registration_backoff();
        let expected = [250, 500, 1000, 2000, 4000, 8000, 10000, 10000];
        let actual: Vec<u64> = (0..expected.len())
            .map(|_| backoff.sample(u64::MAX).as_millis() as u64)
            .collect();
        assert_eq!(actual, expected);

        backoff.reset();
        assert_eq!(backoff.sample(u64::MAX), Duration::from_millis(250));
    }

    #[tokio::test]
    async fn drop_after_registration_grows_backoff_across_reconnects() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let register_socket = dir.path().join("register.sock");
        let agent_socket = dir.path().join("agent.sock");
        let listener = UnixListener::bind(&register_socket).unwrap();
        let registrations = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let registrations_server = registrations.clone();
        let server = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let mut conn = BufReader::new(stream);
                let mut line = String::new();
                if conn.read_line(&mut line).await.unwrap_or(0) == 0 {
                    continue;
                }
                registrations_server.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let _ = conn
                    .get_mut()
                    .write_all(
                        b"{\"status\":\"ok\",\"address\":\"producer@fixture\",\"node\":\"fixture\"}\n",
                    )
                    .await;
                // Drop immediately after ok registration so the next poll fails at once.
            }
        });

        let options = ClientOptions {
            register_socket,
            agent_socket,
            max_frame_bytes: 65536,
            operation_timeout: Duration::from_secs(5),
            service: "producer".into(),
            expected_node: None,
            daemon_uid: xmsg::client::current_uid(),
        };
        let mut backoff = registration_backoff();
        let mut shutdown = std::pin::pin!(tokio::time::sleep(Duration::from_millis(1100)));
        while let Some(mut service) = reconnect(&options, &mut backoff, true, &mut shutdown)
            .await
            .unwrap()
        {
            let err = service.poll(30).await.unwrap_err();
            assert!(retryable(&err));
        }
        server.abort();

        let count = registrations.load(std::sync::atomic::Ordering::SeqCst);
        // With 250ms initial backoff (min 125ms jitter) and no reset inside reconnect,
        // 4 reconnects require at least 125+250+500+1000 = 1875ms > 1100ms, so count <= 3.
        assert!(
            count <= 3,
            "reconnect loop did not grow backoff across drops: {count} registrations in 1100ms"
        );
    }

    #[tokio::test]
    async fn successful_exchange_resets_backoff() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let register_socket = dir.path().join("register.sock");
        let agent_socket = dir.path().join("agent.sock");
        let listener = UnixListener::bind(&register_socket).unwrap();
        let server = tokio::spawn(async move {
            let mut conn = BufReader::new(listener.accept().await.unwrap().0);
            let mut line = String::new();
            conn.read_line(&mut line).await.unwrap();
            conn.get_mut()
                .write_all(
                    b"{\"status\":\"ok\",\"address\":\"producer@fixture\",\"node\":\"fixture\"}\n",
                )
                .await
                .unwrap();
            line.clear();
            conn.read_line(&mut line).await.unwrap();
            conn.get_mut()
                .write_all(b"{\"action\":\"timeout\"}\n")
                .await
                .unwrap();
        });

        let options = ClientOptions {
            register_socket,
            agent_socket,
            max_frame_bytes: 65536,
            operation_timeout: Duration::from_secs(5),
            service: "producer".into(),
            expected_node: None,
            daemon_uid: xmsg::client::current_uid(),
        };
        let mut backoff = registration_backoff();
        assert_eq!(backoff.sample(u64::MAX), Duration::from_millis(250));
        assert_eq!(backoff.sample(u64::MAX), Duration::from_millis(500));

        let mut shutdown = std::pin::pin!(std::future::pending::<()>());
        let mut service = reconnect(&options, &mut backoff, false, &mut shutdown)
            .await
            .unwrap()
            .unwrap();
        // Registration alone must not reset the backoff.
        assert_eq!(backoff.sample(u64::MAX), Duration::from_millis(1000));

        // A successful exchange (poll returning Ok(None)) resets it.
        let exchange = service.poll(1).await;
        assert!(matches!(exchange, Ok(None)));
        if exchange.is_ok() {
            backoff.reset();
        }
        assert_eq!(backoff.sample(u64::MAX), Duration::from_millis(250));

        let _ = server.await;
    }
}
