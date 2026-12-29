//! Retry only connection establishment. No application frame has been sent here.
use std::{
    io,
    os::unix::net::UnixStream,
    path::Path,
    time::{Duration, Instant},
};

pub(crate) fn interrupted(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::NotFound
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::NotConnected
            | io::ErrorKind::UnexpectedEof
            | io::ErrorKind::TimedOut
            | io::ErrorKind::WouldBlock
            | io::ErrorKind::Interrupted
    )
}

pub(crate) fn connect_within(path: &Path, deadline: Instant) -> io::Result<UnixStream> {
    let address = socket2::SockAddr::unix(path)?;
    let socket = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)?;
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining < Duration::from_micros(1) {
        return Err(io::ErrorKind::TimedOut.into());
    }
    socket.set_write_timeout(Some(remaining.min(Duration::from_secs(5))))?;
    socket.connect(&address)?;
    Ok(socket.into())
}

pub(crate) fn connect(path: &Path, deadline: Instant, retry: bool) -> io::Result<UnixStream> {
    connect_with(path, deadline, retry, std::thread::sleep)
}

fn connect_with(
    path: &Path,
    deadline: Instant,
    retry: bool,
    mut pause: impl FnMut(Duration),
) -> io::Result<UnixStream> {
    let mut backoff =
        crate::backoff::Backoff::new(Duration::from_millis(50), Duration::from_millis(500));
    loop {
        if let Some(parent) = path.parent() {
            super::ensure_secure_socket_dir(parent, super::current_uid())
                .map_err(|e| io::Error::other(format!("insecure agent socket directory: {e}")))?;
        }
        match connect_within(path, deadline) {
            Ok(stream) => return Ok(stream),
            Err(error) if retry && interrupted(&error) => {
                let delay = backoff.delay();
                if delay >= deadline.saturating_duration_since(Instant::now()) {
                    return Err(error);
                }
                tracing::debug!("retrying agent connection before submission");
                pause(delay);
            }
            Err(error) => return Err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::{fs::PermissionsExt, net::UnixListener};
    #[test]
    fn transient_connect_reopens_the_path_and_permanent_errors_do_not_retry() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let sock = dir.path().join("agent.sock");
        let mut listener = None;
        let deadline = Instant::now() + Duration::from_secs(10);
        let stream = connect_with(&sock, deadline, true, |delay| {
            assert!(listener.is_none());
            assert!((Duration::from_millis(25)..=Duration::from_millis(50)).contains(&delay));
            listener = Some(UnixListener::bind(&sock).unwrap());
        })
        .unwrap();
        assert!(listener.is_some());
        drop(stream);
        assert!(!interrupted(&io::ErrorKind::PermissionDenied.into()));
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(connect_with(&sock, deadline, true, |_| panic!("retried insecure path")).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn non_retrying_connect_waits_for_full_backlog_drain_within_deadline() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let sock_path = dir.path().join("agent.sock");
        let listener =
            socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None).unwrap();
        listener
            .bind(&socket2::SockAddr::unix(&sock_path).unwrap())
            .unwrap();
        listener.listen(1).unwrap();

        let mut held = Vec::new();
        for _ in 0..64 {
            let c =
                socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None).unwrap();
            c.set_nonblocking(true).unwrap();
            match c.connect(&socket2::SockAddr::unix(&sock_path).unwrap()) {
                Ok(()) => held.push(c),
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || matches!(
                            e.raw_os_error(),
                            Some(libc::EINPROGRESS) | Some(libc::EAGAIN)
                        ) =>
                {
                    break;
                }
                Err(e) => panic!("unexpected connect error while filling backlog: {e}"),
            }
        }

        let (tx, rx) = std::sync::mpsc::channel();
        let drainer = std::thread::spawn(move || {
            // Wait until the connector thread is about to call connect(), then give it a moment
            // to enter connect() before draining one slot from the backlog.
            let _ = rx.recv();
            std::thread::sleep(Duration::from_millis(50));
            let _ = listener.accept();
            // Keep listener and accepted stream alive until test finishes.
            listener
        });

        let deadline = Instant::now() + Duration::from_secs(5);
        tx.send(()).unwrap();
        let stream = connect(&sock_path, deadline, false)
            .expect("connect with retry=false must wait for backlog drain within deadline");
        drop(stream);
        drop(held);
        let _listener = drainer.join().unwrap();
    }
}
