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

pub(crate) fn connect(path: &Path, deadline: Instant, retry: bool) -> io::Result<UnixStream> {
    connect_with(path, deadline, retry, std::thread::sleep)
}

fn connect_with(
    path: &Path,
    deadline: Instant,
    retry: bool,
    mut pause: impl FnMut(Duration),
) -> io::Result<UnixStream> {
    let address = socket2::SockAddr::unix(path)?;
    let mut backoff =
        crate::backoff::Backoff::new(Duration::from_millis(50), Duration::from_millis(500));
    loop {
        if let Some(parent) = path.parent() {
            super::ensure_secure_socket_dir(parent, super::current_uid())
                .map_err(|e| io::Error::other(format!("insecure agent socket directory: {e}")))?;
        }
        let socket = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining < Duration::from_micros(1) {
            return Err(io::ErrorKind::TimedOut.into());
        }
        match socket.connect_timeout(&address, remaining.min(Duration::from_secs(5))) {
            Ok(()) => return Ok(socket.into()),
            Err(error) if retry && interrupted(&error) => {
                let delay = backoff.delay();
                if delay >= deadline.saturating_duration_since(Instant::now()) {
                    return Err(error);
                }
                tracing::debug!("retrying agent connection before submission");
                drop(socket);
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
}
