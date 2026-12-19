use std::io::{self, ErrorKind};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::time::Duration;

#[cfg(test)]
std::thread_local! {
    pub static FORCE_SHUTDOWN_ENOTCONN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    pub static FORCE_TIMEOUT_EINVAL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

pub fn is_closed_peer_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        ErrorKind::InvalidInput
            | ErrorKind::NotConnected
            | ErrorKind::ConnectionReset
            | ErrorKind::BrokenPipe
    )
}

fn check_shutdown_result(res: io::Result<()>) {
    match res {
        Ok(()) => {}
        Err(err) if is_closed_peer_error(&err) => {}
        Err(err) => panic!("unexpected socket shutdown error: {err}"),
    }
}

pub fn shutdown_quietly(stream: &UnixStream, how: Shutdown) {
    #[cfg(test)]
    if FORCE_SHUTDOWN_ENOTCONN.with(|flag| flag.get()) {
        check_shutdown_result(Err(io::Error::from_raw_os_error(libc::ENOTCONN)));
        return;
    }
    check_shutdown_result(stream.shutdown(how));
}

pub fn set_read_timeout_or_closed(stream: &UnixStream, timeout: Duration) {
    #[cfg(test)]
    if FORCE_TIMEOUT_EINVAL.with(|flag| flag.get()) {
        let err = io::Error::from_raw_os_error(libc::EINVAL);
        if is_closed_peer_error(&err) {
            let _ = stream.set_nonblocking(true);
            return;
        }
    }
    match stream.set_read_timeout(Some(timeout)) {
        Ok(()) => {}
        Err(err) if is_closed_peer_error(&err) => {
            let _ = stream.set_nonblocking(true);
        }
        Err(err) => panic!("unexpected set_read_timeout error: {err}"),
    }
}

pub fn set_write_timeout_or_closed(stream: &UnixStream, timeout: Duration) {
    match stream.set_write_timeout(Some(timeout)) {
        Ok(()) => {}
        Err(err) if is_closed_peer_error(&err) => {
            let _ = stream.set_nonblocking(true);
        }
        Err(err) => panic!("unexpected set_write_timeout error: {err}"),
    }
}

#[cfg(any(feature = "daemon", feature = "client"))]
pub async fn shutdown_async_quietly<S: tokio::io::AsyncWrite + Unpin>(stream: &mut S) {
    use tokio::io::AsyncWriteExt;

    #[cfg(test)]
    if FORCE_SHUTDOWN_ENOTCONN.with(|flag| flag.get()) {
        check_shutdown_result(Err(io::Error::from_raw_os_error(libc::ENOTCONN)));
        return;
    }
    check_shutdown_result(stream.shutdown().await);
}
