use std::io::{self, ErrorKind};
use std::os::unix::net::UnixStream;
use std::time::Duration;

pub fn is_closed_peer_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        ErrorKind::InvalidInput
            | ErrorKind::NotConnected
            | ErrorKind::ConnectionReset
            | ErrorKind::BrokenPipe
    )
}

pub fn set_read_timeout_or_closed(stream: &UnixStream, timeout: Duration) {
    match stream.set_read_timeout(Some(timeout)) {
        Ok(()) => {}
        Err(err) if is_closed_peer_error(&err) => {
            let _ = stream.set_nonblocking(true);
        }
        Err(err) => panic!("unexpected set_read_timeout error: {err}"),
    }
}
