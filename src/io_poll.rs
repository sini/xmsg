use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};
use std::time::{Duration, Instant};

pub(crate) fn poll_ready(fd: BorrowedFd<'_>, event: i16, deadline: Instant) -> io::Result<()> {
    loop {
        let Some(left) = remaining(deadline) else {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "exchange deadline"));
        };
        let wait = i32::try_from(left.as_millis().saturating_add(1).min(i32::MAX as u128))
            .unwrap_or(i32::MAX);
        let mut pfd = libc::pollfd {
            fd: fd.as_raw_fd(),
            events: event,
            revents: 0,
        };
        let ready = unsafe { libc::poll(&mut pfd, 1, wait) };
        if ready > 0 {
            return Ok(());
        }
        if ready < 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }
}

fn remaining(deadline: Instant) -> Option<Duration> {
    let duration = deadline.checked_duration_since(Instant::now())?;
    (!duration.is_zero()).then_some(duration)
}

#[cfg(test)]
thread_local! {
    static FORCE_ACCEPTED_NONBLOCKING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
pub(crate) fn with_forced_nonblocking_accept<T>(f: impl FnOnce() -> T) -> T {
    FORCE_ACCEPTED_NONBLOCKING.with(|flag| {
        let previous = flag.replace(true);
        struct Reset<'a>(&'a std::cell::Cell<bool>, bool);
        impl Drop for Reset<'_> {
            fn drop(&mut self) {
                self.0.set(self.1);
            }
        }
        let _reset = Reset(flag, previous);
        f()
    })
}

/// Accepts a connection from `listener` and clears `O_NONBLOCK` on the accepted stream.
/// On macOS/BSD, accepted sockets inherit `O_NONBLOCK` from a nonblocking listener.
pub fn accept_blocking(
    listener: &std::os::unix::net::UnixListener,
) -> io::Result<std::os::unix::net::UnixStream> {
    let (stream, _) = listener.accept()?;
    #[cfg(test)]
    if FORCE_ACCEPTED_NONBLOCKING.with(std::cell::Cell::get) {
        stream.set_nonblocking(true)?;
    }
    stream.set_nonblocking(false)?;
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::{UnixListener, UnixStream};

    #[test]
    fn accept_blocking_clears_inherited_nonblocking_flag_for_delayed_writes() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("accept-blocking.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        listener.set_nonblocking(true).unwrap();

        let client = std::thread::spawn(move || {
            let mut stream = UnixStream::connect(&sock).unwrap();
            std::thread::sleep(Duration::from_millis(50));
            stream.write_all(b"hello\n").unwrap();
        });

        let stream = with_forced_nonblocking_accept(|| loop {
            match accept_blocking(&listener) {
                Ok(stream) => break stream,
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(err) => panic!("unexpected accept error: {err}"),
            }
        });
        // Darwin returns EINVAL from setsockopt once the peer has closed; the buffered read below still succeeds.
        match stream.set_read_timeout(Some(Duration::from_secs(2))) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::InvalidInput => {}
            Err(err) => panic!("set_read_timeout failed: {err}"),
        }
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line).unwrap();
        assert_eq!(line, "hello\n");
        client.join().unwrap();
    }
}
