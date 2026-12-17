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
