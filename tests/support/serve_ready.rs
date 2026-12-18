//! Readiness for standalone install fixtures. Socket publication precedes owner.json promotion.
use std::io::ErrorKind;
use std::os::unix::fs::{FileExt, PermissionsExt};
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::path::Path;
use std::process::{Child, Command};
use std::time::{Duration, Instant};

pub struct ChildGuard(pub Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub fn spawn_ready(cmd: &mut Command, endpoints: &[&Path]) -> ChildGuard {
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = dir.path().join("ready");
    let notify = UnixDatagram::bind(&path).unwrap();
    notify
        .set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    // A full stderr pipe can otherwise block the producer before it signals readiness.
    let stderr = tempfile::tempfile_in(dir.path()).unwrap();
    let mut child = ChildGuard(
        cmd.env("NOTIFY_SOCKET", &path)
            .stderr(stderr.try_clone().unwrap())
            .spawn()
            .expect("spawn fixture serve"),
    );
    let start = Instant::now();
    let mut buf = [0; 512];
    loop {
        let status = child.0.try_wait().unwrap();
        if status.is_some() || start.elapsed() >= Duration::from_secs(25) {
            let mut tail = [0; 4096];
            let offset = stderr
                .metadata()
                .unwrap()
                .len()
                .saturating_sub(tail.len() as u64);
            let n = stderr.read_at(&mut tail, offset).unwrap_or(0);
            let published: Vec<_> = endpoints.iter().filter(|p| p.exists()).collect();
            panic!(
                "waiting for serve READY=1 after {:?}, pid={}, status={status:?}, \
                 expected={endpoints:?}, published={published:?}, stderr tail: {}",
                start.elapsed(),
                child.0.id(),
                String::from_utf8_lossy(&tail[..n])
            );
        }
        match notify.recv(&mut buf) {
            Ok(n)
                if buf[..n]
                    .split(|b| *b == b'\n')
                    .any(|line| line == b"READY=1") =>
            {
                break
            }
            Ok(_) => (),
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) =>
            {
                ()
            }
            Err(e) => panic!("serve readiness datagram: {e}"),
        }
    }
    for endpoint in endpoints {
        UnixStream::connect(endpoint).unwrap_or_else(|e| {
            panic!(
                "serve pid={} sent READY=1 but {} refused connect: {e}",
                child.0.id(),
                endpoint.display()
            )
        });
    }
    child
}
