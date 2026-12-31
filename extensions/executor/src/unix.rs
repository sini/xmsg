use crate::{
    auth::PeerWitness,
    control::{AdminCommand, ControlReply, ControlService, ErrorCode},
    framing::MAX_FRAME_BYTES,
    protocol::ControlRequest,
};
use serde::{Deserialize, Serialize};
use std::{
    io::{BufRead, BufReader, Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{MetadataExt, PermissionsExt},
            net::{UnixListener, UnixStream},
        },
    },
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const IO_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum WireReply<T> {
    Ok { result: T },
    Error { code: ErrorCode },
}
fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .min(i64::MAX as u64) as i64
}

pub(crate) fn private_parent(file_path: &Path, uid: u32) -> Result<PathBuf, ErrorCode> {
    let parent = file_path
        .parent()
        .ok_or(ErrorCode::InvalidConfiguration)?
        .canonicalize()
        .map_err(|_| ErrorCode::InvalidConfiguration)?;
    let meta = std::fs::symlink_metadata(&parent).map_err(|_| ErrorCode::InvalidConfiguration)?;
    if !meta.is_dir() || meta.uid() != uid || meta.mode() & 0o777 != 0o700 {
        return Err(ErrorCode::InvalidConfiguration);
    }
    Ok(parent.join(
        file_path
            .file_name()
            .ok_or(ErrorCode::InvalidConfiguration)?,
    ))
}

pub fn bind_private_socket(socket_path: &Path) -> Result<UnixListener, ErrorCode> {
    let socket_path = private_parent(socket_path, xmsg::client::current_uid())?;
    if socket_path
        .try_exists()
        .map_err(|_| ErrorCode::InvalidConfiguration)?
    {
        return Err(ErrorCode::InvalidConfiguration);
    }
    let listener = UnixListener::bind(&socket_path).map_err(|_| ErrorCode::InvalidConfiguration)?;
    std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))
        .map_err(|_| ErrorCode::InvalidConfiguration)?;
    Ok(listener)
}
/// Binds one of `serve`'s sockets. A socket file with no listener is what a killed `serve` leaves
/// behind, so it is removed; a listener that answers, or a path that is not this user's socket, is
/// refused and left in place. The error carries the reason alongside the code.
pub(crate) fn bind_serve_socket(socket_path: &Path) -> Result<UnixListener, (ErrorCode, String)> {
    use std::{io::ErrorKind, os::unix::fs::FileTypeExt};
    let uid = xmsg::client::current_uid();
    let socket_path = private_parent(socket_path, uid).map_err(|code| {
        (
            code,
            "its directory is missing or not private (mode 0700, owned by this user)".into(),
        )
    })?;
    let io = |what: &str, error: std::io::Error| (ErrorCode::Storage, format!("{what}: {error}"));
    match std::fs::symlink_metadata(&socket_path) {
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(io("cannot inspect the path", error)),
        Ok(metadata) if !metadata.file_type().is_socket() || metadata.uid() != uid => {
            return Err((
                ErrorCode::InvalidConfiguration,
                "the path exists and is not this user's socket; it was left in place".into(),
            ))
        }
        Ok(_) => match UnixStream::connect(&socket_path) {
            Ok(_) => {
                return Err((
                    ErrorCode::AlreadyRunning,
                    "already running: a listener answers on this socket".into(),
                ))
            }
            Err(error) if error.kind() == ErrorKind::ConnectionRefused => {
                std::fs::remove_file(&socket_path)
                    .map_err(|error| io("cannot remove the stale socket", error))?
            }
            Err(error) => return Err(io("cannot tell whether the socket is live", error)),
        },
    }
    let listener = UnixListener::bind(&socket_path).map_err(|error| io("cannot bind", error))?;
    std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))
        .map_err(|error| io("cannot set mode 0600", error))?;
    Ok(listener)
}
pub(crate) fn peer(stream: &UnixStream) -> Result<PeerWitness, ErrorCode> {
    #[cfg(target_os = "linux")]
    {
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        if unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast(),
                &mut len,
            )
        } != 0
            || len as usize != std::mem::size_of::<libc::ucred>()
        {
            return Err(ErrorCode::PeerUid);
        }
        Ok(PeerWitness {
            uid: cred.uid,
            pid: u32::try_from(cred.pid).ok(),
        })
    }
    #[cfg(target_os = "macos")]
    {
        let mut uid = 0;
        let mut gid = 0;
        if unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) } != 0 {
            return Err(ErrorCode::PeerUid);
        }
        let mut pid: libc::pid_t = 0;
        let mut len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
        let result = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                0,
                libc::LOCAL_PEERPID,
                (&mut pid as *mut libc::pid_t).cast(),
                &mut len,
            )
        };
        Ok(PeerWitness {
            uid,
            pid: if result == 0 {
                u32::try_from(pid).ok()
            } else {
                None
            },
        })
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = stream;
        Err(ErrorCode::PeerUid)
    }
}
pub(crate) fn line(
    reader: &mut (impl BufRead + ?Sized),
    limit: usize,
) -> Result<Vec<u8>, ErrorCode> {
    let mut bytes = Vec::new();
    reader
        .take((limit + 1) as u64)
        .read_until(b'\n', &mut bytes)
        .map_err(|_| ErrorCode::MalformedFrame)?;
    if bytes.len() > limit || bytes.last() != Some(&b'\n') {
        return Err(ErrorCode::MalformedFrame);
    }
    bytes.pop();
    Ok(bytes)
}
fn reply<T: Serialize>(
    stream: &mut UnixStream,
    result: Result<T, ErrorCode>,
) -> Result<(), ErrorCode> {
    let response = match result {
        Ok(result) => WireReply::Ok { result },
        Err(code) => WireReply::Error { code },
    };
    let mut bytes = serde_json::to_vec(&response).map_err(|_| ErrorCode::Storage)?;
    bytes.push(b'\n');
    write_frame(stream, &bytes)
}
fn write_frame(stream: &mut UnixStream, bytes: &[u8]) -> Result<(), ErrorCode> {
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(ErrorCode::Storage);
    }
    let mut bounded = crate::supervisor::DeadlineIo::new(stream, Instant::now() + IO_TIMEOUT)
        .map_err(|_| ErrorCode::Storage)?;
    bounded.write_all(bytes).map_err(|_| ErrorCode::Storage)
}
fn read_with_deadline<T>(
    stream: &mut UnixStream,
    read: impl FnOnce(&mut dyn BufRead) -> Result<T, ErrorCode>,
) -> Result<T, ErrorCode> {
    let bounded = crate::supervisor::DeadlineIo::new(stream, Instant::now() + IO_TIMEOUT)
        .map_err(|_| ErrorCode::Storage)?;
    let mut reader = BufReader::new(bounded);
    read(&mut reader)
}
fn read_one(stream: &mut UnixStream, limit: usize) -> Result<Vec<u8>, ErrorCode> {
    read_with_deadline(stream, |reader| line(reader, limit))
}
fn read_two(
    stream: &mut UnixStream,
    first_limit: usize,
    second_limit: usize,
) -> Result<(Vec<u8>, Vec<u8>), ErrorCode> {
    read_with_deadline(stream, |reader| {
        let first = line(reader, first_limit)?;
        let second = line(reader, second_limit)?;
        Ok((first, second))
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TeamsCapabilitiesFrame {
    teams_capabilities: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExistingPaneViewFrame {
    pub(crate) existing_pane_view: ExistingPaneRequest,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExistingPaneRequest {
    pub(crate) session_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExistingPanePolicyFrame {
    existing_pane_policy: ExistingPanePolicyQuery,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExistingPanePolicyQuery {
    session_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExistingPaneSetFrame {
    existing_pane_set: ExistingPaneSetRequest,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExistingPaneSetRequest {
    all: Option<bool>,
    session_id: Option<String>,
    mode: Option<crate::existing_pane::OverrideMode>,
    actor: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExistingPaneStopFrame {
    pub(crate) existing_pane_stop: ExistingPaneStopRequest,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExistingPaneStopRequest {
    pub(crate) session_id: String,
    pub(crate) request_id: String,
    #[serde(default)]
    pub(crate) actor: Option<String>,
    #[serde(default)]
    pub(crate) confirmation: Option<crate::existing_pane::StopConfirmationInput>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExistingPaneStopLookupFrame {
    pub(crate) existing_pane_stop_lookup: ExistingPaneStopLookupRequest,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExistingPaneStopLookupRequest {
    pub(crate) request_id: String,
    #[serde(default)]
    pub(crate) actor: Option<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct ExistingPaneSnapshot {
    text: String,
    truncated: bool,
    unlocked_by: String,
}

impl ControlService {
    pub(crate) fn handle_existing_pane_view_frame(
        &self,
        frame: ExistingPaneViewFrame,
        peer: PeerWitness,
        now: i64,
    ) -> Result<ExistingPaneSnapshot, ErrorCode> {
        if peer.uid != self.uid || !self.owner_trust_enabled() {
            return Err(ErrorCode::PeerUid);
        }
        self.read_existing_pane(frame.existing_pane_view, peer, now)
    }

    fn read_existing_pane(
        &self,
        ask: ExistingPaneRequest,
        peer: PeerWitness,
        now: i64,
    ) -> Result<ExistingPaneSnapshot, ErrorCode> {
        let ctx = self
            .existing_pane_ctx
            .as_ref()
            .ok_or(ErrorCode::NotSupported)?;
        let list_socket = ctx
            .list_socket
            .as_deref()
            .ok_or(ErrorCode::InvalidConfiguration)?;
        let info = crate::existing_pane::query_daemon_session(list_socket, &ask.session_id)?;
        let actor = format!(
            "local-owner:uid={}:pid={}",
            peer.uid,
            peer.pid.unwrap_or_default()
        );
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).map_err(|_| ErrorCode::Storage)?;
        let request_id = format!("existing-pane:{}:{}", ask.session_id, hex::encode(nonce));
        let sockets = crate::existing_pane::discover_herdr_sockets();
        let (bytes, unlocked_by) = crate::existing_pane::read_pane_from_sockets(
            &ctx.journal,
            &ask.session_id,
            &info,
            &actor,
            &request_id,
            now,
            &sockets,
        )?;
        let WireReply::Ok { result } =
            serde_json::from_slice::<WireReply<crate::pane_view::Snapshot>>(&bytes)
                .map_err(|_| ErrorCode::MalformedFrame)?
        else {
            return Err(ErrorCode::MalformedFrame);
        };
        Ok(ExistingPaneSnapshot {
            text: result.text,
            truncated: result.truncated,
            unlocked_by,
        })
    }

    pub(crate) fn handle_existing_pane_stop_frame(
        &self,
        frame: ExistingPaneStopFrame,
        peer: PeerWitness,
        now: i64,
    ) -> Result<crate::existing_pane::ExistingPaneStopReply, ErrorCode> {
        if peer.uid != self.uid || !self.owner_trust_enabled() {
            return Err(ErrorCode::PeerUid);
        }
        let ctx = self
            .existing_pane_ctx
            .as_ref()
            .ok_or(ErrorCode::NotSupported)?;
        let ask = frame.existing_pane_stop;
        let Some(list_socket) = ctx.list_socket.as_deref() else {
            return Ok(crate::existing_pane::ExistingPaneStopReply {
                status: "refused".into(),
                request_id: ask.request_id,
                session_id: ask.session_id,
                reason: Some("list_socket_unconfigured".into()),
                pane_closed: None,
                confirm: None,
            });
        };
        let actor = match ask.actor {
            Some(a) if !a.is_empty() && a.len() <= 256 && !a.chars().any(char::is_control) => a,
            Some(_) => return Err(ErrorCode::MalformedFrame),
            None => format!("local-owner:uid={}", peer.uid),
        };
        let sockets = crate::existing_pane::discover_herdr_sockets();
        crate::existing_pane::stop_existing_pane(
            &ctx.journal,
            list_socket,
            &ask.session_id,
            &actor,
            &ask.request_id,
            ask.confirmation.as_ref(),
            now,
            &sockets,
        )
    }

    pub(crate) fn handle_existing_pane_stop_lookup_frame(
        &self,
        frame: ExistingPaneStopLookupFrame,
        peer: PeerWitness,
        now: i64,
    ) -> Result<crate::existing_pane::ExistingPaneStopReply, ErrorCode> {
        if peer.uid != self.uid || !self.owner_trust_enabled() {
            return Err(ErrorCode::PeerUid);
        }
        let ctx = self
            .existing_pane_ctx
            .as_ref()
            .ok_or(ErrorCode::NotSupported)?;
        let ask = frame.existing_pane_stop_lookup;
        let actor = match ask.actor {
            Some(a) if !a.is_empty() && a.len() <= 256 && !a.chars().any(char::is_control) => a,
            Some(_) => return Err(ErrorCode::MalformedFrame),
            None => format!("local-owner:uid={}", peer.uid),
        };
        crate::existing_pane::lookup_existing_pane_stop(&ctx.journal, &actor, &ask.request_id, now)
    }

    fn set_existing_pane_policy(
        &self,
        ask: ExistingPaneSetRequest,
        peer: PeerWitness,
        now: i64,
    ) -> Result<crate::existing_pane::EffectivePolicy, ErrorCode> {
        let actor = match ask.actor {
            Some(a) if !a.is_empty() && a.len() <= 256 && !a.chars().any(char::is_control) => a,
            Some(_) => return Err(ErrorCode::MalformedFrame),
            None => format!(
                "local-cli:uid={}:pid={}",
                peer.uid,
                peer.pid.unwrap_or_default()
            ),
        };
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).map_err(|_| ErrorCode::Storage)?;
        let request_id = format!("existing-pane-set:{}", hex::encode(nonce));
        let mut journal = self.journal.lock().map_err(|_| ErrorCode::Storage)?;
        match (ask.all, ask.session_id, ask.mode) {
            (Some(enabled), None, None) => {
                crate::existing_pane::set_all(&mut journal, enabled, &actor, &request_id, now)
            }
            (None, Some(session_id), Some(mode)) => crate::existing_pane::set_session(
                &mut journal,
                &session_id,
                mode,
                &actor,
                &request_id,
                now,
            ),
            _ => Err(ErrorCode::MalformedFrame),
        }
    }
    pub fn handle_lifecycle_connection(&self, mut stream: UnixStream) -> Result<(), ErrorCode> {
        let peer = peer(&stream)?;
        let body = match read_one(&mut stream, MAX_FRAME_BYTES) {
            Ok(body) => body,
            Err(code) => return reply::<ControlReply>(&mut stream, Err(code)),
        };
        if let Ok(frame) = serde_json::from_slice::<TeamsCapabilitiesFrame>(&body) {
            let result = if peer.uid != self.uid || !self.owner_trust_enabled() {
                Err(ErrorCode::PeerUid)
            } else if !frame.teams_capabilities {
                Err(ErrorCode::MalformedFrame)
            } else {
                Ok(serde_json::json!({
                    "brief_status_projection":true,
                    "remote_session_controls": true,
                }))
            };
            return reply(&mut stream, result);
        }
        if let Ok(frame) = serde_json::from_slice::<crate::pane_view::Frame>(&body) {
            let result = if peer.uid != self.uid {
                Err(ErrorCode::PeerUid)
            } else {
                self.pane_source
                    .as_ref()
                    .ok_or(ErrorCode::NotSupported)
                    .and_then(|source| source.read(frame.pane_view, peer, now(), None))
            };
            return match result {
                Ok(bytes) => write_frame(&mut stream, &bytes),
                Err(code) => reply::<ControlReply>(&mut stream, Err(code)),
            };
        }
        if let Ok(frame) = serde_json::from_slice::<crate::pane_view::ForwardedFrame>(&body) {
            return match self.forwarded_pane(frame, peer, &body, now()) {
                Ok(bytes) => write_frame(&mut stream, &bytes),
                Err(code) => reply::<ControlReply>(&mut stream, Err(code)),
            };
        }
        if let Ok(frame) = serde_json::from_slice::<ExistingPaneViewFrame>(&body) {
            let result = self.handle_existing_pane_view_frame(frame, peer, now());
            return reply(&mut stream, result);
        }
        if let Ok(frame) = serde_json::from_slice::<ExistingPanePolicyFrame>(&body) {
            let result = if peer.uid != self.uid {
                Err(ErrorCode::PeerUid)
            } else {
                let journal = self.journal.lock().map_err(|_| ErrorCode::Storage)?;
                crate::existing_pane::get_policy(
                    &journal.db,
                    frame.existing_pane_policy.session_id.as_deref(),
                )
            };
            return reply(&mut stream, result);
        }
        if let Ok(frame) = serde_json::from_slice::<ExistingPaneSetFrame>(&body) {
            let result = if peer.uid != self.uid || !self.owner_trust_enabled() {
                Err(ErrorCode::PeerUid)
            } else {
                self.set_existing_pane_policy(frame.existing_pane_set, peer, now())
            };
            return reply(&mut stream, result);
        }
        if let Ok(frame) = serde_json::from_slice::<ExistingPaneStopFrame>(&body) {
            let result = self.handle_existing_pane_stop_frame(frame, peer, now());
            return reply(&mut stream, result);
        }
        if let Ok(frame) = serde_json::from_slice::<ExistingPaneStopLookupFrame>(&body) {
            let result = self.handle_existing_pane_stop_lookup_frame(frame, peer, now());
            return reply(&mut stream, result);
        }
        if let Ok(frame) =
            serde_json::from_slice::<xmsg::client::session_controls::SessionControlFrame>(&body)
        {
            let result = if self.bridge_configured() || self.owner_trust_enabled() {
                self.session_control_from_frame(&stream, frame)
            } else {
                Err(ErrorCode::AttestationUnavailable)
            };
            return reply(&mut stream, result);
        }
        let result = (|| {
            if self.bridge_configured() || self.owner_trust_enabled() {
                let frame: crate::control::LifecycleFrame =
                    serde_json::from_slice(&body).map_err(|_| ErrorCode::MalformedFrame)?;
                let call = crate::control::LifecycleCall {
                    request: frame.request,
                    caller_context: frame.caller_context,
                };
                return self.lifecycle_from_frame(
                    &stream,
                    call,
                    frame.remote,
                    frame.lead_address.as_deref(),
                );
            }
            let request: ControlRequest =
                serde_json::from_slice(&body).map_err(|_| ErrorCode::MalformedFrame)?;
            self.lifecycle(peer, request, now())
        })();
        reply(&mut stream, result)
    }
    pub fn handle_owner_connection(&self, mut stream: UnixStream) -> Result<(), ErrorCode> {
        let peer = peer(&stream)?;
        let result = (|| {
            let (proof, body) = read_two(&mut stream, 256, MAX_FRAME_BYTES)?;
            let command: AdminCommand =
                serde_json::from_slice(&body).map_err(|_| ErrorCode::MalformedFrame)?;
            self.admin(peer, &proof, command, now())
        })();
        reply(&mut stream, result)
    }
    pub fn handle_approval_connection(&self, mut stream: UnixStream) -> Result<(), ErrorCode> {
        let peer = peer(&stream)?;
        let result: Result<ControlReply, ErrorCode> = (|| {
            let (proof, body) = read_two(&mut stream, 256, MAX_FRAME_BYTES)?;
            let request: ControlRequest =
                serde_json::from_slice(&body).map_err(|_| ErrorCode::MalformedFrame)?;
            self.approval(peer, &proof, request, now())
        })();
        reply(&mut stream, result)
    }

    pub fn handle_native_approval_connection(
        &self,
        mut stream: UnixStream,
    ) -> Result<(), ErrorCode> {
        let peer = peer(&stream)?;
        let (proof, body) = match read_two(&mut stream, 256, MAX_FRAME_BYTES) {
            Ok(pair) => pair,
            Err(code) => return reply::<ControlReply>(&mut stream, Err(code)),
        };
        if let Ok(query) =
            serde_json::from_slice::<crate::approval::ApprovalChannelPendingQuery>(&body)
        {
            let review_ref = query.review_ref.clone();
            return reply(
                &mut stream,
                self.pending_approval(peer, &proof, query)
                    .and_then(|pending| {
                        pending
                            .map(|pending| {
                                let furnish =
                                    review_ref.as_deref() == Some(pending.approval_id.as_str());
                                approval_response(pending, furnish)
                            })
                            .transpose()
                    }),
            );
        }
        if let Ok(query) =
            serde_json::from_slice::<crate::approval::ApprovalChannelReviewQuery>(&body)
        {
            let furnish = query.review_detail;
            return reply(
                &mut stream,
                self.review_approval(peer, &proof, query)
                    .and_then(|pending| {
                        pending
                            .map(|pending| approval_response(pending, furnish))
                            .transpose()
                    }),
            );
        }
        if let Ok(role_call) =
            serde_json::from_slice::<crate::approval::ApprovalChannelRoleCall>(&body)
        {
            return reply(&mut stream, self.role_action(peer, &proof, role_call));
        }
        if let Ok(frame) =
            serde_json::from_slice::<xmsg::client::session_controls::SessionControlFrame>(&body)
        {
            let result = if self.bridge_configured() || self.owner_trust_enabled() {
                self.session_control_from_frame(&stream, frame)
            } else {
                Err(ErrorCode::AttestationUnavailable)
            };
            return reply(&mut stream, result);
        }
        let result = (|| {
            let call: crate::approval::ApprovalChannelDecisionCall =
                serde_json::from_slice(&body).map_err(|_| ErrorCode::MalformedFrame)?;
            self.native_approval(peer, &proof, call)
        })();
        reply(&mut stream, result)
    }
}

fn approval_response(
    pending: crate::approval::NativePending,
    furnish: bool,
) -> Result<serde_json::Value, ErrorCode> {
    use xmsg::approval_action::review_detail::project;

    let detail = if furnish {
        project(&pending.raw, true)
    } else {
        None
    };
    let mut body = serde_json::to_value(pending).map_err(|_| ErrorCode::Storage)?;
    if let Some(detail) = detail {
        body["review_detail"] = serde_json::to_value(detail).map_err(|_| ErrorCode::Storage)?;
    }
    Ok(body)
}

/// Accepts a connection from `listener` and clears `O_NONBLOCK` on the accepted stream.
/// On macOS/BSD, accepted sockets inherit `O_NONBLOCK` from a nonblocking listener.
pub fn accept_blocking(listener: &UnixListener) -> std::io::Result<UnixStream> {
    let (stream, _) = listener.accept()?;
    #[cfg(test)]
    if FORCE_ACCEPTED_NONBLOCKING.with(std::cell::Cell::get) {
        stream.set_nonblocking(true)?;
    }
    stream.set_nonblocking(false)?;
    Ok(stream)
}

#[cfg(test)]
thread_local! {
    static FORCE_ACCEPTED_NONBLOCKING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
mod tests {
    use super::*;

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

        let stream = FORCE_ACCEPTED_NONBLOCKING.with(|flag| {
            flag.set(true);
            let result = loop {
                match accept_blocking(&listener) {
                    Ok(stream) => break stream,
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(err) => panic!("unexpected accept error: {err}"),
                }
            };
            flag.set(false);
            result
        });
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line).unwrap();
        assert_eq!(line, "hello\n");
        client.join().unwrap();
    }
}
