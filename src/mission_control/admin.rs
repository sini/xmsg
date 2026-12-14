use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::{de::DeserializeOwned, Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

use super::authority::{
    Audit, Authority, AuthorityConfig, AuthorityError, Class, DelegatedGrant, GrantPolicy,
    Permission, Record, Scope, ViewerPolicy,
};

const SOCKET: &str = "admin.sock";
const MAX_FRAME_BYTES: usize = 1024 * 1024;
const IPC_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(clap::Args, Debug)]
pub struct Args {
    #[arg(long)]
    state_dir: PathBuf,
    #[arg(long)]
    config: Option<PathBuf>,
    #[command(subcommand)]
    action: Action,
}

#[derive(clap::Subcommand, Debug)]
enum Action {
    Mint {
        #[command(subcommand)]
        class: Mint,
    },
    List,
    Revoke {
        #[arg(allow_hyphen_values = true)]
        record_id: String,
    },
    Rebind {
        #[arg(long)]
        owner: String,
        #[arg(long)]
        issuer: String,
        #[arg(long)]
        subject: String,
    },
    Audit,
    #[command(alias = "apply-grant-policy")]
    ApplyViewerPolicy,
    /// Revoke or restore one exact community identity.
    Community {
        #[command(subcommand)]
        action: CommunityAction,
    },
}

#[derive(clap::Subcommand, Debug)]
enum CommunityAction {
    /// Tombstone the exact `(provider, iss, sub)` and end its records with 4403.
    Revoke {
        #[arg(allow_hyphen_values = true)]
        provider: String,
        #[arg(allow_hyphen_values = true)]
        issuer: String,
        #[arg(allow_hyphen_values = true)]
        subject: String,
    },
    /// Remove the exact tombstone; the identity may sign in again.
    Restore {
        #[arg(allow_hyphen_values = true)]
        provider: String,
        #[arg(allow_hyphen_values = true)]
        issuer: String,
        #[arg(allow_hyphen_values = true)]
        subject: String,
    },
}

#[derive(clap::Subcommand, Debug)]
enum Mint {
    Machine {
        #[arg(long)]
        owner: String,
        #[arg(long)]
        name: String,
        #[arg(long, required = true)]
        scope: Vec<String>,
        #[arg(long)]
        expires_at: Option<i64>,
        #[arg(long)]
        rate: u32,
        #[arg(long)]
        permission: Vec<String>,
    },
    Delegated {
        #[arg(long)]
        owner: String,
        #[arg(long)]
        grant_file: PathBuf,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Operation {
    MintMachine {
        owner: String,
        name: String,
        scope: Vec<Scope>,
        expires_at: Option<i64>,
        rate: u32,
        #[serde(default)]
        permissions: Option<Vec<Permission>>,
    },
    MintDelegated {
        owner: String,
        grant: DelegatedGrant,
    },
    List {},
    Revoke {
        record_id: String,
    },
    Rebind {
        owner: String,
        issuer: String,
        subject: String,
    },
    Audit {},
    ApplyViewerPolicy {},
    CommunityRevoke {
        provider: String,
        issuer: String,
        subject: String,
    },
    CommunityRestore {
        provider: String,
        issuer: String,
        subject: String,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
enum Reply {
    Issued { handle: String },
    Listed { records: Vec<ListedRecord> },
    Audited { records: Vec<Audit> },
    Done {},
    Refused {},
    ViewerPolicyRefused { reason: String },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ListedRecord {
    record_id: String,
    class: Class,
    principal: String,
    on_behalf_of: Option<String>,
    created_at: i64,
    last_used_at: i64,
}

impl From<Record> for ListedRecord {
    fn from(record: Record) -> Self {
        Self {
            record_id: record.record_id,
            class: record.class,
            principal: record.principal,
            on_behalf_of: record.on_behalf_of,
            created_at: record.created_at,
            last_used_at: record.last_used_at,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AdminError {
    #[error("invalid Mission Control administrative configuration or input")]
    Configuration,
    #[error("Mission Control admin socket unavailable")]
    Socket,
    #[error("Mission Control administrative request refused")]
    Refused,
    #[error("Mission Control viewer policy was not applied: {0}")]
    ViewerPolicy(String),
    #[error("Mission Control admin exchange interrupted; result may be unknown")]
    Interrupted,
    #[error("Mission Control administrative output unavailable")]
    Output,
}

impl TryFrom<Action> for Operation {
    type Error = AdminError;

    fn try_from(action: Action) -> Result<Self, Self::Error> {
        Ok(match action {
            Action::Mint {
                class:
                    Mint::Machine {
                        owner,
                        name,
                        scope,
                        expires_at,
                        rate,
                        permission,
                    },
            } => Self::MintMachine {
                owner,
                name,
                scope: scope
                    .iter()
                    .map(|value| serde_json::from_str(value).map_err(|_| AdminError::Configuration))
                    .collect::<Result<_, _>>()?,
                expires_at,
                rate,
                permissions: if permission.is_empty() {
                    None
                } else {
                    Some(
                        permission
                            .iter()
                            .map(|value| {
                                serde_json::from_value(serde_json::Value::String(value.clone()))
                                    .map_err(|_| AdminError::Configuration)
                            })
                            .collect::<Result<_, _>>()?,
                    )
                },
            },
            Action::Mint {
                class: Mint::Delegated { owner, grant_file },
            } => {
                let file = fs::File::open(grant_file).map_err(|_| AdminError::Configuration)?;
                let mut bytes = Vec::new();
                io::Read::read_to_end(
                    &mut io::Read::take(file, MAX_FRAME_BYTES as u64 + 1),
                    &mut bytes,
                )
                .map_err(|_| AdminError::Configuration)?;
                if bytes.len() > MAX_FRAME_BYTES {
                    return Err(AdminError::Configuration);
                }
                Self::MintDelegated {
                    owner,
                    grant: serde_json::from_slice(&bytes).map_err(|_| AdminError::Configuration)?,
                }
            }
            Action::List => Self::List {},
            Action::Revoke { record_id } => Self::Revoke { record_id },
            Action::Rebind {
                owner,
                issuer,
                subject,
            } => Self::Rebind {
                owner,
                issuer,
                subject,
            },
            Action::Audit => Self::Audit {},
            Action::ApplyViewerPolicy => Self::ApplyViewerPolicy {},
            Action::Community {
                action:
                    CommunityAction::Revoke {
                        provider,
                        issuer,
                        subject,
                    },
            } => Self::CommunityRevoke {
                provider,
                issuer,
                subject,
            },
            Action::Community {
                action:
                    CommunityAction::Restore {
                        provider,
                        issuer,
                        subject,
                    },
            } => Self::CommunityRestore {
                provider,
                issuer,
                subject,
            },
        })
    }
}

fn apply(authority: &Authority, operation: Operation) -> Reply {
    apply_with_viewer_policy(authority, operation, None)
}

type LoadViewerPolicy = dyn Fn() -> Result<(ViewerPolicy, GrantPolicy), String> + Send + Sync;

fn apply_with_viewer_policy(
    authority: &Authority,
    operation: Operation,
    load_viewer_policy: Option<&LoadViewerPolicy>,
) -> Reply {
    let label = match &operation {
        Operation::MintMachine { .. } => "mint_machine",
        Operation::MintDelegated { .. } => "mint_delegated",
        Operation::List {} => "list",
        Operation::Revoke { .. } => "revoke",
        Operation::Rebind { .. } => "rebind",
        Operation::Audit {} => "audit",
        Operation::ApplyViewerPolicy {} => "apply_viewer_policy",
        Operation::CommunityRevoke { .. } => "community_revoke",
        Operation::CommunityRestore { .. } => "community_restore",
    };
    let result =
        match operation {
            Operation::MintMachine {
                owner,
                name,
                scope,
                expires_at,
                rate,
                permissions,
            } => authority
                .mint_machine_with_permissions(&owner, &name, scope, expires_at, rate, permissions)
                .map(|issued| Reply::Issued {
                    handle: issued.handle,
                }),
            Operation::MintDelegated { owner, grant } => authority
                .mint_delegated(&owner, grant)
                .map(|issued| Reply::Issued {
                    handle: issued.handle,
                }),
            Operation::List {} => authority.list().map(|records| Reply::Listed {
                records: records.into_iter().map(ListedRecord::from).collect(),
            }),
            Operation::Revoke { record_id } => authority.revoke(&record_id).map(|_| Reply::Done {}),
            Operation::Rebind {
                owner,
                issuer,
                subject,
            } => authority
                .rebind(&owner, &issuer, &subject)
                .map(|_| Reply::Done {}),
            Operation::Audit {} => authority
                .audit_records()
                .map(|records| Reply::Audited { records }),
            Operation::CommunityRevoke {
                provider,
                issuer,
                subject,
            } => authority
                .community_revoke(&provider, &issuer, &subject)
                .map(|_| Reply::Done {}),
            Operation::CommunityRestore {
                provider,
                issuer,
                subject,
            } => authority
                .community_restore(&provider, &issuer, &subject)
                .map(|_| Reply::Done {}),
            Operation::ApplyViewerPolicy {} => {
                let result = load_viewer_policy
                    .ok_or_else(|| "start the collector with a configuration file".to_owned())
                    .and_then(|load| load())
                    .and_then(|(viewer, grants)| {
                        authority
                            .apply_login_policy(viewer, Some(grants))
                            .map_err(|error| error.to_string())
                    });
                return match result {
                    Ok(()) => Reply::Done {},
                    Err(reason) => {
                        let _ = authority.audit_admin_refusal(label);
                        Reply::ViewerPolicyRefused { reason }
                    }
                };
            }
        };
    result.unwrap_or_else(|_| {
        let _ = authority.audit_admin_refusal(label);
        Reply::Refused {}
    })
}

fn uid() -> u32 {
    unsafe { libc::geteuid() }
}

fn owner_directory(directory: &Path) -> Result<(), AdminError> {
    let meta = fs::symlink_metadata(directory).map_err(|_| AdminError::Socket)?;
    if !meta.is_dir() || meta.uid() != uid() || meta.mode() & 0o7777 != 0o700 {
        return Err(AdminError::Socket);
    }
    Ok(())
}

fn check_peer(stream: &UnixStream, owner_uid: u32) -> Result<(), AdminError> {
    match stream.peer_cred() {
        Ok(peer) if peer.uid() == owner_uid => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::Unsupported => Ok(()),
        _ => Err(AdminError::Socket),
    }
}

pub(crate) struct Listener {
    inner: UnixListener,
    socket: PathBuf,
    identity: (u64, u64),
}

impl Drop for Listener {
    fn drop(&mut self) {
        if fs::symlink_metadata(&self.socket).is_ok_and(|meta| {
            (meta.dev(), meta.ino()) == self.identity && meta.file_type().is_socket()
        }) {
            let _ = fs::remove_file(&self.socket);
        }
    }
}

pub(crate) fn bind(directory: &Path, _authority: &Authority) -> Result<Listener, AdminError> {
    owner_directory(directory)?;
    let socket = directory.join(SOCKET);
    match fs::symlink_metadata(&socket) {
        Ok(meta) if meta.file_type().is_socket() && meta.uid() == uid() => {
            fs::remove_file(&socket).map_err(|_| AdminError::Socket)?;
        }
        Ok(_) => return Err(AdminError::Socket),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(_) => return Err(AdminError::Socket),
    }
    let inner = UnixListener::bind(&socket).map_err(|_| AdminError::Socket)?;
    let meta = fs::symlink_metadata(&socket).map_err(|_| AdminError::Socket)?;
    let listener = Listener {
        inner,
        socket,
        identity: (meta.dev(), meta.ino()),
    };
    fs::set_permissions(&listener.socket, fs::Permissions::from_mode(0o600))
        .map_err(|_| AdminError::Socket)?;
    Ok(listener)
}

async fn read_frame<T: DeserializeOwned>(stream: &mut UnixStream) -> Result<T, AdminError> {
    let length = stream
        .read_u32()
        .await
        .map_err(|_| AdminError::Interrupted)? as usize;
    if !(1..=MAX_FRAME_BYTES).contains(&length) {
        return Err(AdminError::Interrupted);
    }
    let mut bytes = vec![0; length];
    stream
        .read_exact(&mut bytes)
        .await
        .map_err(|_| AdminError::Interrupted)?;
    serde_json::from_slice(&bytes).map_err(|_| AdminError::Interrupted)
}

async fn write_frame<T: Serialize>(stream: &mut UnixStream, frame: &T) -> Result<(), AdminError> {
    let bytes = serde_json::to_vec(frame).map_err(|_| AdminError::Interrupted)?;
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(AdminError::Interrupted);
    }
    stream
        .write_u32(bytes.len() as u32)
        .await
        .map_err(|_| AdminError::Interrupted)?;
    stream
        .write_all(&bytes)
        .await
        .map_err(|_| AdminError::Interrupted)
}

pub(crate) async fn serve(
    listener: Listener,
    authority: Arc<Authority>,
    load_viewer_policy: Option<Arc<LoadViewerPolicy>>,
) -> Result<(), AdminError> {
    loop {
        let (mut stream, _) = listener
            .inner
            .accept()
            .await
            .map_err(|_| AdminError::Socket)?;
        if check_peer(&stream, uid()).is_err() {
            continue;
        }
        let Ok(Ok(operation)) = tokio::time::timeout(IPC_TIMEOUT, read_frame(&mut stream)).await
        else {
            continue;
        };
        let authority = authority.clone();
        let load_viewer_policy = load_viewer_policy.clone();
        let reply = tokio::task::spawn_blocking(move || {
            apply_with_viewer_policy(&authority, operation, load_viewer_policy.as_deref())
        })
        .await
        .map_err(|_| AdminError::Interrupted)?;
        let _ = tokio::time::timeout(IPC_TIMEOUT, write_frame(&mut stream, &reply)).await;
    }
}

async fn call_live(directory: &Path, operation: &Operation) -> Result<Reply, AdminError> {
    owner_directory(directory)?;
    let mut stream = tokio::time::timeout(IPC_TIMEOUT, UnixStream::connect(directory.join(SOCKET)))
        .await
        .map_err(|_| AdminError::Socket)?
        .map_err(|_| AdminError::Socket)?;
    check_peer(&stream, uid())?;
    tokio::time::timeout(IPC_TIMEOUT, async {
        write_frame(&mut stream, operation).await?;
        read_frame(&mut stream).await
    })
    .await
    .map_err(|_| AdminError::Interrupted)?
}

fn print_reply(reply: Reply, mut output: impl Write) -> Result<(), AdminError> {
    match reply {
        Reply::Issued { handle } => writeln!(output, "{handle}").map_err(|_| AdminError::Output),
        Reply::Listed { records } => {
            serde_json::to_writer(&mut output, &records).map_err(|_| AdminError::Output)?;
            writeln!(output).map_err(|_| AdminError::Output)
        }
        Reply::Audited { records } => {
            serde_json::to_writer(&mut output, &records).map_err(|_| AdminError::Output)?;
            writeln!(output).map_err(|_| AdminError::Output)
        }
        Reply::Done {} => Ok(()),
        Reply::Refused {} => Err(AdminError::Refused),
        Reply::ViewerPolicyRefused { reason } => Err(AdminError::ViewerPolicy(reason)),
    }
}

async fn execute(
    directory: &Path,
    operation: Operation,
    load_config: impl FnOnce() -> Result<AuthorityConfig, AuthorityError>,
) -> Result<(Reply, bool), AdminError> {
    {
        let lookup = crate::install_paths::SystemHomeLookup;
        let env = crate::install_paths::ResolveEnv::from_process(&lookup);
        crate::install_paths::check_not_sealed_history_path(directory, &env)
            .map_err(|_| AdminError::Configuration)?;
    }
    if matches!(operation, Operation::ApplyViewerPolicy {}) {
        return Ok((call_live(directory, &operation).await?, false));
    }
    if matches!(operation, Operation::List {} | Operation::Audit {}) {
        owner_directory(directory)?;
        let result = super::authority::inspect_offline(directory, |conn| match operation {
            Operation::List {} => Ok(Reply::Listed {
                records: super::authority::read_records(conn)?
                    .into_iter()
                    .map(ListedRecord::from)
                    .collect(),
            }),
            Operation::Audit {} => Ok(Reply::Audited {
                records: super::authority::read_audit_records(conn)?,
            }),
            _ => unreachable!(),
        });
        return match result {
            Ok(reply) => Ok((reply, true)),
            Err(AuthorityError::Busy) => Ok((call_live(directory, &operation).await?, false)),
            Err(_) => Err(AdminError::Configuration),
        };
    }
    match Authority::open_with_config(directory, load_config) {
        Ok(authority) => Ok((apply(&authority, operation), true)),
        Err(AuthorityError::Busy) => Ok((call_live(directory, &operation).await?, false)),
        Err(_) => Err(AdminError::Configuration),
    }
}

#[cfg(test)]
pub(super) async fn revoke_fixture(directory: &Path, record_id: &str) {
    let (reply, offline) = execute(
        directory,
        Operation::Revoke {
            record_id: record_id.to_owned(),
        },
        || unreachable!(),
    )
    .await
    .unwrap();
    assert!(!offline && matches!(reply, Reply::Done {}));
}

pub(crate) async fn run(
    args: Args,
    load_config: impl FnOnce(&Path) -> Result<AuthorityConfig, AdminError>,
) -> Result<(), AdminError> {
    let operation = args.action.try_into()?;
    let inspecting = matches!(operation, Operation::List {} | Operation::Audit {});
    let (reply, offline) = execute(&args.state_dir, operation, || {
        let config = args.config.as_deref().ok_or(AuthorityError::Invalid)?;
        load_config(config).map_err(|_| AuthorityError::Invalid)
    })
    .await?;
    print_reply(reply, io::stdout().lock())?;
    if offline && !inspecting {
        eprintln!("Administrative changes were committed to the offline authority store.");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use serde_json::{json, Value};

    #[derive(Parser)]
    struct Cli {
        #[command(flatten)]
        args: Args,
    }

    fn state_dir() -> tempfile::TempDir {
        let directory = tempfile::tempdir().unwrap();
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        directory
    }

    #[tokio::test]
    async fn viewer_policy_apply_uses_the_collectors_policy_loader() {
        let directory = state_dir();
        let authority = Authority::open(directory.path(), AuthorityConfig::default()).unwrap();
        let listener = bind(directory.path(), &authority).unwrap();
        let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = attempts.clone();
        let load = Arc::new(move || {
            let attempt = count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if attempt == 0 {
                return Err("invalid viewer fixture".into());
            }
            Ok((ViewerPolicy::default(), GrantPolicy::default()))
        });
        let server = tokio::spawn(serve(listener, authority, Some(load)));

        let apply = || async {
            execute(directory.path(), Operation::ApplyViewerPolicy {}, || {
                panic!("client must use the running collector's configuration file")
            })
            .await
            .unwrap()
        };
        let (reply, offline) = apply().await;
        assert!(!offline);
        assert!(matches!(
            reply,
            Reply::ViewerPolicyRefused { reason } if reason == "invalid viewer fixture"
        ));
        let (reply, offline) = apply().await;
        assert!(!offline);
        assert!(matches!(reply, Reply::Done {}));
        assert_eq!(attempts.load(std::sync::atomic::Ordering::SeqCst), 2);
        server.abort();
        let _ = server.await;
    }

    #[test]
    fn owner_cli_and_ipc_require_explicit_scope_and_endpoint_targets() {
        assert!(Cli::try_parse_from([
            "admin",
            "--state-dir",
            ".",
            "mint",
            "machine",
            "--owner",
            "owner@example.test",
            "--name",
            "monitor",
            "--rate",
            "2",
        ])
        .is_err());
        assert!(serde_json::from_value::<Operation>(json!({
            "action": "mint_delegated", "owner": "owner@example.test",
            "grant": {
                "holder": "agent", "verbs": ["send"], "targets": [{"node": "node"}],
                "expires_at": 123, "rate": 2
            }
        }))
        .is_err());
        assert!(
            serde_json::from_value::<Operation>(json!({"action": "list", "extra": true})).is_err()
        );
        assert!(
            serde_json::from_value::<Reply>(json!({"status": "done", "handle": "unexpected"}))
                .is_err()
        );
    }

    #[test]
    fn community_revoke_and_restore_take_the_exact_identity() {
        let Cli { args } = Cli::try_parse_from([
            "admin",
            "--state-dir",
            ".",
            "community",
            "revoke",
            "fixture",
            "https://community.fixture.test",
            "member",
        ])
        .unwrap();
        let operation = Operation::try_from(args.action).unwrap();
        assert_eq!(
            serde_json::to_value(&operation).unwrap(),
            json!({"action":"community_revoke","provider":"fixture",
                   "issuer":"https://community.fixture.test","subject":"member"})
        );
        assert!(Cli::try_parse_from([
            "admin",
            "--state-dir",
            ".",
            "community",
            "revoke",
            "fixture",
            "member"
        ])
        .is_err());
        let directory = state_dir();
        let authority = Authority::open(directory.path(), AuthorityConfig::default()).unwrap();
        let restore = || Operation::CommunityRestore {
            provider: "fixture".into(),
            issuer: "https://community.fixture.test".into(),
            subject: "member".into(),
        };
        assert!(matches!(apply(&authority, restore()), Reply::Refused {}));
        assert!(matches!(apply(&authority, operation), Reply::Done {}));
        assert!(matches!(apply(&authority, restore()), Reply::Done {}));
        let actions: Vec<_> = authority
            .audit_records()
            .unwrap()
            .into_iter()
            .map(|entry| entry.action)
            .collect();
        for action in [
            "community_revoked",
            "community_restored",
            "community_restore",
        ] {
            assert!(actions.iter().any(|seen| seen == action), "{action}");
        }
    }

    #[tokio::test]
    async fn owner_ipc_rejects_mismatched_peer_uid_and_oversize_frames() {
        let (mut sender, mut receiver) = UnixStream::pair().unwrap();
        assert!(check_peer(&sender, uid()).is_ok());
        if let Ok(peer) = sender.peer_cred() {
            assert!(check_peer(&sender, peer.uid().wrapping_add(1)).is_err());
        }
        sender.write_u32(MAX_FRAME_BYTES as u32 + 1).await.unwrap();
        assert!(matches!(
            read_frame::<Operation>(&mut receiver).await,
            Err(AdminError::Interrupted)
        ));
    }

    #[tokio::test]
    async fn owner_ipc_lock_held_without_socket_refuses_before_opening_store() {
        let directory = state_dir();
        let authority = Authority::open(directory.path(), AuthorityConfig::default()).unwrap();
        let sqlite = directory.path().join("authority.sqlite");
        let before = fs::read(&sqlite).unwrap();
        let result = execute(
            directory.path(),
            Operation::Revoke {
                record_id: "fixture-record".into(),
            },
            || panic!("live CLI must not load offline configuration"),
        )
        .await;
        assert!(matches!(result, Err(AdminError::Socket)));
        assert_eq!(fs::read(&sqlite).unwrap(), before);
        drop(authority);
    }

    #[tokio::test]
    async fn offline_inspections_leave_the_authority_db_unchanged_under_stale_config() {
        let directory = state_dir();
        let config = AuthorityConfig {
            allowlist: vec!["owner@example.test".into()],
            nodes: vec!["laptop".into()],
            ..AuthorityConfig::default()
        };
        let authority = Authority::open(directory.path(), config.clone()).unwrap();
        let owner = authority
            .login(
                "owner@example.test",
                "https://issuer.example.test",
                "fixture-owner",
                Some(b"fixture-refresh"),
            )
            .unwrap();
        authority.issue_native(&owner.record.record_id).unwrap();
        drop(authority);

        let stale = AuthorityConfig {
            allowlist: vec!["different@example.test".into()],
            ..config.clone()
        };
        let db = directory.path().join("authority.sqlite");
        let before = fs::read(&db).unwrap();
        let alias_root = state_dir();
        let parent_alias = alias_root.path().join("parent");
        std::os::unix::fs::symlink(directory.path().parent().unwrap(), &parent_alias).unwrap();
        let aliased_directory = parent_alias.join(directory.path().file_name().unwrap());
        for settings in [stale, config.clone()] {
            let (list, offline) = execute(&aliased_directory, Operation::List {}, || {
                Ok(settings.clone())
            })
            .await
            .unwrap();
            assert!(offline);
            let Reply::Listed { records } = list else {
                panic!("expected records")
            };
            assert_eq!(records.len(), 2);
            assert!(
                fs::read(&db).unwrap() == before,
                "offline list changed authority.sqlite"
            );

            let (audit, offline) =
                execute(&aliased_directory, Operation::Audit {}, || Ok(settings))
                    .await
                    .unwrap();
            assert!(offline);
            let Reply::Audited { records } = audit else {
                panic!("expected audit")
            };
            assert!(records.iter().any(|row| row.action == "issue"));
            assert!(
                fs::read(&db).unwrap() == before,
                "offline audit changed authority.sqlite"
            );
        }

        let real_db = directory.path().join("relocated-authority.sqlite");
        fs::rename(&db, &real_db).unwrap();
        std::os::unix::fs::symlink(&real_db, &db).unwrap();
        for operation in [Operation::List {}, Operation::Audit {}] {
            assert!(matches!(
                execute(&aliased_directory, operation, || unreachable!()).await,
                Err(AdminError::Configuration)
            ));
        }
        assert!(fs::read(real_db).unwrap() == before);
    }

    #[tokio::test]
    async fn owner_cli_issues_once_lists_metadata_and_revokes_live_then_offline() {
        use super::super::authority::{handle_digest, Carrier};

        let directory = state_dir();
        let email = "owner@example.test";
        let config = AuthorityConfig {
            allowlist: vec![email.to_owned()],
            nodes: vec!["laptop".into()],
            ..AuthorityConfig::default()
        };
        let authority = Authority::open(directory.path(), config.clone()).unwrap();
        let browser = authority
            .login(email, "https://issuer.example.test", "fixture-owner", None)
            .unwrap();
        let owner = browser.record.principal.clone();
        let listener = bind(directory.path(), &authority).unwrap();
        assert_eq!(
            fs::symlink_metadata(directory.path().join(SOCKET))
                .unwrap()
                .mode()
                & 0o7777,
            0o600
        );
        let server = tokio::spawn(serve(listener, authority.clone(), None));

        let (reply, offline) = execute(
            directory.path(),
            Operation::MintMachine {
                owner: owner.clone(),
                name: "fixture-monitor".into(),
                scope: vec![Scope::Fleet],
                expires_at: None,
                rate: 2,
                permissions: None,
            },
            || panic!("live CLI must not reload config"),
        )
        .await
        .unwrap();
        assert!(!offline);
        let Reply::Issued { handle } = reply else {
            panic!("expected a live issue reply");
        };
        let mut output = Vec::new();
        print_reply(
            Reply::Issued {
                handle: handle.clone(),
            },
            &mut output,
        )
        .unwrap();
        assert!(output == format!("{handle}\n").as_bytes());

        let grant = directory.path().join("grant.json");
        fs::write(
            &grant,
            json!({
                "holder": "fixture-agent",
                "verbs": ["send"],
                "targets": [{"node": "laptop", "endpoint": "worker@laptop"}],
                "expires_at": crate::storage::now_epoch_secs() + 60,
                "rate": 1,
                "read_scope": [{"kind": "node", "node": "laptop"}]
            })
            .to_string(),
        )
        .unwrap();
        let operation = Operation::try_from(Action::Mint {
            class: Mint::Delegated {
                owner: owner.clone(),
                grant_file: grant,
            },
        })
        .unwrap();
        let (reply, offline) = execute(directory.path(), operation, || unreachable!())
            .await
            .unwrap();
        assert!(!offline);
        let Reply::Issued { handle: delegated } = reply else {
            panic!("expected a staged delegated record");
        };
        assert!(
            matches!(
                authority.admit(&delegated, Carrier::Bearer),
                Err(AuthorityError::Denied)
            ),
            "production admits a delegated record before the management panel"
        );

        let record = authority.admit(&handle, Carrier::Bearer).unwrap();
        let (reply, offline) = execute(directory.path(), Operation::List {}, || unreachable!())
            .await
            .unwrap();
        assert!(!offline);
        let mut output = Vec::new();
        print_reply(reply, &mut output).unwrap();
        let digest = hex::encode(handle_digest(&handle).unwrap());
        let text = std::str::from_utf8(&output).unwrap();
        assert!(!text.contains(&handle));
        assert!(!text.contains(&digest[..8]));
        let listed: Vec<Value> = serde_json::from_slice(&output).unwrap();
        assert!(listed.contains(&json!({
            "record_id": record.record_id,
            "class": "machine",
            "principal": record.principal,
            "on_behalf_of": owner,
            "created_at": record.created_at,
            "last_used_at": record.last_used_at
        })));

        let (reply, offline) = execute(
            directory.path(),
            Operation::Revoke {
                record_id: record.record_id,
            },
            || unreachable!(),
        )
        .await
        .unwrap();
        assert!(!offline);
        assert!(matches!(reply, Reply::Done {}));
        assert!(authority.admit(&handle, Carrier::Bearer).is_err());
        assert!(authority
            .audit_records()
            .unwrap()
            .iter()
            .any(|row| row.action == "revoke"));

        server.abort();
        let _ = server.await;
        assert!(!directory.path().join(SOCKET).exists());
        drop(authority);
        let (reply, offline) = execute(
            directory.path(),
            Operation::Revoke {
                record_id: browser.record.record_id,
            },
            || Ok(config.clone()),
        )
        .await
        .unwrap();
        assert!(offline);
        assert!(matches!(reply, Reply::Done {}));
        let restarted = Authority::open(directory.path(), config).unwrap();
        assert!(restarted.admit(&browser.handle, Carrier::Cookie).is_err());
    }

    #[test]
    fn revoke_accepts_leading_hyphen_record_id() {
        use clap::Parser;
        #[derive(Parser)]
        struct Cli {
            #[command(flatten)]
            args: Args,
        }
        let dash_id = "-T4LRTdJV0Fgpfn_rX9zcH8sgK4jGeOjm8IucnLK8_0";
        let parsed = Cli::try_parse_from(["admin", "--state-dir", "/tmp/s", "revoke", dash_id])
            .expect("leading-hyphen record_id must parse");
        assert!(matches!(
            parsed.args.action,
            Action::Revoke { ref record_id } if record_id == dash_id
        ));

        let dash_sub = "-community-subject-id";
        for action in ["revoke", "restore"] {
            let parsed = Cli::try_parse_from([
                "admin",
                "--state-dir",
                "/tmp/s",
                "community",
                action,
                "prov",
                "https://iss.example",
                dash_sub,
            ])
            .expect("leading-hyphen community subject must parse");
            match parsed.args.action {
                Action::Community {
                    action:
                        CommunityAction::Revoke { subject, .. }
                        | CommunityAction::Restore { subject, .. },
                } => assert_eq!(subject, dash_sub),
                other => panic!("unexpected action: {other:?}"),
            }
        }
    }
}
