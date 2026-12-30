use clap::{Parser, Subcommand};
use std::io;
use std::path::PathBuf;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::broadcast;
use tracing::info;
use tracing_subscriber::EnvFilter;

use xmsg::http::{build_router, build_unix_router_with_enrollment, AppState};
use xmsg::mcp::{run_mcp_loop, McpConfig};
use xmsg::registry::resolve_sessions_dirs;
use xmsg::storage;

mod doctor;
mod operator;
mod owner_notifier;
mod service_exec;
mod watch;

#[derive(Parser, Debug)]
#[command(
    name = "xmsg",
    version,
    about = "Fast, lightweight local HTTP bridge into live agent sessions"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(clap::Args, Debug)]
struct ActivityArgs {
    #[command(subcommand)]
    command: ActivitySubcommand,
}

#[derive(clap::Subcommand, Debug)]
enum ActivitySubcommand {
    /// Fail-open bounded hook handler for a harness
    Hook {
        /// Harness name: claude, codex, agy, opencode, pi, hermes
        harness: String,
        /// Enable correlated tool-id resolution
        #[arg(long)]
        correlated: bool,
        /// Override agent.sock path
        #[arg(long, env = "XMSG_AGENT_SOCK")]
        sock: Option<PathBuf>,
    },
}

#[derive(clap::Args, Debug)]
struct UsageArgs {
    #[command(subcommand)]
    command: UsageSubcommand,
}

#[derive(clap::Subcommand, Debug)]
enum UsageSubcommand {
    /// Fail-open bounded stdin passthrough tap for provider context usage
    Tap {
        /// Usage source: claude-statusline
        #[arg(long, default_value = "claude-statusline")]
        source: String,
        /// Explicit session ID (otherwise attributed by agent.sock peer)
        #[arg(long)]
        session_id: Option<String>,
        /// Explicit Codex session path/ID
        #[arg(long)]
        codex_session: Option<String>,
        /// Override agent.sock path
        #[arg(long, env = "XMSG_AGENT_SOCK")]
        sock: Option<PathBuf>,
    },
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Inspect or request context compaction on one local executor generation
    Session {
        #[command(subcommand)]
        command: xmsg::session_cli::Session,
    },
    /// Read or decide executor approvals and hand over an approval role as a verified session
    Approval(operator::ApprovalArgs),
    /// Collect authorized read-only observation metadata
    ObserveCollector(xmsg::observe_collector::Args),

    /// Inspect the Mission Control fleet after device approval
    MissionControl(xmsg::mission_control_client::Args),

    /// Session activity hook helpers
    Activity(ActivityArgs),

    /// Bounded usage tap helpers
    Usage(UsageArgs),

    /// List mesh recipients and node status
    List(operator::ListArgs),

    /// Read or set the calling session's label
    Label(operator::LabelArgs),

    /// Add or remove a capability tag on the calling session
    Tag(operator::TagArgs),

    /// Find a session without attaching or resuming it
    Locate(operator::LocateArgs),

    /// Inspect local setup without repairing state
    Doctor(doctor::DoctorArgs),

    /// Preview a reversible per-user harness adapter; writes require --apply
    Install {
        #[command(subcommand)]
        adapter: xmsg::install::Adapter,
    },
    /// Preview removal of unchanged owned adapter entries; writes require --apply
    Uninstall {
        #[command(subcommand)]
        adapter: xmsg::install::Adapter,
    },

    /// Watch recipients and local message observations
    Watch(watch::WatchArgs),

    /// Send a message through the local daemon
    Send(operator::SendArgs),

    /// Read replies to a message
    Replies(operator::RepliesArgs),

    /// Show stored message metadata and replies
    Show(operator::ShowArgs),

    /// Run an ordinary command-backed service
    Service(service_exec::ServiceArgs),

    /// Start the HTTP bridge server
    Serve(Box<ServeArgs>),

    /// Run the stdio MCP server for agent harnesses
    Mcp(McpArgs),

    /// Register credentials with running xmsg server
    Register(RegisterArgs),

    /// Explicitly revoke or unregister a session (e.g. `--codex-session <P>`)
    Unregister(UnregisterArgs),

    /// Manage manual peer-to-peer pairing
    Pair(PairArgs),

    /// Load a peers file with every rule `serve` applies, and exit 0 or name the failure
    #[command(
        long_about = "Validate a peers file (the same rules `serve` applies at startup); exit 0 if valid, otherwise print the failing rule. Use it in CI or before a deploy."
    )]
    CheckPeers(CheckPeersArgs),
    /// Enroll this machine through an OIDC identity provider
    Enroll(xmsg::enroll_cli::Args),
    /// Manage the local enrollment authority
    EnrollCa(EnrollCaArgs),

    /// Manage declared plugin harness descriptors on the local daemon
    Harness(operator::HarnessArgs),

    /// Capture or verify an online state-only SQLite backup
    Backup(xmsg::backup::BackupArgs),

    /// Initialize, import, inspect, or resume a sealed-history root
    History(xmsg::backup::history::HistoryArgs),

    /// Node-side public observer selection
    Observe(ObserveArgs),

    /// Run a prototype native harness hook adapter
    Hook(HookArgs),
}

#[derive(Parser, Debug)]
pub struct HookArgs {
    #[command(subcommand)]
    pub command: HookCommand,
}

#[derive(Subcommand, Debug)]
pub enum HookCommand {
    /// Claude Code PermissionRequest hook adapter (prototype)
    ClaudePermission(ClaudePermissionArgs),
    /// Codex CLI PermissionRequest hook adapter (opt-in)
    CodexPermission(CodexPermissionArgs),
}

#[derive(Parser, Debug)]
pub struct ClaudePermissionArgs {
    /// Path to agent unix domain socket
    #[arg(long, env = "XMSG_AGENT_SOCK")]
    pub agent_sock: Option<PathBuf>,

    /// Path to node SQLite database (used to locate the daemon's runtime directory)
    #[arg(long, env = "XMSG_DB_PATH")]
    pub db_path: Option<PathBuf>,

    /// Override detected Claude Code version (defaults to `claude --version`)
    #[arg(long, env = "XMSG_CLAUDE_VERSION")]
    pub claude_version: Option<String>,

    /// Maximum seconds to wait for a decision before falling back to the terminal prompt
    #[arg(long, default_value_t = 55)]
    pub timeout_secs: u64,
}

#[derive(Parser, Debug)]
pub struct CodexPermissionArgs {
    /// Path to agent unix domain socket
    #[arg(long, env = "XMSG_AGENT_SOCK")]
    pub agent_sock: Option<PathBuf>,

    /// Path to node SQLite database (used to locate the daemon's runtime directory)
    #[arg(long, env = "XMSG_DB_PATH")]
    pub db_path: Option<PathBuf>,

    /// Override detected Codex CLI version (defaults to `codex --version`)
    #[arg(long, env = "XMSG_CODEX_VERSION")]
    pub codex_version: Option<String>,

    /// Maximum seconds to wait for a decision before falling back to the terminal prompt
    #[arg(long, default_value_t = 55)]
    pub timeout_secs: u64,
}

#[derive(Parser, Debug)]
pub struct ObserveArgs {
    #[command(subcommand)]
    pub command: ObserveCommand,
}

#[derive(Subcommand, Debug)]
pub enum ObserveCommand {
    /// Per-generation public overrides, keyed by session ID and recorded generation
    Public(ObservePublicArgs),
}

#[derive(Parser, Debug)]
pub struct ObservePublicArgs {
    /// Node state database
    #[arg(long = "db-path", env = "XMSG_DB_PATH", global = true)]
    pub db_path: Option<PathBuf>,
    #[command(subcommand)]
    pub action: ObservePublicAction,
}

#[derive(Subcommand, Debug)]
pub enum ObservePublicAction {
    /// Force one recorded generation public
    SetPublic {
        session_id: String,
        generation: String,
        #[arg(long, value_enum, default_value_t = PublicActivation::Forward)]
        activation: PublicActivation,
    },
    /// Force one recorded generation private
    SetPrivate {
        session_id: String,
        generation: String,
    },
    /// Remove this source's (the CLI's) override for one generation
    Clear {
        session_id: String,
        generation: String,
    },
    /// List recorded generations and, with a selection config, their verdicts
    List {
        #[arg(long, env = "XMSG_PUBLIC_SELECTION_CONFIG")]
        config: Option<PathBuf>,
    },
}

#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublicActivation {
    Forward,
    Backfill,
}

#[derive(Parser, Debug)]
pub struct UnregisterArgs {
    /// Deliberately revoke a Codex root session ID (`RevokedByOperator`, sticky across resume)
    #[arg(long = "codex-session")]
    pub codex_session: String,

    /// Agent socket path (defaults to $XDG_RUNTIME_DIR/xmsg/agent.sock)
    #[arg(long, env = "XMSG_AGENT_SOCK")]
    pub sock: Option<PathBuf>,
}

#[derive(Parser, Debug)]
pub struct EnrollCaArgs {
    #[arg(long = "enroll-ca-dir")]
    pub ca_dir: Option<PathBuf>,
    #[arg(long, env = "XMSG_HTTP_SOCK")]
    pub http_sock: Option<PathBuf>,
    #[arg(long = "enroll-policy")]
    pub policy: Option<PathBuf>,
    #[arg(long = "db-path", env = "XMSG_DB_PATH")]
    pub db_path: Option<PathBuf>,
    #[command(subcommand)]
    pub action: EnrollCaAction,
}
#[derive(Subcommand, Debug)]
pub enum EnrollCaAction {
    Init,
    List,
    Bind {
        user: String,
        provider: String,
        sub: String,
    },
    Unbind {
        user: String,
    },
    Pending,
    Approve {
        #[arg(allow_hyphen_values = true)]
        request_id: String,
        #[arg(long)]
        user: String,
        #[arg(long)]
        host: String,
        #[arg(long)]
        spki_sha256: String,
    },
    Deny {
        #[arg(allow_hyphen_values = true)]
        request_id: String,
    },
}

#[derive(Parser, Debug)]
pub struct CheckPeersArgs {
    /// Path to the peers file (JSON)
    pub peers_file: PathBuf,

    /// This node's federation certificate (PEM); with it, the peers file is also checked
    /// against this node's own name and key
    #[arg(long)]
    pub fed_cert: Option<PathBuf>,
}

#[derive(Parser, Debug)]
pub struct RegisterArgs {
    #[command(subcommand)]
    pub harness: RegisterHarness,
}

#[derive(Subcommand, Debug)]
pub enum RegisterHarness {
    /// Register Antigravity session credentials
    Agy(RegisterAgyArgs),

    /// Claude Code subagent hook handler (PreToolUse, SubagentStart, PostToolUse, SubagentStop)
    Claude(RegisterClaudeArgs),

    /// Codex CLI lifecycle and subagent hook handler
    Codex(RegisterCodexArgs),
}

#[derive(Parser, Debug)]
pub struct RegisterCodexArgs {
    /// Hook mode for Codex hooks
    #[arg(long)]
    pub hook: bool,

    /// Hook event when `--hook` is passed
    #[arg(long, default_value = "")]
    pub event: String,

    /// Deliberately revoke a Codex root session ID (`RevokedByOperator`, sticky across resume)
    #[arg(long, conflicts_with = "unrevoke")]
    pub revoke: Option<String>,

    /// Clear `RevokedByOperator` on a Codex root session ID back to `StaleAfterResume`
    #[arg(long, conflicts_with = "revoke")]
    pub unrevoke: Option<String>,

    /// Agent socket path (defaults to $XDG_RUNTIME_DIR/xmsg/agent.sock)
    #[arg(long, env = "XMSG_AGENT_SOCK")]
    pub sock: Option<PathBuf>,

    /// Optional label override to assign to the registered Codex session
    #[arg(long)]
    pub label: Option<String>,
}

#[derive(Parser, Debug)]
pub struct RegisterClaudeArgs {
    /// Hook mode for Claude Code hooks
    #[arg(long)]
    pub hook: bool,

    /// Agent socket override (otherwise resolved from the selected installation)
    #[arg(long, env = "XMSG_AGENT_SOCK")]
    pub sock: Option<PathBuf>,

    /// Database selecting the same state-derived endpoint set as serve
    #[arg(long, env = "XMSG_DB_PATH")]
    pub db_path: Option<PathBuf>,
}

#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgyHookEvent {
    PreInvocation,
    PreToolUse,
    Stop,
}

#[derive(Parser, Debug)]
pub struct RegisterAgyArgs {
    /// Registration socket path (defaults to $XDG_RUNTIME_DIR/xmsg/register.sock; on macOS without it, the Darwin user temp dir)
    #[arg(long, env = "XMSG_REGISTER_SOCK")]
    pub sock: Option<PathBuf>,

    /// Agent socket path for subagent hook frames (defaults to the directory of `--sock` or $XDG_RUNTIME_DIR/xmsg/agent.sock)
    #[arg(long, env = "XMSG_AGENT_SOCK")]
    pub agent_sock: Option<PathBuf>,

    /// Hook mode for agy hooks
    #[arg(long)]
    pub hook: bool,

    /// Hook event when `--hook` is passed
    #[arg(long, value_enum, default_value_t = AgyHookEvent::PreInvocation)]
    pub event: AgyHookEvent,

    /// URL of xmsg HTTP server (for checking session credentials in hook mode)
    #[arg(long, env = "XMSG_URL", default_value = "http://127.0.0.1:7787")]
    pub url: String,

    /// Label to assign to the registered Antigravity session
    #[arg(long, env = "XMSG_AGY_LABEL", default_value = "agy")]
    pub label: String,
}

#[derive(clap::Args, Debug)]
pub struct FederationListeners {
    /// Federation listen address (IP:PORT), e.g. <ts-ip>:7788
    #[arg(long, env = "XMSG_FED_LISTEN")]
    pub fed_listen: Option<String>,
    /// Opt in to the staged destination Messaging listener using federation mTLS.
    #[cfg(feature = "mc-contracts")]
    #[arg(long)]
    pub messaging_grpc_listen: Option<std::net::SocketAddr>,

    /// Federation observation projection requests per minute per peer.
    #[arg(long, env = "XMSG_OBSERVE_PER_MINUTE", default_value_t = xmsg::fed::DEFAULT_OBSERVE_PER_MINUTE, value_parser = clap::value_parser!(u32).range(1..))]
    pub observe_per_minute: u32,
}

#[derive(Parser, Debug)]
pub struct ServeArgs {
    /// Explicit node-local sources for Mission Control harness transcripts.
    #[arg(long, env = "XMSG_HARNESS_TRANSCRIPT_CONFIG")]
    pub harness_transcript_config: Option<PathBuf>,

    /// Public observer selection config: which session generations this node may publish. Absent: none.
    #[arg(long, env = "XMSG_PUBLIC_SELECTION_CONFIG")]
    pub public_selection_config: Option<PathBuf>,

    /// Grace after verified idle before notifying the sender of an open awaited reply.
    #[arg(long, env = "XMSG_AWAITED_REPLY_GRACE_SECS", default_value_t = 600, value_parser = clap::value_parser!(u64).range(1..))]
    pub awaited_reply_grace_secs: u64,

    /// Opt in to an owner-local attribution query for this lifecycle socket; qualification remains unavailable by default.
    #[arg(long)]
    pub executor_lifecycle_socket: Option<PathBuf>,

    /// Override the attribution query socket path (requires the lifecycle endpoint).
    #[arg(long, requires = "executor_lifecycle_socket")]
    pub executor_attribution_sock: Option<PathBuf>,

    /// Forward federated executor calls (`POST /fed/v2/executor/call`) from peers granted an
    /// executor right to this executor lifecycle socket; off when unset.
    #[arg(long, env = "XMSG_EXECUTOR_FORWARD_SOCKET")]
    pub executor_forward_socket: Option<PathBuf>,

    /// Node-local approval socket for remote Decide.
    #[arg(long, requires_all = ["executor_forward_socket", "approval_credential_file"])]
    pub approval_socket: Option<PathBuf>,

    /// Node-local approval credential file for remote Decide.
    #[arg(long, requires = "approval_socket")]
    pub approval_credential_file: Option<PathBuf>,

    /// Keep forwarded read rows in the node's executor forward audit this long (seconds).
    #[arg(long, default_value_t = xmsg::executor_forward::DEFAULT_READ_RETENTION_SECS)]
    pub executor_forward_read_retention_secs: u64,

    /// Keep forwarded effect rows in the node's executor forward audit this long (seconds).
    #[arg(long, default_value_t = xmsg::executor_forward::DEFAULT_EFFECT_RETENTION_SECS)]
    pub executor_forward_effect_retention_secs: u64,
    /// Read session context tags and masking policy from a TOML file.
    #[arg(long, env = "XMSG_CONTEXT_TAGS_CONFIG")]
    pub context_tags_config: Option<PathBuf>,

    /// Disable collection and publication of session context tags.
    #[arg(long, env = "XMSG_NO_CONTEXT_TAGS")]
    pub no_context_tags: bool,

    /// Omit a context field (or * for all fields) on local, federation, or observe output.
    #[arg(
        long = "context-mask",
        env = "XMSG_CONTEXT_MASK",
        value_delimiter = ','
    )]
    pub context_mask: Vec<String>,

    /// Optional TCP listen address (IP:PORT), for environments like Kubernetes pods where loopback is a private netns. With no flag, no TCP socket is bound.
    #[arg(long, env = "XMSG_LISTEN")]
    pub listen: Option<String>,

    /// Run as a leaf node (in-pod sidecar, loopback HTTP only, outbound-only federation client)
    #[arg(long, env = "XMSG_LEAF")]
    pub leaf: bool,

    /// Leaf principal (e.g. "svc:matrix"). Repeat with explicit svc: names for bound services.
    #[arg(long, env = "XMSG_LEAF_PRINCIPAL")]
    pub leaf_principal: Vec<String>,

    /// Path to unix domain socket for HTTP server (defaults to the managed runtime directory: $XDG_RUNTIME_DIR/xmsg/http.sock or /tmp/xmsg-<uid>-<12hex>/http.sock on Linux, /private/tmp/xmsg-<uid>-<12hex>/http.sock on macOS)
    #[arg(long, env = "XMSG_HTTP_SOCK")]
    pub http_sock: Option<PathBuf>,

    /// Path to session metadata directory (repeatable, or separated by ':' in env XMSG_SESSIONS_DIR; defaults to ~/.claude/sessions)
    #[arg(
        long = "sessions-dir",
        env = "XMSG_SESSIONS_DIR",
        value_delimiter = ':'
    )]
    pub sessions_dirs: Vec<PathBuf>,

    /// Maximum request body size in bytes
    #[arg(
        long,
        env = "XMSG_MAX_BODY",
        default_value_t = storage::DEFAULT_MAX_BODY_BYTES
    )]
    pub max_body: usize,

    /// Maximum attachment size in bytes
    #[arg(long, env = "XMSG_MAX_ATTACHMENT_BYTES", default_value_t = 8 * 1024 * 1024)]
    pub max_attachment_bytes: usize,

    /// Path to SQLite database
    #[arg(long, env = "XMSG_DB_PATH")]
    pub db_path: Option<PathBuf>,

    /// Opt in to the staged generic Requests/Controls/DecisionHistory gRPC listener (prototype)
    #[cfg(feature = "mc-contracts")]
    #[arg(long)]
    pub requests_grpc_listen: Option<std::net::SocketAddr>,

    /// Shared bearer/x-fixture token for the staged Requests gRPC listener
    #[cfg(feature = "mc-contracts")]
    #[arg(long, env = "XMSG_REQUESTS_GRPC_TOKEN")]
    pub requests_grpc_token: Option<String>,

    /// Reply TTL in seconds (default 7 days: 604800)
    #[arg(long, env = "XMSG_REPLY_TTL", default_value_t = 604800)]
    pub reply_ttl: u64,

    /// Keep the text of each send this node accepts in its database, so an owner's Mission Control can show it on request (off by default; starting with it off deletes every stored body)
    #[arg(long, env = "XMSG_CAPTURE_MESSAGE_BODIES")]
    pub capture_message_bodies: bool,

    /// Which messages `--capture-message-bodies` retains (`all` or `owner_attested_outbound`)
    #[arg(
        long,
        value_enum,
        default_value_t = xmsg::message_body::CaptureScope::All,
        requires = "capture_message_bodies"
    )]
    pub capture_message_bodies_scope: xmsg::message_body::CaptureScope,

    /// Keep exact local recipient copies of authenticated direct inbound messages.
    #[arg(
        long,
        env = "XMSG_CAPTURE_RECIPIENT_MESSAGE_BODIES",
        requires = "capture_message_bodies"
    )]
    pub capture_recipient_message_bodies: bool,

    /// How long captured message bodies are kept, in seconds (default 7 days: 604800)
    #[arg(long, env = "XMSG_MESSAGE_BODY_RETENTION_SECS", default_value_t = xmsg::message_body::DEFAULT_RETENTION_SECS, value_parser = clap::value_parser!(u64).range(1..=i64::MAX as u64))]
    pub message_body_retention_secs: u64,

    /// Authenticated owner text and transcript reads per peer per minute
    #[arg(long, env = "XMSG_OBSERVE_TEXT_PER_MINUTE", default_value_t = xmsg::fed::DEFAULT_OBSERVE_TEXT_PER_MINUTE, value_parser = clap::value_parser!(u32).range(1..))]
    pub observe_text_per_minute: u32,

    /// Idempotency key retention window in seconds (default 24h: 86400)
    #[arg(long, env = "XMSG_IDEMPOTENCY_TTL", default_value_t = 86400)]
    pub idempotency_ttl: u64,

    /// Per-service pending queue capacity (default: 100)
    #[arg(
        long,
        env = "XMSG_SVC_QUEUE_CAP",
        default_value_t = storage::MAX_SVC_QUEUE_PER_SESSION
    )]
    pub svc_queue_cap: usize,

    /// Maximum stored rows for each leaf peer's mailbox (0 refuses new rows)
    #[arg(long, env = "XMSG_PEER_MAILBOX_MAX_ROWS", default_value_t = storage::DEFAULT_PEER_MAILBOX_MAX_ROWS, value_parser=clap::value_parser!(u64).range(..=i64::MAX as u64))]
    pub peer_mailbox_max_rows: u64,

    /// Maximum stored payload/metadata bytes for each leaf peer's mailbox
    #[arg(long, env = "XMSG_PEER_MAILBOX_MAX_BYTES", default_value_t = storage::DEFAULT_PEER_MAILBOX_MAX_BYTES, value_parser=clap::value_parser!(u64).range(..=i64::MAX as u64))]
    pub peer_mailbox_max_bytes: u64,

    /// Maximum stored rows across all pattern-admitted leaf mailboxes
    #[arg(long, default_value_t = storage::DEFAULT_ADMITTED_MAILBOX_MAX_ROWS, value_parser=clap::value_parser!(u64).range(..=i64::MAX as u64))]
    pub admitted_mailbox_max_rows: u64,

    /// Maximum stored bytes across all pattern-admitted leaf mailboxes
    #[arg(long, default_value_t = storage::DEFAULT_ADMITTED_MAILBOX_MAX_BYTES, value_parser=clap::value_parser!(u64).range(..=i64::MAX as u64))]
    pub admitted_mailbox_max_bytes: u64,

    /// Registration socket path (defaults to the managed runtime directory: $XDG_RUNTIME_DIR/xmsg/register.sock or /tmp/xmsg-<uid>-<12hex>/register.sock on Linux, /private/tmp/xmsg-<uid>-<12hex>/register.sock on macOS)
    #[arg(long, env = "XMSG_REGISTER_SOCK")]
    pub register_sock: Option<PathBuf>,

    /// Agent socket path (defaults to the managed runtime directory: $XDG_RUNTIME_DIR/xmsg/agent.sock or /tmp/xmsg-<uid>-<12hex>/agent.sock on Linux, /private/tmp/xmsg-<uid>-<12hex>/agent.sock on macOS)
    #[arg(long, env = "XMSG_AGENT_SOCK")]
    pub agent_sock: Option<PathBuf>,

    /// Leaf register socket path (defaults to the managed runtime directory's register.sock)
    #[arg(long, env = "XMSG_LEAF_REGISTER_SOCK")]
    pub leaf_register_sock: Option<PathBuf>,

    /// Trusted Antigravity executable paths (comma-separated or multiple flags; matched by canonical file name unless --agy-exe-strict is set)
    #[arg(long = "agy-exe", env = "XMSG_AGY_EXE", value_delimiter = ',')]
    pub agy_exes: Vec<PathBuf>,

    /// Require exact canonical path match for --agy-exe instead of default file-name match
    #[arg(long = "agy-exe-strict", env = "XMSG_AGY_EXE_STRICT")]
    pub agy_exe_strict: bool,

    /// Trusted Codex executable paths (comma-separated or multiple flags; matched by canonical file name unless --codex-exe-strict is set)
    #[arg(long = "codex-exe", env = "XMSG_CODEX_EXE", value_delimiter = ',')]
    pub codex_exes: Vec<PathBuf>,

    /// Require exact canonical path match for --codex-exe instead of default file-name match
    #[arg(long = "codex-exe-strict", env = "XMSG_CODEX_EXE_STRICT")]
    pub codex_exe_strict: bool,

    /// Trusted Codex home directories (repeatable, or separated by ':' in env XMSG_CODEX_HOME; defaults to $CODEX_HOME or ~/.codex)
    #[arg(long = "codex-home", env = "XMSG_CODEX_HOME", value_delimiter = ':')]
    pub codex_homes: Vec<PathBuf>,

    /// Trusted Svc daemon executable paths per name (format: NAME=PATH, repeatable or comma-separated)
    #[arg(long = "svc-exe", env = "XMSG_SVC_EXE", value_delimiter = ',')]
    pub svc_exes: Vec<String>,

    /// Path to peers configuration file (JSON)
    #[arg(long, env = "XMSG_PEERS_FILE")]
    pub peers_file: Option<PathBuf>,

    /// Optional path to declared plugin harness descriptors file (JSON)
    #[arg(long, env = "XMSG_HARNESSES_FILE")]
    pub harnesses_file: Option<PathBuf>,

    #[command(flatten)]
    pub federation_listeners: FederationListeners,

    /// Path to federation TLS certificate (PEM)
    #[arg(long, env = "XMSG_FED_CERT")]
    pub fed_cert: Option<PathBuf>,

    /// Path to federation TLS private key (PEM)
    #[arg(long, env = "XMSG_FED_KEY")]
    pub fed_key: Option<PathBuf>,

    /// Dynamic federation TLS credential and CA reload interval in seconds (default: 30)
    #[arg(long, env = "XMSG_FED_RELOAD_INTERVAL_SECS", default_value = "30")]
    pub fed_reload_interval_secs: u64,
    /// Separate optional enrollment HTTPS listener (IP:PORT)
    #[arg(long)]
    pub enroll_listen: Option<std::net::SocketAddr>,
    /// Owner-private enrollment root directory
    #[arg(long)]
    pub enroll_ca_dir: Option<PathBuf>,

    /// Enable optional session activity export (off by default)
    #[arg(long, env = "XMSG_ACTIVITY")]
    pub activity: bool,

    /// Use correlated PostToolUse prompt resolution when native IDs are proven (off by default)
    #[arg(long, env = "XMSG_ACTIVITY_CORRELATED")]
    pub activity_correlated: bool,
    /// Enrollment provider and issuance policy JSON
    #[arg(long)]
    pub enroll_policy: Option<PathBuf>,
    /// Existing enrolled identity directory and automatic renewal state
    #[arg(long)]
    pub enroll_state: Option<PathBuf>,

    /// Set only by an embedding process (Mission Control): the leaf hands it the router instead of
    /// binding a listener, and stops when it closes `shutdown`.
    #[arg(skip)]
    pub embed: Option<Embed>,
}

/// The handoff between an embedded leaf and the process that runs it. The embedded leaf binds no
/// socket and registers no signal handler: the embedder owns the process's signals.
pub struct Embed {
    pub router: tokio::sync::oneshot::Sender<axum::Router>,
    pub shutdown: tokio::sync::oneshot::Receiver<()>,
}

impl std::fmt::Debug for Embed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Embed")
    }
}

#[derive(Parser, Debug)]
pub struct McpArgs {
    /// Database selecting the same state-derived endpoint set as serve
    #[arg(long, env = "XMSG_DB_PATH")]
    pub db_path: Option<PathBuf>,
    /// Path to session metadata directory (repeatable, or separated by ':' in env XMSG_SESSIONS_DIR; defaults to ~/.claude/sessions)
    #[arg(
        long = "sessions-dir",
        env = "XMSG_SESSIONS_DIR",
        value_delimiter = ':'
    )]
    pub sessions_dirs: Vec<PathBuf>,

    /// URL of xmsg HTTP server
    #[arg(long, env = "XMSG_URL", default_value = "http://127.0.0.1:7787")]
    pub xmsg_url: String,

    /// HTTP unix socket path
    #[arg(long, env = "XMSG_HTTP_SOCK")]
    pub http_sock: Option<PathBuf>,

    /// Agent socket override (otherwise resolved from the selected installation)
    #[arg(long, env = "XMSG_AGENT_SOCK")]
    pub agent_sock: Option<PathBuf>,

    /// Enable local teams tools through this executor's owner-trust lifecycle socket.
    #[arg(long, env = "XMSG_MCP_EXECUTOR_LIFECYCLE_SOCKET")]
    pub executor_lifecycle_socket: Option<PathBuf>,

    /// Expose only the reply tool (no list, no send)
    #[arg(long, env = "XMSG_REPLY_ONLY")]
    pub reply_only: bool,
}

fn resolve_db_path(path: Option<PathBuf>) -> PathBuf {
    resolve_db_path_checked(path).unwrap_or_else(|_| PathBuf::new())
}

fn observe_public(args: ObservePublicArgs) -> Result<(), Box<dyn std::error::Error>> {
    use xmsg::public_selection::{self as ps, Action, Activation, Key, Source};
    let db_path = resolve_db_path_checked(args.db_path)?;
    // Display, not Debug: the error names what to do next.
    let mut db = ps::open_node_db(&db_path).map_err(|e| e.to_string())?;
    let (key, action, activation) = match args.action {
        ObservePublicAction::List { config } => {
            let config = config.map(|p| ps::Config::load(&p)).transpose()?;
            let mut rows = Vec::new();
            for generation in ps::generations(&db)? {
                let verdict = config
                    .as_ref()
                    .map(|c| ps::verdict(&db, c, &generation.key))
                    .transpose()?;
                rows.push(serde_json::json!({ "generation": generation, "verdict": verdict }));
            }
            println!("{}", serde_json::to_string_pretty(&rows)?);
            return Ok(());
        }
        ObservePublicAction::SetPublic {
            session_id,
            generation,
            activation,
        } => (
            Key::new(session_id, generation),
            Action::Public,
            match activation {
                PublicActivation::Forward => Activation::Forward,
                PublicActivation::Backfill => Activation::Backfill,
            },
        ),
        ObservePublicAction::SetPrivate {
            session_id,
            generation,
        } => (
            Key::new(session_id, generation),
            Action::Private,
            Activation::Forward,
        ),
        ObservePublicAction::Clear {
            session_id,
            generation,
        } => (
            Key::new(session_id, generation),
            Action::Clear,
            Activation::Forward,
        ),
    };
    let seq = ps::write_override(
        &mut db,
        &key,
        Source::Cli,
        action,
        activation,
        &ps::cli_actor(),
        xmsg::storage::now_epoch_secs(),
    )
    .map_err(|e| e.to_string())?;
    println!(
        "{}",
        serde_json::json!({ "seq": seq, "key": key, "action": action, "activation": activation })
    );
    Ok(())
}

fn resolve_db_path_checked(
    path: Option<PathBuf>,
) -> Result<PathBuf, xmsg::install_paths::InstallError> {
    let lookup = xmsg::install_paths::SystemHomeLookup;
    let env = xmsg::install_paths::ResolveEnv::from_process(&lookup);
    match path {
        Some(p) => xmsg::install_paths::expand_explicit_path(&p, &env),
        None => Ok(xmsg::install_paths::default_state_root(&env)?.join("xmsg.db")),
    }
}

async fn enrollment_operator(
    socket: PathBuf,
    action: &EnrollCaAction,
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let http = reqwest::Client::builder()
        .unix_socket(socket)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()?;
    let request_path = |id: &str, operation: &str| -> Result<String, Box<dyn std::error::Error>> {
        if id.len() != 32
            || !id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        {
            return Err("invalid enrollment request ID".into());
        }
        Ok(format!("http://localhost/v1/enrollment/{id}/{operation}"))
    };
    let request = match action {
        EnrollCaAction::Pending => http.get("http://localhost/v1/enrollment/pending"),
        EnrollCaAction::Approve {
            request_id,
            user,
            host,
            spki_sha256,
        } => http
            .post(request_path(request_id, "approve")?)
            .json(&serde_json::json!({"user":user,"host":host,"spki_sha256":spki_sha256})),
        EnrollCaAction::Deny { request_id } => http.post(request_path(request_id, "deny")?),
        _ => return Err("not a live enrollment operator action".into()),
    };
    let mut response = request.send().await?;
    let status = response.status();
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if bytes.len().saturating_add(chunk.len()) > 131072 {
            return Err("enrollment operator response too large".into());
        }
        bytes.extend_from_slice(&chunk);
    }
    let value: serde_json::Value = serde_json::from_slice(&bytes)?;
    if !status.is_success() {
        return Err(format!("enrollment operator request failed ({status}): {value}").into());
    }
    Ok(value)
}

fn run_install_adapter(adapter: xmsg::install::Adapter, action: xmsg::install::Action) -> bool {
    #[cfg(test)]
    if let Some(context) = claude_install_cli_tests::context() {
        let lookup = xmsg::install_paths::FixtureHomeLookup(Some(context.account_home));
        let env = xmsg::install_paths::ResolveEnv::from_process(&lookup);
        let xmsg::install::Adapter::Claude(args) = adapter else {
            return xmsg::install::run_standalone_cli(adapter, action, &env);
        };
        let request = std::env::current_exe()
            .and_then(std::fs::canonicalize)
            .map_err(|_| xmsg::install::Error::Unsafe)
            .and_then(|executable| {
                xmsg::install::request_from_environment(
                    &args,
                    &env,
                    executable,
                    std::env::var_os("CLAUDE_CONFIG_DIR").map(PathBuf::from),
                )
            })
            .map(|request| request.with_fixture_policy_roots(context.policy_roots));
        return xmsg::install::run_cli_request(&args, action, request);
    }
    xmsg::install::run_cli(adapter, action)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    main_from_args(std::env::args_os())
}

fn main_from_args(
    arguments: impl IntoIterator<Item = std::ffi::OsString>,
) -> Result<(), Box<dyn std::error::Error>> {
    // Keep the Mach-O __DATA,__xmsg_rev metadata section live across LTO and symbol stripping.
    xmsg::build_meta::retain_embedded_revision();
    // Restrict newly created state, config, log, and socket files to owner-only before any write.
    xmsg::install_paths::apply_process_umask();
    let arguments = arguments.into_iter().collect::<Vec<_>>();
    let adapter_command = arguments
        .get(1)
        .is_some_and(|command| command == "install" || command == "uninstall");
    let adapter_name = match arguments.get(2).and_then(|arg| arg.to_str()) {
        Some("codex") => "codex",
        Some("agy") => "agy",
        Some("pi") => "pi",
        Some("opencode") => "opencode",
        Some("hermes") => "hermes",
        _ => "claude",
    };
    let cli = match Cli::try_parse_from(arguments) {
        Ok(cli) => cli,
        Err(error) => {
            if adapter_command
                && !matches!(
                    error.kind(),
                    clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
                )
            {
                eprintln!("{adapter_name}: refused invalid_arguments");
                std::process::exit(2);
            }
            error.exit()
        }
    };

    match cli.command {
        Commands::Session { command } => command.run()?,
        Commands::Approval(args) => operator::approval(args)?,
        Commands::ObserveCollector(args) => {
            // The collector logs its own warnings, with or without an embedded leaf; on stderr,
            // so `observe-collector admin` output stays parseable.
            init_tracing(true);
            let effective_umask = xmsg::install_paths::sample_effective_umask();
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?
                .block_on(xmsg::observe_collector::run_with(
                    args,
                    Some(Box::new(move |config, shutdown| {
                        embedded_leaf(config, shutdown, effective_umask)
                    })),
                ))?;
        }
        Commands::MissionControl(args) => {
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?
                .block_on(xmsg::mission_control_client::run(args))?;
        }
        Commands::Observe(ObserveArgs {
            command: ObserveCommand::Public(args),
        }) => observe_public(args)?,
        Commands::List(args) => operator::list(args)?,
        Commands::Label(args) => operator::label(args)?,
        Commands::Tag(args) => operator::tag(args)?,
        Commands::Locate(args) => operator::locate(args)?,
        Commands::Harness(args) => operator::harness(args)?,
        Commands::Backup(args) => {
            if args.verify {
                let manifest = xmsg::backup::verify_backup_dir(&args.dir)?;
                println!(
                    "backup verified: {} store(s) ({})",
                    manifest.stores.len(),
                    args.dir.display()
                );
            } else {
                let db_path = resolve_db_path_checked(args.db_path)?;
                let collector_dir = args
                    .collector_dir
                    .map(|p| {
                        let lookup = xmsg::install_paths::SystemHomeLookup;
                        let env = xmsg::install_paths::ResolveEnv::from_process(&lookup);
                        xmsg::install_paths::expand_explicit_path(&p, &env)
                    })
                    .transpose()?;
                let manifest =
                    xmsg::backup::backup_to_dir(&db_path, collector_dir.as_deref(), &args.dir)?;
                println!(
                    "backup complete: {} store(s) -> {}",
                    manifest.stores.len(),
                    args.dir.display()
                );
            }
        }
        Commands::History(args) => xmsg::backup::history::run_cli(args)?,
        Commands::Watch(args) => {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            rt.block_on(watch::run(args))?;
        }
        Commands::Doctor(args) => {
            if doctor::run(args)? {
                std::process::exit(1);
            }
        }
        Commands::Pair(args) => {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            rt.block_on(run_pair_command(args))?;
        }
        Commands::Install { adapter } => {
            if !run_install_adapter(adapter, xmsg::install::Action::Install) {
                std::process::exit(2);
            }
        }
        Commands::Uninstall { adapter } => {
            if !run_install_adapter(adapter, xmsg::install::Action::Uninstall) {
                std::process::exit(2);
            }
        }
        Commands::Activity(args) => match args.command {
            ActivitySubcommand::Hook {
                harness,
                correlated,
                sock,
            } => {
                let agent_sock = sock.or_else(|| xmsg::agent::default_agent_sock_path().ok());
                let (code, stdout_str) = xmsg::activity::hook::run_activity_hook(
                    &harness,
                    agent_sock.as_deref(),
                    correlated,
                );
                if !stdout_str.is_empty() {
                    print!("{stdout_str}");
                }
                std::process::exit(code);
            }
        },
        Commands::Usage(args) => match args.command {
            UsageSubcommand::Tap {
                source,
                session_id,
                codex_session,
                sock,
            } => {
                use std::io::Write as _;
                let _ = source;
                let now_secs = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                let cfg = xmsg::usage::UsageConfig {
                    collect: true,
                    claude_statusline: true,
                    codex_token_count: true,
                    adapter_reported: true,
                };
                let (tx, rx) = std::sync::mpsc::sync_channel(1);
                {
                    let stdin = std::io::stdin();
                    let stdout = std::io::stdout();
                    let mut stdout_lock = stdout.lock();
                    let _ = xmsg::usage::tap_passthrough(
                        &cfg,
                        stdin.lock(),
                        &mut stdout_lock,
                        Some(&tx),
                        1,
                        now_secs,
                        xmsg::usage::TapBudgets::default(),
                    );
                    let _ = stdout_lock.flush();
                }
                // Close stdout before contacting the daemon so downstream readers see EOF immediately.
                unsafe {
                    libc::close(libc::STDOUT_FILENO);
                }
                if let Ok(report) = rx.try_recv() {
                    let occ = xmsg::usage::occupancy_from_report(
                        &report,
                        now_secs.saturating_mul(1000),
                        None,
                    );
                    let agent_sock = sock.or_else(|| xmsg::agent::default_agent_sock_path().ok());
                    if let Some(path) = agent_sock {
                        let frame = xmsg::agent::AgentFrame::Usage {
                            schema_version: Some(xmsg::surface::MCP_SCHEMA_VERSION),
                            session_id,
                            codex_session,
                            codex_thread: None,
                            codex_turn: None,
                            generation: None,
                            sample_key: report.fields.context_sample_key,
                            occupancy: occ,
                        };
                        send_usage_tap_frame(&path, &frame, std::time::Duration::from_secs(1));
                    }
                }
            }
        },
        Commands::Send(args) => {
            if let Err(error) = operator::send(args) {
                eprintln!("Error: {error}");
                std::process::exit(1);
            }
        }
        Commands::Replies(args) => operator::replies(args)?,
        Commands::Show(args) => operator::show(args)?,

        Commands::Service(args) => {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            rt.block_on(service_exec::run(args))?;
        }
        Commands::Enroll(args) => {
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?
                .block_on(xmsg::enroll_cli::run(args))
                .map_err(|error| error.to_string())?;
        }
        Commands::EnrollCa(args) => {
            use xmsg::enroll::Clock;
            let now = xmsg::enroll::WallClock.now();
            if matches!(
                &args.action,
                EnrollCaAction::Pending
                    | EnrollCaAction::Approve { .. }
                    | EnrollCaAction::Deny { .. }
            ) {
                let socket = match args.http_sock {
                    Some(socket) => socket,
                    None => xmsg::http::default_http_sock_path()?,
                };
                let value = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?
                    .block_on(enrollment_operator(socket, &args.action))?;
                println!("{}", serde_json::to_string_pretty(&value)?);
                return Ok(());
            }
            let directory = args
                .ca_dir
                .ok_or("--enroll-ca-dir is required for init/list/bind/unbind")?;
            // C3: refuse a sealed-history CA dir before initialize_ca_dir or EnrollCa::open.
            {
                let lookup = xmsg::install_paths::SystemHomeLookup;
                let resolve_env = xmsg::install_paths::ResolveEnv::from_process(&lookup);
                xmsg::backup::history::check_raw_paths_not_sealed(
                    &[Some(&directory)],
                    &resolve_env,
                )?;
            }
            if matches!(args.action, EnrollCaAction::Init) {
                let pem = xmsg::enroll_ca::initialize_ca_dir(&directory, now)?;
                use rustls::pki_types::pem::PemObject;
                use sha2::Digest;
                let root = rustls::pki_types::CertificateDer::from_pem_slice(pem.as_bytes())?;
                println!(
                    "{}",
                    serde_json::json!({"root_file":directory.join("root.crt"),"fingerprint":format!("sha256:{}",hex::encode(sha2::Sha256::digest(root.as_ref())))})
                );
            } else {
                let policy = args.policy.ok_or("--enroll-policy is required")?;
                if !directory.join("root.key").exists() {
                    return Err("run enroll-ca init first".into());
                }
                let lookup = xmsg::install_paths::SystemHomeLookup;
                let resolve_env = xmsg::install_paths::ResolveEnv::from_process(&lookup);
                let my_uid = xmsg::agent::current_uid();
                let resolved = xmsg::install_paths::resolve_install(
                    &xmsg::install_paths::ResolveRequest {
                        db_path: args.db_path,
                        writable: true,
                        enforce_legacy_guard: true,
                        ..Default::default()
                    },
                    &resolve_env,
                )?;
                if resolved.state_root_explicit {
                    xmsg::install_paths::ensure_explicit_private_dir(&resolved.state_root, my_uid)?;
                } else {
                    xmsg::install_paths::ensure_default_private_dir(&resolved.state_root, my_uid)?;
                }
                let db_file = resolved.db_path;
                let connection = rusqlite::Connection::open(&db_file)?;
                storage::init_db(&connection)?;
                let ca = xmsg::enroll_ca::EnrollCa::open(
                    &directory,
                    Arc::new(Mutex::new(connection)),
                    policy,
                    String::new(),
                )?;
                match args.action {
                    EnrollCaAction::Init => unreachable!(),
                    EnrollCaAction::Pending
                    | EnrollCaAction::Approve { .. }
                    | EnrollCaAction::Deny { .. } => unreachable!(),
                    EnrollCaAction::List => {
                        println!("{}", serde_json::to_string_pretty(&ca.list()?)?)
                    }
                    EnrollCaAction::Bind {
                        user,
                        provider,
                        sub,
                    } => ca.bind(&user, &provider, &sub, now)?,
                    EnrollCaAction::Unbind { user } => ca.unbind(&user)?,
                }
            }
        }
        Commands::Serve(args) => {
            let effective_umask = xmsg::install_paths::sample_effective_umask();
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            rt.block_on(run_serve(*args, effective_umask))?;
        }
        Commands::Mcp(args) => {
            let (agent_sock, http_sock) = if let Some(db) = args.db_path.as_deref() {
                (
                    Some(xmsg::install_paths::resolve_client_endpoint(
                        "agent",
                        args.agent_sock.as_deref(),
                        Some(db),
                        false,
                    )?),
                    Some(xmsg::install_paths::resolve_client_endpoint(
                        "http",
                        args.http_sock.as_deref(),
                        Some(db),
                        false,
                    )?),
                )
            } else {
                (args.agent_sock, args.http_sock)
            };
            let sessions_dirs = resolve_sessions_dirs(args.sessions_dirs);
            let mut config = McpConfig::new(sessions_dirs, args.xmsg_url);
            config.reply_only = args.reply_only;
            config.executor_lifecycle_socket = args.executor_lifecycle_socket;
            if let Some(sock) = http_sock {
                config.http_sock = Some(sock);
            }
            if let Some(sock) = agent_sock {
                config.agent_sock = sock;
            }
            let stdin = io::stdin();
            let stdout = io::stdout();
            run_mcp_loop(&config, stdin.lock(), stdout.lock())?;
        }
        Commands::Register(args) => match args.harness {
            RegisterHarness::Agy(agy_args) => {
                run_register_agy(agy_args)?;
            }
            RegisterHarness::Claude(claude_args) => {
                run_register_claude(claude_args);
            }
            RegisterHarness::Codex(codex_args) => {
                run_register_codex(codex_args);
            }
        },
        Commands::Unregister(args) => {
            if let Err(e) =
                xmsg::agent::run_codex_revoke(&args.codex_session, true, args.sock.as_deref())
            {
                eprintln!("xmsg unregister error: {e}");
                std::process::exit(1);
            }
            println!("revoked codex session {}", args.codex_session.trim());
        }
        Commands::CheckPeers(args) => {
            let own = match &args.fed_cert {
                Some(cert) => Some(own_node_from_cert_file(cert)?),
                None => None,
            };
            let peers = xmsg::fed::PeersMap::load_from_file_for(&args.peers_file, own.as_ref())
                .map_err(|e| format!("peers file {}: {e}", args.peers_file.display()))?;
            for (peer, item) in peers.unknown_allow_items() {
                eprintln!(
                    "warning: peer '{peer}': unknown 'allow' item '{item}' grants nothing in this version"
                );
            }
            for class in peers.ambiguous_alias_classes() {
                eprintln!(
                    "warning: pattern admits ambiguous aliases; give pods concrete CA leaf entries; alias={:?} forms={:?} multiple_domains={}",
                    class.alias, class.forms, class.multiple_domains
                );
            }
            match own {
                Some(own) => println!(
                    "peers file {} loads for node {}",
                    args.peers_file.display(),
                    own.name
                ),
                None => println!("peers file {} loads", args.peers_file.display()),
            }
        }
        Commands::Hook(HookArgs {
            command: HookCommand::ClaudePermission(hook_args),
        }) => run_claude_permission_hook(hook_args)?,
        Commands::Hook(HookArgs {
            command: HookCommand::CodexPermission(hook_args),
        }) => run_codex_permission_hook(hook_args)?,
    }

    Ok(())
}

fn run_claude_permission_hook(
    args: ClaudePermissionArgs,
) -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(not(feature = "mc-contracts"))]
    {
        let _ = args;
        Ok(())
    }
    #[cfg(feature = "mc-contracts")]
    {
        run_permission_hook(
            PermissionHookKind::Claude,
            args.agent_sock,
            args.db_path,
            args.claude_version,
            args.timeout_secs,
        )
    }
}

fn run_codex_permission_hook(args: CodexPermissionArgs) -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(not(feature = "mc-contracts"))]
    {
        let _ = args;
        Ok(())
    }
    #[cfg(feature = "mc-contracts")]
    {
        run_permission_hook(
            PermissionHookKind::Codex,
            args.agent_sock,
            args.db_path,
            args.codex_version,
            args.timeout_secs,
        )
    }
}

#[cfg(feature = "mc-contracts")]
#[derive(Clone, Copy)]
enum PermissionHookKind {
    Claude,
    Codex,
}

#[cfg(feature = "mc-contracts")]
fn run_permission_hook(
    kind: PermissionHookKind,
    agent_sock: Option<PathBuf>,
    db_path: Option<PathBuf>,
    version_override: Option<String>,
    timeout_secs: u64,
) -> Result<(), Box<dyn std::error::Error>> {
    use std::io::Read;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input)?;
    let version = match version_override {
        Some(v) => v,
        None => {
            let bin = match kind {
                PermissionHookKind::Claude => "claude",
                PermissionHookKind::Codex => "codex",
            };
            let Ok(out) = std::process::Command::new(bin).arg("--version").output() else {
                return Ok(());
            };
            if !out.status.success() {
                return Ok(());
            }
            let raw = String::from_utf8_lossy(&out.stdout);
            let parsed = match kind {
                PermissionHookKind::Claude => {
                    xmsg::session_reads::requests::claude_hook::parse_claude_version(&raw)
                }
                PermissionHookKind::Codex => {
                    xmsg::session_reads::requests::codex_hook::parse_codex_version(&raw)
                }
            };
            let Some(parsed) = parsed else {
                return Ok(());
            };
            parsed.to_owned()
        }
    };
    let agent_sock = xmsg::install_paths::resolve_client_endpoint(
        "agent",
        agent_sock.as_deref(),
        db_path.as_deref(),
        false,
    )?;
    let (scope, action_name) = match kind {
        PermissionHookKind::Claude => (
            "claude-hook",
            xmsg::session_reads::requests::daemon::CLAUDE_PERMISSION_ACTION,
        ),
        PermissionHookKind::Codex => (
            "codex-hook",
            xmsg::session_reads::requests::daemon::CODEX_PERMISSION_ACTION,
        ),
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(async move {
        let mut sig = xmsg::session_reads::requests::claude_hook::sigterm()?;
        let db = rusqlite::Connection::open_in_memory()?;
        let host = xmsg::session_reads::requests::claude_hook::Host {
            source_id: "local".into(),
            scope: scope.into(),
            target: xmsg::session_reads::wire::DecisionTarget {
                selector: Some(
                    xmsg::session_reads::wire::decision_target::Selector::Endpoint(
                        xmsg::session_reads::wire::DecisionEndpoint {
                            node: "local".into(),
                            endpoint: scope.into(),
                            state_epoch: "live".into(),
                            incarnation: 1,
                        },
                    ),
                ),
            },
            db,
            authorize: Box::new(|_| None),
        };
        let pending = match kind {
            PermissionHookKind::Claude => {
                xmsg::session_reads::requests::claude_hook::begin(&version, &input, host).await?
            }
            PermissionHookKind::Codex => {
                xmsg::session_reads::requests::codex_hook::begin(&version, &input, host).await?
            }
        };
        let Some(pending) = pending else {
            return Ok::<(), Box<dyn std::error::Error>>(());
        };
        let Ok(stream) = tokio::net::UnixStream::connect(&agent_sock).await else {
            return Ok(());
        };
        let frame = xmsg::session_reads::requests::daemon::PermissionHookFrame {
            action: action_name.into(),
            request_id: hex::encode(&pending.request.request_id),
            revision: hex::encode(&pending.request.revision),
            witness_binding: hex::encode(pending.witness.binding),
            relation: pending.witness.relation.into(),
            review_action: pending.action.into(),
            resource: pending.resource.into(),
            resource_ref: hex::encode(&pending.resource_ref),
            allowed: pending.allowed.iter().map(|&d| i32::from(d)).collect(),
        };
        let (reader, mut writer) = stream.into_split();
        let mut lines = BufReader::new(reader).lines();
        let payload = serde_json::to_string(&frame)?;
        if writer.write_all(format!("{payload}\n").as_bytes()).await.is_err()
            || writer.flush().await.is_err()
        {
            return Ok(());
        }
        let Ok(Ok(Some(ack))) =
            tokio::time::timeout(std::time::Duration::from_secs(2), lines.next_line()).await
        else {
            return Ok(());
        };
        let Ok(ack_json) = serde_json::from_str::<serde_json::Value>(&ack) else {
            return Ok(());
        };
        if ack_json.get("status").and_then(|v| v.as_str()) != Some("pending") {
            return Ok(());
        }
        let wait = std::time::Duration::from_secs(timeout_secs.max(1));
        let outcome = tokio::select! {
            biased;
            res = lines.next_line() => {
                match res {
                    Ok(Some(line)) => {
                        let parsed = serde_json::from_str::<serde_json::Value>(&line).ok();
                        match parsed.as_ref().and_then(|v| v.get("decision")).and_then(|v| v.as_str()) {
                            Some("allow_once") => xmsg::session_reads::requests::claude_hook::Outcome::Decided(
                                xmsg::session_reads::wire::PermissionDecision::AllowOnce,
                            ),
                            Some("deny") => xmsg::session_reads::requests::claude_hook::Outcome::Decided(
                                xmsg::session_reads::wire::PermissionDecision::Deny,
                            ),
                            _ => xmsg::session_reads::requests::claude_hook::Outcome::Withdrawn,
                        }
                    }
                    _ => xmsg::session_reads::requests::claude_hook::Outcome::Withdrawn,
                }
            }
            _ = sig.recv() => {
                let _ = writer.write_all(b"withdraw\n").await;
                let _ = writer.flush().await;
                xmsg::session_reads::requests::claude_hook::Outcome::Withdrawn
            }
            _ = tokio::time::sleep(wait) => {
                let _ = writer.write_all(b"withdraw\n").await;
                let _ = writer.flush().await;
                xmsg::session_reads::requests::claude_hook::Outcome::TimedOut
            }
        };
        if let Some(stdout) = outcome.stdout() {
            println!("{stdout}");
        }
        Ok(())
    })
}

/// This node's name and pin, from the leaf (first) certificate of a PEM chain.
fn own_node_from_cert_file(
    cert_path: &std::path::Path,
) -> Result<xmsg::fed::OwnNode, Box<dyn std::error::Error>> {
    use rustls::pki_types::pem::PemObject;
    let pem = std::fs::read(cert_path)
        .map_err(|e| format!("failed to read fed cert at {}: {e}", cert_path.display()))?;
    let leaf = rustls::pki_types::CertificateDer::pem_slice_iter(&pem)
        .next()
        .ok_or("cert file contains 0 certificates")?
        .map_err(|e| format!("failed to parse cert pem: {e}"))?;
    own_node_from_der(&leaf)
}

fn own_node_from_der(leaf: &[u8]) -> Result<xmsg::fed::OwnNode, Box<dyn std::error::Error>> {
    let name = xmsg::node::node_name_from_cert(leaf)
        .map_err(|e| format!("cannot derive this node's name from --fed-cert: {e}"))?;
    let pin = xmsg::fed::spki_sha256_from_der(leaf)?;
    Ok(xmsg::fed::OwnNode {
        name,
        pin: Some(pin),
    })
}

fn run_register_claude(args: RegisterClaudeArgs) {
    use std::io::Read;
    if !args.hook {
        eprintln!("xmsg register claude error: --hook is required");
        std::process::exit(1);
    }
    let mut input = String::new();
    if let Err(e) = std::io::stdin().read_to_string(&mut input) {
        eprintln!("xmsg register claude error: failed to read stdin: {e}");
        std::process::exit(1);
    }
    let socket_path = if args.db_path.is_some() {
        match xmsg::install_paths::resolve_client_endpoint(
            "agent",
            args.sock.as_deref(),
            args.db_path.as_deref(),
            false,
        ) {
            Ok(path) => Some(Some(path)),
            Err(_) => {
                eprintln!("xmsg register claude warning: endpoint_resolution");
                None
            }
        }
    } else {
        Some(args.sock)
    };
    let hook_socket = match socket_path.as_ref() {
        Some(Some(p)) => xmsg::agent::ClaudeHookSocket::Explicit(p.as_path()),
        Some(None) => xmsg::agent::ClaudeHookSocket::Default,
        None => xmsg::agent::ClaudeHookSocket::Disabled,
    };
    match xmsg::agent::run_claude_hook_with_socket(&input, hook_socket) {
        Ok(out) => {
            if !out.is_empty() {
                println!("{out}");
            }
        }
        Err((code, e)) => {
            eprintln!("xmsg register claude error: {e}");
            std::process::exit(code);
        }
    }
}

fn run_register_codex(args: RegisterCodexArgs) {
    use std::io::Read;
    if let Some(ref sid) = args.revoke {
        if let Err(e) = xmsg::agent::run_codex_revoke(sid, true, args.sock.as_deref()) {
            eprintln!("xmsg register codex error: {e}");
            std::process::exit(1);
        }
        println!("revoked codex session {}", sid.trim());
        return;
    }
    if let Some(ref sid) = args.unrevoke {
        if let Err(e) = xmsg::agent::run_codex_revoke(sid, false, args.sock.as_deref()) {
            eprintln!("xmsg register codex error: {e}");
            std::process::exit(1);
        }
        println!("unrevoked codex session {}", sid.trim());
        return;
    }
    if !args.hook || args.event.trim().is_empty() {
        eprintln!("xmsg register codex error: --hook --event <EVENT> (or --revoke/--unrevoke) is required");
        std::process::exit(2);
    }
    let mut input = String::new();
    if let Err(e) = std::io::stdin().read_to_string(&mut input) {
        eprintln!("xmsg register codex notice: failed to read stdin: {e}");
        return;
    }
    let stdout = std::io::stdout();
    if let Err(e) = xmsg::agent::run_codex_hook(
        &args.event,
        args.label.as_deref(),
        &input,
        args.sock.as_deref(),
        stdout.lock(),
    ) {
        eprintln!("xmsg register codex error: {e}");
        std::process::exit(2);
    }
}

enum AgyRegisterAttempt {
    Ok,
    Refused(String),
}

fn send_agy_registration(
    sock_path: &std::path::Path,
    conv_id: &str,
    ls_addr: &str,
    csrf_token: &str,
    label: &str,
    refresh_locator: bool,
) -> Result<AgyRegisterAttempt, Box<dyn std::error::Error>> {
    let my_uid = xmsg::agent::current_uid();
    if let Some(parent) = sock_path.parent() {
        xmsg::agent::ensure_secure_socket_dir(parent, my_uid)?;
    }

    use std::io::{BufRead, BufReader, Write};

    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    let mut stream = xmsg::agent::connect_unix_within(sock_path, deadline)?;
    let remaining = deadline.saturating_duration_since(std::time::Instant::now());
    if remaining.is_zero() {
        return Err(std::io::Error::from(std::io::ErrorKind::TimedOut).into());
    }
    stream.set_write_timeout(Some(remaining))?;
    stream.set_read_timeout(Some(remaining))?;

    let payload = serde_json::json!({
        "conversation_id": conv_id,
        "ls_address": ls_addr,
        "csrf_token": csrf_token,
        "label": label,
        "env": xmsg::locator::own_environment(),
        "refresh_locator": refresh_locator,
    });

    writeln!(stream, "{payload}")?;
    stream.flush()?;

    let remaining = deadline.saturating_duration_since(std::time::Instant::now());
    if remaining.is_zero() {
        return Err(std::io::Error::from(std::io::ErrorKind::TimedOut).into());
    }
    stream.set_read_timeout(Some(remaining))?;

    let mut resp = String::new();
    let n = BufReader::new(stream).read_line(&mut resp)?;
    if n == 0 {
        return Err("empty registration response".into());
    }
    let val = serde_json::from_str::<serde_json::Value>(&resp)?;
    match val.get("status").and_then(|s| s.as_str()) {
        Some("ok") => Ok(AgyRegisterAttempt::Ok),
        Some("error") => {
            let detail = val
                .get("detail")
                .and_then(|d| d.as_str())
                .or_else(|| val.get("error").and_then(|e| e.as_str()))
                .unwrap_or("unknown error");
            Ok(AgyRegisterAttempt::Refused(detail.to_string()))
        }
        _ => Err("unexpected registration response".into()),
    }
}

fn agy_registration_ephemeral(args: &RegisterAgyArgs, detail: Option<&str>) -> String {
    let exe = std::env::current_exe()
        .map(|p| std::fs::canonicalize(&p).unwrap_or(p))
        .unwrap_or_else(|_| PathBuf::from("xmsg"));
    let exe_str = exe.to_string_lossy();
    let sock_arg = match &args.sock {
        Some(s) => format!(" --sock {}", s.display()),
        None => String::new(),
    };
    let label_arg = if args.label != "agy" {
        let escaped = if args
            .label
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            args.label.clone()
        } else {
            format!("'{}'", args.label.replace('\'', "'\\''"))
        };
        format!(" --label {escaped}")
    } else {
        String::new()
    };
    match detail {
        Some(detail) => format!(
            "xmsg registration check failed ({detail}). Please run `{} register agy{}{}` before anything else. This is xmsg's automatic registration request and needs no reply.",
            exe_str, sock_arg, label_arg
        ),
        None => format!(
            "Please run `{} register agy{}{}` before anything else. This is xmsg's automatic registration request and needs no reply.",
            exe_str, sock_arg, label_arg
        ),
    }
}

fn run_register_agy(args: RegisterAgyArgs) -> Result<(), Box<dyn std::error::Error>> {
    if args.hook {
        return run_hook_agy(args);
    }

    let result = (|| -> Result<AgyRegisterAttempt, Box<dyn std::error::Error>> {
        let conv_id = std::env::var("ANTIGRAVITY_CONVERSATION_ID")
            .map_err(|_| "ANTIGRAVITY_CONVERSATION_ID not set")?;
        let ls_addr = std::env::var("ANTIGRAVITY_LS_ADDRESS")
            .map_err(|_| "ANTIGRAVITY_LS_ADDRESS not set")?;
        let csrf_token = std::env::var("ANTIGRAVITY_CSRF_TOKEN")
            .map_err(|_| "ANTIGRAVITY_CSRF_TOKEN not set")?;

        let sock_path = match args.sock {
            Some(p) => p,
            None => xmsg::agent::default_register_sock_path()?,
        };

        send_agy_registration(
            &sock_path,
            &conv_id,
            &ls_addr,
            &csrf_token,
            &args.label,
            false,
        )
    })();

    match result {
        Ok(AgyRegisterAttempt::Ok) => {
            println!("{{\"injectSteps\":[]}}");
            Ok(())
        }
        Ok(AgyRegisterAttempt::Refused(detail)) => {
            eprintln!("xmsg register agy error: registration rejected by server: {detail}");
            std::process::exit(1);
        }
        Err(e) => {
            eprintln!("xmsg register agy notice: {e}");
            println!("{{\"injectSteps\":[]}}");
            Ok(())
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct SessionCheckResult {
    pub has_credentials: bool,
    pub needs_locator_env: bool,
    pub watching: bool,
    pub stand_down: bool,
    pub watcher_state: Option<String>,
    pub refusal_detail: Option<String>,
}

fn check_session_has_credentials(
    sock_path: &std::path::Path,
    conv_id: &str,
    url: &str,
    label: &str,
) -> Result<SessionCheckResult, Box<dyn std::error::Error>> {
    use std::io::{BufRead, BufReader, Write};

    // First try Unix socket
    let deadline = std::time::Instant::now() + Duration::from_millis(500);
    if let Ok(mut stream) = xmsg::agent::connect_unix_within(sock_path, deadline) {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if !remaining.is_zero() {
            let _ = stream.set_write_timeout(Some(remaining));
            let is_managed =
                std::env::var_os("XMSG_EXECUTOR_LAUNCH").is_some_and(|v| !v.is_empty());
            let payload = serde_json::json!({
                "action": "check",
                "conversation_id": conv_id,
                "label": label,
                "managed": is_managed,
            });
            if writeln!(stream, "{payload}").is_ok() && stream.flush().is_ok() {
                let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                if !remaining.is_zero() {
                    let _ = stream.set_read_timeout(Some(remaining));
                    let mut reader = BufReader::new(stream);
                    let mut resp = String::new();
                    if reader.read_line(&mut resp).is_ok() {
                        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&resp) {
                            if v.get("status").and_then(|s| s.as_str()) == Some("error") {
                                let detail = v
                                    .get("detail")
                                    .and_then(|d| d.as_str())
                                    .or_else(|| v.get("error").and_then(|e| e.as_str()))
                                    .unwrap_or("unknown error")
                                    .to_string();
                                return Ok(SessionCheckResult {
                                    has_credentials: false,
                                    needs_locator_env: false,
                                    watching: false,
                                    stand_down: false,
                                    watcher_state: None,
                                    refusal_detail: Some(detail),
                                });
                            }
                            let has_creds = v
                                .get("hasCredentials")
                                .or_else(|| v.get("has_credentials"))
                                .and_then(|v| v.as_bool())
                                .unwrap_or(false);
                            let watching =
                                v.get("watching").and_then(|v| v.as_bool()).unwrap_or(false);
                            let stand_down = v
                                .get("stand_down")
                                .or_else(|| v.get("standDown"))
                                .and_then(|v| v.as_bool())
                                .unwrap_or(false);
                            let watcher_state = v
                                .get("watcher_state")
                                .and_then(|v| v.as_str())
                                .map(str::to_string);
                            return Ok(SessionCheckResult {
                                has_credentials: has_creds,
                                needs_locator_env: v
                                    .get("needs_locator_env")
                                    .and_then(|v| v.as_bool())
                                    .unwrap_or(false),
                                watching,
                                stand_down,
                                watcher_state,
                                refusal_detail: None,
                            });
                        }
                    }
                }
            }
        }
    }

    // Fallback to HTTP (try http.sock first, then url)
    if let Ok(sock) = xmsg::http::default_http_sock_path() {
        if sock.exists() {
            if let Ok((status, body)) =
                xmsg::http::http_get_unix(&sock, &format!("/v1/sessions/{conv_id}"))
            {
                if status.is_success() {
                    if let Ok(val) = serde_json::from_str::<serde_json::Value>(&body) {
                        if let Some(reg) = val.get("registered").and_then(|r| r.as_bool()) {
                            return Ok(SessionCheckResult {
                                has_credentials: reg,
                                needs_locator_env: false,
                                watching: false,
                                stand_down: false,
                                watcher_state: None,
                                refusal_detail: None,
                            });
                        }
                    }
                }
            }
        }
    }

    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_millis(500))
        .build()?;
    let req_url = format!("{}/v1/sessions/{}", url.trim_end_matches('/'), conv_id);
    let resp = client.get(&req_url).send()?;
    if resp.status().is_success() {
        let val: serde_json::Value = resp.json()?;
        if let Some(reg) = val.get("registered").and_then(|r| r.as_bool()) {
            return Ok(SessionCheckResult {
                has_credentials: reg,
                needs_locator_env: false,
                watching: false,
                stand_down: false,
                watcher_state: None,
                refusal_detail: None,
            });
        }
    }

    Ok(SessionCheckResult::default())
}

fn run_hook_agy_pre_tool_use(input: &str) -> serde_json::Value {
    let deny = || {
        serde_json::json!({
            "decision": "deny",
            "reason": "xmsg: hook could not stamp the caller",
        })
    };
    let val: serde_json::Value = match serde_json::from_str(input) {
        Ok(v) => v,
        Err(_) => return deny(),
    };
    let Some(conv_id) = val
        .get("conversationId")
        .or_else(|| val.get("conversation_id"))
        .and_then(|c| c.as_str())
        .filter(|s| !s.trim().is_empty())
    else {
        return deny();
    };
    let Some(tool_call) = val.get("toolCall").and_then(|t| t.as_object()) else {
        return deny();
    };
    let Some(tool_name) = tool_call.get("name").and_then(|n| n.as_str()) else {
        return deny();
    };
    let Some(args) = tool_call.get("args").and_then(|a| a.as_object()) else {
        return deny();
    };

    if tool_name == "call_mcp_tool" {
        let Some(server_name) = args.get("ServerName").and_then(|s| s.as_str()) else {
            return deny();
        };
        if server_name != "xmsg" {
            // OQ3: non-xmsg MCP calls get no overwrite and never "allow"; "ask" passes
            // through agy 1.3.6's pre-tool hook without refusing the call.
            return serde_json::json!({ "decision": "ask" });
        }
        let Some(raw_arguments) = args.get("Arguments") else {
            return deny();
        };
        let is_subagent = xmsg::agy::find_agy_subagent_descriptor(conv_id).is_some();
        match raw_arguments {
            serde_json::Value::Object(obj) => {
                if is_subagent {
                    if obj.get("as_agent").and_then(|v| v.as_str()) == Some(conv_id) {
                        return serde_json::json!({ "decision": "allow" });
                    }
                    let mut updated = obj.clone();
                    updated.insert(
                        "as_agent".to_string(),
                        serde_json::Value::String(conv_id.to_string()),
                    );
                    serde_json::json!({
                        "decision": "allow",
                        "overwrite": {
                            "Arguments": serde_json::Value::Object(updated),
                        }
                    })
                } else if obj.contains_key("as_agent") {
                    let mut updated = obj.clone();
                    updated.remove("as_agent");
                    serde_json::json!({
                        "decision": "allow",
                        "overwrite": {
                            "Arguments": serde_json::Value::Object(updated),
                        }
                    })
                } else {
                    serde_json::json!({ "decision": "allow" })
                }
            }
            serde_json::Value::String(s) => {
                let parsed: serde_json::Value = match serde_json::from_str(s) {
                    Ok(v) => v,
                    Err(_) => return deny(),
                };
                let Some(obj) = parsed.as_object() else {
                    return deny();
                };
                if is_subagent {
                    if obj.get("as_agent").and_then(|v| v.as_str()) == Some(conv_id) {
                        return serde_json::json!({ "decision": "allow" });
                    }
                    let mut updated = obj.clone();
                    updated.insert(
                        "as_agent".to_string(),
                        serde_json::Value::String(conv_id.to_string()),
                    );
                    let Ok(re_serialized) = serde_json::to_string(&updated) else {
                        return deny();
                    };
                    serde_json::json!({
                        "decision": "allow",
                        "overwrite": {
                            "Arguments": serde_json::Value::String(re_serialized),
                        }
                    })
                } else if obj.contains_key("as_agent") {
                    let mut updated = obj.clone();
                    updated.remove("as_agent");
                    let Ok(re_serialized) = serde_json::to_string(&updated) else {
                        return deny();
                    };
                    serde_json::json!({
                        "decision": "allow",
                        "overwrite": {
                            "Arguments": serde_json::Value::String(re_serialized),
                        }
                    })
                } else {
                    serde_json::json!({ "decision": "allow" })
                }
            }
            _ => deny(),
        }
    } else if tool_name.starts_with("mcp_xmsg_") {
        let is_subagent = xmsg::agy::find_agy_subagent_descriptor(conv_id).is_some();
        if is_subagent {
            if args.get("as_agent").and_then(|v| v.as_str()) == Some(conv_id) {
                serde_json::json!({ "decision": "allow" })
            } else {
                serde_json::json!({
                    "decision": "allow",
                    "overwrite": {
                        "as_agent": conv_id,
                    }
                })
            }
        } else if args.contains_key("as_agent") {
            serde_json::json!({
                "decision": "allow",
                "overwrite": {
                    "as_agent": "",
                }
            })
        } else {
            serde_json::json!({ "decision": "allow" })
        }
    } else {
        serde_json::json!({ "decision": "ask" })
    }
}

fn resolve_agy_hook_agent_sock(args: &RegisterAgyArgs) -> Option<PathBuf> {
    if let Some(ref p) = args.agent_sock {
        return Some(p.clone());
    }
    if let Some(ref reg_sock) = args.sock {
        if let Some(parent) = reg_sock.parent() {
            return Some(parent.join("agent.sock"));
        }
    }
    xmsg::agent::default_agent_sock_path().ok()
}

fn run_hook_agy(args: RegisterAgyArgs) -> Result<(), Box<dyn std::error::Error>> {
    use std::io::Read;

    let mut input = String::new();
    if let Err(e) = std::io::stdin().read_to_string(&mut input) {
        if args.event == AgyHookEvent::PreToolUse {
            println!("{}", run_hook_agy_pre_tool_use(""));
        } else {
            eprintln!("xmsg register agy notice: failed to read stdin: {e}");
            println!("{{}}");
        }
        return Ok(());
    }

    if args.event == AgyHookEvent::PreToolUse {
        let decision = run_hook_agy_pre_tool_use(&input);
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&input) {
            if let Some(conv_id) = val
                .get("conversationId")
                .or_else(|| val.get("conversation_id"))
                .and_then(|c| c.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if decision.get("decision").and_then(|v| v.as_str()) == Some("deny") {
                    if let Some(agent_sock) = resolve_agy_hook_agent_sock(&args) {
                        let frame = xmsg::activity::ActivityFrame {
                            action: "activity".to_owned(),
                            schema_version: 1,
                            harness: xmsg::activity::ActivityHarness::Agy,
                            event: "tools_denied".to_owned(),
                            session: conv_id.to_owned(),
                            owner: xmsg::activity::hook::detect_process_owner(
                                xmsg::activity::ActivityHarness::Agy,
                            ),
                            native_seq: None,
                            event_id: None,
                            correlation: None,
                            prompt_id: None,
                            block: Some(xmsg::activity::BlockKind::ToolsDenied),
                            background: xmsg::activity::BackgroundPresence::Absent,
                            wake: xmsg::activity::WakePresence::Absent,
                            failed: None,
                        };
                        let deadline = std::time::Instant::now()
                            + std::time::Duration::from_millis(
                                xmsg::activity::model::ACTIVITY_HOOK_DEADLINE_MS,
                            );
                        let _ = xmsg::activity::hook::send_frame_with_deadline(
                            &agent_sock,
                            &frame,
                            deadline,
                        );
                    }
                } else if xmsg::agy::find_agy_subagent_descriptor(conv_id).is_some() {
                    if let Some(agent_sock) = resolve_agy_hook_agent_sock(&args) {
                        let frame = serde_json::json!({
                            "action": "subagent",
                            "schema_version": xmsg::surface::MCP_SCHEMA_VERSION,
                            "event": "touch",
                            "agent_id": conv_id,
                        });
                        let _ = xmsg::mcp::call_agent_sock(&agent_sock, &frame);
                    }
                }
            }
        }
        println!("{decision}");
        return Ok(());
    }

    let val: serde_json::Value = match serde_json::from_str(&input) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("xmsg register agy notice: malformed stdin json: {e}");
            println!("{{}}");
            return Ok(());
        }
    };

    let conv_id = match val
        .get("conversationId")
        .or_else(|| val.get("conversation_id"))
        .and_then(|c| c.as_str())
    {
        Some(cid) if !cid.is_empty() => cid.to_string(),
        _ => {
            eprintln!("xmsg register agy notice: missing conversationId in hook input");
            println!("{{}}");
            return Ok(());
        }
    };

    if args.event == AgyHookEvent::Stop {
        if let Some(agent_sock) = resolve_agy_hook_agent_sock(&args) {
            let frame = serde_json::json!({
                "action": "subagent",
                "schema_version": xmsg::surface::MCP_SCHEMA_VERSION,
                "event": "stop",
                "agent_id": conv_id,
            });
            let _ = xmsg::mcp::call_agent_sock(&agent_sock, &frame);
        }
        println!("{{}}");
        return Ok(());
    }

    // PreInvocation: first send subagent start on agent.sock (HA9-A.agy §2.4, G3).
    // When the caller is a subagent under a registered parent P, the server answers
    // `{"status":"ok","role":"subagent",...}` and we print `{}` so the child gets no
    // registration ask.
    if let Some(agent_sock) = resolve_agy_hook_agent_sock(&args) {
        let frame = serde_json::json!({
            "action": "subagent",
            "schema_version": xmsg::surface::MCP_SCHEMA_VERSION,
            "event": "start",
            "agent_id": conv_id,
        });
        if let Ok(resp) = xmsg::mcp::call_agent_sock(&agent_sock, &frame) {
            if resp.get("role").and_then(|r| r.as_str()) == Some("subagent") {
                println!("{{}}");
                return Ok(());
            }
        }
    }

    let sock_path = match &args.sock {
        Some(p) => p.clone(),
        None => match xmsg::agent::default_register_sock_path() {
            Ok(p) => p,
            Err(e) => {
                eprintln!("xmsg register agy notice: cannot get register socket path: {e}");
                println!("{{}}");
                return Ok(());
            }
        },
    };

    let check = check_session_has_credentials(&sock_path, &conv_id, &args.url, &args.label);
    let refresh_locator = check
        .as_ref()
        .is_ok_and(|res| res.has_credentials && res.needs_locator_env);
    if check
        .as_ref()
        .is_ok_and(|res| res.has_credentials && !res.needs_locator_env)
    {
        println!("{{}}");
        return Ok(());
    }

    let ls_addr = std::env::var("ANTIGRAVITY_LS_ADDRESS")
        .ok()
        .filter(|v| !v.is_empty());
    let csrf_token = std::env::var("ANTIGRAVITY_CSRF_TOKEN")
        .ok()
        .filter(|v| !v.is_empty());
    if let (Some(ls_addr), Some(csrf_token)) = (ls_addr, csrf_token) {
        match send_agy_registration(
            &sock_path,
            &conv_id,
            &ls_addr,
            &csrf_token,
            &args.label,
            refresh_locator,
        ) {
            Ok(AgyRegisterAttempt::Ok) => {
                println!("{{}}");
                return Ok(());
            }
            Ok(AgyRegisterAttempt::Refused(detail)) => {
                eprintln!("xmsg register agy notice: {detail}");
                let ephemeral = agy_registration_ephemeral(&args, Some(&detail));
                let resp = serde_json::json!({
                    "injectSteps": [
                        {
                            "ephemeralMessage": ephemeral
                        }
                    ]
                });
                println!("{resp}");
                return Ok(());
            }
            Err(_) => {}
        }
    }

    let check = match check {
        Ok(res) => res,
        Err(e) => {
            eprintln!("xmsg register agy notice: failed to check credentials: {e}");
            println!("{{}}");
            return Ok(());
        }
    };

    if check.has_credentials || check.stand_down {
        println!("{{}}");
    } else {
        let is_managed = std::env::var_os("XMSG_EXECUTOR_LAUNCH").is_some_and(|v| !v.is_empty());
        let typed_detail = match check.refusal_detail.as_deref() {
            Some(detail) => Some(detail),
            None => match check.watcher_state.as_deref() {
                Some("timeout") => Some(
                    "watcher_timeout: agy proc watcher deadline expired without session credentials",
                ),
                Some("not_ready") => {
                    Some("watcher_not_ready: agy proc watcher is not active for this session")
                }
                _ => None,
            },
        };
        if let Some(detail) = typed_detail {
            eprintln!("xmsg register agy notice: {detail}");
        }
        let ephemeral = if is_managed && check.refusal_detail.is_none() {
            match check.watcher_state.as_deref() {
                Some("timeout") => {
                    "xmsg startup_failure (watcher_timeout): agy proc watcher deadline expired without session credentials; unattended session cannot proceed."
                        .to_string()
                }
                Some("not_ready") => {
                    "xmsg startup_failure (watcher_not_ready): agy proc watcher is not active for this session; unattended session cannot proceed."
                        .to_string()
                }
                _ => agy_registration_ephemeral(&args, typed_detail),
            }
        } else {
            agy_registration_ephemeral(&args, typed_detail)
        };
        let resp = serde_json::json!({
            "injectSteps": [
                {
                    "ephemeralMessage": ephemeral
                }
            ]
        });
        println!("{resp}");
    }

    Ok(())
}

/// The process's log subscriber (`RUST_LOG`, default `info`), on stdout or stderr. A second call,
/// as by an embedded leaf in the collector, keeps the first.
fn init_tracing(stderr: bool) {
    let builder = tracing_subscriber::fmt()
        .with_env_filter(
            std::env::var("RUST_LOG")
                .ok()
                .filter(|v| !v.trim().is_empty())
                .and_then(|v| EnvFilter::try_new(v).ok())
                .unwrap_or_else(|| EnvFilter::new("info")),
        )
        .with_target(false);
    if stderr {
        builder.with_writer(std::io::stderr).try_init().ok();
    } else {
        builder.try_init().ok();
    }
}

/// Mission Control's embedded leaf: `serve --leaf` as the fixed principal `svc:mission-control`,
/// run on the collector's runtime, its router handed back in process.
fn embedded_leaf(
    config: xmsg::mission_control::LeafSendConfig,
    shutdown: tokio::sync::oneshot::Receiver<()>,
    effective_umask: u32,
) -> xmsg::observe_collector::LeafStart {
    Box::pin(async move {
        use clap::{CommandFactory, FromArgMatches};
        let mut argv: Vec<std::ffi::OsString> = vec![
            "xmsg-embedded-leaf".into(),
            "--leaf".into(),
            "--leaf-principal".into(),
            xmsg::mission_control::LEAF_PRINCIPAL.into(),
        ];
        let body_retention = config.effective_body_retention_secs();
        for (flag, value) in [
            ("--fed-cert", config.cert),
            ("--fed-key", config.key),
            ("--peers-file", config.peers_file),
            ("--db-path", config.state_dir.join("xmsg.db")),
            ("--sessions-dir", config.state_dir.join("sessions")),
            ("--agent-sock", config.runtime_dir.join("agent.sock")),
            (
                "--leaf-register-sock",
                config.runtime_dir.join("register.sock"),
            ),
        ] {
            argv.push(flag.into());
            argv.push(value.into());
        }
        if let Some(retention) = body_retention {
            argv.push("--capture-message-bodies".into());
            argv.push("--capture-message-bodies-scope".into());
            argv.push(
                xmsg::message_body::CaptureScope::OwnerAttestedOutbound
                    .as_str()
                    .into(),
            );
            argv.push("--message-body-retention-secs".into());
            argv.push(retention.to_string().into());
        }
        // The collector's environment configures the collector, never the leaf it embeds.
        let matches = ServeArgs::command()
            .mut_args(|arg| arg.env(None))
            .try_get_matches_from(argv)
            .map_err(|error| error.to_string())?;
        let mut args = ServeArgs::from_arg_matches(&matches).map_err(|error| error.to_string())?;
        let (router, handed) = tokio::sync::oneshot::channel();
        args.embed = Some(Embed { router, shutdown });
        let mut leaf = tokio::spawn(async move {
            run_serve(args, effective_umask)
                .await
                .map_err(|e| e.to_string())
        });
        match tokio::time::timeout(Duration::from_secs(15), handed).await {
            Ok(Ok(router)) => Ok(xmsg::observe_collector::LeafRunning {
                router,
                exited: Box::pin(async move {
                    if !matches!(leaf.await, Ok(Ok(()))) {
                        let _ = tokio::task::spawn_blocking(|| {
                            xmsg::discovery::stop(Duration::from_secs(1))
                        })
                        .await;
                    }
                }),
            }),
            Ok(Err(_)) => Err(match leaf.await {
                Ok(Err(error)) => error,
                Ok(Ok(())) => "the leaf stopped before it started".to_owned(),
                Err(error) => error.to_string(),
            }),
            Err(_) => {
                leaf.abort();
                let _ = (&mut leaf).await;
                let _ =
                    tokio::task::spawn_blocking(|| xmsg::discovery::stop(Duration::from_secs(1)))
                        .await;
                Err("embedded leaf startup timed out".to_owned())
            }
        }
    })
}

#[derive(Default)]
struct ServeBackground(Vec<tokio::task::JoinHandle<()>>);

impl ServeBackground {
    fn push(&mut self, task: tokio::task::JoinHandle<()>) {
        self.0.push(task);
    }

    fn stop(&self) {
        for task in &self.0 {
            task.abort();
        }
    }

    async fn join(mut self) {
        while let Some(task) = self.0.pop() {
            let _ = task.await;
        }
    }
}

impl Drop for ServeBackground {
    fn drop(&mut self) {
        self.stop();
    }
}

async fn run_serve(
    mut args: ServeArgs,
    effective_umask: u32,
) -> Result<(), Box<dyn std::error::Error>> {
    let embed = args.embed.take();

    if let Some(directory) = &args.enroll_state {
        if args.fed_cert.is_some() || args.fed_key.is_some() {
            return Err("--enroll-state conflicts with explicit --fed-cert/--fed-key".into());
        }
        args.fed_cert = Some(directory.join("fed.crt"));
        args.fed_key = Some(directory.join("fed.key"));
        if args.peers_file.is_none() && directory.join("peers.json").exists() {
            args.peers_file = Some(directory.join("peers.json"));
        }
    }
    if !matches!(
        usize::from(args.enroll_listen.is_some())
            + usize::from(args.enroll_ca_dir.is_some())
            + usize::from(args.enroll_policy.is_some()),
        0 | 3
    ) {
        return Err(
            "--enroll-listen, --enroll-ca-dir and --enroll-policy must be supplied together".into(),
        );
    }
    {
        let lookup = xmsg::install_paths::SystemHomeLookup;
        let resolve_env = xmsg::install_paths::ResolveEnv::from_process(&lookup);
        xmsg::backup::history::check_raw_paths_not_sealed(
            &[
                args.db_path.as_deref(),
                args.enroll_ca_dir.as_deref(),
                args.enroll_state.as_deref(),
                args.peers_file.as_deref(),
            ],
            &resolve_env,
        )?;
    }
    if let Some(directory) = &args.enroll_ca_dir {
        use xmsg::enroll::Clock;
        xmsg::enroll_ca::initialize_ca_dir(directory, xmsg::enroll::WallClock.now())?;
    }

    if args.leaf_principal.len() > 1 && (!args.leaf || args.peers_file.is_none() || embed.is_some())
    {
        return Err(
            "multiple --leaf-principal entries require a standalone --leaf with --peers-file"
                .into(),
        );
    }
    let admission = if args.leaf_principal.is_empty() {
        None
    } else {
        Some(xmsg::svc::LeafAdmission::new(args.leaf_principal.clone())?)
    };
    if embed.is_some() && !args.leaf {
        return Err("an embedded server must be a leaf".into());
    }
    if args.leaf {
        if args.federation_listeners.fed_listen.is_some() {
            return Err(
                "`--leaf` cannot be used with `--fed-listen` (leaf mode is outbound-only)"
                    .to_string()
                    .into(),
            );
        }
        if args.listen.is_none() && embed.is_none() {
            return Err("`--leaf` requires `--listen`".to_string().into());
        }
        if args.leaf_principal.is_empty() {
            return Err("`--leaf` requires `--leaf-principal`".to_string().into());
        }
        if !args.svc_exes.is_empty() {
            return Err(
                "`--leaf` cannot be used with `--svc-exe` (leaf mode admits only --leaf-principal by UID, without exe attestation)"
                    .to_string()
                    .into(),
            );
        }
    }

    init_tracing(false);

    // A9: nothing assigns a node name by hand. The flag is gone (clap refuses it); the
    // environment variable that fed it is refused here rather than silently ignored.
    if std::env::var_os("XMSG_HOST_LABEL").is_some() {
        return Err(
            "XMSG_HOST_LABEL is no longer read: a node's name comes from its federation certificate, or from its user and host"
                .to_string()
                .into(),
        );
    }
    let my_uid = xmsg::agent::current_uid();
    let sessions_dirs = resolve_sessions_dirs(args.sessions_dirs);
    let lookup = xmsg::install_paths::SystemHomeLookup;
    let resolve_env = xmsg::install_paths::ResolveEnv::from_process(&lookup);
    let resolved = xmsg::install_paths::resolve_install(
        &xmsg::install_paths::ResolveRequest {
            leaf: args.leaf,
            db_path: args.db_path.clone(),
            enroll_state: args.enroll_state.clone(),
            peers_file: args.peers_file.clone(),
            http_sock: args.http_sock.clone(),
            agent_sock: args.agent_sock.clone(),
            register_sock: args.register_sock.clone(),
            leaf_register_sock: args.leaf_register_sock.clone(),
            writable: true,
            enforce_legacy_guard: true,
        },
        &resolve_env,
    )?;

    let canon_state_root = if resolved.state_root_explicit {
        xmsg::install_paths::ensure_explicit_private_dir(&resolved.state_root, my_uid)?
    } else {
        xmsg::install_paths::ensure_default_private_dir(&resolved.state_root, my_uid)?
    };
    let db_path = canon_state_root.join(
        resolved
            .db_path
            .file_name()
            .unwrap_or_else(|| std::ffi::OsStr::new("xmsg.db")),
    );

    // Acquire exclusive per-state lock BEFORE opening the database or touching sockets.
    let state_lock = Arc::new(xmsg::runtime_lock::StateLock::try_acquire(
        &canon_state_root,
    )?);
    let manager_hint = detect_process_manager_hint();
    let mut owner_record = xmsg::runtime_lock::OwnerRecord::load(&canon_state_root)?
        .unwrap_or_else(|| xmsg::runtime_lock::OwnerRecord::new(my_uid, manager_hint.clone()));
    owner_record.pid = std::process::id();
    owner_record.uid = my_uid;
    owner_record.started_at_unix = storage::now_epoch_secs();
    owner_record.manager_hint = manager_hint;

    if let (Some(ns_dir), Some(ns_id)) = (&resolved.runtime_namespace, &resolved.namespace_identity)
    {
        xmsg::runtime_lock::ensure_managed_runtime_dir(
            &state_lock,
            &canon_state_root,
            ns_dir,
            ns_id,
            &mut owner_record,
            my_uid,
        )?;
    } else {
        owner_record.runtime_dir = None;
        owner_record.save(&canon_state_root)?;
    }

    // Validate or exclusively create missing final parents for every manual endpoint (H1/H2/K1).
    for ep in resolved.enabled_endpoints() {
        if ep.kind == xmsg::install_paths::BindingKind::Manual {
            if let Some(parent) = ep.path.parent() {
                xmsg::install_paths::ensure_explicit_private_dir(parent, my_uid)?;
            }
        }
    }

    let http_sock_path = resolved
        .http_sock
        .as_ref()
        .map(|e| e.path.clone())
        .unwrap_or_default();
    let agent_sock_path = resolved
        .agent_sock
        .as_ref()
        .expect("agent endpoint enabled in all modes")
        .path
        .clone();
    let register_sock_path = resolved
        .register_sock
        .as_ref()
        .map(|e| e.path.clone())
        .unwrap_or_default();
    let leaf_reg_sock_path = resolved.leaf_register_sock.as_ref().map(|e| e.path.clone());

    let fed_listen_addr: Option<std::net::SocketAddr> = match &args.federation_listeners.fed_listen
    {
        Some(s) => Some(
            s.parse()
                .map_err(|e| format!("invalid --fed-listen address '{s}': {e}"))?,
        ),
        None => None,
    };

    // No inherited descriptor belongs to an embedded leaf, and it must not unset the embedding
    // process's environment while that process runs other threads.
    let mut activated = if embed.is_some() {
        xmsg::systemd::ActivatedSockets::default()
    } else {
        xmsg::systemd::take_activated_sockets(&xmsg::systemd::ActivatedConfig {
            fed_listen: fed_listen_addr,
            listen: args.listen.as_deref(),
            agent_sock: Some(agent_sock_path.as_path()),
            register_sock: if args.leaf {
                leaf_reg_sock_path.as_deref().unwrap_or(&register_sock_path)
            } else {
                register_sock_path.as_path()
            },
            http_sock: if args.leaf {
                None
            } else {
                Some(http_sock_path.as_path())
            },
        })?
    };

    // Systemd activation requires explicit endpoint paths; collect adopted Unix paths to lock
    // and exclude from legacy probe, bind, publication, and cleanup (G3 / M-S1g).
    let mut adopted_unix_paths: Vec<PathBuf> = Vec::new();
    if activated.http.is_some() {
        let ep = resolved
            .http_sock
            .as_ref()
            .ok_or("systemd http listener adopted in leaf mode")?;
        if !ep.explicit {
            return Err("systemd activation for http requires an explicit --http-sock pin".into());
        }
        adopted_unix_paths.push(ep.path.clone());
    }
    if activated.agent.is_some() {
        let ep = resolved
            .agent_sock
            .as_ref()
            .ok_or("systemd agent listener missing endpoint")?;
        if !ep.explicit {
            return Err(
                "systemd activation for agent requires an explicit --agent-sock pin".into(),
            );
        }
        adopted_unix_paths.push(ep.path.clone());
    }
    if activated.register.is_some() {
        let ep = if args.leaf {
            resolved.leaf_register_sock.as_ref()
        } else {
            resolved.register_sock.as_ref()
        }
        .ok_or("systemd register listener missing endpoint")?;
        if !ep.explicit {
            return Err(
                "systemd activation for register requires an explicit --register-sock / --leaf-register-sock pin"
                    .into(),
            );
        }
        adopted_unix_paths.push(ep.path.clone());
    }

    // Acquire sorted per-endpoint locks for all manual bindings and adopted systemd listeners
    // before probing legacy listeners or opening the database.
    let mut endpoint_lock_targets: Vec<PathBuf> = resolved
        .enabled_endpoints()
        .into_iter()
        .filter(|ep| ep.kind == xmsg::install_paths::BindingKind::Manual)
        .map(|ep| ep.path.clone())
        .collect();
    endpoint_lock_targets.extend(adopted_unix_paths.iter().cloned());
    let endpoint_locks =
        xmsg::runtime_lock::acquire_endpoint_locks_sorted(&endpoint_lock_targets, my_uid)?;
    let endpoint_lock_by_path: std::collections::HashMap<PathBuf, usize> = endpoint_locks
        .iter()
        .enumerate()
        .map(|(i, l)| (l.path.clone(), i))
        .collect();

    // Probe legacy default/known endpoints read-only, excluding validated adopted listeners.
    xmsg::install_paths::probe_legacy_listeners(&resolved, &resolve_env, &adopted_unix_paths, &[])?;

    info!(
        http_sock = %http_sock_path.display(),
        agent_sock = %agent_sock_path.display(),
        effective_umask = format!("{effective_umask:03o}"),
        sessions_dirs = ?sessions_dirs,
        db_path = %db_path.display(),
        max_body = args.max_body,
        reply_ttl = args.reply_ttl,
        "starting xmsg server"
    );

    let conn = rusqlite::Connection::open(&db_path)?;
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o600));
    }
    storage::init_db(&conn)?;
    let context_config = args.context_tags_config.clone();
    let no_context_tags = args.no_context_tags;
    let context_mask = args.context_mask.clone();
    let apply_context_policy =
        move |db: &rusqlite::Connection| -> Result<(), Box<dyn std::error::Error>> {
            let policy = context_config
                .as_ref()
                .map(std::fs::read_to_string)
                .transpose()?
                .map(|content| toml::from_str::<xmsg::session_context::Config>(&content))
                .transpose()?
                .unwrap_or_default();
            policy.apply(db, no_context_tags, &context_mask)?;
            Ok(())
        };
    apply_context_policy(&conn)?;
    xmsg::session_context::reset(&conn)?;

    let agy_config = xmsg::agy::AgyConfig {
        trusted_agy_exes: args.agy_exes,
        agy_exe_strict: args.agy_exe_strict,
        ..Default::default()
    };
    xmsg::session_context::sweep_startup_tags(&conn, &agy_config.proc_root)?;

    let db = Arc::new(Mutex::new(conn));
    let (notify_tx, _) = broadcast::channel(1024);
    let (pi_notify_tx, _) = broadcast::channel(1024);
    let (svc_notify_tx, _) = broadcast::channel(1024);
    let agy_store = xmsg::agy::new_agy_store();
    let pi_store = xmsg::pi::new_pi_store();
    let svc_store = xmsg::svc::new_svc_store();
    xmsg::labels::bind_services(&db, &svc_store);

    let mut trusted_svc_exes: std::collections::HashMap<String, PathBuf> =
        std::collections::HashMap::new();
    for entry in args.svc_exes {
        if let Some((name, path)) = entry.split_once('=') {
            let name = name
                .trim()
                .strip_prefix("svc:")
                .unwrap_or(name.trim())
                .to_string();
            let path = PathBuf::from(path.trim());
            if let Err(error) = xmsg::svc::validate_svc_exe_key(&name) {
                eprintln!("xmsg: invalid --svc-exe entry {error}");
                std::process::exit(2);
            }
            trusted_svc_exes.insert(name, path);
        }
    }

    let reply_ttl = Duration::from_secs(args.reply_ttl);
    let idempotency_ttl = Duration::from_secs(args.idempotency_ttl);
    {
        let conn = db.lock().map_err(|_| "database lock poisoned")?;
        let deleted = xmsg::message_body::install_with_scope(
            &conn,
            args.capture_message_bodies.then_some((
                args.message_body_retention_secs,
                args.capture_message_bodies_scope,
            )),
        )
        .map_err(|e| format!("failed to apply the message body capture policy: {e}"))?;
        xmsg::recipient_body::install(&conn, args.capture_recipient_message_bodies)?;
        if deleted > 0 {
            tracing::info!(deleted, "purged stored message bodies");
        }
    }
    storage::set_svc_queue_cap(&db, args.svc_queue_cap);
    storage::set_peer_mailbox_limits(
        &db,
        storage::PeerMailboxLimits {
            max_rows: args.peer_mailbox_max_rows,
            max_bytes: args.peer_mailbox_max_bytes,
        },
    );

    storage::set_admitted_mailbox_limits(
        &db,
        storage::PeerMailboxLimits {
            max_rows: args.admitted_mailbox_max_rows,
            max_bytes: args.admitted_mailbox_max_bytes,
        },
    );

    // An embedded leaf registers no signal: tokio's registration replaces the default action for
    // the whole process, so it would take SIGTERM from the process that embeds it.
    let (stop, handoff, sighup) = match embed {
        Some(Embed { router, shutdown }) => (Stop::Caller(shutdown), Some(router), None),
        None => {
            use tokio::signal::unix::{signal, SignalKind};
            let sigterm = signal(SignalKind::terminate())?;
            let sigint = signal(SignalKind::interrupt())?;
            (
                Stop::Signals(sigterm, sigint),
                None,
                Some(signal(SignalKind::hangup())?),
            )
        }
    };
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let mut bg_tasks = ServeBackground::default();
    let mailbox_ttl = args.reply_ttl;

    if args.fed_cert.is_some() != args.fed_key.is_some() {
        return Err("Federation requires both --fed-cert and --fed-key together"
            .to_string()
            .into());
    }
    if args.peers_file.is_some()
        && args.federation_listeners.fed_listen.is_none()
        && (args.fed_cert.is_none() || args.fed_key.is_none())
    {
        return Err(
            "Federation requires both --fed-cert and --fed-key when --peers-file is provided without --fed-listen"
                .to_string()
                .into(),
        );
    }

    let manage_identity = fed_listen_addr.is_some() || args.peers_file.is_some();
    let local_host_hint = xmsg::node::local_node_name();
    let identity_outcome = if manage_identity {
        let conn = db.lock().map_err(|_| "database lock poisoned")?;
        let res = xmsg::fed_identity::load_or_init_identity(
            &canon_state_root,
            &conn,
            args.fed_cert.as_deref(),
            args.fed_key.as_deref(),
            args.enroll_state.is_some(),
            &local_host_hint,
            time::OffsetDateTime::now_utc(),
            &Default::default(),
        );
        match res {
            Ok(outcome) => Some(outcome),
            Err(e) if args.fed_cert.is_some() && args.fed_key.is_some() => {
                return Err(format!("federation identity initialization failed: {e}").into());
            }
            Err(e) => {
                tracing::error!("federation identity initialization failed: {e}");
                Some(xmsg::fed_identity::IdentityOutcome {
                    credentials: None,
                    status_error: Some(e),
                    management: xmsg::fed_identity::IdentityManagement::Managed,
                    recorded_device_id: None,
                })
            }
        }
    } else {
        None
    };

    if let Some(ref outcome) = identity_outcome {
        if let Some(ref err) = outcome.status_error {
            tracing::error!("{err}");
        }
    }

    let (cert_der, cert_chain_der, key_der, effective_cert_path, effective_key_path) =
        match identity_outcome
            .as_ref()
            .and_then(|o| o.credentials.as_ref())
        {
            Some(creds) => (
                creds.cert_der.clone(),
                creds.cert_chain_der.clone(),
                creds.key_der.clone(),
                Some(creds.cert_path.clone()),
                Some(creds.key_path.clone()),
            ),
            None => {
                if !manage_identity {
                    if let (Some(cert_path), Some(key_path)) = (&args.fed_cert, &args.fed_key) {
                        let cert_pem = std::fs::read(cert_path).map_err(|e| {
                            format!("failed to read fed cert at {}: {e}", cert_path.display())
                        })?;
                        let key_pem = std::fs::read(key_path).map_err(|e| {
                            format!("failed to read fed key at {}: {e}", key_path.display())
                        })?;
                        let (c_der, c_chain) = xmsg::fed_identity::parse_cert_pem(&cert_pem)
                            .map_err(|e| format!("failed to parse fed cert: {e}"))?;
                        let k_der = xmsg::fed_identity::parse_key_pem_der(&key_pem)
                            .map_err(|e| format!("failed to parse fed key: {e}"))?;
                        (
                            c_der,
                            c_chain,
                            k_der,
                            Some(cert_path.clone()),
                            Some(key_path.clone()),
                        )
                    } else {
                        (Vec::new(), Vec::new(), Vec::new(), None, None)
                    }
                } else {
                    (Vec::new(), Vec::new(), Vec::new(), None, None)
                }
            }
        };

    let fed_listener = if let (Some(addr), false) = (fed_listen_addr, cert_der.is_empty()) {
        let listener = match activated.fed.take() {
            Some(listener) => listener,
            None => xmsg::backoff::bind_tcp_with_retry(addr)
                .await
                .map_err(|e| format!("failed to bind federation listener on {addr}: {e}"))?,
        };
        let actual_addr = listener
            .local_addr()
            .map_err(|e| format!("failed to query federation listener local_addr: {e}"))?;
        info!(listen = %actual_addr, "bound federation mTLS listener");
        Some((listener, actual_addr))
    } else {
        None
    };

    // A9 / B5 / D4: the node's own name.
    let own = if cert_der.is_empty() {
        None
    } else {
        Some(own_node_from_der(&cert_der).map_err(|e| e.to_string())?)
    };
    let node_name = match &own {
        Some(own) => own.name.clone(),
        None => xmsg::node::local_node_name(),
    };
    info!(node_name = %node_name, "node name");

    let mut observe_path = db_path.as_os_str().to_os_string();
    observe_path.push(".observe.sqlite");
    let _observer = xmsg::observe::Observer::start(
        &db,
        &PathBuf::from(observe_path),
        &node_name,
        xmsg::observe::Config::default(),
    );

    if args.activity {
        let resolver = xmsg::activity::DbOwnerResolver {
            sessions_dirs: sessions_dirs.clone(),
        };
        let proofs = xmsg::activity::ProofFlags {
            correlated_mode: args.activity_correlated,
            ..Default::default()
        };
        let now_secs = storage::now_epoch_secs();
        let now_mono = tokio::time::Instant::now();
        let (engine, restart_transitions, had_rows) = {
            let mut conn = db.lock().map_err(|e| e.to_string())?;
            xmsg::activity::ActivityEngine::load_or_init(
                &mut conn, true, proofs, &resolver, now_secs, now_mono,
            )
            .map_err(|e| format!("failed to initialize activity engine: {e}"))?
        };
        let engine = Arc::new(std::sync::Mutex::new(engine));
        let (act_tx, mut act_rx) = tokio::sync::mpsc::channel::<xmsg::activity::ActivityFrame>(
            xmsg::activity::model::ACTIVITY_INGEST_QUEUE_CAP,
        );
        xmsg::activity::register_runtime(
            &db,
            xmsg::activity::ActivityRuntime {
                engine: engine.clone(),
                tx: act_tx,
            },
        );
        if had_rows {
            _observer.publish(vec![xmsg::observe::Observation {
                kind: "gap".to_owned(),
                reason: Some("writer_restart".to_owned()),
                body_availability: "not_recorded".to_owned(),
                ..Default::default()
            }]);
        }
        let mut obs_init = Vec::new();
        for tr in restart_transitions {
            obs_init.push(xmsg::observe::Observation {
                kind: "activity_changed".to_owned(),
                from: Some(tr.address),
                body_availability: "not_recorded".to_owned(),
                activity: Some(tr.descriptor),
                ..Default::default()
            });
        }
        if !obs_init.is_empty() {
            _observer.publish(obs_init);
        }
        let act_db = db.clone();
        let act_obs = _observer.clone();
        let act_engine = engine.clone();
        bg_tasks.push(tokio::spawn(async move {
            let mut warn_limiter = ActivityWarnRateLimiter::default();
            let mut queue = xmsg::activity::ActivityIngestQueue::default();
            let mut interval = tokio::time::interval(Duration::from_secs(30));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut bucket_tokens: u32 = xmsg::activity::ACTIVITY_RATE_LIMIT_PER_SEC;
            let mut bucket_last = tokio::time::Instant::now();
            let mut tail_offset = 0usize;
            let mut tail_scans = tokio::task::JoinSet::<
                Vec<(xmsg::activity::store::StoredActivityRow, Vec<String>)>,
            >::new();
            loop {
                tokio::select! {
                    maybe = act_rx.recv() => {
                        let Some(first) = maybe else { break; };
                        let key = format!("{}:{}", first.harness.as_str(), first.session);
                        if let Some(dropped_key) = queue.push(key, first) {
                            if let Ok(mut conn) = act_db.lock() {
                                if let Ok(mut eng) = act_engine.lock() {
                                    let now_m = tokio::time::Instant::now();
                                    if let Err(e) = eng.mark_evidence_lost(&mut conn, &dropped_key, storage::now_epoch_secs(), now_m) {
                                        if let Some(suppressed) = warn_limiter.check(now_m) {
                                            tracing::warn!(key = %dropped_key, suppressed, "activity mark_evidence_lost failed: {e}");
                                        }
                                    }
                                }
                            }
                        }
                        while let Ok(more) = act_rx.try_recv() {
                            let key = format!("{}:{}", more.harness.as_str(), more.session);
                            if let Some(dropped_key) = queue.push(key, more) {
                                if let Ok(mut conn) = act_db.lock() {
                                    if let Ok(mut eng) = act_engine.lock() {
                                        let now_m = tokio::time::Instant::now();
                                        if let Err(e) = eng.mark_evidence_lost(&mut conn, &dropped_key, storage::now_epoch_secs(), now_m) {
                                            if let Some(suppressed) = warn_limiter.check(now_m) {
                                                tracing::warn!(key = %dropped_key, suppressed, "activity mark_evidence_lost failed: {e}");
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        let mut transitions = Vec::new();
                        let mut ingest_error = false;
                        if let (Ok(mut conn), Ok(mut eng)) = (act_db.lock(), act_engine.lock()) {
                            let now_s = storage::now_epoch_secs();
                            let now_m = tokio::time::Instant::now();
                            while let Some((_, f)) = queue.pop() {
                                match eng.ingest(&mut conn, &f, &resolver, now_s, now_m) {
                                    Ok(Some(tr)) => transitions.push(tr),
                                    Ok(None) => {}
                                    Err(e) => {
                                        if let Some(suppressed) = warn_limiter.check(now_m) {
                                            tracing::warn!(session = %f.session, suppressed, "activity engine ingest failed: {e}");
                                        }
                                        ingest_error = true;
                                    }
                                }
                            }
                        }
                        if !transitions.is_empty() || ingest_error {
                            let now_m = tokio::time::Instant::now();
                            let elapsed_secs = now_m.saturating_duration_since(bucket_last).as_secs() as u32;
                            if elapsed_secs > 0 {
                                bucket_tokens = (bucket_tokens + elapsed_secs * xmsg::activity::ACTIVITY_RATE_LIMIT_PER_SEC)
                                    .min(xmsg::activity::ACTIVITY_RATE_LIMIT_PER_SEC);
                                bucket_last = now_m;
                            }
                            let mut out = Vec::new();
                            let mut coalesced = ingest_error;
                            for tr in transitions {
                                if bucket_tokens > 0 {
                                    bucket_tokens -= 1;
                                    out.push(xmsg::observe::Observation {
                                        kind: "activity_changed".to_owned(),
                                        from: Some(tr.address),
                                        body_availability: "not_recorded".to_owned(),
                                        activity: Some(tr.descriptor),
                                        ..Default::default()
                                    });
                                } else {
                                    coalesced = true;
                                }
                            }
                            if coalesced {
                                out.push(xmsg::observe::Observation {
                                    kind: "gap".to_owned(),
                                    reason: Some("capture_overflow".to_owned()),
                                    body_availability: "not_recorded".to_owned(),
                                    ..Default::default()
                                });
                            }
                            if !out.is_empty() {
                                act_obs.publish(out);
                            }
                        }
                    }
                    Some(Ok(resolved)) = tail_scans.join_next(), if !tail_scans.is_empty() => {
                        let now_s = storage::now_epoch_secs();
                        let now_m = tokio::time::Instant::now();
                        let mut transitions = Vec::new();
                        if let (Ok(mut conn), Ok(mut eng)) = (act_db.lock(), act_engine.lock()) {
                            for (checked, ids) in resolved {
                                match eng.apply_claude_tail_resolution(&mut conn, &checked, &ids, now_s, now_m) {
                                    Ok(Some(tr)) => transitions.push(tr),
                                    Ok(None) => {}
                                    Err(e) => tracing::warn!("activity tail transition failed: {e}"),
                                }
                            }
                        }
                        if !transitions.is_empty() {
                            act_obs.publish(transitions.into_iter().map(|tr| xmsg::observe::Observation {
                                kind: "activity_changed".to_owned(),
                                from: Some(tr.address),
                                body_availability: "not_recorded".to_owned(),
                                activity: Some(tr.descriptor),
                                ..Default::default()
                            }).collect());
                        }
                    }
                    _ = interval.tick() => {
                        if tail_scans.is_empty() {
                            let pending = act_engine.lock().ok().map(|engine| {
                                let mut rows: Vec<_> = engine.rows.values().filter(|row| {
                                    row.harness == xmsg::activity::ActivityHarness::Claude
                                        && row.state == xmsg::activity::ActivityState::Blocked
                                        && !row.open_correlations.is_empty()
                                }).collect();
                                rows.sort_unstable_by(|a, b| a.address.cmp(&b.address));
                                if rows.is_empty() {
                                    return Vec::new();
                                }
                                let start = tail_offset % rows.len();
                                let count = rows.len().min(4);
                                tail_offset = (start + count) % rows.len();
                                rows.into_iter().cycle().skip(start).take(count).cloned().collect::<Vec<_>>()
                            }).unwrap_or_default();
                            if !pending.is_empty() {
                                let db = act_db.clone();
                                let resolver = xmsg::activity::DbOwnerResolver { sessions_dirs: resolver.sessions_dirs.clone() };
                                tail_scans.spawn_blocking(move || resolver.claude_tail_resolutions(&db, &pending));
                            }
                        }
                        let now_s = storage::now_epoch_secs();
                        let now_m = tokio::time::Instant::now();
                        let mut transitions = Vec::new();
                        if let (Ok(mut conn), Ok(mut eng)) = (act_db.lock(), act_engine.lock()) {
                            if let Err(e) = xmsg::activity::store::prune_ended_incarnations(&conn, now_s) {
                                if let Some(suppressed) = warn_limiter.check(now_m) {
                                    tracing::warn!(suppressed, "activity prune_ended_incarnations failed: {e}");
                                }
                            }
                            match eng.tick_aging(&mut conn, &resolver, now_s, now_m) {
                                Ok(trs) => transitions = trs,
                                Err(e) => {
                                    if let Some(suppressed) = warn_limiter.check(now_m) {
                                        tracing::warn!(suppressed, "activity tick_aging failed: {e}");
                                    }
                                }
                            }
                        }
                        if !transitions.is_empty() {
                            let out: Vec<_> = transitions.into_iter().map(|tr| xmsg::observe::Observation {
                                kind: "activity_changed".to_owned(),
                                from: Some(tr.address),
                                body_availability: "not_recorded".to_owned(),
                                activity: Some(tr.descriptor),
                                ..Default::default()
                            }).collect();
                            act_obs.publish(out);
                        }
                    }
                }
            }
        }));
    }

    // Keys a stopped server left `pending` are settled before anything is served.
    {
        let conn = db.lock().map_err(|e| e.to_string())?;
        let settled = xmsg::observe_effects::autocommit_registered(&conn, |conn| {
            storage::reconcile_pending_keys(conn, &node_name)
        })
        .map_err(|e| format!("cannot settle pending idempotency keys: {e}"))?;
        if settled > 0 {
            info!(
                settled,
                "settled idempotency keys left pending by a stopped server"
            );
        }
    }

    let active_pull_loops = Arc::new(std::sync::Mutex::new(std::collections::HashSet::new()));
    let mut reloader_for_sighup: Option<Arc<xmsg::fed::CredentialReloader>> = None;

    let enrollment_hub_addr = fed_listener
        .as_ref()
        .map(|(_, address)| address.to_string());
    let discovery_listen = fed_listener.as_ref().map(|(_, address)| *address);
    if args.public_selection_config.is_some() && args.peers_file.is_none() {
        return Err("--public-selection-config requires --peers-file".into());
    }
    if args.public_selection_config.is_none() {
        // No selection config means nothing is public: close intervals left open by an
        // earlier run, so restoring the config later resurrects none of their records.
        let db = db.lock().map_err(|_| "database lock poisoned")?;
        xmsg::public_selection::disable(&db, xmsg::storage::now_epoch_secs())
            .map_err(|e| format!("failed to close public activation intervals: {e}"))?;
    }
    let has_approval_flags =
        args.approval_socket.is_some() && args.approval_credential_file.is_some();
    let has_federation = args.peers_file.is_some() || identity_outcome.is_some();
    if let Some(socket) = args
        .executor_forward_socket
        .as_ref()
        .filter(|_| has_approval_flags || has_federation)
    {
        if !socket.is_absolute() {
            return Err(format!(
                "--executor-forward-socket must be absolute: {}",
                socket.display()
            )
            .into());
        }
        let approval = match (&args.approval_socket, &args.approval_credential_file) {
            (Some(approval_sock), Some(approval_cred)) => {
                if !approval_sock.is_absolute() || !approval_cred.is_absolute() {
                    return Err(format!(
                        "--approval-socket and --approval-credential-file must be absolute: {}",
                        approval_sock.display()
                    )
                    .into());
                }
                Some(xmsg::executor_forward::ApprovalConfig {
                    socket: approval_sock.clone(),
                    credential_file: approval_cred.clone(),
                })
            }
            _ => None,
        };
        let config = xmsg::executor_forward::Config {
            socket: socket.clone(),
            approval,
            read_retention_secs: args.executor_forward_read_retention_secs,
            effect_retention_secs: args.executor_forward_effect_retention_secs,
        };
        bg_tasks.push(xmsg::executor_forward::spawn_prune(db.clone(), &config));
        xmsg::executor_forward::install(&db, config);
    }
    let fed_state = if args.peers_file.is_some() || identity_outcome.is_some() {
        let mut peers = match &args.peers_file {
            Some(peers_file) => xmsg::fed::PeersMap::load_from_file_for(peers_file, own.as_ref())
                .map_err(|e| format!("failed to load peers file: {e}"))?,
            None => xmsg::fed::PeersMap::empty(),
        };
        if !cert_der.is_empty() {
            let conn = db.lock().unwrap_or_else(|e| e.into_inner());
            xmsg::fed::startup_pairing_authority(&conn, &mut peers, &cert_der)
                .map_err(|e| format!("failed to apply pairing authority: {e}"))?;
        } else {
            let conn = db.lock().unwrap_or_else(|e| e.into_inner());
            xmsg::fed_identity::cancel_open_intents(&conn);
        }
        let peers_arc = Arc::new(peers);

        let fs = Arc::new(xmsg::fed::FedState {
            discovery: Default::default(),
            max_attachment_bytes: args.max_attachment_bytes,
            node_name: node_name.clone(),
            peers: peers_arc.clone().into(),
            cert_der: cert_der.clone(),
            cert_chain_der: cert_chain_der.clone(),
            key_der: key_der.clone(),
            rate_limiter: Arc::new(
                xmsg::fed::RateLimiter::new(60, 20)
                    .with_observe_limit(args.federation_listeners.observe_per_minute)
                    .with_observe_text_limit(args.observe_text_per_minute),
            ),
            db: db.clone(),
            sessions_dirs: sessions_dirs.clone(),
            agy_config: agy_config.clone(),
            agy_store: agy_store.clone(),
            pi_store: pi_store.clone(),
            pi_notify_tx: pi_notify_tx.clone(),
            svc_store: svc_store.clone(),
            svc_notify_tx: svc_notify_tx.clone(),
            notify_tx: notify_tx.clone(),
            max_body: args.max_body,
            is_leaf: args.leaf,
            leaf_principal: admission.clone(),
            outbound_replies_pushed: Arc::new(AtomicU64::new(0)),
            dynamic_tls: Default::default(),
            reply_ttl,
            list_queries: Default::default(),
            plugin_snapshot_cache: Default::default(),
        });

        if let Some(path) = &args.harness_transcript_config {
            let config = xmsg::harness_transcript::Config::load(path)
                .map_err(|error| format!("failed to load harness transcript config: {error}"))?;
            xmsg::harness_transcript::install(&db, config);
        }

        if let Some(path) = &args.public_selection_config {
            let config = xmsg::public_selection::Config::load(path)
                .map_err(|error| format!("failed to load public selection config: {error}"))?;
            let fs_public = fs.clone();
            bg_tasks.push(tokio::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_secs(5));
                loop {
                    tick.tick().await;
                    let (fs, config) = (fs_public.clone(), config.clone());
                    let result = tokio::task::spawn_blocking(move || {
                        xmsg::public_selection::run_tick(
                            &fs,
                            &config,
                            xmsg::storage::now_epoch_secs(),
                        )
                    })
                    .await;
                    match result {
                        Ok(Ok(())) => {}
                        Ok(Err(e)) => tracing::warn!("public selection reconcile failed: {e}"),
                        Err(e) => tracing::warn!("public selection reconcile task failed: {e}"),
                    }
                }
            }));
        }

        let (reset_tx, _) = tokio::sync::watch::channel(0_u64);
        let reloader_opt = if let (Some(cert_path), Some(key_path)) =
            (&effective_cert_path, &effective_key_path)
        {
            let reloader = Arc::new(
                xmsg::fed::CredentialReloader::new_full(
                    cert_path.clone(),
                    key_path.clone(),
                    args.peers_file.clone(),
                    own.clone(),
                    peers_arc.clone(),
                    Some(fs.clone()),
                    active_pull_loops.clone(),
                )
                .map_err(|e| format!("failed to initialize credential reloader: {e}"))?,
            );

            reloader_for_sighup = Some(reloader.clone());
            xmsg::fed::attach_pairing_reloader(&fs, &reloader);

            if args.fed_reload_interval_secs > 0 {
                reloader
                    .clone()
                    .start_watcher(Duration::from_secs(args.fed_reload_interval_secs));
            }
            Some(reloader)
        } else {
            None
        };

        if let Some(ref outcome) = identity_outcome {
            xmsg::fed_identity::register_runtime(
                &db,
                xmsg::fed_identity::IdentityRuntimeState {
                    state_root: canon_state_root.clone(),
                    management: outcome.management.clone(),
                    status_error: outcome.status_error.clone(),
                    recorded_device_id: outcome.recorded_device_id,
                    bound_fed_addr: enrollment_hub_addr.clone(),
                    reset_tx,
                    reloader: reloader_opt.clone(),
                    node_name: node_name.clone(),
                },
            );
            if matches!(
                outcome.management,
                xmsg::fed_identity::IdentityManagement::Managed
            ) && reloader_opt.is_some()
            {
                let renew_root = canon_state_root.clone();
                let renew_host = local_host_hint.clone();
                let renew_reloader = reloader_opt.clone();
                let renew_db = db.clone();
                bg_tasks.push(tokio::spawn(async move {
                    let mut interval = tokio::time::interval(Duration::from_secs(86_400));
                    interval.tick().await;
                    loop {
                        interval.tick().await;
                        if xmsg::fed_identity::is_reset_stopped(&renew_db) {
                            break;
                        }
                        let root = renew_root.clone();
                        let host = renew_host.clone();
                        match tokio::task::spawn_blocking(move || {
                            xmsg::fed_identity::renew_cert_if_due(
                                &root,
                                &host,
                                time::OffsetDateTime::now_utc(),
                                &Default::default(),
                            )
                        })
                        .await
                        {
                            Ok(Ok(Some(_))) => {
                                if let Some(ref r) = renew_reloader {
                                    if let Err(e) = r.force_reload() {
                                        tracing::warn!("daily cert renewal reload failed: {e}");
                                    }
                                }
                            }
                            Ok(Ok(None)) => {}
                            Ok(Err(e)) => tracing::warn!("daily cert renewal failed: {e}"),
                            Err(e) => tracing::warn!("daily cert renewal task failed: {e}"),
                        }
                    }
                }));
            }
        }

        {
            if let Err(e) = xmsg::fed::attempt_pairing_startup_cancel(&fs) {
                tracing::warn!("pairing startup cancel failed; ceremonies refused until watcher/retry succeeds: {e}");
            }
        }

        bg_tasks.push(xmsg::discovery::dial::spawn_sweep(&fs));

        if let Some((listener, listen_addr)) = fed_listener {
            fs.set_fed_listen(true);
            let acceptor = match fs.get_tls_acceptor() {
                Some(a) => a,
                None => xmsg::fed::make_tls_acceptor(&fs.cert_chain(), &key_der, peers_arc.clone())
                    .map_err(|e| format!("failed to initialize federation TLS acceptor: {e}"))?,
            };
            let fs_clone = fs.clone();
            bg_tasks.push(tokio::spawn(async move {
                info!(listen = %listen_addr, "starting federation mTLS listener");
                if let Err(e) =
                    xmsg::fed::run_fed_listener_with_acceptor(listener, fs_clone, acceptor).await
                {
                    tracing::error!("federation listener error: {e}");
                }
            }));
        }

        Some(fs)
    } else {
        None
    };

    if let Some(directory) = args.enroll_state {
        let reloader = reloader_for_sighup
            .clone()
            .ok_or("--enroll-state requires federation credentials and peers")?;
        bg_tasks.push(tokio::spawn(xmsg::enroll_cli::auto_renew(
            directory, reloader,
        )));
    }
    if let Some(address) = args.enroll_listen {
        use xmsg::enroll::Clock;
        let fed = fed_state
            .clone()
            .ok_or("enrollment requires federation state")?;
        let listener_address = enrollment_hub_addr.ok_or("enrollment requires --fed-listen")?;
        let ca = Arc::new(xmsg::enroll_ca::EnrollCa::open(
            args.enroll_ca_dir.as_ref().unwrap(),
            db.clone(),
            args.enroll_policy.as_ref().unwrap(),
            fed.node_name.clone(),
        )?);
        if args.leaf
            && ca
                .policy()
                .providers
                .values()
                .any(|provider| provider.device_enabled())
        {
            return Err("device enrollment requires the local UID-protected HTTP socket".into());
        }
        let hub_address = ca.policy().hub_address.clone().unwrap_or(listener_address);
        let (entry, _) = xmsg::enroll::hub_entry(&fed, &hub_address, xmsg::enroll::WallClock.now())
            .map_err(str::to_owned)?;
        let identity = ca.reserved_uri();
        let service = Arc::new(xmsg::enroll::Service::new(
            ca,
            fed,
            Arc::new(xmsg::enroll::WallClock),
            entry,
            identity,
        )?);
        if !args.leaf {
            service.register_local_approval()?;
        }
        let config = xmsg::enroll::tls_config(&service).map_err(|error| error.to_string())?;
        let listener = tokio::net::TcpListener::bind(address).await?;
        info!(listen = %listener.local_addr()?, "bound enrollment https listener");
        bg_tasks.push(tokio::spawn(async move {
            if xmsg::enroll::listen_with_config(listener, service, config)
                .await
                .is_err()
            {
                tracing::error!(
                    class = "enroll_listener_failed",
                    "enrollment listener stopped"
                );
            }
        }));
    }

    let mailbox_db = db.clone();
    let mailbox_peers = fed_state.clone();
    let maintenance_state_lock = state_lock.clone();
    let maintenance_runtime_dir = owner_record.runtime_dir.clone();
    bg_tasks.push(tokio::spawn(async move {
        let cadence = Duration::from_secs(mailbox_ttl.clamp(1, 600));
        let mut timer = tokio::time::interval(cadence);
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        timer.tick().await;
        loop {
            timer.tick().await;
            if let Some(ref rt_rec) = maintenance_runtime_dir {
                match xmsg::runtime_lock::verify_and_restamp_runtime_marker(
                    &maintenance_state_lock,
                    rt_rec,
                    my_uid,
                ) {
                    Ok(true) => info!(
                        runtime_dir = %rt_rec.path.display(),
                        "re-stamped missing runtime identity.json marker under state lock"
                    ),
                    Ok(false) => {}
                    Err(e) => tracing::warn!("runtime marker verification failed: {e}"),
                }
            }
            let Ok(db) = mailbox_db.lock() else {
                break;
            };
            if xmsg::session_context::prune(&db, storage::now_epoch_secs()).is_err() {
                tracing::warn!("session context TTL purge failed");
            }
            if storage::purge_peer_mailbox(&db, mailbox_ttl).is_err() {
                tracing::warn!("peer mailbox TTL purge failed");
            }
            if let Some(state) = &mailbox_peers {
                if state
                    .current_peers()
                    .prune_admitted_clients(&db, storage::now_epoch_secs())
                    .is_err()
                {
                    tracing::warn!("admitted client prune failed");
                }
            }
        }
    }));

    let harnesses_reg = match args.harnesses_file {
        Some(ref path) => {
            let reg = xmsg::harnesses::HarnessRegistry::load_file(path)
                .map_err(|e| format!("failed to load --harnesses-file: {e}"))?;
            xmsg::harnesses::init_for_db(&db, reg)
        }
        None => xmsg::harnesses::HarnessRegistry::disabled(),
    };

    if let Some(mut sighup) = sighup {
        let reloader_sighup = reloader_for_sighup.clone();
        let context_db = db.clone();
        let harnesses_sighup = harnesses_reg.clone();
        bg_tasks.push(tokio::spawn(async move {
            while sighup.recv().await.is_some() {
                info!("SIGHUP received, reloading configuration");
                let context_reload = context_db
                    .lock()
                    .ok()
                    .is_some_and(|db| apply_context_policy(&db).is_ok());
                if !context_reload {
                    tracing::error!("SIGHUP session context config reload failed");
                }
                let mut reloaded_any = false;
                if let Some(ref reloader) = reloader_sighup {
                    reloaded_any = true;
                    if let Err(e) = reloader.force_reload() {
                        tracing::error!("SIGHUP credential reload failed: {e}");
                    }
                }
                if harnesses_sighup.is_configured() {
                    reloaded_any = true;
                    if let Err(e) = harnesses_sighup.reload() {
                        tracing::error!(
                            "SIGHUP harnesses reload failed (retaining previous snapshot): {e}"
                        );
                    }
                }
                if !reloaded_any {
                    xmsg::systemd::notify_reloading();
                    xmsg::systemd::notify_ready_with_status("nothing to reload");
                }
            }
        }));
    }

    let state = Arc::new(AppState {
        sessions_dirs,
        agy_config: agy_config.clone(),
        agy_store: agy_store.clone(),
        pi_store: pi_store.clone(),
        pi_notify_tx: pi_notify_tx.clone(),
        svc_store: svc_store.clone(),
        svc_notify_tx: svc_notify_tx.clone(),
        node_name,
        max_body: args.max_body,
        max_attachment_bytes: args.max_attachment_bytes,
        request_counter: AtomicU64::new(1),
        db: db.clone(),
        notify_tx,
        reply_ttl,
        idempotency_ttl,
        long_poll_semaphore: Arc::new(tokio::sync::Semaphore::new(128)),
        fed_state: fed_state.clone(),
    });

    {
        let codex_homes = if args.codex_homes.is_empty() {
            if let Ok(env_home) = std::env::var("CODEX_HOME") {
                if !env_home.trim().is_empty() {
                    vec![xmsg::install_paths::expand_explicit_path(
                        std::path::Path::new(env_home.trim()),
                        &resolve_env,
                    )?]
                } else {
                    xmsg::install_paths::resolve_optional_home(&resolve_env)
                        .map(|h| vec![h.join(".codex")])
                        .unwrap_or_default()
                }
            } else {
                xmsg::install_paths::resolve_optional_home(&resolve_env)
                    .map(|h| vec![h.join(".codex")])
                    .unwrap_or_default()
            }
        } else {
            let mut expanded = Vec::with_capacity(args.codex_homes.len());
            for p in args.codex_homes {
                expanded.push(xmsg::install_paths::expand_explicit_path(&p, &resolve_env)?);
            }
            expanded
        };
        let trusted_codex_exes = xmsg::codex::resolve_codex_exe_paths(&args.codex_exes)?;
        let codex_config = xmsg::codex::CodexConfig {
            trusted_codex_exes,
            codex_exe_strict: args.codex_exe_strict,
            codex_homes,
            proc_root: agy_config.proc_root.clone(),
            ..Default::default()
        };
        let enabled = !codex_config.trusted_codex_exes.is_empty();
        let _ = xmsg::codex::init_for_state(&state, codex_config);
        bg_tasks.push(tokio::spawn(xmsg::awaited_reply::run(
            state.clone(),
            Duration::from_secs(args.awaited_reply_grace_secs),
        )));
        #[cfg(feature = "mail-grpc")]
        bg_tasks.push(tokio::spawn(xmsg::fed::awaited::recover(state.clone())));
        if enabled {
            bg_tasks.push(tokio::spawn(xmsg::codex::run_restart_recovery(
                state.clone(),
            )));
        }
    }

    #[cfg(feature = "mc-contracts")]
    if let Some(addr) = args.federation_listeners.messaging_grpc_listen {
        let state = fed_state.clone().ok_or("Messaging requires federation")?;
        let listener = tokio::net::TcpListener::bind(addr).await?;
        if addr.ip().is_loopback() && addr.port() == 0 {
            eprintln!("messaging-grpc {}", listener.local_addr()?);
        }
        bg_tasks.push(tokio::spawn(async move {
            if let Err(e) = xmsg::fed::messaging::serve(listener, state).await {
                eprintln!("Messaging listener stopped: {e}");
            }
        }));
    }
    if let Some(federation) = &fed_state {
        bg_tasks.push(tokio::spawn(xmsg::fed::run_mail_recovery(
            federation.clone(),
        )));
    }

    let find_endpoint_lock =
        |ep_path: &std::path::Path| -> Option<&xmsg::runtime_lock::EndpointLock> {
            let lp = xmsg::runtime_lock::EndpointLock::lock_path_for(ep_path).ok()?;
            let canon_lp = xmsg::install_paths::canonicalize_best_effort(&lp).unwrap_or(lp);
            endpoint_lock_by_path
                .get(&canon_lp)
                .map(|&idx| &endpoint_locks[idx])
        };

    if let Some(lifecycle_socket) = args
        .executor_lifecycle_socket
        .as_ref()
        .or(args.executor_forward_socket.as_ref())
    {
        xmsg::session_launches::init_for_db(
            &state.db,
            xmsg::session_launches::LaunchExecutorConfig {
                lifecycle_socket: lifecycle_socket.clone(),
            },
        );
    }

    let attribution = if let Some(lifecycle_socket) = args.executor_lifecycle_socket {
        let query_socket = args.executor_attribution_sock.unwrap_or_else(|| {
            agent_sock_path
                .parent()
                .unwrap_or_else(|| std::path::Path::new("/"))
                .join("executor-attribution.sock")
        });
        Some(xmsg::caller_attribution::bind_unqualified(
            xmsg::caller_attribution::ServerConfig {
                query_socket,
                lifecycle_socket,
                expected_uid: my_uid,
            },
            state.clone(),
        )?)
    } else {
        None
    };

    // Initialize handoff observer channel before starting listeners/claim watchers so early
    // session observations are never dropped during synchronous socket publication.
    if !args.leaf {
        bg_tasks.push(xmsg::handoff::spawn(state.clone()));
    }

    if !args.leaf {
        if let Some(ref fs) = fed_state {
            for task in fs.start_inbox_pulls(&active_pull_loops) {
                bg_tasks.push(task);
            }
        }
    }

    let embedded = handoff.is_some();
    let agent_ep = resolved.agent_sock.as_ref().expect("agent endpoint");
    let agent_listener = match activated.agent.take() {
        _ if embedded => None,
        Some(listener) => Some(listener),
        None => {
            let (listener, _) = xmsg::runtime_lock::bind_and_publish_socket(
                &state_lock,
                find_endpoint_lock(&agent_ep.path),
                &canon_state_root,
                agent_ep.name,
                &agent_ep.path,
                agent_ep.kind,
                &mut owner_record,
                my_uid,
            )?;
            Some(listener)
        }
    };
    #[cfg(feature = "mc-contracts")]
    let daemon_requests = if let Some(addr) = args.requests_grpc_listen {
        let token = args
            .requests_grpc_token
            .clone()
            .filter(|t| !t.is_empty())
            .ok_or(
                "requests-grpc-listen requires --requests-grpc-token or XMSG_REQUESTS_GRPC_TOKEN",
            )?;
        let requests = std::sync::Arc::new(
            xmsg::session_reads::requests::daemon::DaemonRequests::open_for_node(&state.node_name)?,
        );
        let listener = xmsg::session_reads::requests::daemon::bind_loopback(addr).await?;
        let bound = listener.local_addr()?;
        println!("requests-grpc-listen={bound}");
        let serve_requests = requests.clone();
        bg_tasks.push(tokio::spawn(async move {
            if let Err(e) =
                xmsg::session_reads::requests::daemon::serve(listener, serve_requests, token).await
            {
                tracing::error!("requests gRPC listener stopped: {e}");
            }
        }));
        Some(requests)
    } else {
        None
    };

    let agent_state = state.clone();
    // An embedded leaf exposes no socket: nothing local can register as, or send as, its principal.
    if let Some(agent_listener) = agent_listener {
        bg_tasks.push(tokio::spawn(async move {
            #[cfg(feature = "mc-contracts")]
            let res = xmsg::agent::run_agent_server_with_listener_and_requests(
                agent_listener,
                agent_state,
                my_uid,
                daemon_requests,
            )
            .await;
            #[cfg(not(feature = "mc-contracts"))]
            let res =
                xmsg::agent::run_agent_server_with_listener(agent_listener, agent_state, my_uid)
                    .await;
            if let Err(e) = res {
                tracing::error!("agent server error: {e}");
            }
        }));
    }

    if !args.leaf {
        let reg_ep = resolved.register_sock.as_ref().expect("register endpoint");
        let reg_listener = match activated.register.take() {
            Some(listener) => listener,
            None => {
                let (listener, _) = xmsg::runtime_lock::bind_and_publish_socket(
                    &state_lock,
                    find_endpoint_lock(&reg_ep.path),
                    &canon_state_root,
                    reg_ep.name,
                    &reg_ep.path,
                    reg_ep.kind,
                    &mut owner_record,
                    my_uid,
                )?;
                listener
            }
        };
        let reg_state = state.clone();
        let reg_trusted_svc_exes = trusted_svc_exes.clone();
        bg_tasks.push(tokio::spawn(async move {
            if let Err(e) = xmsg::agy::run_register_server_with_listener(
                reg_listener,
                reg_state,
                my_uid,
                reg_trusted_svc_exes,
            )
            .await
            {
                tracing::error!("register server error: {e}");
            }
        }));
    }

    let app = build_router(state.clone());

    if args.leaf {
        let leaf_ep = resolved
            .leaf_register_sock
            .as_ref()
            .expect("leaf_register endpoint");
        let leaf_reg_listener = match activated.register.take() {
            _ if embedded => None,
            Some(listener) => Some(listener),
            None => {
                let (listener, _) = xmsg::runtime_lock::bind_and_publish_socket(
                    &state_lock,
                    find_endpoint_lock(&leaf_ep.path),
                    &canon_state_root,
                    leaf_ep.name,
                    &leaf_ep.path,
                    leaf_ep.kind,
                    &mut owner_record,
                    my_uid,
                )?;
                Some(listener)
            }
        };
        if let Some(leaf_reg_listener) = leaf_reg_listener {
            let leaf_p = admission.unwrap();
            let leaf_state = state.clone();
            bg_tasks.push(tokio::spawn(async move {
                if let Err(e) = xmsg::svc::run_leaf_register_server_with_listener(
                    leaf_reg_listener,
                    leaf_state,
                    my_uid,
                    leaf_p,
                )
                .await
                {
                    tracing::error!("leaf register server error: {e}");
                }
            }));
        }

        if let Some(ref fs) = fed_state {
            for task in fs.start_inbox_pulls(&active_pull_loops) {
                bg_tasks.push(task);
            }
        }

        let mut server_tasks = Vec::new();
        match handoff {
            // The embedder calls the router in process: no listener, so no peer to attribute.
            Some(router) => {
                info!("embedded leaf ready");
                if router.send(app).is_err() {
                    return Err("the embedding process stopped before the leaf started".into());
                }
                bg_tasks
                    .0
                    .extend(xmsg::discovery::spawn(fed_state.clone(), discovery_listen));
            }
            None => {
                let tcp_addr = args.listen.as_deref().unwrap();
                let tcp_listener = match activated.listen.take() {
                    Some(listener) => listener,
                    None => xmsg::backoff::bind_tcp_with_retry(tcp_addr).await?,
                };
                let actual_tcp_addr = tcp_listener.local_addr()?;
                info!(listen = %actual_tcp_addr, "starting leaf tcp http server");
                let mut shutdown_rx_leaf = shutdown_rx.clone();
                server_tasks.push(tokio::spawn(async move {
                    let server = axum::serve(tcp_listener, app);
                    let shutdown_fut = async move {
                        let _ = shutdown_rx_leaf.wait_for(|&v| v).await;
                    };
                    if let Err(e) = server.with_graceful_shutdown(shutdown_fut).await {
                        tracing::error!("leaf tcp http server error: {e}");
                    }
                }));
                bg_tasks
                    .0
                    .extend(xmsg::discovery::spawn(fed_state.clone(), discovery_listen));
                xmsg::systemd::notify_ready();
            }
        }
        run_shutdown_drain(stop, shutdown_tx, bg_tasks, server_tasks, db).await?;
        drop(endpoint_locks);
        drop(state_lock);
        return Ok(());
    }

    let mut server_tasks = Vec::new();

    if let Some(ref tcp_addr) = args.listen {
        let tcp_listener = match activated.listen.take() {
            Some(listener) => listener,
            None => xmsg::backoff::bind_tcp_with_retry(tcp_addr.as_str()).await?,
        };
        let actual_tcp_addr = tcp_listener.local_addr()?;
        info!(listen = %actual_tcp_addr, "bound tcp http server");
        let tcp_app = app.clone();
        let mut shutdown_rx_tcp = shutdown_rx.clone();
        server_tasks.push(tokio::spawn(async move {
            let server = axum::serve(tcp_listener, tcp_app);
            let shutdown_fut = async move {
                let _ = shutdown_rx_tcp.wait_for(|&v| v).await;
            };
            if let Err(e) = server.with_graceful_shutdown(shutdown_fut).await {
                tracing::error!("tcp http server error: {e}");
            }
        }));
    }

    let http_ep = resolved.http_sock.as_ref().expect("http endpoint");
    let ucred_listener = match activated.http.take() {
        Some(listener) => xmsg::http::adopt_ucred_unix_listener(listener, my_uid, None),
        None => {
            test_hold("http-sock-bind").await;
            let (listener, _) = xmsg::runtime_lock::bind_and_publish_socket(
                &state_lock,
                find_endpoint_lock(&http_ep.path),
                &canon_state_root,
                http_ep.name,
                &http_ep.path,
                http_ep.kind,
                &mut owner_record,
                my_uid,
            )?;
            xmsg::http::adopt_ucred_unix_listener(listener, my_uid, None)
        }
    };
    let unix_app = build_unix_router_with_enrollment(
        state.clone(),
        xmsg::ca_health::Config {
            enabled: Some(args.enroll_listen.is_some()),
            ca_dir: args.enroll_ca_dir.clone(),
        },
    );
    let mut shutdown_rx_unix = shutdown_rx.clone();
    server_tasks.push(tokio::spawn(async move {
        // A15: only http.sock carries the peer credentials a caller is traced by.
        let server = axum::serve(
            ucred_listener,
            unix_app.into_make_service_with_connect_info::<xmsg::http::HttpPeer>(),
        );
        let shutdown_fut = async move {
            let _ = shutdown_rx_unix.wait_for(|&v| v).await;
        };
        if let Err(e) = server.with_graceful_shutdown(shutdown_fut).await {
            tracing::error!("unix http server error: {e}");
        }
    }));

    if let Some(attribution) = attribution {
        let mut shutdown_rx_attribution = shutdown_rx.clone();
        server_tasks.push(tokio::spawn(async move {
            let _ = shutdown_rx_attribution.wait_for(|&value| value).await;
            attribution.stop();
        }));
    }

    bg_tasks
        .0
        .extend(xmsg::discovery::spawn(fed_state.clone(), discovery_listen));
    xmsg::systemd::notify_ready();
    run_shutdown_drain(stop, shutdown_tx, bg_tasks, server_tasks, db).await?;
    drop(endpoint_locks);
    drop(state_lock);
    Ok(())
}

/// Test seam: waits while `$XMSG_TEST_HOLD_DIR/<point>` exists, to widen a startup window.
#[cfg(feature = "test-hooks")]
async fn test_hold(point: &str) {
    if let Some(dir) = std::env::var_os("XMSG_TEST_HOLD_DIR") {
        let hold = std::path::Path::new(&dir).join(point);
        while hold.exists() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

#[cfg(not(feature = "test-hooks"))]
#[inline(always)]
async fn test_hold(_point: &str) {}

fn detect_process_manager_hint() -> Option<String> {
    let invocation_id = std::env::var_os("INVOCATION_ID").map(|_| "");
    let xpc = std::env::var("XPC_SERVICE_NAME").ok();
    Some(
        xmsg::doctor_install::classify_process_manager_hint(invocation_id, xpc.as_deref())
            .to_string(),
    )
}

/// What ends a server: its own signals, or (an embedded leaf) the embedder closing `shutdown`.
enum Stop {
    Signals(tokio::signal::unix::Signal, tokio::signal::unix::Signal),
    Caller(tokio::sync::oneshot::Receiver<()>),
}

async fn wait_for_embedded_stop(shutdown: tokio::sync::oneshot::Receiver<()>) {
    #[cfg(feature = "test-hooks")]
    if let Some(dir) = std::env::var_os("XMSG_TEST_HOLD_DIR") {
        let marker = PathBuf::from(dir).join("embedded-leaf-exit");
        tokio::select! {
            _ = shutdown => {}
            _ = async {
                loop {
                    if tokio::fs::remove_file(&marker).await.is_ok() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            } => {}
        }
        return;
    }
    let _ = shutdown.await;
}

async fn run_shutdown_drain(
    stop: Stop,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
    bg_tasks: ServeBackground,
    server_tasks: Vec<tokio::task::JoinHandle<()>>,
    db: Arc<Mutex<rusqlite::Connection>>,
) -> Result<(), Box<dyn std::error::Error>> {
    let embedded = matches!(&stop, Stop::Caller(_));
    match stop {
        Stop::Caller(shutdown) => {
            wait_for_embedded_stop(shutdown).await;
            info!("embedded leaf stopping, starting graceful drain");
        }
        Stop::Signals(mut sigterm, mut sigint) => {
            // Wait for first signal
            let sig_name = tokio::select! {
                _ = sigterm.recv() => "SIGTERM",
                _ = sigint.recv() => "SIGINT",
            };
            xmsg::systemd::notify_stopping();
            info!("shutdown signal received ({sig_name}), starting graceful drain");

            // Spawn listener for second signal to exit immediately non-zero
            tokio::spawn(async move {
                tokio::select! {
                    _ = sigterm.recv() => {
                        tracing::warn!("second SIGTERM received during shutdown, exiting immediately");
                        std::process::exit(128 + 15);
                    }
                    _ = sigint.recv() => {
                        tracing::warn!("second SIGINT received during shutdown, exiting immediately");
                        std::process::exit(128 + 2);
                    }
                }
            });
        }
    }

    let _ = tokio::task::spawn_blocking(|| xmsg::discovery::stop(Duration::from_secs(1))).await;
    // 1. Notify axum servers to stop accepting connections and drain
    let _ = shutdown_tx.send(true);

    // 2. Stop pull loops and background listeners immediately
    bg_tasks.stop();
    if embedded {
        bg_tasks.join().await;
    }

    // 3. Drain in-flight HTTP requests bounded by 5s
    // Rationale: local HTTP/IPC requests in xmsg take <10ms; 5s provides ample headroom
    // for in-flight requests and TLS handshakes while staying well under container stop
    // grace periods (e.g. 30s) to prevent SIGKILL.
    let drain_bound = Duration::from_secs(5);
    let servers_fut = async {
        for t in server_tasks {
            let _ = t.await;
        }
    };

    if tokio::time::timeout(drain_bound, servers_fut)
        .await
        .is_err()
    {
        tracing::warn!("drain timeout (5s) reached, completing shutdown");
    }

    // 4. Close database cleanly: checkpoint WAL to main db file
    if let Ok(conn) = db.lock() {
        let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
    }

    // 5. Log completion line and exit 0
    info!("shutdown complete, exiting cleanly");
    Ok(())
}

#[derive(clap::Args, Debug)]
struct PairArgs {
    /// Unix HTTP socket path (defaults to XMSG_HTTP_SOCK or the managed runtime directory's http.sock)
    #[arg(long, env = "XMSG_HTTP_SOCK")]
    http_sock: Option<PathBuf>,

    #[command(subcommand)]
    command: PairCommand,
}

#[derive(clap::Subcommand, Debug)]
enum PairCommand {
    /// Print this node's canonical Ed25519 device ID for OOB sharing
    Id {
        #[arg(long)]
        json: bool,
    },
    /// Persist a responder intent and wait up to 120s for the peer to dial
    Accept {
        peer_id: String,
        #[arg(long, default_value = "contact")]
        profile: String,
        #[arg(long = "target")]
        targets: Vec<String>,
        #[arg(long = "principal")]
        principals: Vec<String>,
        #[arg(long)]
        expires: Option<String>,
        #[arg(long = "address")]
        address: Option<String>,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        no_wait: bool,
        #[arg(long)]
        json: bool,
    },
    /// Persist an initiator intent and dial the peer
    Start {
        peer_id: String,
        #[arg(long, default_value = "contact")]
        profile: String,
        #[arg(long = "target")]
        targets: Vec<String>,
        #[arg(long = "principal")]
        principals: Vec<String>,
        #[arg(long)]
        expires: Option<String>,
        #[arg(long = "address")]
        addresses: Vec<String>,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Record or update the dial address for an already paired peer
    SetAddr {
        peer_id: String,
        address: String,
        #[arg(long)]
        json: bool,
    },
    /// Cancel a pending intent by intent ID or peer ID
    Cancel {
        target: String,
        #[arg(long)]
        json: bool,
    },
    /// List pairing grants, pending intents, blocks, and authority revisions
    List {
        #[arg(long)]
        json: bool,
    },
    /// Remove a manual pairing grant by grant ID
    Remove {
        grant_id: String,
        #[arg(long)]
        json: bool,
    },
    /// Durably block a peer device ID across all paths
    Block {
        peer_id: String,
        #[arg(long)]
        note: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Lift a device block under the interim no-restore proof
    Unblock {
        peer_id: String,
        #[arg(long)]
        json: bool,
    },
    /// Reset this node's managed federation identity and clear all grants (preserves blocks and removals)
    Reset {
        #[arg(long)]
        yes: bool,
        #[arg(long)]
        json: bool,
    },
}

fn parse_duration_secs(spec: &str) -> Result<i64, String> {
    let trimmed = spec.trim();
    if let Some(s) = trimmed.strip_suffix('s') {
        s.parse::<i64>()
            .map_err(|e| format!("invalid duration '{spec}': {e}"))
    } else if let Some(m) = trimmed.strip_suffix('m') {
        m.parse::<i64>()
            .map(|v| v * 60)
            .map_err(|e| format!("invalid duration '{spec}': {e}"))
    } else if let Some(h) = trimmed.strip_suffix('h') {
        h.parse::<i64>()
            .map(|v| v * 3600)
            .map_err(|e| format!("invalid duration '{spec}': {e}"))
    } else if let Some(d) = trimmed.strip_suffix('d') {
        d.parse::<i64>()
            .map(|v| v * 86400)
            .map_err(|e| format!("invalid duration '{spec}': {e}"))
    } else {
        trimmed
            .parse::<i64>()
            .map_err(|e| format!("invalid duration '{spec}': {e}"))
    }
}

async fn run_pair_command(args: PairArgs) -> Result<(), Box<dyn std::error::Error>> {
    let sock = match args.http_sock {
        Some(p) => p,
        None => xmsg::http::default_http_sock_path()?,
    };
    let client = reqwest::Client::builder()
        .unix_socket(sock)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(130))
        .build()?;

    let now_utc = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs() as i64;

    let (resp, json_out) = match args.command {
        PairCommand::Id { json } => (
            client.get("http://localhost/v1/pairing/id").send().await?,
            json,
        ),
        PairCommand::List { json } => (
            client
                .get("http://localhost/v1/pairing/list")
                .send()
                .await?,
            json,
        ),
        PairCommand::Accept {
            peer_id,
            profile,
            targets,
            principals,
            expires,
            address,
            name,
            no_wait,
            json,
        } => {
            if address.is_none() {
                let diag_active = match client
                    .get("http://localhost/v1/diagnostics/pairing")
                    .send()
                    .await
                {
                    Ok(r) if r.status().is_success() => r
                        .json::<serde_json::Value>()
                        .await
                        .ok()
                        .and_then(|v| v.get("pairing.discovery_active").and_then(|b| b.as_bool()))
                        .unwrap_or(false),
                    _ => false,
                };
                if !diag_active {
                    eprintln!(
                        "No --address provided and no discovery source is active.\n\
                         This Mac can receive and answer messages from {peer_id}, but cannot start a new message to it yet.\n\
                         Run `xmsg pair set-addr {peer_id} <HOST:PORT>` before starting a message."
                    );
                }
            }
            let grant_not_after = match expires {
                Some(ref spec) => Some(now_utc + parse_duration_secs(spec)?),
                None => None,
            };
            let addresses: Vec<String> = address.into_iter().collect();
            let body = serde_json::json!({
                "peer_id": peer_id,
                "profile": profile,
                "targets": targets,
                "principals": principals,
                "grant_not_after": grant_not_after,
                "addresses": addresses,
                "name": name,
                "wait": !no_wait,
            });
            (
                client
                    .post("http://localhost/v1/pairing/accept")
                    .json(&body)
                    .send()
                    .await?,
                json,
            )
        }
        PairCommand::Start {
            peer_id,
            profile,
            targets,
            principals,
            expires,
            addresses,
            name,
            json,
        } => {
            let grant_not_after = match expires {
                Some(ref spec) => Some(now_utc + parse_duration_secs(spec)?),
                None => None,
            };
            let body = serde_json::json!({
                "peer_id": peer_id,
                "profile": profile,
                "targets": targets,
                "principals": principals,
                "grant_not_after": grant_not_after,
                "addresses": addresses,
                "name": name,
            });
            (
                client
                    .post("http://localhost/v1/pairing/start")
                    .json(&body)
                    .send()
                    .await?,
                json,
            )
        }
        PairCommand::Cancel { target, json } => (
            client
                .post("http://localhost/v1/pairing/cancel")
                .json(&serde_json::json!({ "target": target }))
                .send()
                .await?,
            json,
        ),
        PairCommand::Remove { grant_id, json } => (
            client
                .post("http://localhost/v1/pairing/remove")
                .json(&serde_json::json!({ "target": grant_id }))
                .send()
                .await?,
            json,
        ),
        PairCommand::Block {
            peer_id,
            note: _,
            json,
        } => (
            client
                .post("http://localhost/v1/pairing/block")
                .json(&serde_json::json!({ "target": peer_id }))
                .send()
                .await?,
            json,
        ),
        PairCommand::SetAddr {
            peer_id,
            address,
            json,
        } => (
            client
                .post("http://localhost/v1/pairing/set-addr")
                .json(&serde_json::json!({ "peer_id": peer_id, "address": address }))
                .send()
                .await?,
            json,
        ),
        PairCommand::Unblock { peer_id, json } => (
            client
                .post("http://localhost/v1/pairing/unblock")
                .json(&serde_json::json!({ "target": peer_id }))
                .send()
                .await?,
            json,
        ),
        PairCommand::Reset { yes, json } => {
            let id_resp = client.get("http://localhost/v1/pairing/id").send().await?;
            let id_status = id_resp.status();
            let id_text = id_resp.text().await?;
            if !id_status.is_success() {
                eprintln!("{id_text}");
                std::process::exit(1);
            }
            let id_val: serde_json::Value = serde_json::from_str(&id_text)?;
            let old_id = id_val
                .get("device_id")
                .and_then(|v| v.as_str())
                .map(str::to_owned);
            if !yes {
                eprintln!(
                    "Current device ID: {}\n\
                     WARNING: Resetting generates a new federation key and clears all pairing grants; \
                     all paired peers will need to pair again. Existing blocks and removals are preserved.",
                    old_id.as_deref().unwrap_or("<unknown>")
                );
                eprint!("Type RESET to confirm: ");
                use std::io::Write as _;
                let _ = std::io::stderr().flush();
                let mut input = String::new();
                std::io::stdin().read_line(&mut input)?;
                let trimmed = input.trim();
                if trimmed != "RESET" && !trimmed.eq_ignore_ascii_case("yes") {
                    eprintln!("Aborted; nothing changed.");
                    std::process::exit(1);
                }
            }
            (
                client
                    .post("http://localhost/v1/pairing/reset")
                    .json(&serde_json::json!({ "expected_old_device_id": old_id }))
                    .send()
                    .await?,
                json,
            )
        }
    };

    let status = resp.status();
    let text = resp.text().await?;
    if json_out {
        println!("{text}");
    } else if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) {
        if let Some(id) = v.get("device_id").and_then(|d| d.as_str()) {
            println!("{id}");
            if let Some(old_id) = v.get("old_device_id").and_then(|d| d.as_str()) {
                eprintln!("Previous device ID: {old_id}");
            }
            if let Some(err) = v.get("federation_error").and_then(|e| e.as_str()) {
                eprintln!("warning: {err}");
            }
            if v.get("restart_required").and_then(|b| b.as_bool()) == Some(true) {
                eprintln!("Federation has stopped; restart `xmsg serve` to start federation with this identity.");
            }
        } else {
            println!("{}", serde_json::to_string_pretty(&v)?);
        }
    } else {
        println!("{text}");
    }
    if !status.is_success() {
        eprintln!("{text}");
        std::process::exit(1);
    }
    Ok(())
}

#[cfg(test)]
mod claude_install_cli_tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::{
        cell::RefCell,
        collections::BTreeMap,
        fs,
        os::unix::{
            fs::{symlink, DirBuilderExt, MetadataExt, PermissionsExt},
            process::CommandExt,
        },
        path::Path,
        process::{Command, Output, Stdio},
    };

    #[derive(Clone)]
    pub(super) struct FixtureContext {
        pub(super) account_home: PathBuf,
        pub(super) policy_roots: Vec<PathBuf>,
    }
    thread_local! {
        static CONTEXT: RefCell<Option<FixtureContext>> = const { RefCell::new(None) };
    }
    pub(super) fn context() -> Option<FixtureContext> {
        CONTEXT.with(|context| context.borrow().clone())
    }

    fn fingerprint(root: &Path) -> BTreeMap<PathBuf, String> {
        fn collect(root: &Path, item: &Path, out: &mut BTreeMap<PathBuf, String>) {
            let meta = fs::symlink_metadata(item).unwrap();
            let content = if meta.is_file() {
                hex::encode(Sha256::digest(fs::read(item).unwrap()))
            } else {
                String::new()
            };
            out.insert(
                item.strip_prefix(root).unwrap().to_path_buf(),
                format!(
                    "{:?}:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}:{content}",
                    meta.created().ok(),
                    meta.dev(),
                    meta.ino(),
                    meta.mode(),
                    meta.uid(),
                    meta.gid(),
                    meta.len(),
                    meta.mtime(),
                    meta.mtime_nsec(),
                    meta.ctime(),
                    meta.ctime_nsec()
                ),
            );
            if meta.is_dir() {
                for entry in fs::read_dir(item).unwrap() {
                    collect(root, &entry.unwrap().path(), out);
                }
            }
        }
        let mut out = BTreeMap::new();
        collect(root, root, &mut out);
        out
    }

    fn cli_child(home: &Path, lookup: &Path, policy: &Path, runtime: &Path) -> Output {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "claude_install_cli_tests::cli_process_fixture",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env_clear()
            .env("HOME", home)
            .env("XDG_RUNTIME_DIR", runtime)
            .env("XMSG_CLAUDE_FIXTURE_ACCOUNT_HOME", lookup)
            .env("XMSG_CLAUDE_FIXTURE_POLICY_ROOT", policy)
            .process_group(0)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(marker) = std::env::var_os("NIX_BUILD_TOP") {
            command.env("NIX_BUILD_TOP", marker);
        }
        command.spawn().unwrap().wait_with_output().unwrap()
    }

    fn report(output: &Output) -> serde_json::Value {
        let text = String::from_utf8_lossy(&output.stdout);
        let reports = text
            .lines()
            .filter_map(|line| {
                line.find('{').and_then(|start| {
                    serde_json::from_str::<serde_json::Value>(&line[start..]).ok()
                })
            })
            .filter(|value| value["action"] == "install")
            .collect::<Vec<_>>();
        assert_eq!(
            reports.len(),
            1,
            "actual CLI did not emit exactly one install report: {output:?}"
        );
        reports.into_iter().next().unwrap()
    }

    #[test]
    #[ignore = "owned subprocess entry; executed and reaped by process_cli_repeat_and_home_aliases_keep_pins_and_metadata"]
    fn cli_process_fixture() {
        let account_home = std::env::var_os("XMSG_CLAUDE_FIXTURE_ACCOUNT_HOME")
            .map(PathBuf::from)
            .expect("fixture account home is required");
        let policy = std::env::var_os("XMSG_CLAUDE_FIXTURE_POLICY_ROOT")
            .map(PathBuf::from)
            .expect("fixture policy root is required");
        let lookup = xmsg::install_paths::FixtureHomeLookup(Some(account_home.clone()));
        let env = xmsg::install_paths::ResolveEnv::from_process(&lookup);
        let classification = match xmsg::install_paths::resolve_account_home(&env) {
            Ok(_) => "matched",
            Err(xmsg::install_paths::InstallError::HomeMismatch { .. }) => "home_mismatch",
            Err(_) => "other",
        };
        eprintln!("fixture-home-class={classification}");
        CONTEXT.with(|context| {
            *context.borrow_mut() = Some(FixtureContext {
                account_home,
                policy_roots: vec![policy],
            })
        });
        let arguments: Vec<String> = std::env::var("XMSG_INSTALL_TEST_COMMAND")
            .ok()
            .map(|value| serde_json::from_str(&value).unwrap())
            .unwrap_or_else(|| {
                ["xmsg", "install", "claude", "--apply", "--json"]
                    .into_iter()
                    .map(str::to_owned)
                    .collect()
            });
        main_from_args(arguments.into_iter().map(std::ffi::OsString::from)).unwrap();
    }

    fn standalone_child(home: &Path, verb: &str, adapter: &str, apply: bool) -> Output {
        standalone_child_at(
            &std::env::current_exe().unwrap(),
            home,
            verb,
            adapter,
            apply,
            &[],
        )
    }

    fn standalone_child_at(
        executable: &Path,
        home: &Path,
        verb: &str,
        adapter: &str,
        apply: bool,
        flags: &[&str],
    ) -> Output {
        let mut arguments = vec!["xmsg", verb, adapter, "--json"];
        if apply {
            arguments.push("--apply");
        }
        arguments.extend_from_slice(flags);
        let mut command = Command::new(executable);
        command
            .args([
                "--exact",
                "claude_install_cli_tests::cli_process_fixture",
                "--ignored",
                "--nocapture",
            ])
            .env_clear()
            .env("HOME", home)
            .env("XMSG_CLAUDE_FIXTURE_ACCOUNT_HOME", home)
            .env(
                "XMSG_CLAUDE_FIXTURE_POLICY_ROOT",
                home.join("unused-policy"),
            )
            .env(
                "XMSG_INSTALL_TEST_COMMAND",
                serde_json::to_string(&arguments).unwrap(),
            )
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(marker) = std::env::var_os("NIX_BUILD_TOP") {
            command.env("NIX_BUILD_TOP", marker);
        }
        let mut retries = 0;
        let process = loop {
            match command.spawn() {
                Err(error) if error.raw_os_error() == Some(libc::ETXTBSY) && retries < 5 => {
                    retries += 1;
                    eprintln!("retrying standalone CLI fixture spawn after ETXTBSY ({retries}/5)");
                    std::thread::sleep(Duration::from_millis(10));
                }
                result => break result.unwrap(),
            }
        };
        process.wait_with_output().unwrap()
    }

    fn check_standalone_round_trip(
        adapter: &str,
        original_files: &[(&str, &str)],
        skill_path: &str,
    ) {
        let temp = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(temp.path()).unwrap();
        for (file, original) in original_files {
            let file = home.join(file);
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(&file, original).unwrap();
            fs::set_permissions(file, fs::Permissions::from_mode(0o640)).unwrap();
        }
        let before = fingerprint(&home);
        let preview = standalone_child(&home, "install", adapter, false);
        assert!(
            preview.status.success(),
            "{adapter} preview failed: {preview:?}"
        );
        assert_eq!(
            before,
            fingerprint(&home),
            "{adapter} preview mutated the home"
        );
        let first = standalone_child(&home, "install", adapter, true);
        assert!(first.status.success(), "{adapter} apply failed: {first:?}");
        assert!(home.join(skill_path).is_file());
        for (file, original) in original_files {
            let installed = fs::read_to_string(home.join(file)).unwrap();
            assert_ne!(
                installed, *original,
                "{adapter} apply did not change {file}"
            );
            assert!(installed.contains("keep"), "{adapter} removed unowned data");
        }
        let restore = standalone_child(&home, "uninstall", adapter, true);
        assert!(
            restore.status.success(),
            "{adapter} restore did not recover original files: {restore:?}"
        );
        for (file, original) in original_files {
            let file = home.join(file);
            assert!(
                fs::read(&file).is_ok_and(|bytes| bytes == original.as_bytes()),
                "{adapter} restore did not recover original files"
            );
            assert_eq!(fs::metadata(file).unwrap().mode() & 0o777, 0o640);
        }
        assert!(!home.join(skill_path).exists());

        let install = standalone_child(&home, "install", adapter, true);
        assert!(
            install.status.success(),
            "{adapter} reinstall failed: {install:?}"
        );
        let installed = fingerprint(&home);
        let again = standalone_child(&home, "install", adapter, true);
        assert!(
            again.status.success(),
            "{adapter} repeat apply failed: {again:?}"
        );
        assert_eq!(report(&again)["status"], "no_op");
        assert_eq!(
            installed,
            fingerprint(&home),
            "{adapter} repeat apply changed files"
        );

        let edited = home.join(original_files[0].0);
        fs::write(&edited, "operator edit").unwrap();
        let before_refusal = fingerprint(&home);
        let refused = standalone_child(&home, "uninstall", adapter, true);
        assert_eq!(
            refused.status.code(),
            Some(2),
            "{adapter} accepted uninstall drift"
        );
        assert_eq!(
            before_refusal,
            fingerprint(&home),
            "{adapter} changed files on refusal"
        );
    }

    #[test]
    fn codex_cli_restores_original_bytes() {
        check_standalone_round_trip(
            "codex",
            &[
                (
                    ".codex/config.toml",
                    "# keep formatting\n[mcp_servers.other]\ncommand = 'keep'\n",
                ),
                (
                    ".codex/hooks.json",
                    r#"{ "hooks": { "SessionStart": [{"hooks":[{"type":"command","command":"keep"}]}] } }"#,
                ),
            ],
            ".codex/skills/xmsg/SKILL.md",
        );
    }

    #[test]
    fn agy_cli_restores_original_bytes() {
        check_standalone_round_trip(
            "agy",
            &[
                (
                    ".gemini/config/mcp_config.json",
                    r#"{ "mcpServers" : { "other": {"command":"keep"} } }"#,
                ),
                (".gemini/config/hooks.json", r#"{ "keep": {} }"#),
            ],
            ".gemini/antigravity-cli/skills/xmsg/SKILL.md",
        );
    }

    const EXTENSION_PAYLOADS: &[(&str, &[u8])] = &[
        ("pi/index.ts", include_bytes!("../extensions/pi/index.ts")),
        (
            "opencode/xmsg.ts",
            include_bytes!("../extensions/opencode/xmsg.ts"),
        ),
        (
            "hermes/__init__.py",
            include_bytes!("../extensions/hermes/__init__.py"),
        ),
        (
            "hermes/plugin.yaml",
            include_bytes!("../extensions/hermes/plugin.yaml"),
        ),
    ];

    fn package_fixture(root: &Path) -> PathBuf {
        let executable = root.join("bin/xmsg");
        fs::create_dir_all(executable.parent().unwrap()).unwrap();
        let mut source = fs::File::open(std::env::current_exe().unwrap()).unwrap();
        let mut staged = tempfile::NamedTempFile::new_in(executable.parent().unwrap()).unwrap();
        std::io::copy(&mut source, &mut staged).unwrap();
        staged
            .as_file()
            .set_permissions(source.metadata().unwrap().permissions())
            .unwrap();
        staged.as_file().sync_all().unwrap();
        // A sibling fork can retain the closed write fd until exec.
        staged.into_temp_path().persist(&executable).unwrap();
        for (asset, bytes) in EXTENSION_PAYLOADS {
            let file = root.join("share/xmsg/extensions").join(asset);
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(file, bytes).unwrap();
        }
        executable
    }

    fn extension_fixture() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let temp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(temp.path()).unwrap();
        let home = root.join("home");
        fs::create_dir(&home).unwrap();
        let executable = package_fixture(&root.join("package"));
        (temp, home, executable)
    }

    fn assert_cli_success(output: &Output) {
        assert!(output.status.success(), "{output:?}");
    }

    fn check_drop_in_restore(adapter: &str, asset: &str, plugin: &str, skill: &str, user: &str) {
        let (_temp, home, executable) = extension_fixture();
        let user = home.join(user);
        fs::create_dir_all(user.parent().unwrap()).unwrap();
        let user_bytes = b"{ \"user_owned\" : true }\n";
        fs::write(&user, user_bytes).unwrap();
        let plugin = home.join(plugin);
        let skill = home.join(skill);
        let payload = executable
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("share/xmsg/extensions")
            .join(asset);
        let original_payload = fs::read(&payload).unwrap();
        let invoke =
            |verb, apply| standalone_child_at(&executable, &home, verb, adapter, apply, &[]);
        let original = fingerprint(&home);
        assert_cli_success(&invoke("install", false));
        assert_eq!(fingerprint(&home), original);
        fs::remove_file(&payload).unwrap();
        assert_eq!(invoke("install", true).status.code(), Some(2));
        assert_eq!(fingerprint(&home), original);
        fs::write(&payload, &original_payload).unwrap();

        assert_cli_success(&invoke("install", true));
        assert_eq!(fs::read(&plugin).unwrap(), original_payload);
        assert!(skill.is_file());
        fs::remove_file(&payload).unwrap();
        let uninstall = invoke("uninstall", true);
        assert!(
            uninstall.status.success() && !plugin.exists() && !skill.exists(),
            "{adapter} restore did not recover original absence: {uninstall:?}"
        );
        assert_eq!(fs::read(user).unwrap(), user_bytes);

        fs::write(&payload, &original_payload).unwrap();
        assert_cli_success(&invoke("install", true));
        let installed = fingerprint(&home);
        let repeat = invoke("install", true);
        assert_cli_success(&repeat);
        assert_eq!(report(&repeat)["status"], "no_op");
        assert_eq!(fingerprint(&home), installed);
        assert_cli_success(&invoke("uninstall", true));
        fs::create_dir_all(plugin.parent().unwrap()).unwrap();
        fs::write(&plugin, b"unowned").unwrap();
        let collision = fingerprint(&home);
        assert_eq!(invoke("install", true).status.code(), Some(2));
        assert_eq!(fingerprint(&home), collision);
    }

    #[test]
    fn pi_cli_restores_original_absence() {
        check_drop_in_restore(
            "pi",
            "pi/index.ts",
            ".pi/agent/extensions/xmsg-pi.ts",
            ".pi/agent/skills/xmsg/SKILL.md",
            ".pi/agent/settings.json",
        );
    }

    #[test]
    fn opencode_cli_restores_original_absence() {
        check_drop_in_restore(
            "opencode",
            "opencode/xmsg.ts",
            ".config/opencode/plugin/xmsg.ts",
            ".config/opencode/skills/xmsg/SKILL.md",
            ".config/opencode/opencode.json",
        );
    }

    #[test]
    fn hermes_cli_restores_original_yaml_and_env() {
        let (_temp, home, executable) = extension_fixture();
        let hermes = home.join(".hermes");
        fs::create_dir(&hermes).unwrap();
        let config = hermes.join("config.yaml");
        let env = hermes.join(".env");
        let yaml = b"# keep\nplugins:\n  enabled:\n    - other-plugin\n";
        let before_env = b"# keep\nOTHER_TOKEN=fixture-private-value\n";
        fs::write(&config, yaml).unwrap();
        fs::write(&env, before_env).unwrap();
        fs::set_permissions(&config, fs::Permissions::from_mode(0o640)).unwrap();
        fs::set_permissions(&env, fs::Permissions::from_mode(0o600)).unwrap();
        let flags = ["--pin-env", "--agent-sock", "/tmp/ext-fixture-agent.sock"];
        let invoke = |verb, apply, flags| {
            standalone_child_at(&executable, &home, verb, "hermes", apply, flags)
        };
        let original = fingerprint(&home);
        let preview = invoke("install", false, &flags);
        assert_cli_success(&preview);
        assert_eq!(
            report(&preview)["would_set"],
            serde_json::json!(["XMSG_AGENT_SOCK"])
        );
        let output = String::from_utf8_lossy(&preview.stdout);
        assert!(!output.contains("fixture-private-value"));
        assert!(!output.contains("/tmp/ext-fixture-agent.sock"));
        assert_eq!(fingerprint(&home), original);
        assert_cli_success(&invoke("install", true, &flags));
        let installed_yaml = fs::read_to_string(&config).unwrap();
        assert!(installed_yaml.contains("other-plugin"));
        assert!(installed_yaml.contains("allow_gateway_injection: true"));
        let installed_env = fs::read_to_string(&env).unwrap();
        assert!(installed_env.contains("OTHER_TOKEN=fixture-private-value"));
        assert!(installed_env.contains("XMSG_AGENT_SOCK="));
        let package_plugin = executable
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("share/xmsg/extensions/hermes/__init__.py");
        fs::remove_file(&package_plugin).unwrap();
        let uninstall = invoke("uninstall", true, &[]);
        assert!(
            uninstall.status.success()
                && fs::read(&config).is_ok_and(|bytes| bytes == yaml)
                && fs::read(&env).is_ok_and(|bytes| bytes == before_env),
            "hermes restore did not recover original YAML and .env: {uninstall:?}"
        );
        assert_eq!(fs::metadata(&config).unwrap().mode() & 0o777, 0o640);
        assert_eq!(fs::metadata(&env).unwrap().mode() & 0o777, 0o600);
        assert!(!hermes.join("plugins/xmsg/__init__.py").exists());
        assert!(!hermes.join("skills/xmsg/SKILL.md").exists());
        fs::write(
            package_plugin,
            include_bytes!("../extensions/hermes/__init__.py"),
        )
        .unwrap();
        assert_cli_success(&invoke("install", true, &flags));
        let installed = fingerprint(&home);
        let repeat = invoke("install", true, &flags);
        assert_cli_success(&repeat);
        assert_eq!(report(&repeat)["status"], "no_op");
        assert_eq!(fingerprint(&home), installed);
        let rejected = invoke("install", true, &[]);
        assert_eq!(rejected.status.code(), Some(2));
        assert_eq!(fingerprint(&home), installed);
    }

    #[test]
    fn hermes_without_opt_in_leaves_dotenv_untouched() {
        let (_temp, home, executable) = extension_fixture();
        let hermes = home.join(".hermes");
        fs::create_dir(&hermes).unwrap();
        let env = hermes.join(".env");
        fs::write(&env, b"OTHER_TOKEN=keep\n").unwrap();
        let before = fingerprint(&home).remove(Path::new(".hermes/.env"));
        let installed = standalone_child_at(
            &executable,
            &home,
            "install",
            "hermes",
            true,
            &["--agent-sock", "/tmp/ext-fixture-agent.sock"],
        );
        assert_cli_success(&installed);
        assert_eq!(fingerprint(&home).remove(Path::new(".hermes/.env")), before);
        assert_cli_success(&standalone_child_at(
            &executable,
            &home,
            "uninstall",
            "hermes",
            true,
            &[],
        ));
        assert_eq!(fingerprint(&home).remove(Path::new(".hermes/.env")), before);
    }

    #[test]
    fn process_cli_repeat_and_home_aliases_keep_pins_and_metadata() {
        let root = tempfile::tempdir().unwrap();
        let home = root.path().join("home");
        fs::DirBuilder::new().mode(0o700).create(&home).unwrap();
        let canonical = fs::canonicalize(&home).unwrap();
        let policy = canonical.join("fixture-managed-policy");
        fs::DirBuilder::new().mode(0o700).create(&policy).unwrap();
        let runtime = tempfile::Builder::new()
            .prefix("cli-rt-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(fs::canonicalize("/tmp").unwrap())
            .unwrap();
        let mut native_var = false;
        #[cfg(target_os = "macos")]
        let native_raw = canonical
            .strip_prefix("/private/var/folders")
            .ok()
            .map(|suffix| Path::new("/var/folders").join(suffix));
        #[cfg(not(target_os = "macos"))]
        let native_raw: Option<PathBuf> = None;
        let raw = if let Some(raw) = native_raw {
            native_var = true;
            assert_eq!(fs::canonicalize(&raw).unwrap(), canonical);
            raw
        } else {
            let alias = root.path().join("raw-home");
            symlink(&canonical, &alias).unwrap();
            alias
        };
        eprintln!("cli-process-native-var-alias={native_var}");
        let cases = [(&raw, &raw), (&raw, &canonical), (&canonical, &raw)];
        let mut baseline_pins = None;
        for (index, (env_home, account_home)) in cases.into_iter().enumerate() {
            eprintln!("cli-process-case={index} fixture_HOME={env_home:?} fixture_account={account_home:?} canonical_target={canonical:?}");
            let before = fingerprint(&canonical);
            let first = cli_child(env_home, account_home, &policy, runtime.path());
            let first_report = report(&first);
            if !first.status.success() {
                assert!(
                    index != 0
                        && first.status.code() == Some(2)
                        && String::from_utf8_lossy(&first.stderr)
                            .contains("fixture-home-class=home_mismatch"),
                    "actual CLI failed unexpectedly: {first:?}"
                );
                assert_eq!(first_report["status"], "refused");
                assert_eq!(
                    fingerprint(&canonical),
                    before,
                    "refused home alias wrote files"
                );
                let second = cli_child(env_home, account_home, &policy, runtime.path());
                assert_eq!(second.status.code(), Some(2));
                assert!(String::from_utf8_lossy(&second.stderr)
                    .contains("fixture-home-class=home_mismatch"));
                assert_eq!(report(&second), first_report);
                assert_eq!(fingerprint(&canonical), before);
                continue;
            }
            assert_eq!(
                first_report["status"],
                if index == 0 { "applied" } else { "no_op" }
            );
            let mcp = fs::read(canonical.join(".claude.json")).unwrap();
            let hooks = fs::read(canonical.join(".claude/settings.json")).unwrap();
            let pins = (mcp, hooks);
            if let Some(baseline) = &baseline_pins {
                assert_eq!(
                    &pins, baseline,
                    "home aliases changed accepted command pins"
                );
            } else {
                baseline_pins = Some(pins.clone());
            }
            let installed = fingerprint(&canonical);
            let second = cli_child(env_home, account_home, &policy, runtime.path());
            assert!(
                second.status.success(),
                "second actual CLI failed: {second:?}"
            );
            assert_eq!(
                report(&second)["status"],
                "no_op",
                "identical process CLI inputs were not a no-op"
            );
            assert_eq!(
                fingerprint(&canonical),
                installed,
                "second process CLI rewrote content or metadata"
            );
            assert_eq!(fs::read(canonical.join(".claude.json")).unwrap(), pins.0);
            assert_eq!(
                fs::read(canonical.join(".claude/settings.json")).unwrap(),
                pins.1
            );
            eprintln!("cli-process-case={index} accepted identical-input second=no_op pins-and-metadata=unchanged");
        }
    }
    #[test]
    fn serve_observe_text_limit_defaults_and_can_be_set() {
        fn configured(args: &[&str]) -> u32 {
            let Commands::Serve(args) = Cli::try_parse_from(args).unwrap().command else {
                panic!("expected serve");
            };
            args.observe_text_per_minute
        }
        assert_eq!(configured(&["xmsg", "serve"]), 600);
        assert_eq!(
            configured(&["xmsg", "serve", "--observe-text-per-minute", "3"]),
            3
        );
        assert!(Cli::try_parse_from(["xmsg", "serve", "--observe-text-per-minute", "0"]).is_err());
    }

    #[test]
    fn mcp_and_claude_hook_accept_literal_database_pin() {
        for arguments in [
            vec!["xmsg", "mcp", "--db-path", "/synthetic/state/xmsg.db"],
            vec![
                "xmsg",
                "register",
                "claude",
                "--hook",
                "--db-path",
                "/synthetic/state/xmsg.db",
            ],
        ] {
            assert!(
                Cli::try_parse_from(arguments).is_ok(),
                "installed harness command refused its literal database pin"
            );
        }
    }

    #[test]
    fn activity_warn_rate_limiter_suppresses_and_counts_within_window() {
        let mut limiter = ActivityWarnRateLimiter::default();
        let t0 = tokio::time::Instant::now();
        assert_eq!(limiter.check(t0), Some(0));
        assert_eq!(limiter.check(t0 + Duration::from_secs(10)), None);
        assert_eq!(limiter.check(t0 + Duration::from_secs(59)), None);
        assert_eq!(limiter.check(t0 + Duration::from_secs(60)), Some(2));
        assert_eq!(limiter.check(t0 + Duration::from_secs(61)), None);
        assert_eq!(limiter.check(t0 + Duration::from_secs(120)), Some(1));
    }
}

#[derive(Default)]
struct ActivityWarnRateLimiter {
    last_logged: Option<tokio::time::Instant>,
    suppressed: u64,
}

impl ActivityWarnRateLimiter {
    fn check(&mut self, now: tokio::time::Instant) -> Option<u64> {
        const INTERVAL: Duration = Duration::from_secs(60);
        if self
            .last_logged
            .is_none_or(|t| now.saturating_duration_since(t) >= INTERVAL)
        {
            self.last_logged = Some(now);
            Some(std::mem::take(&mut self.suppressed))
        } else {
            self.suppressed += 1;
            None
        }
    }
}

/// Sends a single `AgentFrame::Usage` line to `path` within one overall `timeout`.
fn send_usage_tap_frame(
    path: &std::path::Path,
    frame: &xmsg::agent::AgentFrame,
    timeout: Duration,
) {
    use std::io::Write as _;
    let deadline = std::time::Instant::now() + timeout;
    let Ok(mut stream) = xmsg::agent::connect_unix_within(path, deadline) else {
        return;
    };
    let remaining = deadline.saturating_duration_since(std::time::Instant::now());
    if remaining.is_zero() {
        return;
    }
    let _ = stream.set_write_timeout(Some(remaining));
    let Ok(line) = serde_json::to_string(frame) else {
        return;
    };
    if writeln!(stream, "{line}").is_err() || stream.flush().is_err() {
        return;
    }
    let remaining = deadline.saturating_duration_since(std::time::Instant::now());
    if !remaining.is_zero() {
        let _ = stream.set_read_timeout(Some(remaining));
        let mut reader = std::io::BufReader::new(&stream);
        let mut reply = String::new();
        let _ = std::io::BufRead::read_line(&mut reader, &mut reply);
    }
}
