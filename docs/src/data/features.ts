export interface EvidenceAnchor {
	path: string;
	anchor: string;
}

export interface FeatureEntry {
	id: string;
	title: string;
	owner: string;
	evidence: EvidenceAnchor[];
	note?: string;
	/** ISO date (YYYY-MM-DD) when a planned-only entry was added; warns after 60 days. */
	plannedSince?: string;
}

export interface SiblingAllowlistEntry {
	id: string;
	repo: string;
	owner: string;
	/** ISO date (YYYY-MM-DD) after which the allowlist entry expires and fails lint. */
	expiry: string;
	reason: string;
}

export const FEATURES: Record<string, FeatureEntry> = {
	'harness.codex-transcript-reader': {
		id: 'harness.codex-transcript-reader',
		title: 'Codex transcript drilldown',
		owner: 'sini',
		evidence: [{ path: 'src/codex_transcript.rs', anchor: 'pub struct Reader' }],
		plannedSince: '2026-12-05',
	},
	'service.hello-capabilities': {
		id: 'service.hello-capabilities',
		title: 'Registered service capability advertisement',
		owner: 'sini',
		evidence: [{ path: 'src/client/mod.rs', anchor: 'pub fn supports_capability' }],
		plannedSince: '2026-12-05',
	},
	'teams.graceful-stop': {
		id: 'teams.graceful-stop',
		title: 'Graceful executor session close',
		owner: 'sini',
		evidence: [{ path: 'extensions/executor/src/protocol.rs', anchor: 'pub struct GracefulStopArgs' }],
		plannedSince: '2026-12-05',
	},
	'teams.attribution-bridge': {
		id: 'teams.attribution-bridge',
		title: 'Default-unqualified local executor caller attribution',
		owner: 'sini',
		evidence: [{ path: 'src/caller_attribution.rs', anchor: 'pub fn bind_unqualified' }],
		plannedSince: '2026-11-21',
		note: 'Mechanism only; no production OS/runtime tuple is enabled.',
	},
	'xmsg.claude-install': {
		id: 'xmsg.claude-install',
		title: 'Reversible standalone Claude Code adapter',
		owner: 'sini',
		evidence: [
			{ path: 'src/install/mod.rs', anchor: 'pub fn run_cli(' },
			{ path: 'src/install/transaction.rs', anchor: 'fn save_intent(' },
		],
		plannedSince: '2026-11-21',
		note: 'Standard user-scope layout; native fresh-Mac discovery and service staging remain separate gates.',
	},
	'xmsg.codex-install': {
		id: 'xmsg.codex-install',
		title: 'Reversible standalone Codex CLI adapter',
		owner: 'sini',
		evidence: [
			{ path: 'src/install/codex.rs', anchor: 'pub(super) fn targets(' },
			{ path: 'src/install/mod.rs', anchor: 'Codex(Args),' },
		],
		plannedSince: '2026-11-29',
		note: 'Landed in #338 (aa26b0e2f09970dd568b45871af5297893559594); user-scope mcp_servers.xmsg, hooks.json, and skill.',
	},
	'xmsg.agy-install': {
		id: 'xmsg.agy-install',
		title: 'Reversible standalone Antigravity adapter',
		owner: 'sini',
		evidence: [
			{ path: 'src/install/agy.rs', anchor: 'pub(super) fn targets(' },
			{ path: 'src/install/mod.rs', anchor: 'Agy(Args),' },
		],
		plannedSince: '2026-11-29',
		note: 'Landed in #338 (aa26b0e2f09970dd568b45871af5297893559594); user-scope mcp_config.json, hooks, and skill.',
	},
	'xmsg.pi-install': {
		id: 'xmsg.pi-install',
		title: 'Reversible standalone Pi adapter',
		owner: 'sini',
		evidence: [
			{ path: 'src/install/extensions.rs', anchor: '"pi/index.ts"' },
			{ path: 'src/install/mod.rs', anchor: 'Pi(Args),' },
		],
		plannedSince: '2026-11-29',
		note: 'Landed in #342 (39e662e17aa63b8203512f973286dd564abb5025); user-scope Pi extension and skill.',
	},
	'xmsg.opencode-install': {
		id: 'xmsg.opencode-install',
		title: 'Reversible standalone OpenCode adapter',
		owner: 'sini',
		evidence: [
			{ path: 'src/install/extensions.rs', anchor: '"opencode/xmsg.ts"' },
			{ path: 'src/install/mod.rs', anchor: 'Opencode(Args),' },
		],
		plannedSince: '2026-11-29',
		note: 'Landed in #342 (39e662e17aa63b8203512f973286dd564abb5025); user-scope OpenCode plugin and skill.',
	},
	'xmsg.hermes-install': {
		id: 'xmsg.hermes-install',
		title: 'Reversible standalone Hermes adapter',
		owner: 'sini',
		evidence: [
			{ path: 'src/install/hermes.rs', anchor: 'pub(super) fn targets(' },
			{ path: 'src/install/mod.rs', anchor: 'Hermes(HermesArgs),' },
		],
		plannedSince: '2026-11-29',
		note: 'Landed in #342 (39e662e17aa63b8203512f973286dd564abb5025); user-scope Hermes plugin, skill, and optional endpoint pins.',
	},
	'teams.supervisor': {
		id: 'teams.supervisor',
		title: 'Default-off executor supervisor and workspace mechanism',
		owner: 'sini',
		evidence: [
			{ path: 'extensions/executor/src/supervisor.rs', anchor: 'pub(crate) struct SupervisorController' },
			{ path: 'extensions/executor/src/workspace.rs', anchor: 'pub struct OwnerWorkspaceBinding' },
			{ path: 'extensions/executor/src/runtime_process.rs', anchor: 'pub(crate) fn run_until' },
		],
		plannedSince: '2026-11-20',
		note: 'Optional entrypoint and content mechanism; empty qualification, no real harness or pilot qualified.',
	},
	'teams.control-journal': {
		id: 'teams.control-journal',
		title: 'Default-deny executor lifecycle and approval-channel decision journal',
		owner: 'sini',
		evidence: [
			{ path: 'extensions/executor/src/control.rs', anchor: 'pub struct ControlService' },
			{ path: 'extensions/executor/src/approval.rs', anchor: 'pub struct ApprovalChannelDecisionCall' },
		],
		plannedSince: '2026-11-20',
		note: 'ApprovalChannel-only mechanism; caller and adapter qualification remain empty/default-deny.',
	},
	'teams.approval-carrier': {
		id: 'teams.approval-carrier',
		title: 'Mission Control provenance for executor approval-channel decisions',
		owner: 'sini',
		evidence: [{ path: 'extensions/executor/src/approval.rs', anchor: 'pub enum ApprovalChannelCarrier' }],
		plannedSince: '2026-12-04',
	},
	'fleet-observer.activity-export': {
		id: 'fleet-observer.activity-export',
		title: 'Optional hook-derived session activity and observe export v2',
		owner: 'sini',
		evidence: [{ path: 'src/activity/mod.rs', anchor: 'pub struct ActivityEngine' }],
		plannedSince: '2026-11-21',
		note: 'Opt-in via xmsg serve --activity; observe export v2 requires coordinated node/relay/collector rollout.',
	},
	'mission-control.session': {
		id: 'mission-control.session',
		title: 'Mission Control session issuer',
		owner: 'sini',
		evidence: [{ path: 'src/mission_control.rs', anchor: 'pub struct Config' }],
		plannedSince: '2026-11-21',
	},
	'mission-control.runtime-allowlist': {
		id: 'mission-control.runtime-allowlist',
		title: 'Collector listener and runtime Mission Control allowlist',
		owner: 'sini',
		evidence: [
			{ path: 'src/mission_control.rs', anchor: 'pub allowlist_file: Option<PathBuf>' },
			{ path: 'nix/modules/home-manager.nix', anchor: '++ oc.extraArgs' },
		],
	},
	'mission-control.http': {
		id: 'mission-control.http',
		title: 'Mission Control snapshot and stream transports',
		owner: 'sini',
		evidence: [{ path: 'src/mission_control/websocket.rs', anchor: 'pub(crate) async fn upgrade(' }],
		plannedSince: '2026-11-21',
	},
	'mission-control.web': {
		id: 'mission-control.web',
		title: 'Mission Control web roster and node detail (inspect-only)',
		owner: 'sini',
		evidence: [{ path: 'src/mission_control/web_shell.rs', anchor: 'pub(super) fn authenticated_shell(' }],
		plannedSince: '2026-11-24',
	},
	'mission-control.machine-tokens': {
		id: 'mission-control.machine-tokens',
		title: 'Mission Control read-only machine tokens',
		owner: 'sini',
		evidence: [{ path: 'src/mission_control/authority.rs', anchor: 'fn mint_machine(' }],
		plannedSince: '2026-11-21',
	},
	'mission-control.viewers': {
		id: 'mission-control.viewers',
		title: 'Mission Control scoped viewers and Requests',
		owner: 'sini',
		evidence: [{ path: 'src/mission_control.rs', anchor: 'fn browser_reader(' }],
		plannedSince: '2026-12-04',
	},
	'mission-control.grants': {
		id: 'mission-control.grants',
		title: 'Mission Control owner, operator, and viewer grants',
		owner: 'sini',
		evidence: [{ path: 'src/mission_control/authority/grant_policy.rs', anchor: 'pub(crate) enum GrantPreset' }],
		plannedSince: '2026-12-04',
	},
	'mission-control.grant-permissions': {
		id: 'mission-control.grant-permissions',
		title: 'Explicit permissions and subject selectors',
		owner: 'sini',
		evidence: [{ path: 'src/mission_control/authority/grant_policy.rs', anchor: 'pub(crate) enum Permission' }],
		plannedSince: '2026-12-04',
	},
	'mission-control.grant-approvals': {
		id: 'mission-control.grant-approvals',
		title: 'Approver grants and Mission Control decisions',
		owner: 'sini',
		evidence: [],
		plannedSince: '2026-12-04',
	},
	'mission-control.grant-approval-modes': {
		id: 'mission-control.grant-approval-modes',
		title: 'Shared-UID and same-lineage approval policy',
		owner: 'sini',
		evidence: [],
		plannedSince: '2026-12-04',
	},
	'mission-control.grant-automation-approvals': {
		id: 'mission-control.grant-automation-approvals',
		title: 'Machine and delegated approval grants',
		owner: 'sini',
		evidence: [],
		plannedSince: '2026-12-04',
	},
	'mission-control.grant-executor-attribution': {
		id: 'mission-control.grant-executor-attribution',
		title: 'Per-principal executor attribution',
		owner: 'sini',
		evidence: [],
		plannedSince: '2026-12-04',
	},
	'mission-control.delegated-grants': {
		id: 'mission-control.delegated-grants',
		title: 'Mission Control delegated grants',
		owner: 'sini',
		evidence: [{ path: 'src/mission_control/authority.rs', anchor: 'struct DelegatedGrant' }],
		plannedSince: '2026-11-21',
	},
	'session-context.tags': {
		id: 'session-context.tags',
		title: 'Self-reported session context tags',
		owner: 'sini',
		evidence: [{ path: 'src/session_context.rs', anchor: 'pub struct SessionContext' }],
		plannedSince: '2026-11-20',
		note: 'Optional session metadata with publication masks on the source node.',
	},
	'teams.executor-contracts': {
		id: 'teams.executor-contracts',
		title: 'Optional executor CLI, contracts and fake ACP controls',
		owner: 'sini',
		evidence: [
			{ path: 'extensions/executor/src/protocol.rs', anchor: 'pub struct ControlRequest' },
			{ path: 'extensions/executor/src/operator.rs', anchor: 'pub fn run(' },
			{ path: 'extensions/executor/src/runtime_config.rs', anchor: 'pub struct RuntimeConfig' },
		],
		plannedSince: '2026-11-20',
		note: 'Default-off optional mechanism; only the owner-trust switch enables real launches, and no real tuple is qualified.',
	},
	'teams.multiplexer': {
		id: 'teams.multiplexer',
		title: 'Executor teammates in an attachable tmux session',
		owner: 'sini',
		evidence: [{ path: 'extensions/executor/src/protocol.rs', anchor: 'Multiplexer { adapter: MultiplexerKind }' }],
		plannedSince: '2026-12-05',
		note: 'tmux adapter only; zellij and herdr are named and refused by check-config.',
	},
	'teams.owner-trust': {
		id: 'teams.owner-trust',
		title: 'Default-off owner trust for same-UID teammate launches',
		owner: 'sini',
		evidence: [{ path: 'extensions/executor/src/runtime_config.rs', anchor: 'pub owner_trust: bool' }],
		plannedSince: '2026-12-02',
		note: 'Same-UID owner callers and config-derived adapter records; the hardened activation profile is planned.',
	},
	'teams.local-parity': {
		id: 'teams.local-parity',
		title: 'Optional local mixed-harness teams runtime',
		owner: 'sini',
		evidence: [],
		plannedSince: '2026-11-20',
		note: 'Real mixed-harness parity remains unqualified; mechanism and fake fixtures are not a native pilot.',
	},
	'session-locator.cli': {
		id: 'session-locator.cli',
		title: 'Read-only session locator CLI and Unix HTTP endpoint',
		owner: 'sini',
		evidence: [{ path: 'src/locator.rs', anchor: 'pub struct Locator' }],
		plannedSince: '2026-11-20',
		note: 'Registration-native identifiers and local display hints; resume recipes remain unproven.',
	},
	'fleet-observer.collector': {
		id: 'fleet-observer.collector',
		title: 'Fleet observer collector and browser view',
		owner: 'sini',
		evidence: [
			{ path: 'src/observe_collector.rs', anchor: 'pub struct Args' },
			{ path: 'src/observe_collector_web.rs', anchor: 'pub fn render_with_health' },
		],
		note: 'Owner collector cache, 15 s freshness window, coverage summary, and read-only browser view.',
	},
	'fleet-observer.reverse-relay': {
		id: 'fleet-observer.reverse-relay',
		title: 'Reverse observation through an owner-administered hub',
		owner: 'sini',
		evidence: [
			{ path: 'src/observe_relay.rs', anchor: 'pub struct Config' },
			{ path: 'src/observe_relay.rs', anchor: 'pub struct Route' },
		],
		note: 'Outbound-only leaf observation relayed through an owner hub over control polls.',
	},
	'fleet-observer.unknown-event-kind': {
		id: 'fleet-observer.unknown-event-kind',
		title: 'Collector unknown event kind fallback',
		owner: 'sini',
		evidence: [{ path: 'src/observe_collector_decode.rs', anchor: 'fn decode_page' }],
		note: 'Preserves forward compatibility when reading metadata from a newer node.',
	},
	'fleet-observer.body-transcript-views': {
		id: 'fleet-observer.body-transcript-views',
		title: 'Body detail and transcript views',
		owner: 'sini',
		evidence: [],
		plannedSince: '2026-11-20',
		note: 'Metadata-only collector; body detail and transcript views are not implemented.',
	},
	'xmsg.watch': {
		id: 'xmsg.watch',
		title: 'xmsg watch terminal timeline',
		owner: 'sini',
		evidence: [{ path: 'src/watch.rs', anchor: 'pub struct WatchArgs' }],
	},
	'xmsg.doctor': {
		id: 'xmsg.doctor',
		title: 'xmsg doctor diagnostics',
		owner: 'sini',
		evidence: [
			{ path: 'src/doctor.rs', anchor: 'pub struct DoctorArgs' },
			{ path: 'src/doctor.rs', anchor: 'pub fn run' },
		],
	},
	'xmsg.doctor-peers': {
		id: 'xmsg.doctor-peers',
		title: 'Daemon-only federation peer diagnostics',
		owner: 'sini',
		evidence: [{ path: 'src/doctor_peers.rs', anchor: 'pub(crate) struct Report' }],
	},
	'xmsg.chart-leaf': {
		id: 'xmsg.chart-leaf',
		title: 'Helm chart leaf-sidecar mode',
		owner: 'sini',
		evidence: [{ path: 'charts/xmsg/templates/leaf.yaml', anchor: '- --leaf-register-sock' }],
		plannedSince: '2026-11-23',
	},
	'xmsg.leaf-stalled-ack': {
		id: 'xmsg.leaf-stalled-ack',
		title: 'Leaf inbox stalled service ACK diagnostics',
		owner: 'sini',
		evidence: [
			{ path: 'src/svc.rs', anchor: 'async fn wait_for_leaf_service_ack' },
			{ path: 'src/doctor.rs', anchor: 'fn add_stalled_leaf_ack_checks' },
		],
		plannedSince: '2026-11-22',
	},
	'xmsg.exec-services': {
		id: 'xmsg.exec-services',
		title: 'Declarative service exec services in the Nix module',
		owner: 'sini',
		evidence: [{ path: 'nix/modules/home-manager.nix', anchor: 'execServices = mkOption' }],
		plannedSince: '2026-11-23',
	},
	'xmsg.recipient-snapshot': {
		id: 'xmsg.recipient-snapshot',
		title: 'Read-only local recipient snapshot and process liveness',
		owner: 'sini',
		evidence: [{ path: 'src/recipient_snapshot.rs', anchor: 'pub(crate) fn collect' }],
	},
	'xmsg.discovery': {
		id: 'xmsg.discovery',
		title: 'Candidate and verified peer discovery',
		owner: 'sini',
		evidence: [{ path: 'src/discovery/mod.rs', anchor: 'pub struct CandidateTable' }],
	},
	'xmsg.discovery-tailnet': {
		id: 'xmsg.discovery-tailnet',
		title: 'Tailnet discovery address hints',
		owner: 'sini',
		evidence: [],
		plannedSince: '2026-11-28',
		note: 'Optional read-only local socket source with no authentication or identity role.',
	},
	'xmsg.discovery-pin': {
		id: 'xmsg.discovery-pin',
		title: 'Address-less discovery for exact-SPKI pinned entries',
		owner: 'sini',
		evidence: [{ path: 'src/discovery/dial.rs', anchor: 'pub(crate) fn exact_identity' }],
	},
	'xmsg.pairing-authority': {
		id: 'xmsg.pairing-authority',
		title: 'Pairing store revisions and serialized authority generations',
		owner: 'sini',
		evidence: [{ path: 'src/pairing/store.rs', anchor: 'pub fn merge_snapshot' }],
	},
	'xmsg.pairing': {
		id: 'xmsg.pairing',
		title: 'Manual exact-SPKI pairing grants',
		owner: 'sini',
		evidence: [{ path: 'src/pairing/ceremony.rs', anchor: 'xmsg-pair/1' }],
		plannedSince: '2026-11-23',
		note: 'The grant store and one-grant authorization exist; nothing creates a grant until the pairing ceremony lands.',
	},
	'xmsg.peer-mailbox': {
		id: 'xmsg.peer-mailbox',
		title: 'Bounded per-leaf stored peer_mailbox',
		owner: 'sini',
		evidence: [{ path: 'src/storage.rs', anchor: 'pub fn insert_peer_mailbox_with_limits' }],
	},
	'xmsg.codex-restart-custody': {
		id: 'xmsg.codex-restart-custody',
		title: 'Codex restart custody and durable handoff',
		owner: 'sini',
		evidence: [
			{ path: 'src/storage.rs', anchor: 'fn rebind_pending_codex_handoffs' },
			{ path: 'src/storage.rs', anchor: 'pub fn release_codex_handoff_to_pending' },
		],
	},
	'xmsg.attachments-inline-text': {
		id: 'xmsg.attachments-inline-text',
		title: 'Inline text attachment media_type default',
		owner: 'sini',
		evidence: [
			{
				path: 'src/mcp.rs',
				anchor: 'fn inline_text_defaults_to_utf8_plain_while_paths_keep_binary_default',
			},
		],
	},
	'xmsg.enroll-ca': {
		id: 'xmsg.enroll-ca',
		title: 'Device and OIDC enrollment CA',
		owner: 'sini',
		evidence: [
			{ path: 'src/enroll_ca.rs', anchor: 'pub struct EnrollCa' },
			{ path: 'src/enroll_client.rs', anchor: 'pub struct SavedState' },
		],
	},
	'xmsg.a2a-edge': {
		id: 'xmsg.a2a-edge',
		title: 'Optional A2A edge gateway',
		owner: 'sini',
		evidence: [],
		plannedSince: '2026-11-20',
		note: 'Planned / under evaluation: optional gateway node translating external A2A tasks to and from xmsg.',
	},
	'xmsg.slim-bridge': {
		id: 'xmsg.slim-bridge',
		title: 'Optional SLIM bridge',
		owner: 'sini',
		evidence: [],
		plannedSince: '2026-11-20',
		note: 'Backlog: optional bridge node for interoperating with an external SLIM fabric.',
	},
	'xmsg.teams-control': {
		id: 'xmsg.teams-control',
		title: 'Optional teams & environment extensions',
		owner: 'sini',
		evidence: [],
		plannedSince: '2026-11-20',
		note: 'Design intent: optional per-environment terminal/runtime adapters, hook-derived attention, typed-receipt lifecycle, and two-phase worktrees.',
	},
	'xmsg.ca-health': {
		id: 'xmsg.ca-health',
		title: 'CA application health checks',
		owner: 'sini',
		evidence: [{ path: 'src/ca_health.rs', anchor: 'pub fn installed' }],
	},
	'xmsg.schema-status': {
		id: 'xmsg.schema-status',
		title: 'Primary SQLite schema status inspection',
		owner: 'sini',
		evidence: [{ path: 'src/schema_status.rs', anchor: 'pub fn inspect' }],
	},
	'xmsg.harness-descriptors': {
		id: 'xmsg.harness-descriptors',
		title: 'Declared plugin harness descriptors (--harnesses-file)',
		owner: 'sini',
		evidence: [{ path: 'src/harnesses.rs', anchor: 'pub struct HarnessRegistry' }],
		plannedSince: '2026-11-20',
		note: 'Optional JSON descriptor registry for poll-only plugin harnesses, atomic reload/drain, immediate security revocation, and typed inert locator resume_argv.',
	},
	'agy.macos-locks': {
		id: 'agy.macos-locks',
		title: 'macOS Antigravity lock and process ancestry checks',
		owner: 'sini',
		evidence: [
			{ path: 'src/agy.rs', anchor: 'darwin_holder' },
			{ path: 'src/codex.rs', anchor: 'kqueue_vnode' },
		],
	},
	'gateway.oauth-as': {
		id: 'gateway.oauth-as',
		title: 'Gateway OAuth authorization server profile',
		owner: 'sini',
		evidence: [],
		note: 'Verified in sibling repo sini/xmsg-mcp-gateway (4804d250).',
	},
	'gateway.inline-attachments': {
		id: 'gateway.inline-attachments',
		title: 'Gateway inline attachment transport',
		owner: 'sini',
		evidence: [],
		note: 'Verified in sibling repo sini/xmsg-mcp-gateway (4804d250).',
	},
	'gateway.webhook-egress': {
		id: 'gateway.webhook-egress',
		title: 'Gateway webhook egress allowlist and callback verification',
		owner: 'sini',
		evidence: [],
		note: 'Verified in sibling repo sini/xmsg-mcp-gateway (4804d250).',
	},
	'genie.token-pools': {
		id: 'genie.token-pools',
		title: 'Genie token pools',
		owner: 'sini',
		evidence: [],
		plannedSince: '2026-11-20',
		note: 'Unimplemented in genie-agent 0117ea39 (src/dispatcher/index.ts:65 stub).',
	},
	'genie.reply-only-mcp': {
		id: 'genie.reply-only-mcp',
		title: 'Reply-only MCP in Genie expert sessions',
		owner: 'sini',
		evidence: [],
		plannedSince: '2026-11-20',
		note: 'Unimplemented in genie-agent 0117ea39 (nix/options.nix:639 registers plain xmsg mcp).',
	},
	'nixos.module-options': {
		id: 'nixos.module-options',
		title: 'NixOS and Home Manager module options',
		owner: 'sini',
		evidence: [
			{ path: 'nix/modules/home-manager.nix', anchor: 'stableExecutable = mkOption' },
			{ path: 'nix/modules/home-manager.nix', anchor: 'sockets.dir = mkOption' },
		],
	},
	'nixos.instances': {
		id: 'nixos.instances',
		title: 'NixOS system-user xmsg serve instances',
		owner: 'sini',
		evidence: [{ path: 'nix/modules/nixos.nix', anchor: 'options.services.xmsg.instances = mkOption' }],
		plannedSince: '2026-11-23',
	},
	'fleet-observer.retention': {
		id: 'fleet-observer.retention',
		title: 'Configurable inactive-node retention window',
		owner: 'sini',
		evidence: [
			{
				path: 'src/observe_collector_net.rs',
				anchor: 'pub retention_after_inactive_secs: u64',
			},
		],
		note: 'Retains history for removed or unconfigured nodes for retention_after_inactive_secs (default 604800 = 7 days) after last accepted ingest.',
	},
	'xmsg.install-contract': {
		id: 'xmsg.install-contract',
		title: 'Shared installation path contract, legacy guard, schema preservation fence, and atomic socket publication',
		owner: 'sini',
		evidence: [
			{ path: 'src/install_paths.rs', anchor: 'pub fn resolve_install(' },
			{ path: 'src/runtime_lock.rs', anchor: 'pub fn bind_and_publish_socket(' },
			{ path: 'src/doctor_install.rs', anchor: 'pub fn inspect_install(' },
			{ path: 'src/doctor_install.rs', anchor: 'fn endpoint_pins_check(' },
			{ path: 'src/storage.rs', anchor: 'pub fn init_db(' },
		],
		plannedSince: '2026-11-21',
		note: 'Breaking default path change with coordinated re-pin; Claude adapter and Homebrew staging follow in separate PRs.',
	},
	'harness.plugin-endpoints': {
		id: 'harness.plugin-endpoints',
		title: 'pi, opencode and Hermes plugins find the daemon through xmsg doctor',
		owner: 'sini',
		evidence: [
			{ path: 'extensions/pi/index.ts', anchor: 'export function createEndpointResolver(' },
			{ path: 'extensions/opencode/xmsg.ts', anchor: 'function createEndpointResolver(' },
			{ path: 'extensions/hermes/__init__.py', anchor: 'class Endpoints:' },
		],
		plannedSince: '2026-11-23',
	},
	'xmsg.macos-staging': {
		id: 'xmsg.macos-staging',
		title: 'macOS arm64 Homebrew staging workflow, standalone preflight verifier, and LaunchAgent preparation',
		owner: 'sini',
		evidence: [
			{ path: 'src/build_meta.rs', anchor: 'pub const fn encode_embedded_revision(' },
			{ path: 'packaging/homebrew/package_staging.py', anchor: 'def write_deterministic_tarball(' },
			{ path: 'packaging/homebrew/verify_staging.py', anchor: 'def verify_origin_binding(' },
			{ path: 'packaging/homebrew/prepare_staging.py', anchor: 'def write_launch_agent_plist(' },
		],
		plannedSince: '2026-11-22',
		note: 'Staging template and verification procedure; exact approved workflow run, artifact ID, and commit SHA are published in a separate docs update after the approved run exists.',
	},
	'xmsg.session-tags': {
		id: 'xmsg.session-tags',
		title: 'Session capability tags',
		owner: 'sini',
		evidence: [{ path: 'src/session_context/daemon.rs', anchor: 'pub fn add_tag_with_check' }],
		plannedSince: '2026-11-24',
		note: 'Optional session-scoped capability tags with v3 federation coverage.',
	},
	'teams.pass-env': {
		id: 'teams.pass-env',
		title: 'Scoped executor environment inheritance',
		owner: 'sini',
		evidence: [{ path: 'extensions/executor/src/launch_environment.rs', anchor: 'pub pass_env: Vec<String>' }],
	},
	'mission-control.executor-observe': {
		id: 'mission-control.executor-observe',
		title: 'Mission Control executor observation',
		owner: 'sini',
		evidence: [
			{ path: 'extensions/executor/src/journal.rs', anchor: 'pub(crate) fn list_attested' },
			{ path: 'src/mission_control/executor_wire.rs', anchor: 'pub struct ExecutorConfig' },
		],
		plannedSince: '2026-12-05',
		note: 'Read-only executor session observation via executor list verb and Mission Control executor scope.',
	},
	'mission-control.executor-commands': {
		id: 'mission-control.executor-commands',
		title: 'Mission Control dispatch and stop on the local executor',
		owner: 'sini',
		plannedSince: '2026-12-05',
		evidence: [
			{ path: 'src/mission_control/command.rs', anchor: 'fn spawn_executor_submission(' },
			{ path: 'src/mission_control/executor_wire.rs', anchor: 'struct LocalExecutorSubmitter' },
		],
	},
};

export const SIBLING_ALLOWLIST: SiblingAllowlistEntry[] = [
	{
		id: 'gateway.oauth-as',
		repo: 'sini/xmsg-mcp-gateway',
		owner: 'sini',
		expiry: '2026-12-20',
		reason: 'Verified in sini/xmsg-mcp-gateway main (4804d250) at src/auth.rs:553 and src/authorization_server/mod.rs:183',
	},
	{
		id: 'gateway.inline-attachments',
		repo: 'sini/xmsg-mcp-gateway',
		owner: 'sini',
		expiry: '2026-12-20',
		reason: 'Verified in sini/xmsg-mcp-gateway main (4804d250) at src/attachments.rs:86 and src/attachments.rs:110',
	},
	{
		id: 'gateway.webhook-egress',
		repo: 'sini/xmsg-mcp-gateway',
		owner: 'sini',
		expiry: '2026-12-20',
		reason: 'Verified in sini/xmsg-mcp-gateway main (4804d250) at src/events.rs:104 and src/serving.rs:90',
	},
];
