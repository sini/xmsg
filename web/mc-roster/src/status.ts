/**
 * One status vocabulary for every view, and the three status signals the page shows apart:
 * the browser's live feed, each node's reports, and session activity. They answer different
 * questions, so none of them is ever shown as a bare word next to another one's age.
 */
import { formatAgeMs, plainReason } from "./projection.ts";
import type { RosterStore } from "./projection.ts";
import type { EndpointEntry, ExecutorAttentionBlock, ExecutorPendingApproval, ExecutorSessionRow, NodeView } from "./protocol.ts";

export type SessionStatus = "running" | "background" | "idle" | "needs_human" | "offline" | "unknown";

export const STATUS_TEXT: Record<SessionStatus, string> = {
  running: "running",
  background: "awaiting background work",
  idle: "idle",
  needs_human: "needs a human",
  offline: "offline or stale",
  unknown: "unknown",
};

/** Sort order: what needs a person first, then what is moving. */
export const STATUS_RANK: Record<SessionStatus, number> = {
  needs_human: 0, running: 1, background: 2, idle: 3, unknown: 4, offline: 5,
};

export interface StatusReading {
  status: SessionStatus;
  /** Plain words for this reading, e.g. "needs permission" or "stale". */
  label: string;
  /** When the source last verified this reading, in server milliseconds. */
  verifiedAt?: number;
  /** Why, when the reading is not a plain live one. */
  detail?: string;
}

export function nodeIsStale(store: RosterStore, node: NodeView): boolean {
  return node.status === "stale" || store.isNodeUnreachable(node.node);
}

export function endpointIsLive(entry: EndpointEntry, node: NodeView, nodeStale: boolean): boolean {
  return entry.descriptor.state === "registered" && node.status === "healthy" && !nodeStale;
}

export const STALE_WORKING_SECS = 30 * 60;

export function endpointStatus(entry: EndpointEntry, node: NodeView, nodeStale: boolean, nowSecs?: number): StatusReading {
  const act = entry.activity ?? entry.descriptor.activity;
  const verifiedAt = act ? act.fresh_at * 1000 : undefined;
  if (entry.descriptor.state === "released") return { status: "offline", label: "ended", verifiedAt, detail: "session ended" };
  if (nodeStale) {
    return { status: "offline", label: "stale", verifiedAt, detail: `${node.node} stopped reporting` };
  }
  if (entry.activity_stale) {
    return { status: "unknown", label: endpointIsLive(entry, node, nodeStale) ? "activity stale" : "registration unconfirmed", verifiedAt, detail: "activity report aged out" };
  }
  if (entry.descriptor.kind === "service") return { status: "unknown", label: "service", detail: "services do not report activity" };
  if (!act) {
    return {
      status: "unknown", label: "activity unavailable",
      detail: node.activity_authority === "disabled" ? "activity reporting is off on this node" : "this node has not reported activity",
    };
  }
  if (act.state === "blocked") {
    return { status: "needs_human", label: act.block === "input" ? "needs input" : "needs permission", verifiedAt };
  }
  if (act.state === "working") {
    if (nowSecs !== undefined && nowSecs - act.fresh_at >= STALE_WORKING_SECS) {
      return { status: "unknown", label: "activity stale", verifiedAt, detail: "activity report aged out" };
    }
    return act.reason === "background"
      ? { status: "background", label: STATUS_TEXT.background, verifiedAt }
      : { status: "running", label: "running", verifiedAt };
  }
  if (act.state === "idle") {
    return { status: "idle", label: act.reason === "scheduled_wake" ? "idle, scheduled wake" : "idle", verifiedAt };
  }
  if (act.reason === "aged") {
    const since = formatWhen(act.changed_at * 1000, (nowSecs ?? act.changed_at) * 1000);
    return { status: "unknown", label: "unverified", verifiedAt, detail: `Unverified since ${since}` };
  }
  return { status: "unknown", label: "unknown", verifiedAt, detail: act.reason ? plainReason(act.reason) : undefined };
}

/**
 * The executor's `ready` means registered on the bus (running, alive, with an address). It stays
 * true after a cancelled turn, so it is never shown as ready for work: at most "connected".
 */
export function busConnection(row: ExecutorSessionRow): string {
  return row.ready ? (row.address ? `connected (${row.address})` : "connected") : "not connected";
}

/** The sanitized action of a pending approval; empty when the executor sent none. */
export function formatPendingAction(approval: ExecutorPendingApproval): string {
  const action = approval.action;
  if (!action) return "";
  const more = action.more > 0 ? ` +${action.more}` : "";
  if (action.subject !== undefined) return `${action.subject}${more}`;
  if (action.withheld) {
    return `${approval.tool_label === "fetch" ? "host" : "detail"} withheld: inspect in the session${more}`;
  }
  return more ? `${action.more} more` : "";
}

/** A startup the executor holds for its owner, e.g. "Needs owner: agy terms screen". */
export function formatAttentionBlocked(blocked: ExecutorAttentionBlock | null | undefined): string | undefined {
  if (blocked?.reason === "owner_onboarding_required") return `Needs owner: agy ${blocked.screen} screen`;
  return undefined;
}

/** Activity comes from the session state, never from `ready`. */
export function executorStatus(row: ExecutorSessionRow, live: boolean): StatusReading {
  const verifiedAt = row.observed_at;
  if (!live) return { status: "offline", label: "stale", verifiedAt, detail: "executor status unavailable" };
  const onboarding = formatAttentionBlocked(row.attention.blocked);
  if (onboarding) return { status: "needs_human", label: onboarding, verifiedAt };
  switch (row.state) {
    case "awaiting_approval": return { status: "needs_human", label: "needs approval", verifiedAt };
    case "working": case "starting": return { status: "running", label: row.state === "starting" ? "starting" : "running", verifiedAt };
    case "background": return { status: "background", label: STATUS_TEXT.background, verifiedAt };
    case "stopped": case "closed": case "failed": return { status: "offline", label: row.state, verifiedAt, detail: "execution ended" };
    default: return row.attention.state === "turn_ended"
      ? { status: "idle", label: "idle", verifiedAt }
      : { status: "unknown", label: "unknown", verifiedAt };
  }
}

/** "14:02 UTC" today, "2026-11-17 14:02 UTC" on another day. */
export function formatWhen(ms: number, serverNowMs: number): string {
  if (!Number.isFinite(ms) || ms <= 0) return "--:--";
  const iso = new Date(ms).toISOString();
  const sameDay = iso.slice(0, 10) === new Date(serverNowMs).toISOString().slice(0, 10);
  return sameDay ? `${iso.slice(11, 16)} UTC` : `${iso.slice(0, 10)} ${iso.slice(11, 16)} UTC`;
}

/** "stale since 14:02 UTC (5m ago)" or "running, verified 3s ago". */
export function describeStatus(reading: StatusReading, serverNowMs: number): string {
  if (reading.label === "unverified" && reading.detail) return reading.detail;
  if (reading.verifiedAt === undefined) return reading.detail ? `${reading.label} (${reading.detail})` : reading.label;
  const age = formatAgeMs(serverNowMs - reading.verifiedAt);
  if (reading.status === "offline") return `${reading.label} since ${formatWhen(reading.verifiedAt, serverNowMs)} (${age} ago)`;
  return `${reading.label}, verified ${age} ago`;
}

export interface Signal {
  state: string;
  /** A few words for the one-line banner. */
  short: string;
  /** The full reading, shown when the banner is expanded. */
  text: string;
}

function sig(state: string, short: string, text = short): Signal {
  return { state, short, text };
}

/** Is the browser's own event stream from Mission Control connected and fresh? */
export function feedSignal(store: RosterStore, nowClientMs: number): Signal {
  const badge = store.connectionBadge(nowClientMs);
  const heard = store.lastServerMessageAtMs > 0 ? `last server message ${formatAgeMs(store.silenceMs(nowClientMs))} ago` : "";
  if (store.stoppedAuth) return sig("signed_out", "signed out");
  if (store.stoppedReload) return sig("incompatible", "reload required", "stopped: reload required");
  if (store.stoppedIncompatible) return sig("incompatible", "stopped", "stopped: client incompatible");
  if (badge === "Reconnecting") return sig("reconnecting", "reconnecting");
  if (badge === "Stale") return sig("stale", "stale", heard ? `stale, ${heard}` : "stale, no server message yet");
  if (!store.wsOpen) return sig("disconnected", "not connected");
  if (!store.subs.get("fleet")?.synced) return sig("syncing", "syncing", "connected, waiting for the first snapshot");
  if (badge === "Unknown" && store.silenceMs(nowClientMs) > 2 * store.tickIntervalMs) return sig("quiet", "quiet", `connected, quiet: ${heard}`);
  return sig("connected", "connected", `connected, ${heard}`);
}

const NOT_REPORTING = new Set(["removed_retained", "loading", "denied", "unsupported_outbound_only", "unsupported_transport"]);

/** When did each node last report, and are its reports arriving on time? */
export function nodeSignal(store: RosterStore, serverNowMs: number): Signal {
  const nodes = store.nodeOrder.map((n) => store.nodes.get(n)).filter((n): n is NodeView => Boolean(n))
    .filter((n) => !NOT_REPORTING.has(n.status));
  if (nodes.length === 0) return sig("none", "none in scope", "no reporting nodes in scope");
  const reportAt = (n: NodeView) => n.last_success_at ?? n.last_source_at;
  // A "delayed" delivery label with a fresh report is not late: polled nodes carry that label
  // unconditionally, so only an old or missing report time makes it count.
  const lateReport = (n: NodeView) => {
    const at = reportAt(n);
    return at === undefined || serverNowMs - at > 2 * store.tickIntervalMs;
  };
  const late = nodes.filter((n) => nodeIsStale(store, n) || (n.delivery === "delayed" && lateReport(n)));
  const lastReport = (n: NodeView) => {
    const at = reportAt(n);
    return at !== undefined ? `last report ${formatAgeMs(serverNowMs - at)} ago` : "no report time";
  };
  if (late.length === 0) {
    const times = nodes.map(reportAt).filter((t): t is number => t !== undefined);
    const oldest = times.length ? `, oldest report ${formatAgeMs(serverNowMs - Math.min(...times))} ago` : "";
    return sig("live", `all ${nodes.length} on time`, `all ${nodes.length} reporting on time${oldest}`);
  }
  const names = late.slice(0, 3).map((n) => `${n.node} (${nodeIsStale(store, n) ? "stale" : "delayed"}, ${lastReport(n)})`);
  const more = late.length > 3 ? ` and ${late.length - 3} more` : "";
  return sig("delayed", `${nodes.length - late.length} of ${nodes.length} on time`,
    `${nodes.length - late.length} of ${nodes.length} on time; late: ${names.join(", ")}${more}`);
}

/** How many sessions are in each state, across every node in view. */
export function sessionSignal(store: RosterStore): Signal & { counts: Record<SessionStatus, number> } {
  const counts: Record<SessionStatus, number> = { running: 0, background: 0, idle: 0, needs_human: 0, offline: 0, unknown: 0 };
  // Sessions whose state is not known now (lost contact or never reported); ended ones are known.
  let notReporting = 0;
  for (const node of store.nodes.values()) {
    if (node.history_hidden || NOT_REPORTING.has(node.status)) continue;
    const stale = nodeIsStale(store, node);
    for (const entry of node.endpoints) {
      if (entry.descriptor.kind === "service") continue;
      const reading = endpointStatus(entry, node, stale, store.nowServerMs(Date.now()) / 1000);
      counts[reading.status]++;
      if (reading.status === "unknown" || (reading.status === "offline" && reading.label !== "ended")) notReporting++;
    }
  }
  const parts = (Object.keys(STATUS_RANK) as SessionStatus[]).sort((a, b) => STATUS_RANK[a] - STATUS_RANK[b])
    .filter((s) => counts[s] > 0).map((s) => `${counts[s]} ${STATUS_TEXT[s]}`);
  const total = Object.values(counts).reduce((a, b) => a + b, 0);
  // "None need a human" only when every session reports; otherwise nothing is verified either way.
  const short = total === 0 ? "none reported"
    : counts.needs_human > 0 ? `${counts.needs_human} of ${total} need${counts.needs_human === 1 ? "s" : ""} a human`
    : notReporting > 0 ? `${total}, no verified requests`
    : `${total}, none need a human`;
  const text = parts.length ? parts.join(" · ") : "no sessions reported";
  const hint = counts.needs_human === 0 && notReporting > 0
    ? ` · ${notReporting} not reporting, so a request there would not show` : "";
  const state = counts.needs_human > 0 ? "needs_human" : notReporting > 0 ? "incomplete" : "ok";
  return { state, counts, short, text: text + hint };
}

export type AttachmentCapability = "transcript" | "prompt" | "approval" | "terminal_view" | "terminal_input";

export interface Attachment {
  capability: AttachmentCapability;
  label: string;
  available: boolean;
  /** What the viewer gets, or the honest reason it is absent. */
  note: string;
}

/**
 * A session's attachments, each its own capability and each possibly absent. A native (no-PTY)
 * session has no terminal; nothing here implies keystroke control over one.
 */
export function sessionAttachments(store: RosterStore, opts: {
  viewer: boolean;
  harness: string;
  registered: boolean;
  executor?: ExecutorSessionRow;
  executorLive: boolean;
  paneNode: boolean;
}): Attachment[] {
  const caps = store.capabilities;
  const transcriptHarness = ["codex", "claude", "agy"].includes(opts.harness);
  const transcript = opts.viewer ? "observers do not receive transcripts"
    : !transcriptHarness ? `no transcript reader for ${opts.harness}`
    : !caps.includes("harness_transcript") ? "transcript access is not granted to this browser"
    : !opts.registered ? "waiting for a registered session" : null;
  const approval = opts.viewer ? "observers cannot decide approvals"
    : !opts.executor ? "approvals are decided only for executor-managed sessions"
    : !caps.includes("commands") ? "commands are not granted to this browser"
    : !opts.executorLive ? "executor status unavailable" : null;
  const tmux = opts.executor?.backend === "tmux";
  const terminalView = opts.viewer ? "observers cannot view terminals"
    : !opts.executor ? "not executor-managed: no terminal attachment"
    : !tmux ? "native session: it has no terminal"
    : !caps.includes("pane_view") || !opts.paneNode ? "terminal view is not granted for this node"
    : !opts.executorLive ? "executor status unavailable" : null;
  return [
    { capability: "transcript", label: "Transcript", available: transcript === null,
      note: transcript ?? "recorded harness history, read from its node on request" },
    { capability: "prompt", label: "Prompt", available: false,
      note: "Mission Control has no browser send for this session" },
    { capability: "approval", label: "Approvals", available: approval === null,
      note: approval ?? "approve or deny pending tool requests" },
    { capability: "terminal_view", label: "Terminal view", available: terminalView === null,
      note: terminalView ?? "read-only terminal snapshot" },
    { capability: "terminal_input", label: "Terminal input", available: false,
      note: !opts.executor ? "no terminal attachment is known for this session"
        : !tmux ? "native session: no keystroke input exists"
        : "not available: terminal input needs an owner input lease" },
  ];
}
