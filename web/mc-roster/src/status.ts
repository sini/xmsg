/**
 * One status vocabulary for every view, and the three status signals the page shows apart:
 * the browser's live feed, each node's reports, and session activity. They answer different
 * questions, so none of them is ever shown as a bare word next to another one's age.
 */
import { formatAgeMs, plainReason } from "./projection.ts";
import type { RosterStore } from "./projection.ts";
import type { EndpointEntry, ExecutorAttentionBlock, ExecutorSessionRow, ExecutorVerb, NodeView } from "./protocol.ts";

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

export function endpointStatus(entry: EndpointEntry, node: NodeView, nodeStale: boolean): StatusReading {
  const act = entry.activity;
  const verifiedAt = act ? act.fresh_at * 1000 : undefined;
  if (entry.descriptor.state === "released") return { status: "offline", label: "ended", verifiedAt, detail: "session ended" };
  if (nodeStale || entry.activity_stale) {
    return { status: "offline", label: "stale", verifiedAt, detail: nodeStale ? `${node.node} stopped reporting` : "activity report aged out" };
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
    return act.reason === "background"
      ? { status: "background", label: STATUS_TEXT.background, verifiedAt }
      : { status: "running", label: "running", verifiedAt };
  }
  if (act.state === "idle") {
    return { status: "idle", label: act.reason === "scheduled_wake" ? "idle, scheduled wake" : "idle", verifiedAt };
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
      const reading = endpointStatus(entry, node, stale);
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

/**
 * How a session was launched, as far as this browser can tell. Every control verb binds only to
 * an executor row, so this says which controls can exist. It is a browser join of the endpoint
 * address against the node's executor list: no scope carries a launch origin.
 */
export type LaunchOriginKind =
  | "observer" | "no_access" | "executor" | "no_executor" | "executor_unavailable" | "checking" | "unknown" | "external";

export interface LaunchOrigin {
  kind: LaunchOriginKind;
  executor?: ExecutorSessionRow;
  /** The executor view is `ok`; false for a stale or absent view. */
  live: boolean;
  harness: string;
}

const ENDED_STATES = ["stopped", "closed", "failed"];

/** The first matching rule wins; an executor row beats a stale rejection. */
export function launchOrigin(store: RosterStore, node: string, address: string, harness: string, viewer: boolean): LaunchOrigin {
  const origin = (kind: LaunchOriginKind, executor?: ExecutorSessionRow, live = false) => ({ kind, executor, live, harness });
  if (viewer) return origin("observer");
  if (!store.capabilities.includes("executor")) return origin("no_access");
  const view = store.executors.get(node);
  const row = view && view.available.state !== "refused" ? view.sessions.find((r) => r.address === address) : undefined;
  if (row) return origin("executor", row, view!.available.state === "ok");
  const rejection = store.executorRejections.get(node);
  if (rejection === "not_found_or_denied") return origin("no_executor");
  if (rejection !== undefined || view?.available.state === "refused" || view?.available.state === "unreachable") {
    return origin("executor_unavailable");
  }
  // An executor session can reach the bus before the executor's list carries its address.
  if (!view || view.sessions.some((r) => r.address === null && r.harness === harness && !ENDED_STATES.includes(r.state))) {
    return origin("checking");
  }
  return origin(view.truncated ? "unknown" : "external");
}

export type ControlVerb = "stop" | "interrupt" | "restart" | "decide" | "choose";

const CONTROL_VERBS: ControlVerb[] = ["stop", "interrupt", "restart", "decide", "choose"];
const VERB_PHRASE: Record<ControlVerb, string> = {
  stop: "stop it", interrupt: "interrupt it", restart: "restart it",
  decide: "answer its permission prompts", choose: "answer its questions",
};
// Verbs with a Mission Control button in this build; the others read "not yet".
const BUILT_VERBS = new Set<ControlVerb>(["stop", "decide"]);

function whereItRuns(harness: string): string {
  return ["claude", "codex", "agy"].includes(harness) ? "its own terminal" : "where it runs";
}

/** Why `verb` is unavailable for this session, or null when it is available. A verb's row and button read this. */
export function controlReason(verb: ControlVerb, origin: LaunchOrigin, store: RosterStore, node: string): string | null {
  if (!origin) throw new Error("controlReason: a launch origin is required");
  switch (origin.kind) {
    case "external": case "no_executor": return `Not from Mission Control: ${VERB_PHRASE[verb]} from ${whereItRuns(origin.harness)}.`;
    case "observer": return `Observers cannot ${VERB_PHRASE[verb]}.`;
    case "no_access": return "Not granted: this browser has no executor status.";
    case "checking": return `Checking executor status for ${node}.`;
    case "unknown": return "Cannot tell: the executor list is truncated.";
    case "executor_unavailable": return `Executor status unavailable for ${node}.`;
  }
  if (!origin.live) return `Executor status unavailable for ${node}.`;
  if (!BUILT_VERBS.has(verb)) return "Not available from Mission Control yet.";
  if (!store.capabilities.includes("commands")) return "Commands are not granted to this browser.";
  if (!store.executors.get(node)?.commands?.includes(verb as ExecutorVerb)) {
    return `${verb[0].toUpperCase()}${verb.slice(1)} is not turned on for ${node}.`;
  }
  if (verb === "stop" && origin.executor && ENDED_STATES.includes(origin.executor.state)) return "This execution has already ended.";
  return null;
}

/** Why this browser cannot message the session, or null when it can. The composer's read-only note reads this. */
export function messageReason(canSend: boolean, harness: string, sendable: boolean): string | null {
  if (canSend && sendable) return null;
  if (!canSend) return "This browser is not granted send.";
  if (harness !== "claude") return "Mission Control sends only to Claude sessions so far.";
  return "Not a conversation Mission Control can send to: no Claude session address with a current activity reading.";
}

function joinPhrases(items: string[]): string {
  return items.length < 2 ? items.join("") : `${items.slice(0, -1).join(", ")} and ${items[items.length - 1]}`;
}

/** The one sentence shown before a session's rows: how it was launched and where it is controlled. */
export function launchSummary(store: RosterStore, origin: LaunchOrigin, node: string, sendable: boolean): string {
  if (!origin) throw new Error("launchSummary: a launch origin is required");
  const where = whereItRuns(origin.harness);
  const reach = messageReason(store.capabilities.includes("send"), origin.harness, sendable) === null
    ? "you can message it" : "you can read it here";
  switch (origin.kind) {
    case "external": return `Launched outside Mission Control: ${reach}, and control it from ${where}.`;
    case "no_executor": return `${node} has no executor connected to Mission Control: ${reach}, and control it from ${where}.`;
    case "executor_unavailable": return `The executor on ${node} is unavailable, so Mission Control cannot tell whether it runs this session.`;
    case "checking": return `Checking whether the executor on ${node} runs this session.`;
    case "unknown": return `The executor on ${node} lists more sessions than Mission Control shows, so it cannot tell whether it runs this one.`;
    case "no_access": return "This browser is not granted executor status, so it cannot tell how this session was launched.";
    case "observer": return "Observers can read this session but not control it.";
  }
  if (!origin.live) return `Run by the executor on ${node}, whose status is unavailable: controls return when it reports again.`;
  const verbs = CONTROL_VERBS.filter((v) => controlReason(v, origin, store, node) === null).map((v) => VERB_PHRASE[v]);
  return verbs.length ? `Run by the executor on ${node}. You can ${joinPhrases(verbs)} here.`
    : `Run by the executor on ${node}; its controls are not turned on for this node.`;
}

export type AttachmentCapability =
  | "transcript" | "prompt" | "approval" | "stop" | "interrupt" | "restart" | "choose" | "terminal_view" | "terminal_input";

export interface Attachment {
  capability: AttachmentCapability;
  label: string;
  available: boolean;
  /** What the viewer gets, or the honest reason it is absent. */
  note: string;
}

/**
 * A session's attachments and controls, each its own capability and each possibly absent. A native
 * (no-PTY) session has no terminal; nothing here implies keystroke control over one.
 */
export function sessionAttachments(store: RosterStore, opts: {
  viewer: boolean;
  harness: string;
  registered: boolean;
  origin: LaunchOrigin;
  node: string;
  /** `conversations.ts::sendable` for this session. */
  sendable: boolean;
  paneNode: boolean;
}): Attachment[] {
  // The web client is not type-checked: a caller on the old signature must fail loudly.
  if (!opts.origin) throw new Error("sessionAttachments: a launch origin is required");
  const caps = store.capabilities;
  const { origin, node } = opts;
  const executor = origin.executor;
  const transcriptHarness = ["codex", "claude", "agy"].includes(opts.harness);
  const transcript = opts.viewer ? "observers do not receive transcripts"
    : !transcriptHarness ? `no transcript reader for ${opts.harness}`
    : !caps.includes("harness_transcript") ? "transcript access is not granted to this browser"
    : !opts.registered ? "waiting for a registered session" : null;
  const message = origin.kind === "observer" ? "Observers cannot message sessions"
    : messageReason(caps.includes("send"), origin.harness, opts.sendable);
  const tmux = executor?.backend === "tmux";
  const terminalView = opts.viewer ? "observers cannot view terminals"
    : !executor ? "not executor-managed: no terminal attachment"
    : !tmux ? "native session: it has no terminal"
    : !caps.includes("pane_view") || !opts.paneNode ? "terminal view is not granted for this node"
    : !origin.live ? "executor status unavailable" : null;
  const control = (capability: AttachmentCapability, verb: ControlVerb, label: string, availableNote: string): Attachment => {
    const reason = controlReason(verb, origin, store, node);
    return { capability, label, available: reason === null, note: reason ?? availableNote };
  };
  return [
    { capability: "transcript", label: "Transcript", available: transcript === null,
      note: transcript ?? "recorded harness history, read from its node on request" },
    { capability: "prompt", label: "Message", available: message === null,
      note: message ?? "Send a message from Mission Control" },
    control("approval", "decide", "Approvals", "Approve or deny its tool requests in Requests"),
    control("stop", "stop", "Stop", "Stop this execution"),
    control("interrupt", "interrupt", "Interrupt", ""),
    control("restart", "restart", "Restart", ""),
    control("choose", "choose", "Choices", ""),
    { capability: "terminal_view", label: "Terminal view", available: terminalView === null,
      note: terminalView ?? "read-only terminal snapshot" },
    { capability: "terminal_input", label: "Terminal input", available: false,
      note: !executor ? "no terminal attachment is known for this session"
        : !tmux ? "native session: no keystroke input exists"
        : "not available: terminal input needs an owner input lease" },
  ];
}
