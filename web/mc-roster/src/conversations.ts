/**
 * The Conversations view: a rail of named agents and threads, a chat timeline for the selection,
 * and a detail pane that always belongs to that selection. It reads the same projection as the
 * other views; it adds no data and no permission.
 */
import { appendMessageText, submitComposerOnEnter } from "./chat-text.ts";
import { bodyTextKey, exactReplyKey, formatAgeMs, resolveAddressName, selectReceiptBody, transcriptKey } from "./projection.ts";
import type { ChannelMessageRow, RosterStore } from "./projection.ts";
import type { EndpointDescriptor, EndpointEntry, RecipientReceipt, LabelFailure } from "./protocol.ts";
import type { RouteSelection } from "./route.ts";
import { hostGroup } from "./tree.ts";
import {
  describeStatus, endpointIsLive, endpointStatus, formatWhen, nodeIsStale, STATUS_RANK, type StatusReading,
} from "./status.ts";

/** Must match the drawer breakpoint in mc-roster.css. */
const DRAWER_QUERY = "(max-width: 75rem)";
const ARRIVE_MS = 480;
const ARRIVE: Keyframe[] = [
  { opacity: 0, transform: "translateY(10px) scale(0.98)" },
  { opacity: 1, transform: "none" },
];
const PACKET: Record<"a" | "b", Keyframe[]> = {
  a: [{ opacity: 1, translate: "1.4rem 0" }, { opacity: 0, translate: "-0.4rem 0" }],
  b: [{ opacity: 1, translate: "-1.4rem 0" }, { opacity: 0, translate: "0.4rem 0" }],
};
const CONFIRM: Keyframe[] = [{ transform: "scale(0.85)", filter: "brightness(1.8)" }, { transform: "none", filter: "none" }];

function motionAllowed(): boolean {
  return window.matchMedia("(prefers-reduced-motion: no-preference)").matches;
}

export interface Agent {
  node: string;
  id: string;
  /** The daemon's label; null when the node did not report one. */
  label: string | null;
  name: string;
  harness: string;
  host: string;
  entry: EndpointEntry;
  status: StatusReading;
  live: boolean;
}

export interface Thread {
  key: string;
  threadId?: string;
  participants: string[];
  rows: ChannelMessageRow[];
  lastAt: number;
}

export type Delivery = "sent" | "queued" | "delivered" | "replied" | "failed";

/** One browser send to a conversation, as this tab last saw it. */
export interface SendView {
  resolution?: LabelFailure;
  stage: "sending" | "admitted" | "refused" | "unknown";
  text: string;
  code?: string;
  messageId?: string;
}

const PLAIN_UUID = /^[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$/;

const UNSENDABLE_UNKNOWN_REASONS = new Set([
  "contradictory",
  "unverified",
  "registry_unavailable",
  "incarnation_ended",
  "evidence_lost",
]);

/**
 * UX only: the conversations a send can name (a Claude, Codex, or agy session's own uuid address
 * with a current, non-stale delivery path). The server binds and authorizes every send itself.
 */
export function sendable(agent: Agent): boolean {
  const at = agent.id.lastIndexOf("@");
  const activity = agent.entry.activity;
  return (agent.harness === "claude" || agent.harness === "codex" || agent.harness === "agy") &&
    at > 0 &&
    agent.id.slice(at + 1) === agent.node &&
    PLAIN_UUID.test(agent.id.slice(0, at)) &&
    activity !== undefined &&
    agent.entry.activity_stale !== true &&
    !(activity.state === "unknown" &&
      activity.reason !== undefined &&
      UNSENDABLE_UNKNOWN_REASONS.has(activity.reason));
}

const HIDDEN = new Set(["removed_retained", "denied"]);

function shortId(id: string): string {
  return id.split("@")[0].slice(0, 8);
}

export function stripRepoId(repo: string | undefined): string | undefined {
  if (!repo) return undefined;
  return repo.startsWith("id:") ? repo.slice(3) : repo;
}

export function endpointTitle(descriptor: EndpointDescriptor): string {
  const label = descriptor.label?.trim();
  if (descriptor.harness !== "claude" && label) return label;
  const custom = descriptor.custom_title?.trim();
  if (custom) return custom;
  const summary = descriptor.summary_title?.trim();
  if (summary) return summary;
  if (label) return label;
  const folder = descriptor.context?.worktree?.trim() || stripRepoId(descriptor.context?.repo?.trim());
  if (folder) return folder;
  return descriptor.kind === "service"
    ? descriptor.id : `${descriptor.harness} · ${shortId(descriptor.id)}`;
}

export function endpointHasFallbackShortId(descriptor: EndpointDescriptor): boolean {
  if (descriptor.kind === "service") return false;
  if (descriptor.custom_title?.trim() || descriptor.label?.trim()) return false;
  if (descriptor.summary_title?.trim()) return false;
  if (descriptor.context?.worktree?.trim() || stripRepoId(descriptor.context?.repo?.trim())) return false;
  return true;
}

export interface SessionCardLines {
  title: string;
  repoBranch: string;
  pr?: string;
  details: string;
}

export function labelDescription(d: EndpointDescriptor): string {
  return [d.label ? `Label: ${d.label}` : "No label", d.label_source, d.label_shadowed && "Shadowed by service"].filter(Boolean).join(" · ");
}

export function sessionCardLines(d: EndpointDescriptor, nowServerMs: number): SessionCardLines {
  const repo = stripRepoId(d.context?.repo?.trim());
  const branch = d.context?.branch?.trim();
  const repoBranch = [repo, branch].filter(Boolean).join(" · ");
  const pr = d.context?.pr?.trim() || undefined;
  const modelEffort = d.model ? (d.effort ? `${d.model} (${d.effort})` : d.model) : undefined;
  const lastActive = d.last_active_at !== undefined
    ? `${formatAgeMs(Math.max(0, nowServerMs - d.last_active_at * 1000))} ago`
    : undefined;
  const title = endpointTitle(d);
  const label = d.label?.trim();
  const route = d.label_source || d.label_shadowed || (label && label !== title) ? labelDescription(d) : undefined;
  const details = [d.harness, modelEffort, d.terminal, lastActive, route].filter(Boolean).join(" · ");
  return { title, repoBranch, pr, details };
}

/** Agents the viewer's grant shows, needs-a-human first. Hidden and masked nodes contribute nothing. */
export function listAgents(store: RosterStore): Agent[] {
  const agents: Agent[] = [];
  for (const node of store.nodes.values()) {
    if (node.history_hidden || HIDDEN.has(node.status)) continue;
    const stale = nodeIsStale(store, node);
    for (const entry of node.endpoints) {
      const d = entry.descriptor;
      if (d.kind === "service") continue;
      const label = d.label?.trim() || null;
      agents.push({
        node: node.node, id: d.id, label, harness: d.harness, host: hostGroup(node.node).label, entry,
        name: endpointTitle(d),
        live: endpointIsLive(entry, node, stale),
        status: endpointStatus(entry, node, stale, store.nowServerMs(Date.now()) / 1000),
      });
    }
  }
  return agents.sort((a, b) => STATUS_RANK[a.status.status] - STATUS_RANK[b.status.status] ||
    a.name.localeCompare(b.name) || a.id.localeCompare(b.id));
}

const SHOW_UNAVAILABLE = "mc-show-unavailable";

/** Whether this tab shows unavailable agents; the choice lasts for the tab, not the browser. */
export function showUnavailable(): boolean {
  try {
    return sessionStorage.getItem(SHOW_UNAVAILABLE) === "1";
  } catch {
    return false;
  }
}

/**
 * Live registrations are listed by default, including sessions whose activity is unavailable.
 * The rest (ended, lost, stale, unreachable, never reporting, or historical) go behind one line. One
 * that holds a request, needs attention or is selected is never hidden. Active sessions list those
 * that need a person first, then by most recent activity.
 */
export function splitUnavailable(store: RosterStore, agents: readonly Agent[], selected?: Agent): { shown: Agent[]; hidden: Agent[] } {
  const held = (a: Agent) => a === selected ||
    [...store.attention.values()].some((r) => r.node === a.node && r.endpoint === a.id) ||
    Boolean(store.executors.get(a.node)?.sessions.some((r) => r.address === a.id &&
      (r.attention.state === "awaiting_approval" || r.attention.blocked)));
  const shown: Agent[] = [];
  const hidden: Agent[] = [];
  for (const a of agents) (!a.live && !held(a) ? hidden : shown).push(a);
  shown.sort((a, b) => Number(b.status.status === "needs_human") - Number(a.status.status === "needs_human") ||
    (b.status.verifiedAt ?? 0) - (a.status.verifiedAt ?? 0));
  return { shown, hidden };
}

/** "N unavailable (show)": expands the hidden agents in place. */
export function unavailableToggle(count: number, rerender: () => void): HTMLElement {
  const open = showUnavailable();
  const b = el("button", "mc-rail-item mc-unavailable-toggle", `${count} unavailable (${open ? "hide" : "show"})`);
  b.type = "button";
  b.dataset.keep = "unavailable-toggle";
  b.dataset.unavailableToggle = String(count);
  b.dataset.railKey = "unavailable-toggle";
  b.setAttribute("aria-expanded", String(open));
  b.addEventListener("click", () => {
    try {
      sessionStorage.setItem(SHOW_UNAVAILABLE, showUnavailable() ? "0" : "1");
    } catch {
      // Blocked sessionStorage must not break toggling or rendering.
    }
    rerender();
  });
  return b;
}

/** Marks an element as a keyed container for the patch in keyed.ts. */
export function keepContainer<T extends HTMLElement>(e: T, key: string): T {
  e.dataset.keep = key;
  e.dataset.keepChildren = "";
  return e;
}

export function threadKey(row: ChannelMessageRow): string {
  if (row.thread_id) return `t:${row.thread_id}`;
  return `p:${[row.from ?? "?", row.to ?? "?"].sort().join("|")}`;
}

/** Message rows grouped into threads (by thread id, else by the pair talking), newest first. */
export function listThreads(store: RosterStore): Thread[] {
  const threads = new Map<string, Thread>();
  for (const row of store.channelRows) {
    if (row.rowKind !== "message") continue;
    const key = threadKey(row);
    let t = threads.get(key);
    if (!t) {
      t = { key, threadId: row.thread_id, participants: [], rows: [], lastAt: 0 };
      threads.set(key, t);
    }
    t.rows.push(row);
    t.lastAt = Math.max(t.lastAt, row.latest_at);
    for (const p of [row.from, row.to]) if (p && !t.participants.includes(p)) t.participants.push(p);
  }
  return [...threads.values()].sort((a, b) => b.lastAt - a.lastAt || a.key.localeCompare(b.key));
}

const DELIVERED = new Set(["delivered", "pushed", "done"]);
const QUEUED = new Set(["queued", "pending", "stored", "relayed", "accepted"]);
const FAILED = new Set(["failed", "push_failed", "sender_gone", "expired"]);

export function deliveryOf(row: ChannelMessageRow, all: readonly ChannelMessageRow[]): { state: Delivery; detail?: string } {
  if (row.reply_id === undefined && row.message_id &&
      (row.stages.some((s) => s.kind === "reply_recorded") ||
       all.some((r) => r !== row && r.message_id === row.message_id && r.reply_id !== undefined))) {
    return { state: "replied" };
  }
  const outcomes = [...row.stages].filter((s) => s.outcome)
    .sort((a, b) => (a.source_at ?? a.observed_at) - (b.source_at ?? b.observed_at));
  const last = outcomes.at(-1)?.outcome;
  if (last && FAILED.has(last)) return { state: "failed", detail: last.replaceAll("_", " ") };
  if (outcomes.some((s) => DELIVERED.has(s.outcome!))) return { state: "delivered" };
  if (last && QUEUED.has(last)) return { state: "queued", detail: last === "queued" ? undefined : last };
  return { state: "sent", detail: "no delivery report yet" };
}

/** Why a row's text cannot be shown, and whether trying again can help. No code: the node answered with none. */
export function textFailure(code?: string): { why: string; transient: boolean } {
  if (code === undefined) return { why: "text not retained", transient: false };
  if (code === "forbidden" || code === "not_found_or_denied" || code === "capability_unavailable") {
    return { why: "not permitted", transient: false };
  }
  if (code === "capture_disabled") return { why: "the sender’s node does not keep message text", transient: false };
  if (code === "deferred") return { why: "More text is available on request", transient: true };
  if (code === "unsupported") return { why: "This node does not support batched text", transient: false };
  if (code === "unavailable") return { why: "node unreachable", transient: true };
  return { why: `text unavailable (${code})`, transient: true };
}

export function nodeOf(store: RosterStore, id?: string): string | null {
  if (!id) return null;
  const at = id.lastIndexOf("@");
  return at >= 0 && store.nodes.has(id.slice(at + 1)) ? id.slice(at + 1) : null;
}

export interface ConversationCallbacks {
  serverNow: number;
  nowClient: number;
  viewer: boolean;
  selection: RouteSelection | null;
  filter: string;
  onFilter: (text: string) => void;
  onSelectAgent: (node: string, id: string) => void;
  onSelectThread: (key: string) => void;
  onClear: () => void;
  /** Re-render after view-local state (the detail drawer) changes. */
  rerender: () => void;
  hideProtectedText?: boolean;
  onLoadMessageBody?: (node: string, messageId: string) => void;
  onLoadTranscript?: (node: string, messageId: string) => void;
  onContinueText?: (node: string, messageId: string, seq?: number, receipt?: RecipientReceipt) => void;
  /** Detail for the selected agent; the renderer owns sessions, commands and approvals. */
  renderAgentDetail: (agent: Agent) => HTMLElement;
  /** The server offered `send` (UX only). */
  canSend?: boolean;
  findCandidate?: (address: string, label: string) => Agent | undefined;
  sendState?: (agent: Agent) => SendView | undefined;
  onSend?: (agent: Agent, text: string) => void;
}

export function el<K extends keyof HTMLElementTagNameMap>(tag: K, className?: string, text?: string): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

export function statusDot(reading: StatusReading): HTMLElement {
  const dot = el("span", `mc-dot mc-dot-${reading.status}`);
  dot.setAttribute("aria-hidden", "true");
  return dot;
}

/** Why a timeline is empty: three distinct cases, never a bare blank panel. */
function emptyState(kind: "none" | "hidden" | "retention" | "stale" | "loading", text: string): HTMLElement {
  const p = el("p", "mc-empty-state", text);
  p.dataset.emptyState = kind;
  return p;
}

/**
 * Arrival motion is truthful: a row animates only on the first render after the projection
 * delivered it, and a delivery chip only when its state changes. The first paint animates nothing.
 */
export class ConversationsView {
  private readonly seenRows = new Map<string, number>();
  private readonly seenDelivery = new Map<string, { state: Delivery; at: number }>();
  /** True once a render has shown loaded history: rows first seen before that are history, not arrivals. */
  private primed = false;
  private newestSeen = 0;
  /**
   * Wide screens show the detail beside the timeline unless the viewer closed it. On a tablet the
   * chat comes first: the detail is a drawer that opens only when the viewer asks for it.
   */
  private drawerClosedFor: string | null = null;
  private drawerOpenFor: string | null = null;
  /** Unsent composer text per conversation, kept across the once-a-second re-render. */
  private composer?: { key: string; agent: Agent; callbacks: ConversationCallbacks };
  private readonly drafts = new Map<string, string>();

  pruneDrafts(keep: (node: string, id: string) => boolean): void {
    for (const key of this.drafts.keys()) {
      const sep = key.indexOf("\u0000");
      if (sep < 0 || !keep(key.slice(0, sep), key.slice(sep + 1))) {
        this.drafts.delete(key);
      }
    }
  }

  clearDrafts(): void {
    this.drafts.clear();
  }

  render(store: RosterStore, cb: ConversationCallbacks): HTMLElement {
    const agents = listAgents(store);
    const threads = listThreads(store);
    const allRows = store.channelRows.filter((r): r is ChannelMessageRow => r.rowKind === "message");
    const byId = new Map(agents.map((a) => [a.id, a]));
    // Every row is noted on the render that first carries it, whichever timeline is on screen,
    // so switching selection never replays an old row as an arrival. An older page loaded on
    // request is not an arrival either.
    for (const row of allRows) {
      if (!this.seenRows.has(row.key)) {
        this.seenRows.set(row.key, this.primed && row.first_at >= this.newestSeen ? cb.nowClient : 0);
      }
    }
    const sel = cb.selection;
    const agent = sel?.kind === "agent" ? agents.find((a) => a.node === sel.node && a.id === sel.id) : undefined;
    const thread = sel?.kind === "thread" ? threads.find((t) => t.key === sel.thread) : undefined;

    const shell = keepContainer(el("div", "mc-convo"), "convo");
    shell.dataset.mcConversations = "";
    shell.appendChild(this.renderRail(store, agents, agent, threads, byId, cb));

    const main = el("section", "mc-convo-main");
    main.setAttribute("aria-label", "Timeline");
    let rows: ChannelMessageRow[];
    let heading: string;
    let sub: string;
    if (agent) {
      rows = allRows.filter((r) => r.from === agent.id || r.to === agent.id);
      heading = agent.name;
      const card = sessionCardLines(agent.entry.descriptor, cb.serverNow);
      sub = [card.repoBranch, card.pr ? `PR #${card.pr}` : undefined, card.details || `${agent.harness} on ${agent.host}`]
        .filter(Boolean).join(" · ");
      main.dataset.timelineFor = JSON.stringify(["agent", agent.node, agent.id]);
    } else if (thread) {
      rows = thread.rows;
      heading = this.threadTitle(store, thread, byId);
      sub = `${thread.rows.length} message${thread.rows.length === 1 ? "" : "s"}`;
      main.dataset.timelineFor = JSON.stringify(["thread", thread.key]);
    } else {
      rows = allRows;
      heading = "All conversations";
      sub = "every exchange your grant shows, oldest first";
      main.dataset.timelineFor = JSON.stringify(["all"]);
    }
    const selKey = main.dataset.timelineFor;
    keepContainer(main, `convo-main:${selKey}`);
    const hasDetail = Boolean(agent || thread);
    const tablet = window.matchMedia(DRAWER_QUERY).matches;
    const drawerOpen = hasDetail && (tablet ? this.drawerOpenFor === selKey : this.drawerClosedFor !== selKey);
    const setDrawer = (open: boolean) => {
      this.drawerOpenFor = open ? selKey ?? null : null;
      this.drawerClosedFor = open ? null : selKey ?? null;
      cb.rerender();
      // Focus follows the drawer: into it on open, back to its trigger on close.
      document.querySelector<HTMLElement>(open ? "[data-drawer-close]" : "[data-drawer-open]")?.focus({ preventScroll: true });
    };
    const head = el("header", "mc-convo-head");
    const titles = el("div");
    const title = el("h2", undefined, heading);
    if (agent) title.title = heading;
    titles.append(title, el("p", "mc-muted", sub));
    head.appendChild(titles);
    if (hasDetail && !drawerOpen) {
      const open = el("button", "mc-btn mc-btn-small", "Details");
      open.type = "button";
      open.dataset.drawerOpen = "";
      open.setAttribute("aria-expanded", "false");
      open.addEventListener("click", () => setDrawer(true));
      head.appendChild(open);
    }
    main.appendChild(head);

    if (sel && !agent && !thread) {
      main.appendChild(emptyState("hidden", sel.kind === "thread"
        ? "Not visible to you: this conversation is not in the traffic your grant shows, or it has left retention."
        : "Not visible to you: this agent is not on a node your grant shows, or the node masks its history."));
    } else {
      main.appendChild(this.renderTimeline(store, rows, allRows, byId, agent, cb));
      const composer = this.composerFor(agent, allRows, cb, hasDetail);
      if (composer) main.appendChild(composer);
    }
    shell.appendChild(main);

    if (drawerOpen) {
      // The detail is a column on wide screens and a drawer over the timeline on narrow ones.
      const detail = el("aside", "mc-convo-detail");
      detail.setAttribute("aria-label", "Selection detail");
      detail.dataset.detailFor = selKey;
      detail.dataset.keep = `detail:${selKey}`;
      const close = el("button", "mc-btn mc-btn-small mc-drawer-close", "Close details");
      close.type = "button";
      close.dataset.drawerClose = "";
      close.addEventListener("click", () => setDrawer(false));
      detail.addEventListener("keydown", (event) => {
        if (event.key !== "Escape") return;
        event.preventDefault();
        setDrawer(false);
      });
      detail.appendChild(close);
      detail.appendChild(agent ? cb.renderAgentDetail(agent) : this.renderThreadDetail(store, thread!, byId, cb));
      shell.appendChild(detail);
      shell.classList.add("mc-convo-with-detail");
    }
    this.primed = store.historyLoaded;
    for (const r of allRows) this.newestSeen = Math.max(this.newestSeen, r.first_at);
    return shell;
  }

  /**
   * The one send gate every view uses: the composer for an owner at a sendable agent when the
   * server offered `send`, a read-only note for any other owner selection, nothing for a viewer.
   */
  composerFor(
    agent: Agent | undefined, allRows: ChannelMessageRow[], cb: ConversationCallbacks, selected: boolean,
    label = "Message to this conversation",
  ): HTMLElement | null {
    if (!cb.viewer && agent && cb.canSend && cb.onSend && sendable(agent)) return this.renderComposer(agent, allRows, cb, label);
    if (cb.viewer || !selected) return null;
    const note = el("p", "mc-readonly-note", "Read-only: sending from Mission Control is not available yet.");
    note.dataset.composer = "";
    return note;
  }

  /** "Message to this conversation": sending, then the server's receipt, then the reply. */
  private renderComposer(agent: Agent, allRows: ChannelMessageRow[], cb: ConversationCallbacks, text: string): HTMLElement {
    const key = `${agent.node}\u0000${agent.id}`;
    const state = cb.sendState?.(agent);
    const activity = agent.entry.activity ?? agent.entry.descriptor.activity;
    const identity = JSON.stringify([key, activity?.state_epoch, activity?.incarnation]);
    this.composer = { key: identity, agent, callbacks: cb };
    const form = keepContainer(el("form", "mc-composer"), identity);
    form.dataset.composer = "send";
    const label = el("label", "mc-composer-label", text);
    const input = el("textarea", "mc-composer-input");
    input.rows = 3;
    input.required = true;
    input.dataset.executorField = "send-text";
    input.id = "mc-composer-text";
    input.dataset.keep = state?.resolution ? "refused-draft" : "draft";
    if (state?.resolution && !this.drafts.has(key)) this.drafts.set(key, state.text);
    label.htmlFor = input.id;
    input.value = this.drafts.get(key) ?? "";
    const send = keepContainer(el("button", "mc-btn", state?.stage === "sending" ? "Sending…" : "Send"), "send");
    send.type = "submit";
    send.dataset.action = "Send message";
    const blocked = (current: SendView | undefined, value: string) => current?.stage === "sending" ||
      (current?.stage === "unknown" && value.trim() === current.text);
    send.disabled = blocked(state, input.value);
    input.addEventListener("input", () => {
      this.drafts.set(key, input.value);
      const current = this.composer;
      const button = input.form?.querySelector<HTMLButtonElement>("button[type=submit]");
      if (current?.key === identity && button) {
        button.disabled = blocked(current.callbacks.sendState?.(current.agent), input.value);
      }
    });
    input.addEventListener("keydown", (event) => submitComposerOnEnter(event, send));
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      const current = this.composer;
      const text = input.value.trim();
      if (!form.isConnected || current?.key !== identity || !text || blocked(current.callbacks.sendState?.(current.agent), text)) return;
      this.drafts.delete(key);
      input.value = "";
      current.callbacks.onSend?.(current.agent, text);
    });
    form.append(label, input, send);
    if (state) {
      const replied = state.messageId !== undefined && allRows.some((row) => row.message_id === state.messageId &&
        (row.reply_id !== undefined || row.stages.some((s) => s.kind === "reply_recorded")));
      const shown = replied ? "replied" : state.stage;
      const status = el("p", `mc-composer-status mc-composer-${shown}`, {
        sending: "Sending…",
        admitted: "Sent: the daemon accepted the message. A reply appears in this conversation when it arrives.",
        replied: "Sent, and the conversation replied.",
        refused: `Not sent: ${(state.code ?? "refused").replaceAll("_", " ")}.`,
        unknown: "Outcome unknown: Mission Control cannot confirm the effect. Check the conversation or the recipient before sending the same text again.",
      }[shown]);
      status.setAttribute("role", "status");
      status.dataset.sendState = shown;
      if (state.messageId) status.dataset.messageId = state.messageId;
      form.appendChild(status);
      if (state.resolution) {
        const section = el("section", "mc-muted", "Choose an address for a new message. Your draft stays here.");
        section.setAttribute("aria-label", "Matching addresses");
        for (const { address, label } of state.resolution.candidates) {
          const target = cb.findCandidate?.(address, label);
          if (!target) continue;
          const choice = el("button", "mc-btn", `${address} · ${label}`);
          choice.type = "button";
          choice.addEventListener("click", () => cb.onSelectAgent(target.node, address));
          section.appendChild(choice);
        }
        if (state.resolution.disclosure_incomplete) section.appendChild(el("p", undefined, "Some addresses are withheld."));
        if (state.resolution.continuation) section.appendChild(el("p", undefined, "Check the session list for more matches."));
        form.appendChild(section);
      }
    }
    return form;
  }

  private threadTitle(store: RosterStore, thread: Thread, byId: Map<string, Agent>): string {
    const liveNames = new Map([...byId].map(([k, a]) => [k, a.name]));
    const names = thread.participants.slice(0, 3).map((id) => resolveAddressName(store, id, liveNames).text);
    return names.join(" ↔ ") + (thread.participants.length > 3 ? ` +${thread.participants.length - 3}` : "");
  }

  private renderRail(
    store: RosterStore, agents: Agent[], selected: Agent | undefined, threads: Thread[], byId: Map<string, Agent>,
    cb: ConversationCallbacks,
  ): HTMLElement {
    const rail = keepContainer(el("nav", "mc-convo-rail"), "convo-rail");
    rail.setAttribute("aria-label", "Agents and conversations");
    // Arrow keys move between rail entries; Enter or Space selects (they are buttons).
    rail.addEventListener("keydown", (event) => {
      if (event.key !== "ArrowDown" && event.key !== "ArrowUp") return;
      const items = Array.from(rail.querySelectorAll<HTMLElement>("[data-rail-key]"));
      const at = items.indexOf(event.target as HTMLElement);
      if (at < 0) return;
      event.preventDefault();
      items[Math.max(0, Math.min(items.length - 1, at + (event.key === "ArrowDown" ? 1 : -1)))].focus();
    });
    const filter = el("input", "mc-convo-filter");
    filter.type = "search";
    filter.placeholder = "Filter agents and threads";
    filter.setAttribute("aria-label", "Filter agents and conversations");
    filter.dataset.channelFilter = "conversations";
    filter.value = cb.filter;
    filter.addEventListener("input", () => cb.onFilter(filter.value));
    rail.appendChild(filter);
    const q = cb.filter.trim().toLowerCase();
    const sel = cb.selection;

    const all = el("button", "mc-rail-item", "All conversations");
    all.type = "button";
    all.setAttribute("aria-current", String(!sel));
    all.dataset.keep = "all";
    all.dataset.railKey = "all";
    all.addEventListener("click", cb.onClear);
    rail.appendChild(all);

    rail.appendChild(el("h3", "mc-rail-head", "Agents"));
    const matches = (a: Agent) => {
      if (!q) return true;
      const d = a.entry.descriptor;
      return `${a.name} ${a.label ?? ""} ${a.harness} ${a.host} ${d.context?.repo ?? ""} ${d.context?.branch ?? ""} ${d.model ?? ""} ${d.terminal ?? ""}`
        .toLowerCase().includes(q);
    };
    const split = splitUnavailable(store, agents, selected);
    const shown = split.shown.filter(matches);
    const hidden = split.hidden.filter(matches);
    const row = (a: Agent) => {
      const li = el("li");
      li.dataset.keep = JSON.stringify(["agent", a.node, a.id]);
      const b = el("button", "mc-rail-item");
      b.type = "button";
      b.dataset.agent = JSON.stringify([a.node, a.id]);
      b.title = a.name;
      b.dataset.railKey = JSON.stringify(["agent", a.node, a.id]);
      b.setAttribute("aria-current", String(sel?.kind === "agent" && sel.node === a.node && sel.id === a.id));
      b.setAttribute("aria-label", `${a.name}, ${a.status.label}, ${a.harness} on ${a.host}`);
      const card = sessionCardLines(a.entry.descriptor, cb.serverNow);
      const top = el("span", "mc-rail-top");
      top.append(statusDot(a.status), el("span", "mc-rail-name", a.name), el("span", "mc-rail-badge", a.status.label));
      b.append(top);
      if (card.repoBranch || card.pr) {
        const line2 = el("span", "mc-rail-sub");
        line2.dataset.sessionContext = "";
        line2.textContent = card.repoBranch;
        if (card.pr) {
          if (card.repoBranch) line2.append(" ");
          line2.appendChild(el("span", "mc-pr-badge", `PR #${card.pr}`));
        }
        b.append(line2);
      }
      const line3 = el("span", "mc-rail-sub", card.details || `${a.harness} · ${a.host} · ${a.status.label}`);
      line3.dataset.sessionMeta = "";
      b.append(line3);
      if (endpointHasFallbackShortId(a.entry.descriptor)) b.appendChild(el("span", "mc-rail-sub mc-rail-note", "label unavailable from this node"));
      b.addEventListener("click", () => cb.onSelectAgent(a.node, a.id));
      li.appendChild(b);
      return li;
    };
    const list = keepContainer(el("ul", "mc-rail-list"), "agents");
    list.append(...shown.map(row));
    rail.appendChild(list);
    if (hidden.length) {
      rail.appendChild(unavailableToggle(hidden.length, cb.rerender));
      if (showUnavailable()) {
        const away = keepContainer(el("ul", "mc-rail-list mc-rail-unavailable"), "agents-unavailable");
        away.append(...hidden.map(row));
        rail.appendChild(away);
      }
    }
    if (shown.length === 0 && hidden.length === 0) {
      rail.appendChild(emptyState(agents.length ? "none" : "hidden", agents.length
        ? "No agent matches the filter."
        : "No agents visible to you: no node in your grant reports a session."));
    }

    rail.appendChild(el("h3", "mc-rail-head", "Conversations"));
    const tlist = keepContainer(el("ul", "mc-rail-list"), "threads");
    const tshown = threads.filter((t) => !q || this.threadTitle(store, t, byId).toLowerCase().includes(q));
    for (const t of tshown) {
      const li = el("li");
      li.dataset.keep = JSON.stringify(["thread", t.key]);
      const b = el("button", "mc-rail-item");
      b.type = "button";
      b.dataset.thread = t.key;
      b.dataset.railKey = JSON.stringify(["thread", t.key]);
      b.setAttribute("aria-current", String(sel?.kind === "thread" && sel.thread === t.key));
      b.appendChild(el("span", "mc-rail-name", this.threadTitle(store, t, byId)));
      const sub = el("span", "mc-rail-sub",
        `${t.rows.length} message${t.rows.length === 1 ? "" : "s"} · ${formatAgeMs(cb.serverNow - t.lastAt * 1000)} ago`);
      sub.dataset.live = "";
      b.appendChild(sub);
      b.addEventListener("click", () => cb.onSelectThread(t.key));
      li.appendChild(b);
      tlist.appendChild(li);
    }
    rail.appendChild(tlist);
    if (tshown.length === 0) {
      rail.appendChild(emptyState("none", threads.length ? "No conversation matches the filter." : "No messages yet."));
    }
    return rail;
  }

  renderTimeline(
    store: RosterStore, rows: ChannelMessageRow[], allRows: ChannelMessageRow[], byId: Map<string, Agent>,
    agent: Agent | undefined, cb: ConversationCallbacks,
    opts: { requests?: boolean; emptyText?: string } = {},
  ): HTMLElement {
    const box = el("div", "mc-timeline");
    // An open conversation's text is read in full; the all-conversations timeline reads what is on screen.
    if (cb.selection) box.dataset.textAll = "";
    if (agent && opts.requests !== false) {
      const req = [...store.attention.values()].filter((i) => i.node === agent.node && i.endpoint === agent.id &&
        (i.kind === "blocked_input" || i.kind === "blocked_permission" || i.kind === "tools_denied"));
      for (const r of req) {
        const p = el("p", "mc-request-banner",
          `Waiting on a person: ${r.kind === "blocked_input" ? "needs input" : r.kind === "tools_denied" ? "tools may be blocked (no tool completed)" : "needs permission"} since ${formatWhen(r.since, cb.serverNow)} (${formatAgeMs(cb.serverNow - r.since)} ago)`);
        p.dataset.awaiting = r.id;
        box.appendChild(p);
      }
    }
    if (agent?.status.status === "offline") {
      box.appendChild(emptyState("stale", `This session is ${describeStatus(agent.status, cb.serverNow)}. Messages below are what was recorded before that.`));
    }
    // The collector's history window: shown on the full timeline, or when a selection is empty,
    // and only when it is consistent with what is on screen (no shown message predates it).
    const cutoff = store.historyLoaded && !store.historyCursor ? store.historyRetainedFrom : undefined;
    const oldest = rows.length ? Math.min(...rows.map((r) => r.first_at * 1000)) : Infinity;
    if (cutoff !== undefined && (!cb.selection || rows.length === 0) && cutoff <= oldest) {
      const line = emptyState("retention",
        `Mission Control keeps history from ${formatWhen(cutoff, cb.serverNow)}. Each node also keeps its own window, which may be shorter, so older messages may be missing.`);
      line.dataset.cutoff = String(cutoff);
      box.appendChild(line);
    }
    if (rows.length === 0) {
      if (!store.historyLoaded && !cb.viewer) box.appendChild(emptyState("loading", "Loading message history…"));
      else if (cb.viewer) box.appendChild(emptyState("hidden", "Not visible to you: observers do not receive message traffic."));
      else box.appendChild(emptyState("none", opts.emptyText ?? (agent
        ? `No messages yet: ${agent.name} has not sent or received a message that your grant shows. New ones appear here as they happen.`
        : "No messages yet. New exchanges appear here as they happen.")));
      return box;
    }
    // Every send reads `not_recorded`, so the note is only true where this client cannot fetch text.
    const canFetchText = !cb.viewer && !!cb.onLoadMessageBody && store.capabilities.includes("message_body");
    if (!canFetchText && rows.every((r) => r.available === "not_recorded")) {
      box.appendChild(emptyState("none",
        "Metadata only: these messages' text was not recorded, by capture policy or consent. Who, when and delivery are shown."));
    }
    const ordered = [...rows].sort((a, b) => a.first_at - b.first_at || a.key.localeCompare(b.key));
    const lanes = new Map<string, "a" | "b">();
    if (agent) lanes.set(agent.id, "b");
    // The full timeline reads as one chronological column; a selection reads in two lanes.
    const ol = el("ol", cb.selection ? "mc-bubbles" : "mc-bubbles mc-bubbles-single");
    for (const row of ordered) {
      const from = row.from ?? "?";
      if (!lanes.has(from)) lanes.set(from, lanes.size === 0 || [...lanes.values()].includes("b") ? "a" : "b");
      ol.appendChild(this.renderBubble(store, row, allRows, byId, lanes.get(from)!, cb));
    }
    box.appendChild(ol);
    return box;
  }

  private participant(store: RosterStore, id: string | undefined, byId: Map<string, Agent>, cb: ConversationCallbacks): HTMLElement {
    const a = id ? byId.get(id) : undefined;
    if (!a) {
      const liveNames = new Map([...byId].map(([k, v]) => [k, v.name]));
      const resolved = resolveAddressName(store, id, liveNames);
      const span = el("span", resolved.masked ? "mc-who mc-who-outside" : "mc-who", resolved.text);
      if (resolved.title) span.title = resolved.title;
      return span;
    }
    const b = el("button", "mc-who", a.name);
    b.type = "button";
    b.dataset.participant = JSON.stringify([a.node, a.id]);
    b.setAttribute("aria-label", `Open ${a.name}'s session`);
    b.addEventListener("click", () => cb.onSelectAgent(a.node, a.id));
    return b;
  }

  /** A send's text lives at the sender's node; the node marks every send `not_recorded`, so it is read whenever allowed. */
  private renderSendText(store: RosterStore, row: ChannelMessageRow, li: HTMLElement, fromNode: string | null, cb: ConversationCallbacks): void {
    const source = selectReceiptBody(store, row);
    if (source?.kind === "unavailable" || source?.kind === "replaced") {
      li.appendChild(el("p", "mc-body mc-body-meta", source.kind === "replaced"
        ? "The recipient’s session changed" : "The recipient copy is unavailable"));
      return;
    }
    const receipt = source?.kind === "recipient" ? source.receipt : undefined;
    const known = source?.node ?? fromNode ?? row.stages.find((s) => s.kind === "message_recorded")?.node;
    const node = known ?? row.stages[0]?.node;
    if (!cb.viewer && cb.onLoadMessageBody && store.capabilities.includes("message_body") && node && row.message_id) {
      const messageId = row.message_id;
      const st = cb.hideProtectedText ? undefined : store.messageBodies.get(bodyTextKey(node, messageId, receipt));
      // Only the sender's node holds the text: a guessed node is read on Retry, never on its own.
      this.renderFetched(store, li, "body", node, messageId, st, st?.body ? [st.body] : [],
        () => store.capabilities.includes("text_batch") ? cb.onContinueText?.(node, messageId, undefined, receipt) : cb.onLoadMessageBody?.(node, messageId), known === undefined, undefined, receipt);
    } else if (row.available === "not_recorded") {
      const m = el("p", "mc-body mc-body-meta", "Metadata only: text not recorded");
      m.dataset.metadataOnly = "";
      li.appendChild(m);
    } else {
      li.appendChild(el("p", "mc-body mc-body-meta", "Text retained at its node; not shown here"));
    }
  }

  /** A reply's text comes from the replier's node through `transcript`, gated as the channel view gates it. */
  private renderReplyText(store: RosterStore, row: ChannelMessageRow, li: HTMLElement, cb: ConversationCallbacks): void {
    const replyStage = row.stages.find((s) => s.kind === "reply" || s.kind === "reply_recorded");
    const node = replyStage?.node ?? row.stages[0]?.node;
    if (cb.viewer || !cb.onLoadTranscript || !store.capabilities.includes("transcript") || !node || !row.message_id) {
      li.appendChild(el("p", "mc-body mc-body-meta", "Text retained at its node; not shown here"));
      return;
    }
    const messageId = row.message_id;
    const seq = row.reply_id;
    const exact = seq !== undefined && store.capabilities.includes("text_batch");
    if (cb.hideProtectedText) {
      this.renderFetched(store, li, "reply", node, messageId, undefined, [],
        () => exact ? cb.onContinueText?.(node, messageId, seq) : cb.onLoadTranscript?.(node, messageId), false, seq);
      return;
    }
    const st = exact ? store.exactReplies.get(exactReplyKey(node, messageId, seq))
      : store.transcripts.get(transcriptKey(node, messageId));
    const mine = st?.replies?.filter((r) => r.seq === seq) ?? [];
    if (!mine.length && st && !st.loading && !st.error && (exact || st.replies?.length)) {
      const line = el("p", "mc-body mc-body-meta", exact ? "Reply text purged or not retained at its node" : "This reply is not on the loaded page");
      line.dataset.textFailure = line.textContent ?? "";
      li.dataset.textState = "failed";
      li.appendChild(line);
      return;
    }
    this.renderFetched(store, li, "reply", node, messageId, st, mine,
      () => exact ? cb.onContinueText?.(node, messageId, seq) : cb.onLoadTranscript?.(node, messageId), false, seq);
  }

  /**
   * A row's text without a click: the text, one muted line while it loads, or the honest reason it
   * cannot be read. The client reads rows marked `data-text-want`; a stale node is not read until Retry.
   */
  private renderFetched(
    store: RosterStore, li: HTMLElement, kind: "body" | "reply", node: string, messageId: string,
    st: { loading: boolean; error?: string } | undefined, texts: { text: string; truncated: boolean }[], retry: () => void,
    guessed: boolean, seq?: number, receipt?: RecipientReceipt,
  ): void {
    li.dataset.textState = texts.length ? "text" : st?.loading ? "loading" : st ? "failed" : "waiting";
    if (texts.length) {
      if (receipt) li.appendChild(el("span", "mc-muted", "Recipient copy"));
      for (const t of texts) {
        const body = el("p", "mc-body");
        appendMessageText(body, t.text + (t.truncated ? " (truncated)" : ""));
        li.appendChild(body);
      }
      return;
    }
    const nv = store.nodes.get(node);
    const unreachable = !st && nv !== undefined && nodeIsStale(store, nv);
    if (st?.loading || (!st && !unreachable && !guessed)) {
      if (!st) Object.assign(li.dataset, { textWant: kind, textNode: node, textMessage: messageId, ...(receipt ? { textReceipt: JSON.stringify(receipt) } : {}), ...(seq !== undefined ? { textSeq: String(seq) } : {}) });
      li.appendChild(el("p", "mc-body mc-body-meta", "Loading text…"));
      return;
    }
    const failure = st ? textFailure(st.error)
      : { why: unreachable ? "node unreachable" : "sender's node not reported", transient: true };
    const line = el("p", "mc-body mc-body-meta", failure.why);
    line.dataset.textFailure = failure.why;
    if (failure.transient || (!receipt && st?.error === "unsupported")) {
      const btn = el("button", "mc-btn mc-btn-small", st?.error === "deferred" || st?.error === "unsupported" ? "Load text" : "Retry");
      btn.type = "button";
      btn.dataset.textRetry = "";
      btn.title = `Read the text from ${node} again. The request is audited; Mission Control does not store it.`;
      btn.addEventListener("click", retry);
      line.append(" ", btn);
    }
    li.appendChild(line);
  }

  private renderBubble(
    store: RosterStore, row: ChannelMessageRow, allRows: ChannelMessageRow[], byId: Map<string, Agent>,
    lane: "a" | "b", cb: ConversationCallbacks,
  ): HTMLElement {
    const li = el("li", `mc-bubble mc-lane-${lane}`);
    li.dataset.message = row.key;
    const now = cb.nowClient;
    const arrivedAt = this.seenRows.get(row.key) ?? 0;
    if (arrivedAt > 0 && now - arrivedAt < ARRIVE_MS) {
      li.classList.add("mc-arrive");
      // A re-render inside the window continues the motion where it was, rather than restarting it.
      if (motionAllowed()) {
        const timing = { duration: ARRIVE_MS, delay: arrivedAt - now, easing: "cubic-bezier(0.2, 0.7, 0.2, 1)", fill: "both" as const };
        li.animate(ARRIVE, timing);
        li.dataset.arrival = "";
        li.animate(PACKET[lane], { ...timing, pseudoElement: "::after" });
      }
    }

    const line = el("div", "mc-bubble-head");
    line.appendChild(this.participant(store, row.from, byId, cb));
    line.appendChild(el("span", "mc-arrow", "→"));
    line.appendChild(this.participant(store, row.to, byId, cb));
    const time = el("time", "mc-bubble-time", formatWhen(row.first_at * 1000, cb.serverNow));
    time.dateTime = new Date(row.first_at * 1000).toISOString();
    line.appendChild(time);
    li.appendChild(line);

    const fromNode = nodeOf(store, row.from);
    const toNode = nodeOf(store, row.to);
    if (fromNode && toNode && fromNode !== toNode) {
      li.classList.add("mc-cross");
      li.appendChild(el("span", "mc-hop", `crossed from ${hostGroup(fromNode).label} to ${hostGroup(toNode).label}`));
    }

    if (row.reply_id !== undefined) {
      li.appendChild(el("span", "mc-kind", "reply"));
      this.renderReplyText(store, row, li, cb);
    } else {
      this.renderSendText(store, row, li, fromNode, cb);
    }

    const d = deliveryOf(row, allRows);
    const chip = el("span", `mc-delivery mc-delivery-${d.state}`, d.state + (d.detail ? ` · ${d.detail}` : ""));
    chip.dataset.delivery = d.state;
    const prev = this.seenDelivery.get(row.key);
    if (!prev || prev.state !== d.state) this.seenDelivery.set(row.key, { state: d.state, at: this.primed && prev ? now : 0 });
    const changedAt = this.seenDelivery.get(row.key)!.at;
    if (changedAt > 0 && now - changedAt < ARRIVE_MS) {
      chip.classList.add("mc-confirm");
      if (motionAllowed()) chip.animate(CONFIRM, { duration: ARRIVE_MS, delay: changedAt - now, easing: "ease-out", fill: "both" });
    }
    const foot = el("div", "mc-bubble-foot");
    foot.appendChild(chip);
    if (d.state === "delivered" && row.reply_id === undefined) foot.appendChild(el("span", "mc-muted", "no reply yet"));
    li.appendChild(foot);
    return li;
  }

  private renderThreadDetail(store: RosterStore, thread: Thread, byId: Map<string, Agent>, cb: ConversationCallbacks): HTMLElement {
    const box = el("section", "mc-convo-card");
    box.appendChild(el("h3", undefined, this.threadTitle(store, thread, byId)));
    box.appendChild(el("p", "mc-muted", `Conversation · ${thread.rows.length} message${thread.rows.length === 1 ? "" : "s"} · last ${formatWhen(thread.lastAt * 1000, cb.serverNow)}`));
    box.appendChild(el("h4", undefined, "Participants"));
    const ul = el("ul", "mc-plain-list");
    for (const id of thread.participants) {
      const li = el("li");
      const a = byId.get(id);
      li.appendChild(this.participant(store, id, byId, cb));
      if (a) {
        const s = el("span", "mc-muted", ` ${a.harness} on ${a.host} · ${describeStatus(a.status, cb.serverNow)}`);
        li.prepend(statusDot(a.status));
        li.appendChild(s);
      }
      ul.appendChild(li);
    }
    box.appendChild(ul);
    const recorded = thread.rows.filter((r) => r.available !== "not_recorded").length;
    box.appendChild(el("p", "mc-muted", recorded === 0
      ? "Metadata only: no message text was recorded for this conversation."
      : `${recorded} of ${thread.rows.length} messages have text retained at their node.`));
    const diag = el("details", "mc-diagnostics");
    diag.appendChild(el("summary", undefined, "Diagnostics"));
    const dl = el("dl");
    const add = (k: string, v: string) => dl.append(el("dt", undefined, k), el("dd", "mc-mono", v));
    add("thread", thread.threadId ?? "none (grouped by participants)");
    for (const id of thread.participants) add("participant", id);
    const nodes = new Set(thread.rows.flatMap((r) => r.stages.map((s) => s.node)));
    add("reporting nodes", [...nodes].sort().join(", "));
    diag.appendChild(dl);
    box.appendChild(diag);
    return box;
  }
}

