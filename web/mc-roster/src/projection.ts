import type { OutgoingAttribution, ReadContinuity, RetainedReadScope } from "./protocol.ts";
import { DecodeError, DEFAULT_SNAPSHOT_MAX_BYTES } from "./protocol.ts";
import type {
  ActivityDescriptor,
  AttentionItem,
  EndpointEntry,
  ExecutorView,
  ExportEvent,
  ExportGap,
  LiveRow,
  NodeView,
  ServerMessage,
  MessageBodyText,
  RecipientReceipt,
  TextItem,
  TranscriptReply,
} from "./protocol.ts";

export interface LegacyTextTarget {
  node: string;
  messageId: string;
  seq?: number;
}

export function legacyTextRequest(id: number, { node, messageId, seq }: LegacyTextTarget) {
  const target = { v: 1, id, node, message_id: messageId };
  return seq === undefined ? { ...target, type: "message_body" }
    : { ...target, type: "transcript", after: seq - 1 };
}

export type LegacyTextAnswer = Extract<ServerMessage, { type: "message_body" | "transcript" | "error" }>;

export type ScopeKind = "fleet" | "attention" | "node" | "executor";

/** Rows kept per live view; older rows fall off the top. */
export const LIVE_ROWS_MAX = 500;

export function appendLiveRows(current: LiveRow[], incoming: LiveRow[]): LiveRow[] {
  const cursor = current.at(-1)?.cursor ?? 0;
  return [...current, ...incoming.filter(row => row.cursor > cursor)].slice(-LIVE_ROWS_MAX);
}

/** One owner live view of an executor session generation. Never persisted. */
export interface LiveState {
  sub: string;
  node: string;
  sessionId: string;
  generation: number;
  subscribeId: number;
  rows: LiveRow[];
  available: string | null;
  ended: string | null;
  retrying?: string | null;
  fresh?: boolean;
}

export interface SubRecord {
  sub: string;
  kind: ScopeKind;
  node?: string;
  active: boolean;
  synced: boolean;
  streamEpoch?: string;
  cursor?: string;
  lastSeq?: number;
  pendingParts: Extract<ServerMessage, { type: "snapshot" }>[];
  pendingBytes: number;
  pendingEpoch?: string;
}

export const BACKOFF_RESET_OPEN_SYNCED_MS = 60_000;

export function shouldResetBackoff(wsOpen: boolean, synced: boolean, openSyncedMs: number): boolean {
  return wsOpen && synced && openSyncedMs >= BACKOFF_RESET_OPEN_SYNCED_MS;
}

export type ConnectionBadge = "Unknown" | "Live" | "Delayed" | "Reconnecting" | "Stale";

export const CLIENT_DEFAULTS = {
  tick_interval_ms: 15_000,
  stale_after_ms: 45_000,
  max_server_message_bytes: 262_144,
  snapshot_max_bytes: DEFAULT_SNAPSHOT_MAX_BYTES,
  reconnect_base_ms: 1_000,
  reconnect_cap_ms: 30_000,
} as const;

const NON_ELIGIBLE_STATUS = new Set([
  "removed_retained",
  "loading",
  "denied",
  "unsupported_outbound_only",
  "unsupported_transport",
]);

export const REASON_PLAIN: Record<string, string> = {
  background: "running in background",
  scheduled_wake: "scheduled wake",
  aged: "activity aged out",
  restarted: "daemon restarted",
  contradictory: "contradictory evidence",
  unverified: "owner unverified",
  evidence_lost: "evidence lost",
  registry_unavailable: "registry unavailable",
  unreported: "not reported",
  incarnation_ended: "session ended",
};

export function plainReason(reason?: string): string {
  if (!reason) return "";
  return REASON_PLAIN[reason] ?? reason;
}

export function activityGlyph(act?: ActivityDescriptor, kind?: string): { glyph: string; label: string } {
  if (kind === "service") return { glyph: "·", label: "service" };
  if (!act) return { glyph: "?", label: "unknown" };
  if (act.state === "blocked") {
    return act.block === "input" ? { glyph: "◆", label: "needs input" } : { glyph: "▲", label: "needs permission" };
  }
  if (act.state === "working") {
    return act.reason === "background" ? { glyph: "▷", label: "working (background)" } : { glyph: "▶", label: "working" };
  }
  if (act.state === "idle") {
    return act.reason === "scheduled_wake" ? { glyph: "◷", label: "idle (scheduled wake)" } : { glyph: "○", label: "idle" };
  }
  return { glyph: "?", label: "unknown" };
}

function sortRank(entry: EndpointEntry, nodeStale: boolean): number {
  if (entry.descriptor.kind === "service") return 5;
  const stale = nodeStale || entry.activity_stale === true;
  const act = entry.activity;
  if (!act) return 4;
  if (act.state === "blocked") {
    if (stale) return 4; // Stale blocked never sorts into needs-you
    return act.block === "input" ? 0 : 1;
  }
  if (act.state === "working") return 2;
  if (act.state === "idle") return 3;
  return 4;
}

export function sortEndpoints(endpoints: EndpointEntry[], nodeStale: boolean): EndpointEntry[] {
  return [...endpoints].sort((a, b) => {
    const ra = sortRank(a, nodeStale);
    const rb = sortRank(b, nodeStale);
    if (ra !== rb) return ra - rb;
    return a.descriptor.id.localeCompare(b.descriptor.id);
  });
}

export function formatAgeMs(deltaMs: number): string {
  const s = Math.max(0, Math.floor(deltaMs / 1000));
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h`;
  return `${Math.floor(h / 24)}d`;
}

export const MAX_CHANNEL_ROWS = 2000;

export interface ChannelStage {
  node: string;
  kind: string;
  sequence: number;
  observed_at: number;
  persisted_at: number;
  source_at?: number;
  outcome?: string;
  reason?: string;
  available: string;
}

export interface ChannelMessageRow {
  rowKind: "message";
  key: string;
  message_id?: string;
  reply_id?: number;
  pushed_id?: string;
  thread_id?: string;
  from?: string;
  to?: string;
  stages: ChannelStage[];
  first_at: number;
  latest_at: number;
  available: string;
  recipientReceipt?: RecipientReceipt;
  outgoing?: OutgoingAttribution;
}

export function mergeChannelMessageRows(earlier: ChannelMessageRow, later: ChannelMessageRow): ChannelMessageRow {
  const stages = [...earlier.stages];
  for (const stage of later.stages) {
    if (!stages.some((prior) => prior.node === stage.node && prior.kind === stage.kind && prior.sequence === stage.sequence)) {
      stages.push(stage);
    }
  }
  return {
    ...earlier,
    from: earlier.from ?? later.from,
    to: earlier.to ?? later.to,
    thread_id: earlier.thread_id ?? later.thread_id,
    pushed_id: earlier.pushed_id ?? later.pushed_id,
    recipientReceipt: later.recipientReceipt ?? earlier.recipientReceipt,
    outgoing: earlier.outgoing ?? later.outgoing,
    first_at: Math.min(earlier.first_at, later.first_at),
    latest_at: Math.max(earlier.latest_at, later.latest_at),
    available: later.available === "not_recorded" ? earlier.available : later.available,
    stages,
  };
}

export interface ChannelGapRow {
  rowKind: "gap";
  key: string;
  node: string;
  reason: string;
  unknown_loss: boolean;
  at: number;
}

export type ChannelRow = ChannelMessageRow | ChannelGapRow;

export type DisplayKey = [at: number, origin: string, stream: string, offset: number, key: string];

export function compareDisplay(a: DisplayKey, b: DisplayKey): number {
  const text = (left: string, right: string) => left < right ? -1 : left > right ? 1 : 0;
  return (a[0] === b[0] ? 0 : a[0] < b[0] ? -1 : 1) ||
    text(a[1], b[1]) || text(a[2], b[2]) || a[3] - b[3] || text(a[4], b[4]);
}

export function channelDisplayKey(row: ChannelRow): DisplayKey {
  if (row.rowKind === "gap") return [row.at, row.node, "xmsg", 0, row.key];
  let earliest: DisplayKey | undefined;
  for (const stage of row.stages) {
    const key: DisplayKey = [stage.persisted_at * 1000, stage.node, "xmsg", stage.sequence, row.key];
    if (!earliest || compareDisplay(key, earliest) < 0) earliest = key;
  }
  return earliest ?? [row.first_at * 1000, "", "xmsg", 0, row.key];
}

export function bodyTextKey(node: string, messageId: string, receipt?: RecipientReceipt): string {
  return receipt ? JSON.stringify([node, messageId, receipt.sender, receipt.recipient, receipt.state_epoch, receipt.incarnation])
    : transcriptKey(node, messageId);
}

type ReceiptState = "current" | "unavailable" | "replaced";

function receiptState(store: RosterStore, receipt: RecipientReceipt): ReceiptState {
  const node = receipt.recipient.split("@").at(-1)!;
  const view = store.nodes.get(node);
  const entry = view?.endpoints.find((e) => e.descriptor.id === receipt.recipient);
  if (view?.status !== "healthy" || view.history_hidden || view.via_hub || store.isNodeUnreachable(node)
      || entry?.descriptor.state !== "registered" || entry.activity_stale !== false
      || !entry.activity) return "unavailable";
  return entry.activity.incarnation === receipt.incarnation && entry.activity.state_epoch === receipt.state_epoch
    ? "current" : "replaced";
}

export function selectReceiptBody(store: RosterStore, row: ChannelMessageRow, selected?: string):
  { kind: "recipient"; node: string; receipt: RecipientReceipt } |
  { kind: "sender"; node: string } |
  { kind: "unavailable" } | { kind: "replaced" } | undefined {
  const receipt = row.recipientReceipt;
  if (!receipt || !store.capabilities.includes("recipient_body") || (selected && receipt.recipient !== selected)) return;
  const node = receipt.recipient.split("@").at(-1)!;
  const state = receiptState(store, receipt);
  if (state === "current") return { kind: "recipient", node, receipt };

  if (row.message_id) store.messageBodies.delete(bodyTextKey(node, row.message_id, receipt));
  const senderNode = receipt.sender.split("@").at(-1)!;
  const sender = store.nodes.get(senderNode);
  if (row.from === receipt.sender && senderNode !== node && sender?.status === "healthy"
      && !sender.history_hidden && !store.isNodeUnreachable(senderNode)
      && store.capabilities.includes("message_body") && store.capabilities.includes("text_batch")) {
    return { kind: "sender", node: senderNode };
  }
  return { kind: state };
}

export interface ExecutorDecisionState {
  state: "preparing" | "review" | "committing" | "checking" | "admitted" | "refused" | "effect_unknown";
  choice: "approve" | "deny";
  code?: string;
  requestId: string;
}

export interface TranscriptState {
  loading: boolean;
  replies?: TranscriptReply[];
  hasMore?: boolean;
  error?: string;
}

export interface MessageBodyState {
  loading: boolean;
  body?: MessageBodyText | null;
  receipt?: RecipientReceipt;
  error?: string;
}

export function transcriptKey(node: string, messageId: string): string {
  return `${node}\0${messageId}`;
}

export function exactReplyKey(node: string, messageId: string, seq: number): string {
  return `${transcriptKey(node, messageId)}\0${seq}`;
}

export interface ResolvedAddressName {
  text: string;
  title?: string;
  masked?: boolean;
}

const UUID_ADDR_PREFIX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(\/|$)/i;

/**
 * Resolve an address to a display name in order:
 * 1. live endpoint label; 2. retained descriptor label; 3. service name;
 * 4. short `<8-char id>…@<node>` with the full address as `title`.
 * Returns `"outside your grant"` only when the node is explicitly masked (`history_hidden`).
 */
export function resolveAddressName(
  store: RosterStore,
  address: string | undefined,
  liveNames: Map<string, string>,
): ResolvedAddressName {
  if (!address) return { text: "unknown" };
  const at = address.lastIndexOf("@");
  const local = at >= 0 ? address.slice(0, at) : address;
  const node = at >= 0 ? address.slice(at + 1) : "";
  if (node && store.nodes.get(node)?.history_hidden === true) {
    return { text: "outside your grant", title: "Outside your grant", masked: true };
  }
  const live = liveNames.get(address);
  if (live) return { text: live };
  const retained = store.retainedDescriptors.get(address);
  if (retained?.label?.trim()) {
    return { text: retained.label.trim(), title: address };
  }
  if (retained?.kind === "service" || (at >= 0 && local && !UUID_ADDR_PREFIX.test(local))) {
    return { text: local, title: address };
  }
  const shortLocal = local.length > 8 ? `${local.slice(0, 8)}…` : local;
  return { text: at >= 0 ? `${shortLocal}@${node}` : shortLocal, title: address };
}

export function readScopeAllows(scopes: RetainedReadScope[], node: string, endpoint?: string): boolean {
  return scopes.some((scope) => scope.kind === "fleet" || (scope.node === node &&
    (scope.kind === "node" || endpoint === undefined || scope.endpoint === endpoint)));
}

export class RosterStore {
  readonly subs = new Map<string, SubRecord>();
  readonly retainedDescriptors = new Map<string, { node: string; kind: string; label?: string }>();
  private nextSubSeq = 1;
  nodeOrder: string[] = [];
  nodes = new Map<string, NodeView>();
  attention = new Map<string, AttentionItem>();
  executors = new Map<string, ExecutorView>();
  executorRejections = new Map<string, string>();
  channelRows: ChannelRow[] = [];
  channelTruncated = false;
  channelNewerGap = false;
  channelReadingEarlier = false;
  historyCursor: string | undefined = undefined;
  historyRetainedFrom: number | undefined = undefined;
  historyTruncated = false;
  watchToken?: string;
  watchRequest?: number;
  historyRequest?: { id: number; before?: string; older: boolean; jump: boolean; refresh: boolean };
  historyJumpFailed = false;
  historyWindow = 0;

  get historyLoading(): boolean {
    return this.historyRequest !== undefined;
  }
  historyLoaded = false;
  transcripts = new Map<string, TranscriptState>();
  exactReplies = new Map<string, TranscriptState>();
  messageBodies = new Map<string, MessageBodyState>();
  private channelByKey = new Map<string, ChannelMessageRow>();
  private nextGapSeq = 0;
  executorDecisions = new Map<string, ExecutorDecisionState>();
  selectedNode: string | null = null;
  selectedDetailSub: string | null = null;
  selectedExecutorSub: string | null = null;
  fleetTruncated = false;

  wsOpen = false;
  reconnecting = false;
  stoppedAuth = false;
  stoppedIncompatible = false;
  stoppedReload = false;
  defectMessage: string | null = null;

  serverAtMs = 0;
  clientAtServerMs = 0;
  firstDialAtMs = 0;
  lastServerMessageAtMs = 0;
  lastRealEventAtMs = 0;
  tickIntervalMs: number = CLIENT_DEFAULTS.tick_interval_ms;
  staleAfterMs: number = CLIENT_DEFAULTS.stale_after_ms;
  maxServerMessageBytes: number = CLIENT_DEFAULTS.max_server_message_bytes;
  snapshotMaxBytes: number = CLIENT_DEFAULTS.snapshot_max_bytes;
  capabilities: string[] = [];
  live: LiveState | null = null;

  private initialFleetApplied = false;
  private announcedBlocked = new Set<string>();
  pendingAnnouncements: string[] = [];

  allocSub(kind: ScopeKind, node?: string): SubRecord {
    const sub = kind === "fleet" ? "fleet" : kind === "attention" ? "att" : `n${this.nextSubSeq++}`;
    const existing = this.subs.get(sub);
    const rec: SubRecord = {
      sub,
      kind,
      node,
      active: true,
      synced: false,
      cursor: existing?.cursor,
      streamEpoch: existing?.streamEpoch,
      pendingParts: [],
      pendingBytes: 0,
    };
    this.subs.set(sub, rec);
    return rec;
  }

  retireSub(sub: string): void {
    const rec = this.subs.get(sub);
    if (rec) {
      rec.active = false;
      rec.pendingParts = [];
      rec.pendingBytes = 0;
      rec.pendingEpoch = undefined;
    }
  }

  /** Forget content read under a grant (message text, transcripts, a live view) before that grant may have narrowed. */
  clearGrantScoped(): void {
    this.cancelHistory();
    this.messageBodies.clear();
    this.transcripts.clear();
    this.exactReplies.clear();
    this.live = null;
  }

  legacyTextState({ node, messageId, seq }: LegacyTextTarget) {
    return seq === undefined ? this.messageBodies.get(transcriptKey(node, messageId))
      : this.exactReplies.get(exactReplyKey(node, messageId, seq));
  }

  startLegacyText({ node, messageId, seq }: LegacyTextTarget): void {
    if (seq === undefined) this.messageBodies.set(transcriptKey(node, messageId), { loading: true });
    else this.exactReplies.set(exactReplyKey(node, messageId, seq), { loading: true });
  }

  settleLegacyText({ node, messageId, seq }: LegacyTextTarget, msg: LegacyTextAnswer): void {
    const item: TextItem = { v: 1, type: "text_item", re: msg.re ?? 0, node, message_id: messageId, seq };
    if (msg.type === "error") item.code = msg.code;
    else if (msg.node !== node || msg.message_id !== messageId) item.code = "not_found_or_denied";
    else if (seq === undefined && msg.type === "message_body") item.body = msg.body;
    else if (seq !== undefined && msg.type === "transcript") item.reply = msg.replies.find((reply) => reply.message_id === messageId && reply.seq === seq);
    else item.code = "not_found_or_denied";
    this.applyTextItem(item);
  }

  private rememberEndpoints(node: string, endpoints: EndpointEntry[]): void {
    for (const entry of endpoints) {
      this.retainedDescriptors.set(entry.descriptor.id, {
        node,
        kind: entry.descriptor.kind,
        label: entry.descriptor.label,
      });
    }
  }

  private discardUnavailableRecipientBodies(): void {
    for (const [key, cached] of this.messageBodies) {
      if (cached.receipt && receiptState(this, cached.receipt) !== "current") this.messageBodies.delete(key);
    }
  }

  applyTextItem(msg: TextItem): void {
    const key = bodyTextKey(msg.node, msg.message_id, msg.receipt);
    if (msg.seq === undefined) {
      if (msg.receipt && receiptState(this, msg.receipt) !== "current") {
        this.messageBodies.delete(key);
        return;
      }
      this.messageBodies.set(key, msg.code !== undefined
        ? { loading: false, error: msg.code, receipt: msg.receipt }
        : { loading: false, body: msg.body ?? null, receipt: msg.receipt });
    } else {
      this.exactReplies.set(exactReplyKey(msg.node, msg.message_id, msg.seq), {
        loading: false, replies: msg.reply ? [msg.reply] : [], error: msg.code,
      });
    }
  }

  clearAllForReauth(): void {
    this.clearGrantScoped();
    this.nodes.clear();
    this.retainedDescriptors.clear();
    this.nodeOrder = [];
    this.attention.clear();
    this.executors.clear();
    this.executorRejections.clear();
    this.clearChannel();
    this.executorDecisions.clear();
    this.selectedNode = null;
    this.selectedDetailSub = null;
    this.selectedExecutorSub = null;
    this.fleetTruncated = false;
    this.initialFleetApplied = false;
    this.announcedBlocked.clear();
    this.pendingAnnouncements = [];
    for (const rec of this.subs.values()) {
      rec.synced = false;
      rec.cursor = undefined;
      rec.streamEpoch = undefined;
      rec.pendingParts = [];
      rec.pendingBytes = 0;
      rec.pendingEpoch = undefined;
    }
  }

  restrictRetainedReads(proof: ReadContinuity, visible: (node: string) => boolean,
    textSourceCurrent: (node: string) => boolean, recipientCurrent: (receipt: RecipientReceipt) => boolean,
    otherAuthorizedRows: ChannelRow[] = []): void {
    const nodeAllowed = (node: string) => visible(node) && readScopeAllows(proof.observe, node);
    const endpointAllowed = (address?: string) => {
      if (!address || address === "other node") return true;
      const at = address.lastIndexOf("@");
      if (at < 0) return false;
      const node = address.slice(at + 1);
      return nodeAllowed(node) && readScopeAllows(proof.observe, node, address);
    };
    for (const [node, view] of this.nodes) {
      if (!nodeAllowed(node)) this.nodes.delete(node);
      else {
        view.endpoints = view.endpoints.filter((entry) => endpointAllowed(entry.descriptor.id));
        view.exchanges = view.exchanges.filter(({ event }) => endpointAllowed(event.from) && endpointAllowed(event.to));
      }
    }
    this.nodeOrder = this.nodeOrder.filter(nodeAllowed);
    for (const [id, desc] of this.retainedDescriptors) {
      if (!nodeAllowed(desc.node) || !endpointAllowed(id)) this.retainedDescriptors.delete(id);
    }
    this.channelRows = this.channelRows.filter((row) => row.rowKind === "gap"
      ? nodeAllowed(row.node)
      : row.stages.every(({ node }) => nodeAllowed(node)) && endpointAllowed(row.from) && endpointAllowed(row.to));
    this.channelByKey.clear();
    const retainedMessages = new Set(otherAuthorizedRows.flatMap((row) =>
      row.rowKind === "message" && row.message_id ? [row.message_id] : []));
    for (const row of this.channelRows) {
      if (row.rowKind === "message") {
        if (row.outgoing && !row.outgoing.mine &&
            !row.stages.some(({ node }) => visible(node) && readScopeAllows(proof.body, node))) {
          delete row.outgoing;
        }
        if (row.recipientReceipt && !recipientCurrent(row.recipientReceipt)) delete row.recipientReceipt;
        this.channelByKey.set(row.key, row);
        if (row.message_id) retainedMessages.add(row.message_id);
      }
    }
    for (const [key, cached] of this.messageBodies) {
      if (cached.receipt) {
        if (!recipientCurrent(cached.receipt) || !endpointAllowed(cached.receipt.recipient) || !endpointAllowed(cached.receipt.sender) ||
            receiptState(this, cached.receipt) !== "current") this.messageBodies.delete(key);
        continue;
      }
      const [node, id] = key.split("\0");
      if (!retainedMessages.has(id) || !textSourceCurrent(node) || !readScopeAllows(proof.body, node)) this.messageBodies.delete(key);
    }
    for (const rows of [this.transcripts, this.exactReplies]) {
      for (const key of rows.keys()) {
        const [node, id] = key.split("\0");
        if (!retainedMessages.has(id) || !textSourceCurrent(node) || !readScopeAllows(proof.reply, node)) rows.delete(key);
      }
    }
  }

  invalidateOnPolicyOrScope(): void {
    this.clearAllForReauth();
  }

  invalidateNode(nodeName: string): void {
    for (const [id, desc] of this.retainedDescriptors) {
      if (desc.node === nodeName) this.retainedDescriptors.delete(id);
    }
    const existing = this.nodes.get(nodeName);
    if (existing) {
      existing.endpoints = [];
      existing.exchanges = [];
      existing.source_gaps = [];
    }
    if (this.selectedNode === nodeName) {
      this.selectedNode = null;
      if (this.selectedDetailSub) {
        this.retireSub(this.selectedDetailSub);
        this.selectedDetailSub = null;
      }
    }
    for (const rec of this.subs.values()) {
      if (rec.kind === "node" && rec.node === nodeName) {
        rec.cursor = undefined;
        rec.synced = false;
        rec.pendingParts = [];
        rec.pendingBytes = 0;
        rec.pendingEpoch = undefined;
      }
    }
  }

  noteDialAttempt(nowClientMs: number): void {
    if (this.firstDialAtMs === 0) {
      this.firstDialAtMs = nowClientMs;
    }
  }

  resetForManualReconnect(): void {
    this.reconnecting = false;
    this.firstDialAtMs = 0;
    this.lastServerMessageAtMs = 0;
  }

  silenceMs(nowClientMs: number): number {
    const origin = this.lastServerMessageAtMs > 0 ? this.lastServerMessageAtMs : this.firstDialAtMs;
    if (origin <= 0) return 0;
    return Math.max(0, nowClientMs - origin);
  }

  nowServerMs(nowClientMs: number): number {
    if (!this.serverAtMs) return nowClientMs;
    return this.serverAtMs + (nowClientMs - this.clientAtServerMs);
  }

  connectionBadge(nowClientMs: number): ConnectionBadge {
    if (this.stoppedIncompatible) return "Unknown";
    if (this.stoppedReload) return "Unknown";
    if (this.stoppedAuth) return "Unknown";

    const silence = this.silenceMs(nowClientMs);
    if (silence >= this.staleAfterMs) return "Stale";

    if (!this.wsOpen && this.reconnecting) return "Reconnecting";
    if (!this.wsOpen) return "Unknown";

    const fleetSub = this.subs.get("fleet");
    if (!fleetSub || !fleetSub.synced) return "Unknown";

    if (silence > 2 * this.tickIntervalMs) return "Unknown";

    const allNodes = this.nodeOrder.map((n) => this.nodes.get(n)).filter((n): n is NodeView => Boolean(n));
    const eligible = allNodes.filter((n) => !NON_ELIGIBLE_STATUS.has(n.status));
    if (eligible.length >= 1) {
      return eligible.some((n) => n.delivery === "delayed") ? "Delayed" : "Live";
    }
    // Zero eligible current nodes: Delayed if any non-removed node in view is delayed, else Unknown.
    if (allNodes.some((n) => n.status !== "removed_retained" && n.delivery === "delayed")) {
      return "Delayed";
    }
    return "Unknown";
  }

  isNodeUnreachable(nodeName: string): boolean {
    for (const item of this.attention.values()) {
      if (item.kind === "node_unreachable" && item.node === nodeName) return true;
    }
    return false;
  }

  applyMessage(msg: ServerMessage, rawBytes: number, nowClientMs: number): boolean {
    this.lastServerMessageAtMs = nowClientMs;

    switch (msg.type) {
      case "hello": {
        this.serverAtMs = msg.server_at;
        this.clientAtServerMs = nowClientMs;
        this.tickIntervalMs = msg.limits.tick_interval_ms;
        this.maxServerMessageBytes = msg.limits.max_server_message_bytes;
        this.capabilities = msg.capabilities;
        return false;
      }
      case "prepared":
      case "receipt":
        return false;
      case "tick": {
        // tick proves transport only; never updates lastRealEventAtMs or node source ages.
        this.serverAtMs = msg.server_at;
        this.clientAtServerMs = nowClientMs;
        return false;
      }
      case "subscribed": {
        const rec = this.subs.get(msg.sub);
        if (!rec || !rec.active) return false;
        rec.streamEpoch = msg.stream_epoch;
        if (msg.mode === "resume") rec.synced = true;
        return false;
      }
      case "history_page": {
        if (msg.update) {
          if (!msg.watch || this.watchRequest !== msg.re || !this.capabilities.includes("history_watch")) return false;
          for (const item of msg.items) this.recordChannelExchange(item.node, item.event, item.outgoing);
          this.trimChannel();
          this.watchToken = msg.watch;
          return true;
        }
        const request = this.historyRequest;
        if (request?.id !== msg.re) return false;
        this.cancelHistory();
        if (request.jump) {
          this.clearChannel();
          this.historyWindow++;
        }
        if (request.refresh && msg.before && this.channelByKey.size > 0 &&
            !msg.items.some(({ event }) => event.message_id &&
              this.channelByKey.has(`msg:${event.message_id}:${event.reply_id ?? ""}`))) {
          this.channelNewerGap = true;
          return true;
        }
        this.historyLoaded = true;
        if (!request.refresh) this.historyCursor = msg.before;
        if (!request.refresh || !msg.watch) {
          this.historyRetainedFrom = msg.retained_from;
          this.historyTruncated = msg.truncated;
        }
        for (const item of msg.items) {
          this.recordChannelExchange(item.node, item.event, item.outgoing, true);
        }
        this.trimChannel(request.older);
        if (msg.watch && this.capabilities.includes("history_watch")) {
          this.watchRequest = msg.re;
          this.watchToken = msg.watch;
        }
        return true;
      }
      case "transcript": {
        const key = transcriptKey(msg.node, msg.message_id);
        const existing = this.transcripts.get(key)?.replies ?? [];
        const lastSeq = existing.length ? existing[existing.length - 1].seq : 0;
        const merged = existing.length
          ? [...existing, ...msg.replies.filter((r) => r.seq > lastSeq)]
          : msg.replies;
        this.transcripts.set(key, {
          loading: false,
          replies: merged,
          hasMore: msg.has_more,
        });
        return true;
      }
      case "message_body": {
        this.messageBodies.set(transcriptKey(msg.node, msg.message_id), { loading: false, body: msg.body });
        return true;
      }
      case "unsubscribed": {
        this.retireSub(msg.sub);
        return false;
      }
      case "live_rows": {
        const live = this.live;
        if (!live || live.sub !== msg.sub || live.generation !== msg.generation || live.ended) return false;
        const base = live.fresh ? [] : live.rows;
        live.fresh = false;
        live.rows = appendLiveRows(base, msg.rows);
        live.available = msg.available;
        live.retrying = null;
        return true;
      }
      case "error": {
        if (this.live && msg.re === this.live.subscribeId) {
          this.live.ended = msg.code;
          return true;
        }
        return false;
      }
      case "gap": {
        if (this.live && this.live.sub === msg.sub) {
          this.live.ended = msg.reason;
          return true;
        }
        const rec = this.subs.get(msg.sub);
        if (!rec || !rec.active) return false;
        if (msg.reset) {
          rec.synced = false;
          rec.cursor = undefined;
          rec.pendingParts = [];
          rec.pendingBytes = 0;
          rec.pendingEpoch = undefined;
          if (msg.reason === "scope_changed") {
            if (rec.kind === "fleet") this.invalidateOnPolicyOrScope();
            else if (rec.kind === "node" && rec.node) {
              this.cancelHistory();
              this.invalidateNode(rec.node);
            }
            else if (rec.kind === "executor" && rec.node) this.executors.delete(rec.node);
          } else if (rec.kind === "fleet") {
            this.nodes.clear();
            this.nodeOrder = [];
            this.clearChannel();
          } else if (rec.kind === "attention") {
            this.attention.clear();
          } else if (rec.kind === "executor" && rec.node) {
            this.executors.delete(rec.node);
          }
          return true;
        }
        return false;
      }
      case "snapshot": {
        const rec = this.subs.get(msg.sub);
        if (!rec || !rec.active) return false; // Ignore late frames for retired sub.
        const expectedPart = rec.pendingParts.length;
        if (msg.part !== expectedPart) {
          throw new DecodeError(`out-of-order snapshot part ${msg.part} (expected ${expectedPart})`);
        }
        if (rec.pendingEpoch === undefined) {
          rec.pendingEpoch = msg.stream_epoch;
        } else if (msg.stream_epoch !== rec.pendingEpoch) {
          throw new DecodeError(`snapshot stream_epoch mismatch`);
        }
        if (rec.pendingBytes + rawBytes > this.snapshotMaxBytes) {
          throw new DecodeError(`multipart snapshot exceeds ${this.snapshotMaxBytes} bytes`);
        }
        rec.pendingParts.push(msg);
        rec.pendingBytes += rawBytes;

        if (!msg.final) return false;

        // Atomic commit at final: true
        const parts = rec.pendingParts;
        rec.pendingParts = [];
        rec.pendingBytes = 0;
        rec.pendingEpoch = undefined;
        if (rec.kind === "fleet" && rec.streamEpoch !== msg.stream_epoch) this.cancelHistory();
        rec.streamEpoch = msg.stream_epoch;
        rec.cursor = msg.cursor;
        rec.synced = true;
        this.serverAtMs = msg.server_at;
        this.clientAtServerMs = nowClientMs;
        this.lastRealEventAtMs = nowClientMs;

        if (rec.kind === "fleet") {
          this.fleetTruncated = Boolean(msg.truncated);
          const nextOrder: string[] = [];
          const nextMap = new Map<string, NodeView>();
          for (const p of parts) {
            for (const nv of p.nodes) {
              nextOrder.push(nv.node);
              nextMap.set(nv.node, nv);
              if (!nv.history_hidden && nv.status !== "removed_retained") {
                this.rememberEndpoints(nv.node, nv.endpoints);
              }
            }
          }
          this.nodeOrder = nextOrder;
          this.nodes = nextMap;
          this.initialFleetApplied = true;
        } else if (rec.kind === "attention") {
          const nextAtt = new Map<string, AttentionItem>();
          for (const p of parts) {
            for (const item of p.attention ?? []) {
              nextAtt.set(item.id, item);
            }
          }
          this.attention = nextAtt;
        } else if (rec.kind === "node" && rec.node) {
          for (const p of parts) {
            for (const nv of p.nodes) {
              if (nv.node === rec.node) {
                this.nodes.set(nv.node, nv);
                if (!nv.history_hidden && nv.status !== "removed_retained") {
                  this.rememberEndpoints(nv.node, nv.endpoints);
                }
              }
            }
          }
        } else if (rec.kind === "executor" && rec.node) {
          for (const p of parts) {
            if (p.executor) {
              this.executors.set(p.executor.node, p.executor);
            }
          }
        }
        this.discardUnavailableRecipientBodies();
        return true;
      }
      case "event": {
        const rec = this.subs.get(msg.sub);
        if (!rec || !rec.active) return false;
        rec.cursor = msg.cursor;
        rec.lastSeq = msg.seq;
        this.lastRealEventAtMs = nowClientMs;
        const d = msg.delta;
        const kind = d.kind as string;

        if (kind === "executor_changed") {
          const { kind: _kind, ...view } = d;
          const ev = view as unknown as ExecutorView;
          this.executors.set(ev.node, ev);
          return true;
        }
        if (kind === "node_status") {
          const nodeName = d.node as string;
          const existing = this.nodes.get(nodeName);
          const nextStatus = d.status as string;
          const hidden = d.history_hidden as boolean;
          if (existing) {
            const wasVisible = !existing.history_hidden && existing.status !== "removed_retained";
            existing.status = nextStatus;
            existing.delivery = d.delivery as "live" | "delayed";
            existing.last_success_at = d.last_success_at as number | undefined;
            existing.last_source_at = d.last_source_at as number | undefined;
            existing.via_hub = d.via_hub as string | undefined;
            existing.history_hidden = hidden;
            if (hidden || nextStatus === "removed_retained") {
              if (wasVisible) this.cancelHistory();
              this.invalidateNode(nodeName);
            }
          }
          this.discardUnavailableRecipientBodies();
          return true;
        }
        if (kind === "endpoint_upserted") {
          const nodeName = d.node as string;
          const nv = this.nodes.get(nodeName);
          if (nv && !nv.history_hidden && nv.status !== "removed_retained") {
            const entry: EndpointEntry = {
              descriptor: d.descriptor as EndpointEntry["descriptor"],
              activity: d.activity as ActivityDescriptor | undefined,
              activity_stale: d.activity_stale as boolean | undefined,
            };
            const idx = nv.endpoints.findIndex((e) => e.descriptor.id === entry.descriptor.id);
            if (idx >= 0) nv.endpoints[idx] = entry;
            else nv.endpoints.push(entry);
            this.rememberEndpoints(nodeName, [entry]);
            this.maybeQueueAnnouncement(nodeName, entry, msg.replayed === true);
          }
          this.discardUnavailableRecipientBodies();
          return true;
        }
        if (kind === "endpoint_removed") {
          const nodeName = d.node as string;
          const nv = this.nodes.get(nodeName);
          if (nv) {
            nv.endpoints = nv.endpoints.filter((e) => e.descriptor.id !== (d.id as string));
          }
          this.discardUnavailableRecipientBodies();
          return true;
        }
        if (kind === "activity_changed") {
          const nodeName = d.node as string;
          const nv = this.nodes.get(nodeName);
          const ev = d.event as ExportEvent;
          if (nv && !nv.history_hidden && nv.status !== "removed_retained" && ev.from && ev.activity) {
            const ep = nv.endpoints.find((e) => e.descriptor.id === ev.from);
            if (ep) {
              ep.activity = ev.activity;
              ep.activity_stale = false;
              this.maybeQueueAnnouncement(nodeName, ep, msg.replayed === true);
            }
          }
          this.discardUnavailableRecipientBodies();
          return true;
        }
        if (kind === "exchange") {
          const nodeName = d.node as string;
          const nv = this.nodes.get(nodeName);
          const ev = d.event as ExportEvent;
          if (nv && !nv.history_hidden && nv.status !== "removed_retained" &&
              !nv.exchanges.some(({ event }) => event.sequence === ev.sequence && event.kind === ev.kind)) {
            nv.exchanges.push({ event: ev });
            if (nv.exchanges.length > 200) nv.exchanges.shift();
          }
          if (!nv || (!nv.history_hidden && nv.status !== "removed_retained")) {
            this.recordChannelExchange(nodeName, ev, d.outgoing as OutgoingAttribution | undefined);
          }
          return true;
        }
        if (kind === "source_gap") {
          const nodeName = d.node as string;
          const nv = this.nodes.get(nodeName);
          const gap = d.gap as ExportGap;
          if (nv && !nv.history_hidden && nv.status !== "removed_retained") {
            nv.source_gaps.push(gap);
          }
          if (!nv || (!nv.history_hidden && nv.status !== "removed_retained")) {
            this.recordChannelGap(nodeName, gap, msg.at);
          }
          return true;
        }
        if (kind === "attention_upserted") {
          const item = d.item as AttentionItem;
          this.attention.set(item.id, item);
          this.discardUnavailableRecipientBodies();
          return true;
        }
        if (kind === "attention_cleared") {
          this.attention.delete(d.id as string);
          return true;
        }
        return false;
      }
    }
    return false;
  }

  beginHistory(id: number, before?: string, jump = false, refresh = false): void {
    this.historyRequest = { id, before, older: before !== undefined, jump, refresh };
    this.historyJumpFailed = false;
  }

  cancelHistory(): void {
    this.historyRequest = undefined;
  }

  failHistory(id?: number): "jump" | "page" | "refresh" | undefined {
    const request = this.historyRequest;
    if (!request || request.id !== id) return;
    this.cancelHistory();
    if (request.jump) this.historyJumpFailed = true;
    return request.jump ? "jump" : request.refresh ? "refresh" : "page";
  }

  clearChannel(): void {
    this.channelRows = [];
    this.channelByKey.clear();
    this.channelTruncated = false;
    this.channelNewerGap = false;
    this.channelReadingEarlier = false;
    this.historyCursor = undefined;
    this.historyRetainedFrom = undefined;
    this.historyTruncated = false;
    this.cancelHistory();
    this.historyJumpFailed = false;
    this.watchToken = undefined;
    this.watchRequest = undefined;
    this.historyLoaded = false;
  }

  private trimChannel(older = false): void {
    this.channelRows.sort((a, b) => compareDisplay(channelDisplayKey(a), channelDisplayKey(b)));
    const excess = this.channelRows.length - MAX_CHANNEL_ROWS;
    if (excess <= 0) return;
    const trimNewest = older || this.channelReadingEarlier || this.channelNewerGap;
    const dropped = this.channelRows.splice(trimNewest ? MAX_CHANNEL_ROWS : 0, excess);
    for (const row of dropped) {
      if (row.rowKind === "message") this.channelByKey.delete(row.key);
    }
    if (trimNewest) this.channelNewerGap = true;
    else this.channelTruncated = true;
  }

  private addChannelRow(row: ChannelRow, paging = false): void {
    const tail = this.channelRows.at(-1);
    if (!paging && this.channelNewerGap && tail && compareDisplay(channelDisplayKey(row), channelDisplayKey(tail)) > 0) {
      return;
    }
    if (row.rowKind === "message") this.channelByKey.set(row.key, row);
    this.channelRows.push(row);
    if (!paging && (this.channelRows.length > MAX_CHANNEL_ROWS || this.channelNewerGap)) this.trimChannel();
  }

  private recordChannelExchange(nodeName: string, ev: ExportEvent, outgoing?: OutgoingAttribution, paging = false): void {
    const at = ev.source_at ?? ev.observed_at;
    let key = ev.message_id ? `msg:${ev.message_id}:${ev.reply_id ?? ""}` : `ev:${nodeName}:${ev.sequence}`;
    const stage: ChannelStage = {
      node: nodeName,
      kind: ev.kind,
      sequence: ev.sequence,
      observed_at: ev.observed_at,
      persisted_at: ev.persisted_at,
      source_at: ev.source_at,
      outcome: ev.outcome,
      reason: ev.reason,
      available: ev.available,
    };
    const receipt = ev.recipient_receipt?.recipient.endsWith(`@${nodeName}`)
      && ev.recipient_receipt.sender === ev.from && ev.recipient_receipt.recipient === ev.to
      ? ev.recipient_receipt : undefined;
    const prior = this.channelByKey.get(key);
    const witness = receipt ?? prior?.recipientReceipt;
    const sameReceiptNode = witness && ev.to === witness.recipient && prior?.to === witness.recipient
      && witness.recipient.endsWith(`@${nodeName}`) && prior.stages.some((s) => s.node === nodeName);
    if (ev.message_id && prior && witness && !sameReceiptNode &&
        ((ev.from && prior.from && ev.from !== prior.from) || (ev.to && prior.to && ev.to !== prior.to))) {
      key = `${key}:${JSON.stringify([ev.from, ev.to])}`;
    }
    const row: ChannelMessageRow = {
      rowKind: "message",
      key,
      message_id: ev.message_id,
      recipientReceipt: receipt,
      outgoing,
      reply_id: ev.reply_id,
      pushed_id: ev.pushed_id,
      thread_id: ev.thread_id,
      from: ev.from,
      to: ev.to,
      stages: [stage],
      first_at: at,
      latest_at: at,
      available: ev.available,
    };
    const existing = this.channelByKey.get(key);
    if (existing) {
      if (outgoing && !existing.outgoing && existing.to === ev.to && existing.from === ev.from) {
        existing.outgoing = outgoing;
      }
      if (existing.stages.some((prior) => prior.node === nodeName && prior.sequence === ev.sequence && prior.kind === ev.kind)) {
        existing.pushed_id ??= ev.pushed_id;
        return;
      }
      const merged = mergeChannelMessageRows(existing, { ...row, outgoing: undefined });
      if (receipt) merged.from = receipt.sender;
      Object.assign(existing, merged);
      if (!paging && this.channelNewerGap) this.trimChannel();
      return;
    }
    this.addChannelRow(row, paging);
  }

  private recordChannelGap(nodeName: string, gap: ExportGap, at: number): void {
    this.addChannelRow({
      rowKind: "gap",
      key: `gap:${nodeName}:${this.nextGapSeq++}:${gap.reason}`,
      node: nodeName,
      reason: gap.reason,
      unknown_loss: gap.unknown_loss,
      at,
    });
  }

  private maybeQueueAnnouncement(nodeName: string, entry: EndpointEntry, replayed: boolean): void {
    if (!this.initialFleetApplied || replayed) return;
    if (entry.activity_stale || entry.activity?.state !== "blocked") return;
    const key = `${nodeName}:${entry.descriptor.id}:${entry.activity.revision}`;
    if (this.announcedBlocked.has(key)) return;
    this.announcedBlocked.add(key);
    const label = entry.descriptor.label ?? entry.descriptor.id;
    const kind = entry.activity.block === "input" ? "needs input" : "needs permission";
    this.pendingAnnouncements.push(`${label} on ${nodeName}: ${kind}`);
  }
}
