/**
 * What the preview shows, derived from the shared projection. A conversation is one authorized
 * session endpoint at one generation (its registration incarnation): its identity is
 * [node, endpoint id, generation], and everything kept for the reader (scroll, selection, draft)
 * is keyed on exactly that.
 */
import { bodyTextKey, exactReplyKey, selectReceiptBody, transcriptKey } from "../../mc-roster/src/projection.ts";
import type { ChannelMessageRow, RosterStore } from "../../mc-roster/src/projection.ts";
import type { ContextOccupancy, EndpointEntry, ExecutorPendingAction, ExecutorSessionRow } from "../../mc-roster/src/protocol.ts";
import { transcriptPageTarget, transcriptSessionId } from "../../mc-roster/src/harness-pages.ts";
import { listAgents } from "../../mc-roster/src/conversations.ts";
import type { Agent } from "../../mc-roster/src/conversations.ts";
import type { Client, DecideTarget, FetchJob } from "./client.ts";

export interface Conversation extends Agent {
  generation: number;
  key: string;
}

export function generationOf(entry: EndpointEntry): number {
  return entry.activity?.incarnation ?? entry.descriptor.activity?.incarnation ?? 0;
}

/**
 * Inline Approve/Deny requires a current decision grant and an attested conversation binding.
 */
export const INLINE_DECIDE = true;

/** One approval: its executor session generation and its approval_ref. Decision state is kept per approval. */
export function decisionKey(node: string, session: string, generation: number, approvalRef: string): string {
  return JSON.stringify([node, session, generation, approvalRef]);
}

/** Display-safe text from the wire: control and format characters escaped, length capped. */
export function sanitize(text: string, max = 80): string {
  const clean = text.replace(/[\p{Cc}\p{Cf}\u2028\u2029]/gu, (c) => `\\u{${c.codePointAt(0)!.toString(16)}}`);
  return clean.length > max ? `${clean.slice(0, max - 1)}…` : clean;
}

export function requestsHref(key?: string): string {
  return `/next/#/requests${key ? `/${encodeURIComponent(key)}` : ""}`;
}

export function parseRequestsHash(hash: string): string | null {
  if (hash === "#/requests") return "";
  const m = /^#\/requests\/([^/]{1,2048})$/.exec(hash);
  if (!m) return null;
  try { return decodeURIComponent(m[1]); } catch { return null; }
}

export function choiceRequestKey(node: string, session: string, generation: number, turn: string, choice: string): string {
  return JSON.stringify([node, session, generation, turn, choice]);
}

export function conversationKey(node: string, id: string, generation: number): string {
  return JSON.stringify([node, id, generation]);
}

/** Every conversation the grant shows, needs-a-human first (the shared ordering). */
export function listConversations(store: RosterStore): Conversation[] {
  return listAgents(store).map((a) => {
    const generation = generationOf(a.entry);
    return { ...a, generation, key: conversationKey(a.node, a.id, generation) };
  });
}

/** The latest server time (seconds) anything reported this session: activity, registration or a message. */
export function lastActivity(store: RosterStore, c: Conversation): number {
  let at = Math.max(c.entry.activity?.changed_at ?? 0, c.entry.descriptor.activity?.changed_at ?? 0,
    c.entry.descriptor.source_at ?? 0);
  for (const row of store.channelRows) {
    if (row.rowKind === "message" && (row.from === c.id || row.to === c.id)) at = Math.max(at, row.latest_at);
  }
  return at;
}

/** True when an attention item names this session (any kind): it stays in view. */
export function hasAttention(store: RosterStore, c: { node: string; id: string }): boolean {
  for (const a of store.attention.values()) if (a.node === c.node && a.endpoint === c.id) return true;
  return false;
}

/**
 * Group by registration, then order each group by most recent activity.
 */
export function pickerGroups(store: RosterStore, conversations: Conversation[]):
  { active: Conversation[]; inactive: Conversation[] } {
  const last = new Map(conversations.map((c) => [c.key, lastActivity(store, c)]));
  const byRecent = (a: Conversation, b: Conversation) => last.get(b.key)! - last.get(a.key)! || a.name.localeCompare(b.name);
  const active: Conversation[] = [];
  const inactive: Conversation[] = [];
  for (const c of conversations) (c.live ? active : inactive).push(c);
  return { active: active.sort(byRecent), inactive: inactive.sort(byRecent) };
}

export const HARNESS_TARGET_REASONS = {
  viewer: "Observers do not receive harness transcripts.",
  no_transcript_grant: "This sign-in has no harness transcript grant.",
  not_instance: "Harness transcripts require a session instance.",
  page_unavailable: "The source has no transcript page provider for this session.",
  invalid_session_id: "Harness transcripts require a valid session ID on this host.",
  session_not_registered: "The session is not registered.",
  source_unhealthy: "The source host is not reporting healthy.",
} as const;

export function harnessTarget(client: Client, c: Conversation, preferLive = true):
  { node: string; session: string; live: boolean; pageUnknown?: boolean } | keyof typeof HARNESS_TARGET_REASONS {
  if (client.viewer) return "viewer";
  const d = c.entry.descriptor;
  const live = preferLive && client.has("harness_live_lane") &&
    (d.harness === "codex" || (d.harness === "claude" && client.has("harness_live_claude")));
  if (!live && !client.has("harness_transcript")) return "no_transcript_grant";
  let session;
  let pageUnknown = false;
  if (!live) {
    const page = transcriptPageTarget(d, c.node);
    if (typeof page === "string") return page;
    session = page.session;
    pageUnknown = page.pageUnknown;
  } else {
    if (d.kind !== "instance") return "not_instance";
    session = transcriptSessionId(d.id, c.node);
    if (!session) return "invalid_session_id";
    if (d.state !== "registered" && !(d.harness === "codex" && d.state === "seen")) {
      return "session_not_registered";
    }
  }
  if (client.store.nodes.get(c.node)?.status !== "healthy") return "source_unhealthy";
  return { node: c.node, session, live, pageUnknown };
}

export function rowsFor(store: RosterStore, id: string): ChannelMessageRow[] {
  const rows: ChannelMessageRow[] = [];
  for (const row of store.channelRows) {
    if (row.rowKind === "message" && row.message_id && (row.from === id || row.to === id)) rows.push(row);
  }
  return rows.sort((a, b) => a.first_at - b.first_at || a.key.localeCompare(b.key));
}

/**
 * Splits an address's rows into this generation's conversation and history. A row is this
 * generation's only when this tab saw it arrive live while the endpoint reported this generation.
 * Everything else (history pages, replays, earlier generations) is read-only history at the
 * address, never attributed to this generation. An unknown generation (0) binds nothing.
 */
export function partition(
  rows: ChannelMessageRow[], conv: { id: string; generation: number },
  bindings: Map<string, Map<string, number>>,
): { bound: ChannelMessageRow[]; history: ChannelMessageRow[] } {
  const bound: ChannelMessageRow[] = [];
  const history: ChannelMessageRow[] = [];
  for (const row of rows) {
    const isBound = conv.generation !== 0 && bindings.get(row.key)?.get(conv.id) === conv.generation;
    (isBound ? bound : history).push(row);
  }
  return { bound, history };
}

export type RowText =
  | { kind: "text"; text: string; truncated: boolean; recipientCopy?: boolean }
  | { kind: "pending"; job: FetchJob }
  | { kind: "none"; why: string }
  | { kind: "deferred"; job: FetchJob }
  | { kind: "unsupported"; job: FetchJob };

function nodeOfAddress(store: RosterStore, address: string | undefined): string | undefined {
  if (!address) return undefined;
  const node = address.slice(address.lastIndexOf("@") + 1);
  return store.nodes.has(node) ? node : undefined;
}

export interface Access {
  viewer: boolean;
  body: boolean;
  transcript: boolean;
}

/**
 * The text of one row, or why there is none. A send's `available` label does not decide whether to
 * ask: nodes built before the label was set labelled captured sends `not_recorded`, so the body is
 * always asked for. Server answers come back as `body:` / `reply:` codes that plainWhy turns into words.
 */
export function rowText(store: RosterStore, row: ChannelMessageRow, access: Access, selectedRecipient?: string): RowText {
  if (access.viewer) return { kind: "none", why: "observers do not receive message text" };
  if (!row.message_id) return { kind: "none", why: "the event names no message" };
  if (row.reply_id !== undefined) {
    if (!access.transcript) return { kind: "none", why: "this sign-in has no transcript grant for replies" };
    const stage = row.stages.find((s) => s.kind === "reply_recorded" || s.kind === "reply") ?? row.stages[0];
    if (!stage) return { kind: "none", why: "no node reported this reply" };
    const batch = store.capabilities.includes("text_batch");
    const t = batch ? store.exactReplies.get(exactReplyKey(stage.node, row.message_id, row.reply_id))
      : store.transcripts.get(transcriptKey(stage.node, row.message_id));
    // Through text_batch a reply is read by its exact seq; otherwise as a page of its message's replies.
    const job: FetchJob = batch ? { kind: "reply", node: stage.node, messageId: row.message_id, seq: row.reply_id }
      : { kind: "reply", node: stage.node, messageId: row.message_id };
    if (!t) return { kind: "pending", job };
    const reply = t.replies?.find((r) => r.seq === row.reply_id);
    if (reply) return { kind: "text", text: reply.text, truncated: reply.truncated };
    if (t.loading) return { kind: "pending", job };
    if (t.error === "unsupported") return { kind: "unsupported", job: { ...job, legacy: true } };
    if (t.error === "deferred") return { kind: "deferred", job };
    if (t.error) return { kind: "none", why: `reply:${t.error}` };
    if (t.hasMore && t.replies?.length) return { kind: "pending", job: { ...job, after: t.replies[t.replies.length - 1].seq } };
    return { kind: "none", why: "reply text purged or not retained at its node" };
  }
  if (!access.body) return { kind: "none", why: "this sign-in has no message_body grant" };
  const source = selectReceiptBody(store, row, selectedRecipient);
  if (source?.kind === "unavailable" || source?.kind === "replaced") {
    return { kind: "none", why: source.kind === "replaced" ? "the recipient’s session changed" : "the recipient copy is unavailable" };
  }
  const receipt = source?.kind === "recipient" ? source.receipt : undefined;
  const node = source?.node ?? nodeOfAddress(store, row.from) ??
    row.stages.find((s) => s.kind === "message_recorded")?.node ?? row.stages[0]?.node;
  if (!node) return { kind: "none", why: "no node reported this message" };
  const b = store.messageBodies.get(bodyTextKey(node, row.message_id, receipt));
  const job: FetchJob = { kind: "body", node, messageId: row.message_id, receipt };
  if (!b || b.loading) return { kind: "pending", job };
  if (b.error === "unsupported" && !receipt) return { kind: "unsupported", job: { ...job, legacy: true } };
  if (b.error === "deferred") return { kind: "deferred", job };
  if (b.error) return { kind: "none", why: `body:${b.error}` };
  // The node captures text (a node that does not refuses the read) but holds none for this message.
  if (!b.body) return { kind: "none", why: row.available === "retained_at_capture" ? "body:purged" : "body:not_recorded" };
  return { kind: "text", text: b.body.text, truncated: b.body.truncated, recipientCopy: receipt !== undefined };
}

/**
 * The reader's place in one conversation. Only the scroll anchor (row ids, no text) outlives the
 * tab; the selection and the draft live in this tab's memory and go with it.
 */
export interface Place {
  /** Row key of the first row in view and its offset from the list top, or null when at the bottom. */
  anchor: { row: string; offset: number } | null;
  selection: { anchorRow: string; anchorOffset: number; focusRow: string; focusOffset: number } | null;
  draft: string;
}

const POS_PREFIX = "mc.next.pos:";
/** Earlier builds kept whole places, drafts included, under this prefix; they are deleted on load. */
const OBSOLETE_PREFIX = "mc.next.place:";
export const LAST_KEY = "mc.next.last";
/** The principal whose sign-in wrote the kept places; another principal never reads them. */
const PRINCIPAL_KEY = "mc.next.principal";
const TAB = new Map<string, Place>();
/** The principal the drafts in TAB were typed under, in this tab's memory only. */
let tabPrincipal: string | null = null;

function storage(): Storage | null {
  try {
    return window.localStorage;
  } catch {
    return null;
  }
}

/** Deletes keys this client no longer writes. Call once at start. */
export function purgeObsolete(): void {
  const s = storage();
  if (!s) return;
  try {
    for (let i = s.length - 1; i >= 0; i--) {
      const k = s.key(i);
      if (k?.startsWith(OBSOLETE_PREFIX)) s.removeItem(k);
    }
  } catch {
    /* nothing kept */
  }
}

export function loadPlace(key: string): Place {
  const inTab = TAB.get(key);
  if (inTab) return inTab;
  let anchor: Place["anchor"] = null;
  try {
    const raw = storage()?.getItem(POS_PREFIX + key);
    anchor = raw ? ((JSON.parse(raw) as { anchor: Place["anchor"] }).anchor ?? null) : null;
  } catch {
    anchor = null;
  }
  const place: Place = { anchor, selection: null, draft: "" };
  TAB.set(key, place);
  return place;
}

export function savePlace(key: string, place: Place): void {
  TAB.set(key, place);
  try {
    storage()?.setItem(POS_PREFIX + key, JSON.stringify({ anchor: place.anchor }));
  } catch {
    /* storage full or blocked: the position lives for this tab only */
  }
}

/**
 * Clears every kept place. Authority loss keeps each conversation's typed draft in this tab's
 * memory only (`keepDrafts`): it is shown again only under a fresh admitted hello for the same
 * principal and conversation. Another principal (adoptPrincipal) clears the drafts too.
 */
export function forgetPlaces(keepDrafts = false): void {
  for (const [key, place] of TAB) {
    if (keepDrafts && place.draft) TAB.set(key, { anchor: null, selection: null, draft: place.draft });
    else TAB.delete(key);
  }
  const s = storage();
  if (!s) return;
  try {
    for (let i = s.length - 1; i >= 0; i--) {
      const k = s.key(i);
      if (k && (k.startsWith(POS_PREFIX) || k.startsWith(OBSOLETE_PREFIX) || k === LAST_KEY || k === PRINCIPAL_KEY)) {
        s.removeItem(k);
      }
    }
  } catch {
    /* nothing kept */
  }
}

/** Called on every hello: places kept for another (or an unknown) principal are forgotten first. */
export function adoptPrincipal(principal: string): void {
  let kept: string | null = null;
  try {
    kept = storage()?.getItem(PRINCIPAL_KEY) ?? null;
  } catch {
    kept = null;
  }
  // Authority loss cleared the stored principal; this tab still knows whose drafts it holds.
  if (kept !== principal) forgetPlaces(tabPrincipal === principal);
  tabPrincipal = principal;
  try {
    storage()?.setItem(PRINCIPAL_KEY, principal);
  } catch {
    /* nothing kept, so nothing to protect */
  }
}

export function rememberLast(key: string): void {
  try {
    storage()?.setItem(LAST_KEY, key);
  } catch {
    /* per-tab only */
  }
}

export function recallLast(): string | null {
  try {
    return storage()?.getItem(LAST_KEY) ?? null;
  } catch {
    return null;
  }
}

/** `#/c/<node>/<endpoint id>/<generation>` */
export function formatHash(c: { node: string; id: string; generation: number }): string {
  return `#/c/${encodeURIComponent(c.node)}/${encodeURIComponent(c.id)}/${c.generation}`;
}

export function nodeHash(node: string): string {
  return `#/node/${encodeURIComponent(node)}`;
}

export function exactConversationHash(c: Conversation): string | undefined {
  const activity = c.entry.activity;
  return activity && `${formatHash(c)}/${encodeURIComponent(activity.state_epoch)}`;
}

export function parseHash(hash: string): string | null {
  const m = /^#\/c\/([^/]{1,512})\/([^/]{1,512})\/(0|[1-9][0-9]{0,15})(?:\/[^/]{1,512})?$/.exec(hash);
  if (!m) return null;
  try {
    return conversationKey(decodeURIComponent(m[1]), decodeURIComponent(m[2]), Number(m[3]));
  } catch {
    return null;
  }
}

/**
 * A request shown in a conversation.
 *   decide:  an approval decided inline (INLINE_DECIDE, and attested to this conversation's generation);
 *   handoff: a live, unexpired executor request with a reference: open it in the current Requests view;
 *   answer:  waiting on a person, with no approval reference: answer it in the session;
 *   expired: the executor's approval window passed; not decidable, and not counted;
 *   waiting: an observer sees that someone is waiting, with no action.
 */
export interface PendingRequest {
  key: string;
  kind: "decide" | "handoff" | "answer" | "expired" | "waiting";
  what: string;
  /** Milliseconds, server time. */
  expiresAt?: number;
  decide?: DecideTarget;
  /** The current view's Requests row, for a handoff. */
  href?: string;
  action?: ExecutorPendingAction;
  /** No attested binding ties it to this conversation's generation: it matched by address only. */
  unattested?: boolean;
}

/**
 * The requests in one conversation. Background, lost-contact, ended and unreported sessions have
 * none: what they report is not a live wait. Executor requests are matched by the session's address
 * only, so each is marked unattested unless attestedGeneration ties it to this generation.
 */
export function requestsFor(client: Client, conv: Conversation, serverNow: number): PendingRequest[] {
  const status = conv.status.status;
  if (status === "offline" || status === "unknown" || status === "background") return [];
  const store = client.store;
  const out: PendingRequest[] = [];
  const view = client.viewer ? undefined : store.executors.get(conv.node);
  const entry = store.nodes.get(conv.node)?.endpoints.find((e) => e.descriptor.id === conv.id);
  if (view && entry && client.executorRead(conv.node) === "ok") {
    // A row at this address, or attested to it: every request found here hands off unless
    // attestedGeneration ties its row to exactly this conversation's generation.
    for (const r of view.sessions.filter((row) => row.address === conv.id || row.binding?.endpoint === conv.id)) {
      const choice = r.pending_choice;
      if (choice && r.turn_id && choice.expires_at * 1000 > serverNow) {
        const key = choiceRequestKey(conv.node, r.session_id, r.generation, r.turn_id, choice.choice_id);
        out.push({ key, kind: "handoff", what: "a question with choices",
          expiresAt: choice.expires_at * 1000, href: requestsHref(key), unattested: true });
      }
      if (r.attention.state !== "awaiting_approval") continue;
      const pa = r.attention.pending_approval;
      const key = decisionKey(conv.node, r.session_id, r.generation, pa?.approval_ref ?? "");
      const what = pa ? `approval for the ${sanitize(pa.tool_label)} tool` : "an approval (no detail reported)";
      const action = pa?.action;
      const expiresAt = pa ? pa.expires_at * 1000 : undefined;
      const attested = attestedGeneration(r, entry) === conv.generation;
      if (expiresAt !== undefined && expiresAt <= serverNow) out.push({ key, kind: "expired", what, expiresAt, action, unattested: !attested });
      else if (!pa?.approval_ref) out.push({ key, kind: "answer", what, expiresAt, action, unattested: !attested });
      else if (INLINE_DECIDE && attested && r.binding && client.canDecide(conv.node) && hasUsableAction(pa.action)) {
        out.push({ key, kind: "decide", what, expiresAt, action, decide: {
          node: conv.node, session: r.session_id, generation: r.generation, convGeneration: conv.generation,
          toolLabel: pa.tool_label, expiresAt: pa.expires_at, approvalRef: pa.approval_ref, action: pa.action,
          binding: r.binding,
        } });
      } else out.push({ key, kind: "handoff", what, expiresAt, action, href: requestsHref(key), unattested: !attested });
    }
  }
  const approval = out.length > 0;
  for (const a of store.attention.values()) {
    if (a.node !== conv.node || a.endpoint !== conv.id) continue;
    if (a.kind !== "blocked_input" && a.kind !== "tools_denied" && (a.kind !== "blocked_permission" || approval)) continue;
    out.push({ key: `att:${a.id}`, kind: client.viewer ? "waiting" : "answer",
      what: a.kind === "blocked_input" ? "an input request" : a.kind === "tools_denied" ? "tools may be blocked (no tool completed)" : "a permission request" });
  }
  return out;
}

/**
 * The registration incarnation the executor attests a session row belongs to: the row's binding, only
 * when it names exactly this endpoint, its current state_epoch and its current incarnation. Never by
 * address; a row without a binding is attested to nothing.
 */
export function attestedGeneration(row: ExecutorSessionRow, entry: EndpointEntry): number | undefined {
  const b = row.binding;
  const a = entry.activity;
  if (!b || !a || b.endpoint !== entry.descriptor.id) return undefined;
  if (b.state_epoch !== a.state_epoch) return undefined;
  if (b.incarnation !== a.incarnation) return undefined;
  return b.incarnation;
}

export function contextOccupancyFor(store: RosterStore, conv: Conversation): ContextOccupancy | undefined {
  const rows = store.executors.get(conv.node)?.sessions;
  if (!rows) return undefined;
  const row = rows.find((r: ExecutorSessionRow) => attestedGeneration(r, conv.entry) === conv.generation)
    ?? rows.find((r: ExecutorSessionRow) => r.session_id === conv.id && r.generation === conv.generation);
  return row?.context_occupancy;
}

/** An inline decision needs a displayed action subject. */
export function hasUsableAction(action: unknown): action is ExecutorPendingAction {
  if (action === null || typeof action !== "object") return false;
  const { subject, withheld } = action as Partial<ExecutorPendingAction>;
  return !withheld && typeof subject === "string" && subject.trim().length > 0;
}

/** The approval's action summary in plain words, escaped; never the raw wire text. */
export function actionText(action: ExecutorPendingAction | undefined): string | null {
  if (!action) return null;
  if (action.withheld) return "details withheld by the executor";
  if (!action.subject) return action.more ? "additional details unavailable" : null;
  return `${sanitize(action.subject, 160)}${action.more ? " · additional details omitted" : ""}`;
}

/** True when a request in the list is live and waiting on a person (an expired one is not). */
export function waitsOnPerson(requests: PendingRequest[]): boolean {
  // An address-only match shows a live request at this address; it does not prove this conversation needs you.
  return requests.some((r) => r.kind !== "expired" && !r.unattested);
}

/** True when a live request matched this conversation by its address only. */
export function requestAtAddress(requests: PendingRequest[]): boolean {
  return requests.some((r) => r.kind !== "expired" && r.unattested === true);
}

/**
 * Whether "nobody is waiting" can be said: every node the grant shows had its executor read in full
 * on this connection, and the fleet list is not truncated. Otherwise the nodes not read, by name.
 */
export function requestCoverage(client: Client): { complete: boolean; unread: string[] } {
  const store = client.store;
  if (client.viewer || !client.has("executor")) return { complete: false, unread: ["executor state is not part of this sign-in"] };
  const unread: string[] = [];
  for (const nv of store.nodes.values()) {
    if (nv.status === "removed_retained" || nv.history_hidden || nv.endpoints.length === 0) continue;
    const read = client.executorRead(nv.node);
    if (read !== "ok") unread.push(`${nv.node} (${read.replace("_", " ")})`);
  }
  if (store.fleetTruncated) unread.push("the fleet list was truncated");
  if (!store.subs.get("att")?.synced) unread.push("attention not read yet");
  return { complete: unread.length === 0, unread };
}

export interface StreamFilters {
  txUser: boolean;
  txAssistant: boolean;
  txToolCall: boolean;
  txToolResult: boolean;
  txThinking: boolean;
  txTurn: boolean;
  xmsgSend: boolean;
  xmsgReply: boolean;
  xmsgMeta: boolean;
}

export const DEFAULT_FILTERS: StreamFilters = {
  txUser: true,
  txAssistant: true,
  txToolCall: true,
  txToolResult: true,
  txThinking: true,
  txTurn: true,
  xmsgSend: true,
  xmsgReply: true,
  xmsgMeta: false,
};

const FILTER_KEY = "mc.next.streamFilters.v1";

export function loadFilters(): StreamFilters {
  try {
    const raw = localStorage.getItem(FILTER_KEY);
    if (!raw) return { ...DEFAULT_FILTERS };
    const parsed = JSON.parse(raw) as Record<string, unknown>;
    const out = { ...DEFAULT_FILTERS };
    for (const k of Object.keys(DEFAULT_FILTERS) as (keyof StreamFilters)[]) {
      if (typeof parsed[k] === "boolean") out[k] = parsed[k];
    }
    return out;
  } catch {
    return { ...DEFAULT_FILTERS };
  }
}

export function saveFilters(filters: StreamFilters): void {
  try {
    localStorage.setItem(FILTER_KEY, JSON.stringify(filters));
  } catch {
    // Viewer convenience only; ignore storage failures.
  }
}

export function transcriptFilterKey(ev: { kind: string; role?: string }): keyof StreamFilters {
  if (ev.kind === "message") return ev.role === "user" ? "txUser" : "txAssistant";
  if (ev.kind === "tool_call") return "txToolCall";
  if (ev.kind === "tool_result") return "txToolResult";
  if (ev.kind === "thinking" || ev.kind === "reasoning") return "txThinking";
  return "txTurn";
}

export function hasAnyTranscriptFilter(f: StreamFilters, hasThinking = true): boolean {
  return f.txUser || f.txAssistant || f.txToolCall || f.txToolResult || f.txTurn || (hasThinking && f.txThinking);
}
