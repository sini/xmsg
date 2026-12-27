/**
 * The preview's views. Nothing here is rebuilt on a timer: the message list re-renders only when
 * its own rows or texts change, the clocks and status lines tick in their own small components,
 * and the draft is an uncontrolled textarea that no update rewrites. Selection, focus, scroll and
 * draft are kept by that design, and the tests assert it.
 */
import { Component, Fragment, h } from "preact";
import { loadRoutes } from "./load-routes.ts";
import type { ComponentChildren, ComponentType } from "preact";
import { useEffect, useLayoutEffect, useRef, useState } from "preact/hooks";
import { messageTextParts, submitComposerOnEnter } from "../../mc-roster/src/chat-text.ts";
import type { HarnessEvent, HarnessLiveDisplay } from "../../mc-roster/src/protocol.ts";
import { suppressInjectedHarnessDuplicates } from "../../mc-roster/src/harness-pages.ts";
import { type ChannelMessageRow, type ResolvedAddressName, selectReceiptBody, formatAgeMs, resolveAddressName, mergeChannelMessageRows, MAX_CHANNEL_ROWS, channelDisplayKey, compareDisplay, type DisplayKey } from "../../mc-roster/src/projection.ts";
import { type StatusReading, describeStatus, endpointStatus, formatWhen, nodeIsStale } from "../../mc-roster/src/status.ts";
import { labelDescription, sessionCardLines } from "../../mc-roster/src/conversations.ts";
import { hostGroup } from "../../mc-roster/src/tree.ts";
import type { ContextOccupancy } from "../../mc-roster/src/protocol.ts";
import { type Client, type FetchJob, type SendState, decisionBusy, sendBusy } from "./client.ts";
import {
  type Access, type Conversation, DEFAULT_FILTERS, type PendingRequest, type Place, type RowText, type StreamFilters,
  contextOccupancyFor, decisionKey, exactConversationHash, forgetPlaces, formatHash, hasAnyTranscriptFilter, hasAttention, harnessTarget, HARNESS_TARGET_REASONS, listConversations,
  loadFilters, loadPlace, nodeHash, pickerGroups, requestAtAddress, parseHash, parseRequestsHash, partition, purgeObsolete, recallLast, rememberLast,
  requestCoverage, requestsFor, requestsHref, rowText, rowsFor, sanitize, saveFilters, savePlace,
  transcriptFilterKey, waitsOnPerson,
} from "./model.ts";

/** Every code the server sends for a body, reply or harness transcript read, in words. */
export const CODE_WORDS: Record<string, string> = {
  not_found_or_denied: "not found or denied for this sign-in",
  capture_disabled: "the sender’s node does not keep message text",
  forbidden: "this sign-in's grant does not allow this read",
  unavailable: "its node did not answer, or refused the read",
  capability_unavailable: "this server does not offer this read",
  internal: "Mission Control failed to read it",
  bad_message: "Mission Control refused the read as malformed",
  rate_limited: "the read limit was reached; try again shortly",
  live_denied: "this sign-in's grant does not allow this live read",
  live_replacement: "the session was replaced",
  live_no_witness: "the source could not confirm a live session",
  live_stale_witness: "the source could not confirm the current session after refresh",
  live_busy: "the source is busy; try again shortly",
  live_timeout: "the source did not answer in time",
  live_connect: "Mission Control could not connect to the transcript source",
  live_source_response: "Mission Control could not read the transcript source’s response",
  live_authority_unavailable: "Mission Control could not check transcript access",
  live_audit_unavailable: "Mission Control could not record transcript access",
  stale_cursor: "the transcript changed since its last page",
};

/** Where a read's answer means more than the code's general words. */
const SPECIFIC_WORDS: Record<string, string> = {
  "transcript:unavailable": "the transcript source is unavailable",
  "body:unavailable": "its node did not answer, or refused the read",
  // The node captures text now but holds none for this send.
  "body:not_recorded": "recorded before text capture was enabled at its node, or since purged",
  "body:purged": "captured at its node, since purged there",
};

/** A reason in words: `body:`/`reply:`/`transcript:` codes from the server, or a sentence as it is. */
export function plainWhy(why: string): string {
  const specific = SPECIFIC_WORDS[why];
  if (specific) return specific;
  const m = /^(?:body|reply|transcript):([a-z_]+)$/.exec(why);
  if (!m) return why;
  return CODE_WORDS[m[1]] ?? "Mission Control could not read it; try again shortly";
}

/** Ticks once a second inside the component that shows a clock; nothing else re-renders. */
function useNow(client: Client): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const t = window.setInterval(() => setNow(Date.now()), 1000);
    const off = client.on((c) => { if (c === "status") setNow(Date.now()); });
    return () => { clearInterval(t); off(); };
  }, [client]);
  return now;
}

function ConnectionStatus({ client }: { client: Client }) {
  const now = useNow(client);
  const store = client.store;
  let text: string = store.connectionBadge(now);
  if (client.stopped === "auth") text = "Signed out";
  else if (client.stopped === "reload") text = "Reload required";
  else if (client.stopped === "incompatible") text = "Needs a newer page: reload";
  return (
    <span class="mc-conn" data-connection={text} role="status">
      {text}
      {store.serverAtMs ? <span class="mc-muted"> · {formatWhen(store.nowServerMs(now), store.nowServerMs(now))}</span> : null}
    </span>
  );
}

/** The selected session's live status line: its own component, so heartbeats stop here. */
function ContextOccupancyMeter({ occ, compact = false }: { occ?: ContextOccupancy; compact?: boolean }) {
  if (!occ || occ.support === "unavailable_yet") {
    return compact ? null : (
      <span class="mc-occ mc-occ-unknown" data-context-occupancy="unknown" title="Context occupancy unknown">—</span>
    );
  }
  if (occ.support === "unsupported") {
    return compact ? null : (
      <span class="mc-occ mc-occ-unsupported" data-context-occupancy="unsupported"
        title={occ.unsupported_reason ?? "Context occupancy unsupported"}>n/a</span>
    );
  }
  if (occ.used_ratio === undefined) {
    return compact ? null : (
      <span class="mc-occ mc-occ-unknown" data-context-occupancy="unknown" title="Context occupancy unknown">—</span>
    );
  }
  const pct = Math.round(Math.max(0, Math.min(1, occ.used_ratio)) * 100);
  const nativePct = occ.native_used_ratio !== undefined
    ? Math.round(Math.max(0, Math.min(1, occ.native_used_ratio)) * 100)
    : undefined;
  const basisLabel = occ.basis === "codex_native_baseline" ? "codex-native" : occ.basis;
  const winLabel = occ.window_tokens !== undefined ? ` of ${occ.window_tokens.toLocaleString()}` : "";
  const nativeLabel = nativePct !== undefined ? ` · native ${nativePct}%` : "";
  const tip = `Context ${pct}%${winLabel} (${basisLabel}${nativeLabel}${occ.stale ? ", stale" : ""})`;
  return (
    <span class={`mc-occ${occ.stale ? " mc-occ-stale" : ""}${compact ? " mc-occ-compact" : ""}`}
      data-context-occupancy={occ.stale ? "stale" : "supported"} title={tip}>
      <span class="mc-occ-bar" role="progressbar" aria-label="Context usage" aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100}>
        <span class="mc-occ-fill" style={{ width: `${pct}%` }} />
      </span>
      <span class="mc-occ-pct">{pct}%{!compact && nativePct !== undefined ? ` · native ${nativePct}%` : ""}</span>
    </span>
  );
}

function SessionStatus({ client, node, id, detailed = false }: { client: Client; node: string; id: string; detailed?: boolean }) {
  const now = useNow(client);
  const store = client.store;
  const nv = store.nodes.get(node);
  const entry = nv?.endpoints.find((e) => e.descriptor.id === id);
  if (!nv || !entry) return <span class="mc-status" data-session-status={detailed ? undefined : "gone"}>no longer reported</span>;
  const stale = nodeIsStale(store, nv);
  const reading = endpointStatus(entry, nv, stale, store.nowServerMs(now) / 1000);
  const full = describeStatus(reading, store.nowServerMs(now));
  const text = detailed ? full : reading.label;
  return (
    <span class={`mc-status mc-status-${reading.status}`} data-session-status={detailed ? undefined : reading.status} title={stale ? `Lost contact: ${full}` : full}>
      {stale ? `Lost contact: ${text}` : text}
    </span>
  );
}

function Avatar({ name }: { name: string }) {
  const hue = [...name].reduce((n, ch) => (n * 31 + ch.charCodeAt(0)) % 360, 0);
  return <span class="mc-avatar" aria-hidden="true" style={{ "--hue": hue }}>
    {name.split(/[-. @]+/).slice(0,2).map(s => s[0]).join("").toUpperCase()}
  </span>;
}

function Icon({ d }: { d: string }) {
  return <svg aria-hidden="true" width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"><path d={d}/></svg>;
}

function RequestSummary({ client, waiting, atAddress }: { client: Client; waiting: number; atAddress: number }) {
  const { complete, unread } = requestCoverage(client);
  if (waiting > 0) return <span class="mc-req-summary" data-requests="waiting">
    {waiting} {client.viewer ? "waiting" : "needs you"}{complete ? "" : " · Partial coverage"}
  </span>;
  if (atAddress > 0) {
    return (
      <p class="mc-req-summary" data-requests="at-address">
        No verified requests · {atAddress} session{atAddress === 1 ? "" : "s"} with a request at this address
        {complete ? "" : " · not every host was read"}
      </p>
    );
  }
  if (complete) return <p class="mc-req-summary" data-requests="none">Nobody is waiting on you.</p>;
  return (
    <details class="mc-req-summary" data-requests="incomplete">
      <summary>No verified requests</summary>
      <p class="mc-muted">Not every host was read, so this does not mean nobody is waiting. Not read: {unread.join("; ")}.</p>
    </details>
  );
}

function dotTooltip(reading: StatusReading, serverNowMs: number): string {
  const head = reading.label ? reading.label[0].toUpperCase() + reading.label.slice(1) : reading.status;
  if (reading.detail) return `${head} · ${reading.detail}`;
  if (reading.verifiedAt !== undefined) {
    return `${head} · verified ${formatAgeMs(serverNowMs - reading.verifiedAt)} ago`;
  }
  return head;
}

function SessionRow({ client, c, waiting, atAddress, selected, inactive, serverNowMs }: {
  client: Client; c: Conversation; waiting: Set<string>; atAddress: Set<string>; selected: string | null; inactive: boolean; serverNowMs: number;
}) {
  const tip = dotTooltip(c.status, serverNowMs);
  const card = sessionCardLines(c.entry.descriptor, serverNowMs);
  return (
    <li>
      <a href={formatHash(c)} class="mc-session" data-session={c.key} data-inactive-session={inactive ? "" : undefined}
        aria-current={c.key === selected ? "true" : undefined}>
        <span class={`mc-dot mc-dot-${c.status.status}`} role="img" aria-label={tip} title={tip} />
        <Avatar name={c.name} />
        <span class="mc-session-name" title={c.id}>{c.name}</span>
        {c.entry.descriptor.label_source ? <span class="mc-session-sub mc-address">{c.id}</span> : null}
        {waiting.has(c.key)
          ? <span class="mc-needs" data-needs-you>{client.viewer ? "waiting" : "needs you"}</span>
          : atAddress.has(c.key) ? <span class="mc-at-address" data-at-address>request at this address</span>
          : <span class="mc-session-badge" data-activity-badge>{c.status.label}</span>}
        {card.repoBranch || card.pr ? (
          <span class="mc-session-sub" data-session-context>
            {card.repoBranch}
            {card.pr ? <>{card.repoBranch ? " " : ""}<span class="mc-pr-badge">PR #{card.pr}</span></> : null}
          </span>
        ) : null}
        <span class="mc-session-sub" data-session-meta>
          {card.details || c.harness}{inactive ? " · " + c.host : ""}{inactive ? ` · ${c.status.label}` : ""}
        </span>
        <ContextOccupancyMeter occ={contextOccupancyFor(client.store, c)} compact />
      </a>
    </li>
  );
}

function Picker({ client, conversations, waiting, atAddress, pinned, selected, host, onHost, drawerOpen }: {
  client: Client; conversations: Conversation[]; waiting: Set<string>; atAddress: Set<string>; pinned: Set<string>;
  selected: string | null; host: string; onHost: (h: string) => void; drawerOpen: boolean;
}) {
  // Tab memory only: the inactive line starts folded in every new tab.
  const [showInactive, setShowInactive] = useState(false);
  const [showLegend, setShowLegend] = useState(false);
  const hosts = [...new Map(conversations.map((c) => [hostGroup(c.node).key, hostGroup(c.node).label])).entries()]
    .sort((a, b) => a[1].localeCompare(b[1]));
  const shown = conversations.filter((c) => host === "" || hostGroup(c.node).key === host);
  const serverNowMs = client.store.nowServerMs(Date.now());
  const { active, inactive } = pickerGroups(client.store, shown);
  // The open session stays in view under a folded line.
  const loose = showInactive ? [] : inactive.filter((c) => c.key === selected || pinned.has(c.key));
  const row = (c: Conversation, off: boolean) => (
    <SessionRow key={c.key} client={client} c={c} waiting={waiting} atAddress={atAddress} selected={selected} inactive={off} serverNowMs={serverNowMs} />
  );
  return (
    <nav class="mc-picker" aria-label="Sessions" data-drawer-closed={drawerOpen ? undefined : ""}>
      <div class="mc-picker-head">
        <RequestSummary client={client} waiting={waiting.size} atAddress={atAddress.size} />
        <button
          type="button"
          class="mc-legend-toggle"
          data-legend-toggle
          title="Status dot key"
          aria-label="Status dot key"
          aria-expanded={showLegend}
          onClick={() => setShowLegend(!showLegend)}
        >?</button>
      </div>
      {showLegend ? (
        <ul class="mc-legend" data-status-legend aria-label="Status dot key">
          <li><span class="mc-dot mc-dot-running" aria-hidden="true" /><span>Running or background</span></li>
          <li><span class="mc-dot mc-dot-needs_human" aria-hidden="true" /><span>Needs you</span></li>
          <li><span class="mc-dot mc-dot-idle" aria-hidden="true" /><span>Idle (reported idle)</span></li>
          <li><span class="mc-dot mc-dot-unknown" aria-hidden="true" /><span>Unknown / no activity (hollow: offline)</span></li>
        </ul>
      ) : null}
      <label class="mc-host">
        <span>Host</span>
        <select data-host-select value={host} onChange={(e) => onHost((e.currentTarget as HTMLSelectElement).value)}>
          <option value="">All hosts</option>
          {hosts.map(([k, label]) => <option key={k} value={k}>{label}</option>)}
        </select>
      </label>
      <ul class="mc-sessions" data-active-sessions>
        {[...new Set(active.map(c => c.node))].map(node => <li key={node}>
          <a class="mc-host-title" href={nodeHash(node)}>{node}</a>
          <ul class="mc-sessions">{active.filter(c => c.node === node).map(c => row(c, false))}</ul>
        </li>)}
        {shown.length === 0 ? (
          <li class="mc-muted">
            {host
              ? "No sessions on this host are visible to your sign-in. Choose All hosts or check your grant."
              : "No sessions are visible yet. Wait for a node to report or check your sign-in's grant."}
          </li>
        ) : active.length === 0 ? (
          <li class="mc-muted" data-no-active>
            No active sessions{host ? " on this host" : ""} right now. Check inactive sessions below or switch hosts.
          </li>
        ) : null}
      </ul>
      <details><summary>Nodes</summary><ul>
        {[...client.store.nodes.keys()].map((node) => <li key={node}><a href={nodeHash(node)}>{node}</a></li>)}
      </ul></details>
      {inactive.length > 0 ? (
        <button type="button" class="mc-inactive-toggle" data-inactive-toggle aria-expanded={showInactive}
          onClick={() => setShowInactive(!showInactive)}>
          {inactive.length} inactive ({showInactive ? "hide" : "show"})
        </button>
      ) : null}
      {showInactive ? <ul class="mc-sessions" data-inactive-sessions>{inactive.map((c) => row(c, true))}</ul> : null}
      {loose.length ? <ul class="mc-sessions" data-inactive-sessions>{loose.map((c) => row(c, true))}</ul> : null}
    </nav>
  );
}

/** "history": read-only rows at the address that no generation binding ties to this conversation. */
type Scope = "history" | "bound";

type ReadingRow = ChannelMessageRow & { parent?: string; localSendAlias?: string; projectedReply?: boolean };

type FoldRowEntry = { row: ReadingRow; text: Extract<RowText, { kind: "none" | "pending" }> };

type Item =
  | { kind: "msg"; scope: Scope; row: ReadingRow; text: RowText }
  | { kind: "outgoing"; scope: "bound"; key: string; order: DisplayKey; send: SendState; alias?: string }
  | { kind: "fold"; scope: Scope; key: string; rows: FoldRowEntry[] }
  | { kind: "section"; scope: Scope; key: string; label: string }
  | { kind: "tx"; scope: "bound"; key: string; ev: HarnessEvent | HarnessLiveDisplay; order: DisplayKey };

type ToolRow = Extract<Item, { kind: "tx" }>;
type ToolBlock = { kind: "tools"; key: string; rows: ToolRow[] };

function groupToolRows(items: Item[]): (Item | ToolBlock)[] {
  const rows: (Item | ToolBlock)[] = [];
  for (const item of items) {
    if (item.kind !== "tx" || (item.ev.kind !== "tool_call" && item.ev.kind !== "tool_result")) {
      rows.push(item);
      continue;
    }
    const block = rows.at(-1);
    const previous = block?.kind === "tools" ? block.rows.at(-1) : undefined;
    if (block?.kind === "tools" && previous?.order[2] === item.order[2] && previous.order[3] + 1 === item.order[3]) {
      block.rows.push(item);
    } else {
      rows.push({ kind: "tools", key: `tools:${item.key}`, rows: [item] });
    }
  }
  return rows;
}

function ToolBlockRow({ block }: { block: ToolBlock }) {
  const calls = block.rows.filter((row) => row.ev.kind === "tool_call").length;
  const count = calls || block.rows.length;
  const kind = calls ? "tool call" : "tool result";
  const names = [...new Set(block.rows.flatMap(({ ev }) =>
    ev.kind === "tool_call" ? [sanitize(ev.name)] : []))].slice(0, 2);
  return <li class="mc-tx mc-tool-block" data-tool-block>
    <details>
      <summary data-item={block.key}>{count} {kind}{count === 1 ? "" : "s"}{names.length ? ` · ${names.join(", ")}` : ""}</summary>
      <ol>{block.rows.map((row) => transcriptEvent(row.ev, row.order[3], row.key))}</ol>
    </details>
  </li>;
}

function displayKey(item: Exclude<Item, { kind: "section" }>): DisplayKey {
  if (item.kind === "tx" || item.kind === "outgoing") return item.order;
  const row = item.kind === "msg" ? item.row : item.rows[0].row;
  return channelDisplayKey(row);
}

/** Rows with text stay in the reading stream; each non-text run with at least one settled reason
 * folds into one line so transient pending reads never split a fold. */
function coalesceTransportRows(rows: ReadingRow[], text: Map<string, RowText>): ReadingRow[] {
  const replies = new Map<string, ReadingRow[]>();
  for (const row of rows) {
    if (row.reply_id === undefined || !row.pushed_id) continue;
    const group = replies.get(row.pushed_id);
    if (group) group.push(row);
    else replies.set(row.pushed_id, [row]);
  }
  const consumed = new Set<string>();
  const merged = rows.map((row) => {
    if (row.reply_id !== undefined || !row.message_id || !row.from || !row.to ||
        row.from === "other node" || row.to === "other node") return row;
    const group = replies.get(row.message_id);
    const parent = group?.[0]?.message_id;
    if (!group || !parent) return row;
    const sources = new Set<string>();
    for (const reply of group) {
      if (reply.message_id !== parent || reply.from !== row.from || reply.to !== row.to ||
          consumed.has(reply.key) || reply.stages.some((stage) => sources.has(stage.node))) return row;
      for (const stage of reply.stages) sources.add(stage.node);
    }
    let combined = row;
    for (const reply of group) {
      consumed.add(reply.key);
      const plainText = text.get(row.key);
      const replyText = text.get(reply.key);
      if (replyText && (plainText?.kind === "none" ||
          (replyText.kind === "text" && plainText?.kind !== "text"))) text.set(row.key, replyText);
      combined = { ...combined, stages: mergeChannelMessageRows(combined, reply).stages };
    }
    return { ...combined, parent, projectedReply: true };
  });
  return merged.filter((row) => !consumed.has(row.key));
}

export function readingItems(
  rows: ReadingRow[],
  texts: RowText[],
  scope: Scope,
  filters: StreamFilters = DEFAULT_FILTERS,
): Item[] {
  const items: Item[] = [];
  let run: FoldRowEntry[] = [];
  const flush = () => {
    if (run.length === 0) return;
    if (!run.some((r) => r.text.kind === "none")) {
      for (const r of run) items.push({ kind: "msg", scope, row: r.row, text: r.text });
    } else if (filters.xmsgMeta) {
      items.push({ kind: "fold", scope, key: `fold:${scope}:${run[0].row.key}`, rows: run });
    }
    run = [];
  };
  rows.forEach((row, i) => {
    const text = texts[i];
    if (text.kind === "none" && filters.xmsgMeta) {
      run.push({ row, text });
      return;
    }
    const want = row.reply_id !== undefined ? filters.xmsgReply : filters.xmsgSend;
    if (!want) return;
    if (text.kind !== "pending") {
      flush();
      items.push({ kind: "msg", scope, row, text });
    } else {
      run.push({ row, text });
    }
  });
  flush();
  return items;
}

function signature(items: Item[], names: string): string {
  return names + "\n" + items.map((it) => it.kind === "fold"
    ? `${it.key}:${it.rows.map((r) => (r.text.kind === "none" ? r.text.why : "pending")).join(",")}`
    : it.kind === "section" ? `${it.key}:${it.label}`
    : it.kind === "outgoing" ? `${it.key}:${it.send.stage}:${it.send.code ?? ""}`
    : it.kind === "tx" ? `${it.key}:${it.ev.kind}`
    : `${it.row.key}:${it.row.outgoing?.actor?.key ?? ""}:${it.row.outgoing?.actor?.name ?? ""}:${it.row.outgoing?.mine ?? ""}:${it.row.projectedReply ?? false}:${it.text.kind}:${it.text.kind === "text" ? it.text.text.length : it.text.kind === "none" ? it.text.why : ""}`).join("|");
}

interface ListProps {
  exchange: string | null;
  canBatch: boolean;
  watermark: number;
  arrival: (key: string) => number;
  liveOffset?: number;
  items: Item[];
  sig: string;
  place: Place;
  names: (address: string | undefined) => ResolvedAddressName;
  serverNow: number;
  folds: Map<string, boolean>;
  onWant: (job: FetchJob) => void;
  onPlace: () => void;
  onEarlier?: () => void;
  earlier?: ComponentChildren;
  after?: ComponentChildren;
  requestShortcut?: ComponentChildren;
  live?: boolean;
  rawTrace?: boolean;
}

function textOffset(container: Element, node: Node, offset: number): number {
  const r = document.createRange();
  r.selectNodeContents(container);
  r.setEnd(node, offset);
  return r.toString().length;
}

function pointAt(container: Element, offset: number): [Node, number] {
  const walker = document.createTreeWalker(container, NodeFilter.SHOW_TEXT);
  let left = offset;
  let last: Node = container;
  for (let n = walker.nextNode(); n; n = walker.nextNode()) {
    const len = n.textContent?.length ?? 0;
    if (left <= len) return [n, left];
    left -= len;
    last = n;
  }
  return [last, last.textContent?.length ?? 0];
}

/**
 * The reading stream. A class component for getSnapshotBeforeUpdate: before any update it notes
 * the first row in view, and after it puts that row back where it was (or keeps the bottom pinned).
 */
interface ReadingState {
  newEntry: string | null;
  count: number;
  away: boolean;
  last: boolean;
}

export class MessageList extends Component<ListProps, ReadingState> {
  state: ReadingState = { newEntry: null, count: 0, away: false, last: false };
  private saved?: Place;
  private followKey: string | null = null;
  private pendingSendPin: string | null = null;
  private previousTop = 0;
  private box: HTMLElement | null = null;
  private observer: IntersectionObserver | null = null;
  private resizeObserver: ResizeObserver | null = null;
  private pinnedRows = new Set<Element>();
  private jobs = new Map<Element, FetchJob>();
  private restoring = true;
  private pinAnchor = true;
  private restoringAnchor: { row: string; offset: number } | null = null;
  private adjusting = false;
  private adjustingTop: number | null = null;
  private adjustingFrame = 0;
  private unmounted = false;
  private onSelection = () => this.recordSelection();
  private onScroll = () => this.recordAnchor();
  private onReaderInput = () => { this.adjusting = false; this.restoring = false; this.pinAnchor = false; this.pendingSendPin = null; this.syncPinnedRows(); };

  shouldComponentUpdate(next: ListProps, state: ReadingState): boolean {
    return next.sig !== this.props.sig || state.newEntry !== this.state.newEntry ||
      state.count !== this.state.count || state.away !== this.state.away || state.last !== this.state.last;
  }

  componentDidMount(): void {
    this.observer = new IntersectionObserver((entries) => {
      for (const e of entries) {
        const job = e.isIntersecting ? this.jobs.get(e.target) : undefined;
        if (job) this.props.onWant(job);
      }
    }, { root: this.box });
    const items = this.box?.querySelector(".mc-items");
    const notices = this.box?.querySelector("[data-stream-notices]");
    if (typeof ResizeObserver !== "undefined" && items) {
      this.resizeObserver = new ResizeObserver((entries) => {
        if (this.pendingSendPin && this.rowForKey(this.pendingSendPin)?.hasAttribute("data-outgoing-send")) {
          this.followKey = this.pendingSendPin;
          this.scrollToAnchor(null);
        } else {
          this.pendingSendPin = null;
          if (!this.props.place.anchor && !this.state.away && !this.restoring) {
            if (this.box && this.box.scrollTop < this.previousTop) this.recordAnchor();
            else this.scrollToAnchor(null);
          } else this.repinAnchor(entries.some((entry) => entry.target === notices || entry.target === this.box));
        }
      });
      this.resizeObserver.observe(items);
      if (notices) this.resizeObserver.observe(notices);
      if (this.box) this.resizeObserver.observe(this.box);
    }
    document.fonts?.ready.then(() => { if (!this.unmounted) this.repinAnchor(); });
    document.addEventListener("selectionchange", this.onSelection);
    this.box?.addEventListener("scroll", this.onScroll, { passive: true });
    // The reader's own scroll ends a restore still waiting for text: never fight their hand.
    for (const ev of ["wheel", "touchstart", "keydown", "mousedown"]) {
      this.box?.addEventListener(ev, this.onReaderInput, { passive: true });
    }
    const place = this.props.place;
    if (place.anchor || place.selection) {
      this.saved = { ...place, draft: "" };
      place.anchor = place.selection = null;
      this.setState({ last: true });
    }
    if (this.props.exchange) {
      const target = this.rowForKey(this.props.exchange);
      if (target) {
        target.tabIndex = -1;
        target.focus({ preventScroll: true });
        this.restoringAnchor = place.anchor = { row: this.props.exchange, offset: 20 };
      }
    }
    this.restore();
    this.observePending();
    this.syncPinnedRows();
  }

  componentWillUnmount(): void {
    this.unmounted = true;
    cancelAnimationFrame(this.adjustingFrame);
    this.observer?.disconnect();
    this.resizeObserver?.disconnect();
    document.removeEventListener("selectionchange", this.onSelection);
    this.box?.removeEventListener("scroll", this.onScroll);
    for (const ev of ["wheel", "touchstart", "keydown", "mousedown"]) this.box?.removeEventListener(ev, this.onReaderInput);
  }

  getSnapshotBeforeUpdate(): { row: string; offset: number; fallbacks: string[] } | null {
    if (this.restoring) return this.props.place.anchor ? { ...this.props.place.anchor, fallbacks: [] } : null;
    const anchor = this.box && this.box.scrollTop === this.previousTop
      ? this.props.place.anchor
      : this.anchorNow();
    if (!anchor || !this.box) return null;
    const all = [...this.box.querySelectorAll<HTMLElement>("[data-item]")].map((e) => e.dataset.item!).filter(Boolean);
    const idx = all.indexOf(anchor.row);
    const fallbacks = idx >= 0
      ? [...all.slice(idx + 1), ...all.slice(0, idx).reverse()]
      : all;
    return { ...anchor, fallbacks };
  }

  componentDidUpdate(previous: ListProps, _s: unknown, anchor: { row: string; offset: number; fallbacks: string[] } | null): void {
    const key = (item: Item) => item.kind === "msg" ? item.row.key : item.key;
    let arrival: string | null = null;
    let count = 0;
    let submitted: string | null = null;
    if (previous.sig !== this.props.sig) {
      const oldKeys = new Set(previous.items.map(key));

      for (const item of this.props.items) {
        if (oldKeys.has(key(item))) continue;
        if (item.kind === "outgoing") submitted = item.key;
        if (
          item.kind === "outgoing" ||
          item.kind === "tx" && item.order[3] > (previous.liveOffset ?? Infinity) && this.props.live ||
          item.kind === "msg" && item.scope === "bound" && this.props.arrival(item.row.key) > previous.watermark
        ) { arrival = key(item); count++; }
      }
    }
    if (submitted && !anchor) {
      this.restoring = false;
      this.pinAnchor = false;
      this.followKey = submitted;
      this.pendingSendPin = submitted;
      this.scrollToAnchor(null);
    } else if (this.restoring) this.restore();
    else if (anchor) {
      if (this.box && !this.rowForKey(anchor.row)) {
        const fb = anchor.fallbacks.find((row) => this.rowForKey(row));
        if (fb) this.scrollToAnchor({ row: fb, offset: 0 });
      } else {
        this.scrollToAnchor(anchor);
      }
    } else {
      if (arrival) this.followKey = arrival;
      else if (!previous.items.some((item) => item.kind === "tx") &&
        this.props.items.some((item) => item.kind === "tx")) this.followKey = null;
      this.scrollToAnchor(null);
    }
    if (anchor && (!this.pinAnchor || !this.props.place.anchor) && !this.restoring) this.props.place.anchor = this.anchorNow();
    if (arrival && anchor && arrival !== this.state.newEntry) this.setState({ newEntry: arrival, count: this.state.count + count, away: true });
    this.previousTop = this.box?.scrollTop ?? 0;
    this.observePending();
    this.syncPinnedRows();
  }

  private rowForKey(key: string): HTMLElement | null | undefined {
    const row = this.box?.querySelector<HTMLElement>(`[data-item="${CSS.escape(key)}"]`);
    if (!row && key.startsWith("tools:")) return this.rowForKey(key.slice("tools:".length));
    const block = row?.closest<HTMLDetailsElement>("[data-tool-block] > details");
    return block && !block.open ? block.querySelector("summary") : row;
  }

  private followTop(box: HTMLElement): number {
    const limit = box.scrollHeight - box.clientHeight;
    if (box.querySelector("[data-requests-pane]")) return limit;
    const row = this.followKey && this.rowForKey(this.followKey);
    const outgoingText = row && row.hasAttribute("data-outgoing-send") ? row.querySelector(".mc-text") : null;
    if (!row || !outgoingText && row === row.parentElement?.lastElementChild) return limit;
    const bottom = (outgoingText ?? row).getBoundingClientRect().bottom;
    return Math.max(0, Math.min(limit, box.scrollTop + bottom - box.getBoundingClientRect().bottom));
  }

  /** The first row whose bottom is in view, or null when the reader is at the bottom. */
  private anchorNow(): { row: string; offset: number } | null {
    const box = this.box;
    if (!box) return null;
    if (box.scrollHeight - box.scrollTop - box.clientHeight < 4 || Math.abs(box.scrollTop - this.followTop(box)) < 4) return null;
    const top = box.getBoundingClientRect().top;
    for (const el of box.querySelectorAll<HTMLElement>("[data-item]:not([data-section])")) {
      const r = el.getBoundingClientRect();
      if (r.bottom > top) return { row: el.dataset.item!, offset: r.top - top };
    }
    return null;
  }

  /** Puts the anchor row back; true once it and every row in view have their final height. */
  private scrollToAnchor(anchor: { row: string; offset: number } | null): boolean {
    const box = this.box;
    if (!box) return false;
    if (!anchor) {
      box.scrollTop = this.followTop(box);
      this.previousTop = box.scrollTop;
      return true;
    }
    const el = this.rowForKey(anchor.row);
    if (!el) return false;
    const delta = el.getBoundingClientRect().top - box.getBoundingClientRect().top - anchor.offset;
    // Round the correction symmetrically so WebKit cannot lose a pixel to truncation on every reconnect.
    const pixels = Math.sign(delta) * Math.round(Math.abs(delta));
    if (pixels) {
      this.adjusting = true;
      cancelAnimationFrame(this.adjustingFrame);
      box.scrollTop += pixels;
      this.adjustingTop = box.scrollTop;
      this.adjustingFrame = requestAnimationFrame(() => { this.adjusting = false; this.adjustingTop = null; });
    }
    if (el.hasAttribute("data-pending")) return false;
    const view = box.getBoundingClientRect();
    return ![...box.querySelectorAll("[data-pending]")].some((p) => {
      const r = p.getBoundingClientRect();
      return r.bottom > view.top && r.top < view.bottom;
    });
  }

  /** Puts back the kept place once its rows (and their text) are on screen. */
  private restore(): void {
    const place = this.props.place;
    this.adjusting = true;
    cancelAnimationFrame(this.adjustingFrame);
    const placed = this.scrollToAnchor(place.anchor);
    this.adjustingTop = this.box?.scrollTop ?? null;
    const sel = place.selection;
    let selected = sel === null;
    if (sel && this.box) {
      const a = this.box.querySelector(`[data-text="${CSS.escape(sel.anchorRow)}"]`);
      const f = this.box.querySelector(`[data-text="${CSS.escape(sel.focusRow)}"]`);
      if (a && f) {
        const [an, ao] = pointAt(a, sel.anchorOffset);
        const [fn, fo] = pointAt(f, sel.focusOffset);
        window.getSelection()?.setBaseAndExtent(an, ao, fn, fo);
        selected = true;
      }
    }
    if (placed && selected) this.restoring = false;
    this.adjustingFrame = requestAnimationFrame(() => { this.adjusting = false; this.adjustingTop = null; });
  }

  private syncPinnedRows(): void {
    const observer = this.resizeObserver;
    if (!observer) return;
    const anchor = this.pinAnchor && this.restoringAnchor
      ? this.rowForKey(this.restoringAnchor.row)?.closest(".mc-items > li") ?? null
      : null;
    if (!anchor && !this.pinnedRows.size) return;
    // Reflow above the anchor can move it even when the list's total height stays fixed.
    const rows = new Set<Element>();
    for (let row = anchor; row; row = row.previousElementSibling) rows.add(row);
    for (const row of this.pinnedRows) {
      if (!rows.has(row)) observer.unobserve(row);
    }
    for (const row of rows) {
      if (!this.pinnedRows.has(row)) observer.observe(row, { box: "border-box" });
    }
    this.pinnedRows = rows;
  }

  private repinAnchor(noticeResized = false): void {
    if ((!this.pinAnchor && !noticeResized) || !this.props.place.anchor) return;
    this.adjusting = true;
    cancelAnimationFrame(this.adjustingFrame);
    this.scrollToAnchor(this.pinAnchor ? this.restoringAnchor ?? this.props.place.anchor : this.props.place.anchor);
    this.adjustingTop = this.box?.scrollTop ?? null;
    this.adjustingFrame = requestAnimationFrame(() => { this.adjusting = false; this.adjustingTop = null; });
  }

  private recordAnchor(): void {
    if (this.restoring || (this.adjusting && this.box?.scrollTop === this.adjustingTop)) return;
    const top = this.box?.scrollTop ?? 0;
    // Layout can grow between a follow write and its queued scroll event.
    if (top === this.previousTop && !this.props.place.anchor) return;
    const up = top < this.previousTop;
    this.previousTop = top;
    this.props.place.anchor = this.anchorNow();
    if (this.props.place.anchor) {
      this.followKey = null;
      if (!this.state.away) this.setState({ away: true });
    } else if (this.state.away) this.setState({ newEntry: null, count: 0, away: false });
    if (up && !this.pinAnchor && top <= Math.max(32, this.box?.clientHeight ?? 0)) this.props.onEarlier?.();
    this.props.onPlace();
  }

  private recordSelection(): void {
    const s = window.getSelection();
    const box = this.box;
    if (!s || !box || s.rangeCount === 0 || !s.anchorNode || !s.focusNode) return;
    if (!box.contains(s.anchorNode) || !box.contains(s.focusNode)) return;
    if (this.restoring) return;
    const a = (s.anchorNode instanceof Element ? s.anchorNode : s.anchorNode.parentElement)?.closest("[data-text]");
    const f = (s.focusNode instanceof Element ? s.focusNode : s.focusNode.parentElement)?.closest("[data-text]");
    this.props.place.selection = s.isCollapsed || !a || !f ? null : {
      anchorRow: (a as HTMLElement).dataset.text!, anchorOffset: textOffset(a, s.anchorNode, s.anchorOffset),
      focusRow: (f as HTMLElement).dataset.text!, focusOffset: textOffset(f, s.focusNode, s.focusOffset),
    };
    this.props.onPlace();
  }

  private observePending(): void {
    if (!this.observer || !this.box) return;
    this.observer.disconnect();
    this.jobs.clear();
    for (const el of this.box.querySelectorAll<HTMLElement>("[data-pending]")) {
      const it = this.props.items.find((i) => i.kind === "msg" && i.row.key === el.dataset.item);
      if (it?.kind === "msg" && it.text.kind === "pending") {
        this.jobs.set(el, it.text.job);
        this.observer.observe(el);
      }
    }
    for (const el of this.box.querySelectorAll<HTMLElement>("[data-fold]")) {
      const it = this.props.items.find((i) => i.kind === "fold" && i.key === el.dataset.item);
      if (it?.kind === "fold") {
        for (const child of el.querySelectorAll<HTMLElement>("[data-fold-pending]")) {
          const text = it.rows[Number(child.dataset.foldPending)].text;
          if (text.kind === "pending") {
            this.jobs.set(child, text.job);
            this.observer.observe(child);
          }
        }
      }
    }
  }

  render({ items, names, serverNow, folds, onWant, earlier, after, requestShortcut, live, rawTrace = false }: ListProps) {
    const parents = new Map(items.flatMap(i => i.kind === "msg" && i.row.reply_id === undefined &&
      i.row.message_id && i.text.kind === "text" ? [[i.row.message_id, i.text.text.slice(0, 100)] as const] : []));
    return (
      <div class={`mc-stream${live ? " mc-live-transcript" : ""}`} ref={(el) => { this.box = el as HTMLElement | null; }} tabIndex={0}
        aria-label="Session timeline" data-stream>
        <div data-stream-notices>{earlier}</div>
        <div class="mc-new-entries">
          {requestShortcut}
          {this.state.last && this.saved && (!this.saved.anchor || items.some(i =>
            (i.kind === "msg" ? i.row.key : i.key) === this.saved?.anchor?.row)) ?
            <button type="button" class="mc-btn" onClick={() => {
              const place = this.props.place;
              place.anchor = this.saved!.anchor;
              place.selection = this.saved!.selection;
              this.restoringAnchor = place.anchor;
              this.pinAnchor = this.restoring = true;
              this.setState({ last: false, away: !!place.anchor });
              this.restore();
              this.props.onPlace();
            }}>Jump to last read</button> : null}
          {this.state.away ? <button type="button" class="mc-btn mc-btn-go" onClick={() => {
            this.followKey = this.state.newEntry;
            this.scrollToAnchor(null);
            this.props.place.anchor = null;
            this.pinAnchor = this.restoring = false;
            this.setState({ newEntry: null, count: 0, away: false });
            this.props.onPlace();
          }}>Jump to live{this.state.count ? ` · ${this.state.count} new` : ""}</button> : null}
        </div>
        <ol class="mc-items" aria-live="polite" aria-relevant="additions" data-transcript-events={items.some((item) => item.kind === "tx") ? "" : undefined}>
          {(rawTrace ? items : groupToolRows(items)).map((it, index, turns) => it.kind === "tools"
            ? <ToolBlockRow key={it.key} block={it} />
            : it.kind === "msg"
            ? <MessageRow key={it.row.key} parents={parents} previous={turns[index - 1]} canBatch={this.props.canBatch} scope={it.scope} row={it.row} text={it.text} names={names} serverNow={serverNow} onWant={onWant} />
            : it.kind === "section"
              ? <li key={it.key} class={`mc-section mc-section-${it.scope}`} data-item={it.key} data-section={it.scope}>{it.label}</li>
              : it.kind === "tx"
                ? transcriptEvent(it.ev, it.order[3], it.key)
                : it.kind === "outgoing"
                  ? <li key={it.key} data-item={it.key} data-outgoing-send={it.send.stage} data-lane="xmsg" class="mc-msg mc-outgoing">
                      <strong>{it.alias ? `You · ${it.alias}` : "You · Mission Control"}</strong>
                      <p class="mc-text"><MessageText text={it.send.text} /></p>
                      <p role="status">{sendBusy(it.send.stage) ? "Sending"
                        : it.send.stage === "sent" ? "Sent"
                        : it.send.stage === "unknown" ? "Outcome unknown"
                        : `Refused · ${sendText(it.send)}`}</p>
                    </li>
                  : <FoldRow key={it.key} item={it} names={names} serverNow={serverNow} folds={folds} />)}
        </ol>
        {after}
      </div>
    );
  }
}

function missionControlSender(row: ChannelMessageRow): boolean {
  return row.reply_id === undefined && /^(?:svc:)?mission-control@/.test(row.from ?? "");
}

function MessageText({ text }: { text: string }) {
  return <>{messageTextParts(text).map((part) => part.href
    ? <a href={part.href} target="_blank" rel="noopener noreferrer">{part.text}</a>
    : part.text)}</>;
}

function MessageRow({ scope, row, text, names, serverNow, onWant, previous, parents, canBatch }: {
  canBatch: boolean;
  previous?: Item | ToolBlock; parents: Map<string, string>;
  scope: Scope; row: ReadingRow; text: RowText; names: (a: string | undefined) => ResolvedAddressName; serverNow: number;
  onWant: (job: FetchJob) => void;
}) {
  const loading = text.kind === "pending" && (!text.job.receipt || canBatch);
  const parent = row.parent ?? (row.reply_id !== undefined ? row.message_id : undefined);
  const at = row.first_at * 1000;
  const from = names(row.from);
  const to = names(row.to);
  const actor = row.outgoing?.actor;
  const isOutgoing = !!row.outgoing || missionControlSender(row);
  const alias = actor?.name ?? row.localSendAlias;
  const label = row.outgoing?.mine
    ? (alias ? `You · ${alias}` : "You · Mission Control")
    : actor?.name ?? "via Mission Control";
  const hue = actor ? Number.parseInt(actor.key.slice(0, 8), 16) % 360 : undefined;
  return (
    <li class={`mc-msg${isOutgoing ? " mc-outgoing" : ""}${(row.reply_id !== undefined || row.projectedReply) ? " mc-reply" : ""}${loading ? " mc-pending" : ""}`}
      data-outgoing-actor={actor?.key} style={hue === undefined ? undefined : { "--mc-actor-hue": hue }}
      data-item={row.key} data-lane="xmsg" data-scope={scope} data-pending={loading ? "" : undefined}
      aria-busy={loading ? "true" : undefined}>
      {previous?.kind === "msg" && previous.scope === scope && previous.row.from === row.from &&
        previous.row.to === row.to && !isOutgoing && !previous.row.outgoing ? null :
        <div class="mc-msg-head">
          <Avatar name={isOutgoing ? label : from.text} />
          <span class="mc-who" title={from.title}>{isOutgoing ? label : from.text}</span>
          <span class="mc-sr"> to <span title={to.title}>{to.text}</span> · {scope === "history" ? "address history" : "live"}</span>
          <time class="mc-time" dateTime={new Date(at).toISOString()}>{formatWhen(at, serverNow)}</time>
        </div>}
        {parent ? <button class="mc-jump" type="button" aria-label="Jump to original message" onClick={(e) => {
          const box = e.currentTarget.closest("[data-stream]")!;
          const target = box.querySelector<HTMLElement>(`[data-item="${CSS.escape("msg:" + parent + ":")}"]`);
          if (!target) {
            e.currentTarget.textContent = "Original outside this view";
            return;
          }
          target.tabIndex = -1;
          target.focus({ preventScroll: true });
          target.scrollIntoView({ block: "center" });
        }}>{parents.get(parent) ?? "View original"}</button> : null}
      {text.kind === "none" ? <small class="mc-muted" data-missing-body>{plainWhy(text.why)}</small> : null}
      {text.kind === "pending" ? <small class="mc-muted" data-event-kind={row.stages[0]?.kind}>
        {row.stages[0]?.kind.replaceAll("_", " ")} · {loading ? "Loading text…" : "Recipient text unavailable"}
      </small> : null}
      {text.kind === "text"
        ? <p class="mc-text" data-text={row.key}><MessageText text={text.text} />{text.recipientCopy ? <em class="mc-muted"> (recipient copy)</em> : null}{text.truncated ? <em class="mc-muted"> (truncated at the text limit)</em> : null}</p>
        : text.kind === "deferred" || text.kind === "unsupported" ? <>
          {text.kind === "unsupported" ? <span class="mc-muted">This node does not support batched text. </span> : null}
          <button type="button" onClick={() => onWant(text.job)}>Load text</button>
        </> : null}
    </li>
  );
}

function FoldRow({ item, names, serverNow, folds }: {
  item: Extract<Item, { kind: "fold" }>; names: (a: string | undefined) => ResolvedAddressName; serverNow: number;
  folds: Map<string, boolean>;
}) {
  const noneRows = item.rows.flatMap((r) => (r.text.kind === "none" ? [{ row: r.row, why: r.text.why }] : []));
  const n = noneRows.length;
  const pending = item.rows.length - n;
  const first = formatWhen(item.rows[0].row.first_at * 1000, serverNow);
  const last = formatWhen(item.rows[item.rows.length - 1].row.first_at * 1000, serverNow);
  const whys = new Map<string, number>();
  for (const r of noneRows) whys.set(r.why, (whys.get(r.why) ?? 0) + 1);
  // The reason is on the line itself; mixed reasons are listed with their counts.
  const reason = whys.size === 1 ? plainWhy(noneRows[0].why)
    : [...whys].map(([why, count]) => `${plainWhy(why)} (${count})`).join("; ");
  return (
    <li class="mc-fold" data-item={item.key} data-lane="xmsg" data-fold={item.key} data-scope={item.scope}>
      <details open={folds.get(item.key) ?? false}
        onToggle={(e) => folds.set(item.key, (e.currentTarget as HTMLDetailsElement).open)}>
        <summary data-fold-reason>
          {n} message{n === 1 ? "" : "s"} without text: {reason}{pending > 0 ? ` (pending ${pending})` : ""} · {first === last ? first : `${first}–${last}`}
        </summary>
        <ul class="mc-fold-rows">
          {item.rows.map(({ row, text }, index) => {
            const from = names(row.from);
            const to = names(row.to);
            return (
              <li key={row.key} data-fold-pending={text.kind === "pending" ? index : undefined}><span title={from.title}>{from.text}</span> → <span title={to.title}>{to.text}</span> · {formatWhen(row.first_at * 1000, serverNow)}
                {row.reply_id !== undefined || row.projectedReply ? " · reply" : ""}{text.kind === "none" ? (whys.size > 1 ? ` · ${plainWhy(text.why)}` : "") : " · pending"}</li>
            );
          })}
        </ul>
      </details>
    </li>
  );
}

function resizeDraft(input: HTMLTextAreaElement): void {
  input.style.height = "auto";
  input.style.height = `${input.scrollHeight + 2}px`;
}

interface ComposerProps {
  place: Place;
  onPlace: () => void;
  name: string;
  client: Client;
  conv: Conversation;
}

/**
 * The draft: uncontrolled, and never re-rendered for its conversation, so no update rewrites what is
 * being typed. The send controls and outcome re-render on their own (SendBar).
 */
class Composer extends Component<ComposerProps> {
  private box: HTMLTextAreaElement | null = null;

  componentDidMount(): void {
    if (this.box) resizeDraft(this.box);
  }

  shouldComponentUpdate(next: ComposerProps): boolean {
    return next.place !== this.props.place || next.name !== this.props.name;
  }

  private submit = (e: Event) => {
    e.preventDefault();
    const text = this.box?.value.trim() ?? "";
    // The draft stays until a receipt confirms the send (SendBar clears it then).
    if (text) this.props.client.sendMessage(this.props.conv, text);
  };

  render({ place, onPlace, name, client, conv }: ComposerProps) {
    return (
      <form class="mc-composer" onSubmit={this.submit} data-composer>
        <label for="mc-draft" class="mc-sr">Message to {name}</label>
        <textarea id="mc-draft" data-draft rows={1} aria-describedby="mc-draft-help" placeholder={`Message to ${name}`} defaultValue={place.draft}
          ref={(el) => { this.box = el as HTMLTextAreaElement | null; }}
          onFocus={(e) => (e.currentTarget as HTMLTextAreaElement).closest("form")?.scrollIntoView({ block: "nearest" })}
          onKeyDown={(event) => submitComposerOnEnter(event, event.currentTarget.form?.querySelector<HTMLButtonElement>("[data-send]") ?? null)}
          onInput={(e) => { resizeDraft(e.currentTarget); place.draft = e.currentTarget.value; onPlace(); }} />
        <SendBar client={client} conv={conv} place={place} box={() => this.box} />
      </form>
    );
  }
}

const UNAVAILABLE = "Sending isn't available on this Mission Control";

const CANNOT_SEND: Record<string, string> = {
  viewer: "Observers cannot send messages.",
  offline: "Not connected: sending resumes once Mission Control admits this tab again. The draft stays here.",
  unavailable: `${UNAVAILABLE}: the server did not offer send to this sign-in.`,
  target: "Mission Control has no browser send for this session.",
  generation: "This session's generation changed; open its current conversation to send.",
};

/** Server refusal codes in plain words (what happened, why, and what the owner can do). */
const SEND_REFUSALS: Record<string, string> = {
  ambiguous: "several sessions share this label. Choose an address for a new message",
  unavailable: `${UNAVAILABLE} right now; try again shortly`,
  executor_busy: "executor busy, try again",
  executor_unreachable: `${UNAVAILABLE} right now because its sender could not be reached; wait for the host to reconnect or send from a terminal`,
  unattested: `${UNAVAILABLE} because it has no sender to attest the message; send from a terminal instead`,
  target_changed: "the session changed since this conversation was shown; open the current conversation and send again",
  not_found_or_denied: "this session was not found, or your sign-in's grant does not allow sending here; reopen the session or check your grant",
  forbidden: "this sign-in's grant may not send here; check your grant or send from a terminal",
  rate_limited: "too many commands were sent in a short time; wait a minute and try again",
  bad_message: "the server could not accept this message as formatted; edit your draft and try again",
};

/** Checks made here; nothing was committed when one fails. */
const SEND_NOT_SENT: Record<string, string> = {
  local_mismatch: "the server prepared something other than what you wrote; review your draft and try again",
  local_too_large: "the message is larger than this connection accepts; shorten your draft and try again",
  local_connection_lost: "the connection closed before the send was committed; wait for reconnection and try again",
};

/** Exactly where a send stands: committed is not settled, and only a receipt settles it. */
function sendText(s: SendState): string {
  if (s.code === "lookup_refused") return "Receipt lookup refused. Delivery remains unknown.";
  if (s.commitId && s.stage !== "refused") {
    const status = s.delivery === "delivered" ? "Sent" : s.delivery === "failed" ? "Delivery failed"
      : s.delivery === "gap" ? "Delivery record unavailable" : s.delivery === "queued" ? "Queued"
      : s.delivery === "pending" ? "Delivery pending" : "Delivery unknown";
    return `${status}. Message ${s.messageId}. Destination commit ${s.commitId}.`;
  }
  if (s.delivery === "gap" && s.stage === "unknown") return "Receipt unavailable. Check with the recipient before sending again.";
  switch (s.stage) {
    case "preparing": return "Sending: preparing; nothing is committed yet.";
    case "committing": return "Sending: committed, waiting for the receipt. Not settled.";
    case "sent": return `Sent: receipt for message ${s.messageId ?? "(no id reported)"}.`;
    case "refused": return s.code && SEND_NOT_SENT[s.code]
      ? `Not sent: ${SEND_NOT_SENT[s.code]}. The draft is kept.`
      : `Not sent: ${SEND_REFUSALS[s.code ?? ""] ?? "Mission Control refused this send; try again or send from a terminal"}. The draft is kept.`;
    default: return "Outcome unknown: Mission Control cannot confirm the effect. Check the conversation or the recipient before sending the same text again.";
  }
}

/** The send button and the send's outcome. Re-renders on its own; it never touches the draft except to clear it on a confirmed send. */
function SendBar({ client, conv, place, box }: { client: Client; conv: Conversation; place: Place; box: () => HTMLTextAreaElement | null }) {
  const [, setV] = useState(0);
  useEffect(() => client.on((c) => { if (c === "data") setV((v) => v + 1); }), [client]);
  const state = client.sendState(conv);
  useEffect(() => {
    const input = box();
    const change = () => setV((v) => v + 1);
    input?.addEventListener("input", change);
    return () => input?.removeEventListener("input", change);
  }, [place]);
  useEffect(() => {
    if (state?.stage !== "sent" || state.cleared) return;
    state.cleared = true;
    // Cleared only when the draft is still exactly what was sent; anything typed since stays.
    const el = box();
    if (el && el.value.trim() === state.text) {
      el.value = "";
      resizeDraft(el);
    }
    if (place.draft.trim() === state.text) place.draft = "";
  });
  const blocked = client.sendBlocked(conv);
  const origin = client.store.nodes.get(conv.node);
  const unconfirmed = blocked === null && origin &&
    (conv.entry.activity_stale || nodeIsStale(client.store, origin));
  const busy = sendBusy(state?.stage);
  const draft = box()?.value.trim();
  const sameUnknownDraft = (state?.stage === "unknown" && draft === state.text) || client.sendDraftUnsettled(conv, draft);
  return (
    <div class="mc-send">
      <button type="submit" class="mc-btn mc-btn-go" data-send disabled={blocked !== null || busy || sameUnknownDraft}>
        {busy ? "Sending…" : "Send"}
      </button>
      {state ? (
        <p class={`mc-send-state mc-send-${state.stage}`} role="status" aria-live="polite" aria-atomic="true" data-send-state={state.stage}
          data-send-code={state.code ?? ""} data-message-id={state.messageId ?? ""}>{sendText(state)}</p>
      ) : null}
      {!state && sameUnknownDraft ? <p role="status">The outcome of the previous send for this draft is unknown.</p> : null}
      {blocked !== null && !busy ? <p class="mc-muted mc-note" data-send-blocked={blocked}>{CANNOT_SEND[blocked]}</p> : null}
      {unconfirmed ? <p class="mc-muted mc-note" data-send-unconfirmed>Delivery unconfirmed. Contact with this session is stale.</p> : null}
      <p id="mc-draft-help" class="mc-sr">Enter sends · Shift+Enter adds a new line · Draft stays in this tab.</p>
    </div>
  );
}

/** Surface only a current inline decision whose card is outside the reading viewport. */
function RequestShortcut({ client, requests }: { client: Client; requests: PendingRequest[] }) {
  const ref = useRef<HTMLSpanElement>(null);
  const now = client.store.nowServerMs(useNow(client));
  const eligible = requests.flatMap((request) => {
    if (!request.decide || request.kind !== "decide" ||
        request.expiresAt === undefined || request.expiresAt <= now) return [];
    const d = request.decide;
    const decision = client.store.executorDecisions.get(decisionKey(d.node, d.session, d.generation, d.approvalRef));
    return decisionBusy(decision?.state) ? [] : [request.key];
  });
  const keys = JSON.stringify(eligible);
  const [offscreen, setOffscreen] = useState<string | undefined>(undefined);
  useLayoutEffect(() => {
    setOffscreen(undefined);
    const stream = ref.current?.closest("[data-stream]");
    if (!stream || eligible.length === 0) return;
    const outside = new Set<string>();
    const observer = new IntersectionObserver((entries) => {
      for (const entry of entries) {
        const key = entry.target.getAttribute("data-request");
        if (!key) continue;
        if (entry.isIntersecting) outside.delete(key);
        else outside.add(key);
      }
      setOffscreen(eligible.find((key) => outside.has(key)));
    }, { root: stream });
    for (const key of eligible) {
      const card = stream.querySelector(`[data-request="${CSS.escape(key)}"]`);
      if (card) observer.observe(card);
    }
    return () => observer.disconnect();
  }, [keys]);
  return <span ref={ref}>{offscreen && eligible.includes(offscreen) ? (
    <button type="button" class="mc-btn" onClick={() => {
      const card = ref.current?.closest("[data-stream]")?.querySelector<HTMLElement>(
        `[data-request="${CSS.escape(offscreen)}"]`);
      const review = card?.querySelector<HTMLDetailsElement>(".mc-req-review");
      if (!review) return;
      review.open = true;
      card?.scrollIntoView({ block: "nearest" });
      review.querySelector("summary")?.focus({ preventScroll: true });
    }}>Review request</button>
  ) : null}</span>;
}

function requestSig(client: Client, requests: PendingRequest[]): string {
  return requests.map((r) => {
    const d = r.decide && client.store.executorDecisions.get(
      decisionKey(r.decide.node, r.decide.session, r.decide.generation, r.decide.approvalRef));
    return `${r.key}:${r.kind}:${r.what}:${JSON.stringify(r.action ?? null)}:${r.unattested ?? ""}:${r.expiresAt ?? ""}:${d ? `${d.state}/${d.choice}/${d.code ?? ""}/${client.wasReconciled(d.requestId)}` : ""}`;
  }).join("|");
}

function transcriptEvent(ev: HarnessEvent | HarnessLiveDisplay, key: number | string, dataItem?: string) {
  const txKind = transcriptFilterKey(ev);
  if (ev.kind === "message") {
    if (ev.marker) return <li key={dataItem ?? key} data-item={dataItem} data-lane="harness" class="mc-muted" role="separator">context compacted (epoch {ev.marker.epoch})</li>;
    return (
      <li key={dataItem ?? key} data-lane="harness" data-harness-row={key} data-item={dataItem} data-tx-kind={txKind} class={`mc-tx mc-tx-${ev.role}`}>
        <strong>Harness · {ev.role === "user" ? "User" : "Assistant"}</strong>
        <p class="mc-tx-text">{ev.content.text}{ev.content.truncated ? <em class="mc-muted"> (truncated)</em> : null}</p>
      </li>
    );
  }
  if (ev.kind === "tool_call" || ev.kind === "tool_result") {
    const field = ev.kind === "tool_call" ? ev.arguments : ev.output;
    return (
      <li key={dataItem ?? key} data-lane="harness" data-harness-row={key} data-item={dataItem} data-tx-kind={txKind} class="mc-tx mc-tx-tool">
        <details>
          <summary>Harness · {ev.kind === "tool_call" ? `Tool call: ${sanitize(ev.name)}` : "Tool result"}</summary>
          <pre class="mc-tx-pre">{field.text}{field.truncated ? "\n(truncated)" : ""}</pre>
        </details>
      </li>
    );
  }
  const anyEv = ev as { kind: string; content?: { text: string; truncated?: boolean }; text?: string };
  if (anyEv.kind === "thinking" || anyEv.kind === "reasoning") {
    const text = anyEv.content?.text ?? anyEv.text ?? "";
    return (
      <li key={dataItem ?? key} data-lane="harness" data-item={dataItem} data-tx-kind={txKind} class="mc-tx mc-tx-thinking">
        <details>
          <summary>Harness · Thinking</summary>
          <pre class="mc-tx-pre">{text}{anyEv.content?.truncated ? "\n(truncated)" : ""}</pre>
        </details>
      </li>
    );
  }
  return <li key={dataItem ?? key} data-lane="harness" data-harness-row={key} data-item={dataItem} data-tx-kind={txKind} class="mc-tx mc-muted">Harness · {"error" in ev && ev.error ? "turn ended with an error" : ev.kind.replace(/_/g, " ")}</li>;
}

const TX_FILTER_DEFS: ReadonlyArray<{ key: keyof StreamFilters; label: string }> = [
  { key: "txUser", label: "User" },
  { key: "txAssistant", label: "Assistant" },
  { key: "txToolCall", label: "Tool calls" },
  { key: "txToolResult", label: "Tool results" },
  { key: "txThinking", label: "Thinking" },
  { key: "txTurn", label: "Turns" },
];

const XMSG_FILTER_DEFS: ReadonlyArray<{ key: keyof StreamFilters; label: string }> = [
  { key: "xmsgSend", label: "Sends" },
  { key: "xmsgReply", label: "Replies" },
  { key: "xmsgMeta", label: "Metadata-only" },
];

function FilterBar({ filters, hasThinking, onToggle }: {
  filters: StreamFilters;
  hasThinking: boolean;
  onToggle: (key: keyof StreamFilters) => void;
}) {
  const txDefs = hasThinking ? TX_FILTER_DEFS : TX_FILTER_DEFS.filter((d) => d.key !== "txThinking");
  return (
    <div class="mc-filters" data-filter-bar role="toolbar" aria-label="Stream filters">
      <div class="mc-filter-group" role="group" aria-label="Transcript filters">
        <span class="mc-filter-label">Transcript</span>
        {txDefs.map((d) => (
          <button key={d.key} type="button" class="mc-filter" data-filter={d.key}
            aria-pressed={filters[d.key]} onClick={() => onToggle(d.key)}>{d.label}</button>
        ))}
      </div>
      <div class="mc-filter-group" role="group" aria-label="xmsg filters">
        <span class="mc-filter-label">xmsg</span>
        {XMSG_FILTER_DEFS.map((d) => (
          <button key={d.key} type="button" class="mc-filter" data-filter={d.key}
            aria-pressed={filters[d.key]} onClick={() => onToggle(d.key)}>{d.label}</button>
        ))}
      </div>
    </div>
  );
}

const FOLDS = new Map<string, Map<string, boolean>>();

type SourceFilter = "both" | "xmsg" | "transcript";

function SessionDisclosure({ label, kind, children, onOpen }: {
  label: string; kind: string; children: ComponentChildren; onOpen?: () => void;
}) {
  const ref = useRef<HTMLDetailsElement>(null);
  useEffect(() => {
    const dismiss = (event: PointerEvent) => {
      const menu = ref.current;
      if (menu?.open && event.target instanceof Node && !menu.contains(event.target)) menu.open = false;
    };
    document.addEventListener("pointerdown", dismiss);
    return () => document.removeEventListener("pointerdown", dismiss);
  }, []);
  return <details ref={ref} class="mc-session-disclosure" data-session-disclosure={kind} name="mc-session-controls"
    onToggle={event => { if (event.currentTarget.open) onOpen?.(); }}
    onKeyDown={(event) => {
      const disclosure = event.currentTarget;
      if (event.key !== "Escape" || !disclosure.open) return;
      event.preventDefault();
      event.stopPropagation();
      disclosure.open = false;
      disclosure.querySelector("summary")?.focus();
    }}>
    <summary class="mc-btn">{label}</summary>
    <div class="mc-session-panel" role="group" aria-label={kind === "filters" ? "Timeline filters" : `Session ${kind}`}>
      {children}
    </div>
  </details>;
}

function ConversationView({ client, conv, all, chosen, onChoose, filters, onToggleFilter, exchange }: {
  exchange: string | null;
  client: Client; conv: Conversation; all: Conversation[];
  chosen?: SourceFilter; onChoose: (tab: SourceFilter) => void;
  filters: StreamFilters; onToggleFilter: (key: keyof StreamFilters) => void;
}) {
  const store = client.store;
  const [rawTrace, setRawTrace] = useState(false);
  const [filtersOpen, setFiltersOpen] = useState(false);
  const [pinned, setPinned] = useState(() => {
    try { return localStorage.getItem("mc.next.pin") === "1"; } catch { return false; }
  });
  const [detailsOpen, setDetailsOpen] = useState(() => pinned && innerWidth >= 1340);
  const [summary, setSummary] = useState(false);
  useEffect(() => {
    const wide = matchMedia("(min-width: 1340px)");
    const resize = () => setDetailsOpen(wide.matches && pinned);
    wide.addEventListener("change", resize);
    return () => wide.removeEventListener("change", resize);
  }, [pinned]);
  const filtersButton = useRef<HTMLButtonElement>(null);
  const detailsButton = useRef<HTMLButtonElement>(null);
  const closeFilters = () => {
    setFiltersOpen(false);
    if (filtersButton.current?.offsetWidth) filtersButton.current.focus();
  };
  const epoch = useRef(client.epoch);
  // An unknown generation keeps and resumes nothing: no draft, no selection, no position.
  const unknown = conv.generation === 0;
  const place = useRef<Place>(unknown ? { anchor: null, selection: null, draft: "" } : loadPlace(conv.key)).current;
  const scopedHistory = client.sessionHistory?.key === conv.key ? client.sessionHistory : null;
  const sessionHistoryEnabled = !client.viewer && client.has("session_history_v1");
  const messageHistory = sessionHistoryEnabled ? scopedHistory?.store : store;
  const windowId = messageHistory?.historyWindow ?? 0;
  const historyView = useRef(windowId);
  if (historyView.current !== windowId) {
    historyView.current = windowId;
    if (windowId > 0) {
      place.anchor = null;
      place.selection = null;
      if (!unknown && client.epoch === epoch.current) savePlace(conv.key, place);
    }
  }
  const saveTimer = useRef<number | null>(null);
  const save = () => {
    store.channelReadingEarlier = place.anchor !== null;
    if (unknown || client.epoch !== epoch.current) return;
    if (saveTimer.current === null) {
      saveTimer.current = window.setTimeout(() => { saveTimer.current = null; if (client.epoch === epoch.current) savePlace(conv.key, place); }, 150);
    }
  };
  useEffect(() => {
    store.channelReadingEarlier = place.anchor !== null;
    return () => {
      store.channelReadingEarlier = false;
      if (!unknown && client.epoch === epoch.current) savePlace(conv.key, place);
    };
  }, []);
  let folds = FOLDS.get(conv.key);
  if (!folds) FOLDS.set(conv.key, folds = new Map());

  const access: Access = { viewer: client.viewer, body: client.has("message_body"), transcript: client.has("transcript") };
  const activity = conv.entry.activity ?? conv.entry.descriptor.activity;
  const visible = !client.authorityLost &&
    !store.nodes.get(conv.node)?.history_hidden && client.has("send");
  const outgoing = visible ? [...client.outgoing.values()].filter((send) =>
    send.conversation === conv.key && send.stateEpoch === activity?.state_epoch) : [];
  const activeSend = outgoing.find((send) => sendBusy(send.stage));
  const admitted = new Map(outgoing.flatMap((send) => send.messageId ? [[send.messageId, send] as const] : []));
  const observed = new Set<SendState>();
  const localTexts = new Map<string, string>();
  const historyError = sessionHistoryEnabled ? scopedHistory?.error : client.historyError;
  const scopedRows = scopedHistory ? rowsFor(scopedHistory.store, conv.id) : [];
  const combined = new Map(scopedRows.map((row) => [row.key, row]));
  for (const row of rowsFor(store, conv.id)) {
    const scoped = combined.get(row.key);
    if (scoped && (!scoped.from || !row.from || scoped.from === row.from) &&
        (!scoped.to || !row.to || scoped.to === row.to)) {
      combined.set(row.key, mergeChannelMessageRows(scoped, row));
    } else if (!scopedHistory?.store.channelNewerGap || scoped) {
      combined.set(row.key, row);
    }
  }
  const merged = [...combined.values()];
  const exceedsWindow = !!scopedHistory && merged.length > MAX_CHANNEL_ROWS;
  const trimNewest = exceedsWindow && place.anchor !== null;
  if (exceedsWindow) merged.sort((a, b) => compareDisplay(channelDisplayKey(a), channelDisplayKey(b)));
  const windowRows = !exceedsWindow ? merged : trimNewest
    ? merged.slice(0, MAX_CHANNEL_ROWS) : merged.slice(-MAX_CHANNEL_ROWS);
  const [peer, setPeer] = useState("");
  const peers = [...new Set(windowRows.map(row => row.to === conv.id ? row.from : row.to)
    .filter((id): id is string => !!id && id !== "other node"))];
  const isolated = peers.includes(peer) ? peer : "";
  const rows = windowRows.flatMap((row) => {
    if (isolated && row.from !== isolated && row.to !== isolated) return [];
    if (row.reply_id !== undefined || row.to !== conv.id || !missionControlSender(row)) return [row];
    const attribution = row.outgoing;
    const pending = attribution?.mine && attribution.state_epoch === activity?.state_epoch &&
      attribution.incarnation === conv.generation && outgoing.find((send) => send.requestId === attribution.request_id);
    if (pending && !pending.messageId && sendBusy(pending.stage)) return [];
    // Before the receipt, a new unlabelled service row may be the same send.
    if (!attribution && activeSend && !activeSend.seenMessageKeys.has(row.key) &&
        client.bindings.get(row.key)?.get(conv.id) === conv.generation) return [];
    const send = row.message_id ? admitted.get(row.message_id) : undefined;
    if (!send) return [row];
    observed.add(send);
    localTexts.set(row.key, send.text);
    return [{ ...row, localSendAlias: send.alias, outgoing: { ...attribution, mine: true } }];
  });
  const texts = rows.map((row): RowText => {
    const text = localTexts.get(row.key);
    return text !== undefined ? { kind: "text", text, truncated: false } : rowText(store, row, access, conv.id);
  });
  const filter = chosen ?? "both";
  const textOf = new Map(rows.map((r, i) => [r.key, texts[i]]));
  const { bound, history } = partition(rows, conv, client.bindings);
  const mergeTransport = !exchange && filter !== "transcript" && !rawTrace && filters.xmsgReply && filters.xmsgSend &&
    access.transcript && client.has("reply_transport_ids");
  const shownBound = mergeTransport ? coalesceTransportRows(bound, textOf) : bound;
  const shownHistory = mergeTransport ? coalesceTransportRows(history, textOf) : history;

  const preferred = harnessTarget(client, conv);
  const binding = JSON.stringify([conv.key, activity?.state_epoch]);
  const live = client.harnessLive?.binding === binding ? client.harnessLive : null;
  const target = live?.state === "unsupported" ? harnessTarget(client, conv, false) : preferred;
  const read = client.harness;
  const mine = read?.binding === binding && (typeof target === "string"
    ? client.has("harness_transcript") && !!read.page
    : read.node === target.node && read.session === target.session &&
      (target.live ? !!read.liveBefore && read.liveBefore.incarnation === live?.checkpoint?.incarnation : !read.liveBefore))
    ? read : null;
  const showXmsg = filter !== "transcript";
  const showHarness = filter !== "xmsg" && hasAnyTranscriptFilter(filters);
  useEffect(() => {
    if (sessionHistoryEnabled && showXmsg && store.wsOpen &&
        (!scopedHistory || (scopedHistory.refreshNeeded && !scopedHistory.error))) client.requestSessionHistory(conv);
  }, [client, conv, scopedHistory, sessionHistoryEnabled, showXmsg, store.wsOpen]);
  const wsOpen = store.wsOpen;
  useEffect(() => {
    if (!wsOpen) return;
    if (!showHarness) {
      client.closeHarnessLive(conv.key);
      return;
    }
    if (typeof target === "string") {
      if (!client.has("harness_live_lane")) client.closeHarnessLive(conv.key);
    } else if (target.live) {
      client.watchHarnessLive(conv.key, binding, target.node, target.session);
    } else if (!mine) {
      client.readHarness(binding, target.node, target.session);
    }
  });

  const liveAnchor = live?.checkpoint && live.rows[0] !== undefined
    ? { incarnation: live.checkpoint.incarnation, offset: live.rows[0].offset } : undefined;
  const liveBefore = mine?.liveBefore ?? liveAnchor;
  const canPageHarness = showHarness && typeof target !== "string" && (target.live
    ? !!(liveBefore && client.has("harness_transcript_tail") && client.has("harness_live_history") &&
      (!mine?.page || mine.page.next_cursor) &&
      (!mine?.error || mine.error === "unavailable" || mine.error === "rate_limited"))
    : !!mine?.page?.next_cursor);
  const canPageXmsg = showXmsg && !!messageHistory?.historyCursor;
  const paging = (canPageXmsg && messageHistory?.historyLoading) || (canPageHarness && mine?.pending !== undefined);
  const reverseHarness = canPageHarness && typeof target !== "string" && (target.live || mine?.page?.newest_first);
  const loadEarlierHarness = () => {
    if (canPageHarness && typeof target !== "string") {
      client.readHarness(binding, target.node, target.session, mine?.page?.next_cursor, target.live ? liveBefore : undefined);
    }
  };
  const requestMoreMessages = () => {
    if (sessionHistoryEnabled) {
      client.requestSessionHistory(conv, scopedHistory?.refreshNeeded ? undefined : messageHistory?.historyCursor);
    }
    else client.requestHistory(messageHistory?.historyCursor);
  };
  const loadEarlier = (automatic = false) => {
    if (paging) return;
    if (canPageXmsg) requestMoreMessages();
    if (!automatic || reverseHarness) loadEarlierHarness();
  };
  const restartHarness = () => {
    if (typeof target === "string") return;
    if (target.live) client.restartHarnessLive(conv.key, binding, target.node, target.session);
    else client.readHarness(binding, target.node, target.session);
  };

  const txSource: Array<{ ev: HarnessEvent | HarnessLiveDisplay; timestamp?: string; offset: number; incarnation: string }> = [];
  if (mine?.page) {
    const page = mine.page;
    page.events.forEach((ev, index) => txSource.push({
      ev, timestamp: ev.timestamp, offset: page.newest_first ? index - page.events.length : index,
      incarnation: mine.liveBefore?.incarnation ?? "archive",
    }));
  }
  if ((typeof target === "string" || target.live) && live && (live.state === "live" || live.state === "reconnecting")) {
    for (const row of live.rows) txSource.push({
      ev: row.display, timestamp: row.timestamp, offset: row.offset, incarnation: live.checkpoint?.incarnation ?? "live",
    });
  }
  const shownTx = showHarness
    ? suppressInjectedHarnessDuplicates(txSource, showXmsg ? [...shownHistory, ...shownBound] : [])
    : txSource;
  const hasThinking = shownTx.some(({ ev }) => transcriptFilterKey(ev) === "txThinking");
  const items: Item[] = [
    ...(showXmsg && filters.xmsgSend ? outgoing.filter((send) => !observed.has(send)).map((send): Item => {
      const key = `send:${send.requestId}`;
      return { kind: "outgoing", scope: "bound", key, send, alias: send.alias, order: [send.at, conv.node, "xmsg", 0, key] };
    }) : []),    ...(showXmsg ? readingItems(shownHistory, shownHistory.map((r) => textOf.get(r.key)!), "history", filters) : []),
    ...(showXmsg ? readingItems(shownBound, shownBound.map((r) => textOf.get(r.key)!), "bound", filters) : []),
    ...shownTx.filter(({ ev }) => showHarness && filters[transcriptFilterKey(ev)]).map(({ ev, timestamp, offset, incarnation }): Item => {
      const ms = timestamp ? Date.parse(timestamp) : NaN;
      const key = `tx:${incarnation}:${offset}`;
      return { kind: "tx", scope: "bound", key, ev,
        order: [Number.isFinite(ms) ? ms : Infinity, conv.node, `harness:${incarnation}`, offset, key] };
    }),
  ];
  items.sort((a, b) => a.kind === "section" || b.kind === "section" ? 0 : compareDisplay(displayKey(a), displayKey(b)));
  const untimed = items.findIndex((item) => item.kind === "tx" && item.order[0] === Infinity);
  if (untimed >= 0) items.splice(untimed, 0, { kind: "section", scope: "bound", key: "section:tx-untimed",
    label: "Harness transcript · untimed (in offset order)" });
  const xmsgGaps = store.channelRows.some((row) => row.rowKind === "gap" && row.node === conv.node);
  const xmsgUnresolved = showXmsg && !client.viewer && (!messageHistory?.historyLoaded || messageHistory?.historyLoading ||
    !!historyError || xmsgGaps || store.nodes.get(conv.node)?.status !== "healthy" || store.fleetTruncated);
  const harnessUnresolved = showHarness && (typeof target === "string" || mine?.pending !== undefined ||
    !!mine?.error || !!mine?.page?.earlier_window_omitted ||
    (target.live ? live?.state !== "live" : !mine?.page?.newest_first));
  const provisional = store.reconnecting || xmsgUnresolved || harnessUnresolved;
  const earlierControl = canPageXmsg || canPageHarness ? (
    <button type="button" class="mc-btn" disabled={!wsOpen || paging} onClick={() => loadEarlier()}
      data-harness-retry={mine?.error ? "" : undefined}>
      {scopedHistory?.store.historyRequest?.refresh ? "Loading history…" : mine?.error || historyError ? "Try again" : mine?.page && !mine.page.newest_first ? "Load more" : "Load earlier"}
    </button>
  ) : null;
  const byId = new Map(all.map((c) => [c.id, c.name]));
  const names = (a: string | undefined) => resolveAddressName(store, a, byId);
  const nameSig = [...new Set(rows.flatMap((r) => [r.from, r.to]))].map((a) => names(a).text).join(",");
  const withText = texts.filter((t) => t.kind === "text").length;
  const without = texts.filter((t) => t.kind === "none").length;
  const pending = texts.length - withText - without;
  const serverNow = store.nowServerMs(Date.now());
  const requests = requestsFor(client, conv, serverNow);
  const [actionsOpened, openActions] = useState(false);
  const refusal = client.sendState(conv)?.resolution;
  const reviews = useRouteModule(createReviews, !!refusal || actionsOpened || requests.length > 0 || client.sessionActions.has(conv.key));

  let state: ComponentChildren = null;
  if (client.viewer) state = <p class="mc-state" data-state="hidden">Observers do not receive message traffic.</p>;
  else if (rows.length === 0 && !messageHistory?.historyLoaded) state = <p class="mc-state" data-state="loading">Loading message history… Reading retained messages from Mission Control; wait a moment.</p>;
  else if (rows.length === 0 && messageHistory?.historyCursor) state = (
    <p class="mc-state" data-state="history-incomplete">
      {messageHistory?.historyLoading ? "Looking in older retained history for this session."
        : "No messages for this session in the pages loaded so far. More history is available."}
    </p>
  );
  else if (rows.length === 0) state = (
    <p class="mc-state" data-state="no-messages">No xmsg messages with this session yet.</p>
  );
  else if (withText === 0 && pending === 0) {
    const whys = [...new Set(texts.map((t) => (t.kind === "none" ? plainWhy(t.why) : "")))].join("; ");
    state = <p class="mc-state" data-state="bodies-unavailable">Message text unavailable for all {rows.length} messages: {whys}. Check node capture settings or your sign-in's grant.</p>;
  }

  let transcriptSource: { code: string; label: string } | undefined;
  if (filter !== "xmsg") {
    if (!showHarness) transcriptSource = { code: "filtered", label: "filtered out" };
    else if (!wsOpen && store.reconnecting) transcriptSource = { code: "reconnecting", label: "reconnecting" };
    else if (typeof target === "string") transcriptSource = { code: target, label: `unavailable — ${HARNESS_TARGET_REASONS[target]}` };
    else {
      const error = target.live ? live?.error : mine?.error;
      if (mine?.error && (mine.page || (target.live && live?.state === "live" && live.checkpoint))) {
        transcriptSource = { code: "older_page_failed", label: `older history unavailable — ${plainWhy(`transcript:${mine.error}`)}` };
      } else if (error) {
        transcriptSource = { code: "read_failed", label: `unavailable — ${plainWhy(`transcript:${error}`)}` };
      } else if (target.live && live?.state === "gap") transcriptSource = { code: "gap", label: "history gap" };
      else if (target.live && live?.state === "reconnecting") transcriptSource = { code: "reconnecting", label: "reconnecting" };
      else if (target.pageUnknown && !mine?.page) transcriptSource = { code: "page_unknown", label: "support unknown; reading a legacy page" };
      else if (target.live ? live?.state !== "live" : !mine?.page) transcriptSource = { code: "loading", label: "loading" };
      else if ((target.live ? live?.rows.length : mine?.page?.events.length) === 0) {
        transcriptSource = { code: "empty", label: "no entries in this window" };
      }
    }
  }
  const messageSource = !showXmsg || client.viewer ? null : historyError ? "unavailable"
    : !messageHistory?.historyLoaded || (rows.length === 0 && messageHistory?.historyLoading) ? "loading"
      : rows.length === 0 && messageHistory?.historyCursor ? "older history available"
      : rows.length === 0 ? "no entries in this window" : null;

  const sourceFailure = !!transcriptSource && ((typeof target === "string" && transcriptSource.code === target)
    || ["read_failed", "older_page_failed", "gap"].includes(transcriptSource.code));
  const pinTranscriptNotice = sourceFailure && transcriptSource?.code !== "older_page_failed";
  const transcriptNotice = showHarness ? (
        <div class="mc-tx-status" data-transcript-label
          role={pinTranscriptNotice ? "status" : undefined} data-pinned-transcript-notice={pinTranscriptNotice ? "" : undefined}
          data-source-transcript-status={pinTranscriptNotice ? transcriptSource?.code : undefined}>
          {typeof target === "string" ? <p data-transcript-state="none">Transcript unavailable: {HARNESS_TARGET_REASONS[target]}</p>
            : target.live ? <span data-live-transcript-state={live?.state ?? "opening"}>
                {live?.state === "gap" || live?.state === "error" ? <>
                  {live.state === "gap" ? "Harness transcript gap." : `Harness transcript unavailable: ${plainWhy(`transcript:${live.error}`)}.`}
                  {" "}<button type="button" class="mc-btn" onClick={restartHarness}>Load latest transcript</button>
                </> : live?.state === "live" ? "Harness transcript live"
                  : live?.state === "reconnecting" ? "Live stream disconnected; reconnecting automatically…"
                  : "Loading the live transcript…"}
              </span>
            : <span data-transcript-page-support={target.pageUnknown ? "unknown" : "page_v1"}
                data-transcript-state={mine?.error ? "error" : mine?.page ? "ready" : "loading"}>
                {mine?.error && !mine.page ? <>
                  {mine.error === "stale_cursor" ? "The transcript changed since its last page."
                    : `Harness transcript unavailable: ${plainWhy(`transcript:${mine.error}`)}.`}
                  {" "}<button type="button" class="mc-btn" onClick={restartHarness}>
                    {mine.error === "stale_cursor" ? "Start over" : "Try again"}
                  </button>
                </> : mine?.page ? "Harness transcript · read-only"
                  : target.pageUnknown ? "Transcript support is unknown. Reading the legacy page…"
                  : "Loading the harness transcript…"}
              </span>}
          {mine?.error && mine.page ? <span> Earlier transcript could not be loaded.</span> : null}
          {mine?.page?.earlier_window_omitted ? <span> Earlier transcript omitted.</span> : null}
          {mine?.page && !mine.page.newest_first ? <span> This node pages oldest-first. Opening at the newest transcript entry needs an updated node.</span> : null}
        </div>
      ) : null;

  const laneStatus = <>
      <div role="status" aria-live="polite" data-timeline-coverage={provisional ? "provisional" : "ready"}>
        {store.reconnecting ? "Reconnecting. Showing retained entries."
          : provisional ? "Timeline incomplete. Available entries are provisional." : null}
        {showXmsg && xmsgGaps ? <p>xmsg history has a gap on this node.</p> : null}
        {xmsgUnresolved && historyError
          ? <p>xmsg history unavailable. <button type="button" class="mc-btn" onClick={requestMoreMessages}>Retry xmsg history</button></p>
          : null}
      </div>
      {showXmsg ? state : null}
      {showXmsg && history.length ? <p class="mc-muted" data-section="history">
        Address history · read-only. These messages have no verified conversation generation.
      </p> : null}
    {!pinTranscriptNotice ? transcriptNotice : null}
    {earlierControl}
  </>;

  const sources = (
        <div class="mc-sources" role="group" aria-label="Visible sources">
          {(["both", "xmsg", "transcript"] as const).map((source) => (
            <button key={source} type="button" class="mc-source" data-source-tab={source} aria-pressed={filter === source}
              onClick={() => { onChoose(source); closeFilters(); }}>
              {source === "both" ? "All" : source === "xmsg" ? "Messages" : "Transcript"}
            </button>
          ))}
        </div>
  );
  const rawTraceControl = (
          <button type="button" class="mc-btn mc-tool-control" title="Show individual tool calls" aria-label="Show individual tool calls" aria-pressed={rawTrace} onClick={() => setRawTrace((value) => !value)}>
            <span class="mc-tool-wide" title="Show individual tool calls">☷</span>
            <span class="mc-tool-compact" aria-hidden="true">Ungroup</span>
          </button>
  );
  const activeFilterCount = Number(filter !== "both") + Number(rawTrace) +
    (Object.keys(DEFAULT_FILTERS) as (keyof StreamFilters)[]).filter((key) => filters[key] !== DEFAULT_FILTERS[key]).length;

  const contextual: { key: keyof StreamFilters; label: string } | null = filter === "xmsg" ? { key: "xmsgReply", label: "Replies" }
    : filter === "transcript" ? { key: "txAssistant", label: "Assistant" } : null;
  const landed = useRef(false);
  const visibleExchange = exchange && items.some(item => item.kind === "msg" && item.row.key === exchange);
  useLayoutEffect(() => {
    if (visibleExchange) landed.current = true;
  }, [visibleExchange]);
  if (exchange && !landed.current && !visibleExchange)
    return <p role="status" data-exchange-unavailable>This exact exchange is unavailable in the current window.</p>;
  const context = conv.entry.descriptor.context;
  const origin = store.nodes.get(conv.node);
  const task = context && !context.stale && context.generation === conv.generation &&
    conv.entry.activity_stale === false && origin?.status === "healthy" && origin.delivery === "live" &&
    !origin.history_hidden && !store.reconnecting && !nodeIsStale(store, origin) ? context.task : undefined;
  const activeIds = new Set(all.filter(c => c.live).map(c => c.id));
  const details = (
    <section id="mc-session-details" class="mc-session-details mc-inspector" aria-label="Session details" hidden={!detailsOpen}
      onKeyDown={(event) => {
        if (event.key === "Escape") {
          event.stopPropagation();
          setDetailsOpen(false);
          detailsButton.current?.focus();
        }
      }}>
      <div class="mc-heading">
        <strong>{summary ? "Activity" : "Session details"}</strong>
        <button type="button" class="mc-btn mc-pin" aria-pressed={pinned} onClick={() => {
          setPinned(!pinned);
          try { localStorage.setItem("mc.next.pin", pinned ? "0" : "1"); } catch { /* tab only */ }
        }}>{pinned ? "Unpin" : "Pin"}</button>
        <button type="button" class="mc-btn" aria-label="Close details" onClick={() => { setDetailsOpen(false); detailsButton.current?.focus(); }}>×</button>
      </div>
      <p class="mc-participant"><Avatar name={conv.name}/><strong>{conv.name}</strong></p>
      <p data-route-label>{labelDescription(conv.entry.descriptor)}</p>
      <code>{conv.id}</code>
      <p>{conv.harness} · {conv.node}</p>
      {task ? <><h3>Current work</h3><p>{task}</p></> : null}
      {requests.filter(r => r.decide).map(r => <p key={r.key}><a href={requestsHref(r.key)}>{r.what}</a></p>)}
      {summary ? <p>{rows.length} messages in view</p> : null}
      {peers.length > 1 ? <label class="mc-host">Exchange
        <select data-exchange value={isolated} onChange={e => setPeer(e.currentTarget.value)}>
          <option value="">All participants</option>
          {peers.map(id => <option key={id} value={id}>{names(id).text}</option>)}
        </select>
      </label> : null}
      <h3>Participants</h3>
      {peers.map(id => <p key={id} class={`mc-participant${activeIds.has(id) ? "" : " mc-muted"}`}><Avatar name={names(id).text}/>{names(id).text}
        {!activeIds.has(id) ? <small>{byId.has(id) ? "inactive" : "not in roster"}</small> : null}</p>)}
      <h3>Reading position</h3>
      <p>{place.anchor ? "Reading earlier entries" : store.wsOpen ? "Following live" : "Disconnected"}</p>
      <details class="mc-prefs"><summary>Stream filters</summary>
        <FilterBar filters={filters} hasThinking={hasThinking} onToggle={onToggleFilter} />
      </details>
          <p class="mc-conv-meta">
            <span data-generation={conv.generation}>generation {conv.generation || "unknown"}</span>{" · "}
            <SessionStatus client={client} node={conv.node} id={conv.id} detailed />
          </p>
        <details class="mc-coverage" data-coverage>
          <summary>Coverage</summary>
          <p>{rows.length} message{rows.length === 1 ? "" : "s"} · {withText} with text · {without} without · {pending} loading</p>
          {showHarness && live?.timing.firstMs !== undefined ? <p data-transcript-timing>
            Live transcript · {live.rows.length} events retained in view · first events in {live.timing.firstMs} ms · {live.timing.requests} subscription{live.timing.requests === 1 ? "" : "s"}
          </p> : null}
          {showHarness && mine?.page && mine.timing.firstMs !== undefined ? <p data-transcript-timing>
            Transcript pages · {mine.page.events.length} events · first events in {mine.timing.firstMs} ms · {mine.timing.requests} request{mine.timing.requests === 1 ? "" : "s"} · source tail: {mine.page.newest_first ? "yes" : "no"}
          </p> : null}
          <p class="mc-muted">
            {messageHistory?.historyRetainedFrom !== undefined
              ? `Mission Control keeps history from ${formatWhen(messageHistory?.historyRetainedFrom, serverNow)}; each node keeps its own window.`
              : "History window not reported yet; Mission Control has not finished loading the retention boundary. Wait a moment."}
            {messageHistory?.channelTruncated || (exceedsWindow && !trimNewest) ? " Older rows beyond this tab's limit were dropped to keep the view responsive; load older history on the node if needed." : ""}
          </p>
          {messageHistory?.historyCursor
            ? <button type="button" class="mc-btn" onClick={() => loadEarlier()}>Load older history</button>
            : null}
        </details>
    </section>
  );

  return (
    <section class="mc-conv" data-conversation={conv.key} aria-label={`Conversation with ${conv.name}`}>
      <header class="mc-conv-head">
        <div class="mc-session-row">
        <div class="mc-session-identity">
          <h2 title={conv.name}>{conv.name}</h2>
          {(() => {
            const card = sessionCardLines(conv.entry.descriptor, store.nowServerMs(Date.now()));
            const origin = [card.repoBranch, card.pr ? `PR #${card.pr}` : undefined, card.details || `${conv.harness} · ${conv.host}`]
              .filter(Boolean).join(" · ");
            return <span class="mc-session-origin" title={origin}>{origin}</span>;
          })()}
          <SessionStatus client={client} node={conv.node} id={conv.id} />
          <ContextOccupancyMeter occ={contextOccupancyFor(client.store, conv)} />
        </div>
        <button type="button" class="mc-btn mc-activity" aria-expanded={detailsOpen && summary}
          onClick={() => { setDetailsOpen(!detailsOpen || !summary); setSummary(true); }}>Activity</button>
        <button type="button" ref={detailsButton} class="mc-btn" data-session-details-toggle
          aria-expanded={detailsOpen} aria-controls="mc-session-details" onClick={() => { setDetailsOpen(!detailsOpen || summary); setSummary(false); }}>Details</button>
        {!client.viewer ? <SessionDisclosure label="Actions" kind="actions" onOpen={() => openActions(true)}>
          {reviews ? <reviews.SessionActions client={client} conv={conv} /> : <p role="status">{reviews === false ? "Actions unavailable." : "Loading actions…"}</p>}
        </SessionDisclosure> : null}
        </div>
        <div class="mc-session-row mc-session-controls" data-filters-open={filtersOpen ? "" : undefined}
          onKeyDown={(event) => {
            if (event.key === "Escape" && filtersOpen) {
              event.stopPropagation();
              closeFilters();
            }
          }}>
          <button ref={filtersButton} class="mc-btn mc-filters-toggle" type="button"
            aria-expanded={filtersOpen} aria-controls="mc-source-options" onClick={() => setFiltersOpen(!filtersOpen)}>
            Filters{activeFilterCount ? ` (${activeFilterCount})` : ""}
          </button>
          <div id="mc-source-options" class="mc-source-options">
            {sources}
            {contextual ? <button class="mc-btn mc-context-filter" type="button" aria-pressed={filters[contextual.key]}
              onClick={() => onToggleFilter(contextual.key)}>{contextual.label}</button> : null}
            {showHarness ? rawTraceControl : null}
          </div>
          {transcriptSource && !sourceFailure ? <span class="mc-muted mc-source-status" role="status"
            title={`Transcript: ${transcriptSource.label}`} data-source-transcript-status={transcriptSource.code}>
            Transcript: {transcriptSource.label}
          </span> : null}
          {messageSource ? <span class="mc-muted mc-source-status" role="status">Messages: {messageSource}</span> : null}
        </div>
      </header>
      <div class="mc-split">
      <div class="mc-canvas">
      {isolated ? <button type="button" class="mc-btn" onClick={() => setPeer("")}>
        With {names(isolated).text} · Show all participants</button> : null}
      {reviews ? <reviews.SessionActionStatus client={client} conv={conv} /> : null}
      <div class="mc-xmsg" data-xmsg-pane={showXmsg ? "" : undefined}
        data-transcript-pane={showHarness ? "" : undefined}>
        {showXmsg && messageHistory && (messageHistory.channelNewerGap || trimNewest) ? <p class="mc-muted" role="status">Newer xmsg messages are outside this window.{" "}
          {messageHistory.historyJumpFailed ? "Could not load the latest page. " : null}
          <button type="button" class="mc-btn" disabled={!wsOpen || messageHistory.historyLoading}
            onClick={() => sessionHistoryEnabled ? client.requestSessionHistory(conv, undefined, true) : client.jumpToLatestHistory()}>
            {messageHistory.historyJumpFailed ? "Retry jump to latest" : "Jump to latest"}
          </button></p> : null}
        {pinTranscriptNotice ? transcriptNotice : null}
        {transcriptSource?.code === "older_page_failed" ? <div class="mc-tx-status" role="status"
          data-pinned-transcript-notice data-source-transcript-status={transcriptSource.code}>
          Transcript: {transcriptSource.label}.
        </div> : null}
        <MessageList key={historyView.current} items={items} exchange={exchange} canBatch={client.has("text_batch")} watermark={client.arrival} liveOffset={live?.checkpoint?.offset}
          arrival={key => client.arrivals.get(client.bindings.get(key)!) ?? 0} sig={signature(items, nameSig) + `/${detailsOpen}/${requestSig(client, requests)}/${Boolean(reviews)}/${rawTrace}/${filter}/${paging}/${canPageHarness}/${canPageXmsg}/${mine?.error}/${historyError}/${store.reconnecting}/${wsOpen}/${provisional}/${live?.state}/${typeof target === "string" ? target : "ok"}/${Boolean(mine?.page)}/${mine?.page?.next_cursor}/${messageHistory?.historyCursor}`}
          place={place} names={names} serverNow={serverNow} folds={folds} onWant={(job) => client.want(job)}
          onPlace={save} earlier={laneStatus}
          after={reviews ? <reviews.RequestCards client={client} requests={requests} sig={requestSig(client, requests)} /> : null}
          requestShortcut={reviews && requests.length ? <RequestShortcut client={client} requests={requests} /> : null}
          onEarlier={wsOpen && !paging && !mine?.error && !historyError && (canPageXmsg || reverseHarness)
            ? () => loadEarlier(true) : undefined}
          rawTrace={rawTrace} live={showHarness && !!live && typeof target !== "string" && target.live} />
      </div>
      {refusal && reviews ? <reviews.LabelChoices client={client} all={all} refusal={refusal} /> : null}
      {unknown
        ? <p class="mc-muted mc-note mc-composer" data-no-draft>This session reports no generation, so Mission Control keeps no draft or place for it.</p>
        : <Composer place={place} onPlace={save} name={conv.name} client={client} conv={conv} />}
      </div>
      {details}
      </div>
    </section>
  );
}

export const reviewDeps = { h, Fragment, Component, useNow, decisionBusy, useState, useEffect };
const createReviews = (routes: Awaited<ReturnType<typeof loadRoutes>>) => routes.createReviews(reviewDeps);
export const inboxDeps = { ...reviewDeps, requestsFor, requestSig };

function useRouteModule<T>(create: (routes: Awaited<ReturnType<typeof loadRoutes>>) => T, enabled = true) {
  const [view, setView] = useState<T | false>();
  useEffect(() => {
    if (!enabled) return;
    let mounted = true;
    loadRoutes().then(routes => {
      if (mounted) setView(() => create(routes));
    }, () => { if (mounted) setView(false); });
    return () => { mounted = false; };
  }, [enabled]);
  return view;
}

function lazyView<P extends object>(create: (routes: Awaited<ReturnType<typeof loadRoutes>>) => ComponentType<P>, name: string) {
  return function LazyView(props: P) {
    const view = useRouteModule(create);
    return view ? h(view, props) : <p role="status">{view === false ? `${name} unavailable.` : `Loading ${name.toLowerCase()}…`}</p>;
  };
}

const NodeView = lazyView(routes => routes.createNode(h, Fragment, useEffect, useState), "Node");
const RequestsView = lazyView(routes => routes.createInbox(inboxDeps), "Inbox");
const TrafficView = lazyView(routes => routes.createTraffic(h, useState), "Traffic view");
const LegacyView = lazyView(routes => routes.createLegacy(h, Fragment, useState, useEffect), "Saved view");
const WorkspaceView = lazyView(routes => routes.createWorkspace(h, Fragment, useState, useEffect), "Workspace");

function mountAccount(target: HTMLDivElement | null): void {
  const menu = document.getElementById("mc-account") as HTMLTemplateElement | null;
  if (menu && target) target.replaceChildren(menu.content.cloneNode(true));
  const disclosure = target?.querySelector("details");
  disclosure?.addEventListener("toggle", () => {
    loadRoutes().then(routes => routes.openAccount(disclosure), () => {
      disclosure.append("Account unavailable.");
    });
  }, { once: true });
}

export function App({ client }: { client: Client }) {
  const [, setVersion] = useState(0);
  const [route, setRoute] = useState<string | null>(() => parseHash(window.location.hash));
  const [location, setLocation] = useState(window.location.hash);
  const [rawSection, requestWitness] = location.split("?");
  const sectionHash = /^#\/(?:graph|channel|requests)\/$/.test(rawSection) ? rawSection.slice(0, -1) : rawSection;
  const requestsRoute = parseRequestsHash(sectionHash);
  const traffic = sectionHash === "#/graph" || sectionHash === "#/channel";
  const nodeRoute = location.startsWith("#/node/") ? location : null;
  const workspace = sectionHash.startsWith("#live/");
  const legacy = /^#\/(?:conversations|fleet|workspace)(?:\/|$)|^#\/(?:graph|channel|requests)\/(?:agent|session|thread)(?:\/|$)/.test(sectionHash);
  const exactRoute = sectionHash.split("/").length === 6;
  const linked = sectionHash.startsWith("#/c/") && requestWitness !== undefined;
  const exchange = linked ? new URLSearchParams(requestWitness).get("exchange") : null;
  const [sourceChoice, setSourceChoice] = useState<{ key: string; tab: SourceFilter } | null>(null);
  const [filters, setFilters] = useState<StreamFilters>(() => loadFilters());
  const [host, setHost] = useState("");
  const [drawerOpen, setDrawerOpen] = useState(false);
  const lastSession = useRef("");
  const renders = useRef(0);
  renders.current++;
  const onToggleFilter = (key: keyof StreamFilters) => {
  setFilters((prev) => {
    const next = { ...prev, [key]: !prev[key] };
    saveFilters(next);
    return next;
  });
};
  // Read only after the hello has checked whose places these are (adoptPrincipal).
  const remembered = useRef<boolean>(!linked && !route && requestsRoute === null && !nodeRoute && !traffic && !workspace && !legacy);
  const seenEpoch = useRef(client.epoch);
  useState(() => purgeObsolete());

  useEffect(() => {
    const off = client.on((c) => {
      if (c !== "data") return;
      if (client.epoch !== seenEpoch.current) {
        seenEpoch.current = client.epoch;
        forgetPlaces(true);
        FOLDS.clear();
        setSourceChoice(null);
        if (client.authorityLost) {
          // The conversation id leaves the address bar and this history entry too.
          window.history.replaceState(null, "", window.location.pathname);
          setRoute(null);
          setLocation("");
        }
      }
      setVersion((v) => v + 1);
    });
    const onHash = () => {
      remembered.current = false;
      const next = parseHash(window.location.hash);
      setLocation(window.location.hash);
      if (client.harnessLive && client.harnessLive.key !== next) client.closeHarnessLive();
      setSourceChoice((choice) => choice?.key === next ? choice : null);
      setDrawerOpen(false);
      setRoute(next);
      if ((next || /^#\/(graph|channel)\b/.test(window.location.hash)) && !client.store.historyLoaded) client.requestHistory();
    };
    window.addEventListener("hashchange", onHash);
    return () => { off(); window.removeEventListener("hashchange", onHash); };
  }, [client]);

  const store = client.store;
  const synced = store.subs.get("fleet")?.synced === true || (store.reconnecting && store.nodes.size > 0);
  const all = synced ? listConversations(store) : [];
  // A remembered conversation reopens only when the grant still shows that exact generation.
  if (synced && remembered.current) {
    remembered.current = false;
    const r = recallLast();
    const hit = r ? all.find((c) => c.key === r) : undefined;
    if (hit) window.history.replaceState(null, "", formatHash(hit));
    if (hit && route !== r) setRoute(r);
  }
  const selected = route ? all.find((c) => c.key === route && (!exactRoute || exactConversationHash(c) === sectionHash)) ?? null : null;
  useEffect(() => {
    if (synced && client.harnessLive && client.harnessLive.key !== selected?.key) client.closeHarnessLive();
  });
  const serverNow = store.nowServerMs(Date.now());
  const requests = new Map(all.map((c) => [c.key, requestsFor(client, c, serverNow)]));
  const waiting = new Set(all.filter((c) => waitsOnPerson(requests.get(c.key)!)).map((c) => c.key));
  const atAddress = new Set(all.filter((c) => !waiting.has(c.key) && requestAtAddress(requests.get(c.key)!)).map((c) => c.key));
  // Always in the picker's top group: anything waiting, or named by an attention item.
  const pinned = new Set([...waiting, ...atAddress, ...all.filter((c) => hasAttention(store, c)).map((c) => c.key)]);
  if (selected && selected.generation !== 0) {
    rememberLast(selected.key);
    lastSession.current = selected.key;
  }
  const last = all.find(c => c.key === lastSession.current);

  const evidence = exchange && store.channelRows.find(row => row.key === exchange);
  const available = selected && exactRoute && exchange && location === sectionHash + "?exchange=" + encodeURIComponent(exchange)
    && evidence && evidence.rowKind === "message" && evidence.to === selected.id
    && evidence.recipientReceipt?.sender === evidence.from && !selected.entry.activity_stale
    && selectReceiptBody(store, evidence, selected.id)?.kind === "recipient"
    && evidence.stages.every(s => !store.nodes.get(s.node)?.history_hidden && store.nodes.get(s.node)?.status === "healthy")
    && store.wsOpen && !store.reconnecting;

  let main: ComponentChildren;
  if (client.stopped === "incompatible") {
    main = <p class="mc-state" data-state="incompatible" role="status">
      This page and the server use incompatible protocol versions. Reload Mission Control.
    </p>;
  } else if (client.stopped === "reload" && !synced) {
    main = (
      <p class="mc-state" data-state="reload-required" role="status">
        Protocol or decode error. Reload Mission Control.{" "}
        <button type="button" class="mc-btn" onClick={() => window.location.reload()}>Reload</button>
      </p>
    );
  } else if (client.authorityLost && !synced) {
    const reason = client.authorityLost === "revoked" || client.authorityLost === "auth"
      ? "Your access was revoked"
      : "Your access changed";
    main = (
      <p class="mc-state" data-state="revoked" role="status" aria-live="polite">
        {reason}, so protected content was cleared.
        {client.stopped ? " Sign in again to continue." : " Checking what this sign-in can still see; wait a moment for the list to update."}
      </p>
    );
  } else if (!synced) {
    main = <p class="mc-state" data-state="connecting">Connecting to Mission Control… Waiting for the first fleet snapshot; wait a moment or reload if it does not appear.</p>;
  } else if (workspace) {
    main = <WorkspaceView key={location} hash={sectionHash} client={client} conversations={all} />;
  } else if (legacy) {
    main = <LegacyView key={location} hash={sectionHash} client={client} conversations={all} />;
  } else if (traffic) {
    main = <TrafficView client={client} channel={sectionHash === "#/channel"} query={requestWitness} now={serverNow} />;
  } else if (nodeRoute) {
    const node = [...store.nodes.keys()].find((name) => nodeHash(name) === nodeRoute);
    main = node ? <NodeView key={node} client={client} node={node} conversations={all} now={serverNow} />
      : <p data-node-view role="status">Node unavailable to this sign-in.</p>;
  } else if (requestsRoute !== null) {
    main = <RequestsView client={client} conversations={all} selectedKey={requestsRoute}
      witness={requestWitness} now={serverNow} />;
  } else if (linked && !available) {
    main = <p role="status" data-exchange-unavailable>This exact exchange is unavailable for this session.</p>;
  } else if (selected) {
    main = <ConversationView key={JSON.stringify([selected.key, exchange])} exchange={exchange} client={client} conv={selected} all={all}
      chosen={sourceChoice?.key === selected.key ? sourceChoice.tab : undefined}
      onChoose={(tab) => setSourceChoice({ key: selected.key, tab })}
      filters={filters} onToggleFilter={onToggleFilter} />;
  } else if (route) {
    const [node, id] = JSON.parse(route) as [string, string, number];
    const newer = all.find((c) => c.node === node && c.id === id);
    main = newer && !exactRoute
      ? <p class="mc-state" data-state="generation-changed">That generation of the session is no longer current. <a href={formatHash(newer)}>Open generation {newer.generation}</a>.</p>
      : <p class="mc-state" data-state="not-available">This conversation was not found, or is not available to this sign-in. Choose another session from the list or check your grant.</p>;
  } else {
    main = <p class="mc-state" data-state="none-selected">No conversation selected. Choose a session from the list on the left to open its messages and transcript.</p>;
  }

  return (
    <div class="mc-app" data-mc-next data-session-selected={selected || requestsRoute !== null || nodeRoute || traffic || workspace || legacy ? "" : undefined} data-renders={renders.current}>
      <header class="mc-bar">
        <button type="button" class="mc-btn mc-drawer-toggle" data-drawer-toggle aria-expanded={Boolean((!selected && requestsRoute === null && !nodeRoute && !traffic && !workspace && !legacy) || drawerOpen)}
          onClick={() => setDrawerOpen(!drawerOpen)}>Sessions</button>
        <h1><Icon d="M2 4l6 8-6 8M9 4l6 8-6 8M22 4l-6 8 6 8"/> Mission Control</h1>
        <a class="mc-tabs" aria-current={!traffic && !nodeRoute && requestsRoute === null ? "page" : undefined}
          href={last ? formatHash(last) : "#/"}><Icon d="M3 3h18v14H9l-6 4zM7 8h10M7 12h7"/>Sessions</a>
        {!client.viewer ? <a class="mc-tabs" aria-current={traffic ? "page" : undefined} href="#/graph"><Icon d="M7 5h10M5 7l7 12 7-12M3 3h4v4H3zM17 3h4v4h-4zM10 17h4v4h-4z"/>Graph</a> : null}
        {nodeRoute || all.length ? <a class="mc-tabs" aria-current={nodeRoute ? "page" : undefined}
          href={nodeRoute || nodeHash(last?.node ?? all[0].node)}><Icon d="M3 3h18v7H3zM3 14h18v7H3zM6 6h3M6 17h3"/>Nodes</a> : null}
        <a class="mc-tabs" aria-current={requestsRoute !== null ? "page" : undefined} href={requestsHref()}><Icon d="M3 12l3-8h12l3 8v8H3zM3 12h5l2 3h4l2-3h5"/>Requests {waiting.size ? <b aria-hidden="true">{waiting.size}</b> : null}</a>
        <ConnectionStatus client={client} />
        <a class="mc-btn" href="/">Current view</a>
        {!client.stopped ? <div ref={mountAccount} /> : null}
        {client.stopped === "auth" ? <a class="mc-btn" href="/login">Sign in again</a> : null}
        {client.stopped === "reload" ? <button type="button" class="mc-btn" data-reload-required="true" onClick={() => window.location.reload()}>Reload</button> : null}
      </header>
      <div class="mc-body">
        <Picker client={client} conversations={all} waiting={waiting} atAddress={atAddress} pinned={pinned}
          selected={selected?.key ?? null} drawerOpen={(!selected && requestsRoute === null && !nodeRoute && !traffic && !workspace && !legacy) || drawerOpen} host={host} onHost={setHost} />
        <main class="mc-main">{main}</main>
      </div>
    </div>
  );
}

export { Fragment };
