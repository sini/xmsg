import { harnessRowTop, legacyTranscriptNotice } from "../../mc-roster/src/harness-pages.ts";
/**
 * The preview's views. Nothing here is rebuilt on a timer: the message list re-renders only when
 * its own rows or texts change, the clocks and status lines tick in their own small components,
 * and the draft is an uncontrolled textarea that no update rewrites. Selection, focus, scroll and
 * draft are kept by that design, and the tests assert it.
 */
import { Component, Fragment, h } from "preact";
import type { ComponentChildren } from "preact";
import { useEffect, useLayoutEffect, useRef, useState } from "preact/hooks";
import type { HarnessEvent, HarnessLiveDisplay } from "../../mc-roster/src/protocol.ts";
import { type ChannelMessageRow, type ResolvedAddressName, formatAgeMs, resolveAddressName } from "../../mc-roster/src/projection.ts";
import { type StatusReading, describeStatus, endpointStatus, formatWhen, nodeIsStale } from "../../mc-roster/src/status.ts";
import { hostGroup } from "../../mc-roster/src/tree.ts";
import { type Client, type FetchJob, type HarnessLiveView, type SendState, decisionBusy, sendBusy } from "./client.ts";
import {
  type Access, type Conversation, DEFAULT_FILTERS, type PendingRequest, type Place, type RowText, type StreamFilters,
  decisionKey, forgetPlaces, formatHash, hasAnyTranscriptFilter, hasAttention, harnessTarget, listConversations,
  loadFilters, loadPlace, pickerGroups, requestAtAddress, parseHash, partition, purgeObsolete, recallLast, rememberLast,
  requestCoverage, actionText, requestsFor, requestsHref, rowText, rowsFor, sanitize, saveFilters, savePlace,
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
  stale_cursor: "the transcript changed since its last page",
};

/** Where a read's answer means more than the code's general words. */
const SPECIFIC_WORDS: Record<string, string> = {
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
  else if (client.stopped === "incompatible") text = "Needs a newer page: reload";
  return (
    <span class="mc-conn" data-connection={text} role="status">
      {text}
      {store.serverAtMs ? <span class="mc-muted"> · {formatWhen(store.nowServerMs(now), store.nowServerMs(now))}</span> : null}
    </span>
  );
}

/** The selected session's live status line: its own component, so heartbeats stop here. */
function SessionStatus({ client, node, id }: { client: Client; node: string; id: string }) {
  const now = useNow(client);
  const store = client.store;
  const nv = store.nodes.get(node);
  const entry = nv?.endpoints.find((e) => e.descriptor.id === id);
  if (!nv || !entry) return <span class="mc-status" data-session-status="gone">no longer reported</span>;
  const stale = nodeIsStale(store, nv);
  const reading = endpointStatus(entry, nv, stale, store.nowServerMs(now) / 1000);
  const text = describeStatus(reading, store.nowServerMs(now));
  return (
    <span class={`mc-status mc-status-${reading.status}`} data-session-status={reading.status}>
      {stale ? `Lost contact: ${text}` : text}
    </span>
  );
}

function RequestSummary({ client, waiting, atAddress }: { client: Client; waiting: number; atAddress: number }) {
  const { complete, unread } = requestCoverage(client);
  const who = client.viewer ? "waiting on a person" : waiting === 1 ? "needs you" : "need you";
  const at = atAddress ? `${atAddress} with a request at this address (not verified as needing you)` : "";
  if (waiting > 0) {
    return (
      <p class="mc-req-summary" data-requests="waiting">
        {waiting} session{waiting === 1 ? "" : "s"} {who}{at ? ` · ${at}` : ""}{complete ? "" : " · not every host was read"}
      </p>
    );
  }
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
  return (
    <li>
      <a href={formatHash(c)} class="mc-session" data-session={c.key} data-inactive-session={inactive ? "" : undefined}
        aria-current={c.key === selected ? "true" : undefined}>
        <span class={`mc-dot mc-dot-${c.status.status}`} role="img" aria-label={tip} title={tip} />
        <span class="mc-session-name">{c.name}</span>
        {waiting.has(c.key)
          ? <span class="mc-needs" data-needs-you>{client.viewer ? "waiting" : "needs you"}</span>
          : atAddress.has(c.key) ? <span class="mc-at-address" data-at-address>request at this address</span> : null}
        <span class="mc-session-sub">{c.harness} · {c.host}{inactive ? ` · ${c.status.label}` : ""}</span>
      </a>
    </li>
  );
}

function Picker({ client, conversations, waiting, atAddress, pinned, selected, host, onHost }: {
  client: Client; conversations: Conversation[]; waiting: Set<string>; atAddress: Set<string>; pinned: Set<string>;
  selected: string | null; host: string; onHost: (h: string) => void;
}) {
  // Tab memory only: the inactive line starts folded in every new tab.
  const [showInactive, setShowInactive] = useState(false);
  const [showLegend, setShowLegend] = useState(false);
  const hosts = [...new Map(conversations.map((c) => [hostGroup(c.node).key, hostGroup(c.node).label])).entries()]
    .sort((a, b) => a[1].localeCompare(b[1]));
  const shown = conversations.filter((c) => host === "" || hostGroup(c.node).key === host);
  const serverNowMs = client.store.nowServerMs(Date.now());
  const { active, inactive } = pickerGroups(client.store, shown, pinned, serverNowMs / 1000);
  // The open session stays in view under a folded line.
  const loose = showInactive ? undefined : inactive.find((c) => c.key === selected);
  const row = (c: Conversation, off: boolean) => (
    <SessionRow key={c.key} client={client} c={c} waiting={waiting} atAddress={atAddress} selected={selected} inactive={off} serverNowMs={serverNowMs} />
  );
  return (
    <nav class="mc-picker" aria-label="Sessions">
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
        {active.map((c) => row(c, false))}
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
      {inactive.length > 0 ? (
        <button type="button" class="mc-inactive-toggle" data-inactive-toggle aria-expanded={showInactive}
          onClick={() => setShowInactive(!showInactive)}>
          {inactive.length} inactive ({showInactive ? "hide" : "show"})
        </button>
      ) : null}
      {showInactive ? <ul class="mc-sessions" data-inactive-sessions>{inactive.map((c) => row(c, true))}</ul> : null}
      {loose ? <ul class="mc-sessions" data-inactive-sessions>{row(loose, true)}</ul> : null}
    </nav>
  );
}

/** "history": read-only rows at the address that no generation binding ties to this conversation. */
type Scope = "history" | "bound";

type FoldRowEntry = { row: ChannelMessageRow; text: Extract<RowText, { kind: "none" | "pending" }> };

type Item =
  | { kind: "msg"; scope: Scope; row: ChannelMessageRow; text: RowText }
  | { kind: "fold"; scope: Scope; key: string; rows: FoldRowEntry[] }
  | { kind: "section"; scope: Scope; key: string; label: string }
  | { kind: "tx"; scope: "bound"; key: string; ev: HarnessEvent | HarnessLiveDisplay; sortAt: number };

function itemSortAt(it: Item): number {
  if (it.kind === "msg") return it.row.first_at * 1000;
  if (it.kind === "fold") return it.rows[0].row.first_at * 1000;
  if (it.kind === "tx") return it.sortAt;
  return 0;
}

/** Rows with text stay in the reading stream; each non-text run with at least one settled reason
 * folds into one line so transient pending reads never split a fold. */
export function readingItems(
  rows: ChannelMessageRow[],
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
    if (text.kind === "none") {
      if (filters.xmsgMeta) run.push({ row, text });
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
    : it.kind === "tx" ? `${it.key}:${it.ev.kind}`
    : `${it.row.key}:${it.text.kind}:${it.text.kind === "text" ? it.text.text.length : ""}`).join("|");
}

interface ListProps {
  items: Item[];
  sig: string;
  place: Place;
  names: (address: string | undefined) => ResolvedAddressName;
  serverNow: number;
  folds: Map<string, boolean>;
  onWant: (job: FetchJob) => void;
  onPlace: () => void;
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
export class MessageList extends Component<ListProps> {
  private box: HTMLElement | null = null;
  private observer: IntersectionObserver | null = null;
  private resizeObserver: ResizeObserver | null = null;
  private jobs = new Map<Element, FetchJob[]>();
  private restoring = true;
  private pinAnchor = true;
  private restoringAnchor: { row: string; offset: number } | null = null;
  private adjusting = false;
  private unmounted = false;
  private onSelection = () => this.recordSelection();
  private onScroll = () => this.recordAnchor();
  private onReaderInput = () => { this.restoring = false; this.pinAnchor = false; };

  shouldComponentUpdate(next: ListProps): boolean {
    return next.sig !== this.props.sig;
  }

  componentDidMount(): void {
    this.observer = new IntersectionObserver((entries) => {
      for (const e of entries) {
        const jobs = e.isIntersecting ? this.jobs.get(e.target) : undefined;
        if (jobs) for (const job of jobs) this.props.onWant(job);
      }
    }, { root: this.box, rootMargin: "400px 0px" });
    if (typeof ResizeObserver !== "undefined" && this.box?.firstElementChild) {
      this.resizeObserver = new ResizeObserver(() => this.repinAnchor());
      this.resizeObserver.observe(this.box.firstElementChild);
    }
    document.fonts?.ready.then(() => { if (!this.unmounted) this.repinAnchor(); });
    document.addEventListener("selectionchange", this.onSelection);
    this.box?.addEventListener("scroll", this.onScroll, { passive: true });
    // The reader's own scroll ends a restore still waiting for text: never fight their hand.
    for (const ev of ["wheel", "touchstart", "keydown", "mousedown"]) {
      this.box?.addEventListener(ev, this.onReaderInput, { passive: true });
    }
    this.restoringAnchor = this.props.place.anchor ? { ...this.props.place.anchor } : null;
    this.restore();
    this.observePending();
  }

  componentWillUnmount(): void {
    this.unmounted = true;
    this.observer?.disconnect();
    this.resizeObserver?.disconnect();
    document.removeEventListener("selectionchange", this.onSelection);
    this.box?.removeEventListener("scroll", this.onScroll);
    for (const ev of ["wheel", "touchstart", "keydown", "mousedown"]) this.box?.removeEventListener(ev, this.onReaderInput);
  }

  getSnapshotBeforeUpdate(): { row: string; offset: number; fallbacks: string[] } | null {
    if (this.restoring) return this.props.place.anchor ? { ...this.props.place.anchor, fallbacks: [] } : null;
    const anchor = this.anchorNow();
    if (!anchor || !this.box) return null;
    const all = [...this.box.querySelectorAll<HTMLElement>("[data-item]")].map((e) => e.dataset.item!).filter(Boolean);
    const idx = all.indexOf(anchor.row);
    const fallbacks = idx >= 0
      ? [...all.slice(idx + 1), ...all.slice(0, idx).reverse()]
      : all;
    return { ...anchor, fallbacks };
  }

  componentDidUpdate(_p: ListProps, _s: unknown, anchor: { row: string; offset: number; fallbacks: string[] } | null): void {
    if (this.restoring) this.restore();
    else if (anchor) {
      if (this.box && !this.box.querySelector(`[data-item="${CSS.escape(anchor.row)}"]`)) {
        const fb = anchor.fallbacks.find((row) => this.box!.querySelector(`[data-item="${CSS.escape(row)}"]`));
        if (fb) this.scrollToAnchor({ row: fb, offset: 0 });
      } else {
        this.scrollToAnchor(anchor);
      }
    } else {
      this.scrollToAnchor(null);
    }
    this.observePending();
  }

  /** The first row whose bottom is in view, or null when the reader is at the bottom. */
  private anchorNow(): { row: string; offset: number } | null {
    const box = this.box;
    if (!box) return null;
    if (box.scrollHeight - box.scrollTop - box.clientHeight < 4) return null;
    const top = box.getBoundingClientRect().top;
    for (const el of box.querySelectorAll<HTMLElement>("[data-item]")) {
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
      box.scrollTop = box.scrollHeight;
      return true;
    }
    const el = box.querySelector<HTMLElement>(`[data-item="${CSS.escape(anchor.row)}"]`);
    if (!el) return false;
    box.scrollTop += el.getBoundingClientRect().top - box.getBoundingClientRect().top - anchor.offset;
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
    const placed = this.scrollToAnchor(place.anchor);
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
    requestAnimationFrame(() => { this.adjusting = false; });
  }

  private repinAnchor(): void {
    if (!this.pinAnchor || !this.props.place.anchor) return;
    this.adjusting = true;
    this.scrollToAnchor(this.restoringAnchor ?? this.props.place.anchor);
    requestAnimationFrame(() => { this.adjusting = false; });
  }

  private recordAnchor(): void {
    if (this.restoring || this.adjusting) return;
    this.props.place.anchor = this.anchorNow();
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
        this.jobs.set(el, [it.text.job]);
        this.observer.observe(el);
      }
    }
    for (const el of this.box.querySelectorAll<HTMLElement>("[data-fold]")) {
      const it = this.props.items.find((i) => i.kind === "fold" && i.key === el.dataset.item);
      if (it?.kind === "fold") {
        const jobs = it.rows.flatMap((r) => (r.text.kind === "pending" ? [r.text.job] : []));
        if (jobs.length > 0) {
          this.jobs.set(el, jobs);
          this.observer.observe(el);
        }
      }
    }
  }

  render({ items, names, serverNow, folds, onWant }: ListProps) {
    return (
      <div class="mc-stream" ref={(el) => { this.box = el as HTMLElement | null; }} tabIndex={0}
        aria-label="Messages" data-stream>
        <ol class="mc-items" aria-live="polite" aria-relevant="additions">
          {items.map((it, idx) => it.kind === "msg"
            ? <MessageRow key={it.row.key} scope={it.scope} row={it.row} text={it.text} names={names} serverNow={serverNow} onWant={onWant} />
            : it.kind === "section"
              ? <li key={it.key} class={`mc-section mc-section-${it.scope}`} data-item={it.key} data-section={it.scope}>{it.label}</li>
              : it.kind === "tx"
                ? transcriptEvent(it.ev, idx, it.key)
                : <FoldRow key={it.key} item={it} names={names} serverNow={serverNow} folds={folds} />)}
        </ol>
      </div>
    );
  }
}

function MessageRow({ scope, row, text, names, serverNow, onWant }: {
  scope: Scope; row: ChannelMessageRow; text: RowText; names: (a: string | undefined) => ResolvedAddressName; serverNow: number;
  onWant: (job: FetchJob) => void;
}) {
  const at = row.first_at * 1000;
  const from = names(row.from);
  const to = names(row.to);
  return (
    <li class={`mc-msg${row.reply_id !== undefined ? " mc-reply" : ""}${text.kind === "pending" ? " mc-pending" : ""}`}
      data-item={row.key} data-scope={scope} data-pending={text.kind === "pending" ? "" : undefined}
      aria-busy={text.kind === "pending" ? "true" : undefined}>
      <div class="mc-msg-head">
        <span class="mc-who" title={from.title}>{from.text}</span>
        <span class="mc-arrow" aria-hidden="true">→</span>
        <span class="mc-who" title={to.title}>{to.text}</span>
        {row.reply_id !== undefined ? <span class="mc-tag">reply</span> : null}
        <time class="mc-time" dateTime={new Date(at).toISOString()}>{formatWhen(at, serverNow)}</time>
      </div>
      {text.kind === "text"
        ? <p class="mc-text" data-text={row.key}>{text.text}{text.recipientCopy ? <em class="mc-muted"> (recipient copy)</em> : null}{text.truncated ? <em class="mc-muted"> (truncated at its node)</em> : null}</p>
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
    <li class="mc-fold" data-item={item.key} data-fold={item.key} data-scope={item.scope}>
      <details open={folds.get(item.key) ?? false}
        onToggle={(e) => folds.set(item.key, (e.currentTarget as HTMLDetailsElement).open)}>
        <summary data-fold-reason>
          {n} message{n === 1 ? "" : "s"} without text: {reason}{pending > 0 ? ` (loading ${pending})` : ""} · {first === last ? first : `${first}–${last}`}
        </summary>
        <ul class="mc-fold-rows">
          {item.rows.map(({ row, text }) => {
            const from = names(row.from);
            const to = names(row.to);
            return (
              <li key={row.key}><span title={from.title}>{from.text}</span> → <span title={to.title}>{to.text}</span> · {formatWhen(row.first_at * 1000, serverNow)}
                {row.reply_id !== undefined ? " · reply" : ""}{text.kind === "none" ? (whys.size > 1 ? ` · ${plainWhy(text.why)}` : "") : " · loading"}</li>
            );
          })}
        </ul>
      </details>
    </li>
  );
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
 * being typed. Enter inserts a newline and the button sends, as in the current client. The send
 * controls and outcome re-render on their own (SendBar).
 */
class Composer extends Component<ComposerProps> {
  private box: HTMLTextAreaElement | null = null;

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
        <textarea id="mc-draft" data-draft rows={2} placeholder={`Message to ${name}`} defaultValue={place.draft}
          ref={(el) => { this.box = el as HTMLTextAreaElement | null; }}
          onInput={(e) => { place.draft = (e.currentTarget as HTMLTextAreaElement).value; onPlace(); }} />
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
  unavailable: `${UNAVAILABLE} right now; try again shortly`,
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
  switch (s.stage) {
    case "preparing": return "Sending: preparing; nothing is committed yet.";
    case "committing": return "Sending: committed, waiting for the receipt. Not settled.";
    case "sent": return (s.deliveryOutcome === "queued" || s.deliveryOutcome === "accepted")
      ? `Queued: receipt for message ${s.messageId ?? "(no id reported)"}. It appears in this conversation when Mission Control observes it.`
      : `Sent: receipt for message ${s.messageId ?? "(no id reported)"}. It appears in this conversation when Mission Control observes it.`;
    case "refused": return s.code && SEND_NOT_SENT[s.code]
      ? `Not sent: ${SEND_NOT_SENT[s.code]}. The draft is kept.`
      : `Not sent: ${SEND_REFUSALS[s.code ?? ""] ?? "Mission Control refused this send; try again or send from a terminal"}. The draft is kept.`;
    default: return "Outcome unknown: the send was committed but no receipt settled it. Check this conversation before sending again; nothing is resent automatically.";
  }
}

/** The send button and the send's outcome. Re-renders on its own; it never touches the draft except to clear it on a confirmed send. */
function SendBar({ client, conv, place, box }: { client: Client; conv: Conversation; place: Place; box: () => HTMLTextAreaElement | null }) {
  const [, setV] = useState(0);
  useEffect(() => client.on((c) => { if (c === "data") setV((v) => v + 1); }), [client]);
  const state = client.sends.get(conv.key);
  useEffect(() => {
    if (state?.stage !== "sent" || state.cleared) return;
    state.cleared = true;
    // Cleared only when the draft is still exactly what was sent; anything typed since stays.
    const el = box();
    if (el && el.value.trim() === state.text) el.value = "";
    if (place.draft.trim() === state.text) place.draft = "";
  });
  const blocked = client.sendBlocked(conv);
  const busy = sendBusy(state?.stage);
  return (
    <div class="mc-send">
      <button type="submit" class="mc-btn mc-btn-go" data-send disabled={blocked !== null || busy}>
        {busy ? "Sending…" : "Send"}
      </button>
      {state ? (
        <p class={`mc-send-state mc-send-${state.stage}`} role="status" aria-live="polite" aria-atomic="true" data-send-state={state.stage}
          data-send-code={state.code ?? ""} data-message-id={state.messageId ?? ""}>{sendText(state)}</p>
      ) : null}
      {blocked !== null && !busy ? <p class="mc-muted mc-note" data-send-blocked={blocked}>{CANNOT_SEND[blocked]}</p> : null}
      <p class="mc-muted mc-note">Drafts stay in this tab and are never stored. Enter adds a new line; Send sends.</p>
    </div>
  );
}

const REFUSALS: Record<string, string> = {
  target_changed: "the session changed since this request was shown; reopen the current session or answer in the session",
  expired: "the approval expired before it could run; if the session still waits, answer in the session",
  already_decided: "it was already decided; wait for the card to clear or check the session",
  stale_approval: "the approval was replaced by a newer one; wait for the updated card or open Requests",
  not_pending: "it is no longer pending; refresh or check the session",
  executor_unreachable: "the executor could not be reached; wait for the host to reconnect or answer in the session",
  forbidden: "this sign-in may not decide it; sign in with an approver grant or answer in the session",
};

/** Checks made here before commit; nothing was committed when one fails. */
const NOT_SENT: Record<string, string> = {
  local_unverifiable: "the server's prepared decision does not name the approval, so Mission Control cannot tie it to this one; open Requests or answer in the session",
  local_mismatch: "the server prepared something other than what you chose (session, approval, tool or expiry); wait for the card to refresh or open Requests",
  local_changed: "the request changed before your decision was committed (replaced, answered, changed or expired); check the updated card or the session",
};

/** Exactly where a decision stands: prepared is not settled, and only a receipt settles it. */
function decisionText(state: string, choice: string, code: string | undefined, reconciled: boolean): string {
  switch (state) {
    case "preparing": return `Preparing your ${choice}; not sent to the executor yet.`;
    case "committing": return `Sent your ${choice}; waiting for the executor's receipt. Not settled.`;
    case "admitted": return `Receipt: the executor admitted your ${choice}. The card clears when the executor reports the request answered.`;
    case "refused": return code && NOT_SENT[code]
      ? `Not sent: ${NOT_SENT[code]}.`
      : `Not applied: ${REFUSALS[code ?? ""] ?? "the executor refused this request; open Requests or answer in the session"}.`;
    default:
      if (code === "held") return `Held: the server holds your ${choice}; its outcome is not settled. Do not decide again here.`;
      return reconciled
        ? `Outcome unknown: its receipt did not settle your ${choice}. Answer in the session; do not decide again here.`
        : `Outcome unknown: no receipt settled your ${choice} yet; checking its original receipt. Do not decide again here.`;
  }
}

/** The approval window, ticking on its own so the card around it never re-renders for the clock. */
function Expiry({ client, at }: { client: Client; at: number }) {
  const now = client.store.nowServerMs(useNow(client));
  return <span class="mc-muted" data-expiry>{at > now ? `expires ${formatWhen(at, now)}` : "expired"}</span>;
}

const CURRENT_REQUESTS = "/#/requests";
const UNATTESTED = "Matched to this conversation by its address only: the executor does not attest which generation of the session it belongs to.";

interface CardsProps {
  client: Client;
  requests: PendingRequest[];
  sig: string;
}

/**
 * The conversation's open requests. Kept apart from heartbeats: it re-renders only when a request
 * or its decision changes, keys each card on the request, and never moves focus.
 */
class RequestCards extends Component<CardsProps> {
  shouldComponentUpdate(next: CardsProps): boolean {
    return next.sig !== this.props.sig;
  }

  render({ client, requests }: CardsProps) {
    if (requests.length === 0) return null;
    return (
      <section class="mc-requests" aria-label="Requests in this conversation" data-requests-pane>
        {requests.map((r) => <RequestCard key={r.key} client={client} req={r} />)}
      </section>
    );
  }
}

function RequestCard({ client, req }: { client: Client; req: PendingRequest }) {
  const head = req.unattested && req.kind !== "expired" ? "Request at this address"
    : { decide: "Needs your decision", handoff: "Needs your decision", answer: "Still open", expired: "Expired",
      waiting: "Waiting on a person" }[req.kind];
  const d = req.decide;
  const state = d ? client.store.executorDecisions.get(decisionKey(d.node, d.session, d.generation, d.approvalRef)) : undefined;
  const busy = decisionBusy(state?.state);
  return (
    <article class={`mc-req mc-req-${req.kind}`} data-request={req.key} data-request-kind={req.kind}>
      <p class="mc-req-head">
        <strong>{head}:</strong> {req.what}
        {req.expiresAt !== undefined && req.kind !== "expired" ? <> · <Expiry client={client} at={req.expiresAt} /></> : null}
      </p>
      {req.what.startsWith("approval") ? (
        <p class="mc-req-action" data-action>
          {actionText(req.action) ? <>Action: {actionText(req.action)}</> : "No action summary reported."}
        </p>
      ) : null}
      {d ? (
        <div class="mc-req-actions">
          <button type="button" class="mc-btn mc-btn-go" data-decide="approve" disabled={busy}
            onClick={() => client.decide(d, "approve")}>Approve</button>
          <button type="button" class="mc-btn" data-decide="deny" disabled={busy}
            onClick={() => client.decide(d, "deny")}>Deny</button>
        </div>
      ) : null}
      {state ? <p class="mc-req-state" data-decide-status={state.state} data-decide-code={state.code ?? ""} role="status" aria-live="polite" aria-atomic="true">
        {decisionText(state.state, state.choice, state.code, client.wasReconciled(state.requestId))}</p> : null}
      {state?.code === "local_unverifiable" && d ? (
        <p class="mc-req-note" data-handoff>
          <a href={requestsHref(d.node, d.session, d.generation)} target="_blank" rel="noopener" data-open-in-requests>Open in Requests</a>
          {" "}or answer in the session.
        </p>
      ) : null}
      {req.kind === "handoff" ? (
        <p class="mc-req-note" data-handoff>
          <a href={req.href} target="_blank" rel="noopener" data-open-in-requests>Open in Requests</a>
          {" "}or answer in the session.
        </p>
      ) : null}
      {req.unattested ? <p class="mc-req-note mc-muted" data-unattested>{UNATTESTED}</p> : null}
      {req.kind === "answer" ? (
        <p class="mc-req-note" data-answer-in-session>
          Answer in the session (still open). <a href={CURRENT_REQUESTS} target="_blank" rel="noopener">Open the current Requests view</a>
        </p>
      ) : null}
      {req.kind === "expired" ? (
        <p class="mc-req-note" data-expired>
          Expired at {formatWhen(req.expiresAt!, client.store.nowServerMs(Date.now()))}; not decidable here. If the session
          still waits, answer it in the session. <a href={CURRENT_REQUESTS} target="_blank" rel="noopener">Current Requests view</a>
        </p>
      ) : null}
      {req.kind === "waiting" ? <p class="mc-req-note mc-muted" data-no-action>Observers see who is waiting; they cannot act on requests.</p> : null}
    </article>
  );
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
    return (
      <li key={key} data-harness-row={key} data-item={dataItem} data-tx-kind={txKind} class={`mc-tx mc-tx-${ev.role}`}>
        <strong>{ev.role === "user" ? "User" : "Assistant"}</strong>
        <p class="mc-tx-text">{ev.content.text}{ev.content.truncated ? <em class="mc-muted"> (truncated)</em> : null}</p>
      </li>
    );
  }
  if (ev.kind === "tool_call" || ev.kind === "tool_result") {
    const field = ev.kind === "tool_call" ? ev.arguments : ev.output;
    return (
      <li key={key} data-harness-row={key} data-item={dataItem} data-tx-kind={txKind} class="mc-tx mc-tx-tool">
        <details>
          <summary>{ev.kind === "tool_call" ? `Tool call: ${sanitize(ev.name)}` : "Tool result"}</summary>
          <pre class="mc-tx-pre">{field.text}{field.truncated ? "\n(truncated)" : ""}</pre>
        </details>
      </li>
    );
  }
  const anyEv = ev as { kind: string; content?: { text: string; truncated?: boolean }; text?: string };
  if (anyEv.kind === "thinking" || anyEv.kind === "reasoning") {
    const text = anyEv.content?.text ?? anyEv.text ?? "";
    return (
      <li key={key} data-item={dataItem} data-tx-kind={txKind} class="mc-tx mc-tx-thinking">
        <details>
          <summary>Thinking</summary>
          <pre class="mc-tx-pre">{text}{anyEv.content?.truncated ? "\n(truncated)" : ""}</pre>
        </details>
      </li>
    );
  }
  return <li key={key} data-harness-row={key} data-item={dataItem} data-tx-kind={txKind} class="mc-tx mc-muted">{"error" in ev && ev.error ? "turn ended with an error" : ev.kind.replace(/_/g, " ")}</li>;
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

function LiveTranscript({ client, view, filters, restart }: {
  client: Client; view: HarnessLiveView | null; filters: StreamFilters; restart: () => void;
}) {
  const latest = view?.checkpoint?.offset ?? 0;
  const box = useRef<HTMLDivElement>(null);
  const previousBox = useRef<HTMLDivElement | null>(null);
  const following = useRef(view?.place?.following ?? true);
  const incarnation = useRef(view?.checkpoint?.incarnation);
  const [seen, setSeen] = useState(view?.place?.seen ?? 0);
  const read = client.harness;
  const archive = view && read?.node === view.node && read.session === view.session
    && read.liveBefore?.incarnation === view.checkpoint?.incarnation && read.liveBefore ? read : null;
  const first = view?.rows[0]?.offset;
  const before = archive?.liveBefore ?? (view?.checkpoint && first !== undefined
    ? { incarnation: view.checkpoint.incarnation, offset: first } : undefined);
  const canPage = !!(before && client.has("harness_transcript_tail") && client.has("harness_live_history")
    && (!archive?.page || archive.page.next_cursor)
    && (!archive?.error || archive.error === "unavailable" || archive.error === "rate_limited"));
  const archived = archive?.page?.events;
  const anchor = useRef<{ row: number; top: number }>();
  const previousTop = useRef(0);
  const rememberArchiveAnchor = () => {
    if (!box.current || first === undefined) return;
    const row = archived?.length ? -archived.length : first;
    const top = harnessRowTop(box.current, row);
    if (top !== undefined) anchor.current = { row, top };
  };
  const loadEarlier = () => {
    if (!view || !before || !canPage || archive?.pending !== undefined) return;
    rememberArchiveAnchor();
    client.readHarness(view.node, view.session, archive?.page?.next_cursor, before);
  };
  const jump = () => {
    following.current = true;
    if (box.current) {
      box.current.scrollTop = box.current.scrollHeight;
      previousTop.current = box.current.scrollTop;
      if (view) view.place = { top: box.current.scrollTop, following: true, seen: latest };
    }
    setSeen(latest);
  };
  useLayoutEffect(() => {
    const next = view?.checkpoint?.incarnation;
    if (next !== incarnation.current) following.current = true;
    incarnation.current = next;
    if (following.current) jump();
    else if (box.current && box.current !== previousBox.current && view?.place) box.current.scrollTop = view.place.top;
    previousBox.current = box.current;
  }, [latest, view?.checkpoint?.incarnation]);

  useLayoutEffect(() => {
    const element = box.current;
    const saved = anchor.current;
    const top = element && saved && harnessRowTop(element, saved.row);
    if (element && saved && typeof top === "number") {
      element.scrollTop += top - saved.top;
      previousTop.current = element.scrollTop;
    }
    anchor.current = undefined;
  }, [archived]);

  if (!view || view.state === "opening") {
    return <p class="mc-state" data-live-transcript-state="opening">Loading the live transcript… Reading from the host; wait a moment.</p>;
  }
  if (view.state === "gap" || view.state === "error") {
    return (
      <p class="mc-state" data-live-transcript-state={view.state} role="status" aria-live="polite">
        {view.state === "gap"
          ? "Some live transcript entries were missed because the stream fell behind or reconnected. Select Load latest transcript to catch up."
          : `Live transcript unavailable: ${plainWhy(`transcript:${view.error}`)}. Select Load latest transcript to try again.`}
        {" "}<button type="button" class="mc-btn" onClick={restart}>Load latest transcript</button>
      </p>
    );
  }
  return (
    <>
      <div class="mc-tx-status">
        <span class="mc-muted" data-live-transcript-state={view.state}>
          {view.state === "reconnecting" ? "Live stream disconnected; reconnecting automatically…" : "Live"}
        </span>
        {latest > seen ? <button type="button" class="mc-btn" onClick={jump}>New transcript entries</button> : null}
      </div>
      <div class="mc-live-transcript" ref={box} onScroll={(event) => {
        const el = event.currentTarget;
        following.current = el.scrollHeight - el.clientHeight - el.scrollTop <= 8;
        const appliedSeen = following.current ? latest : seen;
        view.place = { top: el.scrollTop, following: following.current, seen: appliedSeen };
        if (following.current) setSeen(appliedSeen);
        const up = el.scrollTop < previousTop.current;
        previousTop.current = el.scrollTop;
        if (archive?.pending !== undefined) rememberArchiveAnchor();
        else if (up && el.scrollTop <= 32 && !archive?.error) loadEarlier();
      }}>
        {canPage ? <button type="button" class="mc-btn" onClick={loadEarlier} disabled={archive?.pending !== undefined}>
          {archive?.error ? "Try again" : "Load earlier"}
        </button> : archive?.error ? <p class="mc-muted">Earlier transcript could not be loaded from this node. Scroll up again or reload once the host is reachable.</p> : null}
        {archive?.liveBefore && first !== undefined && first > archive.liveBefore.offset
          ? <p class="mc-muted">Some earlier live entries left this view because the in-memory window is bounded. Use Load earlier to read them from the archive.</p> : null}
        {view.rows.length === 0 ? <p class="mc-state">No transcript entries yet.</p> : null}
        <ol class="mc-tx-events" data-transcript-events aria-live="polite" aria-relevant="additions">
          {archived?.map((event, index) => transcriptEvent(event, index - archived.length))}
          {view.rows.filter((row) => filters[transcriptFilterKey(row.display)]).map((row) => transcriptEvent(row.display, row.offset))}
        </ol>
      </div>
    </>
  );
}

/**
 * The session's harness transcript: a separate source from xmsg, read with the existing
 * `harness_transcript` read under the same grant as the current view. Read-only: nothing here writes.
 */
function TranscriptPane({ client, conv, filters }: { client: Client; conv: Conversation; filters: StreamFilters }) {
  const preferred = harnessTarget(client, conv);
  const live = client.harnessLive?.key === conv.key ? client.harnessLive : null;
  const target = live?.state === "unsupported" ? harnessTarget(client, conv, false) : preferred;
  const read = client.harness;
  const mine = typeof target !== "string" && !read?.liveBefore && read?.node === target.node && read.session === target.session ? read : null;
  const wsOpen = client.store.wsOpen;
  const box = useRef<HTMLElement>(null);
  const anchor = useRef<{ row: number; top: number }>();
  const scrollTop = useRef(0);
  const pageLength = mine?.page?.events.length ?? 0;
  const newestFirst = mine?.page?.newest_first;
  useLayoutEffect(() => {
    const viewport = box.current;
    if (!viewport || !newestFirst) return;
    const saved = anchor.current;
    const top = saved && harnessRowTop(viewport, saved.row);
    viewport.scrollTop = saved && top !== undefined
      ? viewport.scrollTop + top - saved.top : viewport.scrollHeight;
    scrollTop.current = viewport.scrollTop;
    anchor.current = undefined;
  }, [conv.key, mine?.page]);
  const rememberAnchor = () => {
    if (!box.current || !pageLength) return;
    const row = -pageLength;
    const top = harnessRowTop(box.current, row);
    if (top !== undefined) anchor.current = { row, top };
  };
  const loadEarlier = () => {
    if (typeof target === "string" || mine?.pending !== undefined || !mine?.page?.next_cursor) return;
    rememberAnchor();
    client.readHarness(target.node, target.session, mine.page.next_cursor);
  };
  useEffect(() => {
    if (!wsOpen) return;
    if (typeof target === "string") {
      if (typeof preferred === "string" && client.has("harness_live_lane")) client.closeHarnessLive(conv.key);
    } else if (target.live) {
      client.watchHarnessLive(conv.key, target.node, target.session);
    } else if (!mine) {
      client.readHarness(target.node, target.session);
    }
  });
  let body: ComponentChildren;
  if (typeof target !== "string" && target.live) {
    body = <LiveTranscript client={client} view={live} filters={filters} restart={() => client.restartHarnessLive(conv.key, target.node, target.session)} />;
  } else if (typeof target === "string") body = <p class="mc-state" data-transcript-state="none">{target}</p>;
  else if (!mine || mine.pending !== undefined && !mine.page) body = <p class="mc-state" data-transcript-state="loading">Loading the harness transcript… Reading from the host; wait a moment.</p>;
  else if (mine.error === "stale_cursor") {
    body = (
      <p class="mc-state" data-transcript-state="error" role="status" aria-live="polite">The transcript changed since its last page.{" "}
        <button type="button" class="mc-btn" onClick={() => client.readHarness(target.node, target.session)}>Start over</button></p>
    );
  } else if (mine.error && !mine.page) {
    body = (
      <p class="mc-state" data-transcript-state="error" role="status" aria-live="polite">Harness transcript unavailable: {plainWhy(`transcript:${mine.error}`)}.{" "}
        <button type="button" class="mc-btn" onClick={() => client.readHarness(target.node, target.session)}>Try again</button></p>
    );
  } else {
    const page = mine.page!;
    const omitted = page.ignored_records + page.oversized_records + page.malformed_records;
    body = (
      <>
        {!page.newest_first ? <p class="mc-muted">{legacyTranscriptNotice}</p> : null}
        {page.newest_first && page.next_cursor ? (
          <button type="button" class="mc-btn" disabled={mine.pending !== undefined} onClick={loadEarlier}
            data-harness-retry={mine.error ? "" : undefined} title={mine.error ? plainWhy(`transcript:${mine.error}`) : undefined}>
            {mine.error ? "Try again" : "Load earlier"}
          </button>
        ) : null}
        {page.earlier_window_omitted ? <p class="mc-muted">Earlier transcript omitted.</p> : null}
        {omitted ? <p class="mc-muted">{omitted} record{omitted === 1 ? "" : "s"} omitted.</p> : null}
        {page.events.length === 0 ? <p class="mc-state" data-transcript-state="empty">No transcript events in this page.</p> : null}
        <ol class="mc-tx-events" data-transcript-events aria-live="polite" aria-relevant="additions">
          {page.events.filter((ev) => filters[transcriptFilterKey(ev)]).map((event, index) => transcriptEvent(event, index - page.events.length))}
        </ol>
        {page.incomplete_tail ? <p class="mc-muted">Incomplete final record omitted.</p> : null}
        {!page.newest_first && page.next_cursor ? (
          <button type="button" class="mc-btn" disabled={mine.pending !== undefined}
            onClick={loadEarlier}>Load more</button>
        ) : null}
      </>
    );
  }
  return (
    <section ref={box} class="mc-transcript" data-transcript-pane aria-label="Harness transcript, read-only"
      onScroll={(event) => {
        const top = event.currentTarget.scrollTop;
        const up = top < scrollTop.current;
        scrollTop.current = top;
        if (!newestFirst) return;
        if (mine?.pending !== undefined) rememberAnchor();
        else if (up && top <= 32 && !mine?.error) loadEarlier();
      }}>
      <p class="mc-source-note" data-transcript-label>
        Harness transcript · a separate source from the xmsg conversation, read-only. It shows what this session's
        harness recorded; nothing here sends to the session.
      </p>
      {body}
    </section>
  );
}

const FOLDS = new Map<string, Map<string, boolean>>();

type SourceTab = "xmsg" | "transcript";

function SessionActions({ client, conv }: { client: Client; conv: Conversation }) {
  if (client.viewer) return null;
  const state = client.sessionActions.get(conv.key);
  const pendingVerb = state?.target.command.verb;
  return (
    <div>
      {(["stop", "interrupt"] as const).map((verb) => {
        const action = pendingVerb === verb ? state : undefined;
        const reason = client.sessionActionUnavailable(conv, verb);
        const label = verb === "stop" ? "Stop" : "Interrupt";
        const selector = action?.target.command.target.selector;
        return (
          <div key={verb} data-stop-session={verb === "stop" ? "" : undefined}
            data-interrupt-turn={verb === "interrupt" ? "" : undefined}>
            {action?.stage === "review" && selector ? (
              <div role="group" aria-label={`Confirm ${verb}`} aria-describedby={`mc-${verb}-review`}>
                <p id={`mc-${verb}-review`}>
                  {label} {conv.name} on {conv.host} (execution generation {selector.generation}
                  {selector.kind === "turn" ? `, turn ${selector.turn_id}` : ""})?
                  {verb === "stop" ? " This ends the executor session." : " This requests cancellation of the active turn."}
                </p>
                <button type="button" class="mc-btn" onClick={() => client.confirmSessionAction(conv)}>Confirm {verb}</button>
                <button type="button" class="mc-btn" onClick={() => client.cancelSessionAction(conv.key)}>Cancel</button>
              </div>
            ) : (
              <button type="button" class="mc-btn" disabled={reason !== null || client.sessionActionBusy(conv, verb)}
                onClick={() => client.reviewSessionAction(conv, verb)}>Review {verb}</button>
            )}
            {reason ? <p class="mc-muted">{reason}</p> : null}
            <div role="status" aria-live="polite" aria-atomic="true"
              data-stop-state={verb === "stop" ? action?.stage : undefined}
              data-interrupt-state={verb === "interrupt" ? action?.stage : undefined}>
              {action?.stage === "preparing" ? `Preparing ${verb} for review.`
                : action?.stage === "committing" ? `Waiting for the ${verb} receipt.`
                : action?.stage === "admitted" ? (verb === "interrupt" ? "Cancel requested." : "The executor admitted the stop.")
                : action?.stage === "unknown" ? `The ${verb} may have run. Check executor status.`
                : action?.stage === "refused" ? `${label} refused (${action.code}).` : null}
            </div>
          </div>
        );
      })}
    </div>
  );
}

function ConversationView({ client, conv, all, chosen, onChoose, filters, onToggleFilter }: {
  client: Client; conv: Conversation; all: Conversation[];
  chosen?: SourceTab; onChoose: (tab: SourceTab) => void;
  filters: StreamFilters; onToggleFilter: (key: keyof StreamFilters) => void;
}) {
  const store = client.store;
  const epoch = useRef(client.epoch);
  // An unknown generation keeps and resumes nothing: no draft, no selection, no position.
  const unknown = conv.generation === 0;
  const place = useRef<Place>(unknown ? { anchor: null, selection: null, draft: "" } : loadPlace(conv.key)).current;
  const saveTimer = useRef<number | null>(null);
  const save = () => {
    if (unknown || client.epoch !== epoch.current) return;
    if (saveTimer.current === null) {
      saveTimer.current = window.setTimeout(() => { saveTimer.current = null; if (client.epoch === epoch.current) savePlace(conv.key, place); }, 150);
    }
  };
  useEffect(() => () => { if (!unknown && client.epoch === epoch.current) savePlace(conv.key, place); }, []);
  let folds = FOLDS.get(conv.key);
  if (!folds) FOLDS.set(conv.key, folds = new Map());

  const access: Access = { viewer: client.viewer, body: client.has("message_body"), transcript: client.has("transcript") };
  const rows = rowsFor(store, conv.id);
  const texts = rows.map((r) => rowText(store, r, access, conv.id));
  const { bound, history } = partition(rows, conv, client.bindings);
  const textOf = new Map(rows.map((r, i) => [r.key, texts[i]]));
  const earlier = [...new Set(history.map((r) => client.bindings.get(r.key)?.get(conv.id))
    .filter((g): g is number => g !== undefined && g !== conv.generation))].sort((a, b) => a - b);

  const preferred = harnessTarget(client, conv);
  const live = client.harnessLive?.key === conv.key ? client.harnessLive : null;
  const target = live?.state === "unsupported" ? harnessTarget(client, conv, false) : preferred;
  const read = client.harness;
  const mine = typeof target !== "string" && read?.node === target.node && read.session === target.session ? read : null;
  const wsOpen = client.store.wsOpen;
  const txSource: Array<{ ev: HarnessEvent | HarnessLiveDisplay; key: string }> = [];
  if (typeof target !== "string" && target.live && live && (live.state === "live" || live.state === "reconnecting")) {
    for (const row of live.rows) txSource.push({ ev: row.display, key: `tx:live:${row.offset}` });
  } else if (mine?.page) {
    mine.page.events.forEach((ev, idx) => txSource.push({ ev, key: `tx:page:${idx}` }));
  }
  const hasThinking = txSource.some(({ ev }) => transcriptFilterKey(ev) === "txThinking");
  const wantsTranscript = hasAnyTranscriptFilter(filters, hasThinking);
  const xmsgEmpty = !client.viewer && rows.length === 0 && store.historyLoaded;
  const tab = chosen ?? (xmsgEmpty ? "transcript" : "xmsg");
  useEffect(() => {
    if (!wsOpen) return;
    if (tab === "xmsg" && !wantsTranscript) {
      if (client.has("harness_live_lane")) client.closeHarnessLive(conv.key);
      return;
    }
    if (typeof target === "string") {
      if (typeof preferred === "string" && client.has("harness_live_lane")) client.closeHarnessLive(conv.key);
    } else if (target.live) {
      client.watchHarnessLive(conv.key, target.node, target.session);
    } else if (!mine) {
      client.readHarness(target.node, target.session);
    }
  });
  const txItemsTimed: Item[] = [];
  const txItemsUntimed: Item[] = [];
  for (const { ev, key } of txSource) {
    if (!filters[transcriptFilterKey(ev)]) continue;
    const ts = "timestamp" in ev ? ev.timestamp : "at" in ev ? ev.at : undefined;
    const ms = ts ? Date.parse(ts) : NaN;
    if (Number.isFinite(ms)) {
      txItemsTimed.push({ kind: "tx", scope: "bound", key, ev, sortAt: ms });
    } else {
      txItemsUntimed.push({ kind: "tx", scope: "bound", key, ev, sortAt: 0 });
    }
  }

  const historyItems = readingItems(history, history.map((r) => textOf.get(r.key)!), "history", filters);
  const boundItems = readingItems(bound, bound.map((r) => textOf.get(r.key)!), "bound", filters);
  const combinedBound = [...boundItems, ...txItemsTimed].sort((a, b) => itemSortAt(a) - itemSortAt(b));
  const items: Item[] = [];
  if (historyItems.length) {
    items.push({ kind: "section", scope: "history", key: "section:history", label:
      `History at this address · read-only. ${earlier.length ? `Includes earlier generation ${earlier.join(", ")}. ` : ""}` +
      "Retained messages to and from this address; the server does not say which session generation they belong to." });
    items.push(...historyItems);
  }
  if (history.length && !unknown) {
    items.push({ kind: "section", scope: "bound", key: "section:bound", label: "Live since you opened this session" });
  }
  items.push(...combinedBound);
  if (txItemsUntimed.length) {
    items.push({ kind: "section", scope: "bound", key: "section:tx-untimed", label: "Harness transcript · untimed (in offset order)" });
    items.push(...txItemsUntimed);
  }
  const byId = new Map(all.map((c) => [c.id, c.name]));
  const names = (a: string | undefined) => resolveAddressName(store, a, byId);
  const nameSig = [...new Set(rows.flatMap((r) => [r.from, r.to]))].map((a) => names(a).text).join(",");
  const withText = texts.filter((t) => t.kind === "text").length;
  const without = texts.filter((t) => t.kind === "none").length;
  const pending = texts.length - withText - without;
  const serverNow = store.nowServerMs(Date.now());
  const requests = requestsFor(client, conv, serverNow);
  // An empty xmsg conversation opens on the harness transcript, where the session's own work is.

  let state: ComponentChildren = null;
  if (client.viewer) state = <p class="mc-state" data-state="hidden">Observers do not receive message traffic.</p>;
  else if (rows.length === 0 && !store.historyLoaded) state = <p class="mc-state" data-state="loading">Loading message history… Reading retained messages from Mission Control; wait a moment.</p>;
  else if (rows.length === 0) state = (
    <p class="mc-state" data-state="no-messages">
      No xmsg messages with this session yet. Send a message below or open the Harness transcript tab to read harness activity.{store.historyCursor ? " Older history is not loaded; load it under Coverage." : ""}
    </p>
  );
  else if (withText === 0 && pending === 0) {
    const whys = [...new Set(texts.map((t) => (t.kind === "none" ? plainWhy(t.why) : "")))].join("; ");
    state = <p class="mc-state" data-state="bodies-unavailable">Message text unavailable for all {rows.length} messages: {whys}. Check node capture settings or your sign-in's grant.</p>;
  }

  return (
    <section class="mc-conv" data-conversation={conv.key} aria-label={`Conversation with ${conv.name}`}>
      <header class="mc-conv-head">
        <h2>{conv.name}</h2>
        <p class="mc-conv-meta">
          <span>{conv.harness} on {conv.host}</span>
          <span data-generation={conv.generation}>generation {conv.generation || "unknown"}</span>
          <SessionStatus client={client} node={conv.node} id={conv.id} />
        </p>
        <SessionActions client={client} conv={conv} />
        <div class="mc-sources" role="tablist" aria-label="Sources" onKeyDown={(e) => {
          if (!["ArrowLeft", "ArrowRight", "Home", "End"].includes(e.key)) return;
          e.preventDefault();
          const nextTab: SourceTab = e.key === "Home" ? "xmsg" : e.key === "End" ? "transcript" : tab === "xmsg" ? "transcript" : "xmsg";
          if (nextTab === "xmsg" && !wantsTranscript) client.closeHarnessLive(conv.key);
          onChoose(nextTab);
          (e.currentTarget.querySelector(`[data-source-tab="${nextTab}"]`) as HTMLElement | null)?.focus();
        }}>
          <button type="button" role="tab" class="mc-source" data-source-tab="xmsg" aria-selected={tab === "xmsg"}
            onClick={() => { if (!wantsTranscript) client.closeHarnessLive(conv.key); onChoose("xmsg"); }}>xmsg conversation</button>
          <button type="button" role="tab" class="mc-source" data-source-tab="transcript" aria-selected={tab === "transcript"}
            onClick={() => onChoose("transcript")}>Harness transcript (separate source, read-only)</button>
        </div>
        <FilterBar filters={filters} hasThinking={hasThinking} onToggle={onToggleFilter} />
        <details class="mc-coverage" data-coverage>
          <summary>Coverage</summary>
          <p>{rows.length} message{rows.length === 1 ? "" : "s"} · {withText} with text · {without} without · {pending} loading</p>
          <p class="mc-muted">
            {store.historyRetainedFrom !== undefined
              ? `Mission Control keeps history from ${formatWhen(store.historyRetainedFrom, serverNow)}; each node keeps its own window.`
              : "History window not reported yet; Mission Control has not finished loading the retention boundary. Wait a moment."}
            {store.channelTruncated ? " Older rows beyond this tab's limit were dropped to keep the view responsive; load older history on the node if needed." : ""}
          </p>
          {store.historyCursor
            ? <button type="button" class="mc-btn" onClick={() => client.requestHistory(store.historyCursor)}>Load older history</button>
            : null}
        </details>
      </header>
      <RequestCards client={client} requests={requests} sig={requestSig(client, requests)} />
      {tab === "xmsg" || xmsgEmpty ? state : null}
      {tab === "transcript" ? <TranscriptPane client={client} conv={conv} filters={filters} /> : null}
      <div class="mc-xmsg" data-xmsg-pane hidden={tab !== "xmsg"}>
        <MessageList items={items} sig={signature(items, nameSig)} place={place} names={names} serverNow={serverNow}
          folds={folds} onWant={(job) => client.want(job)} onPlace={save} />
      </div>
      {unknown
        ? <p class="mc-muted mc-note mc-composer" data-no-draft>This session reports no generation, so Mission Control keeps no draft or place for it.</p>
        : <Composer place={place} onPlace={save} name={conv.name} client={client} conv={conv} />}
    </section>
  );
}

export function App({ client }: { client: Client }) {
  const [, setVersion] = useState(0);
  const [route, setRoute] = useState<string | null>(() => parseHash(window.location.hash));
  const [sourceChoice, setSourceChoice] = useState<{ key: string; tab: SourceTab } | null>(null);
  const [filters, setFilters] = useState<StreamFilters>(() => loadFilters());
  const [host, setHost] = useState("");
  const onToggleFilter = (key: keyof StreamFilters) => {
    setFilters((prev) => {
      const next = { ...prev, [key]: !prev[key] };
      saveFilters(next);
      return next;
    });
  };
  // Read only after the hello has checked whose places these are (adoptPrincipal).
  const remembered = useRef<boolean>(!route);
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
        }
      }
      setVersion((v) => v + 1);
    });
    const onHash = () => {
      remembered.current = false;
      const next = parseHash(window.location.hash);
      if (client.harnessLive && client.harnessLive.key !== next) client.closeHarnessLive();
      setSourceChoice((choice) => choice?.key === next ? choice : null);
      setRoute(next);
    };
    window.addEventListener("hashchange", onHash);
    return () => { off(); window.removeEventListener("hashchange", onHash); };
  }, [client]);

  const store = client.store;
  const synced = store.subs.get("fleet")?.synced === true;
  const all = synced ? listConversations(store) : [];
  // A remembered conversation reopens only when the grant still shows that exact generation.
  if (synced && remembered.current) {
    remembered.current = false;
    const r = recallLast();
    const hit = r ? all.find((c) => c.key === r) : undefined;
    if (hit) window.history.replaceState(null, "", formatHash(hit));
    if (hit && route !== r) setRoute(r);
  }
  const selected = route ? all.find((c) => c.key === route) ?? null : null;
  useEffect(() => {
    if (synced && client.harnessLive && client.harnessLive.key !== selected?.key) client.closeHarnessLive();
  });
  const serverNow = store.nowServerMs(Date.now());
  const requests = new Map(all.map((c) => [c.key, requestsFor(client, c, serverNow)]));
  const waiting = new Set(all.filter((c) => waitsOnPerson(requests.get(c.key)!)).map((c) => c.key));
  const atAddress = new Set(all.filter((c) => !waiting.has(c.key) && requestAtAddress(requests.get(c.key)!)).map((c) => c.key));
  // Always in the picker's top group: anything waiting, or named by an attention item.
  const pinned = new Set([...waiting, ...atAddress, ...all.filter((c) => hasAttention(store, c)).map((c) => c.key)]);
  if (selected && selected.generation !== 0) rememberLast(selected.key);

  let main: ComponentChildren;
  if (client.authorityLost && !synced) {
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
  } else if (selected) {
    main = <ConversationView key={selected.key} client={client} conv={selected} all={all}
      chosen={sourceChoice?.key === selected.key ? sourceChoice.tab : undefined}
      onChoose={(tab) => setSourceChoice({ key: selected.key, tab })}
      filters={filters} onToggleFilter={onToggleFilter} />;
  } else if (route) {
    const [node, id] = JSON.parse(route) as [string, string, number];
    const newer = all.find((c) => c.node === node && c.id === id);
    main = newer
      ? <p class="mc-state" data-state="generation-changed">That generation of the session is no longer current. <a href={formatHash(newer)}>Open generation {newer.generation}</a>.</p>
      : <p class="mc-state" data-state="not-available">This conversation was not found, or is not available to this sign-in. Choose another session from the list or check your grant.</p>;
  } else {
    main = <p class="mc-state" data-state="none-selected">No conversation selected. Choose a session from the list on the left to open its messages and transcript.</p>;
  }

  return (
    <div class="mc-app" data-mc-next>
      <header class="mc-bar">
        <h1>Mission Control <span class="mc-preview">preview</span></h1>
        <ConnectionStatus client={client} />
        <a class="mc-btn" href="/">Current view</a>
        {client.stopped === "auth" ? <a class="mc-btn" href="/login">Sign in again</a> : null}
      </header>
      <div class="mc-body">
        <Picker client={client} conversations={all} waiting={waiting} atAddress={atAddress} pinned={pinned}
          selected={selected?.key ?? null} host={host} onHost={setHost} />
        <main class="mc-main">{main}</main>
      </div>
    </div>
  );
}

export { Fragment };
