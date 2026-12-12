/**
 * The preview's views. Nothing here is rebuilt on a timer: the message list re-renders only when
 * its own rows or texts change, the clocks and status lines tick in their own small components,
 * and the draft is an uncontrolled textarea that no update rewrites. Selection, focus, scroll and
 * draft are kept by that design, and the tests assert it.
 */
import { Component, Fragment, h } from "preact";
import type { ComponentChildren } from "preact";
import { useEffect, useRef, useState } from "preact/hooks";
import type { ChannelMessageRow } from "../../mc-roster/src/projection.ts";
import { describeStatus, endpointStatus, formatWhen, nodeIsStale } from "../../mc-roster/src/status.ts";
import { hostGroup } from "../../mc-roster/src/tree.ts";
import { choiceClosedLabel, choiceDelivery, choiceSubmitReady } from "../../mc-roster/src/commands.ts";
import type { ExecutorSessionRow } from "../../mc-roster/src/protocol.ts";
import { type ActionState, type ActionTarget, actionBusy, actionKey } from "./actions.ts";
import { type Client, type FetchJob, decisionBusy } from "./client.ts";
import {
  type Access, type Conversation, type PendingRequest, type Place, type RowText, decisionKey, forgetPlaces, formatHash,
  listConversations, loadPlace, requestAtAddress, parseHash, partition, purgeObsolete, recallLast, rememberLast, requestCoverage,
  actionText, requestsFor, requestsHref, rowText, rowsFor, sanitize, savePlace, waitsOnPerson,
} from "./model.ts";

const CODE_WORDS: Record<string, string> = {
  not_found_or_denied: "not found or denied",
  forbidden: "not allowed by this grant",
  unavailable: "the node did not answer",
  capability_unavailable: "not offered by this server",
};

function plainWhy(why: string): string {
  return why.replace(/\(([a-z_]+)\)/, (_, code: string) => `(${CODE_WORDS[code] ?? code.replace(/_/g, " ")})`);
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
  const reading = endpointStatus(entry, nv, stale);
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

function Picker({ client, conversations, waiting, atAddress, selected, host, onHost }: {
  client: Client; conversations: Conversation[]; waiting: Set<string>; atAddress: Set<string>; selected: string | null; host: string;
  onHost: (h: string) => void;
}) {
  const hosts = [...new Map(conversations.map((c) => [hostGroup(c.node).key, hostGroup(c.node).label])).entries()]
    .sort((a, b) => a[1].localeCompare(b[1]));
  const shown = conversations.filter((c) => host === "" || hostGroup(c.node).key === host);
  return (
    <nav class="mc-picker" aria-label="Sessions">
      <RequestSummary client={client} waiting={waiting.size} atAddress={atAddress.size} />
      <label class="mc-host">
        <span>Host</span>
        <select data-host-select value={host} onChange={(e) => onHost((e.currentTarget as HTMLSelectElement).value)}>
          <option value="">All hosts</option>
          {hosts.map(([k, label]) => <option key={k} value={k}>{label}</option>)}
        </select>
      </label>
      <ul class="mc-sessions">
        {shown.map((c) => (
          <li key={c.key}>
            <a href={formatHash(c)} class="mc-session" data-session={c.key}
              aria-current={c.key === selected ? "true" : undefined}>
              <span class={`mc-dot mc-dot-${c.status.status}`} aria-hidden="true" />
              <span class="mc-session-name">{c.name}</span>
              {waiting.has(c.key)
                ? <span class="mc-needs" data-needs-you>{client.viewer ? "waiting" : "needs you"}</span>
                : atAddress.has(c.key) ? <span class="mc-at-address" data-at-address>request at this address</span> : null}
              <span class="mc-session-sub">{c.harness} · {c.host}</span>
            </a>
          </li>
        ))}
        {shown.length === 0 ? <li class="mc-muted">No sessions on this host that your grant shows.</li> : null}
      </ul>
    </nav>
  );
}

/** "history": read-only rows at the address that no generation binding ties to this conversation. */
type Scope = "history" | "bound";

type Item =
  | { kind: "msg"; scope: Scope; row: ChannelMessageRow; text: RowText }
  | { kind: "fold"; scope: Scope; key: string; rows: { row: ChannelMessageRow; why: string }[] }
  | { kind: "section"; scope: Scope; key: string; label: string };

/** Rows with text stay in the reading stream; each run of rows without text folds into one line. */
export function readingItems(rows: ChannelMessageRow[], texts: RowText[], scope: Scope): Item[] {
  const items: Item[] = [];
  rows.forEach((row, i) => {
    const text = texts[i];
    if (text.kind !== "none") {
      items.push({ kind: "msg", scope, row, text });
      return;
    }
    const last = items[items.length - 1];
    if (last?.kind === "fold") last.rows.push({ row, why: text.why });
    else items.push({ kind: "fold", scope, key: `fold:${scope}:${row.key}`, rows: [{ row, why: text.why }] });
  });
  return items;
}

function signature(items: Item[], names: string): string {
  return names + "\n" + items.map((it) => it.kind === "fold"
    ? `${it.key}:${it.rows.length}`
    : it.kind === "section" ? `${it.key}:${it.label}`
    : `${it.row.key}:${it.text.kind}:${it.text.kind === "text" ? it.text.text.length : ""}`).join("|");
}

interface ListProps {
  items: Item[];
  sig: string;
  place: Place;
  names: (address: string | undefined) => string;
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
  private jobs = new Map<Element, FetchJob>();
  private restoring = true;
  private onSelection = () => this.recordSelection();
  private onScroll = () => this.recordAnchor();
  private onReaderInput = () => { this.restoring = false; };

  shouldComponentUpdate(next: ListProps): boolean {
    return next.sig !== this.props.sig;
  }

  componentDidMount(): void {
    this.observer = new IntersectionObserver((entries) => {
      for (const e of entries) {
        const job = e.isIntersecting ? this.jobs.get(e.target) : undefined;
        if (job) this.props.onWant(job);
      }
    }, { root: this.box, rootMargin: "400px 0px" });
    document.addEventListener("selectionchange", this.onSelection);
    this.box?.addEventListener("scroll", this.onScroll, { passive: true });
    // The reader's own scroll ends a restore still waiting for text: never fight their hand.
    for (const ev of ["wheel", "touchstart", "keydown", "mousedown"]) {
      this.box?.addEventListener(ev, this.onReaderInput, { passive: true });
    }
    this.restore();
    this.observePending();
  }

  componentWillUnmount(): void {
    this.observer?.disconnect();
    document.removeEventListener("selectionchange", this.onSelection);
    this.box?.removeEventListener("scroll", this.onScroll);
    for (const ev of ["wheel", "touchstart", "keydown", "mousedown"]) this.box?.removeEventListener(ev, this.onReaderInput);
  }

  getSnapshotBeforeUpdate(): { row: string; offset: number } | null {
    return this.restoring ? this.props.place.anchor : this.anchorNow();
  }

  componentDidUpdate(_p: ListProps, _s: unknown, anchor: { row: string; offset: number } | null): void {
    if (this.restoring) this.restore();
    else this.scrollToAnchor(anchor);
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
    const view = box.getBoundingClientRect();
    return ![...box.querySelectorAll("[data-pending]")].some((p) => {
      const r = p.getBoundingClientRect();
      return r.bottom > view.top && r.top < view.bottom;
    });
  }

  /** Puts back the kept place once its rows (and their text) are on screen. */
  private restore(): void {
    const place = this.props.place;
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
  }

  private recordAnchor(): void {
    if (this.restoring) return;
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
        this.jobs.set(el, it.text.job);
        this.observer.observe(el);
      }
    }
  }

  render({ items, names, serverNow, folds }: ListProps) {
    return (
      <div class="mc-stream" ref={(el) => { this.box = el as HTMLElement | null; }} tabIndex={0}
        aria-label="Messages" data-stream>
        <ol class="mc-items">
          {items.map((it) => it.kind === "msg"
            ? <MessageRow key={it.row.key} scope={it.scope} row={it.row} text={it.text} names={names} serverNow={serverNow} />
            : it.kind === "section"
              ? <li key={it.key} class={`mc-section mc-section-${it.scope}`} data-item={it.key} data-section={it.scope}>{it.label}</li>
              : <FoldRow key={it.key} item={it} names={names} serverNow={serverNow} folds={folds} />)}
        </ol>
      </div>
    );
  }
}

function MessageRow({ scope, row, text, names, serverNow }: {
  scope: Scope; row: ChannelMessageRow; text: RowText; names: (a: string | undefined) => string; serverNow: number;
}) {
  const at = row.first_at * 1000;
  return (
    <li class={`mc-msg${row.reply_id !== undefined ? " mc-reply" : ""}${text.kind === "pending" ? " mc-pending" : ""}`}
      data-item={row.key} data-scope={scope} data-pending={text.kind === "pending" ? "" : undefined}
      aria-busy={text.kind === "pending" ? "true" : undefined}>
      <div class="mc-msg-head">
        <span class="mc-who">{names(row.from)}</span>
        <span class="mc-arrow" aria-hidden="true">→</span>
        <span class="mc-who">{names(row.to)}</span>
        {row.reply_id !== undefined ? <span class="mc-tag">reply</span> : null}
        <time class="mc-time" dateTime={new Date(at).toISOString()}>{formatWhen(at, serverNow)}</time>
      </div>
      {text.kind === "text"
        ? <p class="mc-text" data-text={row.key}>{text.text}{text.truncated ? <em class="mc-muted"> (truncated at its node)</em> : null}</p>
        : null}
    </li>
  );
}

function FoldRow({ item, names, serverNow, folds }: {
  item: Extract<Item, { kind: "fold" }>; names: (a: string | undefined) => string; serverNow: number;
  folds: Map<string, boolean>;
}) {
  const n = item.rows.length;
  const first = formatWhen(item.rows[0].row.first_at * 1000, serverNow);
  const last = formatWhen(item.rows[n - 1].row.first_at * 1000, serverNow);
  const whys = new Map<string, number>();
  for (const r of item.rows) whys.set(r.why, (whys.get(r.why) ?? 0) + 1);
  return (
    <li class="mc-fold" data-item={item.key} data-fold={item.key} data-scope={item.scope}>
      <details open={folds.get(item.key) ?? false}
        onToggle={(e) => folds.set(item.key, (e.currentTarget as HTMLDetailsElement).open)}>
        <summary>
          {n} message{n === 1 ? "" : "s"} without text · {first === last ? first : `${first}–${last}`} · why?
        </summary>
        <ul class="mc-why">
          {[...whys].map(([why, count]) => <li key={why}>{count} × {plainWhy(why)}</li>)}
        </ul>
        <ul class="mc-fold-rows">
          {item.rows.map(({ row }) => (
            <li key={row.key}>{names(row.from)} → {names(row.to)} · {formatWhen(row.first_at * 1000, serverNow)}
              {row.reply_id !== undefined ? " · reply" : ""}</li>
          ))}
        </ul>
      </details>
    </li>
  );
}

/** The draft: uncontrolled, and never re-rendered for its conversation, so no update rewrites what is being typed. */
class Composer extends Component<{ place: Place; onPlace: () => void; name: string }> {
  shouldComponentUpdate(next: { place: Place; name: string }): boolean {
    return next.place !== this.props.place || next.name !== this.props.name;
  }

  render({ place, onPlace, name }: { place: Place; onPlace: () => void; name: string }) {
    return (
      <form class="mc-composer" onSubmit={(e) => e.preventDefault()}>
        <label for="mc-draft" class="mc-sr">Draft to {name}</label>
        <textarea id="mc-draft" data-draft rows={2} placeholder={`Draft to ${name}`} defaultValue={place.draft}
          onInput={(e) => { place.draft = (e.currentTarget as HTMLTextAreaElement).value; onPlace(); }} />
        <p class="mc-muted mc-note">Drafts stay in this tab and are never stored. Sending from the preview comes in a later slice; send from the current view.</p>
      </form>
    );
  }
}

const REFUSALS: Record<string, string> = {
  target_changed: "the session changed since this request was shown",
  expired: "the approval expired",
  already_decided: "it was already decided",
  stale_approval: "the approval was replaced",
  not_pending: "it is no longer pending",
  executor_unreachable: "the executor could not be reached",
  forbidden: "this sign-in may not decide it",
};

/** Checks made here before commit; nothing was committed when one fails. */
const NOT_SENT: Record<string, string> = {
  local_unverifiable: "the server's prepared decision does not name the approval, so Mission Control cannot tie it to this one",
  local_mismatch: "the server prepared something other than what you chose (session, approval, tool or expiry)",
  local_changed: "the request changed before your decision was committed (replaced, answered, changed or expired)",
};

/** Exactly where a decision stands: prepared is not settled, and only a receipt settles it. */
function decisionText(state: string, choice: string, code: string | undefined, reconciled: boolean): string {
  switch (state) {
    case "preparing": return `Preparing your ${choice}; not sent to the executor yet.`;
    case "committing": return `Sent your ${choice}; waiting for the executor's receipt. Not settled.`;
    case "admitted": return `Receipt: the executor admitted your ${choice}. The card clears when the executor reports the request answered.`;
    case "refused": return code && NOT_SENT[code]
      ? `Not sent: ${NOT_SENT[code]}.`
      : `Refused (${code ?? "denied"}): ${REFUSALS[code ?? ""] ?? (code ?? "denied").replace(/_/g, " ")}.`;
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

const ACTION_REFUSALS: Record<string, string> = {
  target_changed: "the session changed since this was shown; nothing was done",
  forbidden: "this sign-in may not do that",
  not_found_or_denied: "not found, or not allowed for this sign-in",
  executor_unreachable: "the executor could not be reached",
  local_mismatch: "the server prepared something other than what you asked, so it was not sent",
  local_changed: "the session changed, or the review expired, before it was sent",
};

function executorRow(client: Client, t: ActionTarget): ExecutorSessionRow | undefined {
  return client.store.executors.get(t.node)?.sessions.find((r) => r.session_id === t.session && r.generation === t.generation);
}

/** Exactly where an action stands: only a receipt settles it, and an unsettled one is never sent again. */
function actionStatus(client: Client, s: ActionState, what: string): string {
  const t = s.target;
  switch (s.stage) {
    case "reading": return "Reading the question…";
    case "closed": return `${choiceClosedLabel(s.code ?? "closed")}.`;
    case "unavailable": return "The question could not be read. Answer in the session.";
    case "preparing": return `Preparing your ${what}; not sent yet.`;
    case "review": return `Prepared; nothing is sent until you confirm.`;
    case "committing":
      if (s.phase === "connecting") return `Sent your ${what}; Mission Control is connecting to the remote node. Not settled.`;
      if (s.phase === "sent") return `Sent your ${what} to the remote node; waiting for its receipt. Not settled.`;
      return `Sent your ${what}; waiting for the executor's receipt. Not settled.`;
    case "admitted":
      if (t.verb === "choose") return `Receipt: ${choiceDelivery(t.choiceId!, executorRow(client, t)?.last_choice)}.`;
      if (t.verb === "interrupt") return "Receipt: the executor admitted the interrupt. Cancel requested; the session reports when the turn ends.";
      return `Receipt: the executor admitted the ${what}.`;
    case "refused": {
      const code = s.code ?? "denied";
      const words = t.verb === "choose" && !code.startsWith("local_") ? choiceClosedLabel(code, s.executorCode)
        : ACTION_REFUSALS[code] ?? code.replace(/_/g, " ");
      return code.startsWith("local_") ? `Not sent: ${words}.` : `Refused (${code}): ${words}.`;
    }
    default:
      return s.code === "held"
        ? `Held: the server holds your ${what}; its outcome is not settled. Mission Control will not send it again.`
        : `Outcome unknown: no receipt settled your ${what}. Mission Control will not send it again; check the session.`;
  }
}

function ActionStatus({ client, s, what }: { client: Client; s: ActionState; what: string }) {
  return (
    <p class="mc-req-state" role="status" data-action-status={s.stage} data-action-code={s.code ?? ""} data-action-phase={s.phase ?? ""}>
      {actionStatus(client, s, what)}
    </p>
  );
}

const SESSION_ACTIONS: { verb: "interrupt" | "replace" | "stop"; label: string; what: string }[] = [
  { verb: "interrupt", label: "Interrupt turn", what: "interrupt" },
  { verb: "replace", label: "Restart", what: "restart" },
  { verb: "stop", label: "Stop session", what: "stop" },
];

/**
 * Interrupt, Restart and Stop for the conversation's executor session (matched by address, as the
 * current view does). Each is offered only when the hello admits commands and the node's executor
 * offers the verb for this exact target; Stop and Restart have one in-place confirm step.
 */
function SessionActions({ client, conv }: { client: Client; conv: Conversation }) {
  if (client.viewer) return null;
  const row = client.store.executors.get(conv.node)?.sessions.find((r) => r.address === conv.id);
  if (!row) return null;
  const a = client.actions;
  const base = { node: conv.node, session: row.session_id, generation: row.generation };
  const items = SESSION_ACTIONS.map((x) => ({ ...x, t: { ...base, verb: x.verb,
    ...(x.verb === "interrupt" ? { turn: row.turn_id ?? row.interrupt?.turn_id } : {}) } as ActionTarget }))
    .filter((x) => a.offer(x.t) || a.get(x.t));
  if (items.length === 0) return null;
  return (
    <div class="mc-actions" data-session-actions>
      {items.map(({ t, label, what }) => {
        const s = a.get(t);
        return (
          <div class="mc-action" key={actionKey(t)} data-action-verb={t.verb}>
            {s?.stage === "review" ? (
              <span class="mc-confirm" data-confirm={t.verb}>
                {t.verb === "stop" ? `Stop generation ${t.generation} of this session?`
                  : `Restart: generation ${t.generation} ends and a new generation of this session starts.`}
                <button type="button" class="mc-btn mc-btn-go" data-action-confirm={t.verb} onClick={() => a.confirm(t)}>
                  Confirm {what}
                </button>
                <button type="button" class="mc-btn" data-action-cancel={t.verb} onClick={() => a.cancel(t)}>Cancel</button>
              </span>
            ) : a.offer(t) && !actionBusy(s) ? (
              <button type="button" class="mc-btn" data-session-action={t.verb} onClick={() => a.run(t)}>{label}</button>
            ) : null}
            {s && s.stage !== "review" ? <ActionStatus client={client} s={s} what={what} /> : null}
          </div>
        );
      })}
    </div>
  );
}

/** A typed choice answered inline: its form is read live, the answer prepared, then confirmed. */
function ChoiceAnswer({ client, t }: { client: Client; t: ActionTarget }) {
  const a = client.actions;
  const s = a.get(t);
  if (s?.stage === "form" && s.form) {
    const form = s.form;
    return (
      <form class="mc-choice-form" data-choice-form onSubmit={(e) => { e.preventDefault(); a.submit(t); }}>
        <p class="mc-req-note">{sanitize(form.message, 500)}</p>
        {form.selects.map((sel) => (
          <fieldset key={sel.name}>
            <legend>{sanitize(sel.title ?? sel.name, 120)}{sel.required ? " (required)" : ""}</legend>
            {sel.options.map((o) => (
              <label key={o.value} class="mc-choice-option">
                <input type={sel.multi ? "checkbox" : "radio"} name={`${actionKey(t)}:${sel.name}`} value={o.value}
                  data-choice-option={o.value} checked={s.picks?.[sel.name]?.includes(o.value) ?? false}
                  onChange={(e) => a.pick(t, sel.name, o.value, (e.currentTarget as HTMLInputElement).checked)} />
                {" "}{sanitize(o.title, 160)}
              </label>
            ))}
          </fieldset>
        ))}
        <div class="mc-req-actions">
          <button type="submit" class="mc-btn mc-btn-go" data-choice-action="submit"
            disabled={!choiceSubmitReady(form, s.picks ?? {})}>Submit answer</button>
          <button type="button" class="mc-btn" data-choice-action="cancel" onClick={() => a.cancel(t)}>Cancel</button>
        </div>
      </form>
    );
  }
  if (s?.stage === "review" && s.form) {
    const form = s.form;
    return (
      <div data-choice-review>
        <ul class="mc-req-note">
          {form.selects.filter((sel) => s.picks?.[sel.name]?.length).map((sel) => (
            <li key={sel.name}>{sanitize(sel.title ?? sel.name, 120)}: {sel.options
              .filter((o) => s.picks![sel.name].includes(o.value)).map((o) => sanitize(o.title, 160)).join(", ")}</li>
          ))}
        </ul>
        <div class="mc-req-actions">
          <button type="button" class="mc-btn mc-btn-go" data-choice-action="confirm" onClick={() => a.confirm(t)}>Confirm answer</button>
          <button type="button" class="mc-btn" data-choice-action="cancel" onClick={() => a.cancel(t)}>Cancel</button>
        </div>
      </div>
    );
  }
  return (
    <>
      {a.offer(t) && !actionBusy(s) ? (
        <div class="mc-req-actions">
          <button type="button" class="mc-btn mc-btn-go" data-choice-action="answer" onClick={() => a.open(t)}>Answer</button>
        </div>
      ) : null}
      {s ? <ActionStatus client={client} s={s} what="answer" /> : null}
    </>
  );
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
    : { decide: "Needs your decision", handoff: "Needs your decision", choice: "Needs your answer", answer: "Still open", expired: "Expired",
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
      {state ? <p class="mc-req-state" data-decide-status={state.state} data-decide-code={state.code ?? ""} role="status">
        {decisionText(state.state, state.choice, state.code, client.wasReconciled(state.requestId))}</p> : null}
      {state?.code === "local_unverifiable" && d ? (
        <p class="mc-req-note" data-handoff>
          <a href={requestsHref(d.node, d.session, d.generation)} target="_blank" rel="noopener" data-open-in-requests>Open in Requests</a>
          {" "}or answer in the session.
        </p>
      ) : null}
      {req.kind === "choice" && req.choice ? <ChoiceAnswer client={client} t={req.choice} /> : null}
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
    const c = r.choice && client.actions.get(r.choice);
    const answer = c ? JSON.stringify([c.stage, c.code, c.phase, c.picks, !!c.form, executorRow(client, c.target)?.last_choice ?? null]) : "";
    return `${r.key}:${r.kind}:${r.what}:${JSON.stringify(r.action ?? null)}:${r.unattested ?? ""}:${r.expiresAt ?? ""}:${d ? `${d.state}/${d.choice}/${d.code ?? ""}/${client.wasReconciled(d.requestId)}` : ""}:${r.choice ? client.actions.offer(r.choice) : ""}:${answer}`;
  }).join("|");
}

const FOLDS = new Map<string, Map<string, boolean>>();

function ConversationView({ client, conv, all }: { client: Client; conv: Conversation; all: Conversation[] }) {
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
  const texts = rows.map((r) => rowText(store, r, access));
  const { bound, history } = partition(rows, conv, client.bindings);
  const textOf = new Map(rows.map((r, i) => [r.key, texts[i]]));
  const earlier = [...new Set(history.map((r) => client.bindings.get(r.key)?.get(conv.id))
    .filter((g): g is number => g !== undefined && g !== conv.generation))].sort((a, b) => a - b);
  const items: Item[] = [];
  if (history.length) {
    items.push({ kind: "section", scope: "history", key: "section:history", label:
      `History at this address · read-only. ${earlier.length ? `Includes earlier generation ${earlier.join(", ")}. ` : ""}` +
      "Retained messages to and from this address; the server does not say which session generation they belong to." });
    items.push(...readingItems(history, history.map((r) => textOf.get(r.key)!), "history"));
  }
  if (history.length && !unknown) {
    items.push({ kind: "section", scope: "bound", key: "section:bound", label: "Live since you opened this session" });
  }
  items.push(...readingItems(bound, bound.map((r) => textOf.get(r.key)!), "bound"));
  const byId = new Map(all.map((c) => [c.id, c.name]));
  const names = (a: string | undefined) => (a ? byId.get(a) ?? "outside your grant" : "unknown");
  const nameSig = [...new Set(rows.flatMap((r) => [r.from, r.to]))].map(names).join(",");
  const withText = texts.filter((t) => t.kind === "text").length;
  const without = texts.filter((t) => t.kind === "none").length;
  const pending = texts.length - withText - without;
  const serverNow = store.nowServerMs(Date.now());
  const requests = requestsFor(client, conv, serverNow);
  const transcriptHref = `/#/fleet/agent/${encodeURIComponent(conv.node)}/${encodeURIComponent(conv.id)}`;

  let state: ComponentChildren = null;
  if (client.viewer) state = <p class="mc-state" data-state="hidden">Observers do not receive message traffic.</p>;
  else if (rows.length === 0 && !store.historyLoaded) state = <p class="mc-state" data-state="loading">Loading message history…</p>;
  else if (rows.length === 0) state = <p class="mc-state" data-state="no-messages">No messages: {conv.name} has not sent or received a message that your grant shows. New ones appear as they happen.</p>;
  else if (withText === 0 && pending === 0) {
    const whys = [...new Set(texts.map((t) => (t.kind === "none" ? plainWhy(t.why) : "")))].join("; ");
    state = <p class="mc-state" data-state="bodies-unavailable">Message text unavailable for all {rows.length} messages: {whys}.</p>;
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
        <nav class="mc-sources" aria-label="Sources">
          <span class="mc-source mc-source-current" aria-current="page">xmsg conversation</span>
          <a class="mc-source" data-transcript-link href={transcriptHref} target="_blank" rel="noopener">
            Harness transcript (separate source, current view)
          </a>
        </nav>
        <details class="mc-coverage" data-coverage>
          <summary>Coverage</summary>
          <p>{rows.length} message{rows.length === 1 ? "" : "s"} · {withText} with text · {without} without · {pending} loading</p>
          <p class="mc-muted">
            {store.historyRetainedFrom !== undefined
              ? `Mission Control keeps history from ${formatWhen(store.historyRetainedFrom, serverNow)}; each node keeps its own window.`
              : "History window not reported yet."}
            {store.channelTruncated ? " Older rows beyond this tab's limit were dropped." : ""}
          </p>
          {store.historyCursor
            ? <button type="button" class="mc-btn" onClick={() => client.requestHistory(store.historyCursor)}>Load older history</button>
            : null}
        </details>
      </header>
      <RequestCards client={client} requests={requests} sig={requestSig(client, requests)} />
      {state}
      <MessageList items={items} sig={signature(items, nameSig)} place={place} names={names} serverNow={serverNow}
        folds={folds} onWant={(job) => client.want(job)} onPlace={save} />
      {unknown
        ? <p class="mc-muted mc-note mc-composer" data-no-draft>This session reports no generation, so Mission Control keeps no draft or place for it.</p>
        : <Composer place={place} onPlace={save} name={conv.name} />}
    </section>
  );
}

export function App({ client }: { client: Client }) {
  const [, setVersion] = useState(0);
  const [route, setRoute] = useState<string | null>(() => parseHash(window.location.hash));
  const [host, setHost] = useState("");
  // Read only after the hello has checked whose places these are (adoptPrincipal).
  const remembered = useRef<boolean>(!route);
  const seenEpoch = useRef(client.epoch);
  useState(() => purgeObsolete());

  useEffect(() => {
    const off = client.on((c) => {
      if (c !== "data") return;
      if (client.epoch !== seenEpoch.current) {
        seenEpoch.current = client.epoch;
        forgetPlaces();
        FOLDS.clear();
        if (client.authorityLost) {
          // The conversation id leaves the address bar and this history entry too.
          window.history.replaceState(null, "", window.location.pathname);
          setRoute(null);
        }
      }
      setVersion((v) => v + 1);
    });
    const onHash = () => { remembered.current = false; setRoute(parseHash(window.location.hash)); };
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
  const serverNow = store.nowServerMs(Date.now());
  const requests = new Map(all.map((c) => [c.key, requestsFor(client, c, serverNow)]));
  const waiting = new Set(all.filter((c) => waitsOnPerson(requests.get(c.key)!)).map((c) => c.key));
  const atAddress = new Set(all.filter((c) => !waiting.has(c.key) && requestAtAddress(requests.get(c.key)!)).map((c) => c.key));
  if (selected && selected.generation !== 0) rememberLast(selected.key);

  let main: ComponentChildren;
  if (client.authorityLost && !synced) {
    main = <p class="mc-state" data-state="revoked">Access changed ({client.authorityLost.replace(/_/g, " ")}). Protected content was cleared{client.stopped ? "." : "; checking what this sign-in can still see…"}</p>;
  } else if (!synced) {
    main = <p class="mc-state" data-state="connecting">Connecting to Mission Control…</p>;
  } else if (selected) {
    main = <ConversationView key={selected.key} client={client} conv={selected} all={all} />;
  } else if (route) {
    const [node, id] = JSON.parse(route) as [string, string, number];
    const newer = all.find((c) => c.node === node && c.id === id);
    main = newer
      ? <p class="mc-state" data-state="generation-changed">That generation of the session is no longer current. <a href={formatHash(newer)}>Open generation {newer.generation}</a>.</p>
      : <p class="mc-state" data-state="not-available">This conversation was not found, or is not available to this sign-in.</p>;
  } else {
    main = <p class="mc-state" data-state="none-selected">Choose a session to open its conversation.</p>;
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
        <Picker client={client} conversations={all} waiting={waiting} atAddress={atAddress} selected={selected?.key ?? null} host={host} onHost={setHost} />
        <main class="mc-main">{main}</main>
      </div>
    </div>
  );
}

export { Fragment };
