/**
 * The Workspace view: scan every session for what it needs, act on a blocker in one step, and
 * work in one focused pane. It reads the same projection and the same URL selection as
 * Conversations, and reuses its timeline and composer; it adds no data, no verb and no permission.
 */
import {
  el, endpointHasFallbackShortId, keepContainer, listAgents, showUnavailable, splitUnavailable, statusDot, unavailableToggle,
  type Agent, type ConversationCallbacks, type ConversationsView,
} from "./conversations.ts";
import { formatAgeMs } from "./projection.ts";
import type { ChannelMessageRow, RosterStore } from "./projection.ts";
import type { ExecutorSessionRow } from "./protocol.ts";
import type { RouteSelection, View } from "./route.ts";
import {
  describeStatus, endpointStatus, executorStatus, formatAttentionBlocked, formatWhen, sessionAttachments, STATUS_TEXT,
  type Attachment,
} from "./status.ts";

const MAX_TABS = 8;

export interface WorkspaceGroup {
  host: string;
  nodes: { node: string; agents: Agent[] }[];
}

/** Agents by host workspace, then by node; each node keeps listAgents' order (needs a human first). */
export function groupWorkspaces(agents: readonly Agent[]): WorkspaceGroup[] {
  const hosts = new Map<string, Map<string, Agent[]>>();
  for (const a of agents) {
    const nodes = hosts.get(a.host) ?? new Map<string, Agent[]>();
    hosts.set(a.host, nodes);
    nodes.set(a.node, [...(nodes.get(a.node) ?? []), a]);
  }
  return [...hosts.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([host, nodes]) => ({
    host,
    nodes: [...nodes.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([node, list]) => ({ node, agents: list })),
  }));
}

/** The agent a selection names, if this viewer's grant shows it. An executor selection resolves by its bus address. */
export function workspaceAgent(store: RosterStore, agents: readonly Agent[], sel: RouteSelection | null, viewer: boolean): Agent | undefined {
  if (sel?.kind === "agent") return agents.find((a) => a.node === sel.node && a.id === sel.id);
  if (sel?.kind !== "session" || viewer) return undefined;
  const row = store.executors.get(sel.node)?.sessions.find((r) => r.session_id === sel.session && r.generation === sel.generation);
  return row?.address ? agents.find((a) => a.node === sel.node && a.id === row.address) : undefined;
}

export interface Blocker {
  /** Plain words: "permission request", "approval for Bash". */
  what: string;
  since?: number;
  /** Set only when this browser can decide it in Requests. */
  decide?: { session: string; generation: number };
}

function executorFor(store: RosterStore, agent: Agent, viewer: boolean) {
  const view = !viewer && store.capabilities.includes("executor") ? store.executors.get(agent.node) : undefined;
  return { executor: view?.sessions.find((row) => row.address === agent.id), live: view?.available.state === "ok" };
}

/**
 * What a session is waiting on a person for, if anything. Only a live reading counts: background
 * work, idle, a stale node (transport loss) and an unreported session are never blockers.
 */
export function blockerOf(store: RosterStore, agent: Agent, viewer: boolean, serverNow: number): Blocker | null {
  if (agent.status.status === "offline" || agent.status.status === "unknown") return null;
  const items: string[] = [];
  let since: number | undefined;
  for (const r of store.attention.values()) {
    if (r.node !== agent.node || r.endpoint !== agent.id || (r.kind !== "blocked_input" && r.kind !== "blocked_permission" && r.kind !== "tools_denied")) continue;
    items.push(r.kind === "blocked_input" ? "input request" : r.kind === "tools_denied" ? "tools may be blocked (no tool completed)" : "permission request");
    since = Math.min(since ?? r.since, r.since);
  }
  const { executor, live } = executorFor(store, agent, viewer);
  const approval = executor?.attention.state === "awaiting_approval" ? executor.attention.pending_approval : undefined;
  if (executor?.attention.state === "awaiting_approval") items.unshift(`approval for ${approval?.tool_label ?? "a tool"}`);
  const onboarding = formatAttentionBlocked(executor?.attention.blocked);
  if (onboarding) items.push(onboarding.replace(/^Needs owner: /, ""));
  if (items.length === 0 && agent.status.status === "needs_human") items.push(agent.status.label.replace(/^needs /, "") + " request");
  if (items.length === 0) return null;
  const decidable = executor && live && approval?.approval_ref && approval.expires_at * 1000 > serverNow &&
    store.capabilities.includes("commands");
  return {
    what: [...new Set(items)].join(", "),
    since,
    decide: decidable ? { session: executor.session_id, generation: executor.generation } : undefined,
  };
}

/** Sessions whose state is not known right now: lost contact or never reported. Ended ones are known. */
export function notReporting(agents: readonly Agent[]): number {
  return agents.filter((a) => (a.status.status === "offline" && a.status.label !== "ended") || a.status.status === "unknown").length;
}

export type Need = "decide" | "answer" | "waiting" | "working" | "background" | "idle" | "lost" | "ended" | "unknown";

/** What a session needs, in plain words, for the list. */
export function needOf(agent: Agent, blocker: Blocker | null, viewer: boolean): { need: Need; text: string } {
  if (blocker) {
    if (blocker.decide) return { need: "decide", text: `Needs your decision: ${blocker.what}` };
    return viewer ? { need: "waiting", text: `Waiting on a person: ${blocker.what}` }
      : { need: "answer", text: `Still open: ${blocker.what}` };
  }
  switch (agent.status.status) {
    case "running": return { need: "working", text: "Working" };
    case "background": return { need: "background", text: "Waiting on background work" };
    case "idle": return { need: "idle", text: agent.status.label === "idle" ? "Idle" : "Idle, scheduled wake" };
    case "offline": return agent.status.label === "ended" ? { need: "ended", text: "Ended" } : { need: "lost", text: "Lost contact" };
    default: return { need: "unknown", text: agent.status.label === "unverified" && agent.status.detail ? agent.status.detail : "No activity reported" };
  }
}

export function attachmentList(attachments: readonly Attachment[]): HTMLElement {
  const caps = el("ul", "mc-caps");
  for (const att of attachments) {
    const li = el("li", att.available ? "mc-cap mc-cap-on" : "mc-cap mc-cap-off");
    li.dataset.capability = att.capability;
    li.dataset.available = String(att.available);
    li.append(el("span", "mc-cap-name", att.label), el("span", "mc-muted", att.note));
    caps.appendChild(li);
  }
  return caps;
}

export interface WorkspaceCallbacks extends ConversationCallbacks {
  /** Switch view, keeping the selection. */
  onOpenView: (view: View) => void;
  /** Open the Requests row that decides this executor session's approval. */
  onOpenDecision: (node: string, session: string, generation: number) => void;
  paneNodes: ReadonlySet<string>;
}

const key = (a: Agent) => JSON.stringify([a.node, a.id]);

function ago(serverNow: number, at: number): string {
  return `${formatAgeMs(serverNow - at)} ago`;
}

export class WorkspaceView {
  /** The host workspace shown in the list; null shows every host. */
  private workspace: string | null = null;
  /** Show only the sessions waiting on a person. */
  private needsOnly = false;
  private waiting: Agent[] = [];
  /** The compact session picker (portrait tablet) is open. */
  private pickerOpen = false;
  /** Phone: show the session list instead of the focused pane. */
  private phoneList = false;
  /** Sessions opened here, oldest first; kept only while the grant still shows them. */
  private tabs: string[] = [];
  private lastSelected: string | null = null;
  /** The tab strip's scroll offset, kept across the once-a-second re-render. */
  private tabScroll = 0;
  private tabShownFor: string | null = null;

  private readonly conversations: ConversationsView;

  constructor(conversations: ConversationsView) {
    this.conversations = conversations;
  }

  render(store: RosterStore, cb: WorkspaceCallbacks): HTMLElement {
    const agents = listAgents(store);
    const byKey = new Map(agents.map((a) => [key(a), a]));
    const agent = workspaceAgent(store, agents, cb.selection, cb.viewer);
    if (agent) {
      const k = key(agent);
      if (!this.tabs.includes(k)) this.tabs.push(k);
      // A new selection shows its own workspace; choosing another workspace afterwards is kept.
      if (k !== this.lastSelected && this.workspace !== null) this.workspace = agent.host;
      if (k !== this.lastSelected) this.phoneList = false;
      this.lastSelected = k;
    }
    this.tabs = this.tabs.filter((k) => byKey.has(k));
    while (this.tabs.length > MAX_TABS) this.tabs.splice(this.tabs.findIndex((k) => k !== this.lastSelected), 1);
    const groups = groupWorkspaces(agents);
    if (this.workspace !== null && !groups.some((g) => g.host === this.workspace)) this.workspace = null;
    const blockers = new Map(agents.map((a) => [a, blockerOf(store, a, cb.viewer, cb.serverNow)]));
    const needs = agents.filter((a) => blockers.get(a));
    this.waiting = needs;
    if (needs.length === 0) this.needsOnly = false;

    const classes = ["mc-ws"];
    if (this.pickerOpen) classes.push("mc-ws-picker-open");
    // Phone: one pane at a time, the list or the selected session.
    if (!agent || this.phoneList) classes.push("mc-ws-phone-list");
    const shell = keepContainer(el("div", classes.join(" ")), "ws");
    shell.dataset.mcWorkspace = "";
    shell.appendChild(this.renderBar(agents, groups, needs, cb));
    shell.appendChild(this.renderPicker(agent, cb));
    const { shown, hidden } = splitUnavailable(store, agents, agent);
    // The host filter narrows both groups.
    const away = hidden.filter((a) => this.workspace === null || a.host === this.workspace);
    shell.appendChild(this.renderRail(groupWorkspaces(shown), agents, away, needs, blockers, agent, cb));
    const main = keepContainer(el("section", "mc-ws-main"), "ws-main");
    main.setAttribute("aria-label", "Focused session");
    if (agent) {
      const back = el("button", "mc-ws-back", "← Back to sessions");
      back.type = "button";
      back.dataset.keep = "ws-back";
      back.dataset.wsBack = "";
      back.dataset.railKey = "ws-back";
      back.addEventListener("click", () => {
        this.phoneList = true;
        cb.rerender();
        document.querySelector<HTMLElement>(".mc-ws-rail [aria-current='true']")?.focus({ preventScroll: true });
      });
      main.appendChild(back);
    }
    main.appendChild(this.renderTabs(byKey, agent, cb));
    main.appendChild(this.renderPane(store, agents, agent, agent ? blockers.get(agent) ?? null : null, cb));
    shell.appendChild(main);
    return shell;
  }

  /** Host workspaces, the jump to whoever is waiting on a person, and what is moving. */
  private renderBar(agents: Agent[], groups: WorkspaceGroup[], needs: Agent[], cb: WorkspaceCallbacks): HTMLElement {
    const bar = keepContainer(el("nav", "mc-ws-bar"), "ws-bar");
    bar.setAttribute("aria-label", "Host workspaces");
    if (needs.length) {
      const jump = el("button", "mc-ws-needs", `${needs.length} need${needs.length === 1 ? "s" : ""} a human`);
      jump.type = "button";
      jump.dataset.keep = "ws-needs";
      jump.dataset.needsJump = String(needs.length);
      jump.dataset.railKey = "needs-jump";
      jump.setAttribute("aria-pressed", String(this.needsOnly));
      jump.title = this.needsOnly ? "Show every session" : "Show only sessions waiting on a person, and open the first";
      jump.addEventListener("click", () => {
        this.needsOnly = !this.needsOnly;
        if (!this.needsOnly) return cb.rerender();
        this.workspace = null;
        this.phoneList = false;
        const current = this.waiting.find((a) => key(a) === this.lastSelected) ?? this.waiting[0];
        if (!current) return cb.rerender();
        cb.onSelectAgent(current.node, current.id);
        document.querySelector<HTMLElement>("[data-request-card]")?.focus({ preventScroll: true });
      });
      bar.appendChild(jump);
    } else {
      // "Nobody is waiting" is only true when every session is reporting; otherwise say what is known.
      const blind = notReporting(agents);
      const none = el("span", "mc-ws-needs-none", blind || agents.length === 0 ? "No verified requests" : "No one is waiting on a person");
      none.dataset.keep = "ws-needs";
      none.dataset.needsJump = "0";
      none.dataset.visibility = blind || agents.length === 0 ? "incomplete" : "complete";
      bar.appendChild(none);
      if (blind || agents.length === 0) {
        const hint = el("span", "mc-ws-needs-hint", agents.length === 0 ? "no sessions are visible to you"
          : `${blind} session${blind === 1 ? " is" : "s are"} not reporting, so a request there would not show`);
        hint.dataset.keep = "ws-needs-hint";
        hint.dataset.visibilityHint = "";
        bar.appendChild(hint);
      }
    }
    const hosts = keepContainer(el("div", "mc-ws-hosts"), "ws-hosts");
    const button = (label: string, host: string | null, agentsHere: Agent[]) => {
      const b = el("button", "mc-ws-host");
      b.type = "button";
      b.dataset.keep = JSON.stringify(["ws-host", host]);
      b.dataset.workspace = host ?? "";
      b.setAttribute("aria-pressed", String(this.workspace === host));
      b.append(el("span", "mc-ws-host-name", label), el("span", "mc-ws-host-count", `${agentsHere.length}`));
      b.addEventListener("click", () => {
        this.workspace = host;
        cb.rerender();
      });
      hosts.appendChild(b);
    };
    button("All hosts", null, agents);
    for (const g of groups) button(g.host, g.host, g.nodes.flatMap((n) => n.agents));
    bar.appendChild(hosts);

    const running = agents.filter((a) => a.status.status === "running").length;
    const background = agents.filter((a) => a.status.status === "background").length;
    const work = el("p", "mc-ws-work");
    work.dataset.keep = "ws-work";
    work.dataset.backgroundWork = String(background);
    const dot = el("span", background || running ? "mc-ws-pulse mc-ws-pulse-on" : "mc-ws-pulse");
    dot.setAttribute("aria-hidden", "true");
    work.append(dot, el("span", undefined, background || running
      ? `${running} ${STATUS_TEXT.running} · ${background} ${STATUS_TEXT.background}`
      : "no background work reported"));
    bar.appendChild(work);
    return bar;
  }

  /** Portrait tablet: one 44px control that opens the session list at full width. */
  private renderPicker(selected: Agent | undefined, cb: WorkspaceCallbacks): HTMLElement {
    const b = el("button", "mc-ws-picker");
    b.type = "button";
    b.dataset.keep = "ws-picker";
    b.dataset.wsPicker = "";
    b.dataset.railKey = "ws-picker";
    b.setAttribute("aria-expanded", String(this.pickerOpen));
    if (selected) b.append(statusDot(selected.status), el("span", "mc-ws-picker-name", selected.name), el("span", "mc-muted", selected.host));
    else b.appendChild(el("span", "mc-ws-picker-name", "Choose a session"));
    b.appendChild(el("span", "mc-ws-picker-caret", this.pickerOpen ? "▴" : "▾"));
    b.addEventListener("click", () => {
      this.pickerOpen = !this.pickerOpen;
      cb.rerender();
    });
    return b;
  }

  /** How fresh the list is, and how much of the fleet it shows: never a bare empty list. */
  private freshness(agents: Agent[], shown: number, cb: WorkspaceCallbacks): HTMLElement {
    const times = agents.map((a) => a.status.verifiedAt).filter((t): t is number => t !== undefined);
    const hosts = new Set(agents.map((a) => a.host)).size;
    const lost = agents.filter((a) => a.status.status === "offline" && a.status.label !== "ended").length;
    const unknown = agents.filter((a) => a.status.status === "unknown").length;
    const parts = [
      shown === agents.length ? `${agents.length} session${agents.length === 1 ? "" : "s"} on ${hosts} host${hosts === 1 ? "" : "s"}`
        : `Showing ${shown} of ${agents.length} sessions`,
      times.length ? `newest report ${ago(cb.serverNow, Math.max(...times))}` : "no activity reported yet",
    ];
    if (lost) parts.push(`${lost} lost contact`);
    if (unknown) parts.push(`${unknown} not reporting activity`);
    const p = el("p", "mc-ws-freshness", parts.join(" · "));
    p.dataset.fleetFreshness = String(agents.length);
    return p;
  }

  private renderRail(
    groups: WorkspaceGroup[], agents: Agent[], hidden: Agent[], needs: Agent[], blockers: Map<Agent, Blocker | null>,
    selected: Agent | undefined, cb: WorkspaceCallbacks,
  ): HTMLElement {
    const rail = keepContainer(el("nav", "mc-ws-rail"), "ws-rail");
    rail.setAttribute("aria-label", "Sessions by host");
    rail.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && this.pickerOpen) {
        event.preventDefault();
        this.pickerOpen = false;
        cb.rerender();
        document.querySelector<HTMLElement>("[data-ws-picker]")?.focus({ preventScroll: true });
        return;
      }
      if (event.key !== "ArrowDown" && event.key !== "ArrowUp") return;
      const items = Array.from(rail.querySelectorAll<HTMLElement>("[data-ws-agent]")).filter((e) => e.offsetParent !== null);
      const at = items.indexOf(event.target as HTMLElement);
      if (at < 0) return;
      event.preventDefault();
      items[Math.max(0, Math.min(items.length - 1, at + (event.key === "ArrowDown" ? 1 : -1)))].focus();
    });
    const list = keepContainer(el("div", "mc-ws-groups"), "ws-groups");
    if (this.needsOnly) list.appendChild(el("p", "mc-ws-filter-note", "Showing only sessions waiting on a person."));
    const filtered = this.needsOnly || this.workspace !== null;
    const others: Agent[] = [];
    let count = 0;
    for (const g of groups) {
      if (this.workspace !== null && g.host !== this.workspace) {
        others.push(...g.nodes.flatMap((n) => n.agents));
        continue;
      }
      const section = keepContainer(el("section", "mc-ws-group"), `host:${g.host}`);
      section.dataset.host = g.host;
      section.appendChild(el("h3", "mc-rail-head", g.host));
      for (const n of g.nodes) {
        const ul = keepContainer(el("ul", "mc-rail-list"), `node:${n.node}`);
        for (const a of n.agents) {
          if (this.needsOnly && !needs.includes(a)) {
            others.push(a);
            continue;
          }
          ul.appendChild(this.renderRow(a, blockers.get(a) ?? null, selected, cb));
        }
        if (!ul.childElementCount) continue;
        count += ul.childElementCount;
        if (g.nodes.length > 1 || n.node !== g.host) section.appendChild(el("p", "mc-ws-node mc-mono", n.node));
        section.appendChild(ul);
      }
      if (section.childElementCount > 1) list.appendChild(section);
    }
    rail.appendChild(this.freshness(agents, count + (showUnavailable() ? hidden.length : 0), cb));
    if (filtered) {
      const clear = el("button", "mc-btn mc-btn-small mc-ws-clear", "Clear filters");
      clear.type = "button";
      clear.dataset.clearFilters = "";
      clear.dataset.railKey = "ws-clear";
      clear.addEventListener("click", () => {
        this.needsOnly = false;
        this.workspace = null;
        cb.rerender();
      });
      rail.appendChild(clear);
    }
    rail.appendChild(list);
    if (others.length) {
      // Shown on a phone or portrait tablet: a filtered list there must not hide every other session.
      const rest = keepContainer(el("section", "mc-ws-others"), "ws-others");
      rest.dataset.others = String(others.length);
      rest.appendChild(el("h3", "mc-rail-head", "Other sessions"));
      const ul = keepContainer(el("ul", "mc-rail-list"), "ws-others-list");
      for (const a of others) ul.appendChild(this.renderRow(a, blockers.get(a) ?? null, selected, cb));
      rest.appendChild(ul);
      rail.appendChild(rest);
    }
    if (hidden.length) {
      rail.appendChild(unavailableToggle(hidden.length, cb.rerender));
      if (showUnavailable()) {
        const away = keepContainer(el("section", "mc-ws-unavailable"), "ws-unavailable");
        away.appendChild(el("h3", "mc-rail-head", "Unavailable"));
        const ul = keepContainer(el("ul", "mc-rail-list"), "ws-unavailable-list");
        for (const a of hidden) ul.appendChild(this.renderRow(a, blockers.get(a) ?? null, selected, cb));
        away.appendChild(ul);
        rail.appendChild(away);
      }
    }
    if (agents.length === 0) {
      const p = el("p", "mc-empty-state", "No sessions visible to you: no node in your grant reports one.");
      p.dataset.emptyState = "hidden";
      rail.appendChild(p);
    }
    return rail;
  }

  /** One session: its name, harness, and what it needs; a blocker carries its one next step. */
  private renderRow(a: Agent, blocker: Blocker | null, selected: Agent | undefined, cb: WorkspaceCallbacks): HTMLElement {
    const { need, text } = needOf(a, blocker, cb.viewer);
    const li = el("li", blocker ? "mc-ws-row mc-ws-row-blocked" : "mc-ws-row");
    li.dataset.keep = key(a);
    const b = el("button", "mc-rail-item mc-ws-agent");
    b.type = "button";
    b.dataset.wsAgent = key(a);
    b.dataset.railKey = JSON.stringify(["ws-agent", a.node, a.id]);
    b.dataset.sessionStatus = a.status.status;
    b.dataset.need = need;
    b.setAttribute("aria-current", String(selected === a));
    b.setAttribute("aria-label", `${a.name}, ${a.harness}, ${text}, ${describeStatus(a.status, cb.serverNow)}`);
    const top = el("span", "mc-rail-top");
    top.append(statusDot(a.status), el("span", "mc-rail-name", a.name), el("span", "mc-ws-harness", a.harness));
    const sub = el("span", `mc-rail-sub mc-ws-need mc-ws-need-${need}`, text);
    if (a.status.verifiedAt !== undefined) {
      const age = el("span", undefined, ` · ${formatAgeMs(cb.serverNow - a.status.verifiedAt)}`);
      age.dataset.live = "";
      sub.appendChild(age);
    }
    b.append(top, sub);
    b.addEventListener("click", () => {
      this.pickerOpen = false;
      this.phoneList = false;
      cb.onSelectAgent(a.node, a.id);
    });
    li.appendChild(b);
    if (blocker?.decide) {
      const d = blocker.decide;
      const decide = el("button", "mc-btn mc-btn-small mc-ws-row-action", "Decide in Requests");
      decide.type = "button";
      decide.dataset.rowDecide = key(a);
      decide.dataset.decide = JSON.stringify([d.session, d.generation]);
      decide.dataset.railKey = JSON.stringify(["ws-decide", a.node, a.id]);
      decide.addEventListener("click", () => cb.onOpenDecision(a.node, d.session, d.generation));
      li.appendChild(decide);
    } else if (blocker && !cb.viewer) {
      const answer = el("p", "mc-ws-row-answer", "Answer in the session (still open)");
      answer.dataset.rowAnswer = key(a);
      li.appendChild(answer);
    }
    return li;
  }

  /** Fast switching between the sessions opened here: arrows move and select, Delete closes. */
  private renderTabs(byKey: Map<string, Agent>, selected: Agent | undefined, cb: WorkspaceCallbacks): HTMLElement {
    const strip = keepContainer(el("div", "mc-ws-tabs"), "ws-tabs");
    strip.setAttribute("role", "tablist");
    strip.setAttribute("aria-label", "Open sessions");
    const select = (k: string) => {
      if (!this.tabs.includes(k)) return;
      const [node, id] = JSON.parse(k) as [string, string];
      cb.onSelectAgent(node, id);
      document.querySelector<HTMLElement>(`[data-ws-tab='${CSS.escape(k)}']`)?.focus({ preventScroll: true });
    };
    for (const k of this.tabs) {
      const a = byKey.get(k)!;
      const isCurrent = selected === a;
      const tab = el("button", "mc-ws-tab");
      tab.type = "button";
      tab.setAttribute("role", "tab");
      tab.setAttribute("aria-selected", String(isCurrent));
      tab.tabIndex = isCurrent || (!selected && k === this.tabs[0]) ? 0 : -1;
      tab.dataset.wsTab = k;
      tab.dataset.railKey = JSON.stringify(["ws-tab", a.node, a.id]);
      tab.append(statusDot(a.status), el("span", undefined, a.name));
      tab.addEventListener("click", () => select(k));
      tab.addEventListener("keydown", (event) => {
        const at = this.tabs.indexOf(k);
        const to = { ArrowRight: at + 1, ArrowLeft: at - 1, Home: 0, End: this.tabs.length - 1 }[event.key];
        if (event.key === "Delete") {
          event.preventDefault();
          this.closeTab(k, cb);
        } else if (to !== undefined) {
          event.preventDefault();
          select(this.tabs[(to + this.tabs.length) % this.tabs.length]);
        }
      });
      const close = el("button", "mc-ws-tab-close", "×");
      close.type = "button";
      close.tabIndex = -1;
      close.setAttribute("aria-label", `Close ${a.name}`);
      close.addEventListener("click", () => this.closeTab(k, cb));
      const wrap = el("span", isCurrent ? "mc-ws-tabwrap mc-ws-tabwrap-current" : "mc-ws-tabwrap");
      wrap.append(tab, close);
      wrap.dataset.keep = k;
      strip.appendChild(wrap);
    }
    if (this.tabs.length === 0) strip.appendChild(el("span", "mc-muted mc-ws-tabs-empty", "Sessions you open appear here as tabs."));
    // Keep the strip where the viewer scrolled it, and bring a newly selected tab fully into view.
    strip.addEventListener("scroll", () => { this.tabScroll = strip.scrollLeft; });
    queueMicrotask(() => {
      const live = document.querySelector<HTMLElement>("[data-mc-workspace] .mc-ws-tabs");
      if (!live) return;
      if (live === strip) live.scrollLeft = this.tabScroll;
      const tab = live.querySelector<HTMLElement>("[aria-selected='true']");
      const wrap = tab?.parentElement;
      const shownFor = tab?.dataset.wsTab ?? null;
      if (wrap && shownFor !== this.tabShownFor) {
        const left = wrap.offsetLeft;
        const right = left + wrap.offsetWidth;
        if (left < live.scrollLeft) live.scrollLeft = left;
        else if (right > live.scrollLeft + live.clientWidth) live.scrollLeft = right - live.clientWidth;
      }
      this.tabShownFor = shownFor;
      this.tabScroll = live.scrollLeft;
    });
    return strip;
  }

  private closeTab(k: string, cb: WorkspaceCallbacks): void {
    const at = this.tabs.indexOf(k);
    this.tabs.splice(at, 1);
    if (this.lastSelected !== k) return cb.rerender();
    const next = this.tabs[Math.min(at, this.tabs.length - 1)];
    this.lastSelected = null;
    if (!next) return cb.onClear();
    const [node, id] = JSON.parse(next) as [string, string];
    cb.onSelectAgent(node, id);
  }

  private renderPane(
    store: RosterStore, agents: Agent[], agent: Agent | undefined, blocker: Blocker | null, cb: WorkspaceCallbacks,
  ): HTMLElement {
    const pane = keepContainer(el("article", "mc-ws-pane"), agent ? `ws-pane:${key(agent)}` : "ws-pane:empty");
    const sel = cb.selection;
    if (!agent) {
      const p = el("p", "mc-empty-state");
      p.dataset.keep = "ws-empty";
      if (sel?.kind === "thread") {
        p.dataset.emptyState = "none";
        p.textContent = "This selection is a conversation, not a session.";
        const open = el("button", "mc-btn mc-btn-small", "Open in Conversations");
        open.type = "button";
        open.dataset.keep = "ws-open-conversation";
        open.addEventListener("click", () => cb.onOpenView("conversations"));
        pane.append(p, open);
      } else if (sel) {
        p.dataset.emptyState = "hidden";
        p.textContent = "Not visible to you: this session is not on a node your grant shows, or the node masks its history.";
        pane.appendChild(p);
      } else {
        p.dataset.emptyState = "none";
        p.textContent = agents.length ? "Choose a session to work on it here." : "No sessions visible to you.";
        pane.appendChild(p);
      }
      return pane;
    }
    pane.dataset.paneFor = JSON.stringify(["agent", agent.node, agent.id]);
    const { executor, live: executorLive } = executorFor(store, agent, cb.viewer);

    const head = keepContainer(el("header", "mc-ws-pane-head"), "ws-pane-head");
    const title = el("div", "mc-ws-title");
    title.dataset.keep = "ws-title";
    title.append(statusDot(agent.status), el("h2", undefined, agent.name),
      el("span", "mc-muted", `${agent.harness} on ${agent.host}${endpointHasFallbackShortId(agent.entry.descriptor) ? " · label unavailable from this node" : ""}`));
    head.appendChild(title);
    const line = el("p", "mc-ws-state");
    line.dataset.keep = "ws-state";
    const status = el("span", "mc-status-line", describeStatus(agent.status, cb.serverNow));
    status.dataset.live = "";
    status.dataset.sessionStatus = agent.status.status;
    if (agent.status.verifiedAt !== undefined) status.dataset.verifiedAt = String(agent.status.verifiedAt);
    line.appendChild(status);
    // The reading above is the current one; a stale session's last report is shown apart from it.
    const node = store.nodes.get(agent.node);
    const last = agent.status.status === "offline" && node && agent.entry.activity ? endpointStatus(agent.entry, node, false) : undefined;
    if (last && last.status !== "offline" && last.status !== "unknown") {
      const was = el("span", "mc-ws-last", `last observed ${last.label}`);
      was.dataset.lastObserved = last.status;
      line.appendChild(was);
    }
    const ctx = agent.entry.descriptor.context;
    const task = el("span", "mc-ws-task", cb.viewer ? "Task not visible to you"
      : ctx?.task ? `Task: ${ctx.task}` : "Task unknown: not reported");
    task.dataset.task = cb.viewer ? "hidden" : ctx?.task ? "reported" : "unknown";
    line.appendChild(task);
    head.appendChild(line);
    const where = cb.viewer ? "" : [ctx?.repo, ctx?.branch, ctx?.pr].filter(Boolean).join(" · ");
    const exec = executor ? `executor ${describeStatus(executorStatus(executor, executorLive), cb.serverNow)}` : "";
    if (where || exec) {
      const context = el("p", "mc-ws-context mc-muted", [where, exec].filter(Boolean).join(" · "));
      context.dataset.keep = "ws-context";
      context.dataset.live = "";
      head.appendChild(context);
    }
    pane.appendChild(head);

    if (blocker) pane.appendChild(this.renderRequest(agent, blocker, cb));
    pane.appendChild(this.renderTranscriptSource(store, agent, executor, executorLive, cb));

    const thread = keepContainer(el("section", "mc-ws-thread mc-convo-main"), "ws-thread");
    thread.setAttribute("aria-label", "xmsg conversation");
    thread.dataset.source = "xmsg";
    thread.dataset.timelineFor = JSON.stringify(["agent", agent.node, agent.id]);
    const label = el("h3", "mc-ws-source", "xmsg conversation");
    label.dataset.keep = "ws-thread-label";
    label.appendChild(el("span", "mc-ws-source-note", "messages to and from this session"));
    thread.appendChild(label);
    const allRows = store.channelRows.filter((r): r is ChannelMessageRow => r.rowKind === "message");
    const rows = allRows.filter((r) => r.from === agent.id || r.to === agent.id);
    const timeline = this.conversations.renderTimeline(store, rows, allRows, new Map(agents.map((a) => [a.id, a])), agent, cb, {
      requests: false,
      emptyText: `No messages visible to you for ${agent.name}. New ones appear here as they arrive.`,
    });
    timeline.dataset.keep = "ws-timeline";
    thread.appendChild(timeline);
    const composer = this.conversations.composerFor(agent, allRows, cb, true, `Message ${agent.name}`);
    if (composer) {
      composer.dataset.keep = JSON.stringify([
        "ws-composer", agent.entry.activity?.state_epoch, agent.entry.activity?.incarnation,
      ]);
      thread.appendChild(composer);
    }
    pane.appendChild(thread);
    return pane;
  }

  /**
   * The one card for what is waiting on a person. It links to the decision when this browser can
   * make it, and otherwise says the request is still open and is answered in the session.
   */
  private renderRequest(agent: Agent, blocker: Blocker, cb: WorkspaceCallbacks): HTMLElement {
    const card = el("section", "mc-ws-request");
    card.dataset.keep = "ws-request";
    card.dataset.requestCard = "";
    card.dataset.action = "request";
    card.tabIndex = -1;
    card.setAttribute("aria-label", "Waiting on a person");
    card.appendChild(el("p", "mc-ws-request-what", `Waiting on a person: ${blocker.what}`));
    const when = [
      blocker.since !== undefined ? `since ${formatWhen(blocker.since, cb.serverNow)} (${ago(cb.serverNow, blocker.since)})` : "",
      agent.status.verifiedAt !== undefined ? `verified ${ago(cb.serverNow, agent.status.verifiedAt)}` : "",
    ].filter(Boolean).join(" · ");
    if (when) {
      const timing = el("p", "mc-ws-request-when", when);
      timing.dataset.live = "";
      card.appendChild(timing);
    }
    if (blocker.decide) {
      const d = blocker.decide;
      const open = el("button", "mc-btn mc-btn-small", "Decide in Requests");
      open.type = "button";
      open.dataset.requestCta = "decide";
      open.dataset.decide = JSON.stringify([d.session, d.generation]);
      open.addEventListener("click", () => cb.onOpenDecision(agent.node, d.session, d.generation));
      card.appendChild(open);
    } else {
      const p = el("p", "mc-ws-request-how", cb.viewer
        ? "Only the session's owner can answer it."
        : "Still open. Mission Control cannot answer this request: answer it in the session.");
      p.dataset.requestCta = "session";
      card.appendChild(p);
    }
    return card;
  }

  /**
   * The live transcript is a separate source from the xmsg conversation. Most sessions have none
   * here, and the pane says so: it never shows output or telemetry it does not have.
   */
  private renderTranscriptSource(
    store: RosterStore, agent: Agent, executor: ExecutorSessionRow | undefined, executorLive: boolean, cb: WorkspaceCallbacks,
  ): HTMLElement {
    const box = el("section", "mc-ws-attach");
    box.dataset.keep = "ws-attach";
    box.dataset.source = "transcript";
    const atts = sessionAttachments(store, {
      viewer: cb.viewer, harness: agent.harness, registered: agent.entry.descriptor.state === "registered",
      executor, executorLive, paneNode: cb.paneNodes.has(agent.node),
    });
    const viewable = atts.filter((a) => a.available && (a.capability === "transcript" || a.capability === "terminal_view"));
    box.appendChild(el("h3", "mc-ws-source", "Live transcript"));
    const note = el("p", "mc-ws-fallback");
    note.dataset.attachmentFallback = viewable.length ? "fleet" : "read-only";
    const why = atts.find((a) => a.capability === "transcript")?.note ?? "";
    note.textContent = viewable.length
      ? `${viewable.map((a) => a.label).join(" and ")} available in the Fleet view, not shown here.`
      : `Not available for this session: ${why}.`;
    box.appendChild(note);
    if (viewable.length) {
      const open = el("button", "mc-btn mc-btn-small", "Open in Fleet view");
      open.type = "button";
      open.addEventListener("click", () => cb.onOpenView("roster"));
      box.appendChild(open);
    }
    const details = el("details", "mc-ws-caps");
    details.appendChild(el("summary", undefined, "Capabilities"));
    details.appendChild(attachmentList(atts));
    box.appendChild(details);
    return box;
  }
}
