/**
 * The Workspace view: host workspaces, compact named agents grouped by node, tabs of the sessions
 * opened here, and one focused pane for the selected session. It reads the same projection and
 * the same URL selection as Conversations, and reuses its timeline and composer; it adds no data,
 * no verb and no permission.
 */
import { el, listAgents, statusDot, type Agent, type ConversationCallbacks, type ConversationsView } from "./conversations.ts";
import { formatAgeMs } from "./projection.ts";
import type { ChannelMessageRow, RosterStore } from "./projection.ts";
import type { ExecutorSessionRow } from "./protocol.ts";
import type { RouteSelection, View } from "./route.ts";
import {
  describeStatus, executorStatus, formatAttentionBlocked, sessionAttachments, STATUS_TEXT, type Attachment,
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
  paneNodes: ReadonlySet<string>;
}

const key = (a: Agent) => JSON.stringify([a.node, a.id]);

export class WorkspaceView {
  /** The host workspace shown in the rail; null shows every host. */
  private workspace: string | null = null;
  /** Sessions opened here, oldest first; kept only while the grant still shows them. */
  private tabs: string[] = [];
  private lastSelected: string | null = null;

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
      this.lastSelected = k;
    }
    this.tabs = this.tabs.filter((k) => byKey.has(k));
    while (this.tabs.length > MAX_TABS) this.tabs.splice(this.tabs.findIndex((k) => k !== this.lastSelected), 1);
    const groups = groupWorkspaces(agents);
    if (this.workspace !== null && !groups.some((g) => g.host === this.workspace)) this.workspace = null;

    const shell = el("div", "mc-ws");
    shell.dataset.mcWorkspace = "";
    shell.appendChild(this.renderBar(agents, groups, cb));
    shell.appendChild(this.renderRail(groups, agent, cb));
    const main = el("section", "mc-ws-main");
    main.setAttribute("aria-label", "Focused session");
    main.appendChild(this.renderTabs(byKey, agent, cb));
    main.appendChild(this.renderPane(store, agents, agent, cb));
    shell.appendChild(main);
    return shell;
  }

  /** Host workspaces, and what is moving across them. */
  private renderBar(agents: Agent[], groups: WorkspaceGroup[], cb: WorkspaceCallbacks): HTMLElement {
    const bar = el("nav", "mc-ws-bar");
    bar.setAttribute("aria-label", "Host workspaces");
    const button = (label: string, host: string | null, agentsHere: Agent[]) => {
      const b = el("button", "mc-ws-host");
      b.type = "button";
      b.dataset.workspace = host ?? "";
      b.setAttribute("aria-pressed", String(this.workspace === host));
      b.appendChild(el("span", "mc-ws-host-name", label));
      const needs = agentsHere.filter((a) => a.status.status === "needs_human").length;
      b.appendChild(el("span", "mc-ws-host-count", `${agentsHere.length}`));
      if (needs) b.appendChild(el("span", "mc-ws-host-needs", `${needs} need${needs === 1 ? "s" : ""} a human`));
      b.addEventListener("click", () => {
        this.workspace = host;
        cb.rerender();
      });
      bar.appendChild(b);
    };
    button("All hosts", null, agents);
    for (const g of groups) button(g.host, g.host, g.nodes.flatMap((n) => n.agents));

    const running = agents.filter((a) => a.status.status === "running").length;
    const background = agents.filter((a) => a.status.status === "background").length;
    const work = el("p", "mc-ws-work");
    work.dataset.backgroundWork = String(background);
    work.setAttribute("role", "status");
    const dot = el("span", background || running ? "mc-ws-pulse mc-ws-pulse-on" : "mc-ws-pulse");
    dot.setAttribute("aria-hidden", "true");
    work.append(dot, el("span", undefined, background || running
      ? `${running} ${STATUS_TEXT.running} · ${background} ${STATUS_TEXT.background}`
      : "no background work reported"));
    bar.appendChild(work);
    return bar;
  }

  private renderRail(groups: WorkspaceGroup[], selected: Agent | undefined, cb: WorkspaceCallbacks): HTMLElement {
    const rail = el("nav", "mc-ws-rail");
    rail.setAttribute("aria-label", "Agents by host");
    rail.addEventListener("keydown", (event) => {
      if (event.key !== "ArrowDown" && event.key !== "ArrowUp") return;
      const items = Array.from(rail.querySelectorAll<HTMLElement>("[data-ws-agent]"));
      const at = items.indexOf(event.target as HTMLElement);
      if (at < 0) return;
      event.preventDefault();
      items[Math.max(0, Math.min(items.length - 1, at + (event.key === "ArrowDown" ? 1 : -1)))].focus();
    });
    const shown = groups.filter((g) => this.workspace === null || g.host === this.workspace);
    for (const g of shown) {
      const section = el("section", "mc-ws-group");
      section.dataset.host = g.host;
      section.appendChild(el("h3", "mc-rail-head", g.host));
      for (const n of g.nodes) {
        if (g.nodes.length > 1 || n.node !== g.host) section.appendChild(el("p", "mc-ws-node mc-mono", n.node));
        const list = el("ul", "mc-rail-list");
        for (const a of n.agents) {
          const li = el("li");
          const b = el("button", "mc-rail-item mc-ws-agent");
          b.type = "button";
          b.dataset.wsAgent = key(a);
          b.dataset.railKey = JSON.stringify(["ws-agent", a.node, a.id]);
          b.dataset.sessionStatus = a.status.status;
          b.setAttribute("aria-current", String(selected === a));
          b.setAttribute("aria-label", `${a.name}, ${a.harness}, ${describeStatus(a.status, cb.serverNow)}`);
          const top = el("span", "mc-rail-top");
          top.append(statusDot(a.status), el("span", "mc-rail-name", a.name), el("span", "mc-ws-harness", a.harness));
          const age = a.status.verifiedAt !== undefined ? ` · ${formatAgeMs(cb.serverNow - a.status.verifiedAt)}` : "";
          b.append(top, el("span", "mc-rail-sub", `${a.status.label}${age}`));
          b.addEventListener("click", () => cb.onSelectAgent(a.node, a.id));
          li.appendChild(b);
          list.appendChild(li);
        }
        section.appendChild(list);
      }
      rail.appendChild(section);
    }
    if (shown.length === 0) {
      const p = el("p", "mc-empty-state", "No agents visible to you: no node in your grant reports a session.");
      p.dataset.emptyState = "hidden";
      rail.appendChild(p);
    }
    return rail;
  }

  /** Fast switching between the sessions opened here: arrows move and select, Delete closes. */
  private renderTabs(byKey: Map<string, Agent>, selected: Agent | undefined, cb: WorkspaceCallbacks): HTMLElement {
    const strip = el("div", "mc-ws-tabs");
    strip.setAttribute("role", "tablist");
    strip.setAttribute("aria-label", "Open sessions");
    const select = (k: string) => {
      const a = byKey.get(k);
      if (!a) return;
      cb.onSelectAgent(a.node, a.id);
      document.querySelector<HTMLElement>(`[data-ws-tab='${CSS.escape(k)}']`)?.focus({ preventScroll: true });
    };
    for (const k of this.tabs) {
      const a = byKey.get(k)!;
      const current = selected === a;
      const tab = el("button", "mc-ws-tab");
      tab.type = "button";
      tab.setAttribute("role", "tab");
      tab.setAttribute("aria-selected", String(current));
      tab.tabIndex = current || (!selected && k === this.tabs[0]) ? 0 : -1;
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
      const wrap = el("span", current ? "mc-ws-tabwrap mc-ws-tabwrap-current" : "mc-ws-tabwrap");
      wrap.append(tab, close);
      strip.appendChild(wrap);
    }
    if (this.tabs.length === 0) strip.appendChild(el("span", "mc-muted mc-ws-tabs-empty", "Sessions you open appear here as tabs."));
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

  private renderPane(store: RosterStore, agents: Agent[], agent: Agent | undefined, cb: WorkspaceCallbacks): HTMLElement {
    const pane = el("article", "mc-ws-pane");
    const sel = cb.selection;
    if (!agent) {
      const p = el("p", "mc-empty-state");
      if (sel?.kind === "thread") {
        p.dataset.emptyState = "none";
        p.textContent = "This selection is a conversation, not a session.";
        const open = el("button", "mc-btn mc-btn-small", "Open in Conversations");
        open.type = "button";
        open.addEventListener("click", () => cb.onOpenView("conversations"));
        pane.append(p, open);
      } else if (sel) {
        p.dataset.emptyState = "hidden";
        p.textContent = "Not visible to you: this session is not on a node your grant shows, or the node masks its history.";
        pane.appendChild(p);
      } else {
        p.dataset.emptyState = "none";
        p.textContent = agents.length ? "Choose an agent to focus its session." : "No sessions reported yet.";
        pane.appendChild(p);
      }
      return pane;
    }
    pane.dataset.paneFor = JSON.stringify(["agent", agent.node, agent.id]);

    const head = el("header", "mc-ws-pane-head");
    const title = el("div", "mc-convo-card-head");
    title.append(statusDot(agent.status), el("h2", undefined, agent.name));
    head.appendChild(title);
    head.appendChild(el("p", "mc-muted", `${agent.harness} on ${agent.host}${agent.label ? "" : " · label unavailable from this node"}`));
    const status = el("p", "mc-status-line", describeStatus(agent.status, cb.serverNow));
    status.dataset.sessionStatus = agent.status.status;
    if (agent.status.verifiedAt !== undefined) status.dataset.verifiedAt = String(agent.status.verifiedAt);
    head.appendChild(status);
    pane.appendChild(head);

    const executorView = !cb.viewer && store.capabilities.includes("executor") ? store.executors.get(agent.node) : undefined;
    const executor = executorView?.sessions.find((row) => row.address === agent.id);
    const executorLive = executorView?.available.state === "ok";
    if (executor) pane.appendChild(el("p", "mc-muted", `Executor: ${describeStatus(executorStatus(executor, executorLive), cb.serverNow)}`));
    const ctx = agent.entry.descriptor.context;
    if (ctx && !cb.viewer) {
      const dl = el("dl", "mc-context-list");
      for (const [k, v] of [["Repository", ctx.repo], ["Branch", ctx.branch], ["Task", ctx.task], ["PR", ctx.pr]] as const) {
        if (v) dl.append(el("dt", undefined, k), el("dd", undefined, v));
      }
      if (dl.childElementCount) pane.appendChild(dl);
    }

    pane.appendChild(this.renderRequests(store, agent, executor, cb));
    pane.appendChild(this.renderAttachments(store, agent, executor, executorLive, cb));

    const thread = el("section", "mc-ws-thread mc-convo-main");
    thread.setAttribute("aria-label", "xmsg thread");
    thread.dataset.timelineFor = JSON.stringify(["agent", agent.node, agent.id]);
    thread.appendChild(el("h3", "mc-ws-section", "xmsg thread"));
    const allRows = store.channelRows.filter((r): r is ChannelMessageRow => r.rowKind === "message");
    const rows = allRows.filter((r) => r.from === agent.id || r.to === agent.id);
    thread.appendChild(this.conversations.renderTimeline(store, rows, allRows, new Map(agents.map((a) => [a.id, a])), agent, cb));
    const composer = this.conversations.composerFor(agent, allRows, cb, true);
    if (composer) thread.appendChild(composer);
    pane.appendChild(thread);
    return pane;
  }

  /** The approval queue items the client already holds for this session; deciding stays in Requests. */
  private renderRequests(store: RosterStore, agent: Agent, executor: ExecutorSessionRow | undefined, cb: WorkspaceCallbacks): HTMLElement {
    const box = el("section", "mc-ws-requests");
    box.appendChild(el("h3", "mc-ws-section", "Waiting on a person"));
    const ul = el("ul", "mc-plain-list");
    for (const r of store.attention.values()) {
      if (r.node !== agent.node || r.endpoint !== agent.id || (r.kind !== "blocked_input" && r.kind !== "blocked_permission")) continue;
      const li = el("li", undefined, `${r.kind === "blocked_input" ? "Needs input" : "Needs permission"} · ${formatAgeMs(cb.serverNow - r.since)} ago`);
      li.dataset.request = r.id;
      ul.appendChild(li);
    }
    const approval = executor?.attention.state === "awaiting_approval" ? executor.attention.pending_approval : undefined;
    if (executor?.attention.state === "awaiting_approval") {
      const left = approval ? approval.expires_at * 1000 - cb.serverNow : 0;
      const li = el("li", undefined, `Needs approval (${approval?.tool_label ?? "permission"}) · ${!approval ? "expiry unknown" : left > 0 ? `expires in ${formatAgeMs(left)}` : "expired"}`);
      li.dataset.request = "approval";
      ul.appendChild(li);
    }
    const onboarding = formatAttentionBlocked(executor?.attention.blocked);
    if (onboarding) ul.appendChild(el("li", undefined, onboarding));
    if (!ul.childElementCount) {
      box.appendChild(el("p", "mc-muted", "Nothing reported for this session."));
      return box;
    }
    box.appendChild(ul);
    if (!cb.viewer) {
      const open = el("button", "mc-btn mc-btn-small", "Open Requests");
      open.type = "button";
      open.addEventListener("click", () => cb.onOpenView("requests"));
      box.appendChild(open);
    }
    return box;
  }

  /**
   * What is attached to the session. With no transcript or terminal here (the norm today), an
   * honest read-only note: the pane never shows output or telemetry it does not have.
   */
  private renderAttachments(
    store: RosterStore, agent: Agent, executor: ExecutorSessionRow | undefined, executorLive: boolean, cb: WorkspaceCallbacks,
  ): HTMLElement {
    const box = el("section", "mc-ws-attach");
    box.appendChild(el("h3", "mc-ws-section", "Session view"));
    const atts = sessionAttachments(store, {
      viewer: cb.viewer, harness: agent.harness, registered: agent.entry.descriptor.state === "registered",
      executor, executorLive, paneNode: cb.paneNodes.has(agent.node),
    });
    const viewable = atts.filter((a) => a.available && (a.capability === "transcript" || a.capability === "terminal_view"));
    const note = el("p", "mc-readonly-note mc-ws-fallback");
    note.dataset.attachmentFallback = viewable.length ? "fleet" : "read-only";
    note.textContent = viewable.length
      ? `${viewable.map((a) => a.label).join(" and ")} available in the Fleet view. This pane shows the xmsg thread and reported activity.`
      : "Read-only: no transcript or terminal is attached to this session here. This pane shows its xmsg thread and reported activity, not live output.";
    box.appendChild(note);
    if (viewable.length) {
      const open = el("button", "mc-btn mc-btn-small", "Open in Fleet view");
      open.type = "button";
      open.addEventListener("click", () => cb.onOpenView("roster"));
      box.appendChild(open);
    }
    const details = el("details", "mc-diagnostics");
    details.appendChild(el("summary", undefined, "Capabilities"));
    details.appendChild(attachmentList(atts));
    box.appendChild(details);
    return box;
  }
}
