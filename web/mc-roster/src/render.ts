import {
  type LiveState,
  activityGlyph,
  formatAgeMs,
  plainReason,
  RosterStore,
  sortEndpoints,
} from "./projection.ts";
import type { EndpointEntry, NodeView } from "./protocol.ts";

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className?: string,
  text?: string,
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

export interface RenderCallbacks {
  onSelectNode: (nodeName: string | null) => void;
  onReconnect: () => void;
  onStopLive: () => void;
  onWatchLive: (nodeName: string, sessionId: string, generation: number) => void;
}

export class RosterRenderer {
  private readonly liveRoot: HTMLElement;
  private readonly ssrRoot: HTMLElement | null;
  private readonly liveRegion: HTMLElement;
  private readonly viewer: boolean;
  private view: "roster" | "requests" = "roster";
  private announceTimer: number | null = null;

  constructor(liveRoot: HTMLElement, ssrRoot: HTMLElement | null) {
    this.liveRoot = liveRoot;
    this.ssrRoot = ssrRoot;
    this.viewer = liveRoot.dataset.viewer === "true";
    this.liveRegion = el("div", "mc-sr-only");
    this.liveRegion.setAttribute("aria-live", "polite");
    this.liveRegion.setAttribute("aria-atomic", "true");
    this.liveRoot.parentElement?.appendChild(this.liveRegion);
  }

  render(store: RosterStore, nowClientMs: number, cb: RenderCallbacks): void {
    const fleetSub = store.subs.get("fleet");
    const hasSynced = Boolean(fleetSub?.synced);

    if (store.stoppedAuth) {
      // Terminal re-authenticate: clear both SSR fallback and JS state immediately.
      if (this.ssrRoot) this.ssrRoot.replaceChildren();
    } else if (hasSynced && this.ssrRoot) {
      // WebSocket snapshot final received: replace SSR fallback.
      this.ssrRoot.replaceChildren();
    }

    const frag = document.createDocumentFragment();
    const badge = store.connectionBadge(nowClientMs);
    const serverNow = store.nowServerMs(nowClientMs);

    // Connection banner
    const banner = el("div", "mc-banner");
    banner.setAttribute("data-connection-badge", badge);

    const statusPill = el("span", `mc-pill mc-pill-${badge.toLowerCase()}`, badge);
    banner.appendChild(statusPill);

    const ageText =
      store.lastRealEventAtMs > 0
        ? `last event ${formatAgeMs(nowClientMs - store.lastRealEventAtMs)} ago`
        : "no event yet";
    banner.appendChild(el("span", "mc-muted", ageText));

    if (store.stoppedIncompatible) {
      banner.appendChild(el("span", "mc-error", "client incompatible"));
    } else if (store.stoppedAuth) {
      banner.appendChild(el("span", "mc-error", "Session expired or revoked."));
      const reauth = el("a", "mc-btn", "Re-authenticate");
      reauth.setAttribute("href", "/login");
      banner.appendChild(reauth);
    } else if (store.defectMessage) {
      banner.appendChild(el("span", "mc-error", `client defect: ${store.defectMessage}`));
    } else if (badge === "Stale") {
      const retryBtn = el("button", "mc-btn", "Reconnect");
      retryBtn.setAttribute("type", "button");
      retryBtn.addEventListener("click", cb.onReconnect);
      banner.appendChild(retryBtn);
    }

    // Truthful coverage / empty-fleet badges
    const allNodes = store.nodeOrder.map((n) => store.nodes.get(n)).filter((n): n is NodeView => Boolean(n));
    const hasEligible = allNodes.some(
      (n) =>
        n.status !== "removed_retained" &&
        n.status !== "loading" &&
        n.status !== "denied" &&
        n.status !== "unsupported_outbound_only" &&
        n.status !== "unsupported_transport",
    );
    if (store.fleetTruncated) {
      banner.appendChild(el("span", "mc-warn", "coverage: truncated"));
    } else if (hasSynced && allNodes.length === 0) {
      banner.appendChild(el("span", "mc-muted", "empty fleet (0 nodes)"));
    } else if (hasSynced && !hasEligible) {
      banner.appendChild(el("span", "mc-warn", "coverage: empty (no eligible nodes)"));
    }
    frag.appendChild(banner);

    // Roster body (suppressed when stoppedAuth)
    if (!store.stoppedAuth && hasSynced) {
      frag.appendChild(this.renderViewPicker(store, cb));
      if (this.view === "requests") {
        frag.appendChild(this.renderRequests(store, serverNow, cb));
      } else {
        if (allNodes.length === 0) {
          frag.appendChild(el("p", "mc-empty", "No nodes configured in scope."));
        } else {
          for (const nv of allNodes) {
            frag.appendChild(this.renderNodeSection(store, nv, serverNow, cb));
          }
        }

        if (store.selectedNode) {
          const detailNode = store.nodes.get(store.selectedNode);
          if (detailNode) {
            frag.appendChild(this.renderDetail(store, detailNode, serverNow, cb));
          }
        }
      }
    }

    const focusedView = document.activeElement?.getAttribute("data-mc-view");
    this.liveRoot.replaceChildren(frag);
    if (focusedView) {
      for (const button of this.liveRoot.querySelectorAll<HTMLElement>("[data-mc-view]")) {
        if (button.getAttribute("data-mc-view") === focusedView) button.focus();
      }
    }
    this.flushAnnouncements(store);
  }

  private renderViewPicker(store: RosterStore, cb: RenderCallbacks): HTMLElement {
    const nav = el("nav", "mc-shell-actions mc-views");
    nav.setAttribute("aria-label", "Mission Control views");
    for (const [view, label] of [["roster", "Roster"], ["requests", "Requests"]] as const) {
      const button = el("button", "mc-btn", label);
      button.type = "button";
      button.setAttribute("data-mc-view", view);
      button.setAttribute("aria-pressed", String(this.view === view));
      button.addEventListener("click", () => {
        this.view = view;
        this.render(store, Date.now(), cb);
      });
      nav.appendChild(button);
    }
    return nav;
  }

  private renderRequests(store: RosterStore, serverNowMs: number, cb: RenderCallbacks): HTMLElement {
    const panel = el("section", "mc-node");
    panel.appendChild(el("h2", "mc-node-name", "Requests"));
    if (!store.subs.get("att")?.synced) {
      panel.appendChild(el("p", "mc-muted", "Waiting for attention data."));
      return panel;
    }

    const requests = el("ul", "mc-requests");
    const coverage = el("ul");
    const items = [...store.attention.values()].sort((a, b) => a.since - b.since || a.id.localeCompare(b.id));
    for (const item of items) {
      const age = formatAgeMs(serverNowMs - item.since);
      if (item.kind === "blocked_input" || item.kind === "blocked_permission") {
        if (!item.endpoint || store.nodes.get(item.node)?.history_hidden) continue;
        const label = item.kind === "blocked_input" ? "needs input" : "needs approval";
        const row = el("li", undefined, `${item.node} · ${item.endpoint} · ${label} · ${age} ago`);
        row.setAttribute("data-request-id", item.id);
        if (!this.viewer && item.detail.reason) {
          row.appendChild(el("span", "mc-muted", ` — ${item.detail.reason}`));
        }
        const node = store.nodes.get(item.node);
        if (node && node.status !== "removed_retained") {
          const detail = el("button", "mc-btn mc-btn-small", "Node detail");
          detail.type = "button";
          detail.addEventListener("click", () => {
            this.view = "roster";
            cb.onSelectNode(item.node);
          });
          row.appendChild(detail);
        }
        if (!this.viewer) {
          const decide = el("button", "mc-btn mc-btn-small", "Decisions: not yet available");
          decide.type = "button";
          decide.disabled = true;
          row.appendChild(decide);
        }
        requests.appendChild(row);
      } else {
        const status = item.kind.replaceAll("_", " ");
        const row = el("li", undefined, `${item.node} · ${status} · ${age} ago`);
        row.setAttribute("data-coverage-id", item.id);
        coverage.appendChild(row);
      }
    }
    panel.appendChild(requests.childElementCount ? requests : el("p", "mc-muted", "No open requests."));
    if (coverage.childElementCount) {
      panel.appendChild(el("h3", undefined, "Coverage"));
      panel.appendChild(coverage);
    }
    return panel;
  }

  private displayActivity(ep: EndpointEntry): { glyph: string; label: string } {
    if (!this.viewer) return activityGlyph(ep.activity, ep.descriptor.kind);
    if (ep.descriptor.state === "released") {
      return { glyph: "·", label: "ended" };
    }
    if (ep.activity?.block === "permission") return { glyph: "▲", label: "needs approval" };
    return activityGlyph(ep.activity && { ...ep.activity, reason: undefined });
  }

  private renderNodeSection(
    store: RosterStore,
    nv: NodeView,
    serverNowMs: number,
    cb: RenderCallbacks,
  ): HTMLElement {
    const sec = el("section", "mc-node");
    sec.setAttribute("data-node", nv.node);

    const unreachable = store.isNodeUnreachable(nv.node);
    const displayStatus = unreachable ? "unreachable" : nv.status;
    const nodeStale = nv.status === "stale" || unreachable;

    const header = el("div", "mc-node-header");
    header.appendChild(el("h2", "mc-node-name", nv.node));
    header.appendChild(el("span", `mc-tag mc-status-${displayStatus}`, displayStatus));
    header.appendChild(el("span", `mc-tag mc-delivery-${nv.delivery}`, nv.delivery));
    if (nv.via_hub) header.appendChild(el("span", "mc-muted", `via ${nv.via_hub}`));
    if (nv.activity_authority) {
      header.appendChild(el("span", "mc-muted", `activity: ${nv.activity_authority}`));
    }
    if (nv.last_source_at !== undefined) {
      header.appendChild(el("span", "mc-muted", `source ${formatAgeMs(serverNowMs - nv.last_source_at)} ago`));
    }
    if (nv.endpoints_truncated) {
      header.appendChild(el("span", "mc-warn", "endpoints truncated"));
    }
    if (nv.source_gaps.length > 0) {
      const gapText = nv.source_gaps.map((g) => g.reason).join(", ");
      header.appendChild(el("span", "mc-warn", `gaps: ${gapText}`));
    }

    if (nv.status !== "removed_retained") {
      const detailBtn = el("button", "mc-btn mc-btn-small", store.selectedNode === nv.node ? "Close detail" : "Node detail");
      detailBtn.setAttribute("type", "button");
      detailBtn.addEventListener("click", () => cb.onSelectNode(store.selectedNode === nv.node ? null : nv.node));
      header.appendChild(detailBtn);
    }
    sec.appendChild(header);

    if (nv.status === "removed_retained") {
      const msg =
        nv.last_activity_at !== undefined
          ? `Removed (retained; last activity ${formatAgeMs(serverNowMs - nv.last_activity_at)} ago)`
          : "Removed (retained)";
      sec.appendChild(el("p", "mc-muted", msg));
      return sec;
    }

    if (nv.history_hidden) {
      sec.appendChild(el("p", "mc-muted", "History masked by node policy."));
      return sec;
    }

    if (nv.endpoints.length === 0) {
      sec.appendChild(el("p", "mc-muted", "No active endpoints."));
      return sec;
    }

    const sorted = sortEndpoints(nv.endpoints, nodeStale);
    const showEvidenceCol = !this.viewer && sorted.some((ep) => {
      if (!ep.activity) return false;
      return Math.abs(ep.activity.fresh_at - ep.activity.changed_at) > 60;
    });

    const table = el("table", "mc-table");
    const thead = el("thead");
    const headRow = el("tr");
    const cols = ["Agent", "Harness", "Activity", "Changed"];
    if (showEvidenceCol) cols.push("Evidence");
    if (!this.viewer) cols.push("Manage");
    for (const c of cols) {
      const th = el("th", undefined, c);
      th.setAttribute("scope", "col");
      headRow.appendChild(th);
    }
    thead.appendChild(headRow);
    table.appendChild(thead);

    const tbody = el("tbody");
    for (const ep of sorted) {
      tbody.appendChild(this.renderEndpointRow(ep, nodeStale, showEvidenceCol, serverNowMs));
    }
    table.appendChild(tbody);
    sec.appendChild(table);
    return sec;
  }

  private renderEndpointRow(
    ep: EndpointEntry,
    nodeStale: boolean,
    showEvidenceCol: boolean,
    serverNowMs: number,
  ): HTMLTableRowElement {
    const stale = nodeStale || ep.activity_stale === true;
    const tr = el("tr", stale ? "mc-row mc-row-stale" : "mc-row");
    tr.setAttribute("tabindex", "0");
    tr.setAttribute("data-endpoint", ep.descriptor.id);

    // Agent: descriptor.label + descriptor.id
    const agentTd = el("td");
    if (ep.descriptor.label) {
      agentTd.appendChild(el("span", "mc-agent-label", ep.descriptor.label));
      agentTd.appendChild(el("span", "mc-mono mc-muted", ` (${ep.descriptor.id})`));
    } else {
      agentTd.appendChild(el("span", "mc-mono", ep.descriptor.id));
    }
    if (ep.descriptor.context) {
      const ctx = ep.descriptor.context;
      const parts = [ctx.repo, ctx.branch, ctx.worktree, ctx.task, ctx.pr].filter(Boolean);
      if (parts.length > 0) {
        agentTd.appendChild(el("div", "mc-context mc-muted", parts.join(" · ")));
      }
    }
    tr.appendChild(agentTd);

    // Harness
    tr.appendChild(el("td", "mc-mono", ep.descriptor.harness));

    // Activity: glyph + state label + plain reason + stale tag
    const actTd = el("td");
    const g = this.displayActivity(ep);
    actTd.appendChild(el("span", "mc-glyph", g.glyph));
    actTd.appendChild(el("span", "mc-act-label", ` ${g.label}`));
    if (!this.viewer && ep.activity?.reason) {
      actTd.appendChild(el("span", "mc-muted", ` — ${plainReason(ep.activity.reason)}`));
    }
    if (stale) {
      actTd.appendChild(el("span", "mc-tag mc-tag-stale", "stale"));
    }
    tr.appendChild(actTd);

    // Changed (Unix seconds * 1000)
    const changedText = ep.activity ? formatAgeMs(serverNowMs - ep.activity.changed_at * 1000) : "—";
    tr.appendChild(el("td", "mc-mono", changedText));

    // Evidence (only when |fresh_at - changed_at| > 60s)
    if (showEvidenceCol) {
      const evText = ep.activity ? formatAgeMs(serverNowMs - ep.activity.fresh_at * 1000) : "—";
      tr.appendChild(el("td", "mc-mono", evText));
    }

    if (!this.viewer) tr.appendChild(el("td", "mc-muted", "Disabled: inspect-only rollout"));
    return tr;
  }

  /** Read-only: every row is text through textContent, and the panel has no input control. */
  private renderLive(live: LiveState, cb: RenderCallbacks): HTMLElement {
    const box = el("section", "mc-live");
    box.setAttribute("data-live-session", live.sessionId);
    const head = el("div", "mc-detail-head");
    head.appendChild(el("h4", undefined, `Live: ${live.sessionId} (generation ${live.generation})`));
    const stop = el("button", "mc-btn mc-btn-small", "Stop watching");
    stop.setAttribute("type", "button");
    stop.addEventListener("click", () => cb.onStopLive());
    head.appendChild(stop);
    box.appendChild(head);
    if (live.ended) {
      const why = live.ended === "generation_changed" ? "ended: the session moved to a new generation" : `ended: ${live.ended}`;
      box.appendChild(el("p", "mc-warn", why));
    } else if (live.available && live.available !== "ok") {
      box.appendChild(el("p", "mc-warn", `executor ${live.available}`));
    } else if (live.available === null) {
      box.appendChild(el("p", "mc-muted", "connecting…"));
    }
    const list = el("ol", "mc-live-rows");
    for (const row of live.rows) {
      const item = el("li", `mc-live-row mc-live-${row.kind}`);
      item.setAttribute("data-cursor", String(row.cursor));
      item.appendChild(el("span", "mc-tag", row.kind));
      item.appendChild(el("span", "mc-live-text", row.text));
      list.appendChild(item);
    }
    box.appendChild(list);
    return box;
  }

  private renderDetail(
    store: RosterStore,
    nv: NodeView,
    serverNowMs: number,
    cb: RenderCallbacks,
  ): HTMLElement {
    const panel = el("aside", "mc-detail");
    panel.setAttribute("data-detail-node", nv.node);

    const head = el("div", "mc-detail-head");
    head.appendChild(el("h3", undefined, `Node detail: ${nv.node}`));
    const closeBtn = el("button", "mc-btn mc-btn-small", "Close");
    closeBtn.setAttribute("type", "button");
    closeBtn.addEventListener("click", () => cb.onSelectNode(null));
    head.appendChild(closeBtn);
    panel.appendChild(head);

    if (!this.viewer) {
      const manageBox = el("div", "mc-manage-box");
      const manageBtn = el("button", "mc-btn", "Manage");
      manageBtn.type = "button";
      manageBtn.disabled = true;
      manageBtn.setAttribute("aria-disabled", "true");
      manageBox.appendChild(manageBtn);
      manageBox.appendChild(el("span", "mc-muted", "Disabled: inspect-only rollout"));
      panel.appendChild(manageBox);
    }

    if (store.live && store.live.node === nv.node) {
      panel.appendChild(this.renderLive(store.live, cb));
    }

    if (nv.history_hidden) {
      panel.appendChild(el("p", "mc-muted", "History masked."));
      return panel;
    }

    const unreachable = store.isNodeUnreachable(nv.node);
    const sorted = sortEndpoints(nv.endpoints, nv.status === "stale" || unreachable);
    const table = el("table", "mc-table");
    const thead = el("thead");
    const hr = el("tr");
    const columns = this.viewer
      ? ["Agent", "Harness", "Activity", "Changed"]
      : ["Agent", "Harness", "Activity", "Wire reason", "Changed", "Evidence"];
    for (const c of columns) {
      const th = el("th", undefined, c);
      th.setAttribute("scope", "col");
      hr.appendChild(th);
    }
    thead.appendChild(hr);
    table.appendChild(thead);

    const tbody = el("tbody");
    for (const ep of sorted) {
      const tr = el("tr");
      tr.appendChild(el("td", "mc-mono", ep.descriptor.label ? `${ep.descriptor.label} (${ep.descriptor.id})` : ep.descriptor.id));
      tr.appendChild(el("td", "mc-mono", ep.descriptor.harness));
      const g = this.displayActivity(ep);
      const reason = this.viewer ? undefined : ep.activity?.reason;
      tr.appendChild(el("td", undefined, `${g.glyph} ${g.label}${reason ? ` — ${plainReason(reason)}` : ""}`));
      if (!this.viewer) tr.appendChild(el("td", "mc-mono", reason ?? "—"));
      tr.appendChild(el("td", "mc-mono", ep.activity ? formatAgeMs(serverNowMs - ep.activity.changed_at * 1000) : "—"));
      if (!this.viewer) tr.appendChild(el("td", "mc-mono", ep.activity ? formatAgeMs(serverNowMs - ep.activity.fresh_at * 1000) : "—"));
      tbody.appendChild(tr);
    }
    table.appendChild(tbody);
    panel.appendChild(table);

    if (nv.exchanges.length > 0) {
      panel.appendChild(el("h4", undefined, `Recent exchanges (${nv.exchanges.length})`));
      const ul = el("ul", "mc-exchanges");
      for (const ex of nv.exchanges.slice(-10)) {
        const line = `${ex.event.kind}: ${ex.event.from ?? "?"} -> ${ex.event.to ?? "?"} (${ex.event.available})`;
        ul.appendChild(el("li", "mc-mono", line));
      }
      panel.appendChild(ul);
    }

    if (store.capabilities.includes("executor")) {
      panel.appendChild(this.renderExecutorSessions(store, nv.node, serverNowMs, cb));
    }
    return panel;
  }

  private renderExecutorSessions(
    store: RosterStore,
    nodeName: string,
    serverNowMs: number,
    cb: RenderCallbacks,
  ): HTMLElement {
    const canWatchLive = !this.viewer && store.capabilities.includes("live_view");
    const box = el("section", "mc-executor-section");
    box.appendChild(el("h4", undefined, "Executor sessions"));
    const ev = store.executors.get(nodeName);
    if (!ev) {
      box.appendChild(el("p", "mc-muted", "Waiting for executor poll…"));
      return box;
    }
    if (ev.available.state === "unreachable") {
      box.appendChild(el("p", "mc-muted", "Executor unreachable (showing stale rows)."));
    } else if (ev.available.state === "refused") {
      box.appendChild(el("p", "mc-muted", `Executor refused: ${ev.available.code}`));
    }
    if (ev.sessions.length === 0) {
      box.appendChild(el("p", "mc-muted", "No executor sessions."));
      return box;
    }

    const table = el("table", "mc-table");
    table.setAttribute("data-executor-sessions", nodeName);
    const thead = el("thead");
    const hr = el("tr");
    const cols = ["Team", "Harness", "Repository", "Base", "Session / Gen", "State", "Attention", "Ready", "Changed"];
    if (canWatchLive) cols.push("Live");
    for (const c of cols) {
      const th = el("th", undefined, c);
      th.setAttribute("scope", "col");
      hr.appendChild(th);
    }
    thead.appendChild(hr);
    table.appendChild(thead);

    const tbody = el("tbody");
    for (const row of ev.sessions) {
      const tr = el("tr");
      tr.appendChild(el("td", undefined, row.team_id));
      tr.appendChild(el("td", "mc-mono", row.harness));
      tr.appendChild(el("td", "mc-mono", row.repo_identity));
      tr.appendChild(el("td", "mc-mono", row.base_revision.slice(0, 8)));
      tr.appendChild(el("td", "mc-mono", `${row.session_id}#${row.generation}`));
      const stateText = row.pre_launch_failure ? `${row.state} (${row.pre_launch_failure})` : row.state;
      tr.appendChild(el("td", "mc-mono", stateText));

      const attTd = el("td");
      let attLabel: string;
      switch (row.attention.state) {
        case "awaiting_approval":
          attLabel = "awaiting approval ▲ (review on executor human channel)";
          break;
        case "working":
          attLabel = "working ▶";
          break;
        case "turn_ended":
          attLabel = "turn ended (unverified)";
          break;
        case "context_exhausted":
          attLabel = "context exhausted";
          break;
        case "ended":
          attLabel = "ended";
          break;
        default:
          attLabel = "unknown ?";
          break;
      }
      if (row.attention.stop_reason) {
        attLabel += ` — ${row.attention.stop_reason}`;
      }
      attTd.appendChild(el("span", undefined, attLabel));
      if (row.attention.not_supported.length > 0) {
        attTd.appendChild(
          el("div", "mc-muted", `not_supported: ${row.attention.not_supported.join(", ")}`),
        );
      }
      tr.appendChild(attTd);

      const readyText = row.ready ? (row.address ? `ready (${row.address})` : "ready") : "not ready";
      tr.appendChild(el("td", "mc-mono", readyText));
      tr.appendChild(el("td", "mc-mono", formatAgeMs(serverNowMs - row.observed_at)));
      if (canWatchLive) {
        const liveTd = el("td");
        const watchBtn = el("button", "mc-btn mc-btn-secondary", "Watch live");
        watchBtn.type = "button";
        watchBtn.setAttribute("data-watch-live", `${row.session_id}#${row.generation}`);
        watchBtn.addEventListener("click", () => cb.onWatchLive(nodeName, row.session_id, row.generation));
        liveTd.appendChild(watchBtn);
        tr.appendChild(liveTd);
      }
      tbody.appendChild(tr);
    }
    table.appendChild(tbody);
    box.appendChild(table);
    return box;
  }

  private flushAnnouncements(store: RosterStore): void {
    if (store.pendingAnnouncements.length === 0) return;
    if (this.announceTimer !== null) return;
    this.announceTimer = window.setTimeout(() => {
      this.announceTimer = null;
      const items = store.pendingAnnouncements.splice(0, store.pendingAnnouncements.length);
      if (items.length > 0) {
        this.liveRegion.textContent = items.join("; ");
      }
    }, 2000);
  }
}
