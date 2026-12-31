import { renderPaneSnapshot } from "./pane-snapshot.ts";
import { legacyTranscriptNotice } from "./harness-pages.ts";
import { TrafficGraphRenderer, TRAFFIC_WINDOW_MS, trafficRows, trafficWindowLabel, type TrafficSelection } from "./traffic-graph.ts";
import {
  approvalDecisionKey, choiceClosedLabel, choiceKey, choiceReceiptLabel, choiceSubmitReady, decisionDeciderLabel, decisionDelivery, executorCommandEnabled, interruptReason,
  restartReason, reviewText, workReadiness, nativeSubmission, NOT_WRITTEN,
} from "./commands.ts";
import type { ChoiceUi, CommandState, ExecutorCommand, LaunchDraft } from "./commands.ts";
import {
  type LiveState,
  activityGlyph,
  formatAgeMs,
  MAX_CHANNEL_ROWS,
  plainReason,
  RosterStore,
  sortEndpoints,
  transcriptKey,
} from "./projection.ts";
import { buildTree } from "./tree.ts";
import {
  advertisedEndpoint,
  endpointSelection,
  executorSelection,
  existingPaneUnavailableReason,
  existingStopConfirmReason,
  existingStopRefusalReason,
  sessionPanel,
} from "./session-panel.ts";
import type { TreeSelection } from "./session-panel.ts";
import type { ChannelMessageRow, ChannelRow } from "./projection.ts";
import type { EndpointEntry, ExecutorSessionRow, ExecutorView, HarnessPage, HarnessText, NodeView } from "./protocol.ts";
import { STALL_LABELS } from "./protocol.ts";
import { ConversationsView, endpointTitle, labelDescription, listAgents, statusDot, type Agent, type ConversationCallbacks, type SendView } from "./conversations.ts";
import { attachmentList, WorkspaceView } from "./workspace.ts";
import { patchChildren } from "./keyed.ts";
import type { RouteSelection, View } from "./route.ts";
import {
  busConnection, describeStatus, executorStatus, feedSignal, formatAttentionBlocked, formatPendingAction, nodeSignal, sessionAttachments, sessionSignal,
} from "./status.ts";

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

interface HarnessControls {
  view: { page?: HarnessPage; pending?: number; error?: string; expanded: Set<number> } | null;
  toggle: () => void;
  next: (cursor?: string) => void;
}

function renderHarnessTranscript(controls: HarnessControls): HTMLElement {
  const section = el("section");
  section.dataset.keep = "harness-transcript";
  section.dataset.keepChildren = "";
  section.dataset.harnessTranscript = "";
  section.appendChild(el("h3", undefined, "Transcript"));
  const toggle = el("button", "mc-btn", controls.view ? "Close transcript" : "Open transcript");
  toggle.type = "button";
  toggle.setAttribute("aria-expanded", String(controls.view !== null));
  toggle.onclick = controls.toggle;
  section.appendChild(toggle);
  const view = controls.view;
  if (!view) return section;
  if (view.pending !== undefined && !view.page) {
    section.appendChild(el("p", "mc-muted", "Loading transcript…"));
  } else if (view.error && !view.page) {
    const stale = view.error === "stale_cursor";
    section.appendChild(el("p", "mc-muted", stale ? "Transcript changed. Open it again to start over." : "Transcript unavailable."));
    if (stale) {
      const reset = el("button", "mc-btn", "Start over");
      reset.type = "button";
      reset.onclick = () => controls.next();
      section.appendChild(reset);
    }
  } else if (view.page) {
    const page = view.page;
    const body = el("div", "mc-transcript-box");
    body.dataset.keep = "harness-scroll";
    body.dataset.keepChildren = "";
    body.dataset.harnessScroll = "";
    const more = page.next_cursor ? el("button", "mc-btn", view.error ? "Try again" : page.newest_first ? "Load earlier" : "Load more") : null;
    if (more) {
      more.type = "button";
      more.disabled = view.pending !== undefined;
      if (view.error) {
        more.dataset.harnessRetry = "";
        more.title = view.error === "rate_limited" ? "The node is rate limiting transcript reads." : "The page is temporarily unavailable.";
      }
      more.onclick = () => controls.next(page.next_cursor);
    }
    if (!page.newest_first) body.appendChild(el("p", "mc-muted", legacyTranscriptNotice));
    if (more && page.newest_first) body.appendChild(more);

    const appendText = (parent: HTMLElement, field: HarnessText) => {
      parent.appendChild(el("pre", "mc-pane", field.text));
      if (field.truncated) parent.appendChild(el("p", "mc-muted", "Text truncated."));
    };
    if (page.earlier_window_omitted) body.appendChild(el("p", "mc-muted", "Earlier transcript omitted."));
    if (page.incomplete_tail) body.appendChild(el("p", "mc-muted", "Incomplete final record omitted."));
    const omitted = page.ignored_records + page.oversized_records + page.malformed_records;
    if (omitted) body.appendChild(el("p", "mc-muted", `${omitted} records omitted.`));
    if (!page.events.length) body.appendChild(el("p", "mc-muted", "No transcript events in this page."));
    const markers = new Set<string>();
    page.events.forEach((event, index) => {
      if (event.kind === "message" && event.marker) {
        if (markers.has(event.marker.id)) return;
        markers.add(event.marker.id);
        const divider = el("div", "mc-muted", `context compacted (epoch ${event.marker.epoch})`);
        divider.setAttribute("role", "separator");
        body.appendChild(divider);
        return;
      }
      const row = index - page.events.length;
      const item = el("div");
      item.dataset.keep = `hr:${row}`;
      item.dataset.harnessRow = String(row);
      body.appendChild(item);
      switch (event.kind) {
        case "message": {
          const message = el("div");
          message.appendChild(el("strong", undefined, event.role === "user" ? "User" : "Assistant"));
          appendText(message, event.content);
          item.appendChild(message);
          break;
        }
        case "tool_call": case "tool_result": {
          const details = el("details");
          details.open = view.expanded.has(row);
          details.ontoggle = () => {
            if (details.open) view.expanded.add(row);
            else view.expanded.delete(row);
          };
          details.appendChild(el("summary", undefined, event.kind === "tool_call" ? event.name : "Tool result"));
          appendText(details, event.kind === "tool_call" ? event.arguments : event.output);
          item.appendChild(details);
          break;
        }
        default:
          item.appendChild(el("p", "mc-muted", "error" in event && event.error ? "turn ended with an error" : event.kind.replaceAll("_", " ")));
      }
    });
    section.appendChild(body);
    if (more && !page.newest_first) section.appendChild(more);
    if (more && page.newest_first) {
      body.addEventListener("scroll", () => {
        const top = body.scrollTop;
        const up = top < Number(body.dataset.harnessScrollTop ?? top);
        body.dataset.harnessScrollTop = String(top);
        if (up && top <= 32 && !more.disabled && !view.error) controls.next(page.next_cursor);
      }, { passive: true });
    }
  }
  return section;
}

export interface RenderCallbacks {
  onSelectNode: (nodeName: string | null) => void;
  onReconnect: () => void;
  expandedNodes: ReadonlySet<string>;
  hiddenHosts: ReadonlySet<string>;
  treeSelection: TreeSelection | null;
  renderLiveRows?: (node: string, sessionId: string, generation: number) => HTMLElement | undefined;
  renderExecutorDecision?: (node: string, session: ExecutorSessionRow) => HTMLElement | undefined;
  onToggleHost: (key: string) => void;
  onToggleNode: (node: string) => void;
  onSelectTree: (node: string, selection: TreeSelection) => void;
  command: CommandState | null;
  launchDraft: LaunchDraft;
  onDraft: (draft: LaunchDraft) => void;
  onPrepare: (command: ExecutorCommand) => void;
  onCommit: () => void;
  onDismissCommand: () => void;
  onSelectView: (view: View) => void;
  /** The shared selection, as the URL holds it. */
  routeSelection: RouteSelection | null;
  onSelectThread: (key: string) => void;
  onClearSelection: () => void;
  paneNodes: ReadonlySet<string>;
  pane: {
    snapshot?: { text: string; truncated: boolean };
    unavailable?: boolean;
    unavailableReason?: string;
    unlockedBy?: string;
  } | null;
  existingPanePolicy?: {
    enabled: boolean;
    all_enabled: boolean;
    session_override: string | null;
    unlocked_by: string | null;
  } | null;
  existingPanePolicyError?: string | null;
  onExistingPaneSet?: {
    setAll: (enabled: boolean) => void;
    setSession: (mode: "on" | "off" | "unset") => void;
  };
  existingStop?: {
    stage: "pending" | "confirm" | "stopped" | "refused" | "uncertain";
    message: string;
    confirm?: {
      session_id: string;
      pid: number;
      start_time: string;
      expires_at: number;
      token: string;
      reason: string;
      pane_will_close: boolean;
    };
  } | null;
  onExistingStop?: {
    request: () => void;
    confirm: () => void;
    cancel: () => void;
    check: () => void;
  };
  onTogglePane?: () => void;
  harness?: HarnessControls;
  renderPublicOverride?: () => HTMLElement | undefined;
  onStopLive: () => void;
  onWatchLive: (nodeName: string, sessionId: string, generation: number) => void;
  onDecideExecutor?: (
    nodeName: string,
    sessionId: string,
    generation: number,
    choice: "approve" | "deny",
    toolLabel: string,
    expiresAt: number,
    approvalRef: string,
  ) => void;
  /** Requests answers to typed choices, by `choiceKey`. */
  choices?: ReadonlyMap<string, ChoiceUi>;
  onCheckDecision?: (requestId: string) => void;
  onChoice?: {
    open: (node: string, row: ExecutorSessionRow) => void;
    pick: (key: string, select: string, value: string, on: boolean) => void;
    submit: (key: string) => void;
    confirm: (key: string) => void;
    check: (key: string) => void;
    dismiss: (key: string) => void;
  };
  onLoadHistory?: () => void;
  onJumpLatestHistory?: () => void;
  hideProtectedText?: boolean;
  onLoadTranscript?: (node: string, messageId: string, after?: number) => void;
  onContinueText?: ConversationCallbacks["onContinueText"];
  onLoadMessageBody?: (node: string, messageId: string) => void;
  sendState?: (agent: Agent) => SendView | undefined;
  onSend?: (agent: Agent, text: string) => void;
}

export class RosterRenderer {
  private readonly liveRoot: HTMLElement;
  private readonly ssrRoot: HTMLElement | null;
  private readonly liveRegion: HTMLElement;
  private readonly viewer: boolean;
  private historyWindow = 0;
  /** Set by the client from the route; the picker and in-view links report changes through onSelectView. */
  view: View;
  private readonly conversations = new ConversationsView();
  private readonly workspace = new WorkspaceView(this.conversations);

  pruneDrafts(keep: (node: string, id: string) => boolean): void {
    this.conversations.pruneDrafts(keep);
  }

  clearDrafts(): void {
    this.conversations.clearDrafts();
  }
  private conversationFilter = "";
  private signalsOpen = false;
  /** Set when a conversation selection changes, so focus lands on the rail entry that is now current. */
  private focusCurrentRail = false;
  /** Set when the Workspace opens a decision: focus that request's Approve once Requests renders. */
  private focusDecision: string | null = null;
  private treeFocus: string | null = null;
  private treeRows: {
    key: string; parent?: string; label: string; item: HTMLElement;
    expanded?: boolean; toggle?: () => void; activate: () => void;
  }[] = [];
  private typeahead = "";
  private typedAt = 0;
  private announceTimer: number | null = null;
  private readonly trafficGraph = new TrafficGraphRenderer();
  private channelFilterAgent = "";
  private channelFilterNode = "";
  private channelFilterThread = "";
  private channelGroupByThread = true;
  private graphWindowMs = TRAFFIC_WINDOW_MS;
  private trafficSelection: TrafficSelection | null = null;
  /** The newest callbacks: a kept row's listener re-renders with these, never with its own render's. */
  private latest: RenderCallbacks | null = null;

  constructor(liveRoot: HTMLElement, ssrRoot: HTMLElement | null) {
    this.liveRoot = liveRoot;
    this.ssrRoot = ssrRoot;
    this.viewer = liveRoot.dataset.viewer === "true";
    this.view = this.viewer ? "roster" : "conversations";
    this.liveRegion = el("div", "mc-sr-only");
    this.liveRegion.setAttribute("aria-live", "polite");
    this.liveRegion.setAttribute("aria-atomic", "true");
    this.liveRoot.parentElement?.appendChild(this.liveRegion);
  }

  render(store: RosterStore, nowClientMs: number, cb: RenderCallbacks): void {
    this.latest = cb;
    const fleetSub = store.subs.get("fleet");
    const hasSynced = Boolean(fleetSub?.synced);

    if (store.stoppedAuth) {
      // Terminal re-authenticate: clear both SSR fallback and JS state immediately.
      if (this.ssrRoot) this.ssrRoot.replaceChildren();
    } else if (hasSynced && this.ssrRoot) {
      // WebSocket snapshot final received: replace SSR fallback.
      this.ssrRoot.replaceChildren();
    }

    if (this.view !== "graph" || !hasSynced || store.stoppedAuth) this.trafficGraph.reset();
    const frag = document.createDocumentFragment();
    const badge = store.connectionBadge(nowClientMs);
    const serverNow = store.nowServerMs(nowClientMs);

    // Connection banner
    const banner = el("div", "mc-banner");
    banner.setAttribute("data-connection-badge", badge);

    // Three separate signals, each labelled, on one line; the full readings expand below.
    // Never a bare state word next to another signal's age.
    const signals = el("details", "mc-signals");
    const summary = el("summary", "mc-signals-line");
    const drill = el("dl", "mc-signals-detail");
    const signal = (key: string, label: string, sig: { state: string; short: string; text: string }) => {
      const box = el("span", "mc-signal");
      box.dataset.signal = key;
      box.dataset.signalState = sig.state;
      box.append(el("span", `mc-signal-label mc-signal-${sig.state}`, label), el("span", "mc-signal-text", sig.short));
      summary.appendChild(box);
      const dd = el("dd", undefined, sig.text);
      dd.dataset.signalDetail = key;
      drill.append(el("dt", undefined, label), dd);
    };
    signal("feed", "Live feed", feedSignal(store, nowClientMs));
    if (hasSynced && !store.stoppedAuth) {
      signal("nodes", "Node reports", nodeSignal(store, serverNow));
      signal("sessions", "Sessions", sessionSignal(store));
    }
    signals.open = this.signalsOpen;
    signals.addEventListener("toggle", () => { this.signalsOpen = signals.open; });
    signals.append(summary, drill);
    banner.appendChild(signals);

    if (store.stoppedIncompatible) {
      banner.appendChild(el("span", "mc-error", "client incompatible"));
    } else if (store.stoppedReload) {
      banner.setAttribute("data-reload-required", "true");
      banner.appendChild(el("span", "mc-error", "Reload required: protocol or decode error."));
      const reloadBtn = el("button", "mc-btn", "Reload");
      reloadBtn.setAttribute("type", "button");
      reloadBtn.addEventListener("click", () => location.reload());
      banner.appendChild(reloadBtn);
    } else if (store.stoppedAuth) {
      banner.setAttribute("data-signed-out", "true");
      banner.appendChild(el("span", "mc-error", "Signed out: this session expired or was revoked."));
      const reauth = el("a", "mc-btn", "Sign in");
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
      if (!this.viewer && cb.command &&
          (this.view === "requests" || cb.command.request.target.node !== store.selectedNode)) {
        frag.appendChild(this.renderCommand(cb.command, false, serverNow, cb));
      }
      if (this.view === "conversations" && !this.viewer) {
        frag.appendChild(this.conversations.render(store, this.conversationCallbacks(store, nowClientMs, serverNow, cb)));
      } else if (this.view === "workspace") {
        frag.appendChild(this.workspace.render(store, {
          ...this.conversationCallbacks(store, nowClientMs, serverNow, cb),
          paneNodes: cb.paneNodes,
          onOpenView: (view) => {
            this.view = view;
            cb.onSelectView(view);
          },
          onOpenDecision: (node, session, generation) => {
            this.focusDecision = `${node}:${session}:${generation}`;
            cb.onSelectTree(node, executorSelection(node, session, generation));
            this.view = "requests";
            cb.onSelectView("requests");
          },
        }));
      } else {
      const shell = el("div", "mc-tree-shell");
      shell.dataset.keep = "tree-shell";
      shell.dataset.keepChildren = "";
      shell.appendChild(this.renderTree(store, cb));
      const main = el("div", "mc-tree-main");
      main.dataset.keep = "tree-main";
      main.dataset.keepChildren = "";
      if (this.view === "requests") {
        main.appendChild(this.renderRequests(store, serverNow, cb));
      } else if (this.view === "graph" && !this.viewer) {
        main.appendChild(this.renderGraphWithControls(store, serverNow, cb));
      } else if (this.view === "channel" && !this.viewer) {
        main.appendChild(this.renderChannel(store, serverNow, cb));
      } else if (allNodes.length === 0) {
        main.appendChild(el("p", "mc-empty", "No nodes configured in scope."));
      } else {
        for (const nv of allNodes) main.appendChild(this.renderNodeSection(store, nv, serverNow, cb));
      }
      shell.appendChild(main);
      const detailNode = store.selectedNode && store.nodes.get(store.selectedNode);
      const selection = cb.treeSelection;
      const selectedSession = selection && selection.kind !== "node";
      if (detailNode && (this.view === "roster" || selectedSession)) {
        const detail = el("div", "mc-tree-detail");
        detail.dataset.keep = "tree-detail";
        detail.dataset.keepChildren = "";
        detail.appendChild(selectedSession
          ? this.renderSessionPanel(store, detailNode, selection, serverNow, cb)
          : this.renderDetail(store, detailNode, serverNow, cb));
        if (selectedSession && this.view === "roster" && cb.command?.request.target.node === detailNode.node && !this.viewer) {
          detail.appendChild(this.renderCommand(cb.command, false, serverNow, cb));
        }
        shell.appendChild(detail);
        shell.classList.add("mc-tree-shell-detail");
      }
      frag.appendChild(shell);
      }
    }

    const focused = document.activeElement;
    const insideRoster = focused instanceof HTMLElement && this.liveRoot.contains(focused);
    const focusedView = insideRoster ? focused.getAttribute("data-mc-view") : null;
    const focusedTree = insideRoster ? focused.dataset.treeKey : undefined;
    const field = insideRoster ? focused.dataset.executorField : undefined;
    const channelFilter = insideRoster ? focused.dataset.channelFilter : undefined;
    const sessionLink = insideRoster ? focused.dataset.sessionLink : undefined;
    const historyFocus = insideRoster && focused.closest("[data-history-controls]") !== null;
    const threadFocus = insideRoster ? focused.dataset.channelThreadFilter : undefined;
    const channelRows = () => Array.from(this.liveRoot.querySelectorAll<HTMLElement>("[data-channel-row-key]"));
    const anchor = this.view === "channel" && channelRows().find((row) => {
      const bounds = row.getBoundingClientRect();
      return bounds.bottom > 0 && bounds.top < window.innerHeight;
    });
    const anchorTop = anchor ? anchor.getBoundingClientRect().top : undefined;
    const paneToggle = insideRoster && focused.hasAttribute("data-pane-toggle");
    // Every render replaces the DOM; keep keyboard focus on the same control.
    const keep = insideRoster
      ? (["railKey", "drawerOpen", "drawerClose", "action"] as const).find((k) => (focused as HTMLElement).dataset[k] !== undefined)
      : undefined;
    const keepValue = keep ? (focused as HTMLElement).dataset[keep] : undefined;
    const keepSignals = insideRoster && focused.classList.contains("mc-signals-line");
    const textSelection = this.textSelection();
    patchChildren(this.liveRoot, frag);
    textSelection?.();
    if (this.historyWindow !== store.historyWindow) {
      this.historyWindow = store.historyWindow;
      if (this.view === "channel") channelRows().at(-1)?.scrollIntoView({ block: "end" });
    } else if (anchor && anchorTop !== undefined) {
      const restored = channelRows().find((row) => row.dataset.channelRowKey === anchor.dataset.channelRowKey);
      if (restored) window.scrollBy(0, restored.getBoundingClientRect().top - anchorTop);
    }
    if (historyFocus) {
      (this.liveRoot.querySelector<HTMLElement>("[data-history-load]") ??
        this.liveRoot.querySelector<HTMLElement>("[data-history-controls]"))?.focus({ preventScroll: true });
    }
    if (threadFocus) {
      Array.from(this.liveRoot.querySelectorAll<HTMLElement>("[data-channel-thread-filter]"))
        .find((button) => button.dataset.channelThreadFilter === threadFocus)?.focus({ preventScroll: true });
    }
    if (paneToggle) this.liveRoot.querySelector<HTMLElement>("[data-pane-toggle]")?.focus({ preventScroll: true });
    if (keep) {
      Array.from(this.liveRoot.querySelectorAll<HTMLElement>(`[data-${keep.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`)}]`))
        .find((e) => e.dataset[keep] === keepValue)?.focus({ preventScroll: true });
    }
    if (keepSignals) this.liveRoot.querySelector<HTMLElement>(".mc-signals-line")?.focus({ preventScroll: true });
    if (this.focusDecision && this.view === "requests") {
      const row = Array.from(this.liveRoot.querySelectorAll<HTMLElement>("[data-executor-request]"))
        .find((r) => r.dataset.executorRequest === this.focusDecision);
      this.focusDecision = null;
      row?.scrollIntoView({ block: "center" });
      (row?.querySelector<HTMLElement>("[data-decide-action='approve']") ?? row)?.focus({ preventScroll: true });
    }
    if (this.focusCurrentRail) {
      this.focusCurrentRail = false;
      // A rail hidden by the selection (closed tablet picker, phone pane) hands focus to the control on screen.
      Array.from(this.liveRoot.querySelectorAll<HTMLElement>(
        ".mc-convo-rail [aria-current='true'], .mc-ws-rail [aria-current='true'], [data-ws-picker], [data-ws-back]"))
        .find((e) => e.offsetParent !== null)?.focus({ preventScroll: true });
    }
    if (focusedView) {
      const restored = Array.from(this.liveRoot.querySelectorAll<HTMLElement>("[data-mc-view]"))
        .find((button) => button.getAttribute("data-mc-view") === focusedView);
      restored?.focus({ preventScroll: true });
    }
    if (focusedTree) {
      this.liveRoot.querySelector<HTMLElement>("[data-tree-key][tabindex='0']")?.focus({ preventScroll: true });
    }
    if (sessionLink) {
      Array.from(this.liveRoot.querySelectorAll<HTMLElement>("[data-session-link]"))
        .find((element) => element.dataset.sessionLink === sessionLink)?.focus({ preventScroll: true });
    }
    if (field) {
      const restored = Array.from(this.liveRoot.querySelectorAll<HTMLElement>("[data-executor-field]"))
        .find((candidate) => candidate.dataset.executorField === field);
      if (restored !== focused) restored?.focus({ preventScroll: true });
      if (restored !== focused && (focused instanceof HTMLTextAreaElement || focused instanceof HTMLInputElement) &&
          (restored instanceof HTMLTextAreaElement || restored instanceof HTMLInputElement) &&
          focused.selectionStart !== null && focused.selectionEnd !== null) {
        restored.setSelectionRange(focused.selectionStart, focused.selectionEnd);
      }
    }
    if (channelFilter) {
      const restored = Array.from(this.liveRoot.querySelectorAll<HTMLElement>("[data-channel-filter]"))
        .find((candidate) => candidate.dataset.channelFilter === channelFilter);
      restored?.focus({ preventScroll: true });
      if (focused instanceof HTMLInputElement && restored instanceof HTMLInputElement &&
          focused.selectionStart !== null && focused.selectionEnd !== null) {
        restored.setSelectionRange(focused.selectionStart, focused.selectionEnd);
      }
    }
    this.flushAnnouncements(store);
  }

  /**
   * A selection inside message text, as row and offset, and a function that selects the same text in
   * the rebuilt DOM: every render replaces the DOM, and the reader's selection must survive it.
   */
  private textSelection(): (() => void) | null {
    const sel = document.getSelection();
    if (!sel || sel.isCollapsed || !sel.anchorNode || !sel.focusNode) return null;
    const spot = (n: Node, offset: number) => {
      const body = n.nodeType === Node.TEXT_NODE ? n.parentElement : null;
      const row = body?.classList.contains("mc-body") ? body.closest<HTMLElement>("[data-message]") : null;
      if (!body || !row || !this.liveRoot.contains(row)) return null;
      return { row: row.dataset.message, index: Array.from(row.querySelectorAll(".mc-body")).indexOf(body), offset };
    };
    const a = spot(sel.anchorNode, sel.anchorOffset);
    const f = spot(sel.focusNode, sel.focusOffset);
    if (!a || !f) return null;
    const find = (s: { row?: string; index: number; offset: number }) => {
      const row = Array.from(this.liveRoot.querySelectorAll<HTMLElement>("[data-message]")).find((r) => r.dataset.message === s.row);
      const text = row?.querySelectorAll(".mc-body")[s.index]?.firstChild;
      return text?.nodeType === Node.TEXT_NODE ? { node: text, offset: Math.min(s.offset, text.textContent?.length ?? 0) } : null;
    };
    return () => {
      const na = find(a);
      const nf = find(f);
      if (na && nf) document.getSelection()?.setBaseAndExtent(na.node, na.offset, nf.node, nf.offset);
    };
  }

  private renderTree(store: RosterStore, cb: RenderCallbacks): HTMLElement {
    const rail = el("nav", "mc-tree-rail");
    rail.dataset.keep = "tree-rail";
    rail.dataset.keepChildren = "";
    rail.setAttribute("aria-label", "Fleet navigation");
    const tree = el("div", "mc-tree");
    tree.dataset.keep = "fleet-tree";
    tree.dataset.keepChildren = "";
    tree.setAttribute("role", "tree");
    tree.setAttribute("aria-label", "Fleet");
    rail.appendChild(tree);
    const rows: {
      key: string; parent?: string; label: string; item: HTMLElement;
      expanded?: boolean; toggle?: () => void; activate: () => void;
    }[] = [];
    const add = (
      parent: HTMLElement, level: number, key: string, label: string, badges: string[],
      activate: () => void, parentKey?: string, expanded?: boolean, toggle?: () => void,
    ) => {
      const item = el("div", "mc-tree-item");
      item.dataset.keep = `tree:${key}`;
      item.dataset.keepChildren = "";
      item.dataset.treeKey = key;
      item.setAttribute("role", "treeitem");
      item.setAttribute("aria-level", String(level));
      item.setAttribute("aria-selected", String(cb.treeSelection?.key === key));
      item.setAttribute("aria-label", [label, ...badges].join(", "));
      if (expanded !== undefined) item.setAttribute("aria-expanded", String(expanded));
      const line = el("div", "mc-tree-line");
      line.dataset.keep = `line:${key}`;
      if (expanded !== undefined) {
        const glyph = el("span", "mc-tree-toggle", expanded ? "▾" : "▸");
        glyph.setAttribute("aria-hidden", "true");
        line.appendChild(glyph);
      }
      line.appendChild(el("span", "mc-tree-label", label));
      for (const badge of badges) line.appendChild(el("span", "mc-tag", badge));
      item.appendChild(line);
      line.addEventListener("click", () => {
        if (line.parentElement instanceof HTMLElement) line.parentElement.focus();
        activate();
      });
      parent.appendChild(item);
      rows.push({ key, parent: parentKey, label, item, expanded, toggle, activate });
      item.addEventListener("focus", (event) => {
        this.treeFocus = key;
        const liveTree = event.currentTarget instanceof HTMLElement
          ? event.currentTarget.closest("[role='tree']")
          : null;
        if (!liveTree) return;
        for (const el of liveTree.querySelectorAll<HTMLElement>("[data-tree-key]")) {
          el.tabIndex = el.dataset.treeKey === key ? 0 : -1;
        }
      });
      return item;
    };
    const children = (item: HTMLElement, key: string) => {
      const group = el("div", "mc-tree-group");
      group.dataset.keep = `group:${key}`;
      group.dataset.keepChildren = "";
      group.setAttribute("role", "group");
      item.appendChild(group);
      return group;
    };
    const badgesFor = (kinds: string[]) => [...new Set(kinds)].map((kind) => kind.replaceAll("_", " "));
    for (const host of buildTree(store, this.viewer)) {
      const open = !cb.hiddenHosts.has(host.key);
      const toggle = () => cb.onToggleHost(host.key);
      const hostItem = add(tree, 1, host.key, host.label, [], toggle, undefined, open, toggle);
      if (!open) continue;
      const nodes = children(hostItem, host.key);
      for (const branch of host.nodes) {
        const nv = branch.node;
        const key = JSON.stringify(["node", nv.node]);
        const expanded = cb.expandedNodes.has(nv.node);
        const toggleNode = () => cb.onToggleNode(nv.node);
        const badges = [nv.status.replaceAll("_", " "), nv.delivery, ...badgesFor(branch.attention)];
        if (!this.viewer && nv.via_hub) badges.push(`via ${nv.via_hub}`);
        const nodeItem = add(nodes, 2, key, nv.node, badges,
          () => cb.onSelectTree(nv.node, { kind: "node", key }), host.key, expanded, toggleNode);
        if (!expanded) continue;
        const leaves = children(nodeItem, key);
        for (const { entry, attention } of branch.endpoints) {
          const ep = entry.descriptor;
          const selection = endpointSelection(nv.node, ep.id);
          const activity = this.displayActivity(entry);
          add(leaves, 3, selection.key, endpointTitle(ep),
            [ep.harness, ep.kind, `${activity.glyph} ${activity.label}`, ...badgesFor(attention)],
            () => cb.onSelectTree(nv.node, selection), key);
        }
        for (const session of branch.sessions) {
          const selection = executorSelection(nv.node, session.session_id, session.generation);
          const blockedLabel = formatAttentionBlocked(session.attention.blocked);
          add(leaves, 3, selection.key, session.session_id,
            [
              session.harness,
              "executor",
              session.state,
              ...badgesFor([session.attention.state]),
              ...(blockedLabel ? [blockedLabel] : []),
            ],
            () => cb.onSelectTree(nv.node, selection), key);
        }
      }
    }
    this.treeRows = rows;
    const tabStop = rows.find((row) => row.key === this.treeFocus) ??
      rows.find((row) => row.key === cb.treeSelection?.key) ?? rows[0];
    for (const row of rows) row.item.tabIndex = row === tabStop ? 0 : -1;
    tree.addEventListener("keydown", (event) => {
      const rows = this.treeRows;
      const targetKey = event.target instanceof HTMLElement ? event.target.dataset.treeKey : undefined;
      const index = targetKey ? rows.findIndex((row) => row.key === targetKey) : -1;
      if (index < 0) return;
      const row = rows[index];
      let next: typeof row | undefined;
      switch (event.key) {
        case "ArrowDown": next = rows[index + 1]; break;
        case "ArrowUp": next = rows[index - 1]; break;
        case "Home": next = rows[0]; break;
        case "End": next = rows.at(-1); break;
        case "ArrowRight":
          if (row.expanded === false) row.toggle?.();
          else if (rows[index + 1]?.parent === row.key) next = rows[index + 1];
          break;
        case "ArrowLeft":
          if (row.expanded) row.toggle?.();
          else next = rows.find((candidate) => candidate.key === row.parent);
          break;
        case "Enter":
        case " ": row.activate(); break;
        default:
          if (event.key.length !== 1 || event.ctrlKey || event.altKey || event.metaKey) return;
          if (event.timeStamp - this.typedAt > 700) this.typeahead = "";
          this.typedAt = event.timeStamp;
          this.typeahead += event.key.toLocaleLowerCase();
          next = [...rows.slice(index + 1), ...rows.slice(0, index + 1)]
            .find((candidate) => candidate.label.toLocaleLowerCase().startsWith(this.typeahead));
      }
      event.preventDefault();
      if (next) {
        const el = Array.from(tree.querySelectorAll<HTMLElement>("[data-tree-key]"))
          .find((candidate) => candidate.dataset.treeKey === next.key);
        el?.focus();
      }
    });
    return rail;
  }

  /** One set of selection and send callbacks for the Conversations and Workspace views. */
  private conversationCallbacks(store: RosterStore, nowClient: number, serverNow: number, cb: RenderCallbacks): ConversationCallbacks {
    return {
      serverNow, nowClient, viewer: this.viewer, selection: cb.routeSelection, filter: this.conversationFilter,
      onFilter: (text) => {
        this.conversationFilter = text;
        this.render(store, Date.now(), this.latest ?? cb);
      },
      onSelectAgent: (node, id) => {
        this.focusCurrentRail = true;
        cb.onSelectTree(node, endpointSelection(node, id));
      },
      onSelectThread: (key) => {
        this.focusCurrentRail = true;
        cb.onSelectThread(key);
      },
      onClear: () => {
        this.focusCurrentRail = true;
        cb.onClearSelection();
      },
      rerender: () => this.render(store, Date.now(), this.latest ?? cb),
      onLoadMessageBody: cb.onLoadMessageBody,
      onLoadTranscript: cb.onLoadTranscript,
      onContinueText: cb.onContinueText,
      hideProtectedText: cb.hideProtectedText,
      renderAgentDetail: (agent) => this.renderAgentDetail(store, agent, serverNow, cb),
      canSend: store.capabilities.includes("send"),
      findCandidate: (address, label) => listAgents(store).find(a => a.id === address && a.label === label &&
        a.live && !a.entry.activity_stale && store.wsOpen && !store.reconnecting),
      sendState: cb.sendState,
      onSend: cb.onSend,
    };
  }

  /** Detail for one agent: who, status, what is attached, what this viewer may do, then raw fields. */
  private renderAgentDetail(store: RosterStore, agent: Agent, serverNow: number, cb: RenderCallbacks): HTMLElement {
    const box = el("section", "mc-convo-card");
    box.dataset.agentDetail = "";
    const head = el("div", "mc-convo-card-head");
    head.append(statusDot(agent.status), el("h3", undefined, agent.name));
    box.appendChild(head);
    const descriptor = agent.entry.descriptor;
    box.appendChild(el("p", "mc-muted", agent.label ? labelDescription(descriptor) : "Label unavailable from this node."));
    if (descriptor.label_witness) box.appendChild(el("code", "mc-muted", agent.id));
    const activity = agent.entry.activity;
    if (!this.viewer && store.capabilities.includes("label_manage_v2") && descriptor.label_witness &&
        descriptor.label_revision !== undefined && activity && agent.live && !agent.entry.activity_stale) {
      const next = el("button", "mc-btn", "Edit label in Next");
      next.type = "button";
      next.addEventListener("click", () => location.assign("/next/#/c/" +
        [agent.node, agent.id, String(activity.incarnation), activity.state_epoch].map(encodeURIComponent).join("/")));
      box.appendChild(next);
    }
    box.appendChild(el("p", "mc-muted", `${agent.harness} on ${agent.host}`));
    const status = el("p", "mc-status-line", describeStatus(agent.status, serverNow));
    status.dataset.sessionStatus = agent.status.status;
    status.dataset.live = "";
    box.appendChild(status);

    const ctx = agent.entry.descriptor.context;
    if (ctx) {
      const dl = el("dl", "mc-context-list");
      for (const [k, v] of [["Repository", ctx.repo], ["Branch", ctx.branch], ["Task", ctx.task], ["PR", ctx.pr]] as const) {
        if (v) dl.append(el("dt", undefined, k), el("dd", undefined, v));
      }
      if (dl.childElementCount) box.appendChild(dl);
    }

    const node = store.nodes.get(agent.node);
    const view = store.capabilities.includes("executor") ? store.executors.get(agent.node) : undefined;
    const executor = view?.sessions.find((row) => row.address === agent.id);
    const executorLive = view?.available.state === "ok";
    // The actions below close over this session; a kept detail must not outlive a change to it.
    box.dataset.executor = executor ? JSON.stringify([executor.session_id, executor.generation, executor.turn_id ?? null]) : "";
    if (executor) {
      const reading = executorStatus(executor, executorLive);
      const line = el("p", "mc-muted", `Executor: ${describeStatus(reading, serverNow)}`);
      line.dataset.live = "";
      box.appendChild(line);
      const work = el("p", "mc-muted", workReadiness(executor));
      work.dataset.workReadiness = executor.interrupt?.state ?? (executor.ready_for_work ? "ready" : "not_ready");
      box.appendChild(work);
    }

    const requests = [...store.attention.values()].filter((i) => i.node === agent.node && i.endpoint === agent.id &&
      (i.kind === "blocked_input" || i.kind === "blocked_permission" || i.kind === "tools_denied"));
    if (requests.length || executor?.attention.state === "awaiting_approval" || executor?.attention.blocked) {
      box.appendChild(el("h4", undefined, "Waiting on a person"));
      const ul = el("ul", "mc-plain-list");
      for (const r of requests) {
        const li = el("li", undefined, `${r.kind === "blocked_input" ? "Needs input" : r.kind === "tools_denied" ? "Tools may be blocked (no tool completed)" : "Needs permission"} · ${formatAgeMs(serverNow - r.since)} ago`);
        li.dataset.live = "";
        ul.appendChild(li);
      }
      if (executor?.attention.state === "awaiting_approval") {
        ul.appendChild(el("li", undefined, `Needs approval (${executor.attention.pending_approval?.tool_label ?? "permission"}): decide it in Requests`));
      }
      const onboarding = formatAttentionBlocked(executor?.attention.blocked);
      if (onboarding) ul.appendChild(el("li", undefined, `${onboarding}: answer it in the session's terminal`));
      box.appendChild(ul);
    }

    box.appendChild(el("h4", undefined, "Attached to this session"));
    box.appendChild(attachmentList(sessionAttachments(store, {
      viewer: this.viewer, harness: agent.harness, registered: agent.entry.descriptor.state === "registered",
      executor, executorLive, paneNode: cb.paneNodes.has(agent.node),
    })));

    box.appendChild(el("h4", undefined, "Actions"));
    const actions = el("div", "mc-actions");
    const action = (label: string, reason: string | null, run?: () => void, helper?: string) => {
      const wrap = el("div", "mc-action");
      const b = el("button", "mc-btn", label);
      b.type = "button";
      b.dataset.action = label;
      const noteText = reason !== null || !run ? (reason ?? "") : helper;
      if (noteText !== undefined) {
        const note = el("span", "mc-action-reason", noteText);
        note.id = `mc-why-${label.replace(/[^a-z]/gi, "").toLowerCase()}`;
        b.setAttribute("aria-describedby", note.id);
        if (reason !== null || !run) {
          b.disabled = true;
        } else {
          b.addEventListener("click", run);
        }
        wrap.append(b, note);
      } else {
        if (run) b.addEventListener("click", run);
        wrap.appendChild(b);
      }
      actions.appendChild(wrap);
    };
    const ended = executor && ["stopped", "closed", "failed"].includes(executor.state);
    const stopReason = !executor ? "Not executor-managed: Mission Control cannot stop this session."
      : ended ? "This execution has already ended."
      : !executorCommandEnabled(store, agent.node, "stop") ? "Your grant does not include stop on this node."
      : cb.command ? "Another command is in progress." : null;
    action("Stop session", stopReason, executor ? () => cb.onPrepare({
      verb: "stop",
      target: { node: agent.node, selector: { kind: "execution", session_id: executor.session_id, generation: executor.generation } },
      params: {},
    }) : undefined);
    const interruptWhy = interruptReason(executor, executorCommandEnabled(store, agent.node, "interrupt"), Boolean(cb.command));
    action("Interrupt turn", interruptWhy, executor?.turn_id ? () => cb.onPrepare({
      verb: "interrupt",
      target: { node: agent.node, selector: {
        kind: "turn", session_id: executor.session_id, generation: executor.generation, turn_id: executor.turn_id!,
      } },
      params: {},
    }) : undefined);
    const restartWhy = restartReason(executor, executorCommandEnabled(store, agent.node, "replace"), Boolean(cb.command));
    action("Restart", restartWhy, executor ? () => cb.onPrepare({
      verb: "replace",
      target: { node: agent.node, selector: { kind: "execution", session_id: executor.session_id, generation: executor.generation } },
      params: { reason: "interrupted" },
    }) : undefined, "starts a new generation; the conversation does not resume");
    action("Resume", "Not supported by the executor.");
    const fleet = el("button", "mc-btn", "Open in Fleet view");
    fleet.type = "button";
    fleet.addEventListener("click", () => {
      this.view = "roster";
      cb.onSelectView("roster");
    });
    actions.appendChild(fleet);
    box.appendChild(actions);
    if (cb.command && cb.command.request.target.node === agent.node) {
      box.appendChild(this.renderCommand(cb.command, executorCommandEnabled(store, agent.node, cb.command.request.verb), serverNow, cb));
    }

    const diag = el("details", "mc-diagnostics");
    diag.appendChild(el("summary", undefined, "Diagnostics"));
    const dl = el("dl");
    const add = (k: string, v: string | number | undefined, live = false) => {
      if (v === undefined) return;
      const dd = el("dd", "mc-mono", String(v));
      if (live) dd.dataset.live = "";
      dl.append(el("dt", undefined, k), dd);
    };
    const d = agent.entry.descriptor;
    const act = agent.entry.activity;
    add("endpoint", d.id);
    add("node", agent.node);
    add("kind", d.kind);
    add("registration", d.state);
    add("activity", act ? `${act.state}${act.block ? `/${act.block}` : ""}${act.reason ? ` (${act.reason})` : ""}` : "not reported");
    add("activity epoch", act ? `${act.state_epoch}#${act.incarnation}.${act.revision}` : undefined);
    add("node status", node?.status);
    add("node delivery", node?.delivery);
    add("via hub", node?.via_hub);
    add("node last report", node?.last_source_at !== undefined ? `${formatAgeMs(serverNow - node.last_source_at)} ago` : undefined, true);
    add("executor session", executor ? `${executor.session_id}#${executor.generation}` : undefined);
    add("executor backend", executor?.backend ?? (executor ? "headless" : undefined));
    diag.appendChild(dl);
    box.appendChild(diag);
    return box;
  }

  private renderViewPicker(store: RosterStore, cb: RenderCallbacks): HTMLElement {
    const nav = el("nav", "mc-shell-actions mc-views");
    nav.setAttribute("aria-label", "Mission Control views");
    const views: readonly (readonly [View, string])[] = this.viewer
      ? [["roster", "Fleet"], ["workspace", "Workspace"], ["requests", "Requests"]]
      : [["conversations", "Conversations"], ["workspace", "Workspace"], ["roster", "Fleet"], ["channel", "Channel"], ["graph", "Graph"], ["requests", "Requests"]];
    for (const [view, label] of views) {
      const button = el("button", "mc-btn", label);
      button.type = "button";
      button.setAttribute("data-mc-view", view);
      button.setAttribute("aria-pressed", String(this.view === view));
      button.addEventListener("click", () => {
        this.view = view;
        cb.onSelectView(view);
      });
      nav.appendChild(button);
    }
    return nav;
  }

  private endpointLabelFor(store: RosterStore, id?: string): string {
    if (!id) return "—";
    for (const nv of store.nodes.values()) {
      for (const ep of nv.endpoints) {
        if (ep.descriptor.id === id && ep.descriptor.label) {
          return `${ep.descriptor.label} (${id})`;
        }
      }
    }
    return id;
  }

  private nodeForEndpoint(store: RosterStore, id?: string): string | null {
    if (!id) return null;
    const at = id.lastIndexOf("@");
    if (at >= 0) {
      const origin = id.slice(at + 1);
      if (store.nodes.has(origin)) return origin;
    }
    return null;
  }

  private formatChannelTime(ms: number): string {
    if (!Number.isFinite(ms) || ms <= 0) return "--:--:--";
    return new Date(ms).toISOString().slice(11, 19);
  }

  private renderChannelMessageItem(store: RosterStore, row: ChannelMessageRow, cb: RenderCallbacks): HTMLLIElement {
    const li = el("li", "mc-channel-row");
    li.setAttribute("data-channel-message", row.message_id ?? row.key);
    li.dataset.channelRowKey = row.key;
    li.appendChild(el("span", "mc-channel-time", this.formatChannelTime(row.first_at * 1000)));

    const fromNode = this.nodeForEndpoint(store, row.from);
    for (const side of ["from", "to"] as const) {
      if (side === "to") li.appendChild(el("span", "mc-muted", "→"));
      const id = row[side];
      const node = this.nodeForEndpoint(store, id);
      const label = this.endpointLabelFor(store, id);
      if (node && id && advertisedEndpoint(store, node, id)) {
        li.appendChild(this.sessionLink(node, endpointSelection(node, id), cb, ["channel", row.key, side], label));
      } else {
        const participant = el("span", undefined, label);
        participant.title = "Session unavailable";
        li.appendChild(participant);
      }
    }

    const stages = el("ol", "mc-channel-stages");
    stages.setAttribute("aria-label", "Delivery stages");
    const orderedStages = [...row.stages].sort((a, b) =>
      (a.source_at ?? a.observed_at) - (b.source_at ?? b.observed_at) ||
      a.node.localeCompare(b.node) || a.sequence - b.sequence || a.kind.localeCompare(b.kind));
    for (const stage of orderedStages) {
      const label = stage.outcome ? `${stage.node}:${stage.kind} (${stage.outcome})` : `${stage.node}:${stage.kind}`;
      const item = el("li", "mc-channel-tag", label);
      item.setAttribute("data-channel-stage", "");
      stages.appendChild(item);
    }
    li.appendChild(stages);
    if (row.reply_id !== undefined) {
      li.appendChild(el("span", "mc-muted", `reply#${row.reply_id}`));
    }
    if (row.thread_id) {
      const threadBtn = el("button", "mc-btn mc-btn-small", `#${row.thread_id}`);
      threadBtn.type = "button";
      threadBtn.dataset.channelThreadFilter = row.key;
      threadBtn.addEventListener("click", () => {
        this.channelFilterThread = row.thread_id ?? "";
        this.render(store, Date.now(), cb);
      });
      li.appendChild(threadBtn);
    }
    const bodyText = row.available === "retained" ? "body: retained at node" : `body: ${row.available}`;
    li.appendChild(el("span", "mc-muted", bodyText));
    // The sender's node captures the body when it accepts the send.
    const bodyNode =
      fromNode ?? row.stages.find((s) => s.kind === "message_recorded")?.node ?? row.stages[0]?.node;
    if (
      !this.viewer &&
      store.capabilities.includes("message_body") &&
      cb.onLoadMessageBody &&
      row.message_id &&
      row.reply_id === undefined &&
      bodyNode
    ) {
      const bState = cb.hideProtectedText ? undefined : store.messageBodies.get(transcriptKey(bodyNode, row.message_id));
      if (!bState || bState.error) {
        const btn = el("button", "mc-btn mc-btn-small", "Show message");
        btn.type = "button";
        btn.title = `Fetch this message's text from ${bodyNode}. The request is audited; Mission Control does not store the text.`;
        btn.setAttribute("data-message-body-load", "true");
        btn.setAttribute("data-message-body-node", bodyNode);
        btn.setAttribute("data-message-body-message", row.message_id);
        btn.addEventListener("click", () => cb.onLoadMessageBody?.(bodyNode, row.message_id!));
        li.appendChild(btn);
        if (bState?.error) li.appendChild(el("span", "mc-muted", bState.error === "capture_disabled" ? "the sender’s node does not keep message text" : `(${bState.error})`));
      } else if (bState.loading) {
        const btn = el("button", "mc-btn mc-btn-small", "Loading message...");
        btn.type = "button";
        btn.disabled = true;
        li.appendChild(btn);
      } else if (!bState.body) {
        const empty = el("div", "mc-muted", "message text not captured, purged or unavailable");
        empty.setAttribute("data-message-body-empty", "true");
        li.appendChild(empty);
      } else {
        const box = el("div", "mc-transcript-box");
        box.setAttribute("data-message-body", "true");
        box.appendChild(
          el("div", "mc-muted", `Message text from ${bodyNode}, fetched on request and audited; not stored by Mission Control.`),
        );
        const line = el("div", "mc-transcript-line");
        line.appendChild(el("span", "", bState.body.text));
        if (bState.body.truncated) line.appendChild(el("span", "mc-muted", " (truncated)"));
        box.appendChild(line);
        li.appendChild(box);
      }
    }
    const replyStage = row.stages.find((s) => s.kind === "reply" || s.kind === "reply_recorded");
    const targetNode = replyStage?.node ?? row.stages[0]?.node;
    if (
      !this.viewer &&
      store.capabilities.includes("transcript") &&
      cb.onLoadTranscript &&
      row.message_id &&
      targetNode &&
      (replyStage !== undefined || row.reply_id !== undefined)
    ) {
      const tState = cb.hideProtectedText ? undefined : store.transcripts.get(transcriptKey(targetNode, row.message_id));
      if (!tState || tState.error) {
        const btn = el("button", "mc-btn mc-btn-small", "Show reply");
        btn.type = "button";
        btn.setAttribute("data-transcript-load", "true");
        btn.setAttribute("data-transcript-node", targetNode);
        btn.setAttribute("data-transcript-message", row.message_id);
        btn.addEventListener("click", () => cb.onLoadTranscript?.(targetNode, row.message_id!));
        li.appendChild(btn);
        if (tState?.error) {
          li.appendChild(el("span", "mc-muted", `(${tState.error})`));
        }
      } else if (tState.loading) {
        const btn = el("button", "mc-btn mc-btn-small", "Loading reply...");
        btn.type = "button";
        btn.disabled = true;
        li.appendChild(btn);
      } else if (tState.replies !== undefined) {
        if (tState.replies.length === 0) {
          const empty = el("div", "mc-muted", "reply text purged or unavailable");
          empty.setAttribute("data-transcript-empty", "true");
          li.appendChild(empty);
        } else {
          const box = el("div", "mc-transcript-box");
          box.setAttribute("data-transcript-body", "true");
          for (const rep of tState.replies) {
            const line = el("div", "mc-transcript-line");
            line.appendChild(el("span", "mc-muted", `${rep.replier_session_id}: `));
            line.appendChild(el("span", "", rep.text));
            if (rep.truncated) {
              line.appendChild(el("span", "mc-muted", " (truncated)"));
            }
            box.appendChild(line);
          }
          if (tState.hasMore && tState.replies.length > 0) {
            const lastSeq = tState.replies[tState.replies.length - 1].seq;
            const moreBtn = el("button", "mc-btn mc-btn-small", "Load more replies");
            moreBtn.type = "button";
            moreBtn.setAttribute("data-transcript-more", "true");
            moreBtn.addEventListener("click", () =>
              cb.onLoadTranscript?.(targetNode, row.message_id!, lastSeq),
            );
            box.appendChild(moreBtn);
          }
          li.appendChild(box);
        }
      }
    }
    return li;
  }

  private appendHistoryControls(panel: HTMLElement, store: RosterStore, cb: RenderCallbacks): void {
    const bar = el("div", "mc-channel-filters");
    bar.dataset.historyControls = "";
    bar.tabIndex = -1;
    if (store.historyCursor && cb.onLoadHistory) {
      const btn = el("button", "mc-btn mc-btn-small", store.historyLoading ? "Loading history..." : "Load older");
      btn.type = "button";
      btn.setAttribute("aria-disabled", String(store.historyLoading));
      btn.setAttribute("data-history-load", "true");
      btn.addEventListener("click", () => {
        if (!store.historyLoading) cb.onLoadHistory?.();
      });
      bar.appendChild(btn);
    }
    if (store.channelNewerGap && cb.onJumpLatestHistory) {
      bar.appendChild(el("span", "mc-muted", "Newer exchanges are outside this window."));
      if (store.historyJumpFailed) bar.appendChild(el("span", "mc-muted", "Could not load the latest page."));
      const btn = el("button", "mc-btn mc-btn-small", store.historyJumpFailed ? "Retry jump to latest" : "Jump to latest");
      btn.type = "button";
      btn.disabled = store.historyLoading || !store.wsOpen || !store.subs.get("fleet")?.synced;
      btn.addEventListener("click", () => cb.onJumpLatestHistory?.());
      bar.appendChild(btn);
    }
    if (store.historyLoaded && !store.historyCursor && store.historyRetainedFrom !== undefined) {
      const ret = el(
        "span",
        "mc-muted",
        `history before ${new Date(store.historyRetainedFrom).toISOString()} is not retained`,
      );
      ret.setAttribute("data-history-retained", "true");
      bar.appendChild(ret);
    }
    if (bar.childElementCount > 0) {
      panel.appendChild(bar);
    }
  }

  private renderGraphWithControls(store: RosterStore, serverNow: number, cb: RenderCallbacks): HTMLElement {
    const panel = this.trafficGraph.render(store, serverNow, this.graphWindowMs, (selection) => {
      this.trafficSelection = selection;
      this.channelFilterAgent = "";
      this.channelFilterNode = "";
      this.channelFilterThread = "";
      this.view = "channel";
      cb.onSelectView("channel");
      this.liveRoot.querySelector<HTMLElement>("[data-channel-heading]")?.focus();
    });
    const controls = el("div", "mc-channel-filters");
    const windows: readonly (readonly [number, string])[] = [
      [15 * 60 * 1000, "15m"],
      [60 * 60 * 1000, "1h"],
      [6 * 60 * 60 * 1000, "6h"],
      [24 * 60 * 60 * 1000, "24h"],
      [7 * 24 * 60 * 60 * 1000, "7d"],
    ];
    for (const [ms, label] of windows) {
      const btn = el("button", "mc-btn mc-btn-small", label);
      btn.type = "button";
      btn.setAttribute("data-graph-window", label);
      btn.setAttribute("aria-pressed", String(this.graphWindowMs === ms));
      btn.addEventListener("click", () => {
        this.graphWindowMs = ms;
        this.render(store, Date.now(), cb);
      });
      controls.appendChild(btn);
    }
    panel.insertBefore(controls, panel.children[1] ?? null);
    this.appendHistoryControls(panel, store, cb);
    return panel;
  }

  private renderChannel(store: RosterStore, serverNow: number, cb: RenderCallbacks): HTMLElement {
    const panel = el("section", "mc-node");
    panel.setAttribute("data-mc-channel", "true");
    const heading = el("h2", "mc-node-name", "Channel");
    heading.dataset.channelHeading = "";
    heading.tabIndex = -1;
    panel.appendChild(heading);
    const selection = this.trafficSelection;
    if (selection) {
      panel.appendChild(el("p", "mc-muted",
        `Graph selection · last ${trafficWindowLabel(this.graphWindowMs)}`));
    }
    const notice = el(
      "p",
      "mc-muted",
      "Live fleet exchanges (no message bodies). Cross-node participants are shown when your grant covers their node; otherwise they appear as 'other node'.",
    );
    notice.setAttribute("data-channel-notice", "cross-node");
    panel.appendChild(notice);
    if (store.channelTruncated && !store.channelNewerGap) {
      const trunc = el("span", "mc-warn", `showing the last ${MAX_CHANNEL_ROWS}`);
      trunc.setAttribute("data-channel-truncated", "true");
      panel.appendChild(trunc);
    }
    this.appendHistoryControls(panel, store, cb);

    // Filter controls
    const filters = el("div", "mc-channel-filters");
    const agentInput = el("input");
    agentInput.type = "search";
    agentInput.placeholder = "Filter agent...";
    agentInput.value = this.channelFilterAgent;
    agentInput.setAttribute("aria-label", "Filter channel by agent");
    agentInput.dataset.channelFilter = "agent";
    agentInput.addEventListener("input", () => {
      this.channelFilterAgent = agentInput.value;
      this.render(store, Date.now(), cb);
    });
    filters.appendChild(agentInput);

    const nodeSelect = el("select");
    nodeSelect.setAttribute("aria-label", "Filter channel by node");
    nodeSelect.dataset.channelFilter = "node";
    const allOpt = el("option", undefined, "All nodes");
    allOpt.value = "";
    nodeSelect.appendChild(allOpt);
    const knownNodes = new Set<string>(store.nodeOrder);
    for (const r of store.channelRows) {
      if (r.rowKind === "gap") knownNodes.add(r.node);
      else for (const s of r.stages) knownNodes.add(s.node);
    }
    for (const n of [...knownNodes].sort()) {
      const opt = el("option", undefined, n);
      opt.value = n;
      if (n === this.channelFilterNode) opt.selected = true;
      nodeSelect.appendChild(opt);
    }
    nodeSelect.value = this.channelFilterNode;
    nodeSelect.addEventListener("change", () => {
      this.channelFilterNode = nodeSelect.value;
      this.render(store, Date.now(), cb);
    });
    filters.appendChild(nodeSelect);

    const threadInput = el("input");
    threadInput.type = "search";
    threadInput.placeholder = "Filter thread...";
    threadInput.value = this.channelFilterThread;
    threadInput.setAttribute("aria-label", "Filter channel by thread");
    threadInput.dataset.channelFilter = "thread";
    threadInput.addEventListener("input", () => {
      this.channelFilterThread = threadInput.value;
      this.render(store, Date.now(), cb);
    });
    filters.appendChild(threadInput);

    const groupLabel = el("label");
    const groupBox = el("input");
    groupBox.type = "checkbox";
    groupBox.checked = this.channelGroupByThread;
    groupBox.dataset.channelFilter = "group-threads";
    groupBox.addEventListener("change", () => {
      this.channelGroupByThread = groupBox.checked;
      this.render(store, Date.now(), cb);
    });
    groupLabel.appendChild(groupBox);
    groupLabel.appendChild(document.createTextNode(" Group by thread"));
    filters.appendChild(groupLabel);

    if (selection || this.channelFilterAgent || this.channelFilterNode || this.channelFilterThread) {
      const clearBtn = el("button", "mc-btn mc-btn-small", "Clear filters");
      clearBtn.type = "button";
      clearBtn.addEventListener("click", () => {
        this.channelFilterAgent = "";
        this.channelFilterNode = "";
        this.channelFilterThread = "";
        this.trafficSelection = null;
        this.render(store, Date.now(), cb);
      });
      filters.appendChild(clearBtn);
    }
    panel.appendChild(filters);

    const agentQ = this.channelFilterAgent.trim().toLowerCase();
    const threadQ = this.channelFilterThread.trim().toLowerCase();
    const matchingTraffic = selection
      ? new Set(trafficRows(store, serverNow, this.graphWindowMs, selection)) : null;
    const filtered: ChannelRow[] = store.channelRows.filter((row) => {
      if (row.rowKind === "gap") {
        if (selection && (row.at < serverNow - this.graphWindowMs || row.at > serverNow)) return false;
        if (this.channelFilterNode && row.node !== this.channelFilterNode) return false;
        return true;
      }
      if (matchingTraffic && !matchingTraffic.has(row)) return false;
      if (this.channelFilterNode && !row.stages.some((s) => s.node === this.channelFilterNode)) {
        return false;
      }
      if (agentQ) {
        const fromStr = this.endpointLabelFor(store, row.from).toLowerCase();
        const toStr = this.endpointLabelFor(store, row.to).toLowerCase();
        if (!fromStr.includes(agentQ) && !toStr.includes(agentQ)) return false;
      }
      if (threadQ && !(row.thread_id ?? "").toLowerCase().includes(threadQ)) {
        return false;
      }
      return true;
    });
    const channelTime = (row: ChannelRow) => row.rowKind === "message" ? row.first_at * 1000 : row.at;
    filtered.sort((a, b) => channelTime(a) - channelTime(b) || a.key.localeCompare(b.key));

    if (filtered.length === 0) {
      panel.appendChild(el("p", "mc-empty", "No channel traffic recorded yet."));
      return panel;
    }

    if (this.channelGroupByThread) {
      const threadBuckets = new Map<string, ChannelMessageRow[]>();
      const timeline: ({ kind: "thread"; threadId: string } | { kind: "row"; row: ChannelRow })[] = [];
      for (const row of filtered) {
        if (row.rowKind === "message" && row.thread_id) {
          let bucket = threadBuckets.get(row.thread_id);
          if (!bucket) {
            bucket = [];
            threadBuckets.set(row.thread_id, bucket);
            timeline.push({ kind: "thread", threadId: row.thread_id });
          }
          bucket.push(row);
        } else {
          timeline.push({ kind: "row", row });
        }
      }
      const container = el("div");
      for (const item of timeline) {
        if (item.kind === "thread") {
          const box = el("div", "mc-channel-thread");
          box.setAttribute("data-channel-thread", item.threadId);
          const msgs = threadBuckets.get(item.threadId) ?? [];
          box.appendChild(el("div", "mc-channel-thread-head", `#${item.threadId} (${msgs.length})`));
          const ul = el("ul", "mc-channel-list");
          for (const m of msgs) ul.appendChild(this.renderChannelMessageItem(store, m, cb));
          box.appendChild(ul);
          container.appendChild(box);
        } else {
          const ul = el("ul", "mc-channel-list");
          if (item.row.rowKind === "gap") {
            const li = el("li", "mc-channel-gap", `${this.formatChannelTime(item.row.at)}  traffic not reported from ${item.row.node} (${item.row.reason})`);
            li.setAttribute("data-channel-gap", item.row.node);
            ul.appendChild(li);
          } else {
            ul.appendChild(this.renderChannelMessageItem(store, item.row, cb));
          }
          container.appendChild(ul);
        }
      }
      panel.appendChild(container);
      return panel;
    }

    const ul = el("ul", "mc-channel-list");
    for (const row of filtered) {
      if (row.rowKind === "gap") {
        const li = el("li", "mc-channel-gap", `${this.formatChannelTime(row.at)}  traffic not reported from ${row.node} (${row.reason})`);
        li.setAttribute("data-channel-gap", row.node);
        ul.appendChild(li);
      } else {
        ul.appendChild(this.renderChannelMessageItem(store, row, cb));
      }
    }
    panel.appendChild(ul);
    return panel;
  }

  private sessionLink(
    node: string, selection: TreeSelection, cb: RenderCallbacks, key: string[], label = "Session detail",
  ): HTMLButtonElement {
    const button = el("button", "mc-btn mc-btn-small", label);
    button.type = "button";
    button.dataset.sessionLink = JSON.stringify(key);
    button.addEventListener("click", () => cb.onSelectTree(node, selection));
    return button;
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
      if (item.kind === "blocked_input" || item.kind === "blocked_permission" || item.kind === "tools_denied") {
        if (!item.endpoint || store.nodes.get(item.node)?.history_hidden) continue;
        const label = item.kind === "blocked_input" ? "needs input" : item.kind === "tools_denied" ? "tools may be blocked (no tool completed)" : "needs approval";
        const row = el("li", undefined, `${item.node} · ${item.endpoint} · ${label} · ${age} ago`);
        row.setAttribute("data-request-id", item.id);
        if (!this.viewer && item.detail.reason) {
          row.appendChild(el("span", "mc-muted", ` — ${item.detail.reason}`));
        }
        const node = store.nodes.get(item.node);
        if (advertisedEndpoint(store, item.node, item.endpoint)) {
          row.appendChild(this.sessionLink(item.node, endpointSelection(item.node, item.endpoint), cb, ["attention", item.id]));
        }
        if (node && node.status !== "removed_retained") {
          const detail = el("button", "mc-btn mc-btn-small", "Node detail");
          detail.type = "button";
          detail.addEventListener("click", () => {
            this.view = "roster";
            cb.onSelectNode(item.node);
            cb.onSelectView("roster");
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
      } else if (item.kind === "no_listener") {
        if (store.nodes.get(item.node)?.history_hidden) continue;
        const target = item.detail.label ? `no listener for ${item.detail.label}` : "no listener";
        const msg = item.detail.message_id ? `message ${item.detail.message_id}` : "message";
        const from = item.detail.sender ? ` from ${item.detail.sender}` : "";
        const row = el("li", undefined, `${item.node} · ${target}: ${msg}${from} · ${age} ago`);
        row.setAttribute("data-attention-id", item.id);
        const node = store.nodes.get(item.node);
        if (node && node.status !== "removed_retained") {
          const detail = el("button", "mc-btn mc-btn-small", "Node detail");
          detail.type = "button";
          detail.addEventListener("click", () => {
            this.view = "roster";
            cb.onSelectNode(item.node);
            cb.onSelectView("roster");
          });
          row.appendChild(detail);
        }
        requests.appendChild(row);
      } else {
        const status = item.kind === "unsupported" ? `unsupported (${item.raw_kind})` : item.kind.replaceAll("_", " ");
        const row = el("li", undefined, `${item.node} · ${status} · ${age} ago`);
        row.setAttribute("data-coverage-id", item.id);
        coverage.appendChild(row);
      }
    }
    if (!this.viewer && store.capabilities.includes("executor")) {
      const execNodes = [...store.executors.entries()].sort((a, b) => a[0].localeCompare(b[0]));
      for (const [nodeName, ev] of execNodes) {
        const node = store.nodes.get(nodeName);
        if (!node || node.status === "removed_retained" || node.history_hidden) continue;
        if (ev.available.state === "refused") continue;
        for (const sess of ev.sessions) {
          const stall = sess.attention.stall;
          const selection = executorSelection(nodeName, sess.session_id, sess.generation);
          const lastActivity = stall
            ? ` · last activity ${formatAgeMs(serverNowMs - stall.last_activity * 1000)} ago`
            : "";
          if (stall?.notice_registration_refused) {
            requests.appendChild(el("li", undefined, `${nodeName} · ${sess.session_id}#${sess.generation} · lead notice registration refused`));
          }
          if (stall?.notice_exhausted) {
            requests.appendChild(el("li", undefined, `${nodeName} · ${sess.session_id}#${sess.generation} · lead notice retries exhausted`));
          }
          if (stall && stall.reason !== "awaiting_approval") {
            const reason = STALL_LABELS[stall.reason];
            const row = el("li", undefined, `${nodeName} · ${sess.session_id}#${sess.generation} · ${reason}${lastActivity}`);
            row.setAttribute("data-executor-stall", `${nodeName}:${sess.session_id}:${sess.generation}`);
            row.appendChild(this.sessionLink(nodeName, selection, cb, ["stall", selection.key]));
            requests.appendChild(row);
          }
          const blockedLabel = formatAttentionBlocked(sess.attention.blocked);
          if (blockedLabel) {
            const row = el("li", undefined, `${nodeName} · ${sess.session_id}#${sess.generation} · ${blockedLabel}`);
            row.setAttribute("data-executor-blocked", `${nodeName}:${sess.session_id}:${sess.generation}`);
            row.appendChild(this.sessionLink(nodeName, selection, cb, ["blocked", selection.key]));
            requests.appendChild(row);
          }
          for (const row of this.renderChoices(store, ev, sess, serverNowMs, cb)) requests.appendChild(row);
          if (sess.attention.state !== "awaiting_approval") continue;
          const pa = sess.attention.pending_approval;
          const actionText = pa ? formatPendingAction(pa) : "";
          const toolLabel = (pa ? pa.tool_label : "permission") + (actionText ? `: ${actionText}` : "");
          const expiryText = pa
            ? pa.expires_at * 1000 > serverNowMs
              ? `expires in ${formatAgeMs(pa.expires_at * 1000 - serverNowMs)}`
              : "expired"
            : "expiry unknown";
          const row = el(
            "li",
            undefined,
            `${nodeName} · ${sess.session_id}#${sess.generation} · needs approval (${toolLabel}) · ${expiryText}${lastActivity}`,
          );
          row.setAttribute("data-executor-request", `${nodeName}:${sess.session_id}:${sess.generation}`);
          // The request the Workspace opened is marked, so it reads as the one being decided.
          const routed = cb.routeSelection;
          if (routed?.kind === "session" && routed.node === nodeName && routed.session === sess.session_id &&
              routed.generation === sess.generation) row.classList.add("mc-request-selected");
          row.appendChild(this.sessionLink(nodeName, selection, cb, ["approval", selection.key]));
          const detail = el("button", "mc-btn mc-btn-small", "Node detail");
          detail.type = "button";
          detail.addEventListener("click", () => {
            this.view = "roster";
            cb.onSelectNode(nodeName);
            cb.onSelectView("roster");
          });
          row.appendChild(detail);
          const decideKey = `${nodeName}:${sess.session_id}:${sess.generation}`;
          if (store.capabilities.includes("commands") && cb.onDecideExecutor && pa && pa.approval_ref) {
            const onDecide = cb.onDecideExecutor;
            const approvalRef = pa.approval_ref;
            const decState = store.executorDecisions.get(approvalDecisionKey(nodeName, sess.session_id, sess.generation, approvalRef));
            const busy =
              decState?.state === "preparing" ||
              decState?.state === "committing" ||
              decState?.state === "checking" ||
              decState?.state === "effect_unknown" ||
              decState?.state === "admitted";
            const approveBtn = el("button", "mc-btn mc-btn-small", "Approve");
            approveBtn.type = "button";
            approveBtn.setAttribute("data-decide-action", "approve");
            approveBtn.dataset.action = `Approve ${decideKey}`;
            approveBtn.disabled = busy;
            approveBtn.addEventListener("click", () => {
              onDecide(nodeName, sess.session_id, sess.generation, "approve", pa.tool_label, pa.expires_at, approvalRef);
            });
            row.appendChild(approveBtn);
            const denyBtn = el("button", "mc-btn mc-btn-small", "Deny");
            denyBtn.type = "button";
            denyBtn.setAttribute("data-decide-action", "deny");
            denyBtn.dataset.action = `Deny ${decideKey}`;
            denyBtn.disabled = busy;
            denyBtn.addEventListener("click", () => {
              onDecide(nodeName, sess.session_id, sess.generation, "deny", pa.tool_label, pa.expires_at, approvalRef);
            });
            row.appendChild(denyBtn);
            if (decState) {
              let label = "";
              if (decState.state === "preparing" || decState.state === "committing") {
                label = "Submitting...";
              } else if (decState.state === "checking") {
                label = decState.code === "pending" ? "Decision pending" : "Checking previous decision…";
              } else if (decState.state === "admitted") {
                const d = decisionDelivery(approvalRef, sess.attention.last_decision);
                const who = decisionDeciderLabel(sess.attention.last_decision);
                const base = d === "Delivery unknown" ? "Delivery unknown" : d ? `Decision recorded · ${d}` : "Decision recorded";
                label = who ? `${base} · ${who}` : base;
                if (d === "Delivery unknown" && cb.onCheckDecision) {
                  const check = el("button", "mc-btn mc-btn-small", "Check status");
                  check.type = "button";
                  check.disabled = !store.wsOpen || !store.subs.get("fleet")?.synced;
                  check.addEventListener("click", () => cb.onCheckDecision?.(decState.requestId));
                  row.appendChild(check);
                }
              } else if (decState.state === "effect_unknown") {
                const d = decisionDelivery(approvalRef, sess.attention.last_decision);
                label = d === "Delivery unknown" ? "Delivery unknown" : d ? `Decision outcome unknown · ${d}` : "Decision outcome unknown";
                if (cb.onCheckDecision) {
                  const check = el("button", "mc-btn mc-btn-small", "Check status");
                  check.type = "button";
                  check.disabled = !store.wsOpen || !store.subs.get("fleet")?.synced;
                  check.addEventListener("click", () => cb.onCheckDecision?.(decState.requestId));
                  row.appendChild(check);
                }
              } else {
                switch (decState.code) {
                  case "local_mismatch":
                    label = "Refused: the prepared decision did not match the displayed approval";
                    break;
                  case "local_changed":
                    label = "Refused: the approval changed before confirmation";
                    break;
                  case "expired":
                    label = "Refused: expired";
                    break;
                  case "already_decided":
                    label = "Refused: already decided";
                    break;
                  case "stale_approval":
                    label = "Refused: stale approval";
                    break;
                  case "not_pending":
                    label = "Refused: no longer pending";
                    break;
                  case "executor_busy":
                    label = "Refused: executor busy, try again";
                    break;
                  case "executor_unreachable":
                    label = "Refused: executor unreachable";
                    break;
                  default:
                    label = `Refused: ${decState.code ?? "denied"}`;
                }
              }
              const statusEl = el("span", "mc-muted", label);
              statusEl.setAttribute("data-decide-status", decState.state);
              row.appendChild(statusEl);
            }
          } else {
            const decide = el("button", "mc-btn mc-btn-small", "Decisions: not yet available");
            decide.type = "button";
            decide.disabled = true;
            row.appendChild(decide);
          }
          requests.appendChild(row);
        }
      }
    }
    // A link to one exact session generation never lands on another: if that request is gone, say so.
    const routed = cb.routeSelection;
    if (!this.viewer && routed?.kind === "session" && store.executors.get(routed.node)?.available.state === "ok") {
      const row = store.executors.get(routed.node)!.sessions.find(
        (r) => r.session_id === routed.session && r.generation === routed.generation);
      if (!row || (row.attention.state !== "awaiting_approval" && !row.pending_choice)) {
        const gone = el("p", "mc-request-gone",
          `The request you opened (${routed.node} · ${routed.session}#${routed.generation}) is no longer pending, ` +
          "or that session generation was superseded. No other request was selected.");
        gone.setAttribute("data-request-gone", `${routed.node}:${routed.session}:${routed.generation}`);
        panel.appendChild(gone);
      }
    }
    panel.appendChild(requests.childElementCount ? requests : el("p", "mc-muted", "No open requests."));
    if (coverage.childElementCount) {
      panel.appendChild(el("h3", undefined, "Coverage"));
      panel.appendChild(coverage);
    }
    return panel;
  }

  /**
   * A parked typed choice in Requests, and every answer started on this session. Only a record
   * that may answer receives `pending_choice`; the form comes from an on-demand read and is
   * rendered from that reply only, never from the row.
   */
  private renderChoices(
    store: RosterStore, ev: ExecutorView, sess: ExecutorSessionRow, serverNowMs: number, cb: RenderCallbacks,
  ): HTMLElement[] {
    const rows: HTMLElement[] = [];
    const prefix = `${ev.node}:${sess.session_id}:${sess.generation}:`;
    const pending = sess.pending_choice && sess.pending_choice.expires_at * 1000 > serverNowMs
      ? sess.pending_choice : undefined;
    const keys = [...(cb.choices?.keys() ?? [])].filter((key) => key.startsWith(prefix));
    const current = pending && choiceKey(ev.node, sess.session_id, sess.generation, pending.choice_id);
    if (current && !keys.includes(current)) keys.push(current);
    for (const key of keys) {
      const ui = cb.choices?.get(key);
      const shown = key === current ? pending : undefined;
      const questions = shown ? `${shown.selects} question${shown.selects === 1 ? "" : "s"}` : "";
      const label = shown
        ? `needs a choice (${questions}) · expires in ${formatAgeMs(shown.expires_at * 1000 - serverNowMs)}`
        : "choice";
      const row = el("li", undefined, `${ev.node} · ${sess.session_id}#${sess.generation} · ${label}`);
      row.setAttribute("data-executor-choice", key);
      const canAnswer = Boolean(
        shown && cb.onChoice && sess.turn_id && store.capabilities.includes("commands") &&
        ev.available.state === "ok" && ev.commands?.includes("choose"),
      );
      const status = (text: string) => {
        const span = el("span", "mc-muted", ` ${text}`);
        span.setAttribute("data-choice-status", ui?.stage ?? "none");
        row.appendChild(span);
      };
      const button = (text: string, action: string, disabled: boolean, onClick: () => void) => {
        const b = el("button", "mc-btn mc-btn-small", text);
        b.type = "button";
        b.setAttribute("data-choice-action", action);
        b.disabled = disabled;
        b.addEventListener("click", onClick);
        row.appendChild(b);
      };
      if ((ui?.stage === "form" || ui?.stage === "review") && !shown) {
        // A form read while the choice was pending is never answerable once it is not the current one.
        status("No longer pending");
      } else if (!ui || ui.stage === "unavailable" || ui.stage === "closed" || ui.stage === "error") {
        if (shown && canAnswer && cb.onChoice) {
          const open = cb.onChoice.open;
          button("Answer", "answer", ui?.stage === "unavailable", () => open(ev.node, sess));
        } else if (shown) {
          status("answer it in the session");
        }
        if (ui?.stage === "unavailable") status("pending · Answer in the session");
        if (ui?.stage === "closed") status(choiceClosedLabel(ui.code));
        if (ui?.stage === "error") status(ui.message);
      } else if (ui.stage === "reading") {
        status("Reading the question…");
      } else if (ui.stage === "form" && cb.onChoice) {
        const choose = cb.onChoice;
        const form = el("form", "mc-choice-form");
        form.setAttribute("data-choice-form", key);
        form.appendChild(el("p", undefined, ui.form.message));
        for (const select of ui.form.selects) {
          const set = el("fieldset");
          set.appendChild(el("legend", undefined, `${select.title ?? select.name}${select.required ? " (required)" : ""}`));
          for (const option of select.options) {
            const input = el("input");
            input.type = select.multi ? "checkbox" : "radio";
            input.name = `${key}:${select.name}`;
            input.value = option.value;
            input.checked = ui.picks[select.name]?.includes(option.value) ?? false;
            input.addEventListener("change", () => choose.pick(key, select.name, option.value, input.checked));
            const optionLabel = el("label");
            optionLabel.appendChild(input);
            optionLabel.appendChild(document.createTextNode(` ${option.title}`));
            set.appendChild(optionLabel);
          }
          form.appendChild(set);
        }
        const submit = el("button", "mc-btn mc-btn-small", "Submit answer");
        submit.type = "submit";
        submit.setAttribute("data-choice-action", "submit");
        submit.disabled = !choiceSubmitReady(ui.form, ui.picks);
        form.appendChild(submit);
        form.addEventListener("submit", (event) => {
          event.preventDefault();
          choose.submit(key);
        });
        row.appendChild(form);
        button("Cancel", "dismiss", false, () => choose.dismiss(key));
      } else if (ui.stage === "preparing" || ui.stage === "committing") {
        status("Submitting…");
      } else if (ui.stage === "checking") {
        status(ui.pending ? "Answer pending" : "Checking previous answer…");
      } else if (ui.stage === "unknown") {
        status("Answer outcome unknown. Check the session.");
        if (cb.onChoice) button("Check status", "check", !store.wsOpen || !store.subs.get("fleet")?.synced,
          () => cb.onChoice?.check(key));
      } else if (ui.stage === "review" && cb.onChoice) {
        const choose = cb.onChoice;
        const review = el("ul", "mc-choice-review");
        review.setAttribute("data-choice-review", key);
        for (const select of ui.form.selects) {
          const picked = select.options.filter((option) => ui.picks[select.name]?.includes(option.value));
          if (picked.length === 0) continue;
          review.appendChild(el("li", undefined, `${select.title ?? select.name}: ${picked.map((o) => o.title).join(", ")}`));
        }
        row.appendChild(review);
        button("Confirm answer", "confirm", serverNowMs >= ui.prepared.expires_at, () => choose.confirm(key));
        button("Cancel", "dismiss", false, () => choose.dismiss(key));
      } else if (ui.stage === "receipt") {
        status(choiceReceiptLabel(ui.receipt, ui.choice_id, sess.last_choice));
        if (ui.receipt.lookup) status("your answer is not retained");
      }
      rows.push(row);
    }
    return rows;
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
    } else if (live.retrying) {
      box.appendChild(el("p", "mc-warn", live.retrying));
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

  private renderSessionPanel(
    store: RosterStore, node: NodeView, selection: TreeSelection, serverNow: number, cb: RenderCallbacks,
  ): HTMLElement {
    const panel = el("aside", "mc-detail");
    panel.dataset.keep = `session-panel:${node.node}:${selection.key}`;
    panel.dataset.keepChildren = "";
    panel.dataset.sessionPanel = selection.kind;
    const data = sessionPanel(store, node.node, selection, this.viewer);
    const descriptor = data?.endpoint?.descriptor;
    const executor = data?.executor;
    const heading = descriptor ? endpointTitle(descriptor) : executor?.session_id ?? "Session unavailable";
    const header = el("div", "mc-detail-head");
    header.dataset.keep = "head";
    header.appendChild(el("h2", undefined, heading));
    const close = el("button", "mc-btn mc-btn-small", "Close session panel");
    close.type = "button";
    close.addEventListener("click", () => cb.onSelectNode(null));
    header.appendChild(close);
    panel.appendChild(header);
    if (!data) return panel;

    if (descriptor) {
      const desc = el("p", "mc-mono", `${descriptor.id} · ${descriptor.harness} · ${descriptor.kind}`);
      desc.dataset.keep = "desc";
      panel.appendChild(desc);
    }
    if (executor) {
      const execId = el("p", "mc-mono", `${executor.session_id}#${executor.generation} · ${executor.harness} · ${executor.team_id}`);
      execId.dataset.keep = "exec-id";
      panel.appendChild(execId);
      const failure = executor.startup_failure;
      if (failure) {
        const reasons = {
          startup_timeout: "Startup timed out",
          adapter_exited: "Adapter exited during startup",
          runtime_exited: "Runtime exited during startup",
          bootstrap_protocol_error: "Runtime returned an invalid startup response",
        };
        const phases = { checking: "checking", initialize: "initializing", session_new: "opening session", configure: "configuring", terminal_composer: "waiting for terminal composer" };
        const status = el("p", undefined, reasons[failure.code]);
        status.dataset.keep = "exec-status";
        panel.appendChild(status);
        if (failure.phase) {
          const phase = el("p", "mc-muted", `Phase: ${phases[failure.phase]}`);
          phase.dataset.keep = "exec-phase";
          panel.appendChild(phase);
        }
        if (failure.exit_status !== null) {
          const exit = el("p", "mc-muted", `Exit status: ${failure.exit_status}`);
          exit.dataset.keep = "exec-exit";
          panel.appendChild(exit);
        }
      } else if (executor.pre_launch_failure) {
        const status = el("p", undefined, `Launch failed: ${executor.pre_launch_failure.replaceAll("_", " ")}`);
        status.dataset.keep = "exec-status";
        panel.appendChild(status);
      } else {
        const readiness = !data.executorLive ? "Bus connection unavailable"
          : executor.ready ? "Connected to the bus"
          : executor.state === "starting" ? "Starting"
          : executor.state === "working" ? "Waiting for bus registration"
          : "Not connected to the bus";
        const status = el("p", undefined, readiness);
        status.dataset.keep = "exec-status";
        panel.appendChild(status);
      }
      if (data.executorLive && executor.ready && data.address && !descriptor) {
        const addr = el("p", "mc-mono", data.address);
        addr.dataset.keep = "exec-addr";
        panel.appendChild(addr);
      }
      const repo = el("p", "mc-muted", `${executor.repo_identity} · base ${executor.base_revision}`);
      repo.dataset.keep = "exec-repo";
      panel.appendChild(repo);
      if (!this.viewer && data.executorLive && executor.backend === "tmux" && executor.attach_command) {
        const attach = this.renderAttachCommand(executor.attach_command);
        attach.dataset.keep = "exec-attach";
        panel.appendChild(attach);
      }
    }
    const publicOverride = cb.renderPublicOverride?.();
    if (publicOverride) {
      publicOverride.dataset.keep = "public-override";
      panel.appendChild(publicOverride);
    }
    const context = !this.viewer && descriptor?.context;
    if (context) {
      const details = el("dl");
      details.dataset.keep = "ctx-dl";
      for (const [label, value] of [
        ["Repository", context.repo], ["Branch", context.branch], ["Worktree", context.worktree],
        ["Task", context.task], ["PR", context.pr],
      ]) {
        if (!value) continue;
        details.append(el("dt", undefined, label), el("dd", "mc-mono", value));
      }
      if (details.childElementCount) {
        const ctxH = el("h3", undefined, "Context");
        ctxH.dataset.keep = "ctx-h";
        panel.append(ctxH, details);
      }
    }
    const actH = el("h3", undefined, "Activity");
    actH.dataset.keep = "act-h";
    panel.appendChild(actH);
    const liveAge = (text: string) => {
      const s = el("span", undefined, text);
      s.dataset.live = "";
      return s;
    };
    if (executor) {
      const state = executor.attention.state.replaceAll("_", " ");
      const actP = el("p");
      actP.dataset.keep = "act";
      actP.append(
        `${executor.state.replaceAll("_", " ")} · ${state} · observed `,
        liveAge(`${formatAgeMs(serverNow - executor.observed_at)} ago`),
        data.executorLive ? "" : " · stale",
      );
      panel.appendChild(actP);
    } else if (data.endpoint) {
      const g = this.displayActivity(data.endpoint);
      const activity = data.endpoint.activity;
      const stale = data.endpoint.activity_stale || node.status === "stale" || store.isNodeUnreachable(node.node);
      const actP = el("p");
      actP.dataset.keep = "act";
      actP.append(`${g.glyph} ${g.label}`);
      if (activity) actP.append(" · changed ", liveAge(`${formatAgeMs(serverNow - activity.changed_at * 1000)} ago`));
      if (stale) actP.append(" · stale");
      panel.appendChild(actP);
    }
    if (!this.viewer) {
      const exH = el("h3", undefined, "Recent exchanges");
      exH.dataset.keep = "ex-h";
      panel.appendChild(exH);
      const exchanges = el("ul", "mc-exchanges");
      exchanges.dataset.keep = "exchanges";
      exchanges.dataset.keepChildren = "";
      for (const { event } of data.exchanges.slice(-10)) {
        const li = el("li", "mc-mono",
          `${event.kind}: ${event.from ?? "?"} → ${event.to ?? "?"} (${event.available})`);
        li.dataset.keep = `ex:${event.sequence}:${event.kind}:${event.message_id ?? ""}:${event.reply_id ?? ""}`;
        exchanges.appendChild(li);
      }
      if (exchanges.childElementCount) {
        panel.appendChild(exchanges);
      } else {
        const empty = el("p", "mc-muted",
          "No messages to or from this session in its node's recent window. Older traffic is in Conversations and Channel.");
        empty.dataset.keep = "ex-empty";
        panel.appendChild(empty);
      }
    }

    const reqH = el("h3", undefined, "Open requests");
    reqH.dataset.keep = "req-h";
    panel.appendChild(reqH);
    const requests = el("ul", "mc-requests");
    requests.dataset.keep = "requests";
    requests.dataset.keepChildren = "";
    for (const request of data.requests) {
      const label = request.kind === "blocked_input" ? "Needs input" : "Needs approval";
      const li = el("li");
      li.dataset.keep = `req:${request.kind}:${request.since}`;
      li.append(`${label} · `, liveAge(`${formatAgeMs(serverNow - request.since)} ago`));
      requests.appendChild(li);
    }
    const blockedLabel = formatAttentionBlocked(executor?.attention.blocked);
    if (blockedLabel) {
      const li = el("li", undefined, blockedLabel);
      li.dataset.keep = "req:blocked";
      requests.appendChild(li);
    }
    if (executor?.attention.state === "awaiting_approval") {
      const approval = data.approval;
      const remaining = approval ? approval.expires_at * 1000 - serverNow : 0;
      const row = el("li");
      row.dataset.keep = `req:approval:${approval?.approval_ref ?? ""}`;
      row.append(`Needs approval (${approval?.tool_label ?? "permission"}) · `);
      if (!approval) row.append("expiry unknown");
      else if (remaining > 0) row.append("expires in ", liveAge(formatAgeMs(remaining)));
      else row.append("expired");
      requests.appendChild(row);
      if (approval && data.executorLive && remaining > 0 && !this.viewer &&
          store.capabilities.includes("commands") && "approval_ref" in approval &&
          typeof approval.approval_ref === "string" && approval.approval_ref) {
        const decision = cb.renderExecutorDecision?.(node.node, executor);
        if (decision) row.appendChild(decision);
      }
    }
    if (requests.childElementCount) {
      panel.appendChild(requests);
    } else {
      const empty = el("p", "mc-muted", "No open requests reported.");
      empty.dataset.keep = "req-empty";
      panel.appendChild(empty);
    }

    panel.appendChild(this.renderSessionSources(store, node, data, cb));
    return panel;
  }

  private renderSessionSources(
    store: RosterStore,
    node: NodeView,
    data: NonNullable<ReturnType<typeof sessionPanel>>,
    cb: RenderCallbacks,
  ): HTMLElement {
    const sources = el("section");
    sources.dataset.keep = "sources";
    sources.dataset.keepChildren = "";
    const srcH = el("h3", undefined, "Session sources");
    srcH.dataset.keep = "src-h";
    sources.appendChild(srcH);
    const { executor } = data;
    const descriptor = data.endpoint?.descriptor;
    const executorUnavailable = !executor ? "No executor execution is associated with this session."
      : ["stopped", "closed", "failed"].includes(executor.state) ? "This execution has ended."
      : !data.executorLive || node.status !== "healthy" ? "Executor status is stale or unavailable."
      : executor.state === "unknown" ? "Execution state is unknown."
      : executor.state === "starting" ? "Waiting for the execution to start."
      : undefined;
    const section = (kind: string, heading: string, description: string) => {
      const output = el("section");
      output.dataset.keep = `source:${kind}`;
      output.dataset.keepChildren = "";
      output.dataset.sessionSource = kind;
      const h = el("h4", undefined, heading);
      h.dataset.keep = "h";
      const p = el("p", "mc-muted", description);
      p.dataset.keep = "desc";
      output.append(h, p);
      sources.appendChild(output);
      return output;
    };

    const watch = cb.onWatchLive;
    const liveUnavailable = executorUnavailable ??
      (!store.capabilities.includes("live_view") || !watch ? "Live rows are not advertised for this connection." : undefined);
    const live = section("live", "Live executor rows",
      liveUnavailable ?? "Live activity from this execution. Open to check source access.");
    if (executor && watch && !liveUnavailable) {
      const button = el("button", "mc-btn", "Watch live");
      button.dataset.keep = "watch-btn";
      button.type = "button";
      button.addEventListener("click", () => watch(node.node, executor.session_id, executor.generation));
      live.appendChild(button);
      const rows = cb.renderLiveRows?.(node.node, executor.session_id, executor.generation);
      if (rows) {
        rows.dataset.keep = "live-rows";
        live.appendChild(rows);
      }
    }

    const isExisting = !executor && descriptor?.kind === "instance";
    const paneUnavailable = isExisting
      ? existingPaneUnavailableReason({
          executorLive: data.executorLive,
          hasPaneNode: cb.paneNodes.has(node.node),
          policyEnabled: cb.existingPanePolicy?.enabled,
          hasToggle: !!cb.onTogglePane,
        })
      : (executorUnavailable ??
          (executor?.backend !== "tmux" ? "This execution has no tmux pane."
            : !cb.onTogglePane ? "Pane access is not advertised for this node." : undefined));
    const paneHeading = isExisting ? "Herdr pane (unmanaged)" : paneUnavailable ? "Pane snapshot" : "Pane";
    const paneSummary = paneUnavailable ??
      (isExisting
        ? "Not managed: no restart, exit status, compaction, or approvals."
        : "Read-only view of the selected tmux pane.");
    const pane = section("pane", paneHeading, paneSummary);
    if (isExisting && cb.existingPanePolicy && cb.onExistingPaneSet) {
      const policy = cb.existingPanePolicy;
      const unlockedText = policy.unlocked_by === "this_session"
        ? "Enabled by: this session."
        : policy.unlocked_by === "all_sessions"
        ? "Enabled by: all sessions on this host."
        : "Disabled by default.";
      pane.appendChild(el("p", "mc-muted", unlockedText));
      const controls = el("div", "mc-actions");
      const allBtn = el("button", "mc-btn mc-btn-small", policy.all_enabled ? "All sessions: On" : "All sessions: Off");
      allBtn.type = "button";
      allBtn.addEventListener("click", () => cb.onExistingPaneSet?.setAll(!policy.all_enabled));
      controls.appendChild(allBtn);
      const currentMode: "on" | "off" | "unset" =
        policy.session_override === "on" ? "on" : policy.session_override === "off" ? "off" : "unset";
      for (const [mode, label] of [
        ["on", "This session: On"],
        ["off", "This session: Off"],
        ["unset", "This session: Default"],
      ] as const) {
        const btn = el(
          "button",
          mode === currentMode ? "mc-btn mc-btn-small mc-btn-active" : "mc-btn mc-btn-small",
          label,
        );
        btn.type = "button";
        btn.setAttribute("aria-pressed", String(mode === currentMode));
        btn.addEventListener("click", () => cb.onExistingPaneSet?.setSession(mode));
        controls.appendChild(btn);
      }
      pane.appendChild(controls);
    }
    if (isExisting && cb.existingPanePolicyError) {
      pane.appendChild(el("p", "mc-muted", cb.existingPanePolicyError));
    }
    if (cb.onTogglePane && !paneUnavailable) {
      const actions = el("div", "mc-actions");
      const button = el("button", "mc-btn", cb.pane ? "Close pane" : "Watch pane");
      button.dataset.keep = "pane-btn";
      button.type = "button";
      button.setAttribute("data-pane-toggle", "");
      button.setAttribute("aria-expanded", String(Boolean(cb.pane)));
      button.addEventListener("click", cb.onTogglePane);
      actions.appendChild(button);
      if (isExisting && cb.onExistingStop) {
        const stopBtn = el("button", "mc-btn", "Stop");
        stopBtn.type = "button";
        stopBtn.setAttribute("data-existing-stop", "");
        stopBtn.disabled = cb.existingStop?.stage === "pending";
        stopBtn.addEventListener("click", cb.onExistingStop.request);
        actions.appendChild(stopBtn);
      }
      pane.appendChild(actions);
      if (isExisting && cb.existingStop) {
        const stopBox = el("div", "mc-note");
        stopBox.appendChild(el("p", "mc-muted", cb.existingStop.message));
        if (cb.existingStop.stage === "confirm" && cb.existingStop.confirm && cb.onExistingStop) {
          const confirmRow = el("div", "mc-actions");
          const confirmBtn = el("button", "mc-btn mc-btn-danger", "Confirm stop");
          confirmBtn.type = "button";
          confirmBtn.setAttribute("data-existing-stop-confirm", "");
          confirmBtn.addEventListener("click", cb.onExistingStop.confirm);
          const cancelBtn = el("button", "mc-btn", "Cancel");
          cancelBtn.type = "button";
          cancelBtn.addEventListener("click", cb.onExistingStop.cancel);
          confirmRow.append(confirmBtn, cancelBtn);
          stopBox.appendChild(confirmRow);
        } else if ((cb.existingStop.stage === "uncertain" || cb.existingStop.stage === "pending") && cb.onExistingStop) {
          const checkBtn = el("button", "mc-btn mc-btn-small", "Check result");
          checkBtn.type = "button";
          checkBtn.addEventListener("click", cb.onExistingStop.check);
          stopBox.appendChild(checkBtn);
        }
        pane.appendChild(stopBox);
      }
      if (cb.pane && !cb.pane.unavailable) {
        const note = el("p", "mc-muted", "Refreshes about every 5 seconds while open.");
        note.dataset.keep = "pane-note";
        pane.appendChild(note);
      }
      if (cb.pane?.snapshot) {
        pane.appendChild(renderPaneSnapshot(cb.pane.snapshot));
      } else if (cb.pane) {
        const status = el("p", "mc-muted", cb.pane.unavailable
          ? (cb.pane.unavailableReason ?? "Pane unavailable.")
          : "Loading pane…");
        status.dataset.keep = "pane-status";
        status.setAttribute("role", "status");
        pane.appendChild(status);
      }
    }

    const transcriptUnavailable = !descriptor || descriptor.kind !== "instance" ||
        !["codex", "claude", "agy"].includes(descriptor.harness)
      ? "No supported transcript is associated with this session."
      : descriptor.state !== "registered" ? "Waiting for a registered session."
      : node.status !== "healthy" ? "Node status is stale or unavailable."
      : !cb.harness ? "Transcript access is not advertised for this connection." : undefined;
    const transcript = section("transcript", "Harness history",
      transcriptUnavailable ?? "Recorded transcript. Each page is requested from its node.");
    if (cb.harness && !transcriptUnavailable) transcript.appendChild(renderHarnessTranscript(cb.harness));
    return sources;
  }

  private renderAttachCommand(command: string): HTMLElement {
    const section = el("section");
    section.appendChild(el("h3", undefined, "Attach to tmux"));
    section.appendChild(el("pre", "mc-command-review", command));
    section.appendChild(el("p", "mc-muted", "Run this command in a shell as the executor's user on this host."));
    const copy = el("button", "mc-btn mc-btn-small", "Copy attach command");
    copy.type = "button";
    const status = el("span");
    status.setAttribute("role", "status");
    copy.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(command);
        status.textContent = "Copied";
      } catch {
        status.textContent = "Could not copy. Select the command to copy it.";
      }
    });
    section.append(copy, status);
    return section;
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

    if (store.live && store.live.node === nv.node) {
      panel.appendChild(this.renderLive(store.live, cb));
    }

    if (nv.history_hidden) {
      panel.appendChild(el("p", "mc-muted", "History masked."));
      return panel;
    }

    if (nv.endpoints.length > 0) {
      panel.appendChild(el("p", "mc-muted",
        "Sessions listed only as bus endpoints are not executor-managed. Mission Control can observe them. Launch and Stop apply to executor sessions."));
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

    panel.appendChild(this.renderExecutorSessions(store, nv.node, serverNowMs, cb));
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
    if (this.viewer) {
      box.appendChild(el("p", "mc-muted", "Executor controls require an owner session."));
      return box;
    }
    const ev = store.executors.get(nodeName);
    if (!ev) {
      const rejection = store.executorRejections.get(nodeName);
      const reason = !store.capabilities.includes("executor") || rejection === "not_found_or_denied"
        ? "No executor on this node in the current view."
        : rejection
          ? `Executor view unavailable: ${rejection}`
          : cb.expandedNodes.has(nodeName)
            ? "Executor view is not ready."
            : "Expand this node in the fleet tree to load its executor sessions.";
      box.appendChild(el("p", "mc-muted", reason));
      return box;
    }
    if (ev.available.state === "unreachable") {
      box.appendChild(el("p", "mc-muted", ev.sessions.length
        ? "Executor unreachable (showing stale rows)."
        : "Executor unreachable. The executor view is not ready."));
    } else if (ev.available.state === "refused") {
      const code = ev.available.code;
      const label = ["malformed_frame", "attestation_unavailable", "attestation_binding", "unattested"].includes(code)
        ? "Executor not in owner-trust or bridge mode."
        : `Executor refused: ${code}`;
      box.appendChild(el("p", "mc-muted", label));
    }
    const canDispatch = !this.viewer && executorCommandEnabled(store, nodeName, "dispatch");
    const canCompact = !this.viewer && executorCommandEnabled(store, nodeName, "compact");
    const canStop = !this.viewer && executorCommandEnabled(store, nodeName, "stop");
    if (!this.viewer && cb.command?.request.target.node === nodeName) {
      const canCommit = cb.command.request.verb === "dispatch" ? canDispatch
        : cb.command.request.verb === "stop" ? canStop
        : executorCommandEnabled(store, nodeName, cb.command.request.verb);
      box.appendChild(this.renderCommand(cb.command, canCommit, serverNowMs, cb));
    }
    if (canDispatch && ev.templates.length > 0) {
      box.appendChild(this.renderLaunchForm(ev, cb));
    } else if (ev.available.state === "ok") {
      const reason = !store.capabilities.includes("commands")
        ? "Executor commands are disabled for this connection."
        : !store.selectedExecutorSub || !store.subs.get(store.selectedExecutorSub)?.synced
          ? "Executor view is not ready."
          : !canDispatch
            ? "Launch is unavailable for this executor view."
            : "No executor launch templates are available.";
      box.appendChild(el("p", "mc-muted", reason));
    }
    if (ev.sessions.length === 0) {
      box.appendChild(el("p", "mc-muted", "No executor sessions."));
      return box;
    }

    const table = el("table", "mc-table");
    table.setAttribute("data-executor-sessions", nodeName);
    const thead = el("thead");
    const hr = el("tr");
    const columns = ["Team", "Harness", "Repository", "Base", "Session / Gen", "State", "Attention", "Bus", "Changed"];
    if (canStop || canCompact) columns.push("Actions");
    if (canWatchLive) columns.push("Live");
    for (const c of columns) {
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
      let stateText: string = row.state === "stopped" ? "Stopped" : row.state;
      if (row.pre_launch_failure) stateText += ` (${row.pre_launch_failure})`;
      if (row.exit_code !== undefined) stateText += ` (exit ${row.exit_code})`;
      if (row.close_fallback === "stop") stateText += " (close fell back to stop)";
      tr.appendChild(el("td", "mc-mono", stateText));

      const attTd = el("td");
      let attLabel: string;
      switch (row.attention.state) {
        case "awaiting_approval":
          attLabel = "awaiting approval ▲ (review on executor approval channel)";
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
      const blockedLabel = formatAttentionBlocked(row.attention.blocked);
      if (blockedLabel) {
        attTd.appendChild(el("div", undefined, blockedLabel));
      }
      if (row.attention.not_supported.length > 0) {
        attTd.appendChild(
          el("div", "mc-muted", `not_supported: ${row.attention.not_supported.join(", ")}`),
        );
      }
      tr.appendChild(attTd);

      const readyText = busConnection(row);
      tr.appendChild(el("td", "mc-mono", readyText));
      tr.appendChild(el("td", "mc-mono", formatAgeMs(serverNowMs - row.observed_at)));
      if (canStop || canCompact) {
        const actions = el("td");
        const compact = row.compact;
        if (canCompact && compact && row.state === "background" && row.ready_for_work && !row.turn_id) {
          const button = el("button", "mc-btn", "Compact");
          button.type = "button";
          button.disabled = cb.command !== null;
          button.addEventListener("click", () => cb.onPrepare({verb: "compact", target: {
            node: nodeName, selector: {kind: "execution", session_id: row.session_id, generation: row.generation},
          }, params: compact}));
          actions.appendChild(button);
        }
        if (canStop && !["stopped", "closed", "failed"].includes(row.state) && row.pre_launch_failure === undefined) {
          const stop = el("button", "mc-btn", "Stop");
          stop.type = "button";
          if (row.backend === "tmux") stop.title = "Ask the TUI to quit, then stop it if it does not exit.";
          stop.disabled = cb.command !== null;
          stop.setAttribute("aria-label", `Stop ${row.session_id} generation ${row.generation}`);
          stop.addEventListener("click", () => cb.onPrepare({
            verb: "stop",
            target: { node: nodeName, selector: { kind: "execution", session_id: row.session_id, generation: row.generation } },
            params: {},
          }));
          actions.appendChild(stop);
        }
        tr.appendChild(actions);
      }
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

  private renderLaunchForm(view: ExecutorView, cb: RenderCallbacks): HTMLElement {
    const form = el("form", "mc-command");
    form.setAttribute("aria-label", "Prepare launch");
    const fields = el("fieldset");
    fields.disabled = cb.command !== null;
    fields.appendChild(el("legend", undefined, "Launch a teammate"));

    const template = el("select");
    template.required = true;
    template.dataset.executorField = "team";
    const placeholder = el("option", undefined, "Select a template");
    placeholder.value = "";
    template.appendChild(placeholder);
    const harnessNames = new Map([
      ["codex", "Codex"], ["claude", "Claude"], ["agy", "Antigravity"], ["demo", "Demo"],
    ]);
    const blocked = (item: ExecutorView["templates"][number]) =>
      item.profile_mode !== "safe" && view.allow_unsafe_launch !== true;
    const groups = new Map<string, HTMLOptGroupElement>();
    const mode = (profile: string) => {
      if (profile === "unsafe") return "Full access";
      if (profile === "safe") return "Prompting";
      return "Mode unknown";
    };
    for (const item of view.templates) {
      const harness = harnessNames.get(item.harness) ?? item.harness;
      let group = groups.get(item.harness);
      if (!group) {
        group = el("optgroup");
        group.label = harness;
        groups.set(item.harness, group);
        template.appendChild(group);
      }
      const option = el("option", undefined,
        `${item.team_id} · ${harness} · ${mode(item.profile_mode)} · ${item.backend ?? "headless"} · ${item.model.provider}/${item.model.name} · ${item.repo_identity}`);
      option.value = item.team_id;
      option.disabled = blocked(item);
      group.appendChild(option);
    }
    const selectedTemplate = () => view.templates.find((item) => item.team_id === template.value);
    template.value = view.templates.some((item) => item.team_id === cb.launchDraft.team && !blocked(item))
      ? cb.launchDraft.team
      : view.templates.find((item) => mode(item.profile_mode) === "Prompting")?.team_id ?? "";

    const warning = el("p");
    warning.id = "mc-launch-mode-warning";
    warning.setAttribute("aria-live", "polite");
    template.setAttribute("aria-describedby", warning.id);
    const updateWarning = () => {
      const profile = selectedTemplate()?.profile_mode;
      warning.textContent = profile === "unsafe"
        ? "Full access runs without approval prompts."
        : profile !== undefined && profile !== "safe"
          ? "Approval mode is unknown. This template may run without approval prompts."
          : view.templates.some(blocked) ? "Full-access templates require the launch_unsafe permission." : "";
    };
    updateWarning();
    template.addEventListener("input", updateWarning);

    const base = el("input");
    base.type = "text";
    base.pattern = "[a-f0-9]{40}|[a-f0-9]{64}";
    base.maxLength = 64;
    base.spellcheck = false;
    base.value = cb.launchDraft.base;
    base.dataset.executorField = "base";

    const brief = el("textarea");
    brief.required = true;
    brief.rows = 4;
    brief.value = cb.launchDraft.brief;
    brief.dataset.executorField = "brief";
    const draft = () => cb.onDraft({ team: template.value, base: base.value, brief: brief.value });
    for (const [text, field] of [["Template", template], ["Base revision (optional)", base], ["Brief", brief]] as const) {
      const label = el("label", undefined, text);
      label.appendChild(field);
      fields.appendChild(label);
      if (field === template) fields.appendChild(warning);
      field.addEventListener("input", draft);
    }
    const prepare = el("button", "mc-btn", "Review launch");
    prepare.type = "submit";
    fields.appendChild(prepare);
    form.appendChild(fields);
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      const selected = selectedTemplate();
      if (!selected || blocked(selected) || !form.reportValidity()) return;
      cb.onPrepare({
        verb: "dispatch",
        target: { node: view.node, selector: { kind: "team", team_id: selected.team_id } },
        params: { brief: brief.value, harness: selected.harness, ...(base.value ? { base_revision: base.value } : {}) },
      });
    });
    return form;
  }

  private renderCommand(command: CommandState, canCommit: boolean, serverNowMs: number, cb: RenderCallbacks): HTMLElement {
    const box = el("section", "mc-command");
    const verb = command.request.verb === "compact" ? "Compact" : command.request.verb === "dispatch" ? "Launch" : command.request.verb === "interrupt" ? "Interrupt" : command.request.verb === "replace" ? "Restart" : "Stop";
    box.setAttribute("aria-label", `${verb} command`);
    if (command.stage === "preparing" || command.stage === "committing") {
      box.appendChild(el("p", undefined, command.stage === "preparing" ? "Preparing command…" : "Waiting for receipt…"));
    } else if (command.stage === "review") {
      box.appendChild(el("h5", undefined, `Review ${verb.toLowerCase()}`));
      if (command.request.verb === "compact") box.appendChild(el("p", undefined, "May lose detail and cost quota. Complete any required human approval separately."));
      box.appendChild(el("pre", "mc-command-review", reviewText(command.prepared.presentation)));
      const confirm = el("button", "mc-btn", `Confirm ${verb.toLowerCase()}`);
      confirm.type = "button";
      confirm.dataset.executorField = "confirm";
      confirm.disabled = !canCommit || serverNowMs >= command.prepared.expires_at;
      confirm.addEventListener("click", cb.onCommit);
      box.appendChild(confirm);
      if (confirm.disabled) {
        box.appendChild(el("p", "mc-muted", "This review has expired or the executor is unavailable."));
      }
    } else if (command.stage === "receipt") {
      box.appendChild(el("h5", undefined, "Command receipt"));
      if (command.receipt.transport_phase === "connecting") {
        box.appendChild(el("p", undefined, "Waiting for the executor"));
      } else if (command.receipt.outcome === "effect_unknown" || nativeSubmission(command.receipt) === "unknown") {
        const warning = el("p", "mc-warn", `${verb} outcome is unknown (executor didn't confirm); request ${command.requestId}.`);
        warning.setAttribute("role", "alert");
        box.appendChild(warning);
      } else if (nativeSubmission(command.receipt) === "not_written") {
        box.appendChild(el("p", "mc-warn", NOT_WRITTEN));
      } else if (command.request.verb === "interrupt" && command.receipt.outcome === "admitted") {
        // Admission is not the cancellation; the executor scope reports what became of it.
        box.appendChild(el("p", undefined, "Cancel requested"));
      }
      box.appendChild(el("pre", "mc-command-review", reviewText(command.receipt)));
    } else {
      box.appendChild(el("p", undefined, command.message));
      box.appendChild(el("code", undefined, command.requestId));
    }
    if (command.stage !== "committing") {
      const dismiss = el("button", "mc-btn", command.stage === "review" ? "Cancel review" : "Dismiss command");
      dismiss.type = "button";
      dismiss.addEventListener("click", cb.onDismissCommand);
      box.appendChild(dismiss);
    }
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
