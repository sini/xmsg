import { ATTENTION_CAPABILITIES } from "./attention_schema.ts";
import { accountLifecycle, nextReturn } from "./account.ts";
import { ExecutorRetry } from "./executor-retry.ts";
import { probeUpgradeAuth, SessionClient } from "./session-client.ts";
import { isTransientClientError, isTransientLiveGap, reconnectDelay } from "./socket-retry.ts";
import { harnessRowTop, prependHarnessPage, retryableHarnessPageError, transcriptPageTarget } from "./harness-pages.ts";
import { PublicOverridePanel } from "./public-override.ts";
import {
  endpointSelection as agentSelection,
  executorSelection,
  applyExistingStopError,
  applyExistingStopResult,
  mergeExistingPanePolicy,
  paneErrorReason,
  recordExistingPolicyError,
  sessionPanel,
  type ExistingPanePolicyState,
  type ExistingStopViewState,
  type TreeSelection,
} from "./session-panel.ts";
import { newCommandRequestId, approvalDecisionKey, choiceAnswers, choiceKey, choiceSubmitReady, executorCommandEnabled, reviewMatches } from "./commands.ts";
import type { ChoiceUi, CommandState, ExecutorCommand, LaunchDraft } from "./commands.ts";
import type { LegacyTextTarget } from "./projection.ts";
import { TextReadRetry } from "./text-read.ts";
import { bodyTextKey, exactReplyKey, legacyTextRequest, readScopeAllows, RosterStore, transcriptKey } from "./projection.ts";
import { DecodeError, utf8ByteLength } from "./protocol.ts";
import type { ExecutorSessionRow, HarnessPage, ReadContinuity, ServerMessage, TextItem, RecipientReceipt } from "./protocol.ts";
import type { ExistingPaneServerMessage } from "./existing-pane-protocol.ts";
import "./existing-pane-protocol.ts";
import { RosterRenderer } from "./render.ts";
import type { Agent, SendView } from "./conversations.ts";
import { executorTargets, hostGroup } from "./tree.ts";
import { parseLiveHash, formatRoute, parseRoute, type Route, type RouteSelection, type View } from "./route.ts";

const PANE_REFRESH_MS = 5_000;
/** Message text is read without a click, a few reads at a time; the server allows 30 a minute per sign-in. */
const TEXT_IN_FLIGHT = 3;
const TEXT_BACKOFF_MS = 15_000;
/** A text_batch names at most one page of rows, and stays well inside the 16 KiB client frame. */
const TEXT_BATCH_ROWS = 100;
const TEXT_BATCH_BYTES = 12 * 1024;

/** `#live/<node>/<session_id>/<generation>` */
const REQUEST_OUTCOME_BUDGET_MS = 120_000;

function sendKey(node: string, id: string): string {
  return `${node}\u0000${id}`;
}

function sameApprovalFields(echo: unknown, shown: object | undefined): boolean {
  if (shown === undefined) return echo === undefined;
  if (typeof echo !== "object" || echo === null || Array.isArray(echo)) return false;
  const fields = Object.entries(shown);
  return Object.keys(echo).length === fields.length &&
    fields.every(([name, value]) => Object.hasOwn(echo, name) && (echo as Record<string, unknown>)[name] === value);
}

class MissionControlClient {
  private readonly store = new RosterStore();
  private readonly renderer: RosterRenderer;
  private readonly viewer: boolean;
  private readonly publicOverride: PublicOverridePanel | null;
  private readonly session = new SessionClient();
  private maxClientMessageBytes = 16_384;
  private uiTickTimer: number | null = null;
  private get ws(): WebSocket | null { return this.session.ws; }
  private set ws(ws: WebSocket | null) { this.session.ws = ws; }
  private get nextId(): number { return this.session.nextId; }
  private set nextId(id: number) { this.session.nextId = id; }
  private pointerDown = false;
  private openedThisAttempt = false;
  private readmit4403Active = false;
  private command: CommandState | null = null;
  private pendingLaunch: {
    requestId: string;
    node: string;
    execution?: { id: string; generation: number };
  } | null = null;
  private launchDraft: LaunchDraft = { team: "", base: "", brief: "" };
  private view: View;
  /** The selected conversation thread; exclusive with treeSelection. */
  private thread: string | null = null;
  /** A route read before the fleet snapshot arrived; applied once the nodes it names are known. */
  private pendingRoute: Route | null = null;
  /** The hash this client last read or wrote; any other route in the URL is a pending user navigation. */
  private routeHash = "";
  private readonly executorRetry = new ExecutorRetry();
  private readonly executorSubs = new Map<string, string>();
  private readonly pendingSubscriptions = new Map<number, string>();
  private readonly pendingLegacyText = new Map<number, LegacyTextTarget>();
  private readonly pendingTranscripts = new Map<number, string>();
  private readonly pendingMessageBodies = new Map<number, string>();
  private textReads = new TextReadRetry();
  private textBackoffUntil = 0;
  /** The text_batch in flight: its id, its rows' keys, and the reply seqs still unanswered per message. */
  private textBatch: { id: number; bodies: Set<string>; replies: Set<string> } | null = null;
  private textRender: number | null = null;
  private textTimer: number | null = null;
  /** Set from a connection's open or a grant-scoped clear until a hello (and continuity_ready) admits the grant: no text is read meanwhile. */
  private textHalted = false;
  private continuityPending = false;
  private readonly expandedNodes = new Set<string>();
  private readonly hiddenHosts = new Set<string>();
  private subscriptionLimit = 16;
  private treeSelection: TreeSelection | null = null;
  private harnessView: {
    node: string;
    session: string;
    key: string;
    pending?: number;
    page?: HarnessPage;
    error?: string;
    expanded: Set<number>;
  } | null = null;
  private offeredLive = false;
  /** The capabilities the last hello granted, across reconnects; a narrower hello is an authority drop. */
  private grantedCapabilities: string[] = [];
  private confirmedReadScope?: ReadContinuity;
  private helloReadScope?: ReadContinuity;
  private readonly paneNodes = new Set<string>();
  private pane: {
    key: string;
    nextAt: number;
    requestId?: number;
    snapshot?: { text: string; truncated: boolean };
    unavailable?: boolean;
    unavailableReason?: string;
    unlockedBy?: string;
  } | null = null;
  private existingPanePolicy: ExistingPanePolicyState | null = null;
  private existingPolicyRequestKey: string | null = null;
  private existingPolicyInFlight: { id: number; key: string; kind: "get" | "set" } | null = null;
  private existingPolicyRetryAt = 0;
  private existingPanePolicyError: string | null = null;
  private readonly existingStops = new Map<string, ExistingStopViewState>();
  private readonly existingStopInFlight = new Map<number, { key: string; kind: "stop" | "lookup" }>();
  private readonly existingStopTimers = new Map<string, number>();
  private readonly existingStopAttempts = new Map<string, number>();
  // A retired panel still occupies the request slot until its response arrives.
  private paneInFlight: number | null = null;
  private readonly pendingCommands = new Map<
    number,
    { key: string; requestId: string; choice: "approve" | "deny" } & (
      | { phase: "prepare"; target: { node: string; sessionId: string; generation: number; approvalRef: string;
        toolLabel: string; expiresAt: number; action: NonNullable<ExecutorSessionRow["attention"]["pending_approval"]>["action"];
        binding: ExecutorSessionRow["binding"] } }
      | { phase: "commit" | "lookup" }
    )
  >();
  /** Browser sends by conversation, and the frames and requests that belong to them. */
  private readonly sends = new Map<string, SendView & {
    requestId: string; committed: boolean; stateEpoch: string; incarnation: number;
  }>();
  private readonly sendPolls = new Map<string, number>();
  private sendPrincipal?: string;
  private readonly pendingSends = new Map<number, string>();
  private readonly sendByRequest = new Map<string, string>();
  private readonly pendingByRequestId = new Map<
    string,
    { key: string; choice: "approve" | "deny" }
  >();
  /** Requests answers to typed choices, and the frames and requests that belong to them. */
  private readonly choices = new Map<string, ChoiceUi>();
  private readonly choiceFrames = new Map<number, string>();
  private readonly choiceRequests = new Map<string, string>();
  private readonly requestBudgets = new Map<string, { deadline: number; timer: number }>();
  private requestLookupTimer?: number;
  private requestLookupDelay = 2_000;
  private liveDeadlineTimer?: number;
  private liveRetryTimer?: number;
  private liveAttempt = 0;

  private readonly liveRoot: HTMLElement;

  constructor(liveRoot: HTMLElement, ssrRoot: HTMLElement | null) {
    this.liveRoot = liveRoot;
    this.viewer = liveRoot.dataset.viewer === "true";
    this.view = this.viewer ? "roster" : "conversations";
    this.renderer = new RosterRenderer(liveRoot, ssrRoot);
    const csrf = document.querySelector<HTMLInputElement>('form[action="/logout"] input[name="csrf"]')?.value;
    this.publicOverride = !this.viewer && liveRoot.dataset.publicOverrideOwner === "true" && csrf
      ? new PublicOverridePanel(csrf, () => this.renderNow())
      : null;
  }

  start(): void {
    this.readRoute();
    window.addEventListener("hashchange", () => {
      this.readRoute();
      this.followHash();
    });
    document.addEventListener("visibilitychange", () => this.renderNow());
    accountLifecycle(this.liveRoot, () => {
      const socket = this.ws;
      this.ws = null;
      socket?.close();
      this.stopForReauth();
    });
    window.addEventListener("pagehide", () => {
      this.pane = null;
      this.harnessView = null;
      this.renderNow();
    });
    this.renderNow();
    this.connect();
    // A drag-select spans ticks, and a re-render mid-drag ends it: the tick waits for the release.
    window.addEventListener("pointerdown", () => { this.pointerDown = true; }, true);
    for (const t of ["pointerup", "pointercancel"]) window.addEventListener(t, () => { this.pointerDown = false; }, true);
    this.uiTickTimer = window.setInterval(() => {
      if (!this.pointerDown) this.renderNow();
    }, 1000);
  }

  private routeSelection(): RouteSelection | null {
    if (this.thread !== null) return { kind: "thread", thread: this.thread };
    const node = this.store.selectedNode;
    const sel = this.treeSelection;
    if (!node || !sel || sel.kind === "node") return null;
    return sel.kind === "endpoint"
      ? { kind: "agent", node, id: sel.id }
      : { kind: "session", node, session: sel.id, generation: sel.generation };
  }

  /** The view and selection follow the URL; `#live/...` keeps its own meaning and opens the Fleet view. */
  private readRoute(): void {
    this.routeHash = window.location.hash;
    if (parseLiveHash(window.location.hash)) {
      this.view = "roster";
      return;
    }
    const route = parseRoute(window.location.hash);
    if (!route) return;
    const allowed: View[] = this.viewer ? ["roster", "workspace", "requests"] : ["conversations", "workspace", "roster", "channel", "graph", "requests"];
    if (allowed.includes(route.view)) this.view = route.view;
    this.pendingRoute = route;
    this.applyPendingRoute();
  }

  private applyPendingRoute(): void {
    const route = this.pendingRoute;
    if (!route || !this.store.subs.get("fleet")?.synced) return;
    this.pendingRoute = null;
    const s = route.selection;
    this.syncExecutorSubs();
    if (!s) return;
    if (s.kind === "thread") {
      if (this.viewer) return;
      this.thread = s.thread;
      this.treeSelection = null;
      this.selectNode(null);
      return;
    }
    if (!this.store.nodes.has(s.node)) return;
    this.thread = null;
    this.hiddenHosts.delete(hostGroup(s.node).key);
    this.expandedNodes.add(s.node);
    this.treeSelection = s.kind === "agent" ? agentSelection(s.node, s.id) : executorSelection(s.node, s.session, s.generation);
    this.selectNode(s.node);
  }

  private writeRoute(): void {
    if (parseLiveHash(window.location.hash) || this.pendingRoute) return;
    if (window.location.hash !== this.routeHash && parseRoute(window.location.hash)) return;
    const hash = formatRoute({ view: this.view, selection: this.routeSelection() });
    if (window.location.hash !== hash) history.replaceState(history.state, "", hash);
    this.routeHash = hash;
  }

  private renderNow(): void {
    this.renderer.view = this.view;
    this.writeRoute();
    if (this.publicOverride) {
      const node = this.store.selectedNode;
      const selected = this.treeSelection;
      const endpoint = node && selected && this.view === "roster" && !this.store.stoppedAuth &&
        this.ws?.readyState === WebSocket.OPEN &&
        sessionPanel(this.store, node, selected, false)?.endpoint?.descriptor;
      const suffix = `@${node}`;
      this.publicOverride.select(node && selected && endpoint && endpoint.kind === "instance" &&
        endpoint.id.endsWith(suffix) ? {
          node, session_id: endpoint.id.slice(0, -suffix.length), selection: selected.key,
        } : null);
    }
    const paneTarget = this.paneTarget();
    this.refreshPane(paneTarget);
    const target = this.harnessTarget();
    if (this.harnessView && (!target || this.harnessView.key !== target.key ||
        this.harnessView.node !== target.node || this.harnessView.session !== target.session)) this.harnessView = null;
    const oldHarness = this.liveRoot.querySelector<HTMLElement>("[data-harness-scroll]");
    const oldRow = oldHarness?.querySelector<HTMLElement>("[data-harness-row]");
    const row = Number(oldRow?.dataset.harnessRow);
    const top = oldHarness && oldRow && harnessRowTop(oldHarness, row);
    this.renderer.render(this.store, Date.now(), {
      onSelectNode: (nodeName) => {
        this.pendingLaunch = null;
        this.thread = null;
        if (nodeName) {
          this.hiddenHosts.delete(hostGroup(nodeName).key);
          this.expandedNodes.add(nodeName);
        }
        this.treeSelection = null;
        this.selectNode(nodeName);
      },
      expandedNodes: this.expandedNodes,
      hiddenHosts: this.hiddenHosts,
      treeSelection: this.treeSelection,
      onToggleHost: (key) => {
        if (!this.hiddenHosts.delete(key)) this.hiddenHosts.add(key);
        this.syncExecutorSubs();
        this.renderNow();
      },
      onToggleNode: (name) => {
        if (!this.expandedNodes.delete(name)) this.expandedNodes.add(name);
        this.syncExecutorSubs();
        this.renderNow();
      },
      onSelectTree: (node, selection) => {
        if (selection.kind !== "node" && !sessionPanel(this.store, node, selection, this.viewer)) return;
        this.pendingLaunch = null;
        this.thread = null;
        if (selection.kind === "node") {
          if (!this.expandedNodes.delete(node)) this.expandedNodes.add(node);
        } else {
          this.hiddenHosts.delete(hostGroup(node).key);
          this.expandedNodes.add(node);
        }
        this.treeSelection = selection;
        this.selectNode(node);
      },
      onReconnect: () => this.manualReconnect(),
      command: this.command,
      launchDraft: this.launchDraft,
      onDraft: (draft) => { this.launchDraft = draft; },
      onPrepare: (request) => this.prepareCommand(request),
      onCommit: () => this.commitCommand(),
      onDismissCommand: () => {
        this.command = null;
        this.renderNow();
      },
      onSelectView: (view) => {
        if (view !== "roster") this.pendingLaunch = null;
        this.view = view;
        this.syncExecutorSubs();
        this.renderNow();
      },
      routeSelection: this.routeSelection(),
      onSelectThread: (key) => {
        this.pendingLaunch = null;
        this.thread = key;
        this.treeSelection = null;
        this.selectNode(null);
        this.renderNow();
      },
      onClearSelection: () => {
        this.thread = null;
        this.treeSelection = null;
        this.selectNode(null);
        this.renderNow();
      },
      paneNodes: this.paneNodes,
      harness: target ? {
        view: this.harnessView,
        toggle: () => {
          if (this.harnessView) {
            this.harnessView = null;
            this.renderNow();
          } else {
            this.harnessView = { ...target, expanded: new Set() };
            this.loadHarnessPage();
          }
        },
        next: (cursor) => this.loadHarnessPage(cursor),
      } : undefined,
      pane: this.pane,
      existingPanePolicy: this.existingPanePolicy,
      existingPanePolicyError: this.existingPanePolicyError,
      existingStop: (() => {
        if (paneTarget?.kind !== "existing") return null;
        const st = this.existingStops.get(paneTarget.key);
        return st ? { stage: st.stage, message: st.message, confirm: st.confirm } : null;
      })(),
      onExistingStop: paneTarget?.kind === "existing" ? {
        request: () => {
          this.clearExistingStopRetry(paneTarget.key);
          const msgId = this.nextId++;
          const requestId = newCommandRequestId();
          this.existingStops.set(paneTarget.key, {
            key: paneTarget.key,
            node: paneTarget.node,
            sessionId: paneTarget.session_id,
            requestId,
            stage: "pending",
            message: "Stopping agent…",
          });
          this.existingStopInFlight.set(msgId, { key: paneTarget.key, kind: "stop" });
          this.sendJson({
            v: 1, type: "existing_pane_stop", id: msgId,
            node: paneTarget.node, session_id: paneTarget.session_id, request_id: requestId,
          });
          this.renderNow();
        },
        confirm: () => {
          const cur = this.existingStops.get(paneTarget.key);
          if (!cur?.confirm) return;
          this.clearExistingStopRetry(paneTarget.key);
          const c = cur.confirm;
          const msgId = this.nextId++;
          const requestId = newCommandRequestId();
          this.existingStops.set(paneTarget.key, {
            key: paneTarget.key,
            node: paneTarget.node,
            sessionId: paneTarget.session_id,
            requestId,
            stage: "pending",
            message: "Stopping agent…",
          });
          this.existingStopInFlight.set(msgId, { key: paneTarget.key, kind: "stop" });
          this.sendJson({
            v: 1, type: "existing_pane_stop", id: msgId,
            node: paneTarget.node, session_id: paneTarget.session_id, request_id: requestId,
            confirmation: { pid: c.pid, start_time: c.start_time, expires_at: c.expires_at, token: c.token },
          });
          this.renderNow();
        },
        cancel: () => {
          this.clearExistingStopRetry(paneTarget.key);
          this.existingStops.delete(paneTarget.key);
          this.renderNow();
        },
        check: () => {
          const cur = this.existingStops.get(paneTarget.key);
          if (!cur) return;
          this.clearExistingStopRetry(paneTarget.key);
          this.sendExistingStopLookup(paneTarget.key, cur);
          this.renderNow();
        },
      } : undefined,
      onExistingPaneSet: paneTarget?.kind === "existing" ? {
        setAll: (enabled: boolean) => {
          const reqId = this.nextId++;
          this.existingPolicyInFlight = { id: reqId, key: paneTarget.key, kind: "set" };
          this.existingPanePolicyError = null;
          this.sendJson({
            v: 1, type: "existing_pane_policy_set", id: reqId,
            node: paneTarget.node, all: enabled,
          });
          if (!enabled && this.pane?.key === paneTarget.key && this.existingPanePolicy?.session_override !== "on") {
            this.pane = null;
          }
          this.renderNow();
        },
        setSession: (mode: "on" | "off" | "unset") => {
          const reqId = this.nextId++;
          this.existingPolicyInFlight = { id: reqId, key: paneTarget.key, kind: "set" };
          this.existingPanePolicyError = null;
          this.sendJson({
            v: 1, type: "existing_pane_policy_set", id: reqId,
            node: paneTarget.node, session_id: paneTarget.session_id, mode,
          });
          if (mode === "off" && this.pane?.key === paneTarget.key) {
            this.pane = null;
          }
          this.renderNow();
        },
      } : undefined,
      renderPublicOverride: () => this.publicOverride?.render(),
      onTogglePane: paneTarget ? () => {
        this.pane = this.pane ? null : { key: paneTarget.key, nextAt: 0 };
        this.renderNow();
      } : undefined,
      onStopLive: () => {
        window.location.hash = "";
      },
      onWatchLive: (nodeName, sessionId, generation) => {
        window.location.hash = `#live/${nodeName}/${sessionId}/${generation}`;
      },
      onDecideExecutor: (nodeName, sessionId, generation, choice, toolLabel, expiresAt, approvalRef) =>
        this.decideExecutorApproval(nodeName, sessionId, generation, choice, toolLabel, expiresAt, approvalRef),
      choices: this.choices,
      onCheckDecision: (requestId) => this.checkDecision(requestId),
      onChoice: this.viewer ? undefined : {
        open: (node, row) => this.openChoice(node, row),
        pick: (key, select, value, on) => this.pickChoice(key, select, value, on),
        submit: (key) => this.submitChoice(key),
        confirm: (key) => this.confirmChoice(key),
        check: (key) => this.checkChoice(key),
        dismiss: (key) => {
          if (this.choices.get(key)?.stage !== "committing") this.choices.delete(key);
          this.renderNow();
        },
      },
      onLoadHistory: () => {
        if (this.store.historyCursor) {
          this.requestHistoryPage(this.store.historyCursor);
        }
      },
      onJumpLatestHistory: () => {
        this.requestHistoryPage(undefined, true);
        this.renderNow();
      },
      hideProtectedText: this.continuityPending || this.textHalted,
      onLoadTranscript: (node, messageId, after) => this.requestTranscript(node, messageId, after),
      onLoadMessageBody: (node, messageId) => this.requestMessageBody(node, messageId),
      onContinueText: (node, messageId, seq, receipt) => {
        const target = { node, messageId, seq };
        if (!receipt && this.store.legacyTextState(target)?.error === "unsupported") {
          if (this.viewer || this.textHalted || !this.store.wsOpen) return;
          const id = this.nextId++;
          this.pendingLegacyText.set(id, target);
          this.store.startLegacyText(target);
          this.sendJson(legacyTextRequest(id, target));
          this.renderNow();
          return;
        }
        if (seq === undefined) this.store.messageBodies.delete(bodyTextKey(node, messageId, receipt));
        else this.store.exactReplies.delete(exactReplyKey(node, messageId, seq));
        this.renderNow();
      },
      sendState: (agent) => {
        const key = sendKey(agent.node, agent.id);
        return this.sendTargetCurrent(key) ? this.sends.get(key) : undefined;
      },
      onSend: (agent, text) => this.sendMessage(agent, text),
    });
    const harness = this.liveRoot.querySelector<HTMLElement>("[data-harness-scroll]");
    if (harness && this.harnessView?.page?.newest_first) {
      const moved = harnessRowTop(harness, row);
      harness.scrollTop = typeof top === "number" && moved !== undefined
        ? harness.scrollTop + moved - top : harness.scrollHeight;
      harness.dataset.harnessScrollTop = String(harness.scrollTop);
    }
    this.readText();
  }

  /**
   * Reads the text of rows the view marked `data-text-want`: rows on screen first, then the rest of an
   * open conversation, newest first in each, at most TEXT_IN_FLIGHT at a time. A row with any cached
   * state (text, loading or a failure) is not marked, so each row is read once per cache lifetime.
   */
  private readText(): void {
    if (this.viewer || this.textHalted || !this.store.wsOpen) return;
    const wait = Math.max(this.textBackoffUntil, this.textReads.backoffUntil) - Date.now();
    if (wait > 0) {
      this.textTimer ??= window.setTimeout(() => { this.textTimer = null; this.renderNow(); }, wait);
      return;
    }
    const wanted = Array.from(document.querySelectorAll<HTMLElement>("[data-text-want]")).reverse();
    const onScreen = (e: HTMLElement) => {
      const r = e.getBoundingClientRect();
      return r.height > 0 && r.bottom > 0 && r.top < window.innerHeight;
    };
    const order = [...wanted.filter(onScreen), ...wanted.filter((e) => !onScreen(e) && e.closest("[data-text-all]"))];
    if (this.store.capabilities.includes("text_batch")) {
      this.readTextBatch(order);
      return;
    }
    for (const e of order) {
      if (this.pendingMessageBodies.size + this.pendingTranscripts.size + this.pendingLegacyText.size >= TEXT_IN_FLIGHT) return;
      const { textWant, textNode, textMessage } = e.dataset;
      if (!textNode || !textMessage) continue;
      if (textWant === "body") this.requestMessageBody(textNode, textMessage, false);
      else this.requestTranscript(textNode, textMessage, undefined, false);
    }
  }

  /** One text_batch for the wanted rows, on screen first; the next page is read when it is done. */
  private readTextBatch(order: HTMLElement[]): void {
    if (this.textBatch) return;
    const caps = this.store.capabilities;
    const items: { node: string; message_id: string; seq?: number; receipt?: RecipientReceipt }[] = [];
    const seen = new Set<string>();
    const bodies = new Set<string>();
    const replies = new Set<string>();
    let bytes = 64;
    for (const e of order) {
      if (items.length >= TEXT_BATCH_ROWS) break;
      const { textWant, textNode, textMessage, textSeq, textReceipt } = e.dataset;
      if (!textNode || !textMessage) continue;
      const receipt: RecipientReceipt | undefined = textReceipt ? JSON.parse(textReceipt) : undefined;
      const key = bodyTextKey(textNode, textMessage, receipt);
      if (textWant === "body" ? !caps.includes("message_body") : !caps.includes("transcript")) continue;
      if (textWant !== "body" && textSeq === undefined) continue;
      const seq = textWant === "body" ? undefined : Number(textSeq);
      const item = seq === undefined ? { node: textNode, message_id: textMessage, receipt } : { node: textNode, message_id: textMessage, seq };
      const itemKey = `${key}\0${seq ?? ""}`;
      if (seen.has(itemKey)) continue;
      bytes += JSON.stringify(item).length + 1;
      if (bytes > TEXT_BATCH_BYTES) break;
      seen.add(itemKey);
      items.push(item);
      if (seq === undefined) bodies.add(key);
      else replies.add(exactReplyKey(textNode, textMessage, seq));
    }
    if (!items.length) return;
    const id = this.nextId++;
    for (const key of bodies) this.store.messageBodies.set(key, { loading: true });
    for (const key of replies) this.store.exactReplies.set(key, { loading: true });
    this.textBatch = { id, bodies, replies };
    this.textReads.watch(id, () => {
      if (this.textBatch?.id !== id) return;
      this.settleTextBatch("deferred");
      this.renderNow();
    });
    this.sendJson({ v: 1, type: "text_batch", id, items });
  }

  /** Ends the batch in flight and handles any missing item frames. */
  private settleTextBatch(code = "deferred"): void {
    const batch = this.textBatch;
    if (!batch) return;
    this.textBatch = null;
    this.textReads.finish(batch.id);
    for (const key of batch.bodies) this.settleTextKey(key, false, code);
    for (const key of batch.replies) this.settleTextKey(key, true, code);
  }

  private settleTextKey(key: string, reply: boolean, code: string): void {
    const states = reply ? this.store.exactReplies : this.store.messageBodies;
    if (!states.get(key)?.loading) return;
    if (this.textReads.retry(key, code)) states.delete(key);
    else states.set(key, { loading: false, error: code });
  }

  private receiveTextItem(msg: TextItem): void {
    const batch = this.textBatch;
    if (!batch || msg.re !== batch.id) return;
    const key = bodyTextKey(msg.node, msg.message_id, msg.receipt);
    const replyKey = msg.seq === undefined ? null : exactReplyKey(msg.node, msg.message_id, msg.seq);
    if (replyKey === null ? !batch.bodies.delete(key) : !batch.replies.delete(replyKey)) return;
    if (msg.code !== undefined) {
      this.settleTextKey(replyKey ?? key, replyKey !== null, msg.code);
    } else {
      this.textReads.settled(replyKey ?? key);
      this.store.applyTextItem(msg);
    }
    this.textRender ??= requestAnimationFrame(() => {
      this.textRender = null;
      this.renderNow();
    });
  }

  private harnessTarget(): { node: string; session: string; key: string } | null {
    const node = this.store.selectedNode;
    const selection = this.treeSelection;
    if (this.viewer || this.view !== "roster" || this.ws?.readyState !== WebSocket.OPEN ||
        this.store.stoppedAuth || document.visibilityState !== "visible" || !node || !selection ||
        this.store.nodes.get(node)?.status !== "healthy" ||
        !this.store.capabilities.includes("harness_transcript")) return null;
    const descriptor = sessionPanel(this.store, node, selection, false)?.endpoint?.descriptor;
    if (!descriptor) return null;
    const target = transcriptPageTarget(descriptor, node);
    return typeof target === "string" ? null : { node, session: target.session, key: selection.key };
  }

  private loadHarnessPage(cursor?: string): void {
    const view = this.harnessView;
    const target = this.harnessTarget();
    if (!view || !target || view.pending !== undefined || view.key !== target.key || view.node !== target.node ||
        view.session !== target.session || (cursor !== undefined && cursor !== view.page?.next_cursor)) return;
    view.pending = this.nextId++;
    if (!cursor || !view.page?.newest_first) {
      view.page = undefined;
      view.expanded.clear();
    }
    view.error = undefined;
    this.sendJson({
      v: 1,
      type: "harness_transcript",
      id: view.pending,
      node: target.node,
      session: target.session,
      cursor,
      ...(this.store.capabilities.includes("harness_transcript_tail") ? { tail_v1: true } : {}),
    });
    this.renderNow();
  }

  private receiveHarness(msg: ServerMessage): boolean {
    const view = this.harnessView;
    if (msg.type === "harness_transcript") {
      const target = this.harnessTarget();
      if (view && target && view.key === target.key && view.pending === msg.re && view.node === msg.node &&
          view.session === msg.session && target.node === msg.node && target.session === msg.session) {
        view.pending = undefined;
        view.page = prependHarnessPage(view.page, msg.page);
        this.renderNow();
      }
      return true;
    }
    if (msg.type !== "error") return false;
    if (msg.fatal || ["revoked", "policy_changed", "lease_expired", "unauthenticated"].includes(msg.code)) {
      if (view) {
        this.harnessView = null;
        this.renderNow();
      }
      return false;
    }
    if (view && view.pending !== undefined && view.pending === msg.re) {
      view.pending = undefined;
      view.error = msg.code;
      if (!retryableHarnessPageError(msg.code)) view.page = undefined;
      this.renderNow();
      return true;
    }
    return false;
  }

  private paneTarget() {
    const { selectedNode: node, selectedExecutorSub } = this.store;
    const sub = selectedExecutorSub ? this.store.subs.get(selectedExecutorSub) : undefined;
    const selection = this.treeSelection;
    if (this.viewer || this.ws?.readyState !== WebSocket.OPEN || this.store.stoppedAuth ||
        document.visibilityState !== "visible" || !this.store.capabilities.includes("pane_view") ||
        !node || !this.paneNodes.has(node) || !selection || selection.kind === "node" ||
        !this.store.subs.get("fleet")?.synced || !sub?.active || !sub.synced ||
        this.store.nodes.get(node)?.status !== "healthy") return null;

    const panel = sessionPanel(this.store, node, selection, this.viewer);
    if (!panel?.executorLive) return null;
    if (selection.kind === "executor") {
      const row = panel.executor;
      if (row?.backend !== "tmux" ||
          row.state === "stopped" || row.state === "closed" || row.state === "failed" ||
          row.state === "unknown") return null;
      return { kind: "managed" as const, node, key: selection.key, session_id: row.session_id, generation: row.generation };
    }
    const ep = panel.endpoint;
    if (!ep || ep.descriptor.kind !== "instance" || ep.descriptor.state !== "registered") return null;
    return { kind: "existing" as const, node, key: selection.key, session_id: ep.descriptor.id, generation: 0 };
  }

  private refreshPane(target: ReturnType<MissionControlClient["paneTarget"]>): void {
    const now = performance.now();
    if (target?.kind === "existing") {
      if (
        this.existingPanePolicy?.key !== target.key &&
        this.existingPolicyRequestKey !== target.key &&
        now >= this.existingPolicyRetryAt
      ) {
        const reqId = this.nextId++;
        this.existingPolicyRequestKey = target.key;
        this.existingPolicyInFlight = { id: reqId, key: target.key, kind: "get" };
        this.sendJson({
          v: 1, type: "existing_pane_policy_get", id: reqId,
          node: target.node, session_id: target.session_id,
        });
      }
    } else {
      this.existingPanePolicy = null;
      this.existingPolicyRequestKey = null;
      this.existingPolicyInFlight = null;
      this.existingPolicyRetryAt = 0;
      this.existingPanePolicyError = null;
    }
    const pane = this.pane;
    if (!pane || !target || target.key !== pane.key) {
      this.pane = null;
      return;
    }
    if (this.paneInFlight !== null || now < pane.nextAt) return;
    pane.nextAt = now + PANE_REFRESH_MS;
    pane.requestId = this.nextId++;
    this.paneInFlight = pane.requestId;
    if (target.kind === "existing") {
      this.sendJson({
        v: 1, type: "existing_pane_view", id: pane.requestId, node: target.node,
        session_id: target.session_id,
      });
    } else {
      this.sendJson({
        v: 1, type: "pane_view", id: pane.requestId, node: target.node,
        session_id: target.session_id, generation: target.generation,
      });
    }
  }

  private clearExistingStopRetry(key: string): void {
    const timer = this.existingStopTimers.get(key);
    if (timer !== undefined) {
      window.clearTimeout(timer);
      this.existingStopTimers.delete(key);
    }
    this.existingStopAttempts.delete(key);
  }

  private clearAllExistingStopRetries(): void {
    for (const timer of this.existingStopTimers.values()) {
      window.clearTimeout(timer);
    }
    this.existingStopTimers.clear();
    this.existingStopAttempts.clear();
  }

  private hasExistingStopInFlight(key: string): boolean {
    for (const flight of this.existingStopInFlight.values()) {
      if (flight.key === key) return true;
    }
    return false;
  }

  private sendExistingStopLookup(key: string, cur: ExistingStopViewState): void {
    const msgId = this.nextId++;
    this.existingStops.set(key, { ...cur, stage: "pending", message: "Checking stop result…" });
    this.existingStopInFlight.set(msgId, { key, kind: "lookup" });
    this.sendJson({
      v: 1, type: "existing_pane_stop_lookup", id: msgId,
      node: cur.node, request_id: cur.requestId,
    });
  }

  private scheduleExistingStopLookup(key: string): void {
    const st = this.existingStops.get(key);
    if (!st || st.stage !== "pending") {
      this.clearExistingStopRetry(key);
      return;
    }
    if (!this.store.wsOpen || this.existingStopTimers.has(key) || this.hasExistingStopInFlight(key)) {
      return;
    }
    const attempt = this.existingStopAttempts.get(key) ?? 0;
    this.existingStopAttempts.set(key, attempt + 1);
    const delay = reconnectDelay(attempt);
    const timer = window.setTimeout(() => {
      this.existingStopTimers.delete(key);
      const cur = this.existingStops.get(key);
      if (!cur || cur.stage !== "pending" || !this.store.wsOpen || this.hasExistingStopInFlight(key)) {
        return;
      }
      if (this.paneTarget()?.key !== key) {
        this.scheduleExistingStopLookup(key);
        return;
      }
      this.sendExistingStopLookup(key, cur);
      this.renderNow();
    }, delay);
    this.existingStopTimers.set(key, timer);
  }

  private receivePane(rawMsg: ServerMessage | ExistingPaneServerMessage): boolean {
    const msg = rawMsg as ExistingPaneServerMessage | ServerMessage;
    if (msg.type === "existing_pane_stop_result") {
      this.existingStopInFlight.delete(msg.re);
      for (const [key, cur] of this.existingStops) {
        if (cur.requestId === msg.request_id) {
          const next = applyExistingStopResult(cur, msg);
          this.existingStops.set(key, next);
          if (next.stage === "pending") {
            this.scheduleExistingStopLookup(key);
          } else {
            this.clearExistingStopRetry(key);
          }
          if (msg.status === "stopped" && msg.pane_closed === true && this.pane?.key === key) {
            this.pane = null;
          }
          this.renderNow();
        }
      }
      return true;
    }
    if (msg.type === "error" && msg.re !== undefined && this.existingStopInFlight.has(msg.re)) {
      const flight = this.existingStopInFlight.get(msg.re)!;
      this.existingStopInFlight.delete(msg.re);
      const cur = this.existingStops.get(flight.key);
      if (cur) {
        const next = applyExistingStopError(cur, flight.kind, msg.code);
        this.existingStops.set(flight.key, next);
        if (next.stage === "pending" && !(flight.kind === "lookup" && msg.code === "not_found_or_denied")) {
          this.scheduleExistingStopLookup(flight.key);
        } else {
          this.clearExistingStopRetry(flight.key);
        }
        this.renderNow();
      }
      return true;
    }
    if (msg.type === "existing_pane_policy") {
      const target = this.paneTarget();
      if (this.existingPolicyInFlight?.id === msg.re) {
        this.existingPolicyInFlight = null;
      }
      const merged = mergeExistingPanePolicy(this.existingPanePolicy, target, msg);
      this.existingPanePolicy = merged.policy;
      if (merged.refetchSession && target?.kind === "existing") {
        const reqId = this.nextId++;
        this.existingPolicyRequestKey = target.key;
        this.existingPolicyInFlight = { id: reqId, key: target.key, kind: "get" };
        this.sendJson({
          v: 1, type: "existing_pane_policy_get", id: reqId,
          node: target.node, session_id: target.session_id,
        });
        return true;
      }
      if (target?.kind === "existing" && target.node === msg.node && msg.session_id === target.session_id) {
        this.existingPanePolicyError = null;
        this.existingPolicyRetryAt = 0;
        if (!msg.enabled && this.pane?.key === target.key) {
          this.pane = null;
        }
        this.renderNow();
      }
      return true;
    }
    if (msg.type === "error" && this.existingPolicyInFlight && msg.re === this.existingPolicyInFlight.id) {
      const flight = this.existingPolicyInFlight;
      this.existingPolicyInFlight = null;
      const next = recordExistingPolicyError(
        flight,
        this.existingPolicyRequestKey,
        msg.code,
        performance.now(),
      );
      this.existingPolicyRequestKey = next.requestKey;
      if (next.retryAt !== null) {
        this.existingPolicyRetryAt = next.retryAt;
      }
      this.existingPanePolicyError = next.error;
      this.renderNow();
      return true;
    }
    if (msg.type !== "pane_view" && msg.type !== "existing_pane_view" && msg.type !== "error") return false;
    const denied = msg.type === "error" && ["not_found_or_denied", "forbidden", "capability_unavailable"].includes(msg.code);
    const authorityLost = msg.type === "error" &&
      (msg.fatal || ["revoked", "policy_changed", "lease_expired", "unauthenticated"].includes(msg.code));
    if (authorityLost) {
      this.pane = null;
      this.existingPanePolicy = null;
      this.existingPolicyRequestKey = null;
      this.existingPolicyInFlight = null;
      this.existingPanePolicyError = null;
      this.paneNodes.clear();
      this.renderNow();
    }
    if (this.paneInFlight === null || msg.re !== this.paneInFlight) {
      return msg.type === "pane_view" || msg.type === "existing_pane_view";
    }
    this.paneInFlight = null;
    const pane = this.pane;
    const target = this.paneTarget();
    if (pane && target?.key === pane.key && pane.requestId === msg.re) {
      if (msg.type === "error") {
        pane.snapshot = undefined;
        pane.unavailable = true;
        pane.unavailableReason = paneErrorReason(msg.code, denied, msg.reason, target.kind);
        if (denied) pane.nextAt = Infinity;
      } else if (msg.type === "existing_pane_view" && target.kind === "existing" &&
          msg.node === target.node && msg.session_id === target.session_id) {
        pane.snapshot = { text: msg.text, truncated: msg.truncated };
        pane.unavailable = false;
        pane.unavailableReason = undefined;
        pane.unlockedBy = msg.unlocked_by;
      } else if (msg.type === "pane_view" && target.kind === "managed" &&
          msg.node === target.node && msg.session_id === target.session_id && msg.generation === target.generation) {
        pane.snapshot = { text: msg.text, truncated: msg.truncated };
        pane.unavailable = false;
        pane.unavailableReason = undefined;
      }
    }
    this.renderNow();
    return true;
  }

  /** A fatal or authority error, or a hello granting less than the one before it. */
  private authorityDropped(msg: ServerMessage): boolean {
    if (msg.type === "error") {
      return msg.fatal || ["revoked", "policy_changed", "lease_expired", "unauthenticated"].includes(msg.code);
    }
    if (msg.type !== "hello") return false;
    const before = this.grantedCapabilities;
    this.grantedCapabilities = msg.capabilities;
    return (this.sendPrincipal !== undefined && this.sendPrincipal !== msg.actor.principal) ||
      before.some((cap) => !msg.capabilities.includes(cap));
  }

  /** Suspend in-flight text/panel reads across a lease_expired reconnect while retaining proven state. */
  private suspendGrantScopedReads(): void {
    this.textHalted = true;
    this.pendingMessageBodies.clear();
    this.pendingLegacyText.clear();
    this.pendingTranscripts.clear();
    this.textBatch = null;
    this.textReads.clear();
    this.harnessView = null;
    this.pane = null;
  }

  /** Forget grant-scoped content and abandon every in-flight read, so nothing read under the old grant renders. */
  private dropGrantScoped(keepSends = false, keepDrafts = false): void {
    this.suspendGrantScopedReads();
    this.store.clearGrantScoped();
    if (!keepSends) this.clearSends();
    if (!keepDrafts) this.renderer.clearDrafts();
    this.clearRequestControls();
  }

  private pruneForReadmission(
    proof: ReadContinuity,
    caps: string[],
    previous = this.confirmedReadScope,
  ): void {
    const masked: ReadContinuity = {
      ...proof,
      body: caps.includes("message_body") ? proof.body : [],
      reply: caps.includes("transcript") ? proof.reply : [],
    };
    const oldSources = new Map(previous?.sources.map((source) => [source.node, source]));
    const sources = new Map(masked.sources.map((source) => [source.node, source]));
    const witnesses = new Map(masked.witnesses.map((witness) => [witness.endpoint, witness]));
    const visible = (node: string) => {
      const source = sources.get(node);
      const old = oldSources.get(node);
      return !!source && !!old && previous?.epoch === masked.epoch &&
        source.via_hub === old.via_hub && source.origin === old.origin &&
        !this.store.nodes.get(node)?.history_hidden;
    };
    const textSourceCurrent = (node: string) => visible(node) && !!sources.get(node)?.origin;
    const witnessed = (node: string, endpoint: string, stateEpoch: string | undefined, incarnation: number) => {
      const witness = witnesses.get(endpoint);
      return textSourceCurrent(node) &&
        witness?.state_epoch === stateEpoch && witness?.incarnation === incarnation;
    };
    this.store.restrictRetainedReads(masked, visible, textSourceCurrent, (receipt) =>
      caps.includes("recipient_body") && witnessed(
        receipt.recipient.split("@").at(-1)!,
        receipt.recipient,
        receipt.state_epoch,
        receipt.incarnation,
      ));
    for (const [key, state] of this.sends) {
      const [node, endpoint] = key.split("\u0000");
      if (caps.includes("send") && witnessed(node, endpoint, state.stateEpoch, state.incarnation)) continue;
      this.sends.delete(key);
      this.sendByRequest.delete(state.requestId);
    }
    this.renderer.pruneDrafts((node, id) => visible(node) && readScopeAllows(masked.observe, node, id));
    if (!caps.includes("commands")) this.clearRequestControls();
  }

  private clearRequestControls(): void {
    this.cancelRequestLookup();
    for (const requestId of this.requestBudgets.keys()) this.stopRequestBudget(requestId);
    this.choices.clear();
    this.choiceFrames.clear();
    this.choiceRequests.clear();
    this.pendingCommands.clear();
    this.pendingByRequestId.clear();
    this.store.executorDecisions.clear();
  }

  private retireRequestFrames(): void {
    this.cancelRequestLookup();
    this.choiceFrames.clear();
    for (const [key, ui] of this.choices) {
      if (ui.stage === "committing" || ui.stage === "checking" ||
          (ui.stage === "receipt" && ui.receipt.outcome === "effect_unknown" && ui.receipt.code === "pending")) {
        const { node, session_id, generation, turn_id, choice_id, requestId } = ui;
        this.choices.set(key, { node, session_id, generation, turn_id, choice_id, requestId, stage: "checking" });
      } else if (ui.stage !== "receipt" && ui.stage !== "unknown") {
        this.choices.delete(key);
      }
    }
    this.pendingCommands.clear();
    for (const [requestId, { key }] of this.pendingByRequestId) {
      const state = this.store.executorDecisions.get(key);
      if (state?.requestId === requestId && state.state === "effect_unknown") continue;
      if (state?.requestId === requestId && (state.state === "committing" || state.state === "checking")) {
        this.store.executorDecisions.set(key, { ...state, state: "checking", code: undefined });
      } else {
        this.pendingByRequestId.delete(requestId);
        if (state?.requestId === requestId && state.state === "preparing") this.store.executorDecisions.delete(key);
      }
    }
  }

  private cancelRequestLookup(): void {
    window.clearTimeout(this.requestLookupTimer);
    this.requestLookupTimer = undefined;
    this.requestLookupDelay = 2_000;
  }

  private scheduleRequestLookup(): void {
    if (this.requestLookupTimer !== undefined) return;
    this.requestLookupTimer = window.setTimeout(() => {
      this.requestLookupTimer = undefined;
      if (this.store.wsOpen && this.store.subs.get("fleet")?.synced) this.reconcileRequestControls();
    }, this.requestLookupDelay);
    this.requestLookupDelay = Math.min(30_000, this.requestLookupDelay * 2);
  }

  private startRequestBudget(requestId: string): void {
    const timer = window.setTimeout(() => this.expireRequest(requestId), REQUEST_OUTCOME_BUDGET_MS);
    this.requestBudgets.set(requestId, { deadline: performance.now() + REQUEST_OUTCOME_BUDGET_MS, timer });
  }

  private stopRequestBudget(requestId: string): void {
    window.clearTimeout(this.requestBudgets.get(requestId)?.timer);
    this.requestBudgets.delete(requestId);
  }

  private expireRequest(requestId: string): void {
    this.stopRequestBudget(requestId);
    const choiceKey = this.choiceRequests.get(requestId);
    const choice = choiceKey === undefined ? undefined : this.choices.get(choiceKey);
    if (choiceKey !== undefined && choice && "requestId" in choice && choice.requestId === requestId) {
      this.choices.set(choiceKey, { ...choice, stage: "unknown" });
      for (const [id, key] of this.choiceFrames) {
        if (key === choiceKey) this.choiceFrames.delete(id);
      }
    }
    const decision = this.pendingByRequestId.get(requestId);
    if (decision && this.store.executorDecisions.get(decision.key)?.requestId === requestId) {
      this.store.executorDecisions.set(decision.key, { state: "effect_unknown", choice: decision.choice, requestId });
      for (const [id, frame] of this.pendingCommands) {
        if (frame.requestId === requestId) this.pendingCommands.delete(id);
      }
    }
    this.renderNow();
  }

  private requestCanPoll(requestId: string): boolean {
    const budget = this.requestBudgets.get(requestId);
    if (!budget) return false;
    if (performance.now() < budget.deadline) return true;
    this.expireRequest(requestId);
    return false;
  }

  private canLookupRequestControls(): boolean {
    return !this.viewer && this.store.wsOpen && this.store.subs.get("fleet")?.synced === true &&
      this.store.capabilities.includes("commands");
  }

  private lookupChoice(key: string, requestId: string): void {
    if ([...this.choiceFrames.values()].includes(key)) return;
    const id = this.nextId++;
    this.choiceFrames.set(id, key);
    this.sendJson({ v: 1, type: "lookup", id, request_id: requestId });
  }

  private lookupDecision(key: string, requestId: string, choice: "approve" | "deny"): void {
    if ([...this.pendingCommands.values()].some((frame) => frame.requestId === requestId)) return;
    const id = this.nextId++;
    this.pendingCommands.set(id, { key, requestId, choice, phase: "lookup" });
    this.sendJson({ v: 1, type: "lookup", id, request_id: requestId });
  }

  private checkChoice(key: string): void {
    const ui = this.choices.get(key);
    if (this.canLookupRequestControls() && ui?.stage === "unknown") this.lookupChoice(key, ui.requestId);
  }

  private checkDecision(requestId: string): void {
    const decision = this.pendingByRequestId.get(requestId);
    if (!decision || !this.canLookupRequestControls()) return;
    const state = this.store.executorDecisions.get(decision.key);
    if (state?.state === "effect_unknown" && state.requestId === requestId) {
      this.lookupDecision(decision.key, requestId, state.choice);
    }
  }

  private reconcileRequestControls(): void {
    if (!this.canLookupRequestControls()) return;
    for (const [key, ui] of this.choices) {
      if (ui.stage === "checking" && this.requestCanPoll(ui.requestId)) this.lookupChoice(key, ui.requestId);
    }
    for (const [requestId, { key, choice }] of this.pendingByRequestId) {
      const state = this.store.executorDecisions.get(key);
      if (state?.state === "checking" && state.requestId === requestId && this.requestCanPoll(requestId)) {
        this.lookupDecision(key, requestId, choice);
      }
    }
  }

  private retireTextFrames(): void {
    for (const key of this.pendingMessageBodies.values()) {
      if (this.store.messageBodies.get(key)?.loading) this.store.messageBodies.delete(key);
    }
    for (const target of this.pendingLegacyText.values()) {
      if (!this.store.legacyTextState(target)?.loading) continue;
      if (target.seq === undefined) this.store.messageBodies.delete(transcriptKey(target.node, target.messageId));
      else this.store.exactReplies.delete(exactReplyKey(target.node, target.messageId, target.seq));
    }
    for (const key of this.pendingTranscripts.values()) {
      const page = this.store.transcripts.get(key);
      if (page?.loading) this.store.transcripts.set(key, { ...page, loading: false });
    }
    this.pendingLegacyText.clear();
    this.pendingTranscripts.clear();
    this.pendingMessageBodies.clear();
    this.settleTextBatch("deferred");
    this.textReads.clear();
  }

  private requestMessageBody(node: string, messageId: string, render = true): void {
    if (this.viewer || !this.store.wsOpen || !this.store.capabilities.includes("message_body")) return;
    const key = transcriptKey(node, messageId);
    if (this.store.messageBodies.get(key)?.loading) return;
    const id = this.nextId++;
    this.pendingMessageBodies.set(id, key);
    this.store.messageBodies.set(key, { loading: true });
    this.sendJson({ v: 1, type: "message_body", id, node, message_id: messageId });
    if (render) this.renderNow();
  }

  private requestTranscript(node: string, messageId: string, after?: number, render = true): void {
    if (this.viewer || !this.store.wsOpen || !this.store.capabilities.includes("transcript")) {
      return;
    }
    const key = transcriptKey(node, messageId);
    const existing = this.store.transcripts.get(key);
    if (existing?.loading) return;
    const id = this.nextId++;
    this.pendingTranscripts.set(id, key);
    this.store.transcripts.set(key, {
      loading: true,
      replies: existing?.replies,
      hasMore: existing?.hasMore,
    });
    const payload: Record<string, unknown> = {
      v: 1,
      type: "transcript",
      id,
      node,
      message_id: messageId,
    };
    if (after !== undefined) {
      payload.after = after;
    }
    this.sendJson(payload);
    if (render) this.renderNow();
  }

  private decideExecutorApproval(
    nodeName: string,
    sessionId: string,
    generation: number,
    choice: "approve" | "deny",
    toolLabel: string,
    expiresAt: number,
    approvalRef: string,
  ): void {
    if (this.viewer || !this.store.wsOpen || !this.store.capabilities.includes("commands")) return;
    const view = this.store.executors.get(nodeName);
    const session = view?.sessions.find(
      row => row.session_id === sessionId && row.generation === generation,
    );
    const approval = session?.attention.pending_approval;
    if (
      view?.available.state === "refused" ||
      session?.attention.state !== "awaiting_approval" ||
      approval?.approval_ref !== approvalRef ||
      approval?.tool_label !== toolLabel ||
      approval?.expires_at !== expiresAt
    ) {
      return;
    }
    const key = approvalDecisionKey(nodeName, sessionId, generation, approvalRef);
    const existing = this.store.executorDecisions.get(key);
    if (
      existing &&
      (existing.state === "preparing" ||
        existing.state === "committing" ||
        existing.state === "checking" ||
        existing.state === "effect_unknown" ||
        existing.state === "admitted")
    ) {
      return;
    }
    const requestId = newCommandRequestId();
    const id = this.nextId++;
    const target = { node: nodeName, sessionId, generation, approvalRef, toolLabel, expiresAt,
      action: approval.action, binding: session.binding };
    this.pendingCommands.set(id, { key, requestId, choice, phase: "prepare", target });
    this.pendingByRequestId.set(requestId, { key, choice });
    this.store.executorDecisions.set(key, {
      state: "preparing",
      choice,
      requestId,
    });
    this.sendJson({
      v: 1,
      type: "prepare",
      id,
      request_id: requestId,
      requested_at: Math.floor(this.store.nowServerMs(Date.now())),
      verb: "decide",
      target: {
        node: nodeName,
        selector: { kind: "execution", session_id: sessionId, generation },
      },
      params: {
        decision: choice,
        tool_label: toolLabel,
        expires_at: expiresAt,
        approval_ref: approvalRef,
      },
    });
    this.renderNow();
  }

  private requestHistoryPage(before?: string, jump = false): void {
    if (this.viewer || !this.store.wsOpen || this.store.historyLoading ||
        (jump && !this.store.subs.get("fleet")?.synced)) return;
    const id = this.nextId++;
    this.store.beginHistory(id, before, jump);
    const msg: Record<string, unknown> = {
      v: 1,
      type: "history",
      id,
      scope: { kind: "fleet" },
      limit: 200,
    };
    if (before) msg.before = before;
    this.sendJson(msg);
  }

  private syncExecutorSubs(): void {
    if (!this.store.wsOpen) return;
    // The Workspace list shows what each session needs, so it reads every node's executor, as Requests does.
    const targets = new Set(!this.viewer && this.store.capabilities.includes("executor")
      ? executorTargets(this.store, this.expandedNodes, this.hiddenHosts,
        this.view === "requests" || this.view === "workspace", this.subscriptionLimit)
      : []);
    for (const [node, sub] of this.executorSubs) {
      if (targets.has(node)) continue;
      this.executorSubs.delete(node);
      this.store.executors.delete(node);
      this.store.subs.delete(sub);
      this.sendJson({ v: 1, type: "unsubscribe", id: this.nextId++, sub });
    }
    for (const node of targets) {
      if (this.executorSubs.has(node)) continue;
      const rec = this.store.allocSub("executor", node);
      this.executorSubs.set(node, rec.sub);
      this.sendSubscribe(rec.sub, { kind: "executor", node }, rec.cursor);
    }
    this.store.selectedExecutorSub = this.executorSubs.get(this.store.selectedNode ?? "") ?? null;
  }

  /** `#live/<node>/<session_id>/<generation>` opens that executor session's live view. */
  private followHash(): void {
    const m = this.viewer ? null : parseLiveHash(window.location.hash);
    if (m && this.ws && this.store.wsOpen && !this.offeredLive) {
      // Renegotiate once so hello can offer live_view; an owner without it stays refused.
      const old = this.ws;
      this.ws = null;
      this.store.wsOpen = false;
      old.close(1000, "renegotiate");
      this.connect();
      return;
    }
    const old = this.store.live;
    if (old && !(m && old.node === m.node && old.sessionId === m.session && old.generation === m.generation)) {
      this.stopLiveTimers();
      this.liveAttempt = 0;
      if (old.subscribeId >= 0) this.sendJson({ v: 1, type: "unsubscribe", id: this.nextId++, sub: old.sub });
      this.store.live = null;
    }
    if (m && !this.store.live && this.store.capabilities.includes("live_view")) {
      this.subscribeLive(m.node, m.session, m.generation);
      if (this.store.selectedNode !== m.node) this.selectNode(m.node);
    } else if (m && !this.store.live && this.store.wsOpen) {
      // Not offered: this record does not hold live_view, or the node has it switched off.
      this.store.live = {
        sub: "live-none",
        node: m.node,
        sessionId: m.session,
        generation: m.generation,
        subscribeId: -1,
        rows: [],
        available: null,
        ended: "not available",
      };
      if (this.store.selectedNode !== m.node) this.selectNode(m.node);
    }
    this.renderNow();
  }

  private stopLiveTimers(): void {
    window.clearTimeout(this.liveDeadlineTimer);
    this.liveDeadlineTimer = undefined;
    window.clearTimeout(this.liveRetryTimer);
    this.liveRetryTimer = undefined;
  }

  private subscribeLive(node: string, sessionId: string, generation: number): void {
    this.stopLiveTimers();
    const id = this.nextId++;
    // A fresh sub id per view, so a frame still in flight for an earlier view never matches.
    const sub = `live-${id}`;
    const prevRows = this.store.live && this.store.live.node === node &&
      this.store.live.sessionId === sessionId && this.store.live.generation === generation
      ? this.store.live.rows : [];
    const retrying = this.store.live?.retrying ?? null;
    this.store.live = {
      sub,
      node,
      sessionId,
      generation,
      subscribeId: id,
      rows: prevRows,
      available: null,
      ended: null,
      retrying,
      fresh: true,
    };
    this.liveDeadlineTimer = window.setTimeout(() => {
      this.liveDeadlineTimer = undefined;
      const live = this.store.live;
      if (!live || live.subscribeId !== id || live.ended) return;
      this.sendJson({ v: 1, type: "unsubscribe", id: this.nextId++, sub: live.sub });
      live.subscribeId = -1;
      live.sub = "live-retrying";
      live.retrying = "did not answer; retrying…";
      this.scheduleLiveRetry(live);
      this.renderNow();
    }, 8_000);
    this.sendJson({
      v: 1,
      type: "subscribe",
      id,
      sub,
      scope: { kind: "live_view", node, session_id: sessionId, generation },
    });
  }

  private scheduleLiveRetry(live: NonNullable<RosterStore["live"]>): void {
    window.clearTimeout(this.liveRetryTimer);
    const { node, sessionId, generation } = live;
    this.liveRetryTimer = window.setTimeout(() => {
      this.liveRetryTimer = undefined;
      const cur = this.store.live;
      if (!cur || cur.ended || !this.store.wsOpen || !this.store.capabilities.includes("live_view")) return;
      if (cur.node !== node || cur.sessionId !== sessionId || cur.generation !== generation) return;
      this.subscribeLive(node, sessionId, generation);
      this.renderNow();
    }, reconnectDelay(this.liveAttempt++));
  }

  private receiveLive(msg: ServerMessage): boolean {
    const live = this.store.live;
    if (!live || live.ended) return false;
    if (msg.type === "live_rows" && msg.sub === live.sub && msg.generation === live.generation) {
      window.clearTimeout(this.liveDeadlineTimer);
      this.liveDeadlineTimer = undefined;
      this.liveAttempt = 0;
      return false;
    }
    if (msg.type === "error" && msg.re === live.subscribeId) {
      this.stopLiveTimers();
      this.sendJson({ v: 1, type: "unsubscribe", id: this.nextId++, sub: live.sub });
      live.subscribeId = -1;
      live.sub = "live-retrying";
      if (isTransientClientError(msg.code)) {
        live.retrying = `${msg.code}; retrying…`;
        this.scheduleLiveRetry(live);
      } else {
        live.retrying = null;
        live.ended = msg.code;
      }
      this.renderNow();
      return true;
    }
    if (msg.type === "gap" && msg.sub === live.sub) {
      this.stopLiveTimers();
      this.sendJson({ v: 1, type: "unsubscribe", id: this.nextId++, sub: live.sub });
      live.subscribeId = -1;
      live.sub = "live-retrying";
      if (isTransientLiveGap(msg.reason)) {
        live.retrying = `missed rows (${msg.reason}); retrying…`;
        this.scheduleLiveRetry(live);
      } else {
        live.retrying = null;
        live.ended = msg.reason;
      }
      this.renderNow();
      return true;
    }
    return false;
  }

  private manualReconnect(): void {
    if (this.store.stoppedAuth || this.store.stoppedIncompatible || this.store.stoppedReload) return;
    this.session.attempt = 0;
    this.store.resetForManualReconnect();
    this.session.clearTimer();
    this.connect();
  }

  private selectNode(nodeName: string | null): void {
    if (nodeName === this.store.selectedNode) {
      this.syncExecutorSubs();
      this.renderNow();
      return;
    }
    this.launchDraft = { team: "", base: "", brief: "" };
    if (this.command?.stage === "review" || this.command?.stage === "preparing") {
      this.command = null;
    }
    if (this.store.selectedDetailSub) {
      const oldSub = this.store.selectedDetailSub;
      this.store.subs.delete(oldSub);
      this.store.selectedDetailSub = null;
      this.sendJson({ v: 1, type: "unsubscribe", id: this.nextId++, sub: oldSub });
    }
    this.store.selectedNode = nodeName;
    if (nodeName && this.store.wsOpen) {
      const nv = this.store.nodes.get(nodeName);
      if (nv && nv.status !== "removed_retained") {
        const rec = this.store.allocSub("node", nodeName);
        this.store.selectedDetailSub = rec.sub;
        this.sendSubscribe(rec.sub, { kind: "node", node: nodeName }, rec.cursor);
      }
    }
    this.syncExecutorSubs();
    this.renderNow();
  }

  private receiveSubscription(msg: ServerMessage): boolean {
    if ((msg.type !== "subscribed" && msg.type !== "error") || msg.re === undefined) return false;
    const sub = this.pendingSubscriptions.get(msg.re);
    if (!sub) return false;
    this.pendingSubscriptions.delete(msg.re);
    const record = this.store.subs.get(sub);
    if (!record?.node) return false;
    if (msg.type === "subscribed") {
      if (record.kind === "executor" && this.executorSubs.get(record.node) === sub) {
        this.executorRetry.reset(record.node);
        this.store.executorRejections.delete(record.node);
      }
      return false;
    }
    this.store.subs.delete(sub);
    if (record.kind === "executor" && this.executorSubs.get(record.node) === sub) {
      this.executorSubs.delete(record.node);
      this.store.executors.delete(record.node);
      this.executorRetry.refuse(this.store.executorRejections, record.node, msg.code, () => {
        this.syncExecutorSubs();
        this.renderNow();
      });
    } else if (this.store.selectedDetailSub === sub) {
      this.store.selectedDetailSub = null;
      this.store.selectedNode = null;
      this.treeSelection = null;
    }
    return true;
  }

  private sendJson(obj: Record<string, unknown>): void {
    this.session.send(obj);
  }

  /** One send, prepared and committed as soon as the server binds it; the server decides. */
  private sendMessage(agent: Agent, text: string): void {
    if (this.viewer || !this.store.wsOpen || !this.store.capabilities.includes("send")) return;
    const key = sendKey(agent.node, agent.id);
    const activity = agent.entry.activity;
    const prior = this.sendTargetCurrent(key) ? this.sends.get(key) : undefined;
    if (!activity || prior?.stage === "sending" ||
        (prior?.stage === "unknown" && prior.text === text)) return;
    const requestId = newCommandRequestId();
    const id = this.nextId++;
    const frame = {
      v: 1, type: "prepare", id, request_id: requestId,
      requested_at: Math.floor(this.store.nowServerMs(Date.now())), verb: "send",
      target: { node: agent.node, endpoint: agent.id, state_epoch: activity.state_epoch, incarnation: activity.incarnation },
      params: { text },
    };
    const state = { text, requestId, committed: false, stateEpoch: activity.state_epoch, incarnation: activity.incarnation };
    if (utf8ByteLength(JSON.stringify(frame)) > this.maxClientMessageBytes) {
      this.sends.set(key, { ...state, stage: "refused", code: "message_too_large" });
    } else {
      this.pendingSends.set(id, requestId);
      this.sendByRequest.set(requestId, key);
      this.sends.set(key, { ...state, stage: "sending" });
      this.sendJson(frame);
    }
    this.renderNow();
  }

  private sendTargetCurrent(key: string): boolean {
    const state = this.sends.get(key);
    const [node, endpoint] = key.split("\u0000");
    const view = this.store.nodes.get(node);
    const activity = view?.endpoints.find((entry) => entry.descriptor.id === endpoint)?.activity;
    return !!state && !view?.history_hidden && activity?.state_epoch === state.stateEpoch &&
      activity.incarnation === state.incarnation;
  }

  private stopSendPolls(): void {
    for (const timer of this.sendPolls.values()) window.clearTimeout(timer);
    this.sendPolls.clear();
  }

  private clearSends(): void {
    this.stopSendPolls();
    this.sends.clear();
    this.sendByRequest.clear();
    this.pendingSends.clear();
  }

  private lookupSend(requestId: string): void {
    for (const [id, request] of this.pendingSends) {
      if (request === requestId) this.pendingSends.delete(id);
    }
    const id = this.nextId++;
    this.pendingSends.set(id, requestId);
    this.sendJson({ v: 1, type: "lookup", id, request_id: requestId });
  }

  private pollSend(key: string, requestId: string, delay = 2_000): void {
    const ws = this.ws;
    if (this.sendPolls.has(requestId) || !this.store.wsOpen) return;
    this.sendPolls.set(requestId, window.setTimeout(() => {
      this.sendPolls.delete(requestId);
      const state = this.sends.get(key);
      if (this.ws === ws && state?.requestId === requestId && state.stage === "sending" &&
          state.committed && this.sendTargetCurrent(key)) {
        this.lookupSend(requestId);
        this.pollSend(key, requestId, Math.min(30_000, delay * 2));
      }
    }, delay));
  }

  private reconcileSends(): void {
    if (!this.store.capabilities.includes("send")) return;
    for (const [key, state] of this.sends) {
      if (state.stage === "sending" && state.committed && this.sendTargetCurrent(key)) {
        this.lookupSend(state.requestId);
        this.pollSend(key, state.requestId);
      }
    }
  }

  private receiveSend(msg: ServerMessage): boolean {
    const correlated = "re" in msg && msg.re !== undefined ? this.pendingSends.get(msg.re) : undefined;
    const request = msg.type === "receipt" ? msg.request_id : correlated;
    const key = request === undefined ? undefined : this.sendByRequest.get(request);
    const state = key === undefined ? undefined : this.sends.get(key);
    if (!key || !state || state.requestId !== request ||
        (correlated !== undefined && correlated !== request)) return false;
    if (msg.type !== "prepared" && msg.type !== "receipt" && msg.type !== "error") return false;
    if (msg.re !== undefined) this.pendingSends.delete(msg.re);
    if (state.stage !== "sending" || !this.sendTargetCurrent(key)) return true;
    const [node, endpoint] = key.split("\u0000");

    if (msg.type === "prepared") {
      if (state.committed || state.requestId !== msg.request_id) return true;
      const p = msg.presentation;
      if (p.verb !== "send" || p.node !== node || p.endpoint !== endpoint || p.state_epoch !== state.stateEpoch ||
          p.incarnation !== state.incarnation || p.params[0]?.value !== state.text) {
        this.sends.set(key, { ...state, stage: "refused", code: "prepared_mismatch" });
      } else {
        const commit = this.nextId++;
        this.pendingSends.set(commit, state.requestId);
        this.sends.set(key, { ...state, committed: true });
        this.sendJson({ v: 1, type: "commit", id: commit, request_id: msg.request_id, intent: msg.intent, digest: msg.digest });
        this.pollSend(key, state.requestId);
      }
    } else if (msg.type === "receipt") {
      if (msg.outcome === "admitted" && state.committed && msg.message?.id && msg.message.address === endpoint) {
        this.sends.set(key, { ...state, stage: "admitted", messageId: msg.message.id });
      } else if (msg.outcome === "refused") {
        this.sends.set(key, { ...state, stage: "refused", resolution: msg.resolution_failure, code: msg.code ?? "denied" });
      } else if (state.committed && msg.code === "outcome_unknown") {
        this.sends.set(key, { ...state, stage: "unknown" });
      }
    } else if (!state.committed) {
      this.sends.set(key, { ...state, stage: "refused", resolution: msg.resolution_failure, code: msg.code });
    } else if (msg.code === "not_found_or_denied") {
      this.sends.set(key, { ...state, stage: "unknown" });
    }
    this.renderNow();
    return true;
  }

  /** Reads a parked choice's form; the reply is rendered and kept only for this answer. */
  private openChoice(node: string, row: ExecutorSessionRow): void {
    const pending = row.pending_choice;
    if (this.viewer || !pending || !row.turn_id || !this.store.wsOpen || !this.store.capabilities.includes("commands")) return;
    const key = choiceKey(node, row.session_id, row.generation, pending.choice_id);
    const existing = this.choices.get(key)?.stage;
    if (existing && !["unavailable", "closed", "error"].includes(existing)) return;
    const correlation = this.nextId++;
    const target = {
      node, session_id: row.session_id, generation: row.generation, turn_id: row.turn_id, choice_id: pending.choice_id,
    };
    this.choices.set(key, { ...target, stage: "reading", correlation });
    this.choiceFrames.set(correlation, key);
    this.sendJson({ v: 1, type: "choice_view", id: correlation, ...target });
    this.renderNow();
  }

  private pickChoice(key: string, select: string, value: string, on: boolean): void {
    const ui = this.choices.get(key);
    if (ui?.stage !== "form") return;
    const multi = ui.form.selects.find((s) => s.name === select)?.multi ?? false;
    const current = ui.picks[select] ?? [];
    const next = multi ? (on ? [...current.filter((v) => v !== value), value] : current.filter((v) => v !== value))
      : (on ? [value] : []);
    this.choices.set(key, { ...ui, picks: { ...ui.picks, [select]: next } });
    this.renderNow();
  }

  /** Prepares the answer; nothing is committed until the confirm click. */
  private submitChoice(key: string): void {
    const ui = this.choices.get(key);
    if (ui?.stage !== "form" || !choiceSubmitReady(ui.form, ui.picks) || !this.store.wsOpen) return;
    const requestId = newCommandRequestId();
    const correlation = this.nextId++;
    const frame = {
      v: 1, type: "prepare", id: correlation, request_id: requestId,
      requested_at: Math.floor(this.store.nowServerMs(Date.now())), verb: "choose",
      target: { node: ui.node, selector: { kind: "turn", session_id: ui.session_id, generation: ui.generation, turn_id: ui.turn_id } },
      params: { choice_id: ui.choice_id, answers: choiceAnswers(ui.form, ui.picks) },
    };
    if (utf8ByteLength(JSON.stringify(frame)) > this.maxClientMessageBytes) {
      this.choices.set(key, { ...ui, stage: "error", message: "The answer exceeds the server's message limit." });
    } else {
      this.choices.set(key, { ...ui, stage: "preparing", requestId, correlation });
      this.choiceFrames.set(correlation, key);
      this.sendJson(frame);
    }
    this.renderNow();
  }

  private confirmChoice(key: string): void {
    const ui = this.choices.get(key);
    if (ui?.stage !== "review" || !this.store.wsOpen) return;
    if (this.store.nowServerMs(Date.now()) >= ui.prepared.expires_at) return;
    const correlation = this.nextId++;
    this.choices.set(key, { ...ui, stage: "committing", correlation });
    this.choiceFrames.set(correlation, key);
    this.choiceRequests.set(ui.requestId, key);
    this.startRequestBudget(ui.requestId);
    this.sendJson({
      v: 1, type: "commit", id: correlation, request_id: ui.requestId,
      intent: ui.prepared.intent, digest: ui.prepared.digest,
    });
    this.renderNow();
  }

  private receiveChoice(msg: ServerMessage): boolean {
    const byFrame = "re" in msg && msg.re !== undefined ? this.choiceFrames.get(msg.re) : undefined;
    const key = byFrame ?? (msg.type === "receipt" ? this.choiceRequests.get(msg.request_id) : undefined);
    const ui = key === undefined ? undefined : this.choices.get(key);
    if (key === undefined || !ui) return false;
    if (msg.type === "receipt" && "requestId" in ui && ui.requestId !== msg.request_id) return true;
    if ("re" in msg && msg.re !== undefined) this.choiceFrames.delete(msg.re);
    if (ui.stage === "receipt" && ui.receipt.outcome !== "effect_unknown") return true;
    if (msg.type === "choice_view" && ui.stage === "reading" && msg.choice_id === ui.choice_id) {
      this.choices.set(key, msg.outcome === "pending" && msg.choice
        ? { ...ui, stage: "form", form: msg.choice, picks: {} }
        : msg.outcome === "closed" ? { ...ui, stage: "closed", code: msg.code ?? "closed" }
        : { ...ui, stage: "unavailable" });
    } else if (msg.type === "prepared" && ui.stage === "preparing" && msg.request_id === ui.requestId) {
      const p = msg.presentation;
      const selector = p.selector as { kind?: unknown; session_id?: unknown; generation?: unknown; turn_id?: unknown };
      const matches = p.verb === "choose" && p.node === ui.node && selector.kind === "turn" &&
        selector.session_id === ui.session_id && selector.generation === ui.generation && selector.turn_id === ui.turn_id;
      this.choices.set(key, matches
        ? { ...ui, stage: "review", prepared: msg }
        : { ...ui, stage: "error", message: "The prepared answer did not match your choice." });
    } else if (msg.type === "receipt" &&
        (ui.stage === "committing" || ui.stage === "checking" || ui.stage === "receipt" || ui.stage === "unknown") &&
        msg.request_id === ui.requestId) {
      if (ui.stage === "unknown" && msg.outcome === "effect_unknown") return true;
      if (msg.outcome !== "effect_unknown" || msg.code !== "pending") this.stopRequestBudget(ui.requestId);
      if (ui.stage === "checking" && msg.outcome === "effect_unknown") {
        if (msg.code !== "pending") this.expireRequest(ui.requestId);
        else if (this.requestCanPoll(ui.requestId)) {
          this.choices.set(key, { ...ui, pending: true });
          this.scheduleRequestLookup();
        }
      } else {
        this.choices.set(key, { ...ui, stage: "receipt", receipt: msg });
      }
    } else if (msg.type === "error") {
      if (ui.stage === "unknown") return true;
      if (ui.stage === "checking") this.expireRequest(ui.requestId);
      else {
        if ("requestId" in ui) this.stopRequestBudget(ui.requestId);
        this.choices.set(key, ui.stage === "reading" ? { ...ui, stage: "unavailable" }
          : { ...ui, stage: "error", message: `Command request error: ${msg.code}` });
      }
    } else {
      return false;
    }
    this.renderNow();
    return true;
  }

  private prepareCommand(request: ExecutorCommand): void {
    if (this.viewer || this.command || !executorCommandEnabled(this.store, request.target.node, request.verb)) return;
    const requestId = newCommandRequestId();
    const correlation = this.nextId++;
    const frame = {
      v: 1, type: "prepare", id: correlation, request_id: requestId,
      requested_at: Math.floor(this.store.nowServerMs(Date.now())), ...request,
    };
    if (utf8ByteLength(JSON.stringify(frame)) > this.maxClientMessageBytes) {
      this.command = { stage: "status", request, requestId, message: "The command exceeds the server's message limit." };
    } else {
      this.command = { stage: "preparing", request, requestId, correlation };
      this.sendJson(frame);
    }
    this.renderNow();
  }

  private commitCommand(): void {
    const pending = this.command;
    if (this.viewer || !pending || pending.stage !== "review") return;
    if (!executorCommandEnabled(this.store, pending.request.target.node, pending.request.verb)) return;
    if (this.store.nowServerMs(Date.now()) >= pending.prepared.expires_at) return;
    if (pending.request.verb === "compact") {
      const { node, selector } = pending.request.target;
      const row = this.store.executors.get(node)?.sessions.find(r => r.session_id === selector.session_id && r.generation === selector.generation);
      if (!row?.compact || row.state !== "background" || !row.ready_for_work || row.turn_id ||
          !reviewMatches({ ...pending.request, params: row.compact }, pending.prepared)) return;
    }
    const correlation = this.nextId++;
    this.command = { stage: "committing", correlation, request: pending.request, requestId: pending.requestId };
    this.pendingLaunch = pending.request.verb === "dispatch"
      ? { requestId: pending.requestId, node: pending.request.target.node }
      : null;
    this.sendJson({
      v: 1, type: "commit", id: correlation, request_id: pending.requestId,
      intent: pending.prepared.intent, digest: pending.prepared.digest,
    });
    this.renderNow();
  }

  private receiveCommand(msg: ServerMessage): boolean {
    const pending = this.command;
    if (!pending || !this.store.capabilities.includes("commands")) return false;
    if (msg.type === "prepared" && pending.stage === "preparing" &&
        msg.re === pending.correlation && msg.request_id === pending.requestId) {
      this.command = reviewMatches(pending.request, msg)
        ? { ...pending, stage: "review", prepared: msg }
        : { ...pending, stage: "status", message: "The prepared command did not match your request." };
      return true;
    }
    if (msg.type === "receipt" && msg.request_id === pending.requestId &&
        ((pending.stage === "committing" && msg.re === pending.correlation) ||
         (pending.stage === "receipt" && msg.re === undefined && msg.receipt_id === pending.receipt.receipt_id))) {
      if (pending.stage === "receipt" && msg.transport_phase !== undefined) {
        const previous = pending.receipt.transport_phase;
        if (previous === undefined || (previous === "sent" && msg.transport_phase === "connecting")) return false;
      }
      this.command = { request: pending.request, requestId: pending.requestId, stage: "receipt", receipt: msg };
      const launch = this.pendingLaunch;
      if (launch?.requestId === msg.request_id) {
        if (msg.outcome === "admitted") {
          const executor = msg.executor as {
            session_id?: unknown;
            receipt?: { admission?: { state?: unknown; generation?: unknown } };
          } | undefined;
          const admission = executor?.receipt?.admission;
          if (typeof executor?.session_id === "string" && executor.session_id.length > 0 &&
              admission?.state === "durable" && typeof admission.generation === "number" &&
              Number.isSafeInteger(admission.generation) && admission.generation > 0) {
            launch.execution = { id: executor.session_id, generation: admission.generation };
          }
        } else if (msg.outcome === "refused") {
          this.pendingLaunch = null;
        }
      }
      return true;
    }
    if (msg.type === "error" && (pending.stage === "preparing" || pending.stage === "committing") &&
        msg.re === pending.correlation) {
      if (this.pendingLaunch?.requestId === pending.requestId) this.pendingLaunch = null;
      this.command = { ...pending, stage: "status", message: `Command request error: ${msg.code}` };
      return true;
    }
    return false;
  }

  private followLaunchedSession(): boolean {
    const launch = this.pendingLaunch;
    if (!launch?.execution || this.store.selectedNode !== launch.node || !this.store.selectedExecutorSub) return false;
    const sub = this.store.subs.get(this.store.selectedExecutorSub);
    const view = this.store.executors.get(launch.node);
    if (!sub?.active || !sub.synced || view?.available.state !== "ok") return false;
    const { id, generation } = launch.execution;
    if (!view.sessions.some((row) => row.session_id === id && row.generation === generation)) return false;
    this.treeSelection = executorSelection(launch.node, id, generation);
    this.pendingLaunch = null;
    return true;
  }

  private connect(): void {
    if (this.store.stoppedAuth || this.store.stoppedIncompatible || this.store.stoppedReload) return;
    this.openedThisAttempt = false;
    this.offeredLive = !this.viewer;
    this.store.noteDialAttempt(Date.now());
    this.pane = null;
    this.paneNodes.clear();
    this.paneInFlight = null;

    this.session.dial({
      allowCommands: () => this.store.capabilities.includes("commands"),
      maxBytes: () => this.store.maxServerMessageBytes,
      tickIntervalMs: () => this.store.tickIntervalMs,
      onOpen: () => {
        this.openedThisAttempt = true;
        this.textHalted = true;
        this.store.capabilities = [];
        this.store.wsOpen = true;
        this.store.reconnecting = false;
        this.store.defectMessage = null;

        this.sendJson({
          v: 1,
          type: "hello",
          id: this.nextId++,
          protocol: 1,
          // live_view is offered for owner browsers so "Watch live" knows if the server granted it.
          capabilities: this.viewer
            ? ["observe", "activity", ...ATTENTION_CAPABILITIES]
            : [
                "observe",
                "activity",
                "executor",
                "commands",
                "decision_decider_v1",
                "send",
                "transcript",
                "harness_transcript",
                "harness_transcript_tail",
                "endpoint_transcript_page",
                "endpoint_session_metadata",
                "endpoint_custom_title",
                "label_manage_v2",
                "message_body",
                "text_batch",
                "body_capture_reasons",
                "recipient_body",
                "read_continuity",
                ...(this.offeredLive ? ["live_view"] : []),
                "pane_view",
                ...ATTENTION_CAPABILITIES,
              ],
          require: ["observe"],
          client: { name: "mc-web", version: "0.1.0" },
        });

        const fleetSub = this.store.allocSub("fleet");
        const attSub = this.store.allocSub("attention");
        this.sendSubscribe(fleetSub.sub, { kind: "fleet" }, fleetSub.cursor);
        this.sendSubscribe(attSub.sub, { kind: "attention" }, attSub.cursor);

        if (this.store.selectedNode) {
          const nv = this.store.nodes.get(this.store.selectedNode);
          if (nv && nv.status !== "removed_retained") {
            const nodeSub = this.store.allocSub("node", this.store.selectedNode);
            this.store.selectedDetailSub = nodeSub.sub;
            this.sendSubscribe(nodeSub.sub, { kind: "node", node: this.store.selectedNode }, nodeSub.cursor);
          }
        }

        this.renderNow();
      },
      onBinaryFrame: () => {
        // Binary frames violate text-only contract -> close 1003/4400.
        this.store.defectMessage = "binary frame received";
      },
      onDecodeError: (err) => {
        this.store.defectMessage = err instanceof DecodeError ? err.message : "protocol decode error";
      },
      onMessage: (msg, progress, rawBytes) => {
        if (msg.type === "error" && msg.code === "lease_expired" && this.sendPrincipal !== undefined) {
          this.ws?.close(4401, "lease_expired");
          return;
        }
        if (msg.type === "hello") {
          const samePrincipal = this.sendPrincipal !== undefined && this.sendPrincipal === msg.actor.principal;
          const narrowedCaps = this.authorityDropped(msg);
          this.helloReadScope = msg.actor.read_scope;
          this.continuityPending = msg.capabilities.includes("read_continuity");
          if (this.sendPrincipal !== undefined) {
            if (!samePrincipal) {
              this.dropGrantScoped();
              this.store.clearChannel();
              this.confirmedReadScope = undefined;
              this.requestHistoryPage();
            } else if (this.continuityPending && this.confirmedReadScope && this.helloReadScope &&
                this.confirmedReadScope.epoch === this.helloReadScope.epoch) {
              this.pruneForReadmission(this.helloReadScope, msg.capabilities);
            } else if (this.continuityPending || this.confirmedReadScope !== undefined || narrowedCaps) {
              // No previously confirmed read scope under read_continuity, or missing/mismatched proof on the new hello:
              // discard grant-scoped server data before the first readmitted render (keep selection/layout).
              this.dropGrantScoped(msg.capabilities.includes("send") && !narrowedCaps, true);
              this.store.clearChannel();
              this.confirmedReadScope = undefined;
              this.requestHistoryPage();
            }
          }
        } else if (this.authorityDropped(msg)) {
          this.dropGrantScoped();
          if (this.store.channelNewerGap) this.store.clearChannel();
          this.renderNow();
        }
        if (this.receiveHarness(msg)) return;
        if (msg.type === "hello") {
          if (this.sendPrincipal !== msg.actor.principal) this.clearRequestControls();
          if (this.sendPrincipal !== msg.actor.principal || !msg.capabilities.includes("send")) this.clearSends();
          if (this.command?.request.verb === "compact") {
            const op = this.command;
            if (this.sendPrincipal !== msg.actor.principal || !msg.capabilities.includes("commands")) this.command = null;
            else if ((op.stage === "status" && op.uncertain) || (op.stage === "receipt" && ["effect_unknown", "admitted"].includes(op.receipt.outcome))) {
              const correlation = this.nextId++;
              this.command = {stage:"committing", request:op.request,requestId:op.requestId,correlation};
              this.sendJson({v:1,type:"lookup",id:correlation,request_id:op.requestId});
            }
          }
          this.existingStopInFlight.clear();
          this.clearAllExistingStopRetries();
          if (this.sendPrincipal !== msg.actor.principal || !msg.capabilities.includes("pane_view")) {
            this.existingStops.clear();
          } else {
            for (const [key, st] of this.existingStops) {
              if (st.stage === "pending" || st.stage === "uncertain") {
                const msgId = this.nextId++;
                this.existingStopInFlight.set(msgId, { key, kind: "lookup" });
                this.sendJson({
                  v: 1, type: "existing_pane_stop_lookup", id: msgId,
                  node: st.node, request_id: st.requestId,
                });
              }
            }
          }
          this.sendPrincipal = msg.actor.principal;
          // Hold cached/new text until continuity_ready proves the final scope (or immediately if legacy).
          this.textHalted = this.continuityPending;
          this.paneNodes.clear();
          if (msg.pane_view_node !== undefined) this.paneNodes.add(msg.pane_view_node);
          for (const node of msg.pane_view_nodes ?? []) this.paneNodes.add(node);
          this.maxClientMessageBytes = msg.limits.max_client_message_bytes;
          this.subscriptionLimit = Math.min(16, msg.limits.subscriptions_per_connection);
        }
        if (msg.type === "error" && this.store.failHistory(msg.re)) {
          this.renderNow();
          return;
        }
        if (this.receiveLive(msg)) return;
        if (this.receivePane(msg)) return;
        if (this.receiveSend(msg)) return;
        if (this.receiveChoice(msg)) return;
        const detailBefore = this.store.selectedDetailSub;
        if (msg.type === "prepared" && msg.re !== undefined) {
          const pending = this.pendingCommands.get(msg.re);
          if (pending?.phase === "prepare" && pending.requestId === msg.request_id) {
            this.pendingCommands.delete(msg.re);
            const { target } = pending;
            const p = msg.presentation;
            const param = (name: string) => p.params.find((item) => item.name === name)?.value;
            const view = this.store.executors.get(target.node);
            const row = view?.sessions.find((item) => item.session_id === target.sessionId && item.generation === target.generation);
            const approval = row?.attention.pending_approval;
            const mismatch = p.verb !== "decide" || p.node !== target.node ||
              p.selector.kind !== "execution" || p.selector.session_id !== target.sessionId ||
              p.selector.generation !== target.generation || param("approval_ref") !== target.approvalRef ||
              param("decision") !== pending.choice || param("tool_label") !== target.toolLabel ||
              param("expires_at") !== target.expiresAt || !sameApprovalFields(param("action"), target.action) ||
              !sameApprovalFields(param("binding"), target.binding);
            const current = !this.textHalted && this.store.wsOpen && this.store.capabilities.includes("commands") &&
              view?.available.state === "ok" && view.commands?.includes("decide") &&
              row?.attention.state === "awaiting_approval" && approval?.approval_ref === target.approvalRef &&
              approval.tool_label === target.toolLabel && approval.expires_at === target.expiresAt &&
              target.expiresAt * 1000 > this.store.nowServerMs(Date.now()) &&
              sameApprovalFields(approval.action, target.action) &&
              sameApprovalFields(row.binding, target.binding);
            if (mismatch || !current) {
              this.pendingByRequestId.delete(pending.requestId);
              this.store.executorDecisions.set(pending.key, { state: "refused", choice: pending.choice,
                code: mismatch ? "local_mismatch" : "local_changed", requestId: pending.requestId });
              this.renderNow();
              return;
            }
            const commitId = this.nextId++;
            this.pendingCommands.set(commitId, { ...pending, phase: "commit" });
            this.store.executorDecisions.set(pending.key, {
              state: "committing",
              choice: pending.choice,
              requestId: msg.request_id,
            });
            this.startRequestBudget(msg.request_id);
            this.sendJson({
              v: 1,
              type: "commit",
              id: commitId,
              request_id: msg.request_id,
              intent: msg.intent,
              digest: msg.digest,
            });
            this.renderNow();
            return;
          }
        } else if (msg.type === "receipt") {
          const fromId = msg.re !== undefined ? this.pendingCommands.get(msg.re) : undefined;
          if (fromId && fromId.requestId !== msg.request_id) return;
          if (msg.re !== undefined) this.pendingCommands.delete(msg.re);
          const tracked = fromId ?? this.pendingByRequestId.get(msg.request_id);
          if (tracked) {
            const state = this.store.executorDecisions.get(tracked.key);
            if (state?.requestId !== msg.request_id || state.state === "admitted" || state.state === "refused") return;
            const checking = state.state === "checking";
            if (state.state === "effect_unknown" && msg.outcome === "effect_unknown") return;
            if (checking && msg.outcome === "effect_unknown" && msg.code === "pending") {
              if (!this.requestCanPoll(msg.request_id)) return;
              this.store.executorDecisions.set(tracked.key, {
                state: "checking",
                choice: tracked.choice,
                requestId: msg.request_id,
                code: "pending",
              });
              this.scheduleRequestLookup();
            } else if (!checking && msg.outcome === "effect_unknown" && (msg.re !== undefined || msg.code === "pending")) {
              this.store.executorDecisions.set(tracked.key, {
                state: "committing",
                choice: tracked.choice,
                requestId: msg.request_id,
              });
            } else if (msg.outcome === "admitted") {
              this.stopRequestBudget(msg.request_id);
              this.pendingByRequestId.delete(msg.request_id);
              this.store.executorDecisions.set(tracked.key, {
                state: "admitted",
                choice: tracked.choice,
                requestId: msg.request_id,
              });
            } else if (msg.outcome === "refused") {
              this.stopRequestBudget(msg.request_id);
              this.pendingByRequestId.delete(msg.request_id);
              this.store.executorDecisions.set(tracked.key, {
                state: "refused",
                choice: tracked.choice,
                code: msg.code ?? "denied",
                requestId: msg.request_id,
              });
            } else if (msg.outcome === "effect_unknown") {
              this.expireRequest(msg.request_id);
            }
            this.renderNow();
            return;
          }
        } else if ((msg.type === "transcript" || msg.type === "message_body" || msg.type === "error")
            && msg.re !== undefined && this.pendingLegacyText.has(msg.re)) {
          const target = this.pendingLegacyText.get(msg.re)!;
          this.pendingLegacyText.delete(msg.re);
          this.store.settleLegacyText(target, msg);
          this.renderNow();
          return;
        } else if (msg.type === "transcript") {
          // A read abandoned by an authority drop (or never made) is not rendered.
          if (!this.pendingTranscripts.delete(msg.re)) return;
        } else if (msg.type === "message_body") {
          if (!this.pendingMessageBodies.delete(msg.re)) return;
        } else if (msg.type === "text_item") {
          this.receiveTextItem(msg);
          return;
        } else if (msg.type === "text_batch_done") {
          if (this.textBatch?.id === msg.re) {
            this.settleTextBatch();
            this.renderNow();
          }
          return;
        } else if (msg.type === "error" && msg.re !== undefined && msg.re === this.textBatch?.id) {
          this.settleTextBatch(msg.code);
          this.renderNow();
          return;
        } else if (msg.type === "error" && msg.re !== undefined) {
          const pending = this.pendingCommands.get(msg.re);
          if (pending) {
            this.pendingCommands.delete(msg.re);
            if (pending.phase === "lookup") {
              this.expireRequest(pending.requestId);
              return;
            }
            this.stopRequestBudget(pending.requestId);
            this.pendingByRequestId.delete(pending.requestId);
            this.store.executorDecisions.set(pending.key, {
              state: "refused",
              choice: pending.choice,
              code: msg.code,
              requestId: pending.requestId,
            });
            this.renderNow();
            return;
          }
          const bKey = this.pendingMessageBodies.get(msg.re);
          if (bKey) {
            this.pendingMessageBodies.delete(msg.re);
            // A rate-limited read is not a failure: the row waits, and every read waits for the backoff.
            if (msg.code === "rate_limited") {
              this.textBackoffUntil = Date.now() + TEXT_BACKOFF_MS;
              this.store.messageBodies.delete(bKey);
            } else {
              this.store.messageBodies.set(bKey, { loading: false, error: msg.code });
            }
            this.renderNow();
            return;
          }
          const tKey = this.pendingTranscripts.get(msg.re);
          if (tKey) {
            this.pendingTranscripts.delete(msg.re);
            const prev = this.store.transcripts.get(tKey);
            if (msg.code === "rate_limited") {
              this.textBackoffUntil = Date.now() + TEXT_BACKOFF_MS;
              if (prev?.replies) this.store.transcripts.set(tKey, { loading: false, replies: prev.replies, hasMore: prev.hasMore });
              else this.store.transcripts.delete(tKey);
            } else {
              this.store.transcripts.set(tKey, { loading: false, error: msg.code });
            }
            this.renderNow();
            return;
          }
        }
        const subscriptionChanged = this.receiveSubscription(msg);
        const commandChanged = this.receiveCommand(msg);
        const changed = this.store.applyMessage(msg, rawBytes, Date.now());
        if (msg.type === "gap" && msg.sub === "fleet" && msg.reset && msg.reason === "scope_changed") {
          // The store dropped the text read under the old scope; reads in flight are abandoned with it.
          this.pendingMessageBodies.clear();
          this.confirmedReadScope = undefined;
          this.helloReadScope = undefined;
          this.continuityPending = false;
          this.pendingLegacyText.clear();
          this.pendingTranscripts.clear();
          this.textBatch = null;
          this.textReads.clear();
          this.clearSends();
          this.clearRequestControls();
          this.executorRetry.clear();
        }
        if (msg.type === "continuity_ready" && msg.sub === "fleet") {
          const fleet = this.store.subs.get("fleet");
          if (fleet?.synced) {
            this.continuityPending = false;
            this.textHalted = false;
            if (msg.read_scope && msg.read_scope.epoch === fleet.streamEpoch) {
              if (this.confirmedReadScope) {
                this.pruneForReadmission(msg.read_scope, this.store.capabilities, this.confirmedReadScope);
              }
              this.confirmedReadScope = msg.read_scope;
            } else {
              this.dropGrantScoped(false, true);
              this.store.clearChannel();
              this.confirmedReadScope = undefined;
              // Drop unproved caches above, then allow fresh reads under the admitted grant.
              this.textHalted = false;
            }
            progress(this.store.tickIntervalMs, true);
            this.session.attempt = 0;
            this.readmit4403Active = false;
            this.reconcileSends();
            this.reconcileRequestControls();
            if (!this.viewer && !this.store.historyLoaded && !this.store.historyLoading) {
              this.requestHistoryPage();
            }
          }
        }
        if (msg.type === "subscribed" && msg.sub === "fleet" && msg.mode === "resume") {
          if (!this.continuityPending) {
            progress(this.store.tickIntervalMs, true);
            this.session.attempt = 0;
            this.readmit4403Active = false;
            this.reconcileSends();
            this.reconcileRequestControls();
          }
        }
        if (msg.type === "snapshot" && msg.final && msg.sub === "fleet") {
          this.applyPendingRoute();
          if (!this.continuityPending) {
            this.confirmedReadScope = undefined;
            progress(this.store.tickIntervalMs, true);
            this.session.attempt = 0;
            this.reconcileSends();
            this.reconcileRequestControls();
            this.readmit4403Active = false;
            if (!this.viewer && !this.store.historyLoaded && !this.store.historyLoading) {
              this.requestHistoryPage();
            }
          }
        }
        if (detailBefore && !this.store.selectedDetailSub && !subscriptionChanged) {
          this.store.subs.delete(detailBefore);
          this.sendJson({ v: 1, type: "unsubscribe", id: this.nextId++, sub: detailBefore });
          this.treeSelection = null;
        }
        this.syncExecutorSubs();
        if (msg.type === "hello") {
          this.store.live = null;
          this.followHash();
        }
        const followedLaunch = this.followLaunchedSession();
        if (changed || subscriptionChanged || commandChanged || followedLaunch ||
            msg.type === "hello" || msg.type === "continuity_ready") {
          this.renderNow();
        }
      },
      onClose: (code, reason) => {
        this.store.wsOpen = false;
        this.stopLiveTimers();
        this.clearAllExistingStopRetries();
        this.liveAttempt = 0;
        this.store.cancelHistory();
        this.stopSendPolls();
        this.pendingSends.clear();
        for (const [key, state] of this.sends) {
          if (!state.committed && state.stage === "sending") {
            this.sends.set(key, { ...state, stage: "refused", code: "connection_lost_before_commit" });
          }
        }
        this.pane = null;
        this.harnessView = null;
        this.paneNodes.clear();
        this.paneInFlight = null;
        for (const sub of this.executorSubs.values()) this.store.subs.delete(sub);
        this.executorRetry.clear();
        this.executorSubs.clear();
        this.pendingSubscriptions.clear();
        this.retireTextFrames();
        this.retireRequestFrames();
        this.store.executors.clear();
        this.store.executorRejections.clear();
        this.store.selectedExecutorSub = null;
        if (this.store.selectedDetailSub) this.store.subs.delete(this.store.selectedDetailSub);
        this.store.selectedDetailSub = null;
        if (this.command?.stage === "committing") {
          this.command = {
            ...this.command, stage: "status", uncertain: true,
            message: "Connection lost before a receipt arrived. Effect unknown. Check executor status before acting again.",
          };
        } else if (this.command?.stage === "preparing" || this.command?.stage === "review") {
          this.command = null;
        }

        if (!this.openedThisAttempt) {
          void this.handleFailedUpgrade();
          return;
        }

        this.handleOpenClose(code, reason);
      },
    });
  }

  private sendSubscribe(sub: string, scope: Record<string, unknown>, cursor?: string): void {
    const id = this.session.sendSubscribe(sub, scope, cursor);
    if (scope.kind === "node" || scope.kind === "executor") this.pendingSubscriptions.set(id, sub);
  }

  private async handleFailedUpgrade(): Promise<void> {
    try {
      if (await probeUpgradeAuth("/v1/mission-control/snapshot/attention")) {
        this.stopForReauth();
        return;
      }
      // Discard any 200 body and resume backoff for transient failures (e.g. 503).
    } catch {
      // Network error -> backoff.
    }
    this.scheduleBackoff();
  }

  private handleOpenClose(code: number, reason = ""): void {
    if (code === 4400) {
      this.store.stoppedReload = true;
      this.store.reconnecting = false;
      this.renderNow();
      return;
    }
    if (code === 4409) {
      this.store.stoppedIncompatible = true;
      this.store.reconnecting = false;
      this.renderNow();
      return;
    }
    // Routine lease_expired retains proven grant-scoped state until readmission's hello/continuity_ready
    // and reconnects with capped backoff + jitter; non-lease 4401 (invalid/expired credentials) is final.
    if (code === 4401) {
      if (reason === "lease_expired" && this.sendPrincipal !== undefined && this.confirmedReadScope !== undefined) {
        this.suspendGrantScopedReads();
      } else {
        this.dropGrantScoped(true, this.sendPrincipal !== undefined);
      }
      if (reason === "lease_expired") {
        this.scheduleBackoff();
        return;
      }
      this.stopForReauth();
      return;
    }
    if (code === 4403) {
      this.dropGrantScoped(true, this.sendPrincipal !== undefined);
      this.confirmedReadScope = undefined;
      this.helloReadScope = undefined;
      this.continuityPending = false;
      this.renderer.clearDrafts();
      this.clearSends();
      this.clearRequestControls();
      this.command = null;
      this.pendingLaunch = null;
      this.launchDraft = { team: "", base: "", brief: "" };
      this.expandedNodes.clear();
      this.hiddenHosts.clear();
      this.treeSelection = null;
      this.store.invalidateOnPolicyOrScope();
      if (this.readmit4403Active) {
        this.stopForReauth();
        return;
      }
      this.readmit4403Active = true;
      this.store.reconnecting = true;
      this.renderNow();
      this.connect();
      return;
    }
    this.scheduleBackoff();
  }

  private stopForReauth(): void {
    this.confirmedReadScope = undefined;
    this.helloReadScope = undefined;
    this.continuityPending = false;
    this.renderer.clearDrafts();
    this.clearSends();
    this.clearRequestControls();
    this.store.stoppedAuth = true;
    // The shell's synchronizer token belongs to the dead session; offer Sign in only.
    document.querySelector("form[action='/logout']")?.setAttribute("hidden", "");
    this.store.reconnecting = false;
    this.command = null;
    this.pendingLaunch = null;
    this.launchDraft = { team: "", base: "", brief: "" };
    this.store.clearAllForReauth();
    this.renderNow();
  }

  private scheduleBackoff(): void {
    this.store.reconnecting = true;
    this.renderNow();
    this.session.scheduleReconnect(() => this.connect());
  }
}

if (typeof window !== "undefined") {
  window.addEventListener("DOMContentLoaded", () => {
    const liveRoot = document.getElementById("mc-live");
    if (!liveRoot) return;
    if (nextReturn()) {
      liveRoot.hidden = true;
      document.getElementById("mc-ssr")?.setAttribute("hidden", "");
      location.replace("/next/");
      return;
    }
    const ssrRoot = document.getElementById("mc-ssr");
    const client = new MissionControlClient(liveRoot, ssrRoot);
    client.start();
  });
} else {
  (globalThis as { __mcClientClass?: typeof MissionControlClient }).__mcClientClass = MissionControlClient;
}
