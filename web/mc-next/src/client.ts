import { ATTENTION_CAPABILITIES } from "../../mc-roster/src/attention_schema.ts";
import { ExecutorRetry } from "../../mc-roster/src/executor-retry.ts";
import { reconnectDelay } from "../../mc-roster/src/socket-retry.ts";
import { probeUpgradeAuth, SessionClient } from "../../mc-roster/src/session-client.ts";
import { prependHarnessPage, retryableHarnessPageError } from "../../mc-roster/src/harness-pages.ts";
/**
 * The preview client's connection: the existing Mission Control WebSocket protocol, decoded by the
 * shared strict decoders and projected by the shared RosterStore. The server grants each optional command capability.
 *
 * Message text is fetched lazily for rows on screen. Where the server offers `text_batch`, the
 * queued rows go as one page request (sent messages by message id, replies by message id and exact
 * seq) and each row's answer arrives as its origin node answers. Otherwise the two single reads:
 *   a sent message:  `message_body` (node, message_id) on the sender's node;
 *   a reply:         `transcript` (node, message_id) on the node that recorded the reply.
 * Both share the server's per-sign-in transcript budget (30 a minute by default; a refused attempt
 * does not count; a batch counts once), so one request is in flight at a time, and a
 * `rate_limited` answer backs off and retries. It is never shown as "unavailable".
 */
import { DecodeError, decodeServerMessage, utf8ByteLength } from "../../mc-roster/src/protocol.ts";
import type { HarnessLiveRow, HarnessPage, ServerMessage, TextItem, RecipientReceipt, ReadContinuity } from "../../mc-roster/src/protocol.ts";
import { TextReadRetry } from "../../mc-roster/src/text-read.ts";
import { bodyTextKey, exactReplyKey, legacyTextRequest, RosterStore, transcriptKey, readScopeAllows } from "../../mc-roster/src/projection.ts";
import { choiceAnswers, choiceSubmitReady, executorAllowsCommand, interruptReason, newCommandRequestId, reviewMatches, nativeSubmission } from "../../mc-roster/src/commands.ts";
import type { ChoiceUi, ExecutorCommand } from "../../mc-roster/src/commands.ts";
import type { LabelFailure, LabelResult, PreparedCommand } from "../../mc-roster/src/protocol.ts";
import { executorTargets } from "../../mc-roster/src/tree.ts";
import { sendable } from "../../mc-roster/src/conversations.ts";
import { INLINE_DECIDE, adoptPrincipal, forgetPlaces, attestedGeneration, choiceRequestKey, decisionKey, hasUsableAction } from "./model.ts";
import type { Conversation } from "./model.ts";
import type { ExecutorBinding, ExecutorPendingAction } from "../../mc-roster/src/protocol.ts";

export type ChoiceTarget = Pick<ChoiceUi, "node" | "session_id" | "generation" | "turn_id" | "choice_id"> & {
  expires_at: number;
};

type ClosedChoiceCommit = ChoiceTarget & { stage: "committing"; requestId: string; correlation: number };
type NextChoiceUi = (Exclude<ChoiceUi, { stage: "committing" }> | ClosedChoiceCommit) &
  { expires_at: number; correlation?: number };

export type SessionAction = "stop" | "interrupt" | "compact";
type SessionCommand = Extract<ExecutorCommand, { verb: SessionAction }>;

interface SessionTarget {
  command: SessionCommand;
  binding: ExecutorBinding;
}

type SessionActionState = {
  target: SessionTarget;
  requestId: string;
} & (
  | { stage: "preparing" | "committing"; correlation: number }
  | { stage: "review"; prepared: PreparedCommand }
  | { stage: "admitted" | "unknown" | "not_written" }
  | { stage: "refused"; code: string }
);

/** An executor-held approval, exactly as the executor reported it: what `decide` must name. */
export interface DecideTarget {
  node: string;
  session: string;
  generation: number;
  /** The conversation generation the executor attested this approval to. */
  convGeneration: number;
  toolLabel: string;
  /** Seconds, as the executor reported it. */
  expiresAt: number;
  approvalRef: string;
  action?: ExecutorPendingAction;
  /** The executor's attested binding the card was shown under; the prepared echo must name it. */
  binding: ExecutorBinding;
}

/** The prepared echo names exactly the binding the card was shown under; an absent echo never matches. */
function sameBinding(echoed: unknown, shown: ExecutorBinding): boolean {
  const e = echoed as Partial<ExecutorBinding> | null | undefined;
  return typeof e === "object" && e !== null && e.endpoint === shown.endpoint &&
    e.state_epoch === shown.state_epoch && e.incarnation === shown.incarnation;
}

function sameActionFields(current: ExecutorPendingAction, shown: ExecutorPendingAction | undefined): boolean {
  return shown !== undefined && Object.keys(current).every((key) => key === "subject" || key === "more" || key === "withheld") &&
    current.subject === shown.subject && current.more === shown.more && current.withheld === shown.withheld;
}

/** A decision in these states blocks another for the same approval: in flight, admitted, or not settled. */
export function decisionBusy(state: string | undefined): boolean {
  return state === "review" || state === "preparing" || state === "committing" || state === "admitted" || state === "effect_unknown";
}

/** What this connection knows about one node's executor: only "ok" is a complete read. */
export type ExecutorRead = "ok" | "loading" | "unreachable" | "refused" | "not_read";

/**
 * One browser send from a conversation, as the current client sends it (prepare, then commit).
 *   preparing:  asked the server to bind it; nothing is committed yet;
 *   committing: committed; only a receipt settles it;
 *   sent:       the receipt admitted it (the message id is the daemon's);
 *   refused:    a server code, or a local_* check that stopped it before commit;
 *   unknown:    the durable record reports a terminal ambiguous effect.
 */
export interface SendState {
  resolution?: LabelFailure;
  stage: "preparing" | "committing" | "sent" | "refused" | "unknown";
  text: string;
  requestId: string;
  conversation: string;
  stateEpoch: string;
  at: number;
  seenMessageKeys: Set<string>;
  alias?: string;
  code?: string;
  messageId?: string;
  commitId?: string;
  delivery?: string;
  /** Set once the composer has handled a confirmed send's draft. */
  cleared?: boolean;
}

export function sendBusy(stage: string | undefined): boolean {
  return stage === "preparing" || stage === "committing";
}

export type Change = "data" | "status";
type Listener = (change: Change) => void;

export interface FetchJob {
  kind: "body" | "reply";
  node: string;
  messageId: string;
  after?: number;
  legacy?: boolean;
  /** A reply's exact seq: read alone through `text_batch`. */
  seq?: number;
  receipt?: RecipientReceipt;
}

/** One session's harness transcript page, read with the existing `harness_transcript` request. */
interface HarnessCheckpoint { incarnation: string; offset: number }

interface HarnessTiming {
  startedAt: number;
  requests: number;
  firstMs?: number;
}

export interface HarnessView {
  timing: HarnessTiming;
  binding: string;
  liveBefore?: HarnessCheckpoint;
  node: string;
  session: string;
  pending?: number;
  pendingCursor?: string;
  retryPending?: boolean;
  retryCursor?: string;
  page?: HarnessPage;
  error?: string;
}

export interface HarnessLiveView {
  timing: HarnessTiming;
  key: string;
  binding: string;
  node: string;
  session: string;
  request?: { id: number; sub: string };
  checkpoint?: HarnessCheckpoint;
  rows: HarnessLiveRow[];
  state: "opening" | "live" | "reconnecting" | "gap" | "unsupported" | "error";
  error?: string;
}

const LIVE_HARNESS_ROWS = 256;

/** One text_batch: a page of rows, well inside the 16 KiB client frame. */
const BATCH_ROWS = 100;
const BATCH_BYTES = 12 * 1024;
const RECONNECT_BASE_MS = 1_000;
const RECONNECT_CAP_MS = 30_000;
const AUTHORITY_CODES = new Set(["revoked", "policy_changed", "lease_expired", "unauthenticated"]);

export function jobKey(job: FetchJob): string {
  return `${job.kind}\0${bodyTextKey(job.node, job.messageId, job.receipt)}\0${job.seq ?? ""}`;
}

const TRANSIENT_LIVE = new Set(["rate_limited", "unavailable", "busy", "timeout", "reconnecting"]);

export type DecisionHistoryFact = {
  event_id: string; kind: number; outcome: number; settled_unix_ms: number;
  target?: { execution?: { node: string; session_id: string; generation: number }; endpoint?: { node: string; endpoint: string } };
};
export type DecisionHistorySource = {
  source_id: string; status: string; facts: DecisionHistoryFact[];
  next_cursor?: string; retained_from_unix_ms?: number;
};

type Decision = { key: string; requestId: string; choice: "approve" | "deny"; target: DecideTarget };
type DecisionReview = { decision: Decision; prepared: PreparedCommand; timer: number };

export class Client {
  readonly store = new RosterStore();
  /** Why protected content was last cleared (a revocation, a policy change, an expired lease). */
  authorityLost: string | null = null;
  historyError?: string;
  dh: { sources: Map<string, DecisionHistorySource>; loading: boolean; error?: string; pending?: number; paged?: boolean } =
    { sources: new Map(), loading: false };
  receiveDh?: (msg: any) => boolean;
  sessionHistory: {
    key: string;
    node: string;
    endpoint?: string;
    store: RosterStore;
    pending?: number;
    error?: string;
    refreshNeeded?: boolean;
    retryHistory?: { before?: string; jump: boolean };
  } | null = null;
  private resumeAfterOlder = false;
  private pendingHistoryRecovery: { before?: string; jump: boolean } | null = null;
  /** Set when the client stopped: "auth" needs a new sign-in, "incompatible" a newer client, "reload" a page reload. */
  stopped: "auth" | "incompatible" | "reload" | null = null;
  /** Bumped whenever protected content is cleared; a reply from an older epoch is dropped. */
  epoch = 0;

  private readonly controlSession = new SessionClient();
  private get ws(): WebSocket | null { return this.controlSession.ws; }
  private set ws(ws: WebSocket | null) { this.controlSession.ws = ws; }
  private get nextId(): number { return this.controlSession.nextId; }
  private set nextId(id: number) { this.controlSession.nextId = id; }
  private listeners = new Set<Listener>();
  private probingAdmission = false;
  private readmitting = false;
  private queue: FetchJob[] = [];
  private inFlight: { id: number; job: FetchJob; epoch: number } | null = null;
  /** The text_batch in flight: its unanswered jobs by exact key. */
  private pumpQueued = false;
  private batch: { id: number; jobs: Map<string, FetchJob>; epoch: number } | null = null;
  private textReads = new TextReadRetry();
  /** Set when authority is lost; no read is sent again until a new connection is admitted. */
  private halted = false;
  /** False until this connection's own hello arrives; no projection frame applies before it. */
  private admitted = false;
  /**
   * Which generation each row belongs to, per address, known only for rows this tab saw arrive
   * live while that endpoint reported that generation. The protocol binds no row to a generation,
   * so history and replayed rows stay unbound.
   */
  readonly bindings = new Map<string, Map<string, number>>();
  readonly arrivals = new WeakMap<Map<string, number>, number>();
  arrival = 0;
  /** Executor subscriptions on this connection, by node; and subscribe ids awaiting an answer. */
  private readonly executorRetry = new ExecutorRetry();
  private readonly attRejections = new Map<string, string>();
  private executorSubs = new Map<string, string>();
  private pendingSubs = new Map<number, string>();
  private subscriptionLimit = 16;
  /** In-flight decide frames by correlation id, and by request id for a pushed receipt. */
  readonly choices = new Map<string, NextChoiceUi>();
  private readonly choiceLookupOnReconnect = new Set<string>();

  private decideById = new Map<number, Decision>();
  private decisionReviews = new Map<string, DecisionReview>();
  private decideByRequest = new Map<string, { key: string; choice: "approve" | "deny" }>();
  /** Lookups of an unsettled decision's original receipt, by correlation id; and requests already looked up. */
  private lookupById = new Map<number, { key: string; requestId: string; choice: "approve" | "deny" }>();
  private readonly reconciled = new Set<string>();
  /** Browser sends by conversation key; their frames by correlation id and by request id. */
  readonly sends = new Map<string, SendState>();
  readonly outgoing = new Map<string, SendState>();
  private unsettledDrafts = new Map<string, string>();
  sendDisplay?: string;
  launchActor?: { principal: string; display: string };
  receiveLabel?: (msg?: LabelResult) => void;
  receiveLaunch?: (msg: ServerMessage) => boolean;

  launchFrame(frame: Record<string, unknown>): number | undefined {
    if (!this.store.wsOpen || !this.has(frame.type === "label_set" ? "label_manage_v2" : "commands")) return;
    const id = this.nextId++;
    const message = { ...frame, v: 1, id };
    if (utf8ByteLength(JSON.stringify(message)) > this.maxClientMessageBytes) return;
    this.send(message);
    return id;
  }
  receiveWorkspace?: (msg: ServerMessage) => boolean;
  receiveWorkspacePane?: (msg: ServerMessage) => boolean;
  private readonly paneNodes = new Set<string>();

  canWatchPane(node: string): boolean {
    const source = this.store.nodes.get(node);
    return !this.viewer && this.has("pane_view") && this.paneNodes.has(node) &&
      source?.status === "healthy" && !source.history_hidden;
  }

  focusWorkspaceNode(node: string | null): void {
    this.store.selectedNode = node;
    this.syncExecutors();
  }

  workspaceFrame(frame: { type: "pane_view"; node: string; session_id: string; generation: number }
    | { type: "subscribe"; sub: string; scope: { kind: "live_view"; node: string; session_id: string; generation: number } }
    | { type: "unsubscribe"; sub: string }): number | undefined {
    if (this.viewer || !this.store.wsOpen ||
        (frame.type === "pane_view" && (document.hidden || !this.canWatchPane(frame.node)))) return;
    const id = this.nextId++;
    this.send({ ...frame, v: 1, id });
    return id;
  }

  private sendScope?: string;
  private confirmedReadScope?: ReadContinuity;
  private helloReadScope?: ReadContinuity;
  private sendById = new Map<number, string>();
  private sendPolls = new Map<string, number>();
  readonly sessionActions = new Map<string, SessionActionState>();
  private maxClientMessageBytes = 16_384;
  /** The harness transcript page on screen (one at a time, read-only). */
  harness: HarnessView | null = null;
  harnessLive: HarnessLiveView | null = null;
  private harnessLiveTimer: number | undefined;
  private harnessLiveSocket: WebSocket | null = null;
  private harnessLiveAttempt = 0;
  private harnessLivePrincipal: string | undefined;

  constructor(readonly viewer: boolean) {}

  on(listener: Listener): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  private dataTimer: number | null = null;

  private emit(change: Change, immediate = false): void {
    if (change !== "data") {
      for (const l of this.listeners) l(change);
      return;
    }
    for (const [key, review] of this.decisionReviews) {
      if (!this.stillCurrent(review.decision.target)) this.removeDecisionReview(key);
    }
    if (immediate || this.halted) {
      if (this.dataTimer !== null) {
        window.clearTimeout(this.dataTimer);
        this.dataTimer = null;
      }
      for (const l of this.listeners) l("data");
      return;
    }
    if (this.dataTimer !== null) return;
    this.dataTimer = window.setTimeout(() => {
      this.dataTimer = null;
      for (const l of this.listeners) l("data");
    }, 16);
  }

  has(capability: string): boolean {
    return this.store.capabilities.includes(capability);
  }

  start(): void {
    this.connect();
    document.addEventListener("visibilitychange", () => {
      if (document.visibilityState !== "visible" || this.stopped) return;
      if (!this.ws) this.connect();
      else if (this.admitted && Date.now() - this.store.lastServerMessageAtMs > 2 * this.store.tickIntervalMs) {
        this.ws.close(4000, "revalidate after sleep");
      }
    });
  }

  /** Ask for a row's text. Newest asks go first: they are what the reader is looking at. */
  want(job: FetchJob): void {
    if (this.viewer || (job.legacy && this.store.legacyTextState(job)?.error !== "unsupported")) return;
    if (!job.legacy && job.kind === "body") {
      const cached = this.store.messageBodies.get(bodyTextKey(job.node, job.messageId, job.receipt));
      // An observer callback can outlive the pending row that scheduled it.
      if (cached && !cached.loading && "body" in cached) return;
    }
    const key = jobKey(job);
    if ((this.inFlight && jobKey(this.inFlight.job) === key) || this.batch?.jobs.has(key)) return;
    this.queue = [job, ...this.queue.filter((j) => jobKey(j) !== key)];
    // Rows asked for together (one scroll, one render) go out together, as one page.
    if (this.pumpQueued) return;
    this.pumpQueued = true;
    queueMicrotask(() => {
      this.pumpQueued = false;
      this.pump();
    });
  }

  private pump(): void {
    if (this.halted || this.inFlight || this.batch || !this.store.wsOpen || this.queue.length === 0) return;
    const wait = this.textReads.backoffUntil - Date.now();
    if (wait > 0) {
      if (this.controlSession.timer === null) this.controlSession.timer = window.setTimeout(() => { this.controlSession.timer = null; this.pump(); }, wait);
      return;
    }
    if (this.has("text_batch") && this.pumpBatch()) return;
    const job = this.queue.shift()!;
    const id = this.nextId++;
    this.inFlight = { id, job, epoch: this.epoch };
    this.watchText(id);
    const key = bodyTextKey(job.node, job.messageId, job.receipt);
    if (job.legacy) {
      if (this.store.legacyTextState(job)?.error === "unsupported") {
        this.store.startLegacyText(job);
        this.send(legacyTextRequest(id, job));
      } else {
        this.inFlight = null;
        this.textReads.finish(id);
        this.pump();
      }
    } else if (job.kind === "body") {
      this.store.messageBodies.set(key, { loading: true });
      this.send({ v: 1, type: "message_body", id, node: job.node, message_id: job.messageId });
    } else {
      const prev = this.store.transcripts.get(key);
      this.store.transcripts.set(key, { loading: true, replies: prev?.replies, hasMore: prev?.hasMore });
      this.send({ v: 1, type: "transcript", id, node: job.node, message_id: job.messageId,
        ...(job.after !== undefined ? { after: job.after } : {}) });
    }
  }

  /** Sends the queued bodies and exact replies as one text_batch. False when none can go that way. */
  private pumpBatch(): boolean {
    const jobs = new Map<string, FetchJob>();
    const items: { node: string; message_id: string; seq?: number; receipt?: RecipientReceipt }[] = [];
    let bytes = 64;
    const rest: FetchJob[] = [];
    for (const job of this.queue) {
      const batchable = !job.legacy && (job.kind === "body" || job.seq !== undefined);
      const item = job.seq === undefined ? { node: job.node, message_id: job.messageId, receipt: job.receipt }
        : { node: job.node, message_id: job.messageId, seq: job.seq };
      const size = JSON.stringify(item).length + 1;
      if (!batchable || items.length >= BATCH_ROWS || bytes + size > BATCH_BYTES) {
        rest.push(job);
        continue;
      }
      bytes += size;
      items.push(item);
      jobs.set(jobKey(job), job);
    }
    if (!items.length) return false;
    this.queue = rest;
    const id = this.nextId++;
    this.batch = { id, jobs, epoch: this.epoch };
    this.watchText(id);
    for (const job of jobs.values()) {
      const key = bodyTextKey(job.node, job.messageId, job.receipt);
      if (job.kind === "body") this.store.messageBodies.set(key, { loading: true });
      else if (job.seq !== undefined) this.store.exactReplies.set(exactReplyKey(job.node, job.messageId, job.seq), { loading: true });
    }
    this.send({ v: 1, type: "text_batch", id, items });
    return true;
  }

  /** Settles a text_batch frame. Returns true when the message belonged to the batch in flight. */
  private settleBatch(msg: ServerMessage): boolean {
    const b = this.batch;
    if (!b || !("re" in msg) || msg.re !== b.id) return false;
    if (msg.type === "text_item") {
      if (b.epoch === this.epoch) this.applyItem(b, msg);
      return true;
    }
    if (msg.type !== "text_batch_done" && msg.type !== "error") return false;
    this.batch = null;
    this.textReads.finish(b.id);
    if (b.epoch === this.epoch) {
      const code = msg.type === "error" ? msg.code : "deferred";
      for (const job of b.jobs.values()) this.settleBatchJob(job, code);
      this.emit("data");
    }
    this.pump();
    return true;
  }

  private watchText(id: number): void {
    this.textReads.watch(id, () => {
      this.settleFetch({ v: 1, type: "error", re: id, code: "deferred", fatal: false });
    });
  }

  private settleBatchJob(job: FetchJob, code: string): void {
    const states = job.seq === undefined ? this.store.messageBodies : this.store.exactReplies;
    const key = job.seq === undefined ? bodyTextKey(job.node, job.messageId, job.receipt)
      : exactReplyKey(job.node, job.messageId, job.seq);
    if (this.textReads.retry(jobKey(job), code)) {
      states.delete(key);
      this.queue.push(job);
    } else {
      states.set(key, { loading: false, error: code });
    }
  }

  private applyItem(b: NonNullable<Client["batch"]>, msg: TextItem): void {
    const item: FetchJob = msg.seq === undefined ? { kind: "body", node: msg.node, messageId: msg.message_id, receipt: msg.receipt }
      : { kind: "reply", node: msg.node, messageId: msg.message_id, seq: msg.seq };
    const key = jobKey(item);
    const job = b.jobs.get(key);
    if (!job) return;
    b.jobs.delete(key);
    if (msg.code !== undefined) {
      this.settleBatchJob(job, msg.code);
    } else {
      this.textReads.settled(key);
      this.store.applyTextItem(msg);
    }
    this.emit("data");
  }

  /** Settles the in-flight fetch. Returns true when the message was its answer. */
  private settleFetch(msg: ServerMessage): boolean {
    if (this.settleBatch(msg)) return true;
    const f = this.inFlight;
    if (!f || !("re" in msg) || msg.re !== f.id) return false;
    if (msg.type !== "message_body" && msg.type !== "transcript" && msg.type !== "error") return false;
    this.inFlight = null;
    this.textReads.finish(f.id);
    if (f.epoch !== this.epoch) return true;
    const key = transcriptKey(f.job.node, f.job.messageId);
    if (f.job.legacy) {
      this.store.settleLegacyText(f.job, msg);
    } else if (msg.type === "error") {
      if (this.textReads.retry(jobKey(f.job), msg.code)) {
        if (f.job.kind === "body") this.store.messageBodies.delete(key);
        else {
          const prev = this.store.transcripts.get(key);
          if (prev?.replies) this.store.transcripts.set(key, { loading: false, replies: prev.replies, hasMore: prev.hasMore });
          else this.store.transcripts.delete(key);
        }
        this.queue.push(f.job);
      } else if (f.job.kind === "body") {
        this.store.messageBodies.set(key, { loading: false, error: msg.code });
      } else {
        this.store.transcripts.set(key, { loading: false, error: msg.code, replies: this.store.transcripts.get(key)?.replies });
      }
    } else {
      this.textReads.settled(jobKey(f.job));
      this.store.applyMessage(msg, 0, Date.now());
    }
    this.emit("data");
    this.pump();
    return true;
  }

  private send(msg: Record<string, unknown>): void {
    this.controlSession.send(msg);
  }

  private loseAuthority(reason: string): void {
    const control = this.ws;
    this.dropProtected(reason);
    this.ws = null;
    this.store.wsOpen = false;
    control?.close(4000, "authority lost");
    this.readmit();
  }

  private suspendReads(): void {
    this.dh.pending = undefined;
    this.dh.loading = false;
    if (this.sessionHistory) {
      const req = this.sessionHistory.store.historyRequest;
      if (req && (req.before !== undefined || req.jump)) {
        this.sessionHistory.retryHistory = { before: req.before, jump: req.jump };
      }
      this.sessionHistory.pending = undefined;
      this.sessionHistory.store.cancelHistory();
      if (!this.sessionHistory.store.historyLoaded && !this.sessionHistory.retryHistory) this.sessionHistory = null;
      else if (this.sessionHistory.store.historyLoaded) this.sessionHistory.refreshNeeded = true;
    }
    this.controlSession.clearTimer();
    const pending = [...(this.batch?.jobs.values() ?? [])];
    if (this.inFlight) pending.push(this.inFlight.job);
    for (const job of pending) {
      if (job.legacy) {
        const key = job.seq === undefined ? transcriptKey(job.node, job.messageId) : exactReplyKey(job.node, job.messageId, job.seq);
        if (job.seq === undefined) this.store.messageBodies.set(key, { loading: false, error: "unsupported" });
        else this.store.exactReplies.set(key, { loading: false, error: "unsupported" });
      }
    }
    const interrupted = new Set(pending.map(jobKey));
    this.queue = [...pending, ...this.queue.filter((job) => !interrupted.has(jobKey(job)))];
    this.inFlight = null;
    this.batch = null;
    this.textReads.clear();
    if (this.store.historyRequest && (this.store.historyRequest.before !== undefined || this.store.historyRequest.jump)) {
      this.pendingHistoryRecovery = {
        before: this.store.historyRequest.before,
        jump: this.store.historyRequest.jump,
      };
    }
    this.store.cancelHistory();
    if (this.harness?.pending !== undefined) {
      this.harness = {
        ...this.harness,
        pending: undefined,
        retryPending: true,
        retryCursor: this.harness.pendingCursor,
        pendingCursor: undefined,
      };
    }
    this.pauseHarnessLive();
  }

  private hideUnprovenReads(): void {
    this.sessionHistory = null;
    this.clearSends();
    this.pendingHistoryRecovery = null;
    for (const [key, choice] of this.choices) {
      if (choice.stage === "unknown" || choice.stage === "checking" || choice.stage === "committing") {
        this.choices.set(key, { ...choice, stage: "unknown" });
      } else this.choices.delete(key);
    }
    this.store.clearGrantScoped();
    this.store.clearChannel();
    this.harness = null;
    this.closeHarnessLive();
    this.queue = [];
  }

  private pruneForReadmission(proof: ReadContinuity, caps: string[], previous = this.confirmedReadScope): void {
    proof = {
      ...proof,
      body: caps.includes("message_body") ? proof.body : [],
      reply: caps.includes("transcript") ? proof.reply : [],
    };
    const oldSources = new Map(previous?.sources.map((source) => [source.node, source]));
    const sources = new Map(proof.sources.map((source) => [source.node, source]));
    const witnesses = new Map(proof.witnesses.map((witness) => [witness.endpoint, witness]));
    const visible = (node: string) => {
      const source = sources.get(node);
      const old = oldSources.get(node);
      return !!source && !!old && previous?.epoch === proof.epoch &&
        source.via_hub === old.via_hub && source.origin === old.origin &&
        !this.store.nodes.get(node)?.history_hidden;
    };
    const textSourceCurrent = (node: string) => visible(node) && !!sources.get(node)?.origin;
    const witnessed = (node: string, endpoint: string, stateEpoch: string | undefined, incarnation: number) => {
      const witness = witnesses.get(endpoint);
      return textSourceCurrent(node) &&
        witness?.state_epoch === stateEpoch && witness?.incarnation === incarnation;
    };
    const recipientCurrent = (receipt: RecipientReceipt) => caps.includes("recipient_body") && witnessed(
      receipt.recipient.split("@").at(-1)!, receipt.recipient, receipt.state_epoch, receipt.incarnation);
    if (this.sessionHistory) {
      const { node, endpoint } = this.sessionHistory;
      if ((endpoint && !caps.includes("session_history_v1")) || !visible(node) || !readScopeAllows(proof.observe, node, endpoint)) {
        this.sessionHistory = null;
      } else {
        this.sessionHistory.store.restrictRetainedReads(proof, visible, textSourceCurrent, recipientCurrent);
      }
    }
    for (const [key, choice] of this.choices) {
      if (!visible(choice.node) || !readScopeAllows(proof.observe, choice.node) ||
          !caps.includes("executor") || !caps.includes("commands")) {
        this.choices.delete(key);
        this.choiceLookupOnReconnect.delete(key);
      }
    }
    const scopedRows = this.sessionHistory?.store.channelRows ?? [];
    this.store.restrictRetainedReads(proof, visible, textSourceCurrent, recipientCurrent, scopedRows);
    const retained = new Set([...this.store.channelRows, ...scopedRows]
      .flatMap((row) => row.rowKind === "message" ? [row.message_id] : []));
    this.queue = this.queue.filter((job) => {
      if (!visible(job.node) || !retained.has(job.messageId)) return false;
      if (job.receipt) {
        const r = job.receipt;
        return caps.includes("recipient_body") && witnessed(job.node, r.recipient, r.state_epoch, r.incarnation);
      }
      return readScopeAllows(job.kind === "body" ? proof.body : proof.reply, job.node);
    });
    const keep = (view: HarnessView | HarnessLiveView) => {
      const [key, epoch] = JSON.parse(view.binding) as [string, string | undefined];
      const [node, endpoint, incarnation] = JSON.parse(key) as [string, string, number];
      return node === view.node && readScopeAllows(proof.observe, node, endpoint) &&
        witnessed(node, endpoint, epoch, incarnation);
    };
    if (this.harnessLive && (!caps.includes("harness_live_lane") ||
        !caps.includes("harness_transcript") || !keep(this.harnessLive))) this.closeHarnessLive();
    if (this.harness && (!caps.includes("harness_transcript") || !keep(this.harness))) this.harness = null;
    for (const [id, state] of this.outgoing) {
      const [node, endpoint, incarnation] = JSON.parse(state.conversation) as [string, string, number];
      if (caps.includes("send") && witnessed(node, endpoint, state.stateEpoch, incarnation)) continue;
      if (state.stage === "committing" || state.stage === "unknown") this.unsettledDrafts.set(state.conversation, state.text);
      this.outgoing.delete(id);
      if (this.sends.get(state.conversation)?.requestId === id) this.sends.delete(state.conversation);
    }
  }

  private pauseHarnessLive(): void {
    if (this.harnessLiveTimer !== undefined) window.clearTimeout(this.harnessLiveTimer);
    this.harnessLiveTimer = undefined;
    const ws = this.harnessLiveSocket;
    this.harnessLiveSocket = null;
    const view = this.harnessLive;
    if (view) {
      view.request = undefined;
      if (view.state === "live" || view.state === "opening") view.state = "reconnecting";
    }
    ws?.close(1000, "control reconnecting");
  }

  private reconnectSoon(): void {
    this.store.reconnecting = true;
    this.controlSession.scheduleReconnect(() => this.connect());
  }

  private async confirmUpgradeFailure(): Promise<void> {
    if (this.probingAdmission) return;
    this.probingAdmission = true;
    try {
      if ((await probeUpgradeAuth("/v1/mission-control/snapshot/fleet", true)) && !this.ws) {
        this.dropProtected("unauthenticated");
        this.stopped = "auth";
        this.store.reconnecting = false;
        this.emit("data");
      }
    } catch {
      // A failed probe is still a network failure.
    } finally {
      this.probingAdmission = false;
      if (!this.ws && !this.stopped) this.reconnectSoon();
    }
  }

  signOut(): void {
    this.stopped = "auth";
    const socket = this.ws;
    this.ws = null;
    socket?.close();
    this.unsettledDrafts.clear();
    this.dropProtected("revoked");
    forgetPlaces();
  }

  /** Clears everything the grant protected: rows, names, bodies and replies, and pending fetches. */
  private dropProtected(reason: string): void {
    this.sessionHistory = null;
    this.dh = { sources: new Map(), loading: false };
    this.pendingHistoryRecovery = null;
    this.halted = true;
    this.choices.clear();
    this.choiceLookupOnReconnect.clear();
    this.receiveLabel = undefined;
    this.epoch++;
    this.authorityLost = reason;
    this.launchActor = this.receiveLaunch = undefined;
    this.confirmedReadScope = undefined;
    this.helloReadScope = undefined;
    this.queue = [];
    this.inFlight = null;
    this.batch = null;
    this.textReads.clear();
    // Also clears message bodies and replies (RosterStore.clearGrantScoped).
    this.store.clearAllForReauth();
    this.historyError = undefined;
    this.bindings.clear();
    this.harness = null;
    this.closeHarnessLive();
    this.forgetExecutors();
    this.sessionActions.clear();
    // In-flight and settled sends go too; the typed draft is the tab's (model.ts forgetPlaces).
    this.clearSends();
    this.emit("data");
  }

  /**
   * Drops executor subscriptions and every in-flight decide with them. The store's
   * executor views and decision states went with clearAllForReauth.
   */
  private forgetExecutors(): void {
    this.paneNodes.clear();
    for (const sub of this.executorSubs.values()) this.store.subs.delete(sub);
    this.executorRetry.clear();
    this.attRejections.clear();
    this.executorSubs.clear();
    this.pendingSubs.clear();
    for (const key of this.decisionReviews.keys()) this.removeDecisionReview(key);
    this.decideById.clear();
    this.decideByRequest.clear();
    this.lookupById.clear();
    this.reconciled.clear();
  }

  /**
   * The grant's scope changed (a node was masked): the shared store drops the rows and the text it
   * read (RosterStore.clearGrantScoped); this drops the pending reads, bindings and kept places with
   * them, so nothing returns without a fresh read. The fleet gap does not name the node, so all of
   * them go. Reads continue on this connection.
   */
  private resetScope(): void {
    this.paneNodes.clear();
    this.receiveLaunch = undefined;
    this.sessionHistory = null;
    this.pendingHistoryRecovery = null;
    this.executorRetry.clear();
    this.attRejections.clear();
    this.choices.clear();
    this.choiceLookupOnReconnect.clear();
    this.receiveLabel = undefined;
    this.epoch++;
    this.queue = [];
    this.inFlight = null;
    this.batch = null;
    this.textReads.clear();
    this.bindings.clear();
    this.clearSends();
    this.sessionActions.clear();
    this.harness = null;
    this.closeHarnessLive();
    for (const key of this.decisionReviews.keys()) this.removeDecisionReview(key);
    this.decideById.clear();
    this.decideByRequest.clear();
  }

  private bind(msg: ServerMessage): void {
    if (msg.type !== "event" || msg.replayed || msg.delta.kind !== "exchange") return;
    const ev = msg.delta.event as { message_id?: string; reply_id?: number; from?: string; to?: string };
    if (!ev.message_id) return;
    const key = `msg:${ev.message_id}:${ev.reply_id ?? ""}`;
    const bound = this.bindings.get(key) ?? new Map<string, number>();
    if (!this.bindings.has(key)) this.arrivals.set(bound, ++this.arrival);
    for (const address of [ev.from, ev.to]) {
      if (!address || bound.has(address)) continue;
      const node = address.slice(address.lastIndexOf("@") + 1);
      const entry = this.store.nodes.get(node)?.endpoints.find((e) => e.descriptor.id === address);
      const generation = entry?.activity?.incarnation ?? entry?.descriptor.activity?.incarnation;
      if (generation !== undefined) bound.set(address, generation);
    }
    this.bindings.set(key, bound);
  }

  private connect(): void {
    if (this.stopped || this.probingAdmission) return;
    this.store.noteDialAttempt(Date.now());
    this.controlSession.dial({
      allowCommands: () => !this.viewer && this.has("commands"),
      maxBytes: () => this.store.maxServerMessageBytes,
      tickIntervalMs: () => this.store.tickIntervalMs,
      onOpen: () => {
        this.admitted = false;
        this.closeExecutors();
        this.store.wsOpen = false;
        this.send({
          v: 1, type: "hello", id: this.nextId++, protocol: 1,
          capabilities: this.viewer ? ["observe", "activity", ...ATTENTION_CAPABILITIES]
            // The server takes prepare/commit only on a connection holding `commands`; `send` is the verb's own grant.
            : ["observe", "activity", "transcript", "harness_transcript", "harness_transcript_tail", "endpoint_transcript_page", "endpoint_session_metadata", "endpoint_custom_title", "label_manage_v2", "harness_live_history", "harness_live_lane", "harness_live_claude", "harness_live_timestamps", "message_body", "text_batch", "body_capture_reasons", "recipient_body", "executor", "commands", "approval_review_detail_v1", "send", "send_attribution", "destination_receipts", "history_watch", "read_continuity", "session_history_v1", "decision_history_v1", "reply_transport_ids", "live_view", "pane_view", ...ATTENTION_CAPABILITIES],
          require: ["observe"],
          client: { name: "mc-next", version: "0.1.0" },
        });
        this.emit("status");
      },
      onBinaryFrame: () => {
        this.store.defectMessage = "binary frame received";
      },
      onDecodeError: (err) => {
        this.store.defectMessage = err instanceof DecodeError ? err.message : "protocol decode error";
      },
      onMessage: (msg, progress, rawBytes) => {
        // Authority first: a lost grant answering an in-flight read is not a row error.
        if (msg.type === "error" && (msg.fatal || AUTHORITY_CODES.has(msg.code))) {
          if (msg.code === "lease_expired" && this.admitted) {
            this.ws?.close(4401, "lease_expired");
          } else if (!this.admitted || msg.code === "unauthenticated") {
            this.dropProtected(msg.code);
            this.stopped = msg.code === "version_mismatch" || msg.code === "capability_unavailable" ? "incompatible" : "auth";
            this.store.reconnecting = false;
            this.ws?.close(1000, "admission refused");
            this.emit("data");
          } else {
            this.loseAuthority(msg.code);
          }
          return;
        }
        if (msg.type === "hello") {
          const samePrincipal = this.harnessLivePrincipal === msg.actor.principal;
          if (this.harnessLivePrincipal !== undefined && !samePrincipal) {
            this.dropProtected("policy_changed");
            this.unsettledDrafts.clear();
          }
          this.helloReadScope = msg.actor.read_scope;
          if (samePrincipal) {
            if (this.helloReadScope && this.confirmedReadScope?.epoch === this.helloReadScope.epoch) {
              this.pruneForReadmission(this.helloReadScope, msg.capabilities);
            } else {
              this.hideUnprovenReads();
              for (const sub of this.store.subs.values()) sub.cursor = undefined;
            }
          }
          this.admitted = true;
          this.halted = false;
        } else if (!this.admitted) {
          return;
        }
        if (msg.type === "error" && msg.re !== undefined && this.has("history_watch") &&
            (msg.re === this.store.watchRequest || msg.code === "stale_cursor")) {
          this.store.watchToken = undefined;
          this.store.watchRequest = undefined;
          this.store.channelNewerGap = true;
          this.historyError = msg.code;
        }
        if (msg.type === "label_result") {
          if (this.has("label_manage_v2")) this.receiveLabel?.(msg);
          return;
        }
        if (this.receiveDh?.(msg)) { this.emit("data"); return; }
        if (this.settleSessionHistory(msg)) return;
        if (msg.type === "error") {
          const historyFailure = this.store.failHistory(msg.re);
          if (historyFailure) {
            this.pendingHistoryRecovery = null;
            if (this.resumeAfterOlder) {
              this.resumeAfterOlder = false;
              this.requestHistory();
            }
            if (historyFailure === "page") this.historyError = msg.code;
            this.emit("data");
            return;
          }
        }
        if (this.settleFetch(msg)) return;
        if (this.settleHarness(msg)) return;
        // A text answer that is not the in-flight read (it was dropped by a reset) is never applied.
        if (msg.type === "message_body" || msg.type === "transcript" || msg.type === "harness_transcript" || msg.type === "harness_live" || msg.type === "harness_live_end" || msg.type === "text_item" || msg.type === "text_batch_done") return;
        if (this.receiveSend(msg) || this.receiveSessionAction(msg)) return;
        if (this.receiveLaunch?.(msg) || this.receiveWorkspace?.(msg) || this.receiveWorkspacePane?.(msg)) { this.emit("data"); return; }
        if (this.receiveChoice(msg) || this.receiveExecutor(msg)) return;
        if (msg.type === "hello") {
          this.paneNodes.clear();
          if (msg.pane_view_node) this.paneNodes.add(msg.pane_view_node);
          for (const node of msg.pane_view_nodes ?? []) this.paneNodes.add(node);
          if (this.harnessLivePrincipal !== msg.actor.principal || !msg.capabilities.includes("harness_live_lane")) {
            this.closeHarnessLive();
          }
          if (this.harnessLivePrincipal !== msg.actor.principal) {
            this.sessionActions.clear();
            this.choices.clear();
            this.choiceLookupOnReconnect.clear();
            this.clearSends();
          }
          if (!this.viewer && msg.capabilities.includes("commands")) {
            for (const [key, op] of this.sessionActions) {
              if (op.target.command.verb === "compact" && (op.stage === "unknown" || op.stage === "admitted")) {
                this.sessionActions.set(key, { ...op, stage: "committing", correlation: this.controlSession.sendLookup(op.requestId) });
              }
            }
          }
          this.harnessLivePrincipal = msg.actor.principal;
          this.sendDisplay = msg.actor.send_alias;
          this.launchActor = msg.actor;
          if (!msg.capabilities.includes("send") || this.sendScope !== msg.actor.send_scope) this.clearSends();
          this.sendScope = msg.actor.send_scope;
          adoptPrincipal(msg.actor.principal);
          this.subscriptionLimit = Math.min(16, msg.limits.subscriptions_per_connection);
          this.maxClientMessageBytes = msg.limits.max_client_message_bytes;
          const fleet = this.store.allocSub("fleet");
          this.controlSession.sendSubscribe(fleet.sub, { kind: "fleet" }, fleet.cursor);
          this.subscribeAttention();
        }
        if (msg.type === "gap" && msg.sub === "fleet" && msg.reset) {
          this.sessionHistory = null;
          this.store.wsOpen = false;
          this.store.reconnecting = true;
          if (msg.reason === "scope_changed") {
            this.confirmedReadScope = undefined;
            this.helloReadScope = undefined;
            this.resetScope();
          }
        }
        if (msg.type === "event" && msg.delta.kind === "node_status" && typeof msg.delta.node === "string" &&
          (msg.delta.history_hidden === true || msg.delta.status === "removed_retained" || msg.delta.status === "denied")) {
          if (this.sessionHistory?.node === msg.delta.node) this.sessionHistory = null;
        }
        this.bind(msg);
        const changed = this.store.applyMessage(msg, rawBytes, Date.now());
        if (this.resumeAfterOlder && msg.type === "history_page" && changed && !this.store.historyLoading) {
          this.resumeAfterOlder = false;
          this.requestHistory();
        }
        if (changed) {
          this.syncExecutors();
          for (const key of this.choiceLookupOnReconnect) this.checkChoice(key);
        }
        const fleet = this.store.subs.get("fleet");
        const confirmed = msg.type === "continuity_ready" && msg.sub === "fleet" && fleet?.synced;
        const legacySnapshot = !this.has("read_continuity") &&
          msg.type === "snapshot" && msg.final && msg.sub === "fleet";
        const complete = confirmed || legacySnapshot;
        if (complete) {
          if (msg.type === "continuity_ready") {
            const proof = msg.read_scope;
            if (proof && proof.epoch === fleet?.streamEpoch) {
              if (this.confirmedReadScope) {
                this.pruneForReadmission(proof, this.store.capabilities, this.helloReadScope ?? proof);
              }
              this.confirmedReadScope = proof;
            } else {
              this.hideUnprovenReads();
              this.confirmedReadScope = undefined;
            }
          } else {
            this.confirmedReadScope = undefined;
          }
          const canReuseScope = msg.type === "continuity_ready" &&
            Boolean(msg.read_scope && msg.read_scope.epoch === fleet?.streamEpoch);
          progress(this.store.tickIntervalMs, true);
          this.controlSession.attempt = 0;
          this.readmitting = false;
          this.authorityLost = null;
          this.store.wsOpen = true;
          this.store.reconnecting = false;
          this.reissueInterruptedOlderReads(canReuseScope);
          this.syncExecutors();
          this.reconcile();
          this.reconcileSends();
          this.pump();
        }
        const immediate = complete || msg.type === "hello" || msg.type === "snapshot";
        this.emit(changed || immediate ? "data" : "status", immediate);
      },
      onClose: (code, reason) => {
        const hadAdmission = this.admitted;
        this.admitted = false;
        this.store.wsOpen = false;
        this.suspendReads();
        this.closeExecutors();
        this.receiveLabel?.();
        this.receiveLabel = undefined;
        this.closeSends();
        if (this.stopped) {
          this.emit("data");
          return;
        }
        if (code === 4400) {
          this.halted = true;
          this.stopped = "reload";
          this.store.reconnecting = false;
        } else if (code === 4409) {
          this.dropProtected("incompatible");
          this.stopped = "incompatible";
          this.store.reconnecting = false;
        } else if (code === 4403) {
          this.dropProtected(reason || "revoked");
          if (this.readmit()) return;
        } else if (code === 4401) {
          if (hadAdmission && reason === "lease_expired") {
            this.reconnectSoon();
          } else {
            this.dropProtected("unauthenticated");
            this.stopped = "auth";
            this.store.reconnecting = false;
          }
        } else {
          if (hadAdmission) this.reconnectSoon();
          else {
            this.store.reconnecting = true;
            void this.confirmUpgradeFailure();
          }
        }
        this.emit("data", true);
      },
    });
  }

  /**
   * The connection ended: its executor reads end with it. A decide that was committed but has no
   * receipt is unknown, never assumed; one still preparing was never committed and is dropped.
   */
  private closeExecutors(): void {
    this.paneNodes.clear();
    for (const sub of this.executorSubs.values()) this.store.subs.delete(sub);
    for (const [key, ui] of this.choices) {
      if (ui.stage === "committing" || ui.stage === "checking") {
        this.choices.set(key, { ...ui, stage: "unknown" });
        this.choiceLookupOnReconnect.add(key);
      } else if (ui.stage === "unknown") this.choiceLookupOnReconnect.add(key);
      else if (ui.stage !== "receipt") this.choices.delete(key);
    }
    this.executorRetry.clear();
    this.attRejections.clear();
    this.executorSubs.clear();
    this.pendingSubs.clear();
    this.store.executors.clear();
    this.store.executorRejections.clear();
    for (const [key, d] of this.store.executorDecisions) {
      if (d.state === "committing") this.store.executorDecisions.set(key, { ...d, state: "effect_unknown" });
      else if (d.state === "preparing") this.store.executorDecisions.delete(key);
    }
    for (const key of this.decisionReviews.keys()) this.removeDecisionReview(key);
    this.decideById.clear();
    this.decideByRequest.clear();
    this.lookupById.clear();
    for (const [key, state] of this.sessionActions) {
      if (state.stage === "committing") this.sessionActions.set(key, { ...state, stage: "unknown" });
      if (state.stage === "preparing" || state.stage === "review") this.sessionActions.delete(key);
    }
  }

  /** How completely this connection read a node's executor. */
  executorRead(node: string): ExecutorRead {
    if (this.store.executorRejections.has(node)) return "refused";
    const sub = this.executorSubs.get(node);
    if (!sub) return "not_read";
    const view = this.store.executors.get(node);
    if (!this.store.subs.get(sub)?.synced || !view) return "loading";
    return view.available.state === "ok" ? "ok" : view.available.state;
  }

  private subscribeAttention(): void {
    if (this.ws?.readyState !== WebSocket.OPEN) return;
    const att = this.store.allocSub("attention");
    const id = this.controlSession.sendSubscribe(att.sub, { kind: "attention" }, att.cursor);
    this.pendingSubs.set(id, att.sub);
    this.executorRetry.track("att", id, () => {
      this.pendingSubs.delete(id);
      this.subscribeAttention();
      this.emit("data");
    });
  }

  /** One executor subscription per node the grant shows, up to the connection's limit (as Requests does). */
  private syncExecutors(): void {
    if (this.viewer || !this.admitted || !this.store.wsOpen || !this.has("executor")) return;
    const targets = new Set(executorTargets(this.store, new Set(), new Set(), true, this.subscriptionLimit));
    for (const [node, sub] of this.executorSubs) {
      if (targets.has(node)) continue;
      this.executorRetry.reset(node);
      this.executorSubs.delete(node);
      this.store.executors.delete(node);
      this.store.subs.delete(sub);
      this.controlSession.sendUnsubscribe(sub);
    }
    for (const node of targets) {
      if (this.executorSubs.has(node) || this.store.executorRejections.has(node)) continue;
      const rec = this.store.allocSub("executor", node);
      this.executorSubs.set(node, rec.sub);
      const id = this.controlSession.sendSubscribe(rec.sub, { kind: "executor", node });
      this.pendingSubs.set(id, rec.sub);
      this.executorRetry.track(node, id, () => {
        this.pendingSubs.delete(id);
        if (this.executorSubs.get(node) === rec.sub) this.executorSubs.delete(node);
        this.store.retireSub(rec.sub);
        this.store.subs.delete(rec.sub);
        this.syncExecutors();
        this.emit("data");
      });
    }
  }

  private sessionTarget(conv: Conversation, verb: SessionAction): SessionTarget | string {
    if (this.viewer || !this.admitted || !this.store.wsOpen) return "Session controls are unavailable on this connection.";
    const node = this.store.nodes.get(conv.node);
    if (node?.status !== "healthy" || node.history_hidden || this.executorRead(conv.node) !== "ok") {
      return "Current executor status is unavailable.";
    }
    const view = this.store.executors.get(conv.node);
    if (!this.has("commands") || !view?.commands?.includes(verb)) {
      return `${verb === "stop" ? "Stop" : "Interrupt"} is unavailable for this node or sign-in.`;
    }
    if (view.delivery !== "live" || view.truncated) return "Current executor status is unavailable.";
    const entry = node.endpoints.find((item) => item.descriptor.id === conv.id);
    const rows = entry && entry.activity_stale !== true ? view.sessions.filter((row) => attestedGeneration(row, entry) === conv.generation) : [];
    const row = rows[0];
    if (rows.length !== 1 || !row.binding) return "No exact executor binding for this conversation.";
    if (["stopped", "closed", "failed"].includes(row.state)) return "This execution has already ended.";
    if (verb === "compact") {
      if (!row.compact || row.turn_id || row.state !== "background" || !row.ready_for_work) return "Compact unavailable";
      return { binding: row.binding, command: { verb, target: { node: conv.node, selector: {
        kind: "execution", session_id: row.session_id, generation: row.generation,
      } }, params: row.compact } };
    }
    if (verb === "interrupt") {
      const reason = interruptReason(row, true, false);
      if (reason !== null || !row.turn_id) return reason ?? "No active turn.";
      return {
        binding: row.binding,
        command: { verb: "interrupt", target: { node: conv.node, selector: {
          kind: "turn", session_id: row.session_id, generation: row.generation, turn_id: row.turn_id,
        } }, params: {} },
      };
    }
    return {
      binding: row.binding,
      command: { verb: "stop", target: { node: conv.node, selector: {
        kind: "execution", session_id: row.session_id, generation: row.generation,
      } }, params: {} },
    };
  }

  sessionActionUnavailable(conv: Conversation, verb: SessionAction): string | null {
    const target = this.sessionTarget(conv, verb);
    return typeof target === "string" ? target : null;
  }

  sessionActionBusy(conv: Conversation, verb: SessionAction): boolean {
    const prior = this.sessionActions.get(conv.key);
    if (!prior || prior.stage === "refused" || prior.stage === "not_written") return false;
    if (prior.target.command.verb === "compact" && verb === "stop" && (prior.stage === "admitted" || prior.stage === "unknown")) return false;
    if (prior.stage !== "admitted" || prior.target.command.verb === "stop") return true;
    if (verb === "stop") return false;
    const target = this.sessionTarget(conv, verb);
    const old = prior.target.command.target.selector;
    const next = typeof target === "string" ? undefined : target.command.target.selector;
    return old.kind !== "turn" || next?.kind !== "turn" || old.turn_id === next.turn_id;
  }

  reviewSessionAction(conv: Conversation, verb: SessionAction): void {
    if (this.sessionActionBusy(conv, verb)) return;
    const target = this.sessionTarget(conv, verb);
    if (typeof target === "string") return;
    const requestId = newCommandRequestId();
    const id = this.controlSession.sendPrepare({ request_id: requestId, requested_at: Math.floor(this.store.nowServerMs(Date.now())), ...target.command });
    this.sessionActions.set(conv.key, { stage: "preparing", correlation: id, target, requestId });
    this.emit("data");
  }

  confirmSessionAction(conv: Conversation): void {
    const state = this.sessionActions.get(conv.key);
    if (state?.stage !== "review") return;
    const target = this.sessionTarget(conv, state.target.command.verb);
    if (typeof target === "string" || !sameBinding(target.binding, state.target.binding) ||
        !reviewMatches(target.command, state.prepared) ||
        state.prepared.expires_at <= this.store.nowServerMs(Date.now())) {
      this.sessionActions.set(conv.key, { ...state, stage: "refused", code: "target_changed" });
    } else {
      const id = this.controlSession.sendCommit(state.requestId, state.prepared.intent, state.prepared.digest);
      this.sessionActions.set(conv.key, { ...state, stage: "committing", correlation: id });
    }
    this.emit("data");
  }

  cancelSessionAction(key: string): void {
    if (this.sessionActions.get(key)?.stage !== "review") return;
    this.sessionActions.delete(key);
    this.emit("data");
  }

  private receiveSessionAction(msg: ServerMessage): boolean {
    if (msg.type !== "prepared" && msg.type !== "receipt" && msg.type !== "error") return false;
    for (const [key, state] of this.sessionActions) {
      if (state.stage !== "preparing" && state.stage !== "committing" &&
          state.stage !== "admitted" && state.stage !== "unknown") continue;
      const correlated = (state.stage === "preparing" || state.stage === "committing") && msg.re === state.correlation;
      if (msg.type === "prepared" && state.stage === "preparing" && correlated) {
        if (msg.request_id !== state.requestId) return true;
        this.sessionActions.set(key, reviewMatches(state.target.command, msg)
          ? { ...state, stage: "review", prepared: msg }
          : { ...state, stage: "refused", code: "local_mismatch" });
      } else if (msg.type === "error" && correlated) {
        this.sessionActions.set(key, { ...state, stage: "refused", code: msg.code });
      } else if (msg.type === "receipt" && msg.request_id === state.requestId &&
          (correlated || (msg.re === undefined &&
            (state.stage === "committing" || state.stage === "admitted" || state.stage === "unknown")))) {
        if (msg.outcome === "effect_unknown" && state.target.command.verb === "compact") {
          this.sessionActions.set(key, { ...state, stage: "unknown" });
        } else if (msg.outcome === "refused") {
          this.sessionActions.set(key, { ...state, stage: "refused", code: msg.code ?? "denied" });
        } else if ((state.stage === "committing" || state.stage === "admitted" || state.stage === "unknown") && msg.outcome === "admitted") {
          this.sessionActions.set(key, { ...state, stage: nativeSubmission(msg) });
        } else if ((state.stage === "committing" || state.stage === "admitted") && msg.re === undefined && msg.outcome === "effect_unknown") {
          this.sessionActions.set(key, { ...state, stage: "unknown" });
        }
      } else {
        continue;
      }
      this.emit("data");
      return true;
    }
    return false;
  }

  canChoose(node: string): boolean {
    return this.admitted && !this.viewer && this.executorRead(node) === "ok" &&
      executorAllowsCommand(this.store, node, "choose");
  }

  private choiceCurrent(target: ChoiceTarget): boolean {
    const row = this.store.executors.get(target.node)?.sessions.find((r) =>
      r.session_id === target.session_id && r.generation === target.generation);
    return this.canChoose(target.node) && row?.turn_id === target.turn_id &&
      row.pending_choice?.choice_id === target.choice_id &&
      row.pending_choice.expires_at === target.expires_at &&
      this.store.nowServerMs(Date.now()) < target.expires_at * 1000;
  }

  openChoice(target: ChoiceTarget): void {
    const { node, session_id, generation, turn_id, choice_id } = target;
    const key = choiceRequestKey(node, session_id, generation, turn_id, choice_id);
    if (!this.choiceCurrent(target) || this.choices.has(key)) return;
    const id = this.nextId++;
    this.choices.set(key, { ...target, stage: "reading", correlation: id });
    this.send({ v: 1, type: "choice_view", id, node, session_id, generation, turn_id, choice_id });
    this.emit("data");
  }

  pickChoice(key: string, name: string, value: string, on: boolean): void {
    const ui = this.choices.get(key);
    if (ui?.stage !== "form" || !this.choiceCurrent(ui)) return;
    const select = ui.form.selects.find((s) => s.name === name);
    if (!select?.options.some((o) => o.value === value)) return;
    const rest = (ui.picks[name] ?? []).filter((v) => v !== value);
    const picks = { ...ui.picks, [name]: select.multi ? (on ? [...rest, value] : rest) : (on ? [value] : []) };
    this.choices.set(key, { ...ui, picks });
    this.emit("data");
  }

  prepareChoice(key: string): void {
    const ui = this.choices.get(key);
    if (ui?.stage !== "form" || !this.choiceCurrent(ui) || !choiceSubmitReady(ui.form, ui.picks)) return;
    const requestId = newCommandRequestId();
    const id = this.nextId++;
    const frame = {
      v: 1, type: "prepare", id, request_id: requestId, verb: "choose",
      requested_at: Math.floor(this.store.nowServerMs(Date.now())),
      target: { node: ui.node, selector: { kind: "turn", session_id: ui.session_id, generation: ui.generation, turn_id: ui.turn_id } },
      params: { choice_id: ui.choice_id, answers: choiceAnswers(ui.form, ui.picks) },
    };
    if (utf8ByteLength(JSON.stringify(frame)) > this.maxClientMessageBytes) {
      this.choices.set(key, { ...ui, stage: "error", message: "The answer exceeds the server's message limit." });
    } else {
      this.choices.set(key, { ...ui, stage: "preparing", correlation: id, requestId });
      this.send(frame);
    }
    this.emit("data");
  }

  confirmChoice(key: string): void {
    const ui = this.choices.get(key);
    if (ui?.stage !== "review") return;
    if (!this.choiceCurrent(ui) || this.store.nowServerMs(Date.now()) >= ui.prepared.expires_at) {
      this.choices.set(key, { ...ui, stage: "closed", code: "target_changed" });
    } else {
      const correlation = this.controlSession.sendCommit(ui.requestId, ui.prepared.intent, ui.prepared.digest);
      const { node, session_id, generation, turn_id, choice_id, expires_at, requestId } = ui;
      this.choices.set(key, { node, session_id, generation, turn_id, choice_id, expires_at, requestId,
        stage: "committing", correlation });
    }
    this.emit("data");
  }

  checkChoice(key: string): void {
    const ui = this.choices.get(key);
    if (!ui || !this.canChoose(ui.node) || ui.stage !== "unknown") return;
    const correlation = this.controlSession.sendLookup(ui.requestId);
    this.choiceLookupOnReconnect.delete(key);
    // Local correlation stays on the pending lookup even when the receipt omits its frame ID.
    this.choices.set(key, { ...ui, stage: "checking", correlation });
    this.emit("data");
  }

  private receiveChoice(msg: ServerMessage): boolean {
    for (const [key, ui] of this.choices) {
      const correlated = "re" in msg && "correlation" in ui && msg.re === ui.correlation;
      if (msg.type === "choice_view" && correlated && ui.stage === "reading") {
        const exact = msg.node === ui.node && msg.session_id === ui.session_id && msg.generation === ui.generation &&
          msg.turn_id === ui.turn_id && msg.choice_id === ui.choice_id;
        this.choices.set(key, exact && msg.choice && msg.choice.choice_id === ui.choice_id &&
            msg.choice.expires_at === ui.expires_at && this.choiceCurrent(ui)
          ? { ...ui, stage: "form", form: msg.choice, picks: {} }
          : { ...ui, stage: "closed", code: msg.code ?? "target_changed" });
      } else if (msg.type === "prepared" && correlated && ui.stage === "preparing" && msg.request_id === ui.requestId) {
        const p = msg.presentation;
        const answers = choiceAnswers(ui.form, ui.picks);
        const exact = p.verb === "choose" && p.node === ui.node && p.selector.kind === "turn" &&
          p.selector.session_id === ui.session_id && p.selector.generation === ui.generation &&
          p.selector.turn_id === ui.turn_id && p.params.length === Object.keys(answers).length &&
          Object.entries(answers).every(([name, values]) => p.params.filter((param) =>
            param.name === name && JSON.stringify(param.value) === JSON.stringify(values)).length === 1);
        this.choices.set(key, exact && this.choiceCurrent(ui)
          ? { ...ui, stage: "review", prepared: msg }
          : { ...ui, stage: "closed", code: "target_changed" });
      } else if (msg.type === "receipt" && "requestId" in ui && msg.request_id === ui.requestId &&
          (ui.stage === "committing" || ui.stage === "checking" || ui.stage === "unknown")) {
        this.choices.set(key, msg.outcome === "effect_unknown"
          ? { ...ui, stage: "unknown" }
          : { ...ui, stage: "receipt", receipt: msg });
      } else if (msg.type === "error" && correlated) {
        this.choices.set(key, ui.stage === "committing" || ui.stage === "checking"
          ? { ...ui, stage: "unknown" }
          : { ...ui, stage: "closed", code: msg.code });
      } else continue;
      this.emit("data");
      return true;
    }
    return false;
  }

  canDecide(node: string): boolean {
    return this.admitted && !this.viewer && this.store.wsOpen && this.has("commands") &&
      this.executorRead(node) === "ok" && this.store.executors.get(node)?.commands?.includes("decide") === true;
  }

  /**
   * The approval as the executor reports it now, if it is still exactly the one targeted: same
   * session generation, approval_ref, tool, action and expiry, unexpired, read in full, and still
   * attested to the conversation generation it was shown under.
   */
  private stillCurrent(t: DecideTarget): boolean {
    const row = this.store.executors.get(t.node)?.sessions.find((r) => r.session_id === t.session && r.generation === t.generation);
    const pa = row?.attention.pending_approval;
    const entry = row?.binding ? this.store.nodes.get(t.node)?.endpoints.find((e) => e.descriptor.id === row.binding?.endpoint) : undefined;
    return this.canDecide(t.node) && row?.attention.state === "awaiting_approval" &&
      pa?.approval_ref === t.approvalRef && pa.tool_label === t.toolLabel && pa.expires_at === t.expiresAt &&
      hasUsableAction(pa.action) && sameActionFields(pa.action, t.action) &&
      pa.expires_at * 1000 > this.store.nowServerMs(Date.now()) &&
      sameBinding(row.binding, t.binding) && entry !== undefined &&
      attestedGeneration(row, entry) === t.convGeneration;
  }


  /** True once this decision's original receipt was looked up and still did not settle it. */
  wasReconciled(requestId: string): boolean {
    return this.reconciled.has(requestId);
  }

  /**
   * Unsettled decisions (unknown or held) are never retried as a new request. Each one's original
   * receipt is looked up once on this connection; if that does not settle it, the card says to
   * answer in the session.
   */
  private reconcile(): void {
    if (!this.store.wsOpen || !this.has("commands")) return;
    for (const [key, d] of this.store.executorDecisions) {
      if (d.state !== "effect_unknown" || this.reconciled.has(d.requestId)) continue;
      if ([...this.lookupById.values()].some((l) => l.requestId === d.requestId)) continue;
      const id = this.nextId++;
      this.lookupById.set(id, { key, requestId: d.requestId, choice: d.choice });
      this.send({ v: 1, type: "lookup", id, request_id: d.requestId });
    }
  }

  /** Executor and attention subscription answers, snapshots, and decide replies. True when consumed/ignored. */
  private receiveExecutor(msg: ServerMessage): boolean {
    if ((msg.type === "subscribed" || msg.type === "error") && msg.re !== undefined) {
      if (this.pendingSubs.has(msg.re)) {
        const sub = this.pendingSubs.get(msg.re)!;
        this.pendingSubs.delete(msg.re);
        const rec = this.store.subs.get(sub);
        const key = rec?.kind === "attention" ? "att" : rec?.node;
        if (!rec || !key) return msg.type !== "subscribed";
        if (rec.kind === "executor" && this.executorSubs.get(key) !== sub) return true;
        if (msg.type === "subscribed") {
          if (!this.executorRetry.ack(key, msg.re)) return true;
          if (msg.mode === "resume") this.executorRetry.useful(key);
          return false;
        }
        const att = rec.kind === "attention";
        if (!att) {
          this.store.subs.delete(sub);
          if (this.executorSubs.get(key) === sub) this.executorSubs.delete(key);
          this.store.executors.delete(key);
        }
        this.executorRetry.refuse(att ? this.attRejections : this.store.executorRejections, key, msg.code, () => {
          att ? this.subscribeAttention() : this.syncExecutors();
          this.emit("data");
        });
        if (!att) this.emit("data");
        return true;
      }
      if (msg.type === "subscribed") {
        const kind = this.store.subs.get(msg.sub)?.kind;
        if (!kind || kind === "executor" || kind === "attention") return true;
      }
    }
    if ((msg.type === "snapshot" || msg.type === "event") && msg.sub !== "fleet") {
      const rec = this.store.subs.get(msg.sub);
      const key = msg.sub === "att" ? "att" : rec?.kind === "executor" && rec.node && this.executorSubs.get(rec.node) === msg.sub ? rec.node : undefined;
      if (key) {
        if (this.executorRetry.awaitingAck(key)) return true;
        if (msg.type === "event" || msg.final) this.executorRetry.useful(key);
      }
    }
    if (msg.type === "prepared" && msg.re !== undefined && this.decideById.has(msg.re)) {
      const d = this.decideById.get(msg.re)!;
      this.decideById.delete(msg.re);
      const p = msg.presentation;
      const param = (name: string) => p.params.find((e) => e.name === name)?.value;
      // A server that omits the approval reference cannot verify the decision shown.
      const unverifiable = param("approval_ref") === undefined;
      const action = param("action");
      const mismatch = unverifiable || msg.request_id !== d.requestId || p.verb !== "decide" || p.node !== d.target.node ||
          p.selector.session_id !== d.target.session || p.selector.generation !== d.target.generation ||
          param("decision") !== d.choice || param("approval_ref") !== d.target.approvalRef ||
          param("tool_label") !== d.target.toolLabel || param("expires_at") !== d.target.expiresAt ||
          !sameBinding(param("binding"), d.target.binding) ||
          !hasUsableAction(action) || !sameActionFields(action, d.target.action);
      // Re-checked at commit time: the session may have been replaced, or the approval answered,
      // changed or expired, while the prepare was in flight. Nothing is committed then.
      const changed = !mismatch && !this.stillCurrent(d.target);
      if (mismatch || changed) {
        this.decideByRequest.delete(d.requestId);
        this.store.executorDecisions.set(d.key, { state: "refused", choice: d.choice,
          code: unverifiable ? "local_unverifiable" : mismatch ? "local_mismatch" : "local_changed", requestId: d.requestId });
      } else if (this.has("approval_review_detail_v1")) {
        this.decideByRequest.delete(d.requestId);
        const expires = Math.min(msg.expires_at, d.target.expiresAt * 1000);
        const timer = window.setTimeout(() => {
          this.removeDecisionReview(d.key);
          this.emit("data");
        }, expires - this.store.nowServerMs(Date.now()));
        this.decisionReviews.set(d.key, { decision: d, prepared: msg, timer });
        this.store.executorDecisions.set(d.key, { state: "review", choice: d.choice, requestId: d.requestId });
      } else {
        this.commitDecision(d, msg);
      }
      this.emit("data");
      return true;
    }
    if (msg.type === "receipt" && msg.re !== undefined && this.lookupById.has(msg.re)) {
      const l = this.lookupById.get(msg.re)!;
      this.lookupById.delete(msg.re);
      if (msg.request_id !== l.requestId) return true;
      const base = { choice: l.choice, requestId: l.requestId };
      if (msg.outcome === "admitted") this.store.executorDecisions.set(l.key, { ...base, state: "admitted" });
      else if (msg.outcome === "refused") this.store.executorDecisions.set(l.key, { ...base, state: "refused", code: msg.code ?? "denied" });
      else this.reconciled.add(l.requestId);
      this.emit("data");
      return true;
    }
    if (msg.type === "error" && msg.re !== undefined && this.lookupById.has(msg.re)) {
      this.reconciled.add(this.lookupById.get(msg.re)!.requestId);
      this.lookupById.delete(msg.re);
      this.emit("data");
      return true;
    }
    if (msg.type === "receipt") {
      const byId = msg.re !== undefined ? this.decideById.get(msg.re) : undefined;
      const tracked = byId ?? this.decideByRequest.get(msg.request_id);
      if (!tracked) return false;
      // A correlated answer still names its request: one for another request settles nothing.
      if (byId && msg.request_id !== byId.requestId) return true;
      if (msg.re !== undefined) this.decideById.delete(msg.re);
      const base = { choice: tracked.choice, requestId: msg.request_id };
      if (msg.re !== undefined && msg.outcome === "effect_unknown") {
        // The commit's own answer: sent, not settled. The settled receipt is pushed.
        this.store.executorDecisions.set(tracked.key, { ...base, state: "committing" });
      } else if (msg.outcome === "admitted") {
        this.decideByRequest.delete(msg.request_id);
        this.store.executorDecisions.set(tracked.key, { ...base, state: "admitted" });
      } else if (msg.outcome === "refused") {
        this.decideByRequest.delete(msg.request_id);
        this.store.executorDecisions.set(tracked.key, { ...base, state: "refused", code: msg.code ?? "denied" });
      } else {
        // Held keeps its tracking (its settled receipt may still be pushed); unknown is looked up once.
        if (msg.outcome !== "held") this.decideByRequest.delete(msg.request_id);
        this.store.executorDecisions.set(tracked.key, { ...base, state: "effect_unknown", code: msg.outcome === "held" ? "held" : undefined });
        if (msg.outcome !== "held") this.reconcile();
      }
      this.emit("data");
      return true;
    }
    if (msg.type === "error" && msg.re !== undefined && this.decideById.has(msg.re)) {
      const d = this.decideById.get(msg.re)!;
      this.decideById.delete(msg.re);
      this.decideByRequest.delete(d.requestId);
      this.store.executorDecisions.set(d.key, { state: "refused", choice: d.choice, code: msg.code, requestId: d.requestId });
      this.emit("data");
      return true;
    }
    return false;
  }

  decisionReview(key: string) {
    return this.decisionReviews.get(key)?.prepared.review_detail;
  }

  private removeDecisionReview(key: string): DecisionReview | undefined {
    const review = this.decisionReviews.get(key);
    if (!review) return;
    window.clearTimeout(review.timer);
    this.decisionReviews.delete(key);
    this.decideByRequest.delete(review.decision.requestId);
    this.store.executorDecisions.delete(key);
    return review;
  }

  resolveDecisionReview(key: string, confirm: boolean): void {
    const review = this.removeDecisionReview(key);
    if (!review) return;
    if (confirm && this.stillCurrent(review.decision.target) &&
        review.prepared.expires_at > this.store.nowServerMs(Date.now())) {
      this.commitDecision(review.decision, review.prepared);
    }
    this.emit("data");
  }

  private commitDecision(d: Decision, msg: PreparedCommand): void {
    const id = this.controlSession.sendCommit(msg.request_id, msg.intent, msg.digest);
    this.decideById.set(id, d);
    this.decideByRequest.set(d.requestId, d);
    this.store.executorDecisions.set(d.key, { state: "committing", choice: d.choice, requestId: d.requestId });
  }

  /**
   * Approve or deny an executor-held approval through the existing `decide` command (prepare, then
   * commit). It re-checks the request against the executor's current report first: a changed,
   * expired or already-answered approval is not sent.
   */
  decide(target: DecideTarget, choice: "approve" | "deny"): void {
    if (!INLINE_DECIDE || !this.stillCurrent(target)) return;
    const key = decisionKey(target.node, target.session, target.generation, target.approvalRef);
    // Unsettled (unknown or held) is never retried as a new request: it is reconciled or answered in the session.
    if (decisionBusy(this.store.executorDecisions.get(key)?.state)) return;
    const requestId = newCommandRequestId();
    const id = this.controlSession.next();
    this.decideById.set(id, { key, requestId, choice, target });
    this.decideByRequest.set(requestId, { key, choice });
    this.store.executorDecisions.set(key, { state: "preparing", choice, requestId });
    this.controlSession.sendPrepare({
      request_id: requestId,
      requested_at: Math.floor(this.store.nowServerMs(Date.now())), verb: "decide",
      target: { node: target.node, selector: { kind: "execution", session_id: target.session, generation: target.generation } },
      params: { decision: choice, tool_label: target.toolLabel, expires_at: target.expiresAt, approval_ref: target.approvalRef,
        ...(this.has("approval_review_detail_v1") ? { review_detail: true } : {}) },
    }, id);
    this.emit("data");
  }

  /**
   * Why this conversation cannot send now, or null when it can. The server binds and authorizes
   * every send itself; this only keeps the composer honest about what it would do.
   */
  sendBlocked(conv: Conversation): string | null {
    if (this.viewer) return "viewer";
    if (!this.admitted || !this.store.wsOpen) return "offline";
    if (!this.has("send") || !this.has("commands")) return "unavailable";
    const entry = this.store.nodes.get(conv.node)?.endpoints.find((e) => e.descriptor.id === conv.id);
    if (!entry || !sendable({ ...conv, entry })) return "target";
    if (entry.activity?.incarnation !== conv.generation) return "generation";
    return null;
  }

  sendState(conv: Conversation): SendState | undefined {
    const state = this.sends.get(conv.key);
    const activity = conv.entry.activity ?? conv.entry.descriptor.activity;
    return state && state.stateEpoch === activity?.state_epoch ? state : undefined;
  }

  sendDraftUnsettled(conv: Conversation, text: string | undefined): boolean {
    return !!text && this.unsettledDrafts.get(conv.key) === text;
  }

  /** One send through the current client's path: prepare, then commit as soon as the server binds it. */
  sendMessage(conv: Conversation, text: string): void {
    const previous = this.sendState(conv);
    if (this.sendBlocked(conv) !== null || sendBusy(previous?.stage) ||
        (previous?.stage === "unknown" && previous.text === text) || this.sendDraftUnsettled(conv, text)) return;
    const activity = this.store.nodes.get(conv.node)?.endpoints.find((e) => e.descriptor.id === conv.id)?.activity;
    if (!activity) return;
    const requestId = newCommandRequestId();
    const id = this.nextId++;
    const frame = {
      v: 1, type: "prepare", id, request_id: requestId,
      requested_at: Math.floor(this.store.nowServerMs(Date.now())), verb: "send",
      target: { node: conv.node, endpoint: conv.id, state_epoch: activity.state_epoch, incarnation: activity.incarnation },
      params: { text },
    };
    const state: SendState = {
      stage: "preparing", text, requestId, conversation: conv.key,
      stateEpoch: activity.state_epoch, at: frame.requested_at, alias: this.sendDisplay,
      seenMessageKeys: new Set(this.store.channelRows.flatMap((row) =>
        row.rowKind === "message" && row.to === conv.id ? [row.key] : [])),
    };
    this.sends.set(conv.key, state);
    if (utf8ByteLength(JSON.stringify(frame)) > this.maxClientMessageBytes) {
      this.setSend({ ...state, stage: "refused", code: "local_too_large" });
    } else {
      this.sendById.set(id, requestId);
      this.setSend(state);
      this.send(frame);
    }
    this.emit("data");
  }

  private setSend(state: SendState): void {
    this.outgoing.set(state.requestId, state);
    if (this.sends.get(state.conversation)?.requestId === state.requestId) {
      this.sends.set(state.conversation, state);
    }
  }

  private clearSends(): void {
    for (const state of this.outgoing.values()) {
      if (state.stage === "committing" || state.stage === "unknown") {
        this.unsettledDrafts.set(state.conversation, state.text);
      }
    }
    this.sends.clear();
    this.outgoing.clear();
    this.stopSendPolls();
    this.sendById.clear();
  }

  private sendTargetCurrent(state: SendState): boolean {
    const [node, endpoint, generation] = JSON.parse(state.conversation) as [string, string, number];
    const view = this.store.nodes.get(node);
    const activity = view?.endpoints.find((e) => e.descriptor.id === endpoint)?.activity;
    return !view?.history_hidden && activity?.incarnation === generation && activity.state_epoch === state.stateEpoch;
  }

  private lookUpSend(requestId: string): void {
    for (const [id, request] of this.sendById) {
      if (request === requestId) this.sendById.delete(id);
    }
    const id = this.controlSession.next();
    this.sendById.set(id, requestId);
    this.controlSession.sendLookup(requestId, id);
  }

  private pollSend(requestId: string, delay = 2_000): void {
    const ws = this.ws;
    if (this.sendPolls.has(requestId) || !this.store.wsOpen) return;
    this.sendPolls.set(requestId, window.setTimeout(() => {
      this.sendPolls.delete(requestId);
      const state = this.outgoing.get(requestId);
      if (this.ws === ws && state?.stage === "committing" && this.sendTargetCurrent(state)) {
        this.lookUpSend(requestId);
        this.pollSend(requestId, Math.min(30_000, delay * 2));
      }
    }, delay));
  }

  private stopSendPolls(): void {
    for (const timer of this.sendPolls.values()) window.clearTimeout(timer);
    this.sendPolls.clear();
  }

  private reconcileSends(): void {
    for (const state of this.outgoing.values()) {
      if ((state.stage === "committing" || (state.stage === "unknown" && this.has("destination_receipts") && state.delivery !== "failed")) && this.sendTargetCurrent(state)) {
        this.lookUpSend(state.requestId);
        this.pollSend(state.requestId);
      }
    }
  }

  /** Settles only the exact request on the authorized conversation. */
  private receiveSend(msg: ServerMessage): boolean {
    const correlated = "re" in msg && msg.re !== undefined ? this.sendById.get(msg.re) : undefined;
    const requestId = msg.type === "receipt" ? msg.request_id : correlated;
    const state = requestId === undefined ? undefined : this.outgoing.get(requestId);
    if (!state || (correlated !== undefined && correlated !== state.requestId)) return false;
    if (msg.type !== "prepared" && msg.type !== "receipt" && msg.type !== "error") return false;
    if (msg.re !== undefined) this.sendById.delete(msg.re);
    if (!this.sendTargetCurrent(state)) return true;

    if (msg.type === "prepared") {
      if (state.stage !== "preparing" || state.requestId !== msg.request_id) return true;
      const [node, endpoint, generation] = JSON.parse(state.conversation) as [string, string, number];
      const p = msg.presentation;
      if (p.verb !== "send" || p.node !== node || p.endpoint !== endpoint || p.incarnation !== generation || p.state_epoch !== state.stateEpoch ||
          p.params[0]?.value !== state.text) {
        this.setSend({ ...state, stage: "refused", code: "local_mismatch" });
      } else {
        const commit = this.controlSession.next();
        this.sendById.set(commit, state.requestId);
        this.setSend({ ...state, stage: "committing" });
        this.controlSession.sendCommit(msg.request_id, msg.intent, msg.digest, undefined, commit);
        this.pollSend(state.requestId);
      }
    } else if (msg.type === "receipt") {
      if (state.stage !== "committing" && state.stage !== "unknown" &&
          !(state.stage === "preparing" && msg.outcome === "refused")) return true;
      const [, endpoint] = JSON.parse(state.conversation) as [string, string, number];
      if (msg.outcome === "admitted" && msg.message?.id && msg.message.address === endpoint) {
        const { commit_id, delivery } = msg.message;
        if (this.has("destination_receipts") !== Boolean(commit_id) || (state.commitId && state.commitId !== commit_id)) {
          this.setSend({ ...state, stage: "unknown" });
        } else {
          const stage = !delivery || delivery === "delivered" ? "sent"
            : delivery === "pending" || delivery === "queued" ? "committing" : "unknown";
          this.setSend({ ...state, stage, messageId: msg.message.id, commitId: commit_id, delivery, code: undefined });
        }
      } else if (msg.outcome === "refused") {
        if (msg.lookup && this.has("destination_receipts")) {
          this.setSend({ ...state, stage: "unknown", code: "lookup_refused", delivery: "unknown" });
        } else {
          this.setSend({ ...state, stage: "refused", resolution: msg.resolution_failure, code: msg.code ?? "denied" });
        }
      } else if (msg.code === "outcome_unknown" || msg.code === "destination_gap") {
        this.setSend({ ...state, stage: "unknown", delivery: msg.code === "destination_gap" ? "gap" : "unknown" });
      }
    } else if (state.stage === "preparing") {
      this.setSend({ ...state, stage: "refused", resolution: msg.resolution_failure, code: msg.code });
    } else if (state.stage === "committing" && msg.code === "not_found_or_denied") {
      this.setSend({ ...state, stage: "unknown" });
    }
    this.emit("data");
    return true;
  }

  private closeSends(): void {
    this.stopSendPolls();
    for (const state of this.outgoing.values()) {
      if (state.stage === "preparing") this.setSend({ ...state, stage: "refused", code: "local_connection_lost" });
    }
    this.sendById.clear();
  }

  /** One fresh admission attempt after a lost grant; a second loss stops for a new sign-in. */
  private readmit(): boolean {
    if (this.readmitting) {
      this.dropProtected("unauthenticated");
      this.stopped = "auth";
      this.store.reconnecting = false;
      this.emit("data");
      return false;
    }
    this.readmitting = true;
    this.store.reconnecting = true;
    this.emit("data");
    this.connect();
    return true;
  }

  /**
   * Reads one page of a session's harness transcript (`cursor` for the next page). The server
   * applies the same grant as the current view's transcript; nothing here writes to the session.
   */
  readHarness(binding: string, node: string, session: string, cursor?: string, liveBefore?: HarnessCheckpoint): void {
    if (this.viewer || this.halted || !this.store.wsOpen || !this.has("harness_transcript")) return;
    if (this.harness?.binding === binding && this.harness.node === node && this.harness.session === session && this.harness.pending !== undefined) return;
    const id = this.nextId++;
    const previous = cursor && this.harness?.binding === binding && this.harness.node === node && this.harness.session === session
      ? this.harness : undefined;
    const timing = previous?.timing ?? { startedAt: performance.now(), requests: 0 };
    timing.requests++;
    this.harness = { binding, node, session, liveBefore, pending: id, pendingCursor: cursor, page: previous?.page, timing };
    this.send({ v: 1, type: "harness_transcript", id, node, session, ...(cursor ? { cursor } : {}),
      ...(this.has("harness_transcript_tail") ? { tail_v1: true } : {}),
      ...(liveBefore ? { live_before: liveBefore } : {}) });
    this.emit("data");
  }

  /** Settles the harness read in flight. True when the message was its answer. */
  private settleHarness(msg: ServerMessage): boolean {
    const h = this.harness;
    if (!h || h.pending === undefined || !("re" in msg) || msg.re !== h.pending) return false;
    if (msg.type === "harness_transcript") {
      if (msg.node !== h.node || msg.session !== h.session) return true;
      if (msg.page.events.length) h.timing.firstMs ??= Math.round(performance.now() - h.timing.startedAt);
      this.harness = { binding: h.binding, node: h.node, session: h.session, liveBefore: h.liveBefore,
        timing: h.timing, page: prependHarnessPage(h.page, msg.page) };
    } else if (msg.type === "error") {
      this.harness = {
        binding: h.binding, node: h.node, session: h.session, liveBefore: h.liveBefore, timing: h.timing, error: msg.code,
        page: retryableHarnessPageError(msg.code) ? h.page : undefined,
      };
    } else return false;
    this.emit("data");
    return true;
  }

  watchHarnessLive(key: string, binding: string, node: string, session: string): void {
    if (!this.admitted || this.viewer || this.halted || !this.store.wsOpen || !this.has("harness_live_lane")) return;
    if (this.harnessLive?.key !== key || this.harnessLive.binding !== binding) {
      this.closeHarnessLive();
      this.harnessLive = { key, binding, node, session, rows: [], state: "opening", timing: { startedAt: performance.now(), requests: 0 } };
    }
    const view = this.harnessLive!;
    if (this.harnessLiveSocket || this.harnessLiveTimer !== undefined
      || view.state === "gap" || view.state === "unsupported" || view.state === "error") return;
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const ws = new WebSocket(`${proto}//${window.location.host}/v1/mission-control/session`, "xmsg.mission-control.v1");
    this.harnessLiveSocket = ws;
    ws.addEventListener("open", () => {
      if (this.harnessLiveSocket !== ws) return;
      ws.send(JSON.stringify({
        v: 1, type: "hello", id: this.nextId++, protocol: 1,
        capabilities: ["harness_live", "harness_live_errors"], require: ["harness_live"],
      }));
    });
    ws.addEventListener("message", (event) => {
      if (this.harnessLiveSocket !== ws || typeof event.data !== "string") return;
      try {
        const msg = decodeServerMessage(event.data, this.store.maxServerMessageBytes);
        if (msg.type === "error" && AUTHORITY_CODES.has(msg.code)) {
          if (msg.code === "lease_expired") ws.close(4401, "lease_expired");
          else this.loseAuthority(msg.code);
          return;
        }
        if (msg.type === "hello") {
          if (msg.actor.principal !== this.harnessLivePrincipal) {
            this.loseAuthority("policy_changed");
            return;
          }
          if (!msg.capabilities.includes("harness_live") || view.request) {
            ws.close(4000, "stream unavailable");
            return;
          }
          const id = this.nextId++;
          view.timing.requests++;
          view.request = { id, sub: `harness-${id}` };
          this.executorRetry.track(`hl:${view.key}`, id, () => {
            if (this.harnessLiveSocket === ws && this.harnessLive === view) ws.close(4000, "harness live deadline");
          }, 2_500);
          ws.send(JSON.stringify({ v: 1, type: "harness_live", id, sub: view.request.sub, node,
            query: { session, checkpoint: view.checkpoint ?? null, ...(this.has("harness_live_timestamps") ? { timestamps: true } : {}) } }));
        } else {
          this.settleHarnessLive(ws, view, msg);
        }
      } catch {
        ws.close(4000, "invalid live transcript frame");
      }
    });
    ws.addEventListener("close", (event) => {
      if (this.harnessLiveSocket !== ws) return;
      this.harnessLiveSocket = null;
      view.request = undefined;
      if (event.code === 4403 || (event.code === 4401 && event.reason !== "lease_expired")) {
        this.loseAuthority(event.code === 4403 ? "revoked" : "unauthenticated");
        return;
      }
      if (event.code === 4409) view.state = "unsupported";
      if (view.state !== "gap" && view.state !== "unsupported" && view.state !== "error") {
        view.state = "reconnecting";
        const delay = reconnectDelay(this.harnessLiveAttempt++);
        this.harnessLiveTimer = window.setTimeout(() => {
          this.harnessLiveTimer = undefined;
          if (this.harnessLive === view) this.watchHarnessLive(view.key, view.binding, view.node, view.session);
        }, delay);
      }
      this.emit("data");
    });
    this.emit("data");
  }

  closeHarnessLive(key?: string): void {
    const view = this.harnessLive;
    if (!view || (key !== undefined && view.key !== key)) return;
    if (this.harnessLiveTimer !== undefined) window.clearTimeout(this.harnessLiveTimer);
    this.harnessLiveTimer = undefined;
    this.harnessLiveAttempt = 0;
    this.executorRetry.reset(`hl:${view.key}`);
    const ws = this.harnessLiveSocket;
    this.harnessLiveSocket = null;
    this.harnessLive = null;
    if (this.harness?.liveBefore) this.harness = null;
    if (ws?.readyState === WebSocket.OPEN && view.request) {
      ws.send(JSON.stringify({ v: 1, type: "unsubscribe", id: this.nextId++, sub: view.request.sub }));
    }
    ws?.close(1000, "transcript closed");
  }

  restartHarnessLive(key: string, binding: string, node: string, session: string): void {
    this.closeHarnessLive(key);
    this.watchHarnessLive(key, binding, node, session);
  }

  private settleHarnessLive(ws: WebSocket, view: HarnessLiveView, msg: ServerMessage): void {
    if (this.harnessLive !== view || this.harnessLiveSocket !== ws) return;
    const laneKey = `hl:${view.key}`;
    const request = view.request;
    if (msg.type === "harness_live_end") {
      if (request?.sub === msg.sub) ws.close(1000, "stream ended");
      return;
    }
    if (msg.type === "error" && request && msg.re === request.id) {
      const nodeView = this.store.nodes.get(view.node);
      const stillAuthorized = this.admitted && nodeView?.status === "healthy" && !nodeView.history_hidden
        && nodeView.endpoints.some((ep) => ep.descriptor.id === view.session || ep.descriptor.id.startsWith(`${view.session}@`));
      const retryable = TRANSIENT_LIVE.has(msg.code) || (msg.code === "not_found_or_denied" && stillAuthorized);
      if (!retryable) {
        this.executorRetry.reset(laneKey);
        view.rows = [];
        view.checkpoint = undefined;
        view.state = msg.code === "unsupported" ? "unsupported" : "error";
        view.error = msg.code;
      }
      ws.close(1000, "stream refused");
      this.emit("data");
      return;
    }
    if (msg.type !== "harness_live" || !request || msg.re !== request.id || msg.sub !== request.sub) return;
    if (view.state === "gap") return;
    const f = msg.frame;
    if (f.node !== view.node || f.session !== view.session) return;
    const p = f.page;
    const previous = view.checkpoint;
    const fresh = previous ? p.rows.filter((row) => row.offset > previous.offset) : p.rows;
    if (p.gap || (previous
      ? f.snapshot || previous.incarnation !== p.incarnation
        || (fresh[0] && fresh[0].offset !== previous.offset + 1)
      : !f.snapshot)) {
      this.executorRetry.reset(laneKey);
      view.state = "gap";
      view.rows = [];
      view.checkpoint = undefined;
      ws.close(1000, "resume gap");
    } else {
      if (fresh.length) view.timing.firstMs ??= Math.round(performance.now() - view.timing.startedAt);
      view.rows = [...view.rows, ...fresh].slice(-LIVE_HARNESS_ROWS);
      view.checkpoint = { incarnation: p.incarnation, offset: f.snapshot ? p.watermark
        : fresh[fresh.length - 1]?.offset ?? previous?.offset ?? 0 };
      view.state = "live";
      if (f.snapshot || fresh.length > 0) {
        this.harnessLiveAttempt = 0;
        this.executorRetry.ack(laneKey, request.id);
        this.executorRetry.useful(laneKey);
      }
      this.executorRetry.track(laneKey, request.id, () => {
        if (this.harnessLiveSocket === ws && this.harnessLive === view) ws.close(4000, "harness live stalled");
      }, 4_000);
    }
    this.emit("data");
  }

  jumpToLatestHistory(): void {
    this.requestHistory(undefined, true);
  }

  requestSessionHistory(conv: Conversation, before?: string, jump = false): void {
    this.requestScopedHistory(conv.key, conv.node, conv.id, before, jump);
  }

  requestNodeHistory(node: string, before?: string, jump = false): void {
    this.requestScopedHistory(node, node, undefined, before, jump);
  }

  private requestScopedHistory(key: string, node: string, endpoint?: string, before?: string, jump = false): void {
    const source = this.store.nodes.get(node);
    if (this.viewer || !this.store.wsOpen || (endpoint && !this.has("session_history_v1")) ||
        !source || source.history_hidden || source.status === "denied" || source.status === "removed_retained") return;
    if (this.sessionHistory?.key !== key) {
      this.sessionHistory = { key, node, endpoint, store: new RosterStore() };
    }
    const view = this.sessionHistory;
    view.retryHistory = undefined;
    if (view.pending !== undefined) return;
    const id = this.nextId++;
    view.pending = id;
    view.error = undefined;
    const refresh = !!view.refreshNeeded && before === undefined && !jump;
    if (refresh || jump) view.refreshNeeded = false;
    view.store.channelReadingEarlier = this.store.channelReadingEarlier;
    view.store.beginHistory(id, before, jump, refresh);
    this.send({ v: 1, type: "history", id, scope: endpoint ? { kind: "session", node, endpoint } : { kind: "node", node },
      limit: 200, ...(before ? { before } : {}) });
    this.emit("data");
  }

  private settleSessionHistory(msg: ServerMessage): boolean {
    const view = this.sessionHistory;
    if (!view || view.pending === undefined || !("re" in msg) || msg.re !== view.pending) return false;
    if (msg.type === "error") {
      view.retryHistory = undefined;
      const failed = view.store.failHistory(msg.re);
      if (failed === "page" || failed === "refresh") view.error = msg.code;
      if (failed === "refresh") view.refreshNeeded = true;
      if (!view.endpoint && (msg.code === "not_found_or_denied" || msg.code === "forbidden")) view.store.clearChannel();
    } else if (msg.type === "history_page") {
      view.store.applyMessage(msg, 0, Date.now());
    } else return false;
    view.pending = undefined;
    // Reserve the pending same-scope refresh before a click can consume it as an older read.
    if (msg.type === "history_page" && view.endpoint && view.refreshNeeded && this.has("read_continuity")) {
      this.requestScopedHistory(view.key, view.node, view.endpoint);
    }
    this.emit("data");
    return true;
  }

  private reissueInterruptedOlderReads(canReuseScope: boolean): void {
    this.resumeAfterOlder = false;
    const pendingHistory = this.pendingHistoryRecovery;
    this.pendingHistoryRecovery = null;
    if (!this.viewer && !this.store.historyLoading) {
      if (pendingHistory && canReuseScope) {
        if (pendingHistory.jump) {
          this.requestHistory(undefined, true);
        } else if (pendingHistory.before && pendingHistory.before === this.store.historyCursor) {
          this.resumeAfterOlder = this.has("history_watch");
          this.requestHistory(pendingHistory.before, false);
        } else if (!this.store.historyLoaded || this.has("history_watch")) {
          this.requestHistory();
        }
      } else if (!this.store.historyLoaded || this.has("history_watch")) {
        this.requestHistory();
      }
    }
    if (canReuseScope && this.sessionHistory?.retryHistory) {
      const sh = this.sessionHistory;
      const retry = sh.retryHistory;
      sh.retryHistory = undefined;
      if (retry?.jump || retry?.before && retry.before === sh.store.historyCursor) {
        this.requestScopedHistory(sh.key, sh.node, sh.endpoint, retry.before, retry.jump);
      }
    }
    if (canReuseScope && this.harness?.retryPending) {
      const h = this.harness;
      if (h.retryCursor === undefined || h.retryCursor === h.page?.next_cursor) {
        this.readHarness(h.binding, h.node, h.session, h.retryCursor, h.liveBefore);
      } else {
        this.harness = { ...h, retryPending: false, retryCursor: undefined };
      }
    }
  }

  requestDecisionHistory(sourceId?: string, cursor?: string): void {
    const d = this.dh;
    if (this.viewer || !this.store.wsOpen || !this.has("decision_history_v1")) return;
    const id = d.pending = this.nextId++;
    d.loading = true;
    d.error = undefined;
    d.paged = !!(sourceId && cursor);
    this.send({
      v: 1, type: "decision_history", id,
      ...(sourceId ? { sources: [sourceId], cursors: cursor ? { [sourceId]: cursor } : {} } : {}),
    });
    this.emit("data");
  }

  requestHistory(before?: string, jump = false): void {
    if (this.viewer || !this.store.wsOpen || this.store.historyLoading || window.location.hash.startsWith("#/node/")) return;
    const id = this.nextId++;
    this.historyError = undefined;
    const resume = !before && !jump && this.has("history_watch") && this.store.historyLoaded ? this.store.watchToken : undefined;
    this.store.beginHistory(id, before, jump, !!resume);
    this.send({ v: 1, type: "history", id, scope: { kind: "fleet" }, limit: 200, ...(before ? { before } : {}), ...(resume ? { resume } : {}) });
    this.emit("data");
  }
}
