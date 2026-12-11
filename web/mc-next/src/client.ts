/**
 * The preview client's connection: the existing Mission Control WebSocket protocol, decoded by the
 * shared strict decoders and projected by the shared RosterStore. It adds no request type.
 *
 * Message text comes from two existing reads, fetched lazily for rows on screen:
 *   a sent message:  `message_body` (node, message_id) on the sender's node;
 *   a reply:         `transcript` (node, message_id) on the node that recorded the reply.
 * Both share the server's per-sign-in transcript budget (30 a minute by default; a refused attempt
 * does not count), so the queue sends one at a time, and a `rate_limited` answer backs off and
 * retries. It is never shown as "unavailable".
 */
import { DecodeError, decodeServerMessage, utf8ByteLength } from "../../mc-roster/src/protocol.ts";
import type { ServerMessage } from "../../mc-roster/src/protocol.ts";
import { RosterStore, transcriptKey } from "../../mc-roster/src/projection.ts";
import { adoptPrincipal } from "./model.ts";

export type Change = "data" | "status";
type Listener = (change: Change) => void;

export interface FetchJob {
  kind: "body" | "reply";
  node: string;
  messageId: string;
  after?: number;
}

const RATE_BACKOFF_MS = 15_000;
const RECONNECT_BASE_MS = 1_000;
const RECONNECT_CAP_MS = 30_000;
const AUTHORITY_CODES = new Set(["revoked", "policy_changed", "lease_expired", "unauthenticated"]);

export function jobKey(job: FetchJob): string {
  return `${job.kind}\0${transcriptKey(job.node, job.messageId)}`;
}

export class Client {
  readonly store = new RosterStore();
  /** Why protected content was last cleared (a revocation, a policy change, an expired lease). */
  authorityLost: string | null = null;
  /** Set when the client stopped: "auth" needs a new sign-in, "incompatible" a newer client. */
  stopped: "auth" | "incompatible" | null = null;
  /** Bumped whenever protected content is cleared; a reply from an older epoch is dropped. */
  epoch = 0;

  private ws: WebSocket | null = null;
  private nextId = 1;
  private listeners = new Set<Listener>();
  private opened = false;
  private readmitting = false;
  private attempt = 0;
  private timer: number | null = null;
  private queue: FetchJob[] = [];
  private inFlight: { id: number; job: FetchJob; epoch: number } | null = null;
  private backoffUntil = 0;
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

  constructor(readonly viewer: boolean) {}

  on(listener: Listener): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  private emit(change: Change): void {
    for (const l of this.listeners) l(change);
  }

  has(capability: string): boolean {
    return this.store.capabilities.includes(capability);
  }

  start(): void {
    this.connect();
  }

  /** Ask for a row's text. Newest asks go first: they are what the reader is looking at. */
  want(job: FetchJob): void {
    if (this.viewer) return;
    const key = jobKey(job);
    if (this.inFlight && jobKey(this.inFlight.job) === key) return;
    this.queue = [job, ...this.queue.filter((j) => jobKey(j) !== key)];
    this.pump();
  }

  private pump(): void {
    if (this.halted || this.inFlight || !this.store.wsOpen || this.queue.length === 0) return;
    const wait = this.backoffUntil - Date.now();
    if (wait > 0) {
      if (this.timer === null) this.timer = window.setTimeout(() => { this.timer = null; this.pump(); }, wait);
      return;
    }
    const job = this.queue.shift()!;
    const id = this.nextId++;
    this.inFlight = { id, job, epoch: this.epoch };
    const key = transcriptKey(job.node, job.messageId);
    if (job.kind === "body") {
      this.store.messageBodies.set(key, { loading: true });
      this.send({ v: 1, type: "message_body", id, node: job.node, message_id: job.messageId });
    } else {
      const prev = this.store.transcripts.get(key);
      this.store.transcripts.set(key, { loading: true, replies: prev?.replies, hasMore: prev?.hasMore });
      this.send({ v: 1, type: "transcript", id, node: job.node, message_id: job.messageId,
        ...(job.after !== undefined ? { after: job.after } : {}) });
    }
  }

  /** Settles the in-flight fetch. Returns true when the message was its answer. */
  private settleFetch(msg: ServerMessage): boolean {
    const f = this.inFlight;
    if (!f || !("re" in msg) || msg.re !== f.id) return false;
    if (msg.type !== "message_body" && msg.type !== "transcript" && msg.type !== "error") return false;
    this.inFlight = null;
    if (f.epoch !== this.epoch) return true;
    const key = transcriptKey(f.job.node, f.job.messageId);
    if (msg.type === "error") {
      if (msg.code === "rate_limited") {
        this.backoffUntil = Date.now() + RATE_BACKOFF_MS;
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
      this.store.applyMessage(msg, 0, Date.now());
    }
    this.emit("data");
    this.pump();
    return true;
  }

  private send(msg: Record<string, unknown>): void {
    if (this.ws && this.ws.readyState === WebSocket.OPEN) this.ws.send(JSON.stringify(msg));
  }

  /** Clears everything the grant protected: rows, names, bodies and replies, and pending fetches. */
  private dropProtected(reason: string): void {
    this.halted = true;
    this.epoch++;
    this.authorityLost = reason;
    this.queue = [];
    this.inFlight = null;
    this.store.clearAllForReauth();
    this.store.messageBodies.clear();
    this.store.transcripts.clear();
    this.bindings.clear();
    this.emit("data");
  }

  /**
   * The grant's scope changed (a node was masked): the shared store drops the rows, and this drops
   * every text read, binding and kept place with them, so nothing returns without a fresh read.
   * The fleet gap does not name the node, so all of them go. Reads continue on this connection.
   */
  private resetScope(): void {
    this.epoch++;
    this.queue = [];
    this.inFlight = null;
    this.store.messageBodies.clear();
    this.store.transcripts.clear();
    this.bindings.clear();
  }

  private bind(msg: ServerMessage): void {
    if (msg.type !== "event" || msg.replayed || msg.delta.kind !== "exchange") return;
    const ev = msg.delta.event as { message_id?: string; reply_id?: number; from?: string; to?: string };
    if (!ev.message_id) return;
    const key = `msg:${ev.message_id}:${ev.reply_id ?? ""}`;
    const bound = this.bindings.get(key) ?? new Map<string, number>();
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
    if (this.stopped) return;
    if (this.timer !== null) {
      clearTimeout(this.timer);
      this.timer = null;
    }
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const ws = new WebSocket(`${proto}//${window.location.host}/v1/mission-control/session`, "xmsg.mission-control.v1");
    this.ws = ws;
    this.opened = false;
    this.store.noteDialAttempt(Date.now());

    ws.addEventListener("open", () => {
      if (this.ws !== ws) return;
      this.opened = true;
      this.admitted = false;
      this.store.capabilities = [];
      this.store.wsOpen = true;
      this.store.reconnecting = false;
      this.send({
        v: 1, type: "hello", id: this.nextId++, protocol: 1,
        capabilities: this.viewer ? ["observe", "activity"] : ["observe", "activity", "transcript", "message_body"],
        require: ["observe"],
        client: { name: "mc-next", version: "0.1.0" },
      });
      const fleet = this.store.allocSub("fleet");
      this.send({ v: 1, type: "subscribe", id: this.nextId++, sub: fleet.sub, scope: { kind: "fleet" },
        ...(fleet.cursor ? { cursor: fleet.cursor } : {}) });
      const att = this.store.allocSub("attention");
      this.send({ v: 1, type: "subscribe", id: this.nextId++, sub: att.sub, scope: { kind: "attention" },
        ...(att.cursor ? { cursor: att.cursor } : {}) });
      this.emit("status");
    });

    ws.addEventListener("message", (ev) => {
      if (this.ws !== ws) return;
      if (typeof ev.data !== "string") {
        this.store.defectMessage = "binary frame received";
        ws.close(4400, "binary frame");
        return;
      }
      try {
        const msg = decodeServerMessage(ev.data, this.store.maxServerMessageBytes, false);
        // Authority first: a lost grant answering an in-flight read is not a row error.
        if (msg.type === "error" && (msg.fatal || AUTHORITY_CODES.has(msg.code))) {
          this.dropProtected(msg.code);
          // This connection's admission is over: nothing more it sends applies, and only a fresh
          // hello on a new connection re-enables the projection and reads.
          this.ws = null;
          this.store.wsOpen = false;
          ws.close(4000, "authority lost");
          this.readmit();
          return;
        }
        if (msg.type === "hello") {
          this.admitted = true;
          this.halted = false;
        } else if (!this.admitted) {
          return;
        }
        if (this.settleFetch(msg)) return;
        // A text answer that is not the in-flight read (it was dropped by a reset) is never applied.
        if (msg.type === "message_body" || msg.type === "transcript") return;
        if (msg.type === "hello") adoptPrincipal(msg.actor.principal);
        if (msg.type === "gap" && msg.sub === "fleet" && msg.reset && msg.reason === "scope_changed") this.resetScope();
        this.bind(msg);
        const changed = this.store.applyMessage(msg, utf8ByteLength(ev.data), Date.now());
        if (msg.type === "snapshot" && msg.final && msg.sub === "fleet") {
          this.attempt = 0;
          this.readmitting = false;
          this.authorityLost = null;
          if (!this.viewer && !this.store.historyLoaded && !this.store.historyLoading) this.requestHistory();
        }
        this.emit(changed || msg.type === "hello" || msg.type === "snapshot" ? "data" : "status");
      } catch (err) {
        this.store.defectMessage = err instanceof DecodeError ? err.message : "protocol decode error";
        ws.close(4400, "decode error");
      }
    });

    ws.addEventListener("close", (ev) => {
      if (this.ws !== ws) return;
      this.ws = null;
      this.store.wsOpen = false;
      this.inFlight = null;
      if (ev.code === 4409) {
        this.stopped = "incompatible";
      } else if (ev.code === 4401 || ev.code === 4403) {
        // The grant changed or ended: nothing it protected stays on screen while we find out which.
        this.dropProtected(ev.reason || (ev.code === 4401 ? "lease_expired" : "revoked"));
        if (this.readmit()) return;
      } else if (!this.opened && this.readmitting) {
        this.stopped = "auth";
      } else if (ev.code !== 1000) {
        this.store.reconnecting = true;
        const cap = Math.min(RECONNECT_CAP_MS, RECONNECT_BASE_MS * 2 ** this.attempt++);
        this.timer = window.setTimeout(() => { this.timer = null; this.connect(); }, Math.floor(cap / 2 + Math.random() * cap / 2));
      }
      this.emit("data");
    });
  }

  /** One fresh admission attempt after a lost grant; a second loss stops for a new sign-in. */
  private readmit(): boolean {
    if (this.readmitting) {
      this.stopped = "auth";
      this.store.reconnecting = false;
      this.emit("data");
      return false;
    }
    this.readmitting = true;
    this.store.reconnecting = true;
    this.connect();
    return true;
  }

  requestHistory(before?: string): void {
    if (this.viewer || !this.store.wsOpen || this.store.historyLoading) return;
    this.store.historyLoading = true;
    this.send({ v: 1, type: "history", id: this.nextId++, scope: { kind: "fleet" }, limit: 200, ...(before ? { before } : {}) });
  }
}
