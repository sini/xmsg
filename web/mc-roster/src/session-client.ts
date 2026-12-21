import { decodeServerMessage, utf8ByteLength, type ServerMessage } from "./protocol.ts";
import { reconnectDelay, watchControlSocket } from "./socket-retry.ts";

export class SessionClient {
  ws: WebSocket | null = null;
  nextId = 1;
  attempt = 0;
  timer: number | null = null;

  clearTimer(): void {
    if (this.timer !== null) {
      clearTimeout(this.timer);
      this.timer = null;
    }
  }

  close(code?: number, reason?: string): void {
    const ws = this.ws;
    this.ws = null;
    ws?.close(code, reason);
  }

  send(msg: Record<string, unknown>): void {
    if (this.ws?.readyState === WebSocket.OPEN) {
      this.ws.send(JSON.stringify(msg));
    }
  }

  next(): number {
    return this.nextId++;
  }

  sendSubscribe(sub: string, scope: Record<string, unknown>, cursor?: string): number {
    const id = this.nextId++;
    const msg: Record<string, unknown> = { v: 1, type: "subscribe", id, sub, scope };
    if (cursor) msg.cursor = cursor;
    this.send(msg);
    return id;
  }

  sendUnsubscribe(sub: string): number {
    const id = this.nextId++;
    this.send({ v: 1, type: "unsubscribe", id, sub });
    return id;
  }

  sendPrepare(fields: Record<string, unknown>, id = this.nextId++): number {
    this.send({ v: 1, type: "prepare", id, ...fields });
    return id;
  }

  sendCommit(
    requestId: string,
    intent: string,
    digest: string,
    extra?: Record<string, unknown>,
    id = this.nextId++,
  ): number {
    this.send({ v: 1, type: "commit", id, request_id: requestId, intent, digest, ...extra });
    return id;
  }

  sendLookup(requestId: string, id = this.nextId++): number {
    this.send({ v: 1, type: "lookup", id, request_id: requestId });
    return id;
  }

  scheduleReconnect(fn: () => void): void {
    this.clearTimer();
    this.timer = window.setTimeout(() => {
      this.timer = null;
      fn();
    }, reconnectDelay(this.attempt++));
  }

  dial(opts: {
    allowCommands: () => boolean;
    maxBytes: () => number;
    tickIntervalMs: () => number;
    onOpen: () => void;
    onMessage: (
      msg: ServerMessage,
      progress: (tickMs: number, resetWatchdog?: boolean) => void,
      rawBytes: number,
    ) => void;
    onBinaryFrame: () => void;
    onDecodeError: (error: unknown) => void;
    onClose: (code: number, reason: string) => void;
  }): WebSocket {
    this.clearTimer();
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const ws = new WebSocket(`${proto}//${window.location.host}/v1/mission-control/session`, "xmsg.mission-control.v1");
    this.ws = ws;
    let closed = false;
    const finish = (code: number, reason = ""): void => {
      if (closed || this.ws !== ws) return;
      closed = true;
      this.ws = null;
      opts.onClose(code, reason);
    };
    const progress = watchControlSocket(ws, (reason) => {
      finish(4000, reason);
      ws.close(4000, reason);
    });
    ws.addEventListener("open", () => {
      if (this.ws === ws) opts.onOpen();
    });
    ws.addEventListener("message", (ev) => {
      if (this.ws !== ws) return;
      if (typeof ev.data !== "string") {
        opts.onBinaryFrame();
        finish(4400, "binary frame");
        ws.close(4400, "binary frame");
        return;
      }
      try {
        const rawBytes = utf8ByteLength(ev.data);
        const msg = decodeServerMessage(ev.data, opts.maxBytes(), opts.allowCommands());
        progress(opts.tickIntervalMs());
        opts.onMessage(msg, progress, rawBytes);
      } catch (err) {
        opts.onDecodeError(err);
        finish(4400, "decode error");
        ws.close(4400, "decode error");
      }
    });
    ws.addEventListener("close", (ev) => finish(ev.code, ev.reason));
    return ws;
  }
}

export async function probeUpgradeAuth(path: string, head = false): Promise<boolean> {
  const res = await fetch(path, {
    method: head ? "HEAD" : "GET",
    redirect: "manual",
    cache: "no-store",
    signal: AbortSignal.timeout(5_000),
  });
  void res.body?.cancel();
  return res.type === "opaqueredirect" || res.status === 401 || res.status === 403;
}
