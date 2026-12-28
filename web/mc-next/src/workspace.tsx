import type { h as createElement, Fragment as fragment } from "preact";
import type { useEffect as effectHook, useState as stateHook } from "preact/hooks";
import { parseLiveHash, parseRoute } from "../../mc-roster/src/route.ts";
import { renderPaneSnapshot } from "../../mc-roster/src/pane-snapshot.ts";
import type { LiveRow, ServerMessage } from "../../mc-roster/src/protocol.ts";
import { appendLiveRows } from "../../mc-roster/src/projection.ts";
import { isTransientClientError, isTransientLiveGap, reconnectDelay } from "../../mc-roster/src/socket-retry.ts";
import { attestedGeneration, exactConversationHash, type Conversation } from "./model.ts";
import type { Client } from "./client.ts";

type Snapshot = { text: string; truncated: boolean };
export type WorkspaceProps = { hash: string; client: Client; conversations: Conversation[] };

export function createWorkspace(h: typeof createElement, Fragment: typeof fragment, useState: typeof stateHook, useEffect: typeof effectHook) {
  return function Workspace({ hash, client, conversations }: WorkspaceProps) {
    const [watch, setWatch] = useState(false);
    const [pane, setPane] = useState<Snapshot | string>();
    const [live, setLive] = useState<{ rows: LiveRow[]; status?: string; fenced?: boolean }>({ rows: [] });
    const selection = parseLiveHash(hash) ?? parseRoute(hash)?.selection;
    const node = selection?.kind === "session" || selection?.kind === "agent" ? selection.node : "";
    const source = client.store.nodes.get(node);
    const visible = source?.status === "healthy" && !source.history_hidden;
    const read = client.executorRead(node);
    const rows = visible && read === "ok" ? client.store.executors.get(node)?.sessions : undefined;
    const row = selection?.kind === "session"
      ? rows?.find(r => r.session_id === selection.session && r.generation === selection.generation)
      : undefined;
    const moved = selection?.kind === "session" && !row && rows?.some(r => r.session_id === selection.session);
    const candidate = conversations.find(c => c.node === node && (selection?.kind === "agent"
      ? c.id === selection.id : row && attestedGeneration(row, c.entry) === c.generation));
    const conversation = visible && candidate && !candidate.entry.activity_stale ? exactConversationHash(candidate) : undefined;
    useEffect(() => {
      if (!node || selection?.kind !== "session") return;
      client.focusWorkspaceNode(node);
      return () => client.focusWorkspaceNode(null);
    }, [client, node, selection?.kind]);
    const ready = !!row && client.store.wsOpen && !client.store.reconnecting;
    const liveReady = ready && client.has("live_view");
    const canPane = !!row && client.canWatchPane(node);
    useEffect(() => {
      setLive({ rows: [] });
      if (!liveReady || !row) return;
      let active: { id: number; sub: string } | undefined;
      let freshSub = true;
      let deadline: ReturnType<typeof setTimeout> | undefined;
      let retryTimer: ReturnType<typeof setTimeout> | undefined;
      let attempt = 0;
      let ended = false;
      const clearTimers = () => {
        clearTimeout(deadline);
        deadline = undefined;
        clearTimeout(retryTimer);
        retryTimer = undefined;
      };
      const unsubscribeActive = () => {
        if (!active) return;
        const old = active;
        active = undefined;
        client.workspaceFrame({ type: "unsubscribe", sub: old.sub });
      };
      const scheduleRetry = () => {
        clearTimeout(retryTimer);
        retryTimer = setTimeout(() => {
          retryTimer = undefined;
          if (!ended) subscribe();
        }, reconnectDelay(attempt++));
      };
      const subscribe = () => {
        if (ended || active) return;
        const sub = crypto.randomUUID().replaceAll("-", "");
        const id = client.workspaceFrame({ type: "subscribe", sub, scope: {
          kind: "live_view", node, session_id: row.session_id, generation: row.generation,
        } });
        if (id === undefined) return;
        active = { id, sub };
        freshSub = true;
        clearTimeout(deadline);
        deadline = setTimeout(() => {
          if (active?.id !== id || ended) return;
          unsubscribeActive();
          setLive(prev => ({ rows: prev.rows, status: "Live details did not answer. Retrying…" }));
          scheduleRetry();
        }, 8000);
      };
      const receive = (msg: ServerMessage) => {
        if (!active) return false;
        if (msg.type === "live_rows" && msg.sub === active.sub && msg.generation === row.generation) {
          if (ended) return true;
          clearTimeout(deadline);
          deadline = undefined;
          attempt = 0;
          const replace = freshSub;
          freshSub = false;
          setLive(prev => msg.available === "ok"
            ? { rows: appendLiveRows(replace ? [] : prev.rows, msg.rows) }
            : { rows: [], status: `Live details unavailable · ${msg.available}` });
          return true;
        }
        if (msg.type === "error" && msg.re === active.id) {
          clearTimers();
          unsubscribeActive();
          if (isTransientClientError(msg.code)) {
            setLive(prev => ({ rows: prev.rows, status: "Live details temporarily unavailable. Retrying…" }));
            scheduleRetry();
          } else {
            ended = true;
            setLive({ rows: [], status: "Live details unavailable." });
          }
          return true;
        }
        if (msg.type === "gap" && msg.sub === active.sub) {
          clearTimers();
          unsubscribeActive();
          if (isTransientLiveGap(msg.reason)) {
            setLive(prev => ({ rows: prev.rows, status: "Live details missed rows. Retrying…" }));
            scheduleRetry();
          } else {
            ended = true;
            setLive({ rows: [], fenced: true, status: msg.reason === "generation_changed"
              ? "This execution moved to a new generation." : "Live details unavailable." });
          }
          return true;
        }
        return false;
      };
      client.receiveWorkspace = receive;
      subscribe();
      return () => {
        if (client.receiveWorkspace === receive) client.receiveWorkspace = undefined;
        ended = true;
        clearTimers();
        unsubscribeActive();
      };
    }, [client, client.epoch, liveReady, node, row?.session_id, row?.generation]);
    const paneReady = ready && !live.fenced;
    useEffect(() => {
      setPane(undefined);
      if (!paneReady || !row || !watch || !canPane) return;
      const target = { node, session_id: row.session_id, generation: row.generation };
      let pending: number | undefined;
      let next: ReturnType<typeof setTimeout> | undefined;
      let deadline: ReturnType<typeof setTimeout> | undefined;
      let refused = false;
      let attempt = 0;
      const pause = () => {
        clearTimeout(next);
        next = undefined;
        clearTimeout(deadline);
        deadline = undefined;
        pending = undefined;
      };
      const schedule = (delay: number) => {
        clearTimeout(next);
        next = setTimeout(refresh, delay);
      };
      const retryBackoff = () => {
        schedule(reconnectDelay(attempt++));
      };
      const refresh = () => {
        if (document.hidden || refused || pending !== undefined) return;
        pending = client.workspaceFrame({ type: "pane_view", ...target });
        if (pending === undefined) return;
        deadline = setTimeout(() => {
          pending = undefined;
          setPane("Pane read timed out. Retrying…");
          retryBackoff();
        }, 8000);
      };
      const syncVisibility = () => {
        pause();
        refresh();
      };
      const receive = (msg: ServerMessage) => {
        if (pending === undefined || (msg.type !== "pane_view" && msg.type !== "error") || msg.re !== pending) return false;
        clearTimeout(deadline);
        deadline = undefined;
        pending = undefined;
        if (document.hidden || !client.canWatchPane(node)) return true;
        if (msg.type === "pane_view" && msg.node === target.node && msg.session_id === target.session_id &&
            msg.generation === target.generation) {
          attempt = 0;
          setPane({ text: msg.text, truncated: msg.truncated });
          schedule(5000);
        } else if (msg.type === "error" && isTransientClientError(msg.code)) {
          setPane("Pane read temporarily unavailable. Retrying…");
          retryBackoff();
        } else {
          refused = true;
          pause();
          setPane("Pane unavailable for this execution or sign-in.");
        }
        return true;
      };
      client.receiveWorkspacePane = receive;
      document.addEventListener("visibilitychange", syncVisibility);
      refresh();
      return () => {
        if (client.receiveWorkspacePane === receive) client.receiveWorkspacePane = undefined;
        document.removeEventListener("visibilitychange", syncVisibility);
        pause();
      };
    }, [client, client.epoch, paneReady, node, row?.session_id, row?.generation, watch, canPane]);
    const snapshot = paneReady && canPane && watch && typeof pane === "object" ? pane : undefined;
    return <section class="mc-route-scroll" data-next-workspace>
      <h2>Workspace</h2>
      {row ? <h3>{candidate?.name ?? row.session_id} · Generation {row.generation}</h3> : null}
      {conversation ? <p><a href={conversation}>Open conversation and transcript</a></p> : null}
      {!row ? <p role="status">{moved ? "This execution moved to a new generation."
        : selection?.kind === "agent" && conversation ? "Choose the linked conversation for this address."
        : visible && read === "loading" ? "Checking the exact execution…" : "This exact execution is unavailable."}</p> : <>
        <h3>Live details</h3>
        <p role="status">{!ready ? "Reconnecting…"
          : !liveReady ? "Live details are unavailable. Use the conversation and transcript when available."
          : live.status ?? (live.rows.length ? "Adapter activity" : "Waiting for adapter activity…")}</p>
        {ready && liveReady && live.rows.length ? <ol aria-label="Adapter activity">{live.rows.map(item =>
          <li key={item.cursor}>{item.kind} · {item.text}</li>)}</ol> : null}
        <h3>Read-only terminal pane</h3>
        {canPane ? <button class="mc-btn" type="button" aria-expanded={watch} disabled={!paneReady}
          onClick={() => setWatch(!watch)}>{watch ? "Close pane" : "Watch pane"}</button>
          : <p>Pane unavailable for this execution or sign-in. Use the conversation and transcript when available.</p>}
        {snapshot ? <div style={{ overflow: "auto" }} ref={el => { el?.replaceChildren(renderPaneSnapshot(snapshot)); }} />
          : watch && canPane ? <p role="status">{live.fenced ? "Pane unavailable for this execution." : !ready ? "Reconnecting…" : typeof pane === "string" ? pane : "Loading pane…"}</p> : null}
      </>}
    </section>;
  };
}
