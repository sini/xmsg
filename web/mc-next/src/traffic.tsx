import type { h as createElement, JSX as PreactJSX } from "preact";
import type { useState as stateHook } from "preact/hooks";
import type { ChannelMessageRow } from "../../mc-roster/src/projection.ts";
import { addressNode, trafficRows, TRAFFIC_WINDOW_MS } from "../../mc-roster/src/traffic-graph.ts";
import { formatWhen, nodeIsStale } from "../../mc-roster/src/status.ts";
import type { Client } from "./client.ts";
import { nodeHash } from "./model.ts";

function joinedProjections(rows: ChannelMessageRow[]): number {
  const plain = new Map(rows.filter((row) => row.reply_id === undefined).map((row) => [row.message_id, row]));
  const joins = new Map<string, number>();
  for (const row of rows) {
    if (row.reply_id === undefined || !row.pushed_id) continue;
    const original = plain.get(row.pushed_id);
    if (original?.from === row.from && original?.to === row.to) {
      joins.set(row.pushed_id, (joins.get(row.pushed_id) ?? 0) + 1);
    }
  }
  return [...joins.values()].filter((count) => count === 1).length;
}

declare global {
  namespace JSX {
    interface IntrinsicElements extends PreactJSX.IntrinsicElements {}
  }
}

export function createTraffic(h: typeof createElement, useState: typeof stateHook) {
  return function Traffic({ client, channel, query, now }: {
    client: Client; channel: boolean; query: string; now: number;
  }) {
    const store = client.store;
    const args = new URLSearchParams(query);
    const [minutes, setMinutes] = useState(15);
    const [node, setNode] = useState("");
    const [direction, setDirection] = useState("");
    const windowMs = (channel ? Number(args.get("minutes")) : minutes) * 60_000;
    const end = channel ? Number(args.get("end")) : now;
    if (client.viewer) return <p role="status">Traffic unavailable to this sign-in.</p>;
    if (!store.wsOpen) return <p role="status">Reconnecting to traffic.</p>;

    const nodes = [...store.nodes.values()].filter((n) =>
      !n.history_hidden && n.status !== "denied" && n.status !== "removed_retained");
    const visible = new Set(nodes.map((n) => n.node));
    const endpoints = new Set(nodes.flatMap((n) => n.endpoints.map(({ descriptor }) => descriptor.id)
      .filter((id) => addressNode(id) === n.node)));
    const from = args.get("from") ?? "", to = args.get("to") ?? "";
    const validInterval = [300_000, TRAFFIC_WINDOW_MS, 3_600_000].includes(windowMs) && end > 0 && end <= now;
    const rows = validInterval ? trafficRows(store, end, windowMs, channel ? { kind: "node", from, to } : undefined)
      .filter((r): r is ChannelMessageRow & { from: string; to: string } =>
        r.rowKind === "message" && !!r.from && !!r.to && endpoints.has(r.from) && endpoints.has(r.to) &&
        r.stages.every((stage) => visible.has(stage.node))) : [];
    const edges = new Map<string, { a: string; b: string; rows: typeof rows }>();
    for (const r of rows) {
      const a = addressNode(r.from)!, b = addressNode(r.to)!;
      if (!channel && node && (direction === "out" ? a !== node : direction === "in" ? b !== node : a !== node && b !== node)) continue;
      const key = JSON.stringify([a, b]);
      const edge = edges.get(key) ?? { a, b, rows: [] };
      edge.rows.push(r);
      edges.set(key, edge);
    }

    return <section class="mc-requests-inbox" data-traffic={channel ? "channel" : "graph"}>
      <h2>{channel ? "Channel evidence" : "Traffic graph"}</h2>
      <p>Retained observations only. Logical total unknown.</p>
      {channel && validInterval ? <p>{formatWhen(end - windowMs, now)} – {formatWhen(end, now)}</p> : null}
      {store.historyCursor || store.historyTruncated || store.channelTruncated || store.channelNewerGap || store.fleetTruncated
        ? <p>Retained coverage incomplete.</p> : null}
      {nodes.some((n) => store.isNodeUnreachable(n.node) || n.status.startsWith("unsupported_") || n.status === "storage_full") ? <p>Some sources are unavailable.</p> : null}
      {nodes.some((n) => nodeIsStale(store, n)) ? <p>Some reports are delayed.</p> : null}
      {store.channelRows.some((r) => r.rowKind === "gap" && r.at >= end - windowMs && r.at <= end &&
        visible.has(r.node)) ? <p>Traffic has reported gaps.</p> : null}
      {channel ? <a class="mc-btn" href="#/graph">Back to graph</a> : <div>
        <label>Window <select aria-label="Window" value={minutes} onChange={(e) => setMinutes(Number(e.currentTarget.value))}>
          <option value="5">5 minutes</option><option value="15">15 minutes</option><option value="60">60 minutes</option>
        </select></label>
        <label>Node <select aria-label="Node" value={node} onChange={(e) => setNode(e.currentTarget.value)}>
          <option value="">All visible nodes</option>{nodes.map((n) => <option key={n.node}>{n.node}</option>)}
        </select></label>
        <label>Direction <select aria-label="Direction" value={direction} disabled={!node} onChange={(e) => setDirection(e.currentTarget.value)}>
          <option value="">Both</option><option value="in">Incoming</option><option value="out">Outgoing</option>
        </select></label>
      </div>}
      {!store.historyLoaded ? <p role="status">Retained history pending or unavailable.</p> : null}
      {store.historyLoaded && !edges.size ? <p>No matching authorized observations.</p> : null}
      <ul>{[...edges].map(([key, { a, b, rows: evidence }]) => {
        const search = new URLSearchParams({ from: a, to: b, minutes: String(minutes), end: String(end) });
        const joined = joinedProjections(evidence);
        return <li key={key}>
          <a href={nodeHash(a)}>{a}</a> → <a href={nodeHash(b)}>{b}</a>
          {joined ? <span> · Verified projection joins: {joined}</span> : null}
          {channel ? <ol>{evidence.map((r) => <li key={r.key} data-traffic-row={r.key}>
            {r.from} → {r.to} · {formatWhen(r.first_at * 1000, now)}
          </li>)}</ol> : <a href={`#/channel?${search}`}>{evidence.length} observed rows</a>}
        </li>;
      })}</ul>
    </section>;
  };
}
