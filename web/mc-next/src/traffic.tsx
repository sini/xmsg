import type { h as createElement, JSX as PreactJSX } from "preact";
import type { useState as stateHook } from "preact/hooks";
import type { EndpointDescriptor } from "../../mc-roster/src/protocol.ts";
import { hostGroup } from "../../mc-roster/src/tree.ts";
import { selectReceiptBody, type ChannelMessageRow } from "../../mc-roster/src/projection.ts";
import { addressNode, trafficRows, TRAFFIC_WINDOW_MS } from "../../mc-roster/src/traffic-graph.ts";
import { formatWhen, nodeIsStale } from "../../mc-roster/src/status.ts";
import type { Client } from "./client.ts";
import { formatHash, nodeHash } from "./model.ts";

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

interface Evidence extends ChannelMessageRow {
  from: string;
  to: string;
}

interface Edge {
  key: string;
  from: string;
  to: string;
  rows: Evidence[];
}

function exchangeHref(client: Client, row: Evidence): string | undefined {
  const receipt = row.recipientReceipt;
  const node = addressNode(row.to);
  if (!receipt || receipt.sender !== row.from || receipt.recipient !== row.to || !node ||
      selectReceiptBody(client.store, row, row.to)?.kind !== "recipient" ||
      row.stages.some((stage) => client.store.nodes.get(stage.node)?.status !== "healthy")) return;
  return `${formatHash({ node, id: row.to, generation: receipt.incarnation })}/${encodeURIComponent(receipt.state_epoch)}?exchange=${encodeURIComponent(row.key)}`;
}

export function createTraffic(h: typeof createElement, useState: typeof stateHook) {
  function MapView({ endpoints, nodes, routes, selected, onSelect, configured }: {
    endpoints: ReadonlyMap<string, EndpointDescriptor>; nodes: string[]; routes: Edge[]; selected?: Edge;
    onSelect: (edge: Edge) => void; configured: boolean;
  }) {
    const active = new Set(routes.flatMap((edge) => [edge.from, edge.to]));
    const hosts = new Map<string, EndpointDescriptor[]>();
    if (configured) for (const node of nodes) hosts.set(hostGroup(node).key, []);
    for (const endpoint of endpoints.values()) {
      if (!configured && !active.has(endpoint.id)) continue;
      const key = hostGroup(endpoint.node).key;
      const group = hosts.get(key) ?? [];
      group.push(endpoint);
      hosts.set(key, group);
    }
    const positions = new Map<string, { x: number; y: number; host: string }>();
    const entries = [...hosts].slice(0, 8);
    const tiles = entries.map(([host, endpoints], i) => {
      const x = 12 + (i % 2) * 350;
      const y = 12 + Math.floor(i / 2) * 186;
      return <g key={host} data-map-host={host}>
        <rect x={x} y={y} width="330" height="166" rx="10" fill="var(--panel)" stroke="var(--line)" />
        <text x={x + 16} y={y + 24}>□ {host}</text>
        {endpoints.slice(0, 4).map((endpoint, j) => {
          const cx = x + 23, cy = y + 49 + j * 32;
          positions.set(endpoint.id, { x: cx, y: cy, host });
          const chosen = selected?.from === endpoint.id || selected?.to === endpoint.id;
          return <g key={endpoint.id} data-map-endpoint={endpoint.id}>
            <rect x={cx - 12} y={cy - 13} width="194" height="26" rx="5" fill="var(--panel)"
              stroke={chosen ? "var(--accent)" : "var(--line)"} />
            {endpoint.kind === "service"
              ? <path d={`M${cx},${cy - 8}l8,8 -8,8 -8,-8Z`} fill="var(--accent)" />
              : <circle cx={cx} cy={cy} r="7" stroke="var(--accent)" fill="var(--panel)" />}
            <text x={cx + 15} y={cy + 5}>{endpointName(endpoint).slice(0, 24)}</text>
          </g>;
        })}
      </g>;
    });
    const drawn = configured ? [] : routes.filter((edge) => positions.has(edge.from) && positions.has(edge.to)).slice(0, 48);
    const lanes = new Map<string, number>();
    const nextLane = new Map<string, number>();
    for (const edge of drawn) {
      const a = positions.get(edge.from)!, b = positions.get(edge.to)!;
      if (a.host === b.host) {
        const lane = nextLane.get(a.host) ?? 0;
        lanes.set(edge.key, lane);
        nextLane.set(a.host, lane + 1);
      }
    }
    if (selected && drawn.includes(selected)) {
      drawn.splice(drawn.indexOf(selected), 1);
      drawn.push(selected);
    }
    return <figure class="mc-map">
      <svg aria-hidden="true" font-size="13" fill="var(--ink)" viewBox={`0 0 704 ${Math.max(100, Math.ceil(entries.length / 2) * 186)}`}>
        <defs><marker id="mc-route-arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="8" markerHeight="8" markerUnits="userSpaceOnUse" orient="auto">
          <path d="M 0 0 L 10 5 L 0 10 Z" fill="var(--muted)" />
        </marker></defs>
        {tiles}
        {drawn.map((edge) => {
          const a = positions.get(edge.from)!, b = positions.get(edge.to)!;
          const lane = lanes.get(edge.key);
          let d: string;
          if (lane !== undefined) {
            const x = a.x + 182;
            const dock = x + 22 + 94 * (lane + 1) / (nextLane.get(a.host)! + 1);
            d = a === b ? `M${x},${a.y - 7} C${dock},${a.y - 32} ${dock},${a.y + 32} ${x},${a.y + 7}`
              : `M${x},${a.y + 5} C${dock},${a.y + 5} ${dock},${b.y - 5} ${x},${b.y - 5}`;
          } else {
            const direction = a.x === b.x ? Math.sign(b.y - a.y) : Math.sign(b.x - a.x);
            const start = direction > 0 ? a.x + 182 : a.x - 12;
            const end = direction > 0 ? b.x - 12 : b.x + 182;
            const ay = a.y + 6 * direction, by = b.y + 6 * direction;
            const bend = a.x === b.x ? Math.max(start, end) + 35 * direction : (start + end) / 2;
            const offset = 12 * direction;
            d = `M${start},${ay} C${bend},${ay + offset} ${bend},${by + offset} ${end},${by}`;
          }
          return <path key={edge.key} d={d} marker-end="url(#mc-route-arrow)" data-map-edge={edge.key}
            class={edge === selected ? "mc-map-edge mc-map-selected" : "mc-map-edge"} onClick={() => onSelect(edge)} />;
        })}
      </svg>
      <figcaption>○ Agent · ◇ Service · □ Host{configured ? "" : " · → Observed message"}
        {entries.length < hosts.size || entries.some(([, entries]) => entries.length > 4) ||
          !configured && drawn.length < routes.length ? " · Map limited. See the route table." : ""}</figcaption>
    </figure>;
  }

  return function Traffic({ client, channel, query, now }: {
    client: Client; channel: boolean; query: string; now: number;
  }) {
    const store = client.store;
    const args = new URLSearchParams(query);
    const [inspector, inspect] = useState(() => window.matchMedia("(min-width:1121px)").matches);
    const minutes = Number(args.get("minutes") ?? 15);
    const node = args.get("node") ?? "";
    const direction = args.get("direction") ?? "";
    const windowMs = minutes * 60_000;
    const savedEnd = args.get("end");
    const end = savedEnd ? Number(savedEnd) : now;
    const configured = !channel && args.get("mode") === "configured";
    const isolated = args.get("isolate") === "1";
    if (client.viewer) return <p role="status">Traffic unavailable to this sign-in.</p>;
    if (!store.wsOpen) return <p role="status">Reconnecting to traffic.</p>;

    const nodes = [...store.nodes.values()].filter((n) =>
      !n.history_hidden && n.status !== "denied" && n.status !== "removed_retained");
    const visible = new Set(nodes.map((n) => n.node));
    const endpoints = new Map(nodes.flatMap((n) => n.endpoints.map(({ descriptor }) => descriptor)
      .filter((d) => addressNode(d.id) === n.node).map((d) => [d.id, d] as const)));
    const from = args.get("from") ?? "", to = args.get("to") ?? "";
    const validInterval = [300_000, TRAFFIC_WINDOW_MS, 3_600_000].includes(windowMs) && end > 0 && end <= now;
    const rows = validInterval ? trafficRows(store, end, windowMs, channel
      ? { kind: addressNode(from) && addressNode(to) ? "endpoint" : "node", from, to } : undefined)
      .filter((r): r is Evidence => r.rowKind === "message" && !!r.from && !!r.to &&
        endpoints.has(r.from) && endpoints.has(r.to) && r.stages.every((stage) => visible.has(stage.node))) : [];
    const edges = new Map<string, Edge>();
    for (const row of rows) {
      const a = addressNode(row.from), b = addressNode(row.to);
      if (!channel && node && (direction === "out" ? a !== node : direction === "in" ? b !== node : a !== node && b !== node)) continue;
      const key = JSON.stringify([row.from, row.to]);
      const edge = edges.get(key) ?? { key, from: row.from, to: row.to, rows: [] };
      edge.rows.push(row);
      edges.set(key, edge);
    }
    const routes = [...edges.values()];
    const selected = args.has("edge") ? edges.get(args.get("edge")!) : routes[0];
    const shown = isolated && selected ? [selected] : routes;
    const apply = (key: string, value: string) => {
      const next = new URLSearchParams(args);
      next.set(key, value);
      if (key !== "isolate" && key !== "edge" && key !== "mode") next.delete("edge");
      window.location.hash = `#/graph?${next}`;
    };
    const back = new URLSearchParams(args);
    for (const key of ["from", "to"]) back.delete(key);
    const label = (address: string) => endpointName(endpoints.get(address)!);
    const nodeLink = (address: string) => {
      const name = addressNode(address)!;
      return <a class="mc-btn" href={nodeHash(name)}>{name}</a>;
    };

    const coverage = [
      store.historyCursor || store.historyTruncated || store.channelTruncated || store.channelNewerGap || store.fleetTruncated
        ? "Retained coverage incomplete." : "",
      nodes.some((n) => store.isNodeUnreachable(n.node) || n.status.startsWith("unsupported_") || n.status === "storage_full")
        ? "Some sources are unavailable." : "",
      nodes.some((n) => nodeIsStale(store, n)) ? "Some reports are delayed." : "",
      store.channelRows.some((r) => r.rowKind === "gap" && r.at >= end - windowMs && r.at <= end && visible.has(r.node))
        ? "Traffic has reported gaps." : "",
    ].filter(Boolean).join(" ");
    const recent = selected?.rows.slice(-8).map((row) => ({ row, href: exchangeHref(client, row) })) ?? [];
    const witnessed = recent.filter(({ href }) => href);
    const withoutWitness = recent.length - witnessed.length;

    return <section class="mc-split" data-traffic={channel ? "channel" : "graph"}>
      <div class="mc-canvas mc-route-scroll">
        <div class="mc-heading">
          <h2>{channel ? "Channel evidence" : "Traffic graph"}</h2>
          <button type="button" class="mc-btn" aria-expanded={inspector} onClick={() => inspect(!inspector)}>Details</button>
        </div>
        {channel ? <p><a class="mc-btn" href={`#/graph?${back}`}>Back to graph</a></p> : <div>
          <button type="button" class="mc-btn" aria-pressed={!configured} onClick={() => apply("mode", "observed")}>Observed traffic</button>
          <button type="button" class="mc-btn" aria-pressed={configured} onClick={() => apply("mode", "configured")}>Configured nodes</button>
          {!configured ? <button type="button" class="mc-btn" disabled={!selected} aria-pressed={isolated}
            onClick={() => apply("isolate", isolated ? "0" : "1")}>Isolate route</button> : null}
        </div>}
        <p>Retained observations only. Logical total unknown.
          {validInterval ? <span>{" · "}{formatWhen(end - windowMs, now)} – {formatWhen(end, now)}</span> : null}
          {coverage ? <span>{" · "}{coverage}</span> : null}</p>
        {!channel && !configured ? <div>
          <label>Window <select aria-label="Window" value={minutes} onChange={(e) => apply("minutes", e.currentTarget.value)}>
            <option value="5">5 minutes</option><option value="15">15 minutes</option><option value="60">60 minutes</option>
          </select></label>{" "}
          <label>Node <select aria-label="Node" value={visible.has(node) ? node : ""} onChange={(e) => apply("node", e.currentTarget.value)}>
            <option value="">All visible nodes</option>{nodes.map((n) => <option key={n.node}>{n.node}</option>)}
          </select></label>{" "}
          <label>Direction <select aria-label="Direction" value={direction} disabled={!visible.has(node)} onChange={(e) => apply("direction", e.currentTarget.value)}>
            <option value="">Both</option><option value="in">Incoming</option><option value="out">Outgoing</option>
          </select></label>
        </div> : null}
        {!channel ? <MapView endpoints={endpoints} nodes={[...visible]} routes={shown} selected={selected} configured={configured}
          onSelect={(edge) => { apply("edge", edge.key); inspect(true); }} /> : null}
        {configured ? <ul>{nodes.map((n) => <li key={n.node}>
          <a href={nodeHash(n.node)}>{n.node}</a> · {n.via_hub ? `Via ${n.via_hub}` : "Direct"}
        </li>)}</ul> : <div>
          {!store.historyLoaded ? <p role="status">Retained history pending or unavailable.</p> : null}
          {store.historyLoaded && !routes.length ? <p>No matching authorized observations.</p> : null}
          {channel ? <ul>{routes.map((edge) => <li key={edge.key}>
            {nodeLink(edge.from)} → {nodeLink(edge.to)}
            <ol>{edge.rows.map((row) => <li key={row.key} data-traffic-row={row.key}>
              {label(row.from)} → {label(row.to)} · {formatWhen(row.first_at * 1000, now)}
              {exchangeHref(client, row) ? <a class="mc-btn" href={exchangeHref(client, row)}>Open exchange</a> : null}
            </li>)}</ol>
          </li>)}</ul> : <table class="mc-route-table" aria-label="Observed routes">
            <thead><tr><th scope="col">Route</th><th scope="col">Last seen</th><th scope="col">Observed</th></tr></thead>
            <tbody>{shown.map((edge) => {
              const next = new URLSearchParams(args);
              next.set("edge", edge.key);
              next.set("from", edge.from);
              next.set("to", edge.to);
              next.set("minutes", String(minutes));
              next.set("end", String(end));
              return <tr key={edge.key} aria-current={edge === selected ? "true" : undefined}>
                <td><button type="button" class="mc-btn" onClick={() => { apply("edge", edge.key); inspect(true); }}>
                  {label(edge.from)} → {label(edge.to)}</button></td>
                <td>{formatWhen(Math.max(...edge.rows.map((row) => row.latest_at)) * 1000, now)}</td>
                <td><a class="mc-btn" href={`#/channel?${next}`} onClick={() => {
                  if (window.matchMedia("(max-width:1120px)").matches) inspect(false);
                }}>{edge.rows.length} observed rows</a></td>
              </tr>;
            })}</tbody>
          </table>}
        </div>}
      </div>
      {inspector ? <aside class="mc-inspector" aria-label="Exchange details">
        <div class="mc-heading"><h3>Exchange details</h3><button type="button" class="mc-btn"
          aria-label="Close exchange details" onClick={() => inspect(false)}>×</button></div>
        {configured ? <p>Configured routes describe connection carriers. Open a node for current coverage.</p>
          : selected ? <div>
            <p>{label(selected.from)} → {label(selected.to)}</p>
            <p>{nodeLink(selected.from)} → {nodeLink(selected.to)}</p>
            {joinedProjections(selected.rows) ? <p>Verified projection joins: {joinedProjections(selected.rows)}</p> : null}
            <h4>Recent observed messages</h4>
            {witnessed.length ? <ol>{witnessed.map(({ row, href }) =>
              <li key={row.key}>{formatWhen(row.first_at * 1000, now)}{" "}
                <a class="mc-btn" href={href}>Open exchange</a></li>)}</ol> : null}
            {withoutWitness ? <p>{withoutWitness} without an exact witness</p> : null}
          </div> : <p>Select an observed route.</p>}
      </aside> : null}
    </section>;
  };
}

function endpointName(endpoint: EndpointDescriptor): string {
  return endpoint.label ?? endpoint.id.split("@")[0].slice(0, 12);
}
