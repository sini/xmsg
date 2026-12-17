import type { ChannelMessageRow, ChannelRow, RosterStore } from "./projection.ts";
import { hostGroup } from "./tree.ts";

export const TRAFFIC_WINDOW_MS = 15 * 60 * 1000;
export function trafficWindowLabel(windowMs: number): string {
  const minutes = Math.round(windowMs / 60_000);
  if (minutes >= 1440) return `${Math.round(minutes / 1440)} days`;
  if (minutes >= 60) return `${Math.round(minutes / 60)} hours`;
  return `${minutes} minutes`;
}

const SVG_NS = "http://www.w3.org/2000/svg";
const NODE_LIMIT = 64;
const ENDPOINT_LIMIT = 24;
const EDGE_LIMIT = 256;
const NODE_WIDTH = 148;
const NODE_HEIGHT = 126;
const HOST_WIDTH = NODE_WIDTH * 2 + 24;

interface Edge {
  from: string;
  to: string;
  count: number;
  kinds: Map<string, number>;
  rows: string[];
}

interface Point { x: number; y: number }
interface Tile extends Point { node: string; reported: boolean; hub?: string; endpoints: string[] }
interface Host extends Point { label: string; height: number; tiles: Tile[] }

export function addressNode(address: string): string | undefined {
  const split = address.lastIndexOf("@");
  return split > 0 && split < address.length - 1 ? address.slice(split + 1) : undefined;
}

export interface TrafficSelection {
  kind: "endpoint" | "node";
  from: string;
  to: string;
}

function matchesTraffic(row: ChannelRow, now: number, windowMs: number): row is ChannelMessageRow & {
  from: string; to: string;
} {
  if (row.rowKind !== "message" || !row.from || !row.to ||
      !addressNode(row.from) || !addressNode(row.to)) return false;
  const at = row.first_at * 1000;
  return Number.isFinite(at) && at >= now - windowMs && at <= now;
}

function hiddenNode(store: RosterStore, name: string): boolean {
  const node = store.nodes.get(name);
  return Boolean(node?.history_hidden || node?.status === "removed_retained" || node?.status === "denied");
}

export function trafficRows(store: RosterStore, now: number, windowMs: number, selection?: TrafficSelection) {
  return store.channelRows.filter((row) => {
    if (!matchesTraffic(row, now, windowMs)) return false;
    const fromNode = addressNode(row.from)!;
    const toNode = addressNode(row.to)!;
    if (hiddenNode(store, fromNode) || hiddenNode(store, toNode)) return false;
    if (!selection) return true;
    return selection.kind === "endpoint"
      ? row.from === selection.from && row.to === selection.to
      : fromNode === selection.from && toNode === selection.to;
  });
}

export function trafficEdges(
  rows: readonly ChannelRow[], now: number, windowMs = TRAFFIC_WINDOW_MS,
): Edge[] {
  const edges = new Map<string, Edge>();
  for (const row of rows) {
    if (!matchesTraffic(row, now, windowMs)) continue;
    const key = JSON.stringify([row.from, row.to]);
    let edge = edges.get(key);
    if (!edge) {
      edge = { from: row.from, to: row.to, count: 0, kinds: new Map(), rows: [] };
      edges.set(key, edge);
    }
    edge.count++;
    edge.rows.push(row.key);
    for (const kind of new Set(row.stages.map((stage) => stage.kind))) {
      edge.kinds.set(kind, (edge.kinds.get(kind) ?? 0) + 1);
    }
  }
  return [...edges.values()].sort((a, b) => a.from.localeCompare(b.from) || a.to.localeCompare(b.to));
}

function layout(store: RosterStore, edges: Edge[]) {
  const nodes = new Map<string, { endpoints: Set<string>; reported: boolean; hub?: string }>();
  const hidden = new Set<string>();
  for (const node of store.nodes.values()) {
    if (hiddenNode(store, node.node)) {
      hidden.add(node.node);
      continue;
    }
    nodes.set(node.node, {
      endpoints: new Set(node.endpoints.map((entry) => entry.descriptor.id)
        .filter((id) => addressNode(id) === node.node)),
      reported: false,
      hub: node.via_hub,
    });
  }
  const addReported = (node: string) => {
    if (!hidden.has(node) && !nodes.has(node)) nodes.set(node, { endpoints: new Set(), reported: true });
  };
  const active = new Set<string>();
  for (const edge of edges) {
    for (const address of [edge.from, edge.to]) {
      const node = addressNode(address)!;
      addReported(node);
      nodes.get(node)?.endpoints.add(address);
      active.add(address);
    }
  }
  for (const { hub } of nodes.values()) if (hub) addReported(hub);

  const groups = new Map<string, Host>();
  const ordered = [...nodes.keys()].sort((a, b) => a.localeCompare(b));
  let limited = ordered.length > NODE_LIMIT;
  for (const node of ordered.slice(0, NODE_LIMIT)) {
    const { endpoints, reported, hub } = nodes.get(node)!;
    const { key, label } = hostGroup(node);
    let host = groups.get(key);
    if (!host) {
      host = { label, x: 0, y: 0, height: 0, tiles: [] };
      groups.set(key, host);
    }
    const ids = [...endpoints].sort((a, b) => Number(active.has(b)) - Number(active.has(a)) || a.localeCompare(b));
    if (ids.length > ENDPOINT_LIMIT) limited = true;
    host.tiles.push({ node, x: 0, y: 0, reported, hub, endpoints: ids.slice(0, ENDPOINT_LIMIT) });
  }
  const hosts = [...groups.entries()].sort((a, b) => a[1].label.localeCompare(b[1].label) || a[0].localeCompare(b[0]))
    .map(([, host]) => host);
  const columns = Math.min(3, Math.max(1, hosts.length));
  const positions = new Map<string, Point>();
  const centers = new Map<string, Point>();
  let y = 8;
  for (let i = 0; i < hosts.length; i += columns) {
    const line = hosts.slice(i, i + columns);
    line.forEach((host, column) => {
      host.x = 8 + column * (HOST_WIDTH + 12);
      host.y = y;
      host.height = 36 + Math.ceil(host.tiles.length / 2) * NODE_HEIGHT;
      host.tiles.forEach((tile, index) => {
        tile.x = host.x + 12 + (index % 2) * NODE_WIDTH;
        tile.y = host.y + 30 + Math.floor(index / 2) * NODE_HEIGHT;
        const center = { x: tile.x + NODE_WIDTH / 2, y: tile.y + NODE_HEIGHT / 2 - 4 };
        centers.set(tile.node, center);
        tile.endpoints.forEach((endpoint, j) => {
          const angle = 2 * Math.PI * j / tile.endpoints.length - Math.PI / 2;
          positions.set(endpoint, { x: center.x + Math.cos(angle) * 47, y: center.y + Math.sin(angle) * 36 });
        });
      });
    });
    y += Math.max(...line.map((host) => host.height)) + 12;
  }
  const drawn = edges.filter((edge) => positions.has(edge.from) && positions.has(edge.to));
  return {
    hosts, positions, centers, width: columns * (HOST_WIDTH + 12) + 4, height: Math.max(40, y),
    edges, drawn: drawn.slice(0, EDGE_LIMIT),
    limited: limited || drawn.length !== edges.length || drawn.length > EDGE_LIMIT,
  };
}

function svg<K extends keyof SVGElementTagNameMap>(tag: K, attrs: Record<string, string | number> = {}): SVGElementTagNameMap[K] {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [name, value] of Object.entries(attrs)) node.setAttribute(name, String(value));
  return node;
}

function html<K extends keyof HTMLElementTagNameMap>(tag: K, text?: string): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  return node;
}

function name(parent: SVGElement, text: string): void {
  const title = svg("title");
  title.textContent = text;
  parent.appendChild(title);
}

function edgePath(a: Point, b: Point): string {
  const dx = b.x - a.x;
  const dy = b.y - a.y;
  const length = Math.hypot(dx, dy);
  if (length < 1) return `M ${a.x - 3} ${a.y} c -24 -26 24 -26 8 -4`;
  const ux = dx / length;
  const uy = dy / length;
  const bend = Math.min(24, length / 3);
  return `M ${a.x + ux * 5} ${a.y + uy * 5} Q ${(a.x + b.x) / 2 - uy * bend} ${(a.y + b.y) / 2 + ux * bend} ${b.x - ux * 7} ${b.y - uy * 7}`;
}

export class TrafficGraphRenderer {
  private previous: Set<string> | null = null;

  reset(): void {
    this.previous = null;
  }

  render(
    store: RosterStore, now: number, windowMs: number, onSelect: (selection: TrafficSelection) => void,
  ): HTMLElement {
    const model = layout(store, trafficEdges(trafficRows(store, now, windowMs), now, windowMs));
    const reduced = !window.matchMedia("(prefers-reduced-motion: no-preference)").matches;
    const panel = html("section");
    panel.className = "mc-node mc-traffic";
    panel.dataset.mcGraph = "true";
    panel.appendChild(html("h2", "Traffic graph"));
    const gap = store.channelRows.some((row) => row.rowKind === "gap" && row.at >= now - windowMs);
    panel.appendChild(html("p", `Reports from the last ${trafficWindowLabel(windowMs)}. Cross-node coverage depends on the server projection.`));
    if (gap || store.channelTruncated || store.channelNewerGap) panel.appendChild(html("p", "Traffic coverage is incomplete."));
    if (model.limited) panel.appendChild(html("p", "Diagram limited for readability. The table lists all reported edges in the window."));

    const drawing = svg("svg", { viewBox: `0 0 ${model.width} ${model.height}`, role: "img", "aria-label": "Fleet traffic diagram" });
    const defs = svg("defs");
    const marker = svg("marker", { id: "mc-traffic-arrow", viewBox: "0 0 10 10", refX: 9, refY: 5,
      markerWidth: 4, markerHeight: 4, orient: "auto-start-reverse" });
    marker.appendChild(svg("path", { d: "M 0 0 L 10 5 L 0 10 Z", class: "mc-traffic-arrow" }));
    defs.appendChild(marker);
    drawing.appendChild(defs);

    for (const host of model.hosts) {
      const frame = svg("rect", { x: host.x, y: host.y, width: HOST_WIDTH, height: host.height, rx: 8, class: "mc-traffic-host" });
      name(frame, host.label);
      drawing.appendChild(frame);
      const label = svg("text", { x: host.x + 12, y: host.y + 19 });
      label.textContent = host.label.length > 42 ? `${host.label.slice(0, 41)}…` : host.label;
      drawing.appendChild(label);
      for (const tile of host.tiles) {
        const box = svg("rect", { x: tile.x, y: tile.y, width: NODE_WIDTH - 4, height: NODE_HEIGHT - 5, rx: 6, class: "mc-traffic-node" });
        name(box, tile.reported ? `${tile.node} (reported counterpart)` : tile.node);
        drawing.appendChild(box);
        const text = svg("text", { x: tile.x + 5, y: tile.y + 15 });
        text.textContent = tile.node.length > 20 ? `${tile.node.slice(0, 19)}…` : tile.node;
        drawing.appendChild(text);
      }
    }

    for (const host of model.hosts) {
      for (const tile of host.tiles) {
        const from = model.centers.get(tile.node);
        const to = tile.hub && model.centers.get(tile.hub);
        if (!from || !to || tile.hub === tile.node) continue;
        const link = svg("line", { x1: from.x, y1: from.y, x2: to.x, y2: to.y, class: "mc-traffic-hub" });
        name(link, `${tile.node} via ${tile.hub}`);
        drawing.appendChild(link);
      }
    }

    const previous = this.previous;
    for (const edge of model.drawn) {
      const d = edgePath(model.positions.get(edge.from)!, model.positions.get(edge.to)!);
      const path = svg("path", { d, class: "mc-traffic-edge", "stroke-width": Math.min(edge.count, 10), "marker-end": "url(#mc-traffic-arrow)" });
      const counts = [...edge.kinds].sort(([a], [b]) => a.localeCompare(b)).map(([kind, count]) => `${kind}: ${count}`);
      name(path, `${edge.from} → ${edge.to}: ${edge.count} (${counts.join(", ")})`);
      path.addEventListener("click", () => onSelect({ kind: "endpoint", from: edge.from, to: edge.to }));
      drawing.appendChild(path);
      if (!reduced && previous && edge.rows.some((key) => !previous.has(key))) {
        drawing.appendChild(svg("path", { d, pathLength: 1, class: "mc-traffic-pulse", "aria-hidden": "true" }));
      }
    }
    this.previous = new Set(model.edges.flatMap((edge) => edge.rows));

    for (const [address, point] of model.positions) {
      const endpoint = svg("circle", { cx: point.x, cy: point.y, r: 4, class: "mc-traffic-endpoint" });
      name(endpoint, address);
      drawing.appendChild(endpoint);
    }
    const scroll = html("div");
    scroll.className = "mc-traffic-scroll";
    scroll.appendChild(drawing);
    panel.appendChild(scroll);

    if (model.edges.length) {
      panel.appendChild(this.renderTable("Reported traffic edges", "endpoint", model.edges, onSelect));
      const pairs = new Map<string, { from: string; to: string; count: number }>();
      for (const edge of model.edges) {
        const from = addressNode(edge.from)!;
        const to = addressNode(edge.to)!;
        const key = JSON.stringify([from, to]);
        const pair = pairs.get(key) ?? { from, to, count: 0 };
        pair.count += edge.count;
        pairs.set(key, pair);
      }
      panel.appendChild(this.renderTable("Reported node pairs", "node", pairs.values(), onSelect));
    } else {
      panel.appendChild(html("p", "No matching traffic was reported in this window."));
    }
    return panel;
  }

  private renderTable(
    caption: string,
    kind: TrafficSelection["kind"],
    rows: Iterable<{ from: string; to: string; count: number }>,
    onSelect: (selection: TrafficSelection) => void,
  ): HTMLTableElement {
    const table = html("table");
    table.className = "mc-table";
    table.appendChild(html("caption", caption));
    const head = table.createTHead().insertRow();
    for (const label of ["From", "To", "Count", "Messages"]) {
      const cell = html("th", label);
      cell.scope = "col";
      head.appendChild(cell);
    }
    const body = table.createTBody();
    for (const { from, to, count } of rows) {
      const row = body.insertRow();
      for (const text of [from, to, String(count)]) row.appendChild(html("td", text));
      const button = html("button", "Open in Channel");
      button.type = "button";
      button.className = "mc-btn mc-btn-small";
      button.addEventListener("click", () => onSelect({ kind, from, to }));
      row.insertCell().appendChild(button);
    }
    return table;
  }
}
