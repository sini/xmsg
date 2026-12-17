/**
 * The shared, URL-addressable view and selection. Every view reads and writes the same selection;
 * it keys on session identity (node, session, generation), never on a terminal pane or mux id.
 *
 *   #/conversations                               #/fleet/agent/<node>/<endpoint id>
 *   #/workspace/agent/<node>/<endpoint id>        (every view takes the same selection forms)
 *   #/conversations/thread/<thread key>           #/fleet/session/<node>/<session id>/<generation>
 *
 * `#live/<node>/<session>/<generation>` (the live-view deep link) is parsed by main.ts, not here.
 */

export type View = "conversations" | "workspace" | "roster" | "channel" | "graph" | "requests";

export type RouteSelection =
  | { kind: "agent"; node: string; id: string }
  | { kind: "session"; node: string; session: string; generation: number }
  | { kind: "thread"; thread: string };

export interface Route {
  view: View;
  selection: RouteSelection | null;
}

const SLUG: Record<View, string> = {
  conversations: "conversations", workspace: "workspace", roster: "fleet", channel: "channel", graph: "graph", requests: "requests",
};
const BY_SLUG = new Map(Object.entries(SLUG).map(([view, slug]) => [slug, view as View]));
const SEGMENT_MAX = 512;

function decode(segment: string | undefined): string | null {
  if (segment === undefined || segment.length === 0 || segment.length > SEGMENT_MAX) return null;
  try {
    const value = decodeURIComponent(segment);
    return /[\p{Cc}]/u.test(value) ? null : value;
  } catch {
    return null;
  }
}

/** Null for a hash that is not a route, including the empty hash and `#live/...`. */
export function parseRoute(hash: string): Route | null {
  if (!hash.startsWith("#/")) return null;
  const [slug, kind, ...rest] = hash.slice(2).split("/");
  const view = BY_SLUG.get(slug);
  if (!view) return null;
  if (kind === undefined || kind === "") return { view, selection: null };
  const parts = rest.map(decode);
  if (parts.some((part) => part === null)) return { view, selection: null };
  const [a, b, c] = parts as string[];
  if (kind === "agent" && parts.length === 2) return { view, selection: { kind: "agent", node: a, id: b } };
  if (kind === "thread" && parts.length === 1) return { view, selection: { kind: "thread", thread: a } };
  if (kind === "session" && parts.length === 3 && /^[1-9][0-9]{0,15}$/.test(c)) {
    return { view, selection: { kind: "session", node: a, session: b, generation: Number(c) } };
  }
  return { view, selection: null };
}

export function formatRoute(route: Route): string {
  const base = `#/${SLUG[route.view]}`;
  const s = route.selection;
  if (!s) return base;
  const enc = encodeURIComponent;
  if (s.kind === "agent") return `${base}/agent/${enc(s.node)}/${enc(s.id)}`;
  if (s.kind === "thread") return `${base}/thread/${enc(s.thread)}`;
  return `${base}/session/${enc(s.node)}/${enc(s.session)}/${s.generation}`;
}

export function parseLiveHash(hash: string): Extract<RouteSelection, { kind: "session" }> | null {
  const match = /^#live\/([A-Za-z0-9._-]{1,128})\/([A-Za-z0-9._-]{1,128})\/([1-9][0-9]{0,15})$/.exec(hash);
  if (!match) return null;
  return { kind: "session", node: match[1], session: match[2], generation: Number(match[3]) };
}
