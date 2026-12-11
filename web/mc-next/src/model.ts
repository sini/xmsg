/**
 * What the preview shows, derived from the shared projection. A conversation is one authorized
 * session endpoint at one generation (its registration incarnation): its identity is
 * [node, endpoint id, generation], and everything kept for the reader (scroll, selection, draft)
 * is keyed on exactly that.
 */
import { transcriptKey } from "../../mc-roster/src/projection.ts";
import type { ChannelMessageRow, RosterStore } from "../../mc-roster/src/projection.ts";
import type { EndpointEntry } from "../../mc-roster/src/protocol.ts";
import { listAgents } from "../../mc-roster/src/conversations.ts";
import type { Agent } from "../../mc-roster/src/conversations.ts";
import type { FetchJob } from "./client.ts";

export interface Conversation extends Agent {
  generation: number;
  key: string;
}

export function generationOf(entry: EndpointEntry): number {
  return entry.activity?.incarnation ?? entry.descriptor.activity?.incarnation ?? 0;
}

export function conversationKey(node: string, id: string, generation: number): string {
  return JSON.stringify([node, id, generation]);
}

/** Every conversation the grant shows, needs-a-human first (the shared ordering). */
export function listConversations(store: RosterStore): Conversation[] {
  return listAgents(store).map((a) => {
    const generation = generationOf(a.entry);
    return { ...a, generation, key: conversationKey(a.node, a.id, generation) };
  });
}

export function rowsFor(store: RosterStore, id: string): ChannelMessageRow[] {
  const rows: ChannelMessageRow[] = [];
  for (const row of store.channelRows) {
    if (row.rowKind === "message" && (row.from === id || row.to === id)) rows.push(row);
  }
  return rows.sort((a, b) => a.first_at - b.first_at || a.key.localeCompare(b.key));
}

export type RowText =
  | { kind: "text"; text: string; truncated: boolean }
  | { kind: "pending"; job: FetchJob }
  | { kind: "none"; why: string };

function nodeOfAddress(store: RosterStore, address: string | undefined): string | undefined {
  if (!address) return undefined;
  const node = address.slice(address.lastIndexOf("@") + 1);
  return store.nodes.has(node) ? node : undefined;
}

export interface Access {
  viewer: boolean;
  body: boolean;
  transcript: boolean;
}

/**
 * The text of one row, or why there is none. A send's `available` label is not trusted: nodes label
 * captured sends `not_recorded`, so the body is always asked for, and only the answer decides.
 */
export function rowText(store: RosterStore, row: ChannelMessageRow, access: Access): RowText {
  if (access.viewer) return { kind: "none", why: "observers do not receive message text" };
  if (!row.message_id) return { kind: "none", why: "the event names no message" };
  if (row.reply_id !== undefined) {
    if (!access.transcript) return { kind: "none", why: "this sign-in has no transcript grant for replies" };
    const stage = row.stages.find((s) => s.kind === "reply_recorded" || s.kind === "reply") ?? row.stages[0];
    if (!stage) return { kind: "none", why: "no node reported this reply" };
    const t = store.transcripts.get(transcriptKey(stage.node, row.message_id));
    const job: FetchJob = { kind: "reply", node: stage.node, messageId: row.message_id };
    if (!t) return { kind: "pending", job };
    const reply = t.replies?.find((r) => r.seq === row.reply_id);
    if (reply) return { kind: "text", text: reply.text, truncated: reply.truncated };
    if (t.loading) return { kind: "pending", job };
    if (t.error) return { kind: "none", why: `reply text unavailable (${t.error})` };
    if (t.hasMore && t.replies?.length) return { kind: "pending", job: { ...job, after: t.replies[t.replies.length - 1].seq } };
    return { kind: "none", why: "reply text purged or not retained at its node" };
  }
  if (!access.body) return { kind: "none", why: "this sign-in has no message_body grant" };
  const node = nodeOfAddress(store, row.from) ??
    row.stages.find((s) => s.kind === "message_recorded")?.node ?? row.stages[0]?.node;
  if (!node) return { kind: "none", why: "no node reported this message" };
  const b = store.messageBodies.get(transcriptKey(node, row.message_id));
  const job: FetchJob = { kind: "body", node, messageId: row.message_id };
  if (!b || b.loading) return { kind: "pending", job };
  if (b.error) return { kind: "none", why: `text unavailable (${b.error})` };
  if (!b.body) return { kind: "none", why: "text not recorded, or purged at its node" };
  return { kind: "text", text: b.body.text, truncated: b.body.truncated };
}

/** The reader's place in one conversation, kept per browser. */
export interface Place {
  /** Row key of the first row in view and its offset from the list top, or null when at the bottom. */
  anchor: { row: string; offset: number } | null;
  selection: { anchorRow: string; anchorOffset: number; focusRow: string; focusOffset: number } | null;
  draft: string;
}

const PLACE_PREFIX = "mc.next.place:";
export const LAST_KEY = "mc.next.last";

function storage(): Storage | null {
  try {
    return window.localStorage;
  } catch {
    return null;
  }
}

export function loadPlace(key: string): Place | null {
  try {
    const raw = storage()?.getItem(PLACE_PREFIX + key);
    return raw ? (JSON.parse(raw) as Place) : null;
  } catch {
    return null;
  }
}

export function savePlace(key: string, place: Place): void {
  try {
    storage()?.setItem(PLACE_PREFIX + key, JSON.stringify(place));
  } catch {
    /* storage full or blocked: the place lives for this tab only */
  }
}

/** Revocation clears every kept place: a draft or selection may quote protected text. */
export function forgetPlaces(): void {
  const s = storage();
  if (!s) return;
  try {
    for (let i = s.length - 1; i >= 0; i--) {
      const k = s.key(i);
      if (k && (k.startsWith(PLACE_PREFIX) || k === LAST_KEY)) s.removeItem(k);
    }
  } catch {
    /* nothing kept */
  }
}

export function rememberLast(key: string): void {
  try {
    storage()?.setItem(LAST_KEY, key);
  } catch {
    /* per-tab only */
  }
}

export function recallLast(): string | null {
  try {
    return storage()?.getItem(LAST_KEY) ?? null;
  } catch {
    return null;
  }
}

/** `#/c/<node>/<endpoint id>/<generation>` */
export function formatHash(c: { node: string; id: string; generation: number }): string {
  return `#/c/${encodeURIComponent(c.node)}/${encodeURIComponent(c.id)}/${c.generation}`;
}

export function parseHash(hash: string): string | null {
  const m = /^#\/c\/([^/]{1,512})\/([^/]{1,512})\/(0|[1-9][0-9]{0,15})$/.exec(hash);
  if (!m) return null;
  try {
    return conversationKey(decodeURIComponent(m[1]), decodeURIComponent(m[2]), Number(m[3]));
  } catch {
    return null;
  }
}
