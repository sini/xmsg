import type { h as createElement, Fragment as fragment } from "preact";
import type { useEffect as effectHook, useState as stateHook } from "preact/hooks";
import { formatRoute, parseRoute } from "../../mc-roster/src/route.ts";
import type { Client } from "./client.ts";
import { exactConversationHash, nodeHash, type Conversation } from "./model.ts";
import { createWorkspace } from "./workspace.tsx";

export function createLegacy(h: typeof createElement, Fragment: typeof fragment, useState: typeof stateHook, useEffect: typeof effectHook) {
  const Workspace = createWorkspace(h, Fragment, useState, useEffect);
  return function Legacy({ hash, client, conversations }: {
    hash: string; client: Client; conversations: Conversation[];
  }) {
    const route = parseRoute(hash);
    const selection = route?.selection;
    const fallback = <p role="status" data-legacy-unavailable>This saved Classic view is unavailable in Next. <a href="#/">Choose a session</a>.</p>;
    if (!route) return fallback;
    if (!selection && (hash === "#/fleet" || hash === "#/fleet/")) {
      const nodes = [...client.store.nodes.values()].filter(node => !node.history_hidden && node.status !== "denied");
      return <section class="mc-route-scroll" data-legacy-fleet><h2>Nodes</h2>
        {nodes.length ? <ul>{nodes.map(node => <li key={node.node}><a href={nodeHash(node.node)}>{node.node}</a></li>)}</ul>
          : <p role="status">No visible nodes.</p>}
      </section>;
    }
    if (!selection && (hash === "#/conversations" || hash === "#/conversations/")) {
      return <p class="mc-state" data-state="none-selected">Choose a session to open its messages and transcript.</p>;
    }
    if (selection?.kind === "session" && ["roster", "conversations", "workspace"].includes(route.view)) {
      return <Workspace hash={formatRoute({ view: "workspace", selection })} client={client} conversations={conversations} />;
    }
    if (selection?.kind === "agent" && ["roster", "conversations", "workspace"].includes(route.view)) {
      const source = client.store.nodes.get(selection.node);
      const available = source?.status === "healthy" && !source.history_hidden &&
        client.store.wsOpen && !client.store.reconnecting;
      const matches = available ? conversations.filter(conv => conv.node === selection.node && conv.id === selection.id &&
        conv.generation > 0 && conv.entry.activity_stale !== true) : [];
      const match = matches.length === 1 ? matches[0] : undefined;
      const exact = match && exactConversationHash(match);
      return exact ? <section class="mc-route-scroll" data-legacy-agent data-next-workspace={route.view === "workspace" ? "" : undefined}><h2>Saved address</h2>
        <p>This bookmark names an address. Choose the current verified conversation for that address.</p>
        <p>{match.name} · generation {match.generation}</p>
        <a href={exact}>Open conversation and transcript</a>
      </section> : fallback;
    }
    return fallback;
  };
}
