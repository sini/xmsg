import { sessionActionUnavailable } from "./reviews.tsx";
import type { h as makeElement, Fragment as fragment } from "preact";
import type { useEffect as effect, useState as state } from "preact/hooks";
import { resolveAddressName, type ChannelRow } from "../../mc-roster/src/projection.ts";
import type { ExecutorSessionRow } from "../../mc-roster/src/protocol.ts";
import { describeStatus, formatWhen, nodeIsStale } from "../../mc-roster/src/status.ts";
import { sessionCardLines } from "../../mc-roster/src/conversations.ts";
import { type Conversation, attestedGeneration, choiceRequestKey, decisionKey, exactConversationHash, requestsHref } from "./model.ts";
import { createLifecycleReview } from "./lifecycle-review.tsx";
import { restartReason } from "../../mc-roster/src/commands.ts";
import type { Client } from "./client.ts";

export function nodeRequestKey(client: Client, c: Conversation, row: ExecutorSessionRow, now: number): string | undefined {
  if (c.entry.activity_stale || attestedGeneration(row, c.entry) !== c.generation) return;
  const choice = row.pending_choice;
  if (choice && row.turn_id && choice.expires_at * 1000 > now && client.canChoose(c.node)) {
    return choiceRequestKey(c.node, row.session_id, row.generation, row.turn_id, choice.choice_id);
  }
  const approval = row.attention.pending_approval;
  if (approval?.approval_ref && approval.expires_at * 1000 > now && client.canDecide(c.node)) {
    return decisionKey(c.node, row.session_id, row.generation, approval.approval_ref);
  }
}

export function createNode(h: typeof makeElement, Fragment: typeof fragment, useEffect: typeof effect, useState: typeof state) {
  const Review = createLifecycleReview(h, useState, useEffect);
  return function NodeView({ client, node, conversations, now }: {
    client: Client; node: string; conversations: Conversation[]; now: number;
  }) {
    const [command, selectCommand] = useState<true | ExecutorSessionRow>();
    const [inspector, inspect] = useState(() => window.matchMedia("(min-width:1121px)").matches);
    const [selected, select] = useState<string>();
    const store = client.store;
    const source = store.nodes.get(node);
    const available = !!source && !source.history_hidden && source.status !== "denied" && source.status !== "removed_retained";
    const history = client.sessionHistory?.key === node ? client.sessionHistory : null;
    useEffect(() => {
      if (available && (!history || history.refreshNeeded && !history.error)) client.requestNodeHistory(node);
    }, [node, available, history, history?.refreshNeeded, history?.pending, store.wsOpen]);
    if (!available) return <p role="status" data-node-view>{source?.status === "removed_retained" ? "Node removed."
      : source?.history_hidden ? "Node history is masked."
      : source?.status === "denied" ? "Node access denied." : "Node unavailable to this sign-in."}</p>;
    if (command) return h(Review, { client, node, execution: command === true ? undefined : command, back: () => selectCommand(undefined) });
    const endpointRows = conversations.filter((c) => c.node === node);
    const names = new Map(endpointRows.map((c) => [c.id, c.name]));
    const execution = client.executorRead(node) === "ok" ? store.executors.get(node)?.sessions : undefined;
    const delayed = nodeIsStale(store, source) || source.delivery === "delayed" || store.reconnecting;
    const cursor = history?.store.historyCursor;
    const routes = new Map<string, { row: ChannelRow; count: number }>();
    for (const row of history?.store.channelRows ?? []) {
      const key = row.rowKind === "message" && row.from && row.to ? JSON.stringify([row.from, row.to]) : row.key;
      const prior = routes.get(key);
      routes.set(key, { row: prior && row.rowKind === "message" && prior.row.rowKind === "message" &&
        prior.row.latest_at > row.latest_at ? prior.row : row, count: (prior?.count ?? 0) + 1 });
    }
    const current = selected ? endpointRows.find((c) => exactConversationHash(c) === selected) : endpointRows[0];
    return <section class="mc-split" data-node-view aria-label="Node">
      <div class="mc-canvas mc-route-scroll">
        <div class="mc-heading"><h2>{node}</h2>
          <span>{source.status.replaceAll("_", " ")}</span><a class="mc-btn" href={`#/graph?node=${encodeURIComponent(node)}`}>Graph</a>
          {!client.viewer ? <button class="mc-btn" type="button" onClick={() => selectCommand(true)}>
            Launch</button> : null}<button class="mc-btn" type="button" aria-expanded={inspector}
          onClick={() => inspect(!inspector)}>Details</button></div>
        <h3>Sessions and services</h3>
        <ul>{endpointRows.map((c) => {
          const href = exactConversationHash(c);
          const context = c.entry.descriptor.context;
          const card = sessionCardLines(c.entry.descriptor, store.nowServerMs(now));
          const task = !delayed && !c.entry.activity_stale && !context?.stale && context?.generation === c.generation
            ? context.task : undefined;
          return <li key={c.key} class="mc-node-session">
            <div>{href ? <a href={href}>{c.name}</a> : c.name}
              {card.repoBranch || card.pr ? <small data-session-context>{" · "}{card.repoBranch}{card.pr ? ` PR #${card.pr}` : ""}</small> : null}
              <small data-session-meta>{" · "}{card.details || `${c.harness} · ${c.id.slice(0, 8)}`}</small></div>
            <div>{task ? <div>{task}</div> : null}<small>{describeStatus(c.status, now)}</small></div>
            {href ? <button type="button" class="mc-btn" aria-label={`Details for ${c.name}`}
              aria-pressed={c === current} onClick={() => { select(href); inspect(true); }}>Details</button> : null}
          </li>;
        })}
      {source.endpoints.filter(({ descriptor }) => descriptor.kind === "service").map(({ descriptor }) =>
        <li key={descriptor.id}>{descriptor.label ?? descriptor.id} · Service</li>)}</ul>
      <h3>Managed executions</h3>
      {execution ? <ul>{execution.map((r) => {
        const c = endpointRows.find((item) => item.id === r.binding?.endpoint && !item.entry.activity_stale &&
          attestedGeneration(r, item.entry) === item.generation);
        const key = c && nodeRequestKey(client, c, r, now);
        const exact = c && exactConversationHash(c);
        const controls = c && (!sessionActionUnavailable(client, c, "stop") ||
          !sessionActionUnavailable(client, c, "interrupt") || !sessionActionUnavailable(client, c, "compact"));
        return <li key={r.session_id}>{c?.name ?? r.session_id} · {r.state.replaceAll("_", " ")}{" "}
          {key && exact ? <a class="mc-btn" href={`${requestsHref(key)}?${exact}`}>Review request</a> : null}{" "}
          {exact && controls ? <a class="mc-btn" href={exact}>Open session controls</a> : null}{" "}
          {!client.viewer ? <a class="mc-btn" href={`#/workspace/session/${encodeURIComponent(node)}/${encodeURIComponent(r.session_id)}/${r.generation}`}>Open workspace</a> : null}{" "}
          {!client.viewer && restartReason(r, true, false) === null ?
            <button class="mc-btn" type="button" onClick={() => selectCommand(r)}>Restart</button> : null}</li>;
      })}</ul> : <p>Executor view unavailable.</p>}
      <h3>Retained history</h3>
      {history?.store.historyTruncated || history?.store.channelNewerGap ? <p role="status">History incomplete.</p> : null}
      {client.viewer ? <p>History unavailable to this sign-in.</p> : <>
        {history?.error ? <p role="status">History unavailable.</p> : null}
        <ul>{[...routes].reverse().map(([key, { row, count }]) => <li key={key}>
          {row.rowKind === "gap" ? "History gap" : `${row.from ? resolveAddressName(store, row.from, names).text : "Hidden sender"} → ${row.to ? resolveAddressName(store, row.to, names).text : "Hidden recipient"} · ${formatWhen(row.latest_at * 1000, now)} · ${count} observed`}
        </li>)}</ul>
        {history?.store.historyLoaded && !history.store.channelRows.length && !cursor ? <p>No retained exchanges.</p> : null}
        {history?.pending !== undefined ? <p role="status">Loading history…</p> : null}
        {history?.store.channelNewerGap ? <button type="button" disabled={!store.wsOpen || history.pending !== undefined}
          onClick={() => client.requestNodeHistory(node, undefined, true)}>Jump to latest</button> : null}
        {history?.error || cursor ? <button type="button" disabled={!store.wsOpen || history?.pending !== undefined}
          onClick={() => client.requestNodeHistory(node, history?.refreshNeeded ? undefined : cursor)}>{history?.error ? "Retry history" : "Load earlier"}</button> : null}
      </>}
      </div>
      {inspector ? <aside class="mc-inspector" aria-label="Node details">
        <div class="mc-heading"><h3>Node details</h3><button class="mc-btn" type="button" aria-label="Close node details"
          onClick={() => inspect(false)}>×</button></div>
        <p data-node-route>{source.via_hub ? `Via ${source.via_hub}` : "Direct"} · {source.status.replaceAll("_", " ")}
          {delayed ? " · Delayed" : ""}</p>
        <p>{source.last_source_at === undefined ? "Source time unknown" : `Source reported ${formatWhen(source.last_source_at, now)}`}</p>
        {source.endpoints_truncated || source.activity_authority === "incomplete" || source.source_gaps.length
          ? <p role="status">Coverage incomplete.</p> : null}
        <h4>Selected session</h4>
        {current ? <p>{current.name} · {current.id.slice(0, 8)}<br />{describeStatus(current.status, now)}</p>
          : <p>Session unavailable.</p>}
      </aside> : null}
    </section>;
  };
}
