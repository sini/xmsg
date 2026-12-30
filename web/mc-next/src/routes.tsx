import { clearNextReturn, isNextBookmark, keepNextBookmark, nextReturn } from "../../mc-roster/src/account.ts";
import type { Client, ChoiceTarget } from "./client.ts";
import { choiceRequestKey, decisionKey, exactConversationHash, requestCoverage, requestsHref, sanitize,
  type Conversation, type PendingRequest } from "./model.ts";
import { choiceClosedLabel, choiceDelivery, choiceReceiptLabel, choiceSubmitReady, decisionDeciderLabel, decisionDelivery } from "../../mc-roster/src/commands.ts";
import { nodeRequestKey } from "./node.tsx";
import { createReviews } from "./reviews.tsx";
export { createReviews };
export { createNode } from "./node.tsx";
export { createTraffic } from "./traffic.tsx";
export { createWorkspace } from "./workspace.tsx";
export { createLegacy } from "./legacy.tsx";

export function openAccount(disclosure: HTMLDetailsElement): void {
  const menu = disclosure.querySelector("template");
  if (menu) menu.replaceWith(menu.content.cloneNode(true));
}

document.querySelector("[data-next-signin]")?.addEventListener("click", keepNextBookmark);
document.querySelector("[data-next-open]")?.addEventListener("click", (event) => {
  event.preventDefault();
  location.reload();
});

export function restoreNextLocation(client: Client): void {
  const saved = nextReturn();
  const bookmark = isNextBookmark();
  const restore = () => {
    const actor = client.launchActor;
    if (!actor || !client.store.wsOpen) return;
    off();
    clearNextReturn();
    if (!location.hash && saved && (bookmark || actor.principal === saved.principal) && saved.hash) location.replace(saved.hash);
  };
  const off = client.on(restore);
  restore();
}

export function createInbox(deps: typeof import("./app.tsx").inboxDeps) {
  const { h, Fragment, useEffect, requestsFor, requestSig } = deps;
  const { decisionText, RequestCards, Expiry } = createReviews(deps);
  const coverageLabel = (s: string) => ({
    complete: "Complete", more: "More available", gap: "Gap", retention_floor: "Retention floor",
    reset_required: "Reset required", unavailable: "Unavailable", denied: "Denied",
    unsupported: "Unsupported", invalid: "Invalid",
  }[s] ?? s);
  const kindLabel = (k: number) => (["", "Permission", "Choice", "Held send"][k] ?? "Decision");
  const outcomeLabel = (o: number) => (["", "Allowed once", "Denied", "Selected", "Declined", "Expired", "Released"][o] ?? "Settled");
  function RequestsInbox({ client, conversations, selectedKey, now }: {
    client: Client; conversations: Conversation[]; selectedKey: string; now: number;
  }) {
    const pending = new Map<string, { label: string; request?: PendingRequest; choice?: ChoiceTarget }>();
    const recent: Array<{ key: string; label: string }> = [];
    const ownerAlerts = [...client.store.attention.values()]
      .filter((a): a is import("../../mc-roster/src/protocol.ts").KnownAttentionItem =>
        a.kind === "no_listener" && !client.store.nodes.get(a.node)?.history_hidden)
      .sort((a, b) => a.since - b.since || a.id.localeCompare(b.id));
    const unsupportedAlerts = [...client.store.attention.values()]
      .filter((a): a is import("../../mc-roster/src/protocol.ts").UnsupportedAttentionItem =>
        a.kind === "unsupported" && !client.store.nodes.get(a.node)?.history_hidden)
      .sort((a, b) => a.since - b.since || a.id.localeCompare(b.id));
    if (!client.viewer) {
      for (const conv of conversations) {
        for (const request of requestsFor(client, conv, now)) {
          if (request.kind !== "expired" && request.kind !== "waiting") {
            pending.set(request.key, { label: `${conv.name} · ${request.what}`, request });
          }
        }
      }
      for (const [key, decision] of client.store.executorDecisions) {
        const [node, session] = JSON.parse(key) as [string, string];
        if (client.executorRead(node) === "ok" && decision.state !== "preparing" && decision.state !== "review" && decision.state !== "committing") {
          recent.push({ key, label: `${session} · ${decisionText(decision.state, decision.choice, decision.code,
            client.wasReconciled(decision.requestId))}` });
        }
      }
      for (const [node, view] of client.store.executors) {
        if (client.executorRead(node) !== "ok") continue;
        for (const row of view.sessions) {
          const name = conversations.find((c) => c.node === node && c.id === (row.binding?.endpoint ?? row.address))?.name ?? row.session_id;
          const choice = row.pending_choice;
          if (choice && row.turn_id && choice.expires_at * 1000 > now) {
            const key = choiceRequestKey(node, row.session_id, row.generation, row.turn_id, choice.choice_id);
            pending.set(key, { label: `${name} · Question with choices · ${node}`,
              choice: { node, session_id: row.session_id, generation: row.generation, turn_id: row.turn_id,
                choice_id: choice.choice_id, expires_at: choice.expires_at } });
          }
          const approval = row.attention.pending_approval;
          if (row.attention.state === "awaiting_approval" && approval && approval.expires_at * 1000 > now) {
            const key = decisionKey(node, row.session_id, row.generation, approval.approval_ref ?? "");
            if (!pending.has(key)) pending.set(key, { label: `${name} · Approval · ${sanitize(approval.tool_label)} · ${node}` });
          }
          if (row.last_choice) {
            recent.push({ key: `${node}:${row.session_id}:${row.generation}:${row.last_choice.choice_id}`,
              label: `${name} · ${choiceDelivery(row.last_choice.choice_id, row.last_choice)}` });
          }
          const ld = row.attention.last_decision;
          const ldd = ld && decisionDelivery(ld.approval_id, ld);
          const who = ld && decisionDeciderLabel(ld);
          if (ldd) recent.push({ key: `${node}:${row.session_id}:${row.generation}:${ld.approval_id}`, label: who ? `${name} · ${ldd} · ${who}` : `${name} · ${ldd}` });
        }
      }
    }
    const selected = pending.get(selectedKey);
    const coverage = requestCoverage(client);
    const decision = selected?.request?.decide;
    const queue = (verified: boolean) => [...pending].filter(([,r]) =>
      Boolean(r.request?.decide) === verified)
      .map(([key, row]) => <li key={key}><a href={requestsHref(key)}
        aria-current={selectedKey === key ? "page" : undefined}>{row.label}</a></li>);
    const unverified = queue(false);
    const verified = queue(true);
    const saved = client.choices.get(selectedKey);
    const ui = saved && client.executorRead(saved.node) === "ok" ? saved : undefined;
    const choice = selected?.choice;
    const canAnswer = choice && client.canChoose(choice.node);
    useEffect(() => {
      if (choice && canAnswer && !ui) client.openChoice(choice);
    }, [selectedKey, ui, canAnswer]);
    const dh = client.dh;
    const canDh = !client.viewer && client.store.wsOpen && client.has("decision_history_v1");
    if (canDh && !client.receiveDh) {
      client.receiveDh = (msg) => {
        const d = client.dh;
        if (msg.type === "error" && msg.re !== undefined && msg.re === d.pending) {
          client.dh = { ...d, loading: false, pending: undefined, error: msg.code };
          return true;
        }
        if (msg.type !== "decision_history_page" || msg.re !== d.pending) return false;
        d.pending = undefined;
        d.loading = false;
        d.error = undefined;
        for (const s of msg.sources as import("./client.ts").DecisionHistorySource[]) {
          const k = s.source_id, p = d.sources.get(k), u = s.status;
          d.sources.set(k, u === "unavailable"
            ? { source_id: k, status: u, facts: p?.facts ?? [], next_cursor: s.next_cursor ?? p?.next_cursor }
            : !"denied,reset_required,unsupported,invalid".includes(u)
              ? { ...s, facts: d.paged && p ? [...p.facts, ...s.facts.filter((f) => !p.facts.some((x) => x.event_id === f.event_id))] : s.facts }
              : { source_id: k, status: u, facts: [] });
        }
        return true;
      };
    }
    useEffect(() => {
      if (canDh && !dh.loading && !dh.error && dh.sources.size === 0) client.requestDecisionHistory();
    }, [canDh, dh.loading, dh.error, dh.sources.size]);
    return (
      <section class="mc-requests-inbox mc-split" aria-label="Requests" data-next-requests>
        <nav aria-label="Pending requests">
          <h2>Inbox</h2>
          {verified.length ? <><h3>Needs you</h3><ul>{verified}</ul></> : null}
          {unverified.length ? <><h3>Other requests</h3><p class="mc-muted">Personal attention unverified</p><ul>{unverified}</ul></> : null}
          {ownerAlerts.length ? <><h3>Owner alerts</h3><ul>{ownerAlerts.map((a) => {
            const target = a.detail.label ? `no listener for ${a.detail.label}` : "no listener";
            const msg = a.detail.message_id ? `message ${a.detail.message_id}` : "message";
            const from = a.detail.sender ? ` from ${a.detail.sender}` : "";
            return <li key={a.id} data-attention-id={a.id}>{`${a.node} · ${target}: ${msg}${from}`}</li>;
          })}</ul></> : null}
          {unsupportedAlerts.length ? <><h3>Unsupported attention</h3><ul>{unsupportedAlerts.map((a) => (
            <li key={a.id} data-attention-id={a.id} data-attention-unsupported={a.raw_kind}>{`${a.node} · unsupported item (${a.raw_kind})`}</li>
          ))}</ul></> : null}
          {!pending.size && !ownerAlerts.length && !unsupportedAlerts.length ? <p>No visible pending requests.</p> : null}
          {!coverage.complete ? <p class="mc-muted">Partial coverage · {coverage.unread.join(", ")}</p> : null}
        </nav>
        <div class="mc-canvas" key={selectedKey}>
        <h2>{selected?.label ?? "Requests"}</h2>
        {!selectedKey ? <p>Select a request to review its details.</p> : null}
        {selectedKey && !selected && (!ui || ui.stage === "form" || ui.stage === "review") ? <p role="status">This exact request is no longer pending or available.</p> : null}
        {selected?.request && selected.request.kind !== "handoff"
          ? <RequestCards client={client} requests={[selected.request]} sig={requestSig(client, [selected.request])} /> : null}
        {selected && !selected.choice && (!selected.request || selected.request.kind === "handoff")
          ? <p role="status">Approval cannot be verified here.</p> : null}
        {choice && (!ui || ui.stage === "reading")
          ? <p role="status">{canAnswer ? "Loading the question…" : "Choice unavailable."}</p> : null}
        {choice && ui?.stage === "form" ? <section aria-label="Typed choice">
          <p>{ui.form.message}</p>
          {ui.form.selects.map((select) => <fieldset key={select.name}>
            <legend>{select.title ?? select.name}{select.required ? " (required)" : ""}</legend>
            {select.options.map((option) => <label key={option.value}>
              <input type={select.multi ? "checkbox" : "radio"} name={select.name}
                checked={ui.picks[select.name]?.includes(option.value) ?? false}
                disabled={!canAnswer}
                onChange={(event) => client.pickChoice(selectedKey, select.name, option.value, event.currentTarget.checked)} />
              {option.title}
            </label>)}
          </fieldset>)}
          <button type="button" class="mc-btn" disabled={!canAnswer || !choiceSubmitReady(ui.form, ui.picks)}
            onClick={() => client.prepareChoice(selectedKey)}>Review answer</button>
        </section> : null}
        {choice && ui?.stage === "review" ? <section aria-label="Review answer">
          <ul>{ui.form.selects.flatMap((select) => select.options.filter((option) => ui.picks[select.name]?.includes(option.value))
            .map((option) => <li key={JSON.stringify([select.name, option.value])}>{select.title ?? select.name} · {option.title}</li>))}</ul>
          <button type="button" class="mc-btn" data-confirm-choice disabled={!canAnswer} onClick={() => client.confirmChoice(selectedKey)}>Confirm answer</button>
        </section> : null}
        {ui?.stage === "preparing" || ui?.stage === "committing" || ui?.stage === "checking"
          ? <p role="status">{ui.stage === "preparing" ? "Preparing answer…" : "Checking the original receipt…"}</p> : null}
        {ui?.stage === "receipt" ? <p role="status">{choiceReceiptLabel(ui.receipt, ui.choice_id,
          client.store.executors.get(ui.node)?.sessions.find((row) => row.session_id === ui.session_id &&
            row.generation === ui.generation)?.last_choice)}</p> : null}
        {ui?.stage === "unknown" ? <p role="status">Outcome unknown. Check status before acting again.{" "}
          <button type="button" class="mc-btn" disabled={!client.canChoose(ui.node)} onClick={() => client.checkChoice(selectedKey)}>Check status</button></p> : null}
        {ui?.stage === "closed" || ui?.stage === "error" ? <p role="status">{ui.stage === "closed" ? choiceClosedLabel(ui.code) : ui.message}</p> : null}
        </div>
        <aside class="mc-inspector">
        {decision || choice ? <>
          <h3>Request details</h3>
          <p>{decision ? "Verified approval" : "Executor choice"}</p>
          <p>{decision?.node ?? choice?.node} · Generation {decision?.generation ?? choice?.generation}</p>
          <p>Session · {decision?.session ?? choice?.session_id}</p>
          <p><Expiry client={client} at={(decision?.expiresAt ?? choice!.expires_at) * 1000} /></p>
        </> : null}
        <h3>Recent outcomes</h3>
        {recent.length ? <ul>{recent.map((entry) => <li key={entry.key}>{entry.label}</li>)}</ul>
          : <p>No recent outcomes.</p>}
        {canDh ? <section aria-label="Decision history" data-decision-history>
          <h3>Decision history</h3>
          {dh.loading && dh.sources.size === 0 ? <p role="status">Loading decision history…</p> : null}
          {dh.error ? <p role="status">Decision history unavailable ({dh.error}).{" "}
            <button type="button" class="mc-btn" onClick={() => client.requestDecisionHistory()}>Retry</button></p> : null}
          {[...dh.sources.values()].map((src) => (
            <div key={src.source_id} data-decision-source={src.source_id} data-coverage={src.status}>
              <p><strong>{src.source_id}</strong> · <span>{coverageLabel(src.status)}</span></p>
              {src.retained_from_unix_ms !== undefined
                ? <p class="mc-muted">Retained from {new Date(src.retained_from_unix_ms).toISOString()}</p> : null}
              {src.facts.length ? <ul>{src.facts.map((fact) => {
                const target = fact.target?.execution
                  ? `${fact.target.execution.node} · ${fact.target.execution.session_id} · gen ${fact.target.execution.generation}`
                  : fact.target?.endpoint ? `${fact.target.endpoint.node} · ${fact.target.endpoint.endpoint}` : "";
                return <li key={fact.event_id}>{kindLabel(fact.kind)} · {outcomeLabel(fact.outcome)}{target ? ` · ${target}` : ""} · {new Date(fact.settled_unix_ms).toISOString()}</li>;
              })}</ul> : null}
              {src.status === "more" && src.next_cursor
                ? <button type="button" class="mc-btn" onClick={() => client.requestDecisionHistory(src.source_id, src.next_cursor)}>Load older</button> : null}
              {src.status === "unavailable"
                ? <button type="button" class="mc-btn" onClick={() => client.requestDecisionHistory(src.source_id, src.next_cursor)}>Retry</button> : null}
              {src.status === "reset_required"
                ? <button type="button" class="mc-btn" onClick={() => client.requestDecisionHistory(src.source_id)}>Reload</button> : null}
            </div>
          ))}
        </section> : null}</aside>
      </section>
    );
  }
  return function RequestsView({ witness, ...props }: Parameters<typeof RequestsInbox>[0] & { witness?: string }) {
    const witnessed = witness && props.conversations.find(c => exactConversationHash(c) === witness);
    const current = witnessed && props.client.store.executors.get(witnessed.node)?.sessions.some(row =>
      nodeRequestKey(props.client, witnessed, row, props.now) === props.selectedKey);
    return witness && !current
      ? <p role="status">This exact request is no longer pending or available.</p>
      : <RequestsInbox {...props} />;
  };
}
