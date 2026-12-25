import { interruptReason, NOT_WRITTEN, newCommandRequestId } from "../../mc-roster/src/commands.ts";
import type { LabelFailure } from "../../mc-roster/src/protocol.ts";
import type { Client, SessionAction, SessionTarget } from "./client.ts";
import { attestedGeneration, actionText, decisionKey, requestsHref, exactConversationHash, sanitize, type Conversation, type PendingRequest } from "./model.ts";
import { formatWhen } from "../../mc-roster/src/status.ts";

function sessionTarget(client: Client, conv: Conversation, verb: SessionAction): SessionTarget | string {
  if (client.viewer || !client.sessionAdmitted || !client.store.wsOpen) return "Session controls are unavailable on this connection.";
  const node = client.store.nodes.get(conv.node);
  if (node?.status !== "healthy" || node.history_hidden || client.executorRead(conv.node) !== "ok") {
    return "Current executor status is unavailable.";
  }
  const view = client.store.executors.get(conv.node);
  if (!client.has("commands") || !view?.commands?.includes(verb)) {
    return `${verb === "compact" ? "Compact" : verb === "stop" ? "Stop" : "Interrupt"} is unavailable for this node or sign-in.`;
  }
  if (view.delivery !== "live" || view.truncated) return "Current executor status is unavailable.";
  const entry = node.endpoints.find((item) => item.descriptor.id === conv.id);
  const rows = entry && entry.activity_stale !== true ? view.sessions.filter((row) => attestedGeneration(row, entry) === conv.generation) : [];
  const row = rows[0];
  if (rows.length !== 1 || !row.binding) return "No exact executor binding for this conversation.";
  if (["stopped", "closed", "failed"].includes(row.state)) return "This execution has already ended.";
  if (verb === "compact") {
    if (!row.compact || row.turn_id || row.state !== "background" || !row.ready_for_work) return "Compact unavailable";
    return { binding: row.binding, command: { verb, target: { node: conv.node, selector: {
      kind: "execution", session_id: row.session_id, generation: row.generation,
    } }, params: row.compact } };
  }
  if (verb === "interrupt") {
    const reason = interruptReason(row, true, false);
    if (reason !== null || !row.turn_id) return reason ?? "No active turn.";
    return {
      binding: row.binding,
      command: { verb: "interrupt", target: { node: conv.node, selector: {
        kind: "turn", session_id: row.session_id, generation: row.generation, turn_id: row.turn_id,
      } }, params: {} },
    };
  }
  return {
    binding: row.binding,
    command: { verb: "stop", target: { node: conv.node, selector: {
      kind: "execution", session_id: row.session_id, generation: row.generation,
    } }, params: {} },
  };
}

export function sessionActionUnavailable(client: Client, conv: Conversation, verb: SessionAction): string | null {
  const target = sessionTarget(client, conv, verb);
  return typeof target === "string" ? target : null;
}

function sessionActionBusy(client: Client, conv: Conversation, verb: SessionAction): boolean {
  const prior = client.sessionActions.get(conv.key);
  if (!prior || prior.stage === "refused" || prior.stage === "not_written") return false;
  if (prior.target.command.verb === "compact" && verb === "stop" && (prior.stage === "admitted" || prior.stage === "unknown")) return false;
  if (prior.stage !== "admitted" || prior.target.command.verb === "stop") return true;
  if (verb === "stop") return false;
  const target = sessionTarget(client, conv, verb);
  const old = prior.target.command.target.selector;
  const next = typeof target === "string" ? undefined : target.command.target.selector;
  return old.kind !== "turn" || next?.kind !== "turn" || old.turn_id === next.turn_id;
}

export function createReviews({ h, Fragment, Component, useNow, decisionBusy, useState, useEffect }: typeof import("./app.tsx").reviewDeps) {
  const REFUSALS: Record<string, string> = {
    target_changed: "the session changed since this request was shown; reopen the current session or answer in the session",
    expired: "the approval expired before it could run; if the session still waits, answer in the session",
    already_decided: "it was already decided; wait for the card to clear or check the session",
    stale_approval: "the approval was replaced by a newer one; wait for the updated card or open Requests",
    not_pending: "it is no longer pending; refresh or check the session",
    executor_busy: "executor busy, try again",
    executor_unreachable: "the executor could not be reached; wait for the host to reconnect or answer in the session",
    forbidden: "this sign-in may not decide it; sign in with an approver grant or answer in the session",
  };

  /** Checks made here before commit; nothing was committed when one fails. */
  const NOT_SENT: Record<string, string> = {
    local_unverifiable: "the server's prepared decision does not name the approval, so Mission Control cannot tie it to this one; open Requests or answer in the session",
    local_mismatch: "the server prepared something other than what you chose (session, approval, tool or expiry); wait for the card to refresh or open Requests",
    local_changed: "the request changed before your decision was committed (replaced, answered, changed or expired); check the updated card or the session",
  };

  /** Exactly where a decision stands: prepared is not settled, and only a receipt settles it. */
  function decisionText(state: string, choice: string, code: string | undefined, reconciled: boolean): string {
    switch (state) {
      case "preparing": return `Preparing your ${choice}; not sent to the executor yet.`;
      case "committing": return `Sent your ${choice}; waiting for the executor's receipt. Not settled.`;
      case "admitted": return `Receipt: the executor admitted your ${choice}. The card clears when the executor reports the request answered.`;
      case "refused": return code && NOT_SENT[code]
        ? `Not sent: ${NOT_SENT[code]}.`
        : `Not applied: ${REFUSALS[code ?? ""] ?? "the executor refused this request; open Requests or answer in the session"}.`;
      default:
        if (code === "held") return `Held: the server holds your ${choice}; its outcome is not settled. Do not decide again here.`;
        return reconciled
          ? `Outcome unknown: its receipt did not settle your ${choice}. Answer in the session; do not decide again here.`
          : `Outcome unknown: no receipt settled your ${choice} yet; checking its original receipt. Do not decide again here.`;
    }
  }

  /** The approval window, ticking on its own so the card around it never re-renders for the clock. */
  function Expiry({ client, at }: { client: Client; at: number }) {
    const now = client.store.nowServerMs(useNow(client));
    return <span class="mc-muted" data-expiry>{at > now ? `expires ${formatWhen(at, now)}` : "expired"}</span>;
  }

  const CURRENT_REQUESTS = "/#/requests";
  const UNATTESTED = "Matched to this conversation by its address only: the executor does not attest which generation of the session it belongs to.";

  interface CardsProps {
    client: Client;
    requests: PendingRequest[];
    sig: string;
  }

  /**
   * The conversation's open requests. Kept apart from heartbeats: it re-renders only when a request
   * or its decision changes, keys each card on the request, and never moves focus.
   */
  class RequestCards extends Component<CardsProps> {
    shouldComponentUpdate(next: CardsProps): boolean {
      return next.sig !== this.props.sig;
    }

    render({ client, requests }: CardsProps) {
      if (requests.length === 0) return null;
      return (
        <section class="mc-requests" aria-label="Requests in this conversation" data-requests-pane>
          {requests.map((r) => h(RequestCard, { key: r.key, client, req: r }))}
        </section>
      );
    }
  }

  function RequestCard({ client, req }: { client: Client; req: PendingRequest }) {
    const head = req.unattested && req.kind !== "expired" ? "Request at this address"
      : { decide: "Needs your decision", handoff: "Needs your decision", answer: "Still open", expired: "Expired",
        waiting: "Waiting on a person" }[req.kind];
    const d = req.decide;
    const key = d ? decisionKey(d.node, d.session, d.generation, d.approvalRef) : "";
    const state = client.store.executorDecisions.get(key);
    const detail = state?.state === "review" ? client.decisionReview(key) : undefined;
    const reviews = client.has("approval_review_detail_v1");
    const busy = decisionBusy(state?.state);
    return (
      <article class={`mc-req mc-req-${req.kind}`} data-request={req.key} data-request-kind={req.kind}>
        <p class="mc-req-head">
          <strong>{head}:</strong> {req.what}
          {req.expiresAt !== undefined && req.kind !== "expired" ? <> · <Expiry client={client} at={req.expiresAt} /></> : null}
        </p>
        {req.what.startsWith("approval") ? (
          <p class="mc-req-action" data-action>
            {actionText(req.action) ? <>Action: {actionText(req.action)}</> : "No action summary reported."}
          </p>
        ) : null}
        {d ? (
          <details class="mc-req-review" open={state ? true : undefined}
            onToggle={(event) => {
              const review = event.currentTarget;
              if (review.open && !state) {
                review.scrollIntoView({ block: "end" });
              }
            }}>
            <summary class="mc-btn">Review</summary>
            <p data-review-target>{d.node} · {d.session} · generation {d.generation}</p>
            {state?.state === "review" ? <>
              <h3>Review details</h3>
              {detail ? <>
                <p>The executor supplied a partial summary. Action category: {detail.action}.</p>
                <ul>{detail.items.map((item) => <li>{item.kind} · {item.withholding}</li>)}</ul>
                {detail.counts ? <p>{detail.counts.total_items} items · {detail.counts.omitted_items} omitted</p> : null}
              </> : <p>The executor furnished no detail.</p>}
              <button type="button" class="mc-btn" onClick={() => client.resolveDecisionReview(key, true)}>
                {state.choice === "approve" ? "Allow once" : "Deny"}
              </button>
              <button type="button" class="mc-btn" onClick={() => client.resolveDecisionReview(key, false)}>Cancel</button>
            </> : <>
            <p>Only a summary is available. Approval covers the full tool request.</p>
            <div class="mc-req-actions">
            <button type="button" class="mc-btn mc-btn-go" data-decide="approve" disabled={busy}
              onClick={() => client.decide(d, "approve")}>{reviews ? "Review allow once" : "Approve request"}</button>
            <button type="button" class="mc-btn" data-decide="deny" disabled={busy}
              onClick={() => client.decide(d, "deny")}>{reviews ? "Review denial" : "Deny"}</button>
            </div>
            </>}
          </details>
        ) : null}
        {state && state.state !== "review" ? <p class="mc-req-state" data-decide-status={state.state} data-decide-code={state.code ?? ""} role="status" aria-live="polite" aria-atomic="true">
          {decisionText(state.state, state.choice, state.code, client.wasReconciled(state.requestId))}</p> : null}
        {state?.code === "local_unverifiable" && d ? (
          <p class="mc-req-note" data-handoff>
            <a href={requestsHref(req.key)} target="_blank" rel="noopener" data-open-in-requests>Open in Requests</a>
            {" "}or answer in the session.
          </p>
        ) : null}
        {req.kind === "handoff" ? (
          <p class="mc-req-note" data-handoff>
            <a href={req.href} target="_blank" rel="noopener" data-open-in-requests>Open in Requests</a>
            {" "}or answer in the session.
          </p>
        ) : null}
        {req.unattested ? <p class="mc-req-note mc-muted" data-unattested>{UNATTESTED}</p> : null}
        {req.kind === "answer" ? (
          <p class="mc-req-note" data-answer-in-session>
            Answer in the session (still open). <a href={CURRENT_REQUESTS} target="_blank" rel="noopener">Open the current Requests view</a>
          </p>
        ) : null}
        {req.kind === "expired" ? (
          <p class="mc-req-note" data-expired>
            Expired at {formatWhen(req.expiresAt!, client.store.nowServerMs(Date.now()))}; not decidable here. If the session
            still waits, answer it in the session. <a href={CURRENT_REQUESTS} target="_blank" rel="noopener">Current Requests view</a>
          </p>
        ) : null}
        {req.kind === "waiting" ? <p class="mc-req-note mc-muted" data-no-action>Observers see who is waiting; they cannot act on requests.</p> : null}
      </article>
    );
  }

  function LabelChoices({ client, all, refusal }: { client: Client; all: Conversation[]; refusal: LabelFailure }) {
    const visible = refusal.candidates.flatMap(({ address }) => {
      const target = all.find(c => c.id === address && c.label === refusal.label && c.live && !c.entry.activity_stale);
      const href = target && exactConversationHash(target);
      return href ? [<li key={address}><a href={href}>{address} · {refusal.label}</a></li>] : [];
    });
    return <section class="mc-label-choice" aria-label="Matching addresses">
      <strong>Choose a session for a new message</strong>
      <p>Your draft stays in this conversation. Opening a session sends nothing.</p>
      {client.store.wsOpen && visible.length ? <ul>{visible}</ul> : null}
      {refusal.disclosure_incomplete ? <p>Some addresses are withheld.</p> : null}
      {refusal.continuation || visible.length < refusal.candidates.length ? <p>Check the current session list for other matches.</p> : null}
    </section>;
  }

  function LabelEditor({ client, conv }: { key: string; client: Client; conv: Conversation }) {
    const d = conv.entry.descriptor;
    const actor = client.launchActor;
    const [edit, setEdit] = useState<{ revision: number; value: string }>();
    const [notice, setNotice] = useState("");
    const [waiting, setWaiting] = useState(false);
    const available = client.store.wsOpen && !client.store.reconnecting && conv.live && !conv.entry.activity_stale;
    const changed = edit && edit.revision !== d.label_revision;
    useEffect(() => {
      if (!available) setEdit(undefined);
    }, [available]);
    if (client.viewer || !actor || !client.has("label_manage_v2") || d.kind !== "instance" ||
        !d.label_witness || d.label_revision === undefined) return null;
    const save = () => {
      if (!available || !edit || changed || client.receiveLabel || waiting) return;
      const current = client.store.nodes.get(conv.node)?.endpoints.find(row => row.descriptor.id === conv.id);
      if (!current || current.activity_stale || current.descriptor.label_witness !== d.label_witness ||
          current.descriptor.label_revision !== edit.revision || current.descriptor.state !== "registered") {
        setNotice("Registration changed. Review the session again.");
        return;
      }
      const request_id = newCommandRequestId();
      const id = client.launchFrame({ type: "label_set", request_id, node: conv.node, endpoint: conv.id,
        witness: d.label_witness, expected_revision: edit.revision, label: edit.value });
      if (id === undefined) {
        setNotice("Unable to submit this label.");
        return;
      }
      setWaiting(true);
      setNotice("Saving label…");
      const receive: NonNullable<Client["receiveLabel"]> = result => {
        if (result && (result.id !== id || result.request_id !== request_id)) return;
        clearTimeout(timeout);
        client.receiveLabel = undefined;
        setWaiting(false);
        setEdit(undefined);
        if (result?.status === "error") {
          setNotice(`Label refused (${sanitize(result.error)}). Review the current label before trying again.`);
        } else if (!result || result.address !== conv.id || result.label !== edit.value || result.source !== "owner" ||
            !result.actor || result.revision !== edit.revision + Number(result.changed)) {
          setNotice("Label outcome unknown. Refresh the session before editing again.");
        } else {
          setNotice(`${result.label} · revision ${result.revision} · ${sanitize(result.actor, result.actor.length)}`);
        }
      };
      const timeout = setTimeout(() => {
        if (client.receiveLabel === receive) receive();
      }, 30000);
      client.receiveLabel = receive;
    };
    return <section class="mc-label-edit" aria-label="Owner label">
      {edit ? <form onSubmit={event => { event.preventDefault(); save(); }}>
        <p>Editing as {actor.display} ({actor.principal})</p>
        <code>{conv.id}</code>
        <p>Registration {conv.generation} · label revision {edit.revision}</p>
        <label>Session label<input required maxLength={64} disabled={waiting} value={edit.value}
          onInput={event => setEdit({ ...edit, value: event.currentTarget.value })} /></label>
        {changed ? <p>Label changed. Cancel and review the new revision.</p> : null}
        <button type="submit" class="mc-btn mc-btn-go" disabled={!available || !!changed || waiting || !edit.value}>Save label</button>{" "}
        <button type="button" class="mc-btn" disabled={waiting} onClick={() => setEdit(undefined)}>Cancel</button>
      </form> : <button type="button" class="mc-btn" disabled={!available || waiting}
        onClick={() => { setNotice(""); setEdit({ revision: d.label_revision!, value: d.label ?? "" }); }}>Edit label</button>}
      {notice ? <p role="status">{notice}</p> : null}
    </section>;
  }

  function SessionActions({ client, conv }: { client: Client; conv: Conversation }) {
    if (client.viewer) return null;
    const state = client.sessionActions.get(conv.key);
    const pendingVerb = state?.target.command.verb;
    const reasons = { compact: sessionActionUnavailable(client, conv, "compact"), stop: sessionActionUnavailable(client, conv, "stop"), interrupt: sessionActionUnavailable(client, conv, "interrupt") };
    const sharedReason = reasons.stop && reasons.stop === reasons.interrupt ? reasons.stop : null;
    return (
      <div>
        <LabelEditor key={JSON.stringify([conv.key, conv.entry.descriptor.label_witness, client.epoch])} client={client} conv={conv} />
        {(["stop", "interrupt", "compact"] as const).map((verb) => {
          if (verb === "compact" && reasons.compact && pendingVerb !== verb) return null;
          const action = pendingVerb === verb ? state : undefined;
          const reason = reasons[verb];
          const label = verb === "compact" ? "Compact" : verb === "stop" ? "Stop" : "Interrupt";
          const selector = action?.target.command.target.selector;
          return (
            <div key={verb} data-stop-session={verb === "stop" ? "" : undefined}
              data-interrupt-turn={verb === "interrupt" ? "" : undefined}>
              {action?.stage === "review" && selector ? (
                <div role="group" aria-label={`Confirm ${verb}`} aria-describedby={`mc-${verb}-review`}>
                  <p id={`mc-${verb}-review`}>
                    {label} {conv.name} on {conv.host} (execution generation {selector.generation}
                    {selector.kind === "turn" ? `, turn ${selector.turn_id}` : ""})?
                    {verb === "compact" ? " This may lose detail and cost quota. Complete any required human approval separately." : verb === "stop" ? " This ends the executor session." : " This requests cancellation of the active turn."}
                  </p>
                  <button type="button" class="mc-btn" onClick={() => client.confirmSessionAction(conv, sessionTarget(client, conv, verb))}>Confirm {verb}</button>
                  <button type="button" class="mc-btn" onClick={() => client.cancelSessionAction(conv.key)}>Cancel</button>
                </div>
              ) : (
                <button type="button" class="mc-btn" disabled={reason !== null || sessionActionBusy(client, conv, verb)}
                  onClick={() => !sessionActionBusy(client, conv, verb) && client.reviewSessionAction(conv, sessionTarget(client, conv, verb))}>Review {verb}</button>
              )}
              {reason && !sharedReason ? <p class="mc-muted">{reason}</p> : null}
            </div>
          );
        })}
        {sharedReason ? <p class="mc-muted">{sharedReason}</p> : null}
      </div>
    );
  }

  function SessionActionStatus({ client, conv }: { client: Client; conv: Conversation }) {
    const action = client.sessionActions.get(conv.key);
    if (!action || action.stage === "review") return null;
    const verb = action.target.command.verb;
    const label = verb === "compact" ? "Compact" : verb === "stop" ? "Stop" : "Interrupt";
    return <div class="mc-session-action-status" role="status" aria-live="polite" aria-atomic="true"
                data-stop-state={verb === "stop" ? action?.stage : undefined}
                data-interrupt-state={verb === "interrupt" ? action?.stage : undefined}>
                {action?.stage === "preparing" ? `Preparing ${verb} for review.`
                  : action?.stage === "committing" ? `Waiting for the ${verb} receipt.`
                  : action?.stage === "not_written" ? NOT_WRITTEN
                  : action?.stage === "admitted" ? (verb === "compact" ? "Compaction admitted. Awaiting the context marker." : verb === "interrupt" ? "Cancel requested." : "The executor admitted the stop.")
                  : action?.stage === "unknown" ? `The ${verb} outcome is unknown (executor didn't confirm); request ${action.requestId}.`
                  : action?.stage === "refused" ? `${label} refused (${action.code}).` : null}
    </div>;
  }

  return { RequestCards, SessionActions, SessionActionStatus, LabelChoices, decisionText, Expiry };
}
