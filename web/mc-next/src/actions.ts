/**
 * Session actions from a conversation: interrupt a turn, restart after an interrupt, stop, and answer
 * a typed choice. Each uses the command wire exactly as the current client does (web/mc-roster):
 * `prepare`, a check that the server's presentation names the target shown, then `commit`; a typed
 * choice first reads its form with `choice_view`. A remote node's action goes through the same frames:
 * the server forwards it, and its receipts carry the transport phase.
 *
 * State is kept per exact target (node, executor session, generation, and the turn for an interrupt or
 * the choice id for an answer), so a new generation, turn or choice never inherits it. Only a receipt
 * settles an action; an unsettled one is never sent again.
 */
import {
  type ChoicePicks, type ExecutorCommand, choiceAnswers, choiceSubmitReady, interruptReason, restartReason, reviewMatches,
} from "../../mc-roster/src/commands.ts";
import type { RosterStore } from "../../mc-roster/src/projection.ts";
import type { ChoiceForm, ExecutorSessionRow, PreparedCommand, ServerMessage } from "../../mc-roster/src/protocol.ts";

export type ActionVerb = "interrupt" | "replace" | "stop" | "choose";

export interface ActionTarget {
  verb: ActionVerb;
  node: string;
  session: string;
  generation: number;
  /** The turn shown: an interrupt's target, and the turn a choice was asked in. */
  turn?: string;
  choiceId?: string;
}

export type ActionStage =
  | "reading" | "form" | "closed" | "unavailable"
  | "preparing" | "review" | "committing" | "admitted" | "refused" | "unknown";

export interface ActionState {
  target: ActionTarget;
  stage: ActionStage;
  requestId?: string;
  /** refused: the refusal code; closed: why the choice closed; unknown: "held" when the server holds it. */
  code?: string;
  executorCode?: string;
  /** A remote node's forwarding: connecting to it, or sent to it. */
  phase?: "connecting" | "sent";
  form?: ChoiceForm;
  picks?: ChoicePicks;
  prepared?: PreparedCommand;
}

export function actionKey(t: ActionTarget): string {
  return JSON.stringify([t.node, t.session, t.generation, t.verb, t.verb === "choose" ? t.choiceId : t.verb === "interrupt" ? t.turn : ""]);
}

/** A new request for the same target waits: in flight, settled, unknown, or refused because the target moved. */
export function actionBusy(s: ActionState | undefined): boolean {
  if (!s) return false;
  if (s.stage === "refused") return s.code === "target_changed";
  return s.stage !== "closed" && s.stage !== "unavailable";
}

const ENDED = ["stopped", "closed", "failed"];

export class Actions {
  readonly states = new Map<string, ActionState>();
  private byId = new Map<number, string>();
  private byRequest = new Map<string, string>();

  constructor(
    private readonly store: RosterStore,
    /** This connection may act on the node: admitted for commands, its executor read in full. */
    private readonly ready: (node: string) => boolean,
    private readonly send: (msg: Record<string, unknown>) => void,
    private readonly nextId: () => number,
    private readonly changed: () => void,
  ) {}

  get(t: ActionTarget): ActionState | undefined {
    return this.states.get(actionKey(t));
  }

  /** The hello admits commands and this node's executor offers the verb to this principal. */
  admits(verb: ActionVerb, node: string): boolean {
    return this.ready(node) && (this.store.executors.get(node)?.commands?.includes(verb) ?? false);
  }

  private row(t: ActionTarget): ExecutorSessionRow | undefined {
    return this.store.executors.get(t.node)?.sessions.find((r) => r.session_id === t.session && r.generation === t.generation);
  }

  /** True when the action may be offered now: admitted, and the executor still reports exactly this target. */
  offer(t: ActionTarget): boolean {
    if (!this.admits(t.verb, t.node)) return false;
    const row = this.row(t);
    if (!row) return false;
    switch (t.verb) {
      case "stop": return !ENDED.includes(row.state);
      case "interrupt": return interruptReason(row, true, false) === null && row.turn_id === t.turn;
      case "replace": return restartReason(row, true, false) === null;
      case "choose": {
        const pending = row.pending_choice;
        return row.turn_id === t.turn && pending?.choice_id === t.choiceId &&
          pending.expires_at * 1000 > this.store.nowServerMs(Date.now());
      }
    }
  }

  private set(t: ActionTarget, s: Omit<ActionState, "target">): void {
    this.states.set(actionKey(t), { target: t, ...s });
  }

  private request(t: ActionTarget, s: ActionState | undefined): ExecutorCommand | Record<string, unknown> {
    if (t.verb === "choose") {
      return {
        verb: "choose",
        target: { node: t.node, selector: { kind: "turn", session_id: t.session, generation: t.generation, turn_id: t.turn } },
        params: { choice_id: t.choiceId, answers: choiceAnswers(s!.form!, s!.picks!) },
      };
    }
    if (t.verb === "interrupt") {
      return { verb: "interrupt", target: { node: t.node, selector: {
        kind: "turn", session_id: t.session, generation: t.generation, turn_id: t.turn! } }, params: {} };
    }
    return {
      verb: t.verb,
      target: { node: t.node, selector: { kind: "execution", session_id: t.session, generation: t.generation } },
      params: t.verb === "replace" ? { reason: "interrupted" } : {},
    } as ExecutorCommand;
  }

  private prepare(t: ActionTarget, s: ActionState | undefined): void {
    const requestId = Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, "0")).join("");
    const id = this.nextId();
    const key = actionKey(t);
    this.byId.set(id, key);
    this.byRequest.set(requestId, key);
    this.states.set(key, { ...s, target: t, stage: "preparing", requestId, prepared: undefined });
    this.send({ v: 1, type: "prepare", id, request_id: requestId,
      requested_at: Math.floor(this.store.nowServerMs(Date.now())), ...this.request(t, s) });
    this.changed();
  }

  /** Interrupt, stop or restart: prepared now; stop and restart wait for the confirm step before commit. */
  run(t: ActionTarget): void {
    if (t.verb === "choose" || actionBusy(this.get(t)) || !this.offer(t)) return;
    this.prepare(t, undefined);
  }

  /** Reads a typed choice's form, live; the reply is kept only for this answer. */
  open(t: ActionTarget): void {
    if (t.verb !== "choose" || actionBusy(this.get(t)) || !this.offer(t)) return;
    const id = this.nextId();
    this.byId.set(id, actionKey(t));
    this.set(t, { stage: "reading" });
    this.send({ v: 1, type: "choice_view", id, node: t.node, session_id: t.session, generation: t.generation,
      turn_id: t.turn, choice_id: t.choiceId });
    this.changed();
  }

  pick(t: ActionTarget, select: string, value: string, on: boolean): void {
    const s = this.get(t);
    if (s?.stage !== "form" || !s.form) return;
    const multi = s.form.selects.find((x) => x.name === select)?.multi ?? false;
    const current = s.picks?.[select] ?? [];
    const next = multi ? (on ? [...current.filter((v) => v !== value), value] : current.filter((v) => v !== value))
      : (on ? [value] : []);
    this.set(t, { ...s, picks: { ...s.picks, [select]: next } });
    this.changed();
  }

  /** Prepares the answer; nothing is committed until the confirm step. */
  submit(t: ActionTarget): void {
    const s = this.get(t);
    if (s?.stage !== "form" || !s.form || !choiceSubmitReady(s.form, s.picks ?? {}) || !this.offer(t)) return;
    this.prepare(t, { ...s, picks: s.picks ?? {} });
  }

  /** The confirm step: commits what was prepared, if it is unexpired and the target is unchanged. */
  confirm(t: ActionTarget): void {
    const s = this.get(t);
    if (s?.stage !== "review" || !s.prepared || !s.requestId) return;
    if (this.store.nowServerMs(Date.now()) >= s.prepared.expires_at || !this.offer(t)) {
      this.byRequest.delete(s.requestId);
      this.set(t, { ...s, stage: "refused", code: "local_changed", prepared: undefined });
      this.changed();
      return;
    }
    this.commit(t, s, s.prepared);
  }

  private commit(t: ActionTarget, s: ActionState, prepared: PreparedCommand): void {
    const id = this.nextId();
    this.byId.set(id, actionKey(t));
    this.set(t, { ...s, stage: "committing", prepared: undefined, phase: undefined });
    this.send({ v: 1, type: "commit", id, request_id: prepared.request_id, intent: prepared.intent, digest: prepared.digest });
    this.changed();
  }

  /** Cancels a form, a review or a finished card; nothing in flight is cancelled. */
  cancel(t: ActionTarget): void {
    const s = this.get(t);
    if (!s || !["form", "review", "closed", "unavailable", "refused"].includes(s.stage)) return;
    if (s.requestId) this.byRequest.delete(s.requestId);
    this.states.delete(actionKey(t));
    this.changed();
  }

  /** The server prepared what was asked: same verb, node, session, generation, and turn or choice. */
  private matches(s: ActionState, p: PreparedCommand): boolean {
    const t = s.target;
    if (t.verb !== "choose") return reviewMatches(this.request(t, s) as ExecutorCommand, p);
    const sel = p.presentation.selector;
    return p.presentation.verb === "choose" && p.presentation.node === t.node && sel.kind === "turn" &&
      sel.session_id === t.session && sel.generation === t.generation && sel.turn_id === t.turn;
  }

  /** Answers to this module's frames. True when the message was one. */
  receive(msg: ServerMessage): boolean {
    const re = "re" in msg ? msg.re : undefined;
    const byFrame = re !== undefined ? this.byId.get(re) : undefined;
    const key = byFrame ?? (msg.type === "receipt" ? this.byRequest.get(msg.request_id) : undefined);
    if (key === undefined) return false;
    if (re !== undefined) this.byId.delete(re);
    const s = this.states.get(key);
    if (!s) return true;
    if (msg.type === "choice_view") {
      if (s.stage !== "reading" || msg.choice_id !== s.target.choiceId) return true;
      this.states.set(key, msg.outcome === "pending" && msg.choice
        ? { ...s, stage: "form", form: msg.choice, picks: {} }
        : msg.outcome === "closed" ? { ...s, stage: "closed", code: msg.code ?? "closed" } : { ...s, stage: "unavailable" });
    } else if (msg.type === "prepared") {
      if (s.stage !== "preparing" || msg.request_id !== s.requestId) return true;
      if (!this.matches(s, msg)) {
        this.byRequest.delete(msg.request_id);
        this.states.set(key, { ...s, stage: "refused", code: "local_mismatch" });
      } else if (!this.offer(s.target)) {
        // Re-checked at commit time: the session, turn or choice moved while the prepare was in flight.
        this.byRequest.delete(msg.request_id);
        this.states.set(key, { ...s, stage: "refused", code: "local_changed" });
      } else if (s.target.verb === "interrupt") {
        this.commit(s.target, s, msg);
        return true;
      } else {
        this.states.set(key, { ...s, stage: "review", prepared: msg });
      }
    } else if (msg.type === "receipt") {
      if (msg.request_id !== s.requestId) return true;
      if (msg.outcome === "admitted") {
        // Settled is final: the request is forgotten, so a phase frame that follows it applies to nothing.
        this.byRequest.delete(msg.request_id);
        this.states.set(key, { ...s, stage: "admitted", phase: undefined });
      } else if (msg.outcome === "refused") {
        this.byRequest.delete(msg.request_id);
        const executor = msg.executor as { code?: unknown } | undefined;
        this.states.set(key, { ...s, stage: "refused", code: msg.code ?? "denied", phase: undefined,
          executorCode: typeof executor?.code === "string" ? executor.code : undefined });
      } else if (msg.outcome === "effect_unknown" && (re !== undefined || msg.transport_phase !== undefined)) {
        // In flight: sent, not settled. Forwarding to a remote node never moves back from sent to connecting.
        const phase = s.phase === "sent" && msg.transport_phase === "connecting" ? "sent" : msg.transport_phase ?? s.phase;
        this.states.set(key, { ...s, stage: "committing", phase });
      } else {
        this.states.set(key, { ...s, stage: "unknown", code: msg.outcome === "held" ? "held" : undefined });
      }
    } else if (msg.type === "error") {
      if (s.requestId) this.byRequest.delete(s.requestId);
      this.states.set(key, s.stage === "reading" ? { ...s, stage: "unavailable" } : { ...s, stage: "refused", code: msg.code });
    } else {
      return false;
    }
    this.changed();
    return true;
  }

  /** The connection ended: committed without a receipt is unknown, never assumed; anything uncommitted is dropped. */
  onClose(): void {
    for (const [key, s] of this.states) {
      if (s.stage === "committing") this.states.set(key, { ...s, stage: "unknown" });
      else if (["reading", "form", "preparing", "review"].includes(s.stage)) this.states.delete(key);
    }
    this.byId.clear();
    this.byRequest.clear();
  }

  /** Authority lost or the grant's scope changed: every action state goes, in flight or not. */
  clear(): void {
    this.states.clear();
    this.byId.clear();
    this.byRequest.clear();
  }
}
