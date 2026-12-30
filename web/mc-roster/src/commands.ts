import type { RosterStore } from "./projection.ts";
import type {
  ChoiceForm, CommandReceipt, ExecutorSessionRow, ExecutorVerb, InterruptState, PreparedCommand,
} from "./protocol.ts";

export function newCommandRequestId(): string {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), byte => byte.toString(16).padStart(2, "0")).join("");
}

export type ExecutorCommand =
  | {
      verb: "compact";
      target: { node: string; selector: { kind: "execution"; session_id: string; generation: number } };
      params: { epoch: number; revision: string; approval_required: boolean };
    }
  | {
      verb: "dispatch";
      target: { node: string; selector: { kind: "team"; team_id: string } };
      params: { brief: string; harness: string; base_revision?: string };
    }
  | {
      verb: "stop";
      target: { node: string; selector: { kind: "execution"; session_id: string; generation: number } };
      params: Record<string, never>;
    }
  | {
      verb: "interrupt";
      target: { node: string; selector: { kind: "turn"; session_id: string; generation: number; turn_id: string } };
      params: Record<string, never>;
    }
  | {
      verb: "replace";
      target: { node: string; selector: { kind: "execution"; session_id: string; generation: number } };
      params: { reason: "interrupted" };
    };

export type CommandState = {
  request: ExecutorCommand;
  requestId: string;
} & (
  | { stage: "preparing"; correlation: number }
  | { stage: "review"; prepared: PreparedCommand }
  | { stage: "committing"; correlation: number }
  | { stage: "receipt"; receipt: CommandReceipt }
  | { stage: "status"; message: string; uncertain?: boolean }
);

export interface LaunchDraft {
  team: string;
  base: string;
  brief: string;
}

export function executorAllowsCommand(store: RosterStore, node: string, verb: ExecutorVerb): boolean {
  const view = store.executors.get(node);
  return store.wsOpen && store.capabilities.includes("executor") && store.capabilities.includes("commands") &&
    view?.available.state === "ok" && view.commands?.includes(verb) === true;
}

export function executorCommandEnabled(store: RosterStore, node: string, verb: ExecutorVerb): boolean {
  const subscription = store.selectedExecutorSub && store.subs.get(store.selectedExecutorSub);
  return Boolean(store.selectedNode === node && subscription && subscription.node === node &&
    subscription.active && subscription.synced && executorAllowsCommand(store, node, verb));
}

export function reviewMatches(request: ExecutorCommand, prepared: PreparedCommand): boolean {
  const { node, selector, verb, params, template } = prepared.presentation;
  if (node !== request.target.node || verb !== request.verb || selector.kind !== request.target.selector.kind) {
    return false;
  }
  if (request.verb === "dispatch") {
    return selector.team_id === request.target.selector.team_id &&
      template?.team_id === request.target.selector.team_id && template.harness === request.params.harness &&
      Boolean(template.profile_id) && /^[0-9]+$/.test(template.policy_revision ?? "") &&
      /^[a-f0-9]{64}$/.test(template.template_identity ?? "") &&
      params.length === 2 &&
      params.some((entry) => entry.name === "brief" && entry.value === request.params.brief) &&
      params.some((entry) => entry.name === "base" && entry.value === (request.params.base_revision ?? template.base_revision));
  }
  if (request.verb === "compact") {
    return selector.session_id === request.target.selector.session_id && selector.generation === request.target.selector.generation &&
      params.length === 3 && Object.entries(request.params).every(([k,v]) => params.some(p => p.name === k && p.value === v));
  }
  if (request.verb === "replace") {
    return selector.session_id === request.target.selector.session_id &&
      selector.generation === request.target.selector.generation &&
      params.length === 1 &&
      params.some((entry) => entry.name === "reason" && entry.value === request.params.reason);
  }
  return selector.session_id === request.target.selector.session_id &&
    selector.generation === request.target.selector.generation &&
    (request.verb !== "interrupt" || selector.turn_id === request.target.selector.turn_id);
}

const ENDED_STATES = ["stopped", "closed", "failed"];
const RESTARTABLE_INTERRUPT_STATES = new Set<InterruptState>([
  "requested",
  "protocol_cancelled",
  "stop_unqualified",
  "prompt_failed",
  "transport_lost",
]);

/** Why "Interrupt turn" is disabled for this row, or null when it may be offered. */
export function interruptReason(row: ExecutorSessionRow | undefined, enabled: boolean, busy: boolean): string | null {
  if (!row) return "Not executor-managed: Mission Control cannot interrupt this session.";
  if (ENDED_STATES.includes(row.state)) return "This execution has already ended.";
  if (row.backend === "tmux") return "Terminal-backed session: interrupt is not supported.";
  if (!row.turn_id) return "No active turn.";
  if (row.interrupt && !["turn_finished", "replaced"].includes(row.interrupt.state)) return "An interrupt is already open.";
  if (!enabled) return "Interrupt is not enabled for this node.";
  return busy ? "Another command is in progress." : null;
}

/** Why "Restart" is disabled for this row, or null when it may be offered. */
export function restartReason(row: ExecutorSessionRow | undefined, enabled: boolean, busy: boolean): string | null {
  if (!row) return "Not executor-managed: Mission Control cannot restart this session.";
  if (ENDED_STATES.includes(row.state)) return "This execution has already ended.";
  if (row.backend === "tmux") return "Terminal-backed session: restart is not supported.";
  if (!row.interrupt || !RESTARTABLE_INTERRUPT_STATES.has(row.interrupt.state)) {
    return "Restart is offered only after an interrupt.";
  }
  if (!enabled) return "Restart is not enabled for this node.";
  return busy ? "Another command is in progress." : null;
}

/** Readiness for new work, from the executor's interrupt record and `ready_for_work` only. */
export function workReadiness(row: ExecutorSessionRow): string {
  const ready = row.ready_for_work === true;
  switch (row.interrupt?.state) {
    case "requested": return "Cancel requested";
    case "protocol_cancelled": return "Turn cancelled, not ready: restart to continue";
    case "stop_unqualified":
    case "prompt_failed":
    case "transport_lost": return "Unknown: restart to continue";
    case "turn_finished": return ready ? "Turn finished first; ready for work" : "Turn finished first";
    case "replaced": return "Replaced by a new generation, not ready";
    default: return ready ? "Ready for work" : "Not ready for work";
  }
}

export function reviewText(value: unknown): string {
  return (JSON.stringify(value, null, 2) ?? "").replace(/[\p{Cc}\p{Cf}\u2028\u2029]/gu, (char) =>
    char === "\n" ? "\n" : `\\u{${char.codePointAt(0)!.toString(16)}}`,
  );
}

/** Picked values per select name; a select with no value is unanswered. */
export type ChoicePicks = Record<string, string[]>;

/** One Requests answer, from the read of its form to its receipt. */
export type ChoiceUi = {
  node: string;
  session_id: string;
  generation: number;
  turn_id: string;
  choice_id: string;
} & (
  | { stage: "reading"; correlation: number }
  | { stage: "unavailable" }
  | { stage: "closed"; code: string }
  | { stage: "form"; form: ChoiceForm; picks: ChoicePicks }
  | { stage: "preparing"; form: ChoiceForm; picks: ChoicePicks; requestId: string; correlation: number }
  | { stage: "review"; form: ChoiceForm; picks: ChoicePicks; requestId: string; prepared: PreparedCommand }
  | { stage: "committing"; form: ChoiceForm; picks: ChoicePicks; requestId: string; correlation: number }
  | { stage: "checking"; requestId: string; pending?: boolean }
  | { stage: "unknown"; requestId: string }
  | { stage: "receipt"; requestId: string; receipt: CommandReceipt }
  | { stage: "error"; message: string }
);

/** "Submit answer" is enabled once every required select, and at least one select, has a value. */
export function choiceSubmitReady(form: ChoiceForm, picks: ChoicePicks): boolean {
  const answered = form.selects.filter((select) => (picks[select.name]?.length ?? 0) > 0);
  return answered.length > 0 &&
    form.selects.every((select) => !select.required || (picks[select.name]?.length ?? 0) > 0) &&
    answered.every((select) => select.multi || picks[select.name].length === 1);
}

/** The answers a prepare carries: answered selects only, values in the form's order. */
export function choiceAnswers(form: ChoiceForm, picks: ChoicePicks): ChoicePicks {
  const answers: ChoicePicks = {};
  for (const select of form.selects) {
    const values = select.options.map((option) => option.value).filter((value) => picks[select.name]?.includes(value));
    if (values.length > 0) answers[select.name] = values;
  }
  return answers;
}

/** The label for a refused read or answer: the choice is closed, or answered elsewhere. */
export function choiceClosedLabel(code: string, executorCode?: string): string {
  switch (executorCode ?? code) {
    case "choice_withdrawn": return "Withdrawn by the agent";
    case "already_consumed": return "Already answered or closed";
    case "stale_turn":
    case "stale_generation":
    case "target_changed": return "No longer pending";
    case "expired":
    case "deadline_expired": return "Expired";
    case "not_supported": return "Typed choices are off for this session";
    default: return `Executor refused: ${executorCode ?? code}`;
  }
}

const UNDELIVERED = new Set(["cancelled", "expired", "withdrawn", "turn_ended"]);

/** What became of an answer: admission records it; only the executor's `last_choice` delivers it. */
export function choiceDelivery(choiceId: string, last: ExecutorSessionRow["last_choice"]): string {
  if (!last) return "Answer recorded, not yet delivered";
  if (last.choice_id !== choiceId) return "Answer recorded; delivery no longer tracked";
  if (last.state === "response_submitted") return "Answered";
  if (last.state === "unknown") return "Delivery unknown";
  if (UNDELIVERED.has(last.state)) return `Not delivered: ${last.state}`;
  return "Answer recorded, not yet delivered";
}

/** The Requests label for a choose receipt, never "Answered" from the receipt alone. */
export function choiceReceiptLabel(
  receipt: CommandReceipt, choiceId: string, last: ExecutorSessionRow["last_choice"],
): string {
  if (receipt.outcome === "admitted") return choiceDelivery(choiceId, last);
  if (receipt.outcome === "refused") {
    const executor = receipt.executor as { code?: unknown } | undefined;
    return choiceClosedLabel(receipt.code ?? "denied", typeof executor?.code === "string" ? executor.code : undefined);
  }
  if (receipt.outcome === "effect_unknown" && receipt.re === undefined) {
    const scope = last?.choice_id === choiceId ? ` · ${choiceDelivery(choiceId, last)}` : "";
    return `Outcome unknown${scope}`;
  }
  return "Submitting…";
}

/** Delivery wording for an exact approval decision from `attention.last_decision`, or `""` when absent. */
export function decisionDelivery(approvalId: string, last: ExecutorSessionRow["attention"]["last_decision"]): string {
  const d = last && last.approval_id === approvalId ? last.delivery : "";
  return d === "submitted" ? "Response submitted" : d === "unknown" ? "Delivery unknown" : d ? "Not submitted" : "";
}

/** Human-readable decider label from `attention.last_decision`, or `""` when absent. */
export function decisionDeciderLabel(last: ExecutorSessionRow["attention"]["last_decision"]): string {
  const dec = last?.decider;
  if (!dec) return "";
  if (dec.kind === "role") {
    const role = dec.role ?? "role";
    return dec.session ? `role ${role} (${dec.session})` : `role ${role}`;
  }
  if (dec.kind === "approval_channel") return "";
  if (dec.actor) return dec.actor;
  return dec.kind;
}

export function approvalDecisionKey(node: string, sessionId: string, generation: number, approvalRef: string): string {
  return JSON.stringify([node, sessionId, generation, approvalRef]);
}

export function choiceKey(node: string, sessionId: string, generation: number, choiceId: string): string {
  return `${node}:${sessionId}:${generation}:${choiceId}`;
}

export const NOT_WRITTEN = "Nothing was sent to the session. You can try again with a new request.";

export function nativeSubmission(receipt: CommandReceipt): "not_written" | "unknown" | "admitted" {
  const result = receipt.executor as { receipt?: { submission?: unknown } } | undefined;
  const state = receipt.outcome === "admitted" && result?.receipt?.submission;
  return state === "not_written" || state === "unknown" ? state : "admitted";
}
