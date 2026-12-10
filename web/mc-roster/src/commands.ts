import type { RosterStore } from "./projection.ts";
import type { CommandReceipt, ExecutorSessionRow, ExecutorVerb, PreparedCommand } from "./protocol.ts";

export type ExecutorCommand =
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
    };

export type CommandState = {
  request: ExecutorCommand;
  requestId: string;
} & (
  | { stage: "preparing"; correlation: number }
  | { stage: "review"; prepared: PreparedCommand }
  | { stage: "committing"; correlation: number }
  | { stage: "receipt"; receipt: CommandReceipt }
  | { stage: "status"; message: string }
);

export interface LaunchDraft {
  team: string;
  base: string;
  brief: string;
}

export function executorCommandEnabled(store: RosterStore, node: string, verb: ExecutorVerb): boolean {
  const subscription = store.selectedExecutorSub && store.subs.get(store.selectedExecutorSub);
  const view = store.executors.get(node);
  return Boolean(
    store.wsOpen && store.selectedNode === node && subscription &&
    subscription.node === node && subscription.active && subscription.synced &&
    store.capabilities.includes("executor") && store.capabilities.includes("commands") &&
    view?.available.state === "ok" && view.commands?.includes(verb),
  );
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
  return selector.session_id === request.target.selector.session_id &&
    selector.generation === request.target.selector.generation &&
    (request.verb !== "interrupt" || selector.turn_id === request.target.selector.turn_id);
}

const ENDED_STATES = ["stopped", "closed", "failed"];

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
