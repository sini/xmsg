import type { RosterStore } from "./projection.ts";
import type { CommandReceipt, ExecutorVerb, PreparedCommand } from "./protocol.ts";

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
    selector.generation === request.target.selector.generation;
}

export function reviewText(value: unknown): string {
  return (JSON.stringify(value, null, 2) ?? "").replace(/[\p{Cc}\p{Cf}\u2028\u2029]/gu, (char) =>
    char === "\n" ? "\n" : `\\u{${char.codePointAt(0)!.toString(16)}}`,
  );
}
