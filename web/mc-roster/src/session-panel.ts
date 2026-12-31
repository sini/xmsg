import type { RosterStore } from "./projection.ts";

export type TreeSelection =
  | { kind: "node"; key: string }
  | { kind: "endpoint"; key: string; id: string }
  | { kind: "executor"; key: string; id: string; generation: number };

export function endpointSelection(node: string, id: string): TreeSelection {
  return { kind: "endpoint", key: JSON.stringify(["endpoint", node, id]), id };
}

export function advertisedEndpoint(store: RosterStore, nodeName: string, id: string): boolean {
  const node = store.nodes.get(nodeName);
  return !!node && !node.history_hidden && node.status !== "removed_retained" && node.status !== "denied" &&
    node.endpoints.some((entry) => entry.descriptor.id === id);
}

export function executorSelection(node: string, id: string, generation: number): TreeSelection {
  return { kind: "executor", key: JSON.stringify(["executor", node, id, generation]), id, generation };
}

export function sessionPanel(store: RosterStore, nodeName: string, selection: TreeSelection, viewer: boolean) {
  const node = store.nodes.get(nodeName);
  if (!node || node.history_hidden || node.status === "removed_retained" || node.status === "denied" || selection.kind === "node") return null;

  const view = !viewer && store.capabilities.includes("executor") ? store.executors.get(nodeName) : undefined;
  const executor = selection.kind === "executor" && view?.available.state !== "refused"
    ? view?.sessions.find((row) => row.session_id === selection.id && row.generation === selection.generation)
    : undefined;
  const address = selection.kind === "endpoint" ? selection.id : executor?.address;
  const endpoint = address ? node.endpoints.find((entry) => entry.descriptor.id === address) : undefined;
  if (selection.kind === "endpoint" ? !endpoint : !executor) return null;

  const requests = address ? [...store.attention.values()].filter((item) =>
    item.node === nodeName && item.endpoint === address &&
    (item.kind === "blocked_input" || item.kind === "blocked_permission" || item.kind === "tools_denied")) : [];
  const exchanges = !viewer && address
    ? node.exchanges.filter(({ event }) => event.from === address || event.to === address)
    : [];
  return {
    endpoint, executor, address, requests, exchanges,
    executorLive: view?.available.state === "ok",
    approval: executor?.attention.state === "awaiting_approval" ? executor.attention.pending_approval : undefined,
  };
}

export function existingPaneUnavailableReason(opts: {
  executorLive: boolean;
  hasPaneNode: boolean;
  policyEnabled?: boolean;
  hasToggle: boolean;
}): string | undefined {
  if (!opts.hasPaneNode) {
    return "This host has no executor configured.";
  }
  if (!opts.executorLive) {
    return "Executor on this host is unavailable or unreachable.";
  }
  if (opts.policyEnabled === false) {
    return "Pane view is switched off for this session.";
  }
  if (!opts.hasToggle) {
    return "Pane access is not advertised for this node.";
  }
  return undefined;
}

export function paneErrorReason(code: string, denied: boolean, reason?: string): string {
  switch (reason) {
    case "list_socket_unconfigured":
      return "This host has no daemon list_socket configured.";
    case "switched_off":
      return "Pane view is switched off for this session.";
    case "no_live_process":
      return "Session has no live process recorded.";
    case "shared_process":
      return "Refused: this process is shared across multiple sessions.";
    case "not_found":
      return "Session is not running in any herdr pane on this host.";
    case "search_incomplete":
      return "Could not search every pane.";
    case "timed_out":
      return "Pane search timed out (unavailable).";
    case "daemon_unavailable":
      return "Daemon session list is unavailable.";
    case "rate_limited":
      return "Pane refresh rate limit reached; try again shortly.";
    case "unsupported":
      return "Pane view is not supported for this session.";
    case "unavailable":
      return "Pane unavailable.";
  }
  if (code === "unavailable") {
    return "Pane search timed out (unavailable).";
  }
  if (denied) {
    return "Not available for this session (switched off or shared process).";
  }
  return "Pane unavailable.";
}

export function existingStopRefusalReason(reason?: string | null): string {
  switch (reason) {
    case "switched_off":
      return "Refused: existing-pane control is switched off for this session.";
    case "shared_process":
      return "Refused: this process is shared across multiple sessions (not available for shared Codex).";
    case "no_live_process":
      return "Refused: session has no live process recorded.";
    case "not_in_pane":
      return "Refused: agent process is not running in the matched herdr pane.";
    case "ambiguous_pane":
      return "Refused: agent process matched more than one herdr pane.";
    case "search_timeout":
      return "Refused: herdr pane search timed out.";
    case "search_incomplete":
      return "Refused: could not search every herdr pane.";
    case "confirmation_expired":
      return "Refused: confirmation expired; request Stop again.";
    case "confirmation_mismatch":
      return "Refused: confirmation did not match the live process.";
    case "confirmation_reused":
      return "Refused: confirmation was already used.";
    case "identity_changed":
      return "Refused: process identity changed before signaling.";
    default:
      return "Refused: stop could not be completed.";
  }
}

export function existingStopConfirmReason(reason?: string | null, paneWillClose?: boolean): string {
  if (paneWillClose || reason === "pane_will_close") {
    return "Stopping this process will close the herdr pane.";
  }
  if (reason === "work_in_progress") {
    return "Work is in progress in this session. Confirm to stop the agent.";
  }
  return "Activity state is unknown. Treat as work in progress and confirm to stop.";
}

export interface ExistingPanePolicyState {
  key: string;
  node: string;
  session_id: string;
  enabled: boolean;
  all_enabled: boolean;
  session_override: string | null;
  unlocked_by: string | null;
}

export function mergeExistingPanePolicy(
  current: ExistingPanePolicyState | null,
  target: { key: string; node: string; session_id: string } | null,
  msg: {
    node: string;
    session_id: string | null;
    enabled: boolean;
    all_enabled: boolean;
    session_override: string | null;
    unlocked_by: string | null;
  },
): { policy: ExistingPanePolicyState | null; refetchSession: boolean } {
  if (!target || target.node !== msg.node) {
    return { policy: current, refetchSession: false };
  }
  if (msg.session_id === null) {
    return { policy: null, refetchSession: true };
  }
  if (msg.session_id !== target.session_id) {
    return { policy: current, refetchSession: false };
  }
  return {
    policy: {
      key: target.key,
      node: msg.node,
      session_id: target.session_id,
      enabled: msg.enabled,
      all_enabled: msg.all_enabled,
      session_override: msg.session_override,
      unlocked_by: msg.unlocked_by,
    },
    refetchSession: false,
  };
}

export function recordExistingPolicyError(
  flight: { id: number; key: string; kind: "get" | "set" },
  requestKey: string | null,
  code: string,
  now: number,
): { requestKey: string | null; retryAt: number | null; error: string } {
  if (flight.kind === "get") {
    return {
      requestKey: requestKey === flight.key ? null : requestKey,
      retryAt: requestKey === flight.key ? now + 2000 : null,
      error: "Could not load pane setting; retrying.",
    };
  }
  return {
    requestKey,
    retryAt: null,
    error: code === "rate_limited"
      ? "Could not update pane setting (rate limited or override limit reached)."
      : "Could not update pane setting.",
  };
}
