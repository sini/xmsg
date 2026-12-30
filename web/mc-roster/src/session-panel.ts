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
  if (!opts.executorLive || !opts.hasPaneNode) {
    return "This host has no executor configured.";
  }
  if (opts.policyEnabled === false) {
    return "Pane view is switched off for this session.";
  }
  if (!opts.hasToggle) {
    return "Pane access is not advertised for this node.";
  }
  return undefined;
}

export function paneErrorReason(code: string, denied: boolean): string {
  if (code === "unavailable") {
    return "Pane search timed out (unavailable).";
  }
  if (denied) {
    return "Not available for this session (switched off or shared codex app-server).";
  }
  return "Pane unavailable.";
}
