import type { RosterStore } from "./projection.ts";
import type { AttentionItem, EndpointEntry, ExecutorSessionRow, NodeView } from "./protocol.ts";

export function hostGroup(node: string): { key: string; label: string } {
  if (/^[a-z2-7]{16}$/.test(node)) return { key: `unknown:${node}`, label: "host unknown" };
  const [account, host, extra] = node.split(".");
  if (!host || extra !== undefined) return { key: `host:${node}`, label: node };
  const namespace = host === "genie" && account.startsWith("genie-");
  return namespace ? { key: "ns:genie", label: "ns:genie" } : { key: `host:${host}`, label: host };
}

interface TreeNode {
  node: NodeView;
  attention: AttentionItem["kind"][];
  endpoints: { entry: EndpointEntry; attention: AttentionItem["kind"][] }[];
  sessions: ExecutorSessionRow[];
}

interface Host {
  key: string;
  label: string;
  nodes: TreeNode[];
}

export function buildTree(store: RosterStore, viewer: boolean): Host[] {
  const hosts = new Map<string, Host>();
  const attention = new Map<string, AttentionItem["kind"][]>();
  for (const item of store.attention.values()) {
    const key = JSON.stringify([item.node, item.endpoint ?? null]);
    const kinds = attention.get(key) ?? [];
    kinds.push(item.kind);
    attention.set(key, kinds);
  }
  for (const node of [...store.nodes.values()].sort((a, b) => a.node.localeCompare(b.node))) {
    const group = hostGroup(node.node);
    let host = hosts.get(group.key);
    if (!host) {
      host = { ...group, nodes: [] };
      hosts.set(group.key, host);
    }
    host.nodes.push({
      node,
      attention: attention.get(JSON.stringify([node.node, null])) ?? [],
      endpoints: node.endpoints.map((entry) => ({
        entry,
        attention: attention.get(JSON.stringify([node.node, entry.descriptor.id])) ?? [],
      })),
      sessions: viewer || !store.capabilities.includes("executor") ? [] : store.executors.get(node.node)?.sessions ?? [],
    });
  }
  return [...hosts.values()].sort((a, b) => a.label.localeCompare(b.label) || a.key.localeCompare(b.key));
}

export function executorTargets(
  store: RosterStore, expanded: ReadonlySet<string>, hiddenHosts: ReadonlySet<string>,
  requests: boolean, limit: number,
): string[] {
  const targets = [...store.nodes.values()].filter((node) =>
    node.status !== "removed_retained" && !node.history_hidden &&
    !store.executorRejections.has(node.node) &&
    (requests || (expanded.has(node.node) && !hiddenHosts.has(hostGroup(node.node).key)))
  ).map((node) => node.node);
  targets.sort((a, b) => Number(b === store.selectedNode) - Number(a === store.selectedNode) || a.localeCompare(b));
  // Fleet and attention are always live; reserve one slot for node detail.
  return targets.slice(0, Math.max(0, limit - 3));
}
