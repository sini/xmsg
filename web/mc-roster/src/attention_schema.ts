// Generated from proto/xmsg/attention/v1/attention.proto by web/mc-roster/build.mjs. Do not edit by hand.

export const ATTENTION_KIND_LIST = [
  "blocked_input",
  "blocked_permission",
  "node_stale",
  "node_unreachable",
  "node_denied",
  "coverage_gap",
  "no_listener",
  "tools_denied",
] as const;

export const ATTENTION_CAPABILITIES = [
  "attention_no_listener",
  "attention_tools_denied",
] as const;

export type KnownAttentionKind = (typeof ATTENTION_KIND_LIST)[number];

export const ATTENTION_DETAIL_KEY_LIST = [
  "reason",
  "unknown_loss",
  "delivery",
  "label",
  "message_id",
  "sender",
] as const;
