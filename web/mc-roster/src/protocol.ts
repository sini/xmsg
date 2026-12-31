// Strict xmsg.mission-control.v1 JSON decoder and §2.5.1 validator.
// Zero external dependencies; bounds depth and strings, with separate text payload limits,
// no duplicate object keys, closed enums (except descriptor.harness), and
// no unknown fields at any level.

export const DEFAULT_MAX_SERVER_MESSAGE_BYTES = 262_144;
export const DEFAULT_SNAPSHOT_MAX_BYTES = 4 * 1024 * 1024;
export const MAX_JSON_DEPTH = 16;
export const MAX_STRING_BYTES = 4096;
const MAX_MESSAGE_TEXT_BYTES = 16 * 1024;
const MAX_PANE_FRAME_BYTES = 32 * 1024;
export const SUB_RE = /^[a-z0-9_-]{1,32}$/;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { ignoreBOM: true });

import { ATTENTION_CAPABILITIES, ATTENTION_DETAIL_KEY_LIST, ATTENTION_KIND_LIST, type KnownAttentionKind } from "./attention_schema.ts";

export class DecodeError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "DecodeError";
  }
}

export function utf8ByteLength(s: string): number {
  return textEncoder.encode(s).length;
}

// Strict recursive-descent JSON parser enforcing:
// - depth <= MAX_JSON_DEPTH (16)
// - string UTF-8 length <= MAX_STRING_BYTES (4096)
// - no duplicate object keys
// - finite safe integers for integer fields (checked by schema)
export function parseStrictJson(raw: string): unknown {
  return parseBoundedJson(raw);
}

function parseBoundedJson(raw: string, longTextOwners?: Set<object>): unknown {
  let pos = 0;
  const len = raw.length;

  function skipWs(): void {
    while (pos < len) {
      const c = raw.charCodeAt(pos);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) {
        pos++;
      } else {
        break;
      }
    }
  }

  function parseValue(depth: number, textPayload = false): unknown {
    skipWs();
    if (pos >= len) throw new DecodeError("unexpected end of JSON");
    const c = raw.charCodeAt(pos);
    if (c === 0x7b) return parseObject(depth + 1); // '{'
    if (c === 0x5b) return parseArray(depth + 1); // '['
    if (c === 0x22) return parseString(textPayload); // '"'
    if (c === 0x74) return parseLiteral("true", true);
    if (c === 0x66) return parseLiteral("false", false);
    if (c === 0x6e) return parseLiteral("null", null);
    if (c === 0x2d || (c >= 0x30 && c <= 0x39)) return parseNumber();
    throw new DecodeError(`unexpected character at ${pos}`);
  }

  function parseLiteral<T>(lit: string, val: T): T {
    if (raw.startsWith(lit, pos)) {
      pos += lit.length;
      return val;
    }
    throw new DecodeError(`expected ${lit} at ${pos}`);
  }

  function parseString(textPayload = false): string {
    if (raw.charCodeAt(pos) !== 0x22) throw new DecodeError("expected string");
    const start = pos;
    pos++;
    let hasEscape = false;
    while (pos < len) {
      const c = raw.charCodeAt(pos);
      if (c === 0x22) {
        pos++;
        const slice = raw.slice(start, pos);
        const val = hasEscape ? (JSON.parse(slice) as string) : slice.slice(1, -1);
        if (!textPayload && utf8ByteLength(val) > MAX_STRING_BYTES) {
          throw new DecodeError(`string exceeds ${MAX_STRING_BYTES} bytes`);
        }
        return val;
      }
      if (c === 0x5c) {
        hasEscape = true;
        pos += 2;
        continue;
      }
      if (c < 0x20) {
        throw new DecodeError("unescaped control char in string");
      }
      pos++;
    }
    throw new DecodeError("unterminated string");
  }

  function parseNumber(): number {
    const start = pos;
    if (raw.charCodeAt(pos) === 0x2d) pos++;
    if (pos >= len) throw new DecodeError("invalid number");
    if (raw.charCodeAt(pos) === 0x30) {
      pos++;
    } else if (raw.charCodeAt(pos) >= 0x31 && raw.charCodeAt(pos) <= 0x39) {
      while (pos < len && raw.charCodeAt(pos) >= 0x30 && raw.charCodeAt(pos) <= 0x39) pos++;
    } else {
      throw new DecodeError("invalid number");
    }
    if (pos < len && raw.charCodeAt(pos) === 0x2e) {
      pos++;
      if (pos >= len || raw.charCodeAt(pos) < 0x30 || raw.charCodeAt(pos) > 0x39) {
        throw new DecodeError("invalid fraction");
      }
      while (pos < len && raw.charCodeAt(pos) >= 0x30 && raw.charCodeAt(pos) <= 0x39) pos++;
    }
    if (pos < len && (raw.charCodeAt(pos) === 0x65 || raw.charCodeAt(pos) === 0x45)) {
      pos++;
      if (pos < len && (raw.charCodeAt(pos) === 0x2b || raw.charCodeAt(pos) === 0x2d)) pos++;
      if (pos >= len || raw.charCodeAt(pos) < 0x30 || raw.charCodeAt(pos) > 0x39) {
        throw new DecodeError("invalid exponent");
      }
      while (pos < len && raw.charCodeAt(pos) >= 0x30 && raw.charCodeAt(pos) <= 0x39) pos++;
    }
    const num = Number(raw.slice(start, pos));
    if (!Number.isFinite(num)) throw new DecodeError("non-finite number");
    return num;
  }

  function parseArray(depth: number): unknown[] {
    if (depth > MAX_JSON_DEPTH) throw new DecodeError(`JSON depth exceeds ${MAX_JSON_DEPTH}`);
    pos++; // '['
    skipWs();
    const out: unknown[] = [];
    if (pos < len && raw.charCodeAt(pos) === 0x5d) {
      pos++;
      return out;
    }
    while (true) {
      out.push(parseValue(depth));
      skipWs();
      if (pos >= len) throw new DecodeError("unterminated array");
      const c = raw.charCodeAt(pos);
      if (c === 0x5d) {
        pos++;
        return out;
      }
      if (c !== 0x2c) throw new DecodeError("expected ',' or ']'");
      pos++;
    }
  }

  function parseObject(depth: number): Record<string, unknown> {
    if (depth > MAX_JSON_DEPTH) throw new DecodeError(`JSON depth exceeds ${MAX_JSON_DEPTH}`);
    pos++; // '{'
    skipWs();
    const out: Record<string, unknown> = Object.create(null);
    const seen = new Set<string>();
    if (pos < len && raw.charCodeAt(pos) === 0x7d) {
      pos++;
      return out;
    }
    while (true) {
      skipWs();
      const key = parseString();
      if (seen.has(key)) throw new DecodeError(`duplicate object key: ${key}`);
      seen.add(key);
      skipWs();
      if (pos >= len || raw.charCodeAt(pos) !== 0x3a) throw new DecodeError("expected ':'");
      pos++;
      const textPayload = longTextOwners !== undefined && key === "text";
      const val = parseValue(depth, textPayload);
      if (textPayload && typeof val === "string" && utf8ByteLength(val) > MAX_STRING_BYTES) {
        longTextOwners?.add(out);
      }
      Object.defineProperty(out, key, { value: val, enumerable: true, configurable: true, writable: true });
      skipWs();
      if (pos >= len) throw new DecodeError("unterminated object");
      const c = raw.charCodeAt(pos);
      if (c === 0x7d) {
        pos++;
        return out;
      }
      if (c !== 0x2c) throw new DecodeError("expected ',' or '}'");
      pos++;
    }
  }

  const root = parseValue(0);
  skipWs();
  if (pos !== len) throw new DecodeError("trailing data after JSON");
  return root;
}

const NODE_STATUS = new Set([
  "loading",
  "pending_revalidation",
  "healthy",
  "stale",
  "denied",
  "unsupported_outbound_only",
  "unsupported_transport",
  "storage_full",
  "removed_retained",
]);
const DELIVERY = new Set(["live", "delayed"]);
const ACTIVITY_AUTHORITY = new Set(["disabled", "complete", "incomplete"]);
const ACTIVITY_STATE = new Set(["idle", "working", "blocked", "unknown"]);
const ACTIVITY_BLOCK = new Set(["input", "permission"]);
const ACTIVITY_REASON = new Set([
  "background",
  "scheduled_wake",
  "aged",
  "restarted",
  "contradictory",
  "unverified",
  "evidence_lost",
  "registry_unavailable",
  "unreported",
  "incarnation_ended",
]);
// Export enums carried unchanged inside descriptor, event and source_gaps (§2.5.4): these sets
// are the collector's serde vocabulary, checked against the Rust variants by
// src/mission_control/tests.rs.
const ENDPOINT_KIND = new Set(["instance", "subagent", "service", "unknown"]);
const REG_STATE = new Set(["registered", "released", "seen", "unknown"]);
const EVENT_KIND = new Set([
  "message_recorded",
  "recipient_resolved",
  "arrival",
  "outcome_changed",
  "reply_recorded",
  "reply_push_outcome_changed",
  "record_removed",
  "record_transferred",
  "activity_changed",
  "gap",
  "unknown",
]);
const AVAILABILITY = new Set(["not_recorded", "retained_at_capture"]);
const OUTCOME = new Set([
  "delivered",
  "queued",
  "pending",
  "failed",
  "done",
  "accepted",
  "relayed",
  "stored",
  "pushed",
  "push_failed",
  "sender_gone",
  "expired",
  "unknown",
]);
const GAP_REASON = new Set([
  "epoch_changed",
  "cursor_ahead",
  "cursor_evicted",
  "queue_loss",
  "sequence_gap",
  "writer_restart",
  "writer_unavailable",
  "scope_changed",
  "policy_filtered",
  "source_filtered",
  "expired",
  "capture_unavailable",
  "capture_overflow",
  "outbound",
  "queue_transfer",
  "unknown",
]);
const STREAM_GAP_REASON = new Set([
  "cursor_invalid",
  "cursor_expired",
  "epoch_changed",
  "scope_changed",
  "slow_consumer",
  "coalesced",
  "generation_changed",
]);
const ATTENTION_KIND: Set<string> = new Set(ATTENTION_KIND_LIST);
const ERROR_CODE = new Set([
  "ambiguous", "not_found", "no_listener",
  "bad_message",
  "unsupported_type",
  "unsupported",
  "version_mismatch",
  "capability_unavailable",
  "not_found_or_denied", "capture_disabled", "stale_cursor",
  "live_stale_witness", "live_denied", "live_replacement", "live_no_witness", "live_busy", "live_timeout",
  "live_connect", "live_source_response", "live_authority_unavailable", "live_audit_unavailable",
  "duplicate_sub",
  "too_many_subscriptions",
  "rate_limited",
  "lease_expired",
  "revoked",
  "policy_changed",
  "unauthenticated",
  "forbidden",
  "unavailable",
  "deferred",
  "internal",
]);
const EXECUTOR_VERBS = new Set(["dispatch", "stop", "interrupt", "replace", "choose", "decide", "compact"]);
const INTERRUPT_STATES = new Set(["requested", "protocol_cancelled", "turn_finished", "stop_unqualified", "prompt_failed", "transport_lost", "replaced"] as const);
const COMMAND_OUTCOMES = new Set(["admitted", "refused", "effect_unknown", "held"]);
const COMMAND_TRANSPORT_PHASES = new Set(["connecting", "sent"]);
const CAPABILITIES = new Set(["label_manage_v2", ...ATTENTION_CAPABILITIES, "observe", "activity", "executor", "commands", "approval_review_detail_v1", "decision_decider_v1", "send", "send_attribution", "destination_receipts", "history_watch", "read_continuity", "session_history_v1", "decision_history_v1", "reply_transport_ids", "live_view", "pane_view", "transcript", "harness_transcript", "harness_transcript_tail", "endpoint_transcript_page", "endpoint_session_metadata", "endpoint_custom_title", "harness_live_history", "harness_live_claude", "harness_live_timestamps", "harness_live", "harness_live_errors", "harness_live_lane", "message_body", "text_batch", "body_capture_reasons", "recipient_body"]);
const LIVE_KINDS = new Set(["message", "user", "tool", "permission", "turn", "status", "unsupported"]);
const LIVE_AVAILABLE_RE = /^[a-z_]{1,64}$/;

function asObject(v: unknown, ctx: string, allowed: Set<string>): Record<string, unknown> {
  if (typeof v !== "object" || v === null || Array.isArray(v)) {
    throw new DecodeError(`${ctx}: expected object`);
  }
  const obj = v as Record<string, unknown>;
  for (const k of Object.keys(obj)) {
    if (!allowed.has(k)) throw new DecodeError(`${ctx}: unknown field '${k}'`);
  }
  return obj;
}

function asString(v: unknown, ctx: string): string {
  if (typeof v !== "string") throw new DecodeError(`${ctx}: expected string`);
  return v;
}

function asBool(v: unknown, ctx: string): boolean {
  if (typeof v !== "boolean") throw new DecodeError(`${ctx}: expected boolean`);
  return v;
}

function asInt(v: unknown, ctx: string, min = Number.MIN_SAFE_INTEGER, max = Number.MAX_SAFE_INTEGER): number {
  if (typeof v !== "number" || !Number.isSafeInteger(v) || v < min || v > max) {
    throw new DecodeError(`${ctx}: invalid integer`);
  }
  return v;
}

function boundedMessageText(value: unknown, ctx: string): { text: string; truncated: boolean } {
  const text = asString(value, `${ctx}.text`);
  const bytes = textEncoder.encode(text);
  if (bytes.length <= MAX_MESSAGE_TEXT_BYTES) return { text, truncated: false };
  let end = MAX_MESSAGE_TEXT_BYTES;
  while ((bytes[end] & 0xc0) === 0x80) end--;
  return { text: textDecoder.decode(bytes.subarray(0, end)), truncated: true };
}

function decodeReply(raw: unknown, ctx: string): TranscriptReply {
  const item = asObject(raw, ctx, new Set(["seq", "message_id", "created_at", "replier_session_id", "text", "truncated"]));
  const { text, truncated } = boundedMessageText(item.text, ctx);
  return {
    seq: asInt(item.seq, `${ctx}.seq`, 0),
    message_id: asString(item.message_id, `${ctx}.message_id`),
    created_at: asInt(item.created_at, `${ctx}.created_at`, 0),
    replier_session_id: asString(item.replier_session_id, `${ctx}.replier_session_id`),
    text,
    truncated: asBool(item.truncated, `${ctx}.truncated`) || truncated,
  };
}

function decodeBody(raw: unknown, ctx: string): MessageBodyText {
  const b = asObject(raw, ctx, new Set(["created_at", "text", "truncated"]));
  const { text, truncated } = boundedMessageText(b.text, ctx);
  return {
    created_at: asInt(b.created_at, `${ctx}.created_at`, 0),
    text,
    truncated: asBool(b.truncated, `${ctx}.truncated`) || truncated,
  };
}

function asEnum<T extends string>(v: unknown, set: Set<string>, ctx: string): T {
  const s = asString(v, ctx);
  if (!set.has(s)) throw new DecodeError(`${ctx}: invalid enum '${s}'`);
  return s as T;
}

function asArray(v: unknown, ctx: string): unknown[] {
  if (!Array.isArray(v)) throw new DecodeError(`${ctx}: expected array`);
  return v;
}

export interface SessionContext {
  repo?: string;
  branch?: string;
  worktree?: string;
  task?: string;
  pr?: string;
  updated_at: number;
  generation: number;
  stale: boolean;
}

export interface ActivityDescriptor {
  state: "idle" | "working" | "blocked" | "unknown";
  block?: "input" | "permission";
  reason?: string;
  state_epoch: string;
  incarnation: number;
  revision: number;
  changed_at: number;
  fresh_at: number;
}

export interface EndpointDescriptor {
  id: string;
  node: string;
  kind: "instance" | "subagent" | "service" | "unknown";
  harness: string;
  transcript_page?: "page_v1" | "unavailable";
  state: "registered" | "released" | "seen" | "unknown";
  source_at?: number;
  label?: string;
  label_source?: "owner" | "launch" | "self" | "copy" | "cwd" | "legacy";
  label_revision?: number;
  label_shadowed?: boolean;
  label_witness?: string;
  custom_title?: string;
  summary_title?: string;
  model?: string;
  effort?: string;
  terminal?: string;
  started_at?: number;
  last_active_at?: number;
  context?: SessionContext;
  activity?: ActivityDescriptor;
}

export interface EndpointEntry {
  descriptor: EndpointDescriptor;
  activity?: ActivityDescriptor;
  activity_stale?: boolean;
}

export interface RecipientReceipt {
  sender: string;
  recipient: string;
  state_epoch: string;
  incarnation: number;
}

function decodeRecipientReceipt(value: unknown): RecipientReceipt {
  const o = asObject(value, "receipt", new Set(["sender", "recipient", "state_epoch", "incarnation"]));
  return {
    sender: asString(o.sender, "receipt.sender"),
    recipient: asString(o.recipient, "receipt.recipient"),
    state_epoch: asString(o.state_epoch, "receipt.state_epoch"),
    incarnation: asInt(o.incarnation, "receipt.incarnation", 1),
  };
}

export interface ExportEvent {
  sequence: number;
  source_at?: number;
  observed_at: number;
  persisted_at: number;
  kind: string;
  from?: string;
  to?: string;
  message_id?: string;
  reply_id?: number;
  thread_id?: string;
  outcome?: string;
  reason?: string;
  available: string;
  activity?: ActivityDescriptor;
  recipient_receipt?: RecipientReceipt;
  pushed_id?: string;
}

export interface ExportGap {
  reason: string;
  unknown_loss: boolean;
}

export interface NodeView {
  node: string;
  status: string;
  delivery: "live" | "delayed";
  last_success_at?: number;
  last_source_at?: number;
  via_hub?: string;
  history_hidden: boolean;
  last_activity_at?: number;
  activity_authority?: "disabled" | "complete" | "incomplete";
  endpoints: EndpointEntry[];
  endpoints_truncated: boolean;
  exchanges: { event: ExportEvent }[];
  source_gaps: ExportGap[];
}

export interface KnownAttentionItem {
  id: string;
  kind: KnownAttentionKind;
  node: string;
  endpoint?: string;
  since: number;
  detail: {
    reason?: string;
    unknown_loss?: boolean;
    delivery: "live" | "delayed";
    label?: string;
    message_id?: string;
    sender?: string;
  };
}

export interface UnsupportedAttentionItem {
  id: string;
  kind: "unsupported";
  raw_kind: string;
  node: string;
  endpoint?: string;
  since: number;
  detail: { delivery?: "live" | "delayed" };
}

export type AttentionItem = KnownAttentionItem | UnsupportedAttentionItem;

export type ExecutorAvailability =
  | { state: "ok" }
  | { state: "unreachable" }
  | { state: "refused"; code: string };

export interface ExecutorPendingAction {
  subject?: string;
  more: number;
  withheld?: boolean;
}

export interface ExecutorPendingApproval {
  tool_label: string;
  expires_at: number;
  approval_ref?: string;
  action?: ExecutorPendingAction;
}

export interface ExecutorAttentionBlock {
  reason: "owner_onboarding_required";
  screen: "theme" | "terms" | "login";
}

export interface ExecutorAttention {
  state: "working" | "awaiting_approval" | "turn_ended" | "context_exhausted" | "ended" | "unknown";
  stop_reason: string | null;
  not_supported: ("awaiting_answer" | "scheduled_wake")[];
  refused_permissions: number;
  pending_approval?: ExecutorPendingApproval;
  last_decision?: {
    approval_id: string;
    delivery?: string;
    decider?: { kind: string; actor?: string; role?: string; session?: string };
  };
  blocked?: ExecutorAttentionBlock | null;
  stall?: {
    reason: ExecutorStallReason;
    last_activity: number;
    notice_registration_refused?: boolean;
    notice_exhausted?: boolean;
  };
}

export type ExecutorStallReason =
  "provider_refusal" | "awaiting_approval" | "process_exit" | "idle_unfinished" | "awaiting_choice" | "unrecognized";
const STALL_REASONS = new Set([
  "provider_refusal", "awaiting_approval", "process_exit", "idle_unfinished", "awaiting_choice", "unrecognized",
] as const);
/** Requests-row labels. The executor wire maps any reason this build does not know to `unrecognized`. */
export const STALL_LABELS: Record<ExecutorStallReason, string> = {
  provider_refusal: "provider refusal",
  awaiting_approval: "needs approval",
  process_exit: "process exited",
  idle_unfinished: "idle with unfinished work",
  awaiting_choice: "needs a human: choice",
  unrecognized: "needs attention",
};

export type ExecutorBackend = "headless" | "tmux";

const STARTUP_FAILURE_CODES = new Set(["startup_timeout", "adapter_exited", "runtime_exited", "bootstrap_protocol_error"] as const);
const STARTUP_PHASES = new Set(["checking", "initialize", "session_new", "configure", "terminal_composer"] as const);

export interface ExecutorStartupFailure {
  code: typeof STARTUP_FAILURE_CODES extends Set<infer Code> ? Code : never;
  phase: (typeof STARTUP_PHASES extends Set<infer Phase> ? Phase : never) | null;
  exit_status: number | null;
}

export interface ExecutorSessionRow {
  compact?: { epoch: number; revision: string; approval_required: boolean };
  session_id: string;
  generation: number;
  team_id: string;
  harness: string;
  repo_identity: string;
  base_revision: string;
  state: "starting" | "working" | "awaiting_approval" | "background" | "unknown" | "stopped" | "closed" | "failed";
  attention: ExecutorAttention;
  ready: boolean;
  address: string | null;
  observed_at: number;
  backend?: ExecutorBackend;
  attach_command?: string;
  exit_code?: number;
  close_fallback?: "stop";
  pre_launch_failure?: string;
  startup_failure?: ExecutorStartupFailure;
  replacement?: unknown;
  turn_id?: string;
  interrupt?: ExecutorInterrupt;
  ready_for_work?: boolean;
  /** A parked typed choice, shown only to a record that may answer it: id, expiry, question count. */
  pending_choice?: { choice_id: string; expires_at: number; selects: number };
  /** The newest settled typed choice and what became of it. */
  last_choice?: { choice_id: string; state: string };
  /** The conversation the executor attests this row to, while it is exactly the node's current activity. */
  binding?: ExecutorBinding;
  context_occupancy?: ContextOccupancy;
}

export interface ContextOccupancy {
  used_tokens?: number;
  window_tokens?: number;
  used_ratio?: number;
  basis: "unknown" | "effective" | "advertised" | "codex_native_baseline";
  source: "none" | "claude_statusline" | "claude_sdk_context_usage" | "codex_token_usage" | "adapter";
  support: "supported" | "unsupported" | "unavailable_yet";
  unsupported_reason?: string;
  observed_at?: number;
  received_at?: number;
  stale: boolean;
  context_epoch?: number;
  native_used_ratio?: number;
  native_basis?: "unknown" | "effective" | "advertised" | "codex_native_baseline";
}

/** An attested executor row's conversation: endpoint id, state_epoch and activity incarnation. */
export interface ExecutorBinding {
  endpoint: string;
  state_epoch: string;
  incarnation: number;
}

/** A parked choice's live form, read on demand and never kept. Free-text properties are absent. */
export interface ChoiceForm {
  choice_id: string;
  expires_at: number;
  message: string;
  selects: {
    name: string;
    title: string | null;
    multi: boolean;
    required: boolean;
    options: { value: string; title: string }[];
  }[];
}

export type InterruptState = typeof INTERRUPT_STATES extends Set<infer State> ? State : never;

export interface ExecutorInterrupt {
  turn_id: string;
  state: InterruptState;
}

export interface ExecutorTemplateRow {
  team_id: string;
  harness: string;
  model: { provider: string; name: string };
  repo_identity: string;
  base_revision: string;
  profile_mode: string;
  backend?: ExecutorBackend;
  template_identity?: string;
  policy_revision?: string;
  profile_id?: string;
}

export type ExecutorVerb = "compact" | "dispatch" | "stop" | "interrupt" | "replace" | "choose" | "decide";

export interface ExecutorView {
  node: string;
  delivery: "live" | "delayed";
  observed_at: number;
  available: ExecutorAvailability;
  truncated: boolean;
  sessions: ExecutorSessionRow[];
  templates: ExecutorTemplateRow[];
  commands?: ExecutorVerb[];
  allow_unsafe_launch?: boolean;
}

export type ReviewDetail = {
  action: "execute" | "read" | "edit" | "delete" | "move" | "fetch";
  items: { kind: "command" | "location" | "destination"; withholding: "redacted" | "unavailable" }[];
  counts?: { total_items: number; omitted_items: number } | null;
};

function decodeReviewDetail(value: unknown): ReviewDetail {
  const detail = asObject(value, "review detail", new Set(["action", "items", "counts"]));
  const items = asArray(detail.items, "review items");
  if (items.length > 16 || (detail.counts != null && (
    !Number.isSafeInteger((detail.counts as ReviewDetail["counts"])?.total_items) ||
    !Number.isSafeInteger((detail.counts as ReviewDetail["counts"])?.omitted_items) ||
    ((detail.counts as NonNullable<ReviewDetail["counts"]>).omitted_items < 0) ||
    (detail.counts as NonNullable<ReviewDetail["counts"]>).total_items -
      (detail.counts as NonNullable<ReviewDetail["counts"]>).omitted_items !== items.length
  ))) throw new DecodeError("review bounds");
  for (const item of items) {
    const row = asObject(item, "review item", new Set(["kind", "withholding"]));
    if (!["command", "location", "destination"].includes(row.kind as string) ||
        !["redacted", "unavailable"].includes(row.withholding as string)) throw new DecodeError("review item");
  }
  if (!["execute", "read", "edit", "delete", "move", "fetch"].includes(detail.action as string)) {
    throw new DecodeError("review action");
  }
  if (detail.counts != null) asObject(detail.counts, "review counts", new Set(["total_items", "omitted_items"]));
  return detail as ReviewDetail;
}

export type PreparedCommand = {
  v: 1;
  type: "prepared";
  re: number;
  request_id: string;
  intent: string;
  expires_at: number;
  digest: string;
  review_detail?: ReviewDetail;
  presentation: {
    verb: ExecutorVerb | "send";
    node: string;
    /** A send's resolved conversation address and the activity pair it was bound to. */
    endpoint?: string;
    incarnation?: number;
    state_epoch?: string;
    selector: Record<string, unknown>;
    params: { name: string; value: unknown }[];
    template?: ExecutorTemplateRow;
    attention?: unknown;
  };
};

export interface LabelFailure {
  label: string;
  candidates: { address: string; label: string }[];
  disclosure_incomplete: boolean;
  continuation?: string;
}

export type LabelResult = { v: 1; type: "label_result"; id: number; request_id: string } & (
  | { status: "ok"; address: string; label: string; source: string; revision: number; changed: boolean; actor: string }
  | { status: "error"; error: string }
);

function labelFailure(frame: Record<string, unknown>): LabelFailure | undefined {
  if (frame.resolution_failure === undefined) return;
  const o = asObject(frame.resolution_failure, "resolution", new Set(["code","selector_kind","label","candidates","disclosure_incomplete","continuation"]));
  const label = asString(o.label, "label");
  const candidates = asArray(o.candidates, "candidates").map(raw => {
    const c = asObject(raw, "candidate", new Set(["address","label"]));
    if (c.label !== label) throw new DecodeError("candidate label");
    return { address: asString(c.address, "address"), label };
  });
  if (o.selector_kind !== "label" || o.code !== frame.code || (frame.type === "receipt" && frame.outcome !== "refused") ||
      candidates.length > 6 || candidates.some((c, i) => i > 0 && candidates[i - 1].address >= c.address)) throw new DecodeError("resolution");
  const disclosure_incomplete = asBool(o.disclosure_incomplete, "disclosure");
  const continuation = o.continuation === undefined ? undefined : asString(o.continuation, "continuation");
  return o.code === "ambiguous" ? { label, candidates, disclosure_incomplete, continuation } : undefined;
}

export type CommandReceipt = {
  resolution_failure?: LabelFailure;
  v: 1;
  type: "receipt";
  re?: number;
  request_id: string;
  receipt_id: string;
  outcome: "admitted" | "refused" | "effect_unknown" | "held";
  transport_phase?: "connecting" | "sent";
  code?: string;
  at: number;
  lookup?: boolean;
  executor?: unknown;
  /** An admitted send's message, as the daemon recorded it. */
  message?: { id: string; address: string; commit_id?: string; delivery?: string };
};

export interface LiveRow {
  cursor: number;
  kind: "message" | "user" | "tool" | "permission" | "turn" | "status" | "unsupported";
  text: string;
}

export interface TranscriptReply {
  seq: number;
  message_id: string;
  created_at: number;
  replier_session_id: string;
  text: string;
  truncated: boolean;
}

/**
 * One answer to a `text_batch` row: a body (no `seq`) or exactly reply `seq`, as text, `null` when
 * the node retains none, or the row's refusal `code`.
 */
export interface TextItem {
  v: 1;
  type: "text_item";
  re: number;
  node: string;
  message_id: string;
  seq?: number;
  body?: MessageBodyText | null;
  reply?: TranscriptReply | null;
  code?: string;
  receipt?: RecipientReceipt;
}

export interface MessageBodyText {
  created_at: number;
  text: string;
  truncated: boolean;
}

function marker(value: unknown) {
  if (value === undefined) return {};
  const c = asObject(value, "context_compacted", new Set(["executor", "marker_id", "previous_context_epoch", "context_epoch", "source_position", "observed_unix_ms", "cause"]));
  const e = asObject(c.executor, "executor", new Set(["node", "session_id", "generation"]));
  const epoch = asInt(c.context_epoch, "epoch", 2);
  const id = asString(c.marker_id, "marker");
  if (c.previous_context_epoch !== epoch - 1 || !/^[0-9a-f]{32}$/.test(id) ||
      !e.node || !e.session_id || (c.cause !== "manual" && c.cause !== "automatic")) throw new DecodeError("invalid compaction marker");
  asInt(c.source_position, "source_position", 1);
  asInt(c.observed_unix_ms, "observed_unix_ms", 1);
  return { marker: { epoch, id: JSON.stringify([asString(e.node, "node"), asString(e.session_id, "session"), asInt(e.generation, "generation", 1), id]) } };
}

export type HarnessText = { text: string; truncated: boolean };
export type HarnessEvent = (
  | { kind: "turn_started" | "turn_aborted" }
  | { kind: "turn_completed"; error?: boolean }
  | { kind: "message"; role: "user" | "assistant"; content: HarnessText; transport_id?: string; marker?: { epoch: number; id: string } }
  | { kind: "tool_call"; name: string; arguments: HarnessText }
  | { kind: "tool_result"; output: HarnessText }
) & { timestamp?: string };
export type HarnessLiveDisplay =
  | { kind: "turn_started" | "turn_aborted" }
  | { kind: "turn_completed"; error: boolean }
  | { kind: "message"; role: "user" | "assistant"; content: HarnessText; transport_id?: string; marker?: { epoch: number; id: string } };

export interface HarnessLiveRow {
  offset: number;
  timestamp?: string;
  display: HarnessLiveDisplay;
}

export interface HarnessLiveFrame {
  node: string;
  session: string;
  snapshot: boolean;
  page: { incarnation: string; watermark: number; rows: HarnessLiveRow[]; gap: boolean };
}

export interface HarnessPage {
  events: HarnessEvent[];
  ignored_records: number;
  oversized_records: number;
  malformed_records: number;
  earlier_window_omitted: boolean;
  incomplete_tail: boolean;
  newest_first?: boolean;
  next_cursor?: string;
}

function decodeHarnessTransportId(raw: unknown, label: string): string | undefined {
  if (raw === undefined) return undefined;
  const id = asString(raw, label);
  if (!id || id.length > 128 || !/^[\x21-\x7e]+$/.test(id)) {
    throw new DecodeError(`${label}: invalid transport identity`);
  }
  return id;
}

function decodeHarnessText(raw: unknown): HarnessText {
  const value = asObject(raw, "harness text", new Set(["text", "truncated"]));
  const text = asString(value.text, "harness text.text");
  if (utf8ByteLength(text) > 2048) throw new DecodeError("harness text exceeds limit");
  return { text, truncated: asBool(value.truncated, "harness text.truncated") };
}

function decodeHarnessLive(raw: unknown): HarnessLiveFrame {
  const frame = asObject(raw, "live harness frame", new Set(["v", "node", "session", "snapshot", "page"]));
  asInt(frame.v, "live harness frame.v", 1, 1);
  const p = asObject(frame.page, "live harness page", new Set(["incarnation", "watermark", "rows", "gap"]));
  const incarnation = asString(p.incarnation, "live harness incarnation");
  if (!/^[0-7][0-9A-HJKMNP-TV-Z]{25}$/.test(incarnation)) throw new DecodeError("invalid harness incarnation");
  const watermark = asInt(p.watermark, "live harness watermark", 0);
  const gap = asBool(p.gap, "live harness gap");
  const snapshot = asBool(frame.snapshot, "live harness snapshot");
  const rows = asArray(p.rows, "live harness rows");
  if (rows.length > 32 || (gap && (rows.length || snapshot))) throw new DecodeError("invalid harness live page");
  let previous: number | undefined;
  const decoded = rows.map((data): HarnessLiveRow => {
    const row = asObject(data, "live harness row", new Set(["offset", "display", "timestamp"]));
    const offset = asInt(row.offset, "live harness offset", 1, watermark);
    if (previous !== undefined && offset !== previous + 1) throw new DecodeError("unordered harness live rows");
    const timestamp = row.timestamp === undefined ? undefined : asString(row.timestamp, "live harness timestamp");
    if (timestamp !== undefined && (timestamp.length > 40 || !Number.isFinite(Date.parse(timestamp)))) {
      throw new DecodeError("invalid harness live timestamp");
    }
    previous = offset;
    const item = row.display as Record<string, unknown> | null;
    const kind = asString(item?.kind, "live harness kind");
    if (kind === "message") {
      const value = asObject(item, "live harness message", new Set(["kind", "role", "content", "transport_id", "context_compacted"]));
      const role = asEnum<"user" | "assistant">(value.role, new Set(["user", "assistant"]), "live harness role");
      const transport_id = decodeHarnessTransportId(value.transport_id, "live harness transport_id");
      return { offset, timestamp, display: { kind, role, ...marker(value.context_compacted), content: decodeHarnessText(value.content), ...(transport_id ? { transport_id } : {}) } };
    }
    if (kind === "turn_completed") {
      const value = asObject(item, "live harness completion", new Set(["kind", "error"]));
      return { offset, timestamp, display: { kind, error: asBool(value.error, "live harness error") } };
    }
    if (kind === "turn_aborted" || kind === "turn_started") {
      asObject(item, "live harness turn", new Set(["kind"]));
      return { offset, timestamp, display: { kind } };
    }
    throw new DecodeError("invalid live harness event");
  });
  if (snapshot && (previous ?? 0) !== watermark) throw new DecodeError("invalid harness snapshot watermark");
  return {
    node: asString(frame.node, "live harness node"), session: asString(frame.session, "live harness session"),
    snapshot, page: { incarnation, watermark, gap, rows: decoded },
  };
}

function decodeHarnessPage(raw: unknown): HarnessPage {
  const value = asObject(raw, "harness page", new Set([
    "events", "ignored_records", "oversized_records", "malformed_records",
    "earlier_window_omitted", "incomplete_tail", "next_cursor", "newest_first",
  ]));
  const events = asArray(value.events, "harness page.events");
  if (events.length > 64) throw new DecodeError("too many harness events");
  const next_cursor = value.next_cursor === undefined ? undefined
    : asString(value.next_cursor, "harness page.next_cursor");
  if (next_cursor !== undefined && !/^[a-f0-9]{32}$/.test(next_cursor)) {
    throw new DecodeError("invalid harness transcript cursor");
  }
  return {
    events: events.map((entry): HarnessEvent => {
      const o = entry as Record<string, unknown> | null;
      const kind = asString(o?.kind, "harness event.kind");
      const timestamp = o?.timestamp === undefined ? undefined
        : asString(o.timestamp, "harness event.timestamp");
      const fields = ["kind", "timestamp"];
      switch (kind) {
        case "turn_started": case "turn_aborted":
          asObject(o, "harness turn", new Set(fields));
          return { kind, timestamp };
        case "turn_completed": {
          const item = asObject(o, "completed harness turn", new Set([...fields, "error"]));
          const error = item.error === undefined ? undefined : asBool(item.error, "completed harness turn.error");
          return { kind, timestamp, error };
        }
        case "message": {
          const item = asObject(o, "harness message", new Set([...fields, "role", "content", "transport_id", "context_compacted"]));
          const role = asString(item.role, "harness message.role");
          if (role !== "user" && role !== "assistant") throw new DecodeError("invalid harness message role");
          const transport_id = decodeHarnessTransportId(item.transport_id, "harness message.transport_id");
          return { kind, timestamp, role, ...marker(item.context_compacted), content: decodeHarnessText(item.content), ...(transport_id ? { transport_id } : {}) };
        }
        case "tool_call": {
          const item = asObject(o, "harness tool call", new Set([...fields, "name", "arguments"]));
          const name = asString(item.name, "harness tool call.name");
          if (!/^[a-zA-Z0-9_.-]{1,128}$/.test(name)) throw new DecodeError("invalid harness tool name");
          return { kind, timestamp, name, arguments: decodeHarnessText(item.arguments) };
        }
        case "tool_result": {
          const item = asObject(o, "harness tool result", new Set([...fields, "output"]));
          return { kind, timestamp, output: decodeHarnessText(item.output) };
        }
        default: throw new DecodeError("invalid harness event");
      }
    }),
    ignored_records: asInt(value.ignored_records, "harness page.ignored_records", 0, 128),
    oversized_records: asInt(value.oversized_records, "harness page.oversized_records", 0, 128),
    malformed_records: asInt(value.malformed_records, "harness page.malformed_records", 0, 128),
    earlier_window_omitted: asBool(value.earlier_window_omitted, "harness page.earlier_window_omitted"),
    incomplete_tail: asBool(value.incomplete_tail, "harness page.incomplete_tail"),
    newest_first: value.newest_first === undefined ? undefined : asBool(value.newest_first, "harness page.newest_first"),
    next_cursor,
  };
}

export type RetainedReadScope =
  | { kind: "fleet" }
  | { kind: "node"; node: string }
  | { kind: "session"; node: string; endpoint: string };

export interface ReadContinuity {
  epoch: string;
  sources: { node: string; via_hub: string | null; origin: string | null }[];
  witnesses: { endpoint: string; state_epoch: string; incarnation: number }[];
  observe: RetainedReadScope[];
  body: RetainedReadScope[];
  reply: RetainedReadScope[];
}

function decodeReadContinuity(value: unknown): ReadContinuity {
  const obj = asObject(value, "actor.read_scope", new Set(["epoch", "sources", "witnesses", "observe", "body", "reply"]));
  const scopes = (raw: unknown): RetainedReadScope[] => {
    const list = asArray(raw, "read scope");
    if (list.length > 256) throw new DecodeError("read scope exceeds 256 entries");
    return list.map((value) => {
      const scope = asObject(value, "read scope entry", new Set(["kind", "node", "endpoint"]));
      if (scope.kind === "fleet" && scope.node === undefined && scope.endpoint === undefined) return { kind: "fleet" };
      if (scope.kind === "node" && scope.endpoint === undefined) return { kind: "node", node: asString(scope.node, "read scope node") };
      if (scope.kind === "session") return { kind: "session", node: asString(scope.node, "read scope node"), endpoint: asString(scope.endpoint, "read scope endpoint") };
      throw new DecodeError("invalid read scope");
    });
  };
  const src = asArray(obj.sources, "read scope sources");
  const witness = asArray(obj.witnesses, "read scope witnesses");
  if (src.length > 256 || witness.length > 256) throw new DecodeError("read proof exceeds 256 entries");
  const sources = src.map((raw) => {
    const entry = asObject(raw, "read source", new Set(["node", "via_hub", "origin"]));
    return {
      node: asString(entry.node, "read source node"),
      via_hub: entry.via_hub === null ? null : asString(entry.via_hub, "read source relay"),
      origin: entry.origin === null ? null : asString(entry.origin, "read source origin"),
    };
  });
  const witnesses = witness.map((raw) => {
    const entry = asObject(raw, "read witness", new Set(["endpoint", "state_epoch", "incarnation"]));
    return {
      endpoint: asString(entry.endpoint, "read witness endpoint"),
      state_epoch: asString(entry.state_epoch, "read witness epoch"),
      incarnation: asInt(entry.incarnation, "read witness incarnation", 1),
    };
  });
  return { epoch: asString(obj.epoch, "read scope epoch"), sources, witnesses,
    observe: scopes(obj.observe), body: scopes(obj.body), reply: scopes(obj.reply) };
}

export interface OutgoingAttribution {
  mine: boolean;
  actor?: { key: string; name: string };
  request_id?: string;
  state_epoch?: string;
  incarnation?: number;
}

function decodeOutgoing(value: unknown): OutgoingAttribution | undefined {
  if (value === undefined) return undefined;
  const raw = asObject(value, "outgoing", new Set(["mine", "actor", "request_id", "state_epoch", "incarnation"]));
  const mine = asBool(raw.mine, "outgoing.mine");
  const outgoing: OutgoingAttribution = { mine };
  if (raw.actor !== undefined) {
    const actor = asObject(raw.actor, "outgoing.actor", new Set(["key", "name"]));
    const key = asString(actor.key, "outgoing.actor.key");
    const name = asString(actor.name, "outgoing.actor.name");
    if (!/^[0-9a-f]{32}$/.test(key) || !name || utf8ByteLength(name) > 128) throw new DecodeError("invalid outgoing actor");
    outgoing.actor = { key, name };
  }
  if (raw.request_id !== undefined || raw.state_epoch !== undefined || raw.incarnation !== undefined) {
    if (!mine) throw new DecodeError("outgoing request binding is private");
    outgoing.request_id = asString(raw.request_id, "outgoing.request_id");
    outgoing.state_epoch = asString(raw.state_epoch, "outgoing.state_epoch");
    outgoing.incarnation = asInt(raw.incarnation, "outgoing.incarnation", 1);
  }
  return outgoing;
}

export interface ExistingStopChallenge {
  session_id: string;
  pid: number;
  start_time: string;
  expires_at: number;
  token: string;
  reason: string;
  pane_will_close: boolean;
}

export type ServerMessage =
  | LabelResult
  | {
      v: 1;
      type: "hello";
      re: number;
      protocol: 1;
      capabilities: string[];
      pane_view_node?: string;
      pane_view_nodes?: string[];
      connection: string;
      actor: { principal: string; display: string; class: string; send_alias?: string; send_scope?: string; read_scope?: ReadContinuity };
      lease_expires_at: number;
      server_at: number;
      limits: {
        max_client_message_bytes: number;
        max_server_message_bytes: number;
        max_json_depth: number;
        subscriptions_per_connection: number;
        tick_interval_ms: number;
      };
    }
  | { v: 1; type: "continuity_ready"; sub: string; read_scope: ReadContinuity | null }
  | { v: 1; type: "subscribed"; re: number; sub: string; mode: "snapshot" | "resume"; stream_epoch: string }
  | { v: 1; type: "unsubscribed"; re: number; sub: string }
  | {
      v: 1;
      type: "snapshot";
      sub: string;
      part: number;
      final: boolean;
      stream_epoch: string;
      cursor?: string;
      server_at: number;
      truncated?: boolean;
      nodes: NodeView[];
      attention?: AttentionItem[];
      executor?: ExecutorView;
    }
  | { v: 1; type: "event"; sub: string; seq: number; cursor: string; replayed?: boolean; at: number; delta: Record<string, unknown> }
  | { v: 1; type: "gap"; sub: string; reason: string; unknown_loss: boolean; reset: boolean }
  | PreparedCommand
  | CommandReceipt
  | { v: 1; type: "tick"; server_at: number }
  | { v: 1; type: "harness_transcript"; re: number; node: string; session: string; page: HarnessPage }
  | { v: 1; type: "harness_live"; re: number; sub: string; frame: HarnessLiveFrame }
  | { v: 1; type: "harness_live_end"; sub: string }
  | { v: 1; type: "pane_view"; re: number; node: string; session_id: string; generation: number; text: string; truncated: boolean }
  | { v: 1; type: "existing_pane_view"; re: number; node: string; session_id: string; text: string; truncated: boolean; unlocked_by: string }
  | { v: 1; type: "existing_pane_policy"; re: number; node: string; session_id: string | null; enabled: boolean; all_enabled: boolean; session_override: string | null; unlocked_by: string | null }
  | {
      v: 1;
      type: "existing_pane_stop_result";
      re: number;
      node: string;
      status: "stopped" | "confirm_required" | "refused" | "uncertain" | "pending" | "not_recorded";
      request_id: string;
      session_id: string;
      reason: string | null;
      pane_closed: boolean | null;
      confirm: ExistingStopChallenge | null;
    }
  | {
      v: 1;
      type: "choice_view";
      re: number;
      node: string;
      session_id: string;
      generation: number;
      turn_id: string;
      choice_id: string;
      outcome: "pending" | "closed" | "unavailable";
      code?: string;
      choice?: ChoiceForm;
    }
  | {
      v: 1;
      type: "live_rows";
      sub: string;
      generation: number;
      cursor: number;
      available: string;
      rows: LiveRow[];
    }
  | {
      v: 1;
      type: "history_page";
      watch?: string;
      update?: boolean;
      re: number;
      items: { kind: "exchange"; node: string; event: ExportEvent; outgoing?: OutgoingAttribution }[];
      before?: string;
      retained_from?: number;
      truncated: boolean;
    }
  | {
      v: 1;
      type: "transcript";
      re: number;
      node: string;
      message_id: string;
      replies: TranscriptReply[];
      has_more: boolean;
    }
  | { v: 1; type: "message_body"; re: number; node: string; message_id: string; body: MessageBodyText | null }
  | TextItem
  | { v: 1; type: "text_batch_done"; re: number }
  | { v: 1; type: "decision_history_page"; re: number; sources: unknown[] }
  | { v: 1; type: "error"; re?: number; code: string; reason?: string; fatal: boolean; resolution_failure?: LabelFailure };

export const EXISTING_PANE_REASONS = new Set([
  "list_socket_unconfigured",
  "switched_off",
  "no_live_process",
  "shared_process",
  "not_found",
  "search_incomplete",
  "timed_out",
  "daemon_unavailable",
  "rate_limited",
  "unsupported",
  "unavailable",
] as const);

const SESSION_CTX_KEYS = new Set(["repo", "branch", "worktree", "task", "pr", "updated_at", "generation", "stale"]);
const ACTIVITY_KEYS = new Set(["state", "block", "reason", "state_epoch", "incarnation", "revision", "changed_at", "fresh_at"]);
const DESCRIPTOR_STRINGS = ["label", "label_witness", "custom_title", "summary_title", "model", "effort", "terminal"] as const;
const DESCRIPTOR_KEYS = new Set(["label_revision", "label_source", "label_shadowed", "transcript_page", "id", "node", "kind", "harness", "state", "source_at", ...DESCRIPTOR_STRINGS, "started_at", "last_active_at", "context", "activity"]);
const ENDPOINT_ENTRY_KEYS = new Set(["descriptor", "activity", "activity_stale"]);
const EXPORT_EVENT_KEYS = new Set([
  "sequence",
  "source_at",
  "observed_at",
  "persisted_at",
  "kind",
  "from",
  "to",
  "message_id",
  "reply_id",
  "thread_id",
  "outcome",
  "reason",
  "available",
  "activity",
  "recipient_receipt", "pushed_id",
]);
const EXPORT_GAP_KEYS = new Set(["reason", "unknown_loss"]);
const NODE_VIEW_KEYS = new Set([
  "node",
  "status",
  "delivery",
  "last_success_at",
  "last_source_at",
  "via_hub",
  "history_hidden",
  "last_activity_at",
  "activity_authority",
  "endpoints",
  "endpoints_truncated",
  "exchanges",
  "source_gaps",
]);
const ATTENTION_KEYS = new Set(["id", "kind", "node", "endpoint", "since", "detail"]);
const ATTENTION_DETAIL_KEYS: Set<string> = new Set(ATTENTION_DETAIL_KEY_LIST);

function decodeSessionContext(v: unknown): SessionContext {
  const o = asObject(v, "context", SESSION_CTX_KEYS);
  const out: SessionContext = {
    updated_at: asInt(o.updated_at, "context.updated_at"),
    generation: asInt(o.generation, "context.generation", 0),
    stale: asBool(o.stale, "context.stale"),
  };
  if (o.repo !== undefined) out.repo = asString(o.repo, "context.repo");
  if (o.branch !== undefined) out.branch = asString(o.branch, "context.branch");
  if (o.worktree !== undefined) out.worktree = asString(o.worktree, "context.worktree");
  if (o.task !== undefined) out.task = asString(o.task, "context.task");
  if (o.pr !== undefined) out.pr = asString(o.pr, "context.pr");
  return out;
}

export function decodeActivity(v: unknown): ActivityDescriptor {
  const o = asObject(v, "activity", ACTIVITY_KEYS);
  const state = asEnum<ActivityDescriptor["state"]>(o.state, ACTIVITY_STATE, "activity.state");
  const out: ActivityDescriptor = {
    state,
    state_epoch: asString(o.state_epoch, "activity.state_epoch"),
    incarnation: asInt(o.incarnation, "activity.incarnation", 0),
    revision: asInt(o.revision, "activity.revision", 0),
    changed_at: asInt(o.changed_at, "activity.changed_at", 0),
    fresh_at: asInt(o.fresh_at, "activity.fresh_at", 0),
  };
  if (o.block !== undefined) {
    if (state !== "blocked") throw new DecodeError("activity.block only allowed when state=blocked");
    out.block = asEnum<"input" | "permission">(o.block, ACTIVITY_BLOCK, "activity.block");
  } else if (state === "blocked") {
    throw new DecodeError("activity.block required when state=blocked");
  }
  if (o.reason !== undefined) {
    out.reason = asEnum<string>(o.reason, ACTIVITY_REASON, "activity.reason");
  }
  return out;
}

export function decodeDescriptor(v: unknown): EndpointDescriptor {
  const o = asObject(v, "descriptor", DESCRIPTOR_KEYS);
  const out: EndpointDescriptor = {
    id: asString(o.id, "descriptor.id"),
    node: asString(o.node, "descriptor.node"),
    kind: asEnum(o.kind, ENDPOINT_KIND, "descriptor.kind"),
    // descriptor.harness is an open string, exempt from closed-enum rule.
    harness: asString(o.harness, "descriptor.harness"),
    state: asEnum(o.state, REG_STATE, "descriptor.state"),
  };
  if (o.transcript_page !== undefined) {
    if (o.transcript_page !== "page_v1" && o.transcript_page !== "unavailable") {
      throw new DecodeError("descriptor.transcript_page: invalid capability");
    }
    out.transcript_page = o.transcript_page;
  }
  if (o.source_at !== undefined) out.source_at = asInt(o.source_at, "descriptor.source_at", 0);
  for (const key of DESCRIPTOR_STRINGS) {
    if (o[key] !== undefined) out[key] = asString(o[key], `descriptor.${key}`);
  }
  if (o.label_source !== undefined) out.label_source = asEnum(o.label_source, new Set(["owner","launch","self","copy","cwd","legacy"]), "label_source");
  if (o.label_revision !== undefined) out.label_revision = asInt(o.label_revision, "label_revision", 0);
  if (o.label_shadowed !== undefined) out.label_shadowed = asBool(o.label_shadowed, "label_shadowed");
  if (o.started_at !== undefined) out.started_at = asInt(o.started_at, "descriptor.started_at", 0);
  if (o.last_active_at !== undefined) out.last_active_at = asInt(o.last_active_at, "descriptor.last_active_at", 0);
  if (o.context !== undefined) out.context = decodeSessionContext(o.context);
  if (o.activity !== undefined) out.activity = decodeActivity(o.activity);
  return out;
}

function decodeEndpointEntry(v: unknown): EndpointEntry {
  const o = asObject(v, "endpoint", ENDPOINT_ENTRY_KEYS);
  const out: EndpointEntry = { descriptor: decodeDescriptor(o.descriptor) };
  if (o.activity !== undefined) out.activity = decodeActivity(o.activity);
  if (o.activity_stale !== undefined) out.activity_stale = asBool(o.activity_stale, "endpoint.activity_stale");
  return out;
}

export function decodeExportEvent(v: unknown): ExportEvent {
  const o = asObject(v, "event", EXPORT_EVENT_KEYS);
  const out: ExportEvent = {
    sequence: asInt(o.sequence, "event.sequence", 0),
    observed_at: asInt(o.observed_at, "event.observed_at", 0),
    persisted_at: asInt(o.persisted_at, "event.persisted_at", 0),
    kind: asEnum(o.kind, EVENT_KIND, "event.kind"),
    available: asEnum(o.available, AVAILABILITY, "event.available"),
  };
  if (o.source_at !== undefined) out.source_at = asInt(o.source_at, "event.source_at", 0);
  if (o.from !== undefined) out.from = asString(o.from, "event.from");
  if (o.to !== undefined) out.to = asString(o.to, "event.to");
  if (o.message_id !== undefined) out.message_id = asString(o.message_id, "event.message_id");
  if (o.reply_id !== undefined) out.reply_id = asInt(o.reply_id, "event.reply_id");
  if (o.thread_id !== undefined) out.thread_id = asString(o.thread_id, "event.thread_id");
  if (o.outcome !== undefined) out.outcome = asEnum(o.outcome, OUTCOME, "event.outcome");
  if (o.reason !== undefined) out.reason = asEnum(o.reason, GAP_REASON, "event.reason");
  if (o.activity !== undefined) out.activity = decodeActivity(o.activity);
  if (o.pushed_id !== undefined) {
    const pushed = asString(o.pushed_id, "event.pushed_id");
    if (!out.reply_id || out.reply_id < 0 || !/^[a-zA-Z0-9_-]{1,512}$/.test(pushed)) {
      throw new DecodeError("event.pushed_id: invalid reply transport identity");
    }
    out.pushed_id = pushed;
  }
  if (o.recipient_receipt !== undefined) out.recipient_receipt = decodeRecipientReceipt(o.recipient_receipt);
  return out;
}

export function decodeExportGap(v: unknown): ExportGap {
  const o = asObject(v, "gap", EXPORT_GAP_KEYS);
  return {
    reason: asEnum(o.reason, GAP_REASON, "gap.reason"),
    unknown_loss: asBool(o.unknown_loss, "gap.unknown_loss"),
  };
}

function decodeNodeView(v: unknown): NodeView {
  const o = asObject(v, "NodeView", NODE_VIEW_KEYS);
  const endpoints = asArray(o.endpoints, "NodeView.endpoints").map(decodeEndpointEntry);
  const exchangesRaw = asArray(o.exchanges, "NodeView.exchanges");
  const exchanges = exchangesRaw.map((ex) => {
    if (typeof ex === "object" && ex !== null && "event" in ex && Object.keys(ex).length === 1) {
      return { event: decodeExportEvent((ex as { event: unknown }).event) };
    }
    return { event: decodeExportEvent(ex) };
  });
  const source_gaps = asArray(o.source_gaps, "NodeView.source_gaps").map(decodeExportGap);
  const out: NodeView = {
    node: asString(o.node, "NodeView.node"),
    status: asEnum(o.status, NODE_STATUS, "NodeView.status"),
    delivery: asEnum(o.delivery, DELIVERY, "NodeView.delivery"),
    history_hidden: asBool(o.history_hidden, "NodeView.history_hidden"),
    endpoints,
    endpoints_truncated: asBool(o.endpoints_truncated, "NodeView.endpoints_truncated"),
    exchanges,
    source_gaps,
  };
  if (o.last_success_at !== undefined) out.last_success_at = asInt(o.last_success_at, "NodeView.last_success_at", 0);
  if (o.last_source_at !== undefined) out.last_source_at = asInt(o.last_source_at, "NodeView.last_source_at", 0);
  if (o.via_hub !== undefined) out.via_hub = asString(o.via_hub, "NodeView.via_hub");
  if (o.last_activity_at !== undefined) out.last_activity_at = asInt(o.last_activity_at, "NodeView.last_activity_at", 0);
  if (o.activity_authority !== undefined) {
    out.activity_authority = asEnum(o.activity_authority, ACTIVITY_AUTHORITY, "NodeView.activity_authority");
  }
  return out;
}

export function decodeAttentionItem(v: unknown): AttentionItem {
  const o = asObject(v, "AttentionItem", ATTENTION_KEYS);
  if (typeof o.detail !== "object" || o.detail === null || Array.isArray(o.detail)) {
    throw new DecodeError("AttentionItem.detail: expected object");
  }
  const det = o.detail as Record<string, unknown>;
  const id = asString(o.id, "AttentionItem.id");
  const rawKind = asString(o.kind, "AttentionItem.kind");
  const node = asString(o.node, "AttentionItem.node");
  const since = asInt(o.since, "AttentionItem.since", 0);
  const endpoint = o.endpoint !== undefined ? asString(o.endpoint, "AttentionItem.endpoint") : undefined;

  const hasUnknownDetail = Object.keys(det).some((k) => !ATTENTION_DETAIL_KEYS.has(k));
  if (!ATTENTION_KIND.has(rawKind) || hasUnknownDetail) {
    const unsupported: UnsupportedAttentionItem = {
      id,
      kind: "unsupported",
      raw_kind: rawKind,
      node,
      since,
      detail: {
        ...(det.delivery === "live" || det.delivery === "delayed" ? { delivery: det.delivery } : {}),
      },
    };
    if (endpoint !== undefined) unsupported.endpoint = endpoint;
    return unsupported;
  }

  asObject(o.detail, "AttentionItem.detail", ATTENTION_DETAIL_KEYS);
  const detail: KnownAttentionItem["detail"] = {
    delivery: asEnum(det.delivery, DELIVERY, "AttentionItem.detail.delivery"),
  };
  if (det.reason !== undefined) detail.reason = asEnum(det.reason, ACTIVITY_REASON, "AttentionItem.detail.reason");
  if (det.unknown_loss !== undefined) detail.unknown_loss = asBool(det.unknown_loss, "AttentionItem.detail.unknown_loss");
  if (det.label !== undefined) detail.label = asString(det.label, "AttentionItem.detail.label");
  if (det.message_id !== undefined) detail.message_id = asString(det.message_id, "AttentionItem.detail.message_id");
  if (det.sender !== undefined) detail.sender = asString(det.sender, "AttentionItem.detail.sender");
  const out: KnownAttentionItem = {
    id,
    kind: rawKind as KnownAttentionItem["kind"],
    node,
    since,
    detail,
  };
  if (endpoint !== undefined) out.endpoint = endpoint;
  return out;
}

function decodeDelta(v: unknown): Record<string, unknown> {
  if (typeof v !== "object" || v === null || Array.isArray(v)) throw new DecodeError("delta: expected object");
  const d = v as Record<string, unknown>;
  const kind = asString(d.kind, "delta.kind");
  switch (kind) {
    case "node_status": {
      asObject(d, "delta.node_status", new Set(["kind", "node", "status", "delivery", "last_success_at", "last_source_at", "via_hub", "history_hidden"]));
      asString(d.node, "delta.node");
      asEnum(d.status, NODE_STATUS, "delta.status");
      asEnum(d.delivery, DELIVERY, "delta.delivery");
      asBool(d.history_hidden, "delta.history_hidden");
      if (d.last_success_at !== undefined) asInt(d.last_success_at, "delta.last_success_at", 0);
      if (d.last_source_at !== undefined) asInt(d.last_source_at, "delta.last_source_at", 0);
      if (d.via_hub !== undefined) asString(d.via_hub, "delta.via_hub");
      return d;
    }
    case "endpoint_upserted": {
      asObject(d, "delta.endpoint_upserted", new Set(["kind", "node", "descriptor", "activity", "activity_stale"]));
      asString(d.node, "delta.node");
      decodeDescriptor(d.descriptor);
      if (d.activity !== undefined) decodeActivity(d.activity);
      if (d.activity_stale !== undefined) asBool(d.activity_stale, "delta.activity_stale");
      return d;
    }
    case "endpoint_removed": {
      asObject(d, "delta.endpoint_removed", new Set(["kind", "node", "id"]));
      asString(d.node, "delta.node");
      asString(d.id, "delta.id");
      return d;
    }
    case "exchange":
    case "activity_changed": {
      asObject(d, `delta.${kind}`, new Set(kind === "exchange" ? ["kind", "node", "event", "outgoing"] : ["kind", "node", "event"]));
      asString(d.node, "delta.node");
      decodeExportEvent(d.event);
      return { ...d, outgoing: decodeOutgoing(d.outgoing) };
    }
    case "source_gap": {
      asObject(d, "delta.source_gap", new Set(["kind", "node", "gap"]));
      asString(d.node, "delta.node");
      decodeExportGap(d.gap);
      return d;
    }
    case "attention_upserted": {
      asObject(d, "delta.attention_upserted", new Set(["kind", "item"]));
      decodeAttentionItem(d.item);
      return d;
    }
    case "attention_cleared": {
      asObject(d, "delta.attention_cleared", new Set(["kind", "id", "cleared_at"]));
      asString(d.id, "delta.id");
      asInt(d.cleared_at, "delta.cleared_at", 0);
      return d;
    }
    case "executor_changed": {
      const { kind: _kind, ...rest } = d;
      return { kind: _kind, ...decodeExecutorView(rest) };
    }
    default:
      throw new DecodeError(`unknown delta.kind: ${kind}`);
  }
}

const EXECUTOR_ATTENTION_STATES = new Set([
  "working",
  "awaiting_approval",
  "turn_ended",
  "context_exhausted",
  "ended",
  "unknown",
]);
const EXECUTOR_SIGNALS = new Set(["awaiting_answer", "scheduled_wake"]);
const EXECUTOR_SESSION_STATES = new Set([
  "starting",
  "working",
  "awaiting_approval",
  "background",
  "unknown",
  "stopped",
  "closed",
  "failed",
]);
const EXECUTOR_BACKENDS = new Set(["headless", "tmux"]);
const EXECUTOR_CLOSE_FALLBACKS = new Set(["stop"]);

function decodeExecutorTemplate(item: unknown): ExecutorTemplateRow {
  const t = asObject(item, "executor.template", new Set([
    "team_id", "harness", "model", "repo_identity", "base_revision", "profile_mode",
    "template_identity", "policy_revision", "profile_id", "backend",
  ]));
  const m = asObject(t.model, "executor.template.model", new Set(["provider", "name"]));
  return {
    team_id: asString(t.team_id, "executor.template.team_id"),
    harness: asString(t.harness, "executor.template.harness"),
    model: {
      provider: asString(m.provider, "executor.template.model.provider"),
      name: asString(m.name, "executor.template.model.name"),
    },
    repo_identity: asString(t.repo_identity, "executor.template.repo_identity"),
    base_revision: asString(t.base_revision, "executor.template.base_revision"),
    profile_mode: asString(t.profile_mode, "executor.template.profile_mode"),
    ...(t.backend === undefined ? {} : { backend: asEnum<ExecutorBackend>(t.backend, EXECUTOR_BACKENDS, "executor.template.backend") }),
    ...(t.template_identity === undefined ? {} : { template_identity: asString(t.template_identity, "executor.template.template_identity") }),
    ...(t.policy_revision === undefined ? {} : { policy_revision: asString(t.policy_revision, "executor.template.policy_revision") }),
    ...(t.profile_id === undefined ? {} : { profile_id: asString(t.profile_id, "executor.template.profile_id") }),
  };
}

function decodeExecutorView(raw: unknown): ExecutorView {
  const o = asObject(
    raw,
    "executor",
    new Set(["node", "delivery", "observed_at", "available", "truncated", "sessions", "templates", "commands", "allow_unsafe_launch"]),
  );
  const availObj = asObject(o.available, "executor.available", new Set(["state", "code"]));
  const availState = asString(availObj.state, "executor.available.state");
  let available: ExecutorAvailability;
  if (availState === "ok") {
    available = { state: "ok" };
  } else if (availState === "unreachable") {
    available = { state: "unreachable" };
  } else if (availState === "refused") {
    available = { state: "refused", code: asString(availObj.code, "executor.available.code") };
  } else {
    throw new DecodeError(`executor.available.state invalid: ${availState}`);
  }
  const sessions = asArray(o.sessions, "executor.sessions").map((item) => {
    const s = asObject(
      item,
      "executor.session",
      new Set([
        "session_id",
        "generation",
        "team_id",
        "harness",
        "repo_identity",
        "base_revision",
        "state",
        "attention",
        "ready",
        "address",
        "observed_at",
        "exit_code",
        "backend",
        "attach_command",
        "close_fallback",
        "pre_launch_failure",
        "startup_failure",
        "replacement",
        "turn_id",
        "interrupt",
        "compact", "ready_for_work",
        "pending_choice",
        "last_choice",
        "binding",
        "context_occupancy",
      ]),
    );
    const a = "executor.session.attention";
    const att = asObject(
      s.attention,
      a,
      new Set(["state", "stop_reason", "not_supported", "refused_permissions", "pending_approval", "last_decision", "blocked", "stall"]),
    );
    const attention: ExecutorAttention = {
      state: asEnum(att.state, EXECUTOR_ATTENTION_STATES, `${a}.state`),
      stop_reason: att.stop_reason === null ? null : asString(att.stop_reason, `${a}.stop_reason`),
      not_supported: asArray(att.not_supported, `${a}.not_supported`).map((sig) =>
        asEnum(sig, EXECUTOR_SIGNALS, `${a}.not_supported[]`),
      ),
      refused_permissions: asInt(att.refused_permissions, `${a}.refused_permissions`, 0),
    };
    if (att.stall !== undefined) {
      const stall = asObject(att.stall, `${a}.stall`, new Set(["reason", "last_activity", "notice_registration_refused", "notice_exhausted"]));
      attention.stall = {
        reason: asEnum<ExecutorStallReason>(stall.reason, STALL_REASONS, `${a}.stall.reason`),
        last_activity: asInt(stall.last_activity, `${a}.stall.last_activity`, 0),
      };
      if (stall.notice_registration_refused !== undefined) {
        attention.stall.notice_registration_refused = asBool(stall.notice_registration_refused, `${a}.stall.notice_registration_refused`);
      }
      if (stall.notice_exhausted !== undefined) {
        attention.stall.notice_exhausted = asBool(stall.notice_exhausted, `${a}.stall.notice_exhausted`);
      }
    }
    if (att.pending_approval !== undefined && att.pending_approval !== null) {
      const pa = asObject(
        att.pending_approval,
        `${a}.pending_approval`,
        new Set(["tool_label", "expires_at", "approval_ref", "action"]),
      );
      attention.pending_approval = {
        tool_label: asString(pa.tool_label, `${a}.pending_approval.tool_label`),
        expires_at: asInt(pa.expires_at, `${a}.pending_approval.expires_at`, 0),
        ...(pa.approval_ref !== undefined
          ? { approval_ref: asString(pa.approval_ref, `${a}.pending_approval.approval_ref`) }
          : {}),
      };
      if (pa.action !== undefined && pa.action !== null) {
        const ctx = `${a}.pending_approval.action`;
        const act = asObject(pa.action, ctx, new Set(["subject", "more", "withheld"]));
        attention.pending_approval.action = {
          more: asInt(act.more, `${ctx}.more`, 0, 999),
          ...(act.subject !== undefined ? { subject: asString(act.subject, `${ctx}.subject`) } : {}),
          ...(act.withheld !== undefined ? { withheld: asBool(act.withheld, `${ctx}.withheld`) } : {}),
        };
      }
    }
    if (att.last_decision !== undefined && att.last_decision !== null) {
      const c = `${a}.last_decision`;
      const ld = asObject(att.last_decision, c, new Set(["approval_id", "delivery", "decider"]));
      attention.last_decision = {
        approval_id: asString(ld.approval_id, `${c}.approval_id`),
        ...(ld.delivery !== undefined ? { delivery: asString(ld.delivery, `${c}.delivery`) } : {}),
      };
      if (ld.decider !== undefined && ld.decider !== null) {
        const dc = `${c}.decider`;
        const d = asObject(ld.decider, dc, new Set(["kind", "actor", "role", "session"]));
        attention.last_decision.decider = {
          kind: asString(d.kind, `${dc}.kind`),
          ...(d.actor !== undefined ? { actor: asString(d.actor, `${dc}.actor`) } : {}),
          ...(d.role !== undefined ? { role: asString(d.role, `${dc}.role`) } : {}),
          ...(d.session !== undefined ? { session: asString(d.session, `${dc}.session`) } : {}),
        };
      }
    }
    if (att.blocked !== undefined && att.blocked !== null) {
      const blocked = asObject(
        att.blocked,
        `${a}.blocked`,
        new Set(["reason", "screen"]),
      );
      attention.blocked = {
        reason: asEnum(blocked.reason, new Set(["owner_onboarding_required"] as const), `${a}.blocked.reason`),
        screen: asEnum(blocked.screen, new Set(["theme", "terms", "login"] as const), `${a}.blocked.screen`),
      };
    }
    const row: ExecutorSessionRow = {
      session_id: asString(s.session_id, "executor.session.session_id"),
      generation: asInt(s.generation, "executor.session.generation", 1),
      team_id: asString(s.team_id, "executor.session.team_id"),
      harness: asString(s.harness, "executor.session.harness"),
      repo_identity: asString(s.repo_identity, "executor.session.repo_identity"),
      base_revision: asString(s.base_revision, "executor.session.base_revision"),
      state: asEnum(s.state === "needs_human" ? "awaiting_approval" : s.state,
        EXECUTOR_SESSION_STATES, "executor.session.state"),
      attention,
      ready: asBool(s.ready, "executor.session.ready"),
      address: s.address === null ? null : asString(s.address, "executor.session.address"),
      observed_at: asInt(s.observed_at, "executor.session.observed_at", 0),
    };
    if (s.backend !== undefined) {
      row.backend = asEnum(s.backend, EXECUTOR_BACKENDS, "executor.session.backend");
    }
    if (s.attach_command !== undefined) {
      row.attach_command = asString(s.attach_command, "executor.session.attach_command");
    }
    if (s.pre_launch_failure !== undefined) {
      row.pre_launch_failure = asString(s.pre_launch_failure, "executor.session.pre_launch_failure");
    }
    if (s.startup_failure !== undefined) {
      const failure = asObject(s.startup_failure, "executor.session.startup_failure",
        new Set(["code", "phase", "exit_status"]));
      row.startup_failure = {
        code: asEnum(failure.code, STARTUP_FAILURE_CODES, "executor.session.startup_failure.code"),
        phase: failure.phase === null ? null : asEnum(failure.phase, STARTUP_PHASES, "executor.session.startup_failure.phase"),
        exit_status: failure.exit_status === null ? null : asInt(failure.exit_status,
          "executor.session.startup_failure.exit_status", -2147483648, 2147483647),
      };
    }
    if (s.exit_code !== undefined) {
      row.exit_code = asInt(s.exit_code, "executor.session.exit_code", -2147483648, 2147483647);
    }
    if (s.close_fallback !== undefined) {
      row.close_fallback = asEnum(s.close_fallback, EXECUTOR_CLOSE_FALLBACKS, "executor.session.close_fallback");
    }
    if (s.replacement !== undefined) row.replacement = s.replacement;
    if (s.turn_id !== undefined) row.turn_id = asString(s.turn_id, "executor.session.turn_id");
    if (s.compact !== undefined) {
      const c = asObject(s.compact, "compact", new Set(["support", "readiness", "epoch", "revision", "approval_required"]));
      if (c.support === "supported" && c.readiness === "idle" && typeof c.revision === "string" &&
          /^[a-zA-Z0-9_-]{1,128}$/.test(c.revision) && typeof c.approval_required === "boolean") {
        row.compact = { epoch: asInt(c.epoch, "epoch", 1), revision: c.revision, approval_required: c.approval_required };
      }
    }
    if (s.interrupt !== undefined) {
      const interrupt = asObject(s.interrupt, "executor.session.interrupt", new Set(["turn_id", "state"]));
      row.interrupt = {
        turn_id: asString(interrupt.turn_id, "executor.session.interrupt.turn_id"),
        state: asEnum(interrupt.state, INTERRUPT_STATES, "executor.session.interrupt.state"),
      };
    }
    if (s.ready_for_work !== undefined) row.ready_for_work = asBool(s.ready_for_work, "executor.session.ready_for_work");
    if (s.pending_choice !== undefined) {
      const pending = asObject(s.pending_choice, "executor.session.pending_choice", new Set(["choice_id", "expires_at", "selects"]));
      row.pending_choice = {
        choice_id: asString(pending.choice_id, "executor.session.pending_choice.choice_id"),
        expires_at: asInt(pending.expires_at, "executor.session.pending_choice.expires_at", 0),
        selects: asInt(pending.selects, "executor.session.pending_choice.selects", 1, 4),
      };
    }
    if (s.last_choice !== undefined) {
      const last = asObject(s.last_choice, "executor.session.last_choice", new Set(["choice_id", "state"]));
      row.last_choice = {
        choice_id: asString(last.choice_id, "executor.session.last_choice.choice_id"),
        state: asString(last.state, "executor.session.last_choice.state"),
      };
    }
    if (s.binding !== undefined) {
      const b = asObject(s.binding, "executor.session.binding", new Set(["endpoint", "state_epoch", "incarnation"]));
      row.binding = {
        endpoint: asString(b.endpoint, "executor.session.binding.endpoint"),
        state_epoch: asString(b.state_epoch, "executor.session.binding.state_epoch"),
        incarnation: asInt(b.incarnation, "executor.session.binding.incarnation", 0),
      };
    }
    if (s.context_occupancy !== undefined) {
      const o = asObject(
        s.context_occupancy,
        "executor.session.context_occupancy",
        new Set([
          "used_tokens", "window_tokens", "used_ratio", "basis", "source", "support",
          "unsupported_reason", "observed_at", "received_at", "stale", "context_epoch",
          "native_used_ratio", "native_basis",
        ]),
      );
      const bases = new Set(["unknown", "effective", "advertised", "codex_native_baseline"] as const);
      const sources = new Set(["none", "claude_statusline", "claude_sdk_context_usage", "codex_token_usage", "adapter"] as const);
      const supports = new Set(["supported", "unsupported", "unavailable_yet"] as const);
      const asNum = (v: unknown, name: string): number => {
        if (typeof v !== "number" || !Number.isFinite(v)) throw new DecodeError(`${name} invalid`);
        return v;
      };
      row.context_occupancy = {
        basis: o.basis !== undefined ? asEnum(o.basis, bases, "executor.session.context_occupancy.basis") : "unknown",
        source: o.source !== undefined ? asEnum(o.source, sources, "executor.session.context_occupancy.source") : "none",
        support: o.support !== undefined ? asEnum(o.support, supports, "executor.session.context_occupancy.support") : "unavailable_yet",
        stale: o.stale !== undefined ? asBool(o.stale, "executor.session.context_occupancy.stale") : false,
        ...(o.used_tokens !== undefined ? { used_tokens: asInt(o.used_tokens, "executor.session.context_occupancy.used_tokens", 0) } : {}),
        ...(o.window_tokens !== undefined ? { window_tokens: asInt(o.window_tokens, "executor.session.context_occupancy.window_tokens", 0) } : {}),
        ...(o.used_ratio !== undefined ? { used_ratio: asNum(o.used_ratio, "executor.session.context_occupancy.used_ratio") } : {}),
        ...(o.unsupported_reason !== undefined ? { unsupported_reason: asString(o.unsupported_reason, "executor.session.context_occupancy.unsupported_reason") } : {}),
        ...(o.observed_at !== undefined ? { observed_at: asInt(o.observed_at, "executor.session.context_occupancy.observed_at", 0) } : {}),
        ...(o.received_at !== undefined ? { received_at: asInt(o.received_at, "executor.session.context_occupancy.received_at", 0) } : {}),
        ...(o.context_epoch !== undefined ? { context_epoch: asInt(o.context_epoch, "executor.session.context_occupancy.context_epoch", 1) } : {}),
        ...(o.native_used_ratio !== undefined ? { native_used_ratio: asNum(o.native_used_ratio, "executor.session.context_occupancy.native_used_ratio") } : {}),
        ...(o.native_basis !== undefined ? { native_basis: asEnum(o.native_basis, bases, "executor.session.context_occupancy.native_basis") } : {}),
      };
    }
    return row;
  });
  const templates = asArray(o.templates, "executor.templates").map(decodeExecutorTemplate);
  return {
    node: asString(o.node, "executor.node"),
    delivery: asEnum(o.delivery, new Set(["live", "delayed"]), "executor.delivery"),
    observed_at: asInt(o.observed_at, "executor.observed_at", 0),
    available,
    truncated: asBool(o.truncated, "executor.truncated"),
    sessions,
    templates,
    allow_unsafe_launch: o.allow_unsafe_launch === undefined ? undefined : asBool(o.allow_unsafe_launch, "executor.allow_unsafe_launch"),
    commands: o.commands === undefined ? undefined : asArray(o.commands, "executor.commands").map(
      (verb) => asEnum<ExecutorVerb>(verb, EXECUTOR_VERBS, "executor.commands[]"),
    ),
  };
}

function decodePreparedSend(o: Record<string, unknown>): PreparedCommand {
  asObject(o, "prepared", new Set(["v", "type", "re", "request_id", "intent", "expires_at", "digest", "presentation"]));
  const p = asObject(o.presentation, "prepared.presentation",
    new Set(["verb", "node", "endpoint", "incarnation", "state_epoch", "selector", "params"]));
  const selector = p.selector === undefined ? {}
    : asObject(p.selector, "prepared.presentation.selector", new Set(["kind", "session_id", "generation"]));
  if (p.selector !== undefined) {
    if (selector.kind !== "execution") throw new DecodeError("prepared send requires an execution selector");
    asString(selector.session_id, "prepared.selector.session_id");
    asInt(selector.generation, "prepared.selector.generation", 1);
  }
  return {
    v: 1,
    type: "prepared",
    re: asInt(o.re, "prepared.re", 1),
    request_id: asString(o.request_id, "prepared.request_id"),
    intent: asString(o.intent, "prepared.intent"),
    expires_at: asInt(o.expires_at, "prepared.expires_at", 0),
    digest: asString(o.digest, "prepared.digest"),
    presentation: {
      verb: "send",
      node: asString(p.node, "prepared.presentation.node"),
      endpoint: asString(p.endpoint, "prepared.presentation.endpoint"),
      incarnation: asInt(p.incarnation, "prepared.presentation.incarnation", 0),
      state_epoch: asString(p.state_epoch, "prepared.presentation.state_epoch"),
      selector,
      params: asArray(p.params, "prepared.presentation.params").map((item) => {
        const field = asObject(item, "prepared parameter", new Set(["name", "value"]));
        if (field.name !== "text") throw new DecodeError("prepared send carries only its text");
        return { name: "text", value: asString(field.value, "prepared send text") };
      }),
    },
  };
}

export function decodeServerMessage(raw: string, maxBytes = DEFAULT_MAX_SERVER_MESSAGE_BYTES, commands = false): ServerMessage {
  const frameBytes = utf8ByteLength(raw);
  if (frameBytes > maxBytes) {
    throw new DecodeError(`server message exceeds ${maxBytes} bytes`);
  }
  const longTextOwners = new Set<object>();
  const parsed = parseBoundedJson(raw, longTextOwners);
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new DecodeError("top-level message must be object");
  }
  const o = parsed as Record<string, unknown>;
  const v = asInt(o.v, "v", 1, 1);
  if (v !== 1) throw new DecodeError("unsupported version");
  const type = asString(o.type, "type");
  if (longTextOwners.size) {
    const payloads = type === "pane_view" ? [o]
      : type === "message_body" ? [o.body]
      : type === "text_item" ? [o.body, o.reply]
      : type === "transcript" && Array.isArray(o.replies) ? o.replies
      : [];
    for (const owner of longTextOwners) {
      if (!payloads.includes(owner)) throw new DecodeError(`string exceeds ${MAX_STRING_BYTES} bytes`);
    }
  }

  switch (type) {
    case "hello": {
      asObject(o, "hello", new Set(["v", "type", "re", "protocol", "capabilities", "pane_view_node", "pane_view_nodes", "connection", "actor", "lease_expires_at", "server_at", "limits"]));
      const actor = asObject(o.actor, "hello.actor", new Set(["principal", "display", "class", "send_alias", "send_scope", "read_scope"]));
      const limits = asObject(
        o.limits,
        "hello.limits",
        new Set(["max_client_message_bytes", "max_server_message_bytes", "max_json_depth", "subscriptions_per_connection", "tick_interval_ms"]),
      );
      const caps = asArray(o.capabilities, "hello.capabilities").map((c) => asEnum<string>(c, CAPABILITIES, "hello.capabilities[]"));
      return {
        v: 1,
        type: "hello",
        re: asInt(o.re, "hello.re", 1),
        protocol: asInt(o.protocol, "hello.protocol", 1, 1) as 1,
        capabilities: caps,
        pane_view_node: o.pane_view_node === undefined ? undefined : asString(o.pane_view_node, "hello.pane_view_node"),
        pane_view_nodes: o.pane_view_nodes === undefined ? undefined : asArray(o.pane_view_nodes, "hello.pane_view_nodes").map(
          (node) => asString(node, "hello.pane_view_nodes[]"),
        ),
        connection: asString(o.connection, "hello.connection"),
        actor: {
          principal: asString(actor.principal, "actor.principal"),
          display: asString(actor.display, "actor.display"),
          class: asString(actor.class, "actor.class"),
          send_alias: actor.send_alias === undefined ? undefined : asString(actor.send_alias, "actor.send_alias"),
          send_scope: actor.send_scope === undefined ? undefined : asString(actor.send_scope, "actor.send_scope"),
          read_scope: actor.read_scope === undefined ? undefined : decodeReadContinuity(actor.read_scope),
        },
        lease_expires_at: asInt(o.lease_expires_at, "hello.lease_expires_at", 0),
        server_at: asInt(o.server_at, "hello.server_at", 0),
        limits: {
          max_client_message_bytes: asInt(limits.max_client_message_bytes, "limits.max_client_message_bytes", 1),
          max_server_message_bytes: asInt(limits.max_server_message_bytes, "limits.max_server_message_bytes", 1),
          max_json_depth: asInt(limits.max_json_depth, "limits.max_json_depth", 1),
          subscriptions_per_connection: asInt(limits.subscriptions_per_connection, "limits.subscriptions_per_connection", 1),
          tick_interval_ms: asInt(limits.tick_interval_ms, "limits.tick_interval_ms", 1),
        },
      };
    }
    case "continuity_ready": {
      asObject(o, "continuity_ready", new Set(["v", "type", "sub", "read_scope"]));
      const sub = asString(o.sub, "continuity_ready.sub");
      if (!SUB_RE.test(sub)) throw new DecodeError("invalid continuity subscription");
      return { v: 1, type, sub, read_scope: o.read_scope === null ? null : decodeReadContinuity(o.read_scope) };
    }
    case "subscribed": {
      asObject(o, "subscribed", new Set(["v", "type", "re", "sub", "mode", "stream_epoch"]));
      const sub = asString(o.sub, "subscribed.sub");
      if (!SUB_RE.test(sub)) throw new DecodeError("subscribed.sub grammar");
      return {
        v: 1,
        type: "subscribed",
        re: asInt(o.re, "subscribed.re", 1),
        sub,
        mode: asEnum(o.mode, new Set(["snapshot", "resume"]), "subscribed.mode"),
        stream_epoch: asString(o.stream_epoch, "subscribed.stream_epoch"),
      };
    }
    case "unsubscribed": {
      asObject(o, "unsubscribed", new Set(["v", "type", "re", "sub"]));
      const sub = asString(o.sub, "unsubscribed.sub");
      if (!SUB_RE.test(sub)) throw new DecodeError("unsubscribed.sub grammar");
      return { v: 1, type: "unsubscribed", re: asInt(o.re, "unsubscribed.re", 1), sub };
    }
    case "snapshot": {
      asObject(o, "snapshot", new Set(["v", "type", "sub", "part", "final", "stream_epoch", "cursor", "server_at", "truncated", "nodes", "attention", "executor"]));
      const sub = asString(o.sub, "snapshot.sub");
      if (!SUB_RE.test(sub)) throw new DecodeError("snapshot.sub grammar");
      const final = asBool(o.final, "snapshot.final");
      if (final && o.cursor === undefined) throw new DecodeError("snapshot.cursor required when final=true");
      if (!final && o.cursor !== undefined) throw new DecodeError("snapshot.cursor forbidden when final=false");
      if (final && o.truncated === undefined) throw new DecodeError("snapshot.truncated required when final=true");
      if (!final && o.truncated !== undefined) throw new DecodeError("snapshot.truncated forbidden when final=false");
      const nodes = asArray(o.nodes, "snapshot.nodes").map(decodeNodeView);
      const out: Extract<ServerMessage, { type: "snapshot" }> = {
        v: 1,
        type: "snapshot",
        sub,
        part: asInt(o.part, "snapshot.part", 0),
        final,
        stream_epoch: asString(o.stream_epoch, "snapshot.stream_epoch"),
        server_at: asInt(o.server_at, "snapshot.server_at", 0),
        nodes,
      };
      if (o.cursor !== undefined) out.cursor = asString(o.cursor, "snapshot.cursor");
      if (o.truncated !== undefined) out.truncated = asBool(o.truncated, "snapshot.truncated");
      if (o.attention !== undefined) out.attention = asArray(o.attention, "snapshot.attention").map(decodeAttentionItem);
      if (o.executor !== undefined) out.executor = decodeExecutorView(o.executor);
      return out;
    }
    case "event": {
      asObject(o, "event", new Set(["v", "type", "sub", "seq", "cursor", "replayed", "at", "delta"]));
      const sub = asString(o.sub, "event.sub");
      if (!SUB_RE.test(sub)) throw new DecodeError("event.sub grammar");
      const out: Extract<ServerMessage, { type: "event" }> = {
        v: 1,
        type: "event",
        sub,
        seq: asInt(o.seq, "event.seq", 0),
        cursor: asString(o.cursor, "event.cursor"),
        at: asInt(o.at, "event.at", 0),
        delta: decodeDelta(o.delta),
      };
      if (o.replayed !== undefined) out.replayed = asBool(o.replayed, "event.replayed");
      return out;
    }
    case "gap": {
      asObject(o, "gap", new Set(["v", "type", "sub", "reason", "unknown_loss", "reset"]));
      const sub = asString(o.sub, "gap.sub");
      if (!SUB_RE.test(sub)) throw new DecodeError("gap.sub grammar");
      return {
        v: 1,
        type: "gap",
        sub,
        reason: asEnum(o.reason, STREAM_GAP_REASON, "gap.reason"),
        unknown_loss: asBool(o.unknown_loss, "gap.unknown_loss"),
        reset: asBool(o.reset, "gap.reset"),
      };
    }
    case "prepared": {
      if (!commands) throw new DecodeError("unsolicited prepared command");
      asObject(o, "prepared", new Set(["v", "type", "re", "request_id", "intent", "expires_at", "digest", "presentation", "review_detail"]));
      if ((o.presentation as { verb?: unknown } | null)?.verb === "send") {
        if (o.review_detail !== undefined) throw new DecodeError("unexpected review detail");
        return decodePreparedSend(o);
      }
      const p = asObject(o.presentation, "prepared.presentation", new Set(["verb", "node", "selector", "params", "template", "attention", "expires_at"]));
      const verb = asEnum<ExecutorVerb>(p.verb, EXECUTOR_VERBS, "prepared.presentation.verb");
      if (o.review_detail !== undefined && verb !== "decide") throw new DecodeError("unexpected review detail");
      const turn = verb === "interrupt" || verb === "choose";
      const selector = asObject(p.selector, "prepared.presentation.selector", new Set(
        verb === "dispatch" ? ["kind", "team_id"]
          : turn ? ["kind", "session_id", "generation", "turn_id"]
          : ["kind", "session_id", "generation"],
      ));
      if (verb === "dispatch") {
        if (selector.kind !== "team") throw new DecodeError("prepared dispatch requires team selector");
        asString(selector.team_id, "prepared.selector.team_id");
      } else if (turn) {
        if (selector.kind !== "turn") throw new DecodeError(`prepared ${verb} requires turn selector`);
        asString(selector.session_id, "prepared.selector.session_id");
        asInt(selector.generation, "prepared.selector.generation", 1);
        asString(selector.turn_id, "prepared.selector.turn_id");
      } else {
        if (selector.kind !== "execution") throw new DecodeError(`prepared ${verb} requires execution selector`);
        asString(selector.session_id, "prepared.selector.session_id");
        asInt(selector.generation, "prepared.selector.generation", 1);
      }
      return {
        v: 1,
        type: "prepared",
        re: asInt(o.re, "prepared.re", 1),
        request_id: asString(o.request_id, "prepared.request_id"),
        intent: asString(o.intent, "prepared.intent"),
        expires_at: asInt(o.expires_at, "prepared.expires_at", 0),
        digest: asString(o.digest, "prepared.digest"),
        ...(o.review_detail === undefined ? {} : { review_detail: decodeReviewDetail(o.review_detail) }),
        presentation: {
          verb,
          node: asString(p.node, "prepared.presentation.node"),
          selector,
          params: asArray(p.params, "prepared.presentation.params").map((item) => {
            const field = asObject(item, "prepared parameter", new Set(["name", "value"]));
            if (!Object.hasOwn(field, "value")) throw new DecodeError("prepared parameter missing value");
            return { name: asString(field.name, "prepared parameter name"), value: field.value };
          }),
          ...(p.template === undefined ? {} : { template: decodeExecutorTemplate(p.template) }),
          ...(p.attention === undefined ? {} : { attention: p.attention }),
        },
      };
    }
    case "label_result": {
      const ok = o.status === "ok";
      asObject(o, type, new Set(["v","type","id","request_id","status",...(ok ? ["address","label","source","revision","changed","actor"] : ["error"])]));
      const id = asInt(o.id, type, 1), request_id = asString(o.request_id, type);
      if (!ok && o.status !== "error") throw new DecodeError(type);
      return ok ? { v, type, id, request_id, status: "ok", address: asString(o.address, type), label: asString(o.label, type),
        source: asString(o.source, type), revision: asInt(o.revision, type, 0), changed: asBool(o.changed, type), actor: asString(o.actor, type) }
        : { v, type, id, request_id, status: "error", error: asString(o.error, type) };
    }
    case "receipt": {
      if (!commands) throw new DecodeError("unsolicited command receipt");
      asObject(o, "receipt", new Set(["resolution_failure", "v", "type", "re", "request_id", "receipt_id", "outcome", "transport_phase", "code", "at", "lookup", "executor", "message"]));
      const message = o.message === undefined ? undefined
        : asObject(o.message, "receipt.message", new Set(["id", "address", "commit_id", "delivery"]));
      if (message && (message.commit_id !== undefined || message.delivery !== undefined)) {
        if (!asString(message.commit_id, "destination commit") ||
            !["queued", "delivered", "pending", "unknown", "failed", "gap"].includes(asString(message.delivery, "delivery"))) {
          throw new DecodeError("invalid destination receipt");
        }
      }
      return {
        v: 1,
        type: "receipt",
        resolution_failure: labelFailure(o),
        re: o.re === undefined ? undefined : asInt(o.re, "receipt.re", 1),
        request_id: asString(o.request_id, "receipt.request_id"),
        receipt_id: asString(o.receipt_id, "receipt.receipt_id"),
        outcome: asEnum(o.outcome, COMMAND_OUTCOMES, "receipt.outcome"),
        transport_phase: o.transport_phase === undefined ? undefined
          : asEnum(o.transport_phase, COMMAND_TRANSPORT_PHASES, "receipt.transport_phase"),
        code: o.code === undefined ? undefined : asString(o.code, "receipt.code"),
        at: asInt(o.at, "receipt.at", 0),
        lookup: o.lookup === undefined ? undefined : asBool(o.lookup, "receipt.lookup"),
        executor: o.executor,
        ...(message === undefined ? {} : {
          message: { id: asString(message.id, "receipt.message.id"), address: asString(message.address, "receipt.message.address"),
            ...(message.commit_id === undefined ? {} : { commit_id: message.commit_id as string, delivery: message.delivery as string }) },
        }),
      };
    }
    case "harness_live": {
      if (utf8ByteLength(raw) > 34 * 1024) throw new DecodeError("harness live frame exceeds limit");
      asObject(o, "harness live", new Set(["v", "type", "re", "sub", "frame"]));
      const sub = asString(o.sub, "harness live sub");
      if (!SUB_RE.test(sub)) throw new DecodeError("invalid harness live sub");
      return { v: 1, type, re: asInt(o.re, "harness live re", 1), sub, frame: decodeHarnessLive(o.frame) };
    }
    case "harness_live_end": {
      asObject(o, "harness live end", new Set(["v", "type", "sub"]));
      const sub = asString(o.sub, "harness live end sub");
      if (!SUB_RE.test(sub)) throw new DecodeError("invalid harness live end sub");
      return { v: 1, type, sub };
    }
    case "harness_transcript": {
      if (utf8ByteLength(raw) > 33 * 1024) throw new DecodeError("harness transcript exceeds limit");
      asObject(o, "harness transcript", new Set(["v", "type", "re", "node", "session", "page"]));
      return {
        v: 1, type: "harness_transcript",
        re: asInt(o.re, "harness transcript.re", 1),
        node: asString(o.node, "harness transcript.node"),
        session: asString(o.session, "harness transcript.session"),
        page: decodeHarnessPage(o.page),
      };
    }
    case "choice_view": {
      if (!commands) throw new DecodeError("unsolicited choice view");
      asObject(o, "choice_view", new Set(["v", "type", "re", "node", "session_id", "generation", "turn_id", "choice_id", "outcome", "code", "choice"]));
      const outcome = asEnum<"pending" | "closed" | "unavailable">(o.outcome, new Set(["pending", "closed", "unavailable"]), "choice_view.outcome");
      let choice: ChoiceForm | undefined;
      if (outcome === "pending") {
        const c = asObject(o.choice, "choice_view.choice", new Set(["choice_id", "expires_at", "message", "selects"]));
        const selects = asArray(c.selects, "choice_view.choice.selects");
        if (selects.length < 1 || selects.length > 4) throw new DecodeError("choice_view.choice.selects bound");
        choice = {
          choice_id: asString(c.choice_id, "choice_view.choice.choice_id"),
          expires_at: asInt(c.expires_at, "choice_view.choice.expires_at", 0),
          message: asString(c.message, "choice_view.choice.message"),
          selects: selects.map((raw) => {
            const select = asObject(raw, "choice_view select", new Set(["name", "title", "multi", "required", "options"]));
            const options = asArray(select.options, "choice_view select.options");
            if (options.length < 1 || options.length > 16) throw new DecodeError("choice_view select.options bound");
            return {
              name: asString(select.name, "choice_view select.name"),
              title: select.title === null ? null : asString(select.title, "choice_view select.title"),
              multi: asBool(select.multi, "choice_view select.multi"),
              required: asBool(select.required, "choice_view select.required"),
              options: options.map((option) => {
                const item = asObject(option, "choice_view option", new Set(["value", "title"]));
                return { value: asString(item.value, "choice_view option.value"), title: asString(item.title, "choice_view option.title") };
              }),
            };
          }),
        };
      } else if (o.choice !== undefined) {
        throw new DecodeError("choice_view carries a form only while pending");
      }
      return {
        v: 1,
        type: "choice_view",
        re: asInt(o.re, "choice_view.re", 1),
        node: asString(o.node, "choice_view.node"),
        session_id: asString(o.session_id, "choice_view.session_id"),
        generation: asInt(o.generation, "choice_view.generation", 1),
        turn_id: asString(o.turn_id, "choice_view.turn_id"),
        choice_id: asString(o.choice_id, "choice_view.choice_id"),
        outcome,
        ...(o.code === undefined ? {} : { code: asString(o.code, "choice_view.code") }),
        ...(choice === undefined ? {} : { choice }),
      };
    }
    case "pane_view": {
      asObject(o, "pane_view", new Set(["v", "type", "re", "node", "session_id", "generation", "text", "truncated"]));
      const pane = {
        v: 1 as const,
        type: "pane_view" as const,
        re: asInt(o.re, "pane_view.re", 1),
        node: asString(o.node, "pane_view.node"),
        session_id: asString(o.session_id, "pane_view.session_id"),
        generation: asInt(o.generation, "pane_view.generation", 1),
        text: asString(o.text, "pane_view.text"),
        truncated: asBool(o.truncated, "pane_view.truncated"),
      };
      return frameBytes <= MAX_PANE_FRAME_BYTES ? pane
        : { v: 1, type: "error", re: pane.re, code: "pane_too_large", fatal: false };
    }
    case "existing_pane_view": {
      asObject(o, "existing_pane_view", new Set(["v", "type", "re", "node", "session_id", "text", "truncated", "unlocked_by"]));
      const pane = {
        v: 1 as const,
        type: "existing_pane_view" as const,
        re: asInt(o.re, "existing_pane_view.re", 1),
        node: asString(o.node, "existing_pane_view.node"),
        session_id: asString(o.session_id, "existing_pane_view.session_id"),
        text: asString(o.text, "existing_pane_view.text"),
        truncated: asBool(o.truncated, "existing_pane_view.truncated"),
        unlocked_by: asString(o.unlocked_by, "existing_pane_view.unlocked_by"),
      };
      return frameBytes <= MAX_PANE_FRAME_BYTES ? pane
        : { v: 1, type: "error", re: pane.re, code: "pane_too_large", fatal: false };
    }
    case "existing_pane_policy": {
      asObject(o, "existing_pane_policy", new Set(["v", "type", "re", "node", "session_id", "enabled", "all_enabled", "session_override", "unlocked_by"]));
      return {
        v: 1 as const,
        type: "existing_pane_policy" as const,
        re: asInt(o.re, "existing_pane_policy.re", 1),
        node: asString(o.node, "existing_pane_policy.node"),
        session_id: o.session_id === null ? null : asString(o.session_id, "existing_pane_policy.session_id"),
        enabled: asBool(o.enabled, "existing_pane_policy.enabled"),
        all_enabled: asBool(o.all_enabled, "existing_pane_policy.all_enabled"),
        session_override: o.session_override === null ? null : asString(o.session_override, "existing_pane_policy.session_override"),
        unlocked_by: o.unlocked_by === null ? null : asString(o.unlocked_by, "existing_pane_policy.unlocked_by"),
      };
    }
    case "existing_pane_stop_result": {
      asObject(
        o,
        "existing_pane_stop_result",
        new Set(["v", "type", "re", "node", "status", "request_id", "session_id", "reason", "pane_closed", "confirm"]),
      );
      const status = asEnum<"stopped" | "confirm_required" | "refused" | "uncertain" | "pending" | "not_recorded">(
        o.status,
        new Set(["stopped", "confirm_required", "refused", "uncertain", "pending", "not_recorded"] as const),
        "existing_pane_stop_result.status",
      );
      let confirm: ExistingStopChallenge | null = null;
      if (o.confirm !== null && o.confirm !== undefined) {
        const c = asObject(
          o.confirm,
          "existing_pane_stop_result.confirm",
          new Set(["session_id", "pid", "start_time", "expires_at", "token", "reason", "pane_will_close"]),
        );
        confirm = {
          session_id: asString(c.session_id, "existing_pane_stop_result.confirm.session_id"),
          pid: asInt(c.pid, "existing_pane_stop_result.confirm.pid", 1),
          start_time: asString(c.start_time, "existing_pane_stop_result.confirm.start_time"),
          expires_at: asInt(c.expires_at, "existing_pane_stop_result.confirm.expires_at", 0),
          token: asString(c.token, "existing_pane_stop_result.confirm.token"),
          reason: asString(c.reason, "existing_pane_stop_result.confirm.reason"),
          pane_will_close: asBool(c.pane_will_close, "existing_pane_stop_result.confirm.pane_will_close"),
        };
      }
      return {
        v: 1 as const,
        type: "existing_pane_stop_result" as const,
        re: asInt(o.re, "existing_pane_stop_result.re", 1),
        node: asString(o.node, "existing_pane_stop_result.node"),
        status,
        request_id: asString(o.request_id, "existing_pane_stop_result.request_id"),
        session_id: asString(o.session_id, "existing_pane_stop_result.session_id"),
        reason: o.reason === null || o.reason === undefined ? null : asString(o.reason, "existing_pane_stop_result.reason"),
        pane_closed: o.pane_closed === null || o.pane_closed === undefined ? null : asBool(o.pane_closed, "existing_pane_stop_result.pane_closed"),
        confirm,
      };
    }
    case "live_rows": {
      asObject(o, "live_rows", new Set(["v", "type", "sub", "generation", "cursor", "available", "rows"]));
      const sub = asString(o.sub, "live_rows.sub");
      if (!SUB_RE.test(sub)) throw new DecodeError("live_rows.sub grammar");
      const available = asString(o.available, "live_rows.available");
      if (!LIVE_AVAILABLE_RE.test(available)) throw new DecodeError("live_rows.available grammar");
      const rows = asArray(o.rows, "live_rows.rows").map((r) => {
        const row = asObject(r, "live_rows.rows[]", new Set(["cursor", "kind", "text"]));
        return {
          cursor: asInt(row.cursor, "live_rows.rows[].cursor", 1),
          kind: asEnum<LiveRow["kind"]>(row.kind, LIVE_KINDS, "live_rows.rows[].kind"),
          text: asString(row.text, "live_rows.rows[].text"),
        };
      });
      return {
        v: 1,
        type: "live_rows",
        sub,
        generation: asInt(o.generation, "live_rows.generation", 1),
        cursor: asInt(o.cursor, "live_rows.cursor", 0),
        available,
        rows,
      };
    }
    case "history_page": {
      asObject(o, "history_page", new Set(["v", "type", "re", "items", "before", "retained_from", "truncated", "watch", "update"]));
      const items = asArray(o.items, "history_page.items").map((raw) => {
        const item = asObject(raw, "history_page.items[]", new Set(["kind", "node", "event", "outgoing"]));
        if (item.kind !== "exchange") throw new DecodeError(`history_page.items[].kind invalid: ${String(item.kind)}`);
        return {
          kind: "exchange" as const,
          node: asString(item.node, "history_page.items[].node"),
          event: decodeExportEvent(item.event),
          outgoing: decodeOutgoing(item.outgoing),
        };
      });
      return {
        v: 1,
        type: "history_page",
        ...(o.watch === undefined ? {} : { watch: asString(o.watch, "history checkpoint") }),
        ...(o.update === undefined ? {} : { update: asBool(o.update, "history update") }),
        re: asInt(o.re, "history_page.re", 1),
        items,
        before: o.before === undefined ? undefined : asString(o.before, "history_page.before"),
        retained_from: o.retained_from === undefined ? undefined : asInt(o.retained_from, "history_page.retained_from", 0),
        truncated: asBool(o.truncated, "history_page.truncated"),
      };
    }
    case "transcript": {
      asObject(o, "transcript", new Set(["v", "type", "re", "node", "message_id", "replies", "has_more"]));
      const replies = asArray(o.replies, "transcript.replies").map((raw) => decodeReply(raw, "transcript.replies[]"));
      return {
        v: 1,
        type: "transcript",
        re: asInt(o.re, "transcript.re", 1),
        node: asString(o.node, "transcript.node"),
        message_id: asString(o.message_id, "transcript.message_id"),
        replies,
        has_more: asBool(o.has_more, "transcript.has_more"),
      };
    }
    case "message_body": {
      asObject(o, "message_body", new Set(["v", "type", "re", "node", "message_id", "body"]));
      const body = o.body === null ? null : decodeBody(o.body, "message_body.body");
      return {
        v: 1,
        type: "message_body",
        re: asInt(o.re, "message_body.re", 1),
        node: asString(o.node, "message_body.node"),
        message_id: asString(o.message_id, "message_body.message_id"),
        body,
      };
    }
    case "text_item": {
      asObject(o, "text_item", new Set(["v", "type", "re", "node", "message_id", "seq", "body", "reply", "code", "receipt"]));
      const out: TextItem = {
        v: 1,
        type: "text_item",
        re: asInt(o.re, "text_item.re", 1),
        node: asString(o.node, "text_item.node"),
        message_id: asString(o.message_id, "text_item.message_id"),
      };
      if (o.seq !== undefined) out.seq = asInt(o.seq, "text_item.seq", 1);
      const answers = [o.body, o.reply, o.code].filter((a) => a !== undefined).length;
      if (answers !== 1) throw new DecodeError("text_item must carry exactly one of body, reply or code");
      if (o.receipt !== undefined) out.receipt = decodeRecipientReceipt(o.receipt);
      if (o.code !== undefined) out.code = asEnum(o.code, ERROR_CODE, "text_item.code");
      else if (out.seq === undefined) {
        if (o.body === undefined) throw new DecodeError("text_item: a body row answers body");
        out.body = o.body === null ? null : decodeBody(o.body, "text_item.body");
      } else {
        if (o.reply === undefined) throw new DecodeError("text_item: a reply row answers reply");
        out.reply = o.reply === null ? null : decodeReply(o.reply, "text_item.reply");
        if (out.reply && out.reply.seq !== out.seq) throw new DecodeError("text_item.reply.seq differs from seq");
      }
      return out;
    }
    case "text_batch_done": {
      asObject(o, "text_batch_done", new Set(["v", "type", "re"]));
      return { v: 1, type: "text_batch_done", re: asInt(o.re, "text_batch_done.re", 1) };
    }
    case "tick": {
      asObject(o, "tick", new Set(["v", "type", "server_at"]));
      return { v: 1, type: "tick", server_at: asInt(o.server_at, "tick.server_at", 0) };
    }
    case "decision_history_page": {
      asObject(o, "dh", new Set(["v", "type", "re", "sources"]));
      const sources = asArray(o.sources, "dh");
      for (const s of sources) {
        const so = asObject(s, "dh", new Set(["source_id", "status", "facts", "next_cursor", "retained_from_unix_ms"]));
        asString(so.source_id, "dh");
        asString(so.status, "dh");
        for (const f of asArray(so.facts, "dh") as Array<Record<string, unknown> | null>) {
          if (f?.review_detail !== undefined) throw new DecodeError("dh");
        }
      }
      return { v: 1, type: "decision_history_page", re: asInt(o.re, "dh", 1), sources };
    }
    case "error": {
      asObject(o, "error", new Set(["resolution_failure", "v", "type", "re", "code", "reason", "fatal"]));
      const out: Extract<ServerMessage, { type: "error" }> = {
        v: 1,
        type: "error",
        resolution_failure: labelFailure(o),
        code: asEnum(o.code, ERROR_CODE, "error.code"),
        fatal: asBool(o.fatal, "error.fatal"),
      };
      if (o.re !== undefined) out.re = asInt(o.re, "error.re", 1);
      if (o.reason !== undefined) out.reason = asEnum(o.reason, EXISTING_PANE_REASONS, "error.reason");
      return out;
    }
    default:
      throw new DecodeError(`unsupported or unsolicited message type: ${type}`);
  }
}
