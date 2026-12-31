import {
  asBool,
  asEnum,
  asInt,
  asObject,
  asString,
  MAX_PANE_FRAME_BYTES,
  registerErrorReasonSet,
  registerServerMessageDecoder,
} from "./protocol.ts";

export interface ExistingStopChallenge {
  session_id: string;
  pid: number;
  start_time: string;
  expires_at: number;
  token: string;
  reason: string;
  pane_will_close: boolean;
}

export type ExistingPaneServerMessage =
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
    };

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

export function decodeExistingPaneMessage(
  type: string,
  o: Record<string, unknown>,
  frameBytes: number,
): ExistingPaneServerMessage | { v: 1; type: "error"; re?: number; code: string; fatal: boolean } | undefined {
  switch (type) {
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
    default:
      return undefined;
  }
}

export function registerExistingPaneDecoders(): void {
  registerServerMessageDecoder(decodeExistingPaneMessage);
  registerErrorReasonSet(EXISTING_PANE_REASONS);
}

registerExistingPaneDecoders();
