import { CLIENT_DEFAULTS } from "./projection.ts";

export function isTransientClientError(code: string): boolean {
  return code === "unavailable" || code === "rate_limited" || code === "deferred";
}

export function isTransientLiveGap(reason: string): boolean {
  return reason === "cursor_invalid" ||
    reason === "cursor_expired" ||
    reason === "epoch_changed" ||
    reason === "slow_consumer" ||
    reason === "coalesced";
}

export function reconnectDelay(attempt: number): number {
  const cap = Math.min(CLIENT_DEFAULTS.reconnect_cap_ms, CLIENT_DEFAULTS.reconnect_base_ms * 2 ** attempt);
  return Math.floor(cap / 2 + Math.random() * cap / 2);
}

export function watchControlSocket(socket: WebSocket, timeout: (reason: string) => void) {
  const admission = window.setTimeout(() => timeout("admission timeout"), 30_000);
  let liveness: number | undefined;
  let ready = false;
  socket.addEventListener("close", () => {
    window.clearTimeout(admission);
    window.clearTimeout(liveness);
  }, { once: true });
  return (tickIntervalMs: number, fleetReady = false): void => {
    if (fleetReady) {
      ready = true;
      window.clearTimeout(admission);
    }
    if (!ready) return;
    window.clearTimeout(liveness);
    liveness = window.setTimeout(() => timeout("heartbeat timeout"),
      Math.max(5_000, 3 * tickIntervalMs));
  };
}
