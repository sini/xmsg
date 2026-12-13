// The collector bounds one batch's reads to 12 seconds. Allow time for the final frames.
const WATCHDOG_MS = 15_000;
const DEFERRED_BACKOFF_MS = 1_000;
const RATE_BACKOFF_MS = 15_000;
const MAX_RETRIES = 512;

/** One automatic retry per exact text key and authority lifetime. */
export class TextReadRetry {
  private retried = new Set<string>();
  private watchdogs = new Map<number, ReturnType<typeof setTimeout>>();
  backoffUntil = 0;

  watch(id: number, expired: () => void): void {
    this.finish(id);
    this.watchdogs.set(id, setTimeout(() => {
      this.watchdogs.delete(id);
      expired();
    }, WATCHDOG_MS));
  }

  finish(id: number): void {
    clearTimeout(this.watchdogs.get(id));
    this.watchdogs.delete(id);
  }

  retry(key: string, code: string): boolean {
    if (code !== "deferred" && code !== "rate_limited") return false;
    const delay = code === "rate_limited" ? RATE_BACKOFF_MS : DEFERRED_BACKOFF_MS;
    this.backoffUntil = Math.max(this.backoffUntil, Date.now() + delay);
    if (this.retried.has(key) || this.retried.size >= MAX_RETRIES) return false;
    this.retried.add(key);
    return true;
  }

  settled(key: string): void { this.retried.delete(key); }

  clear(): void {
    for (const timer of this.watchdogs.values()) clearTimeout(timer);
    this.watchdogs.clear();
    this.retried.clear();
    this.backoffUntil = 0;
  }
}
