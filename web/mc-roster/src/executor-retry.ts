const MAX_RETRIES = 4;

export class ExecutorRetry {
  private readonly attempts = new Map<string, number>();
  private readonly timers = new Map<string, number>();

  refuse(rejections: Map<string, string>, node: string, code: string, retry: () => void): void {
    rejections.set(node, code);
    const attempt = this.attempts.get(node) ?? 0;
    if (code === "not_found_or_denied" || code === "forbidden" ||
        attempt >= MAX_RETRIES || this.timers.has(node)) return;
    this.attempts.set(node, attempt + 1);
    this.timers.set(node, window.setTimeout(() => {
      this.timers.delete(node);
      if (rejections.get(node) !== code) return;
      rejections.delete(node);
      retry();
    }, 1000 * 2 ** attempt));
  }

  reset(node: string): void {
    window.clearTimeout(this.timers.get(node));
    this.timers.delete(node);
    this.attempts.delete(node);
  }

  clear(): void {
    for (const node of this.attempts.keys()) this.reset(node);
  }
}
