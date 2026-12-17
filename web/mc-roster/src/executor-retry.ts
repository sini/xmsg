const MAX_RETRIES = 4;

interface SubEntry {
  a: number;
  t?: number;
  r?: number;
  k?: boolean;
}

export class ExecutorRetry {
  private readonly s = new Map<string, SubEntry>();

  private e(k: string): SubEntry {
    let v = this.s.get(k);
    if (!v) this.s.set(k, v = { a: 0 });
    return v;
  }

  private clr(v: SubEntry): void {
    if (v.t !== undefined) {
      window.clearTimeout(v.t);
      v.t = undefined;
    }
  }

  refuse(rejections: Map<string, string>, node: string, code: string, retry: () => void): void {
    const v = this.e(node);
    if (v.r !== undefined) {
      this.clr(v);
      v.r = undefined;
      v.k = false;
    }
    rejections.set(node, code);
    if (code === "not_found_or_denied" || code === "forbidden" ||
        v.a >= MAX_RETRIES || v.t !== undefined) return;
    v.t = window.setTimeout(() => {
      v.t = undefined;
      if (rejections.get(node) !== code) return;
      rejections.delete(node);
      retry();
    }, 1000 * 2 ** v.a++);
  }

  track(k: string, reqId: number, onTimeout: () => void, ms = 2_500): void {
    const v = this.e(k);
    this.clr(v);
    v.r = reqId;
    v.k = false;
    v.t = window.setTimeout(() => {
      v.t = undefined;
      if (v.r !== reqId) return;
      v.r = undefined;
      v.k = false;
      const cap = Math.min(16_000, 500 * 2 ** v.a++);
      v.t = window.setTimeout(() => {
        v.t = undefined;
        onTimeout();
      }, Math.floor(cap * (0.5 + Math.random() * 0.5)));
    }, ms);
  }

  ack(k: string, reqId: number): boolean {
    const v = this.s.get(k);
    if (!v || v.r !== reqId) return false;
    v.k = true;
    return true;
  }

  awaitingAck(k: string): boolean {
    const v = this.s.get(k);
    return v !== undefined && v.r !== undefined && !v.k;
  }

  useful(k: string): void {
    const v = this.s.get(k);
    if (!v || (v.r !== undefined && !v.k)) return;
    this.clr(v);
    this.s.delete(k);
  }

  reset(node: string): void {
    const v = this.s.get(node);
    if (!v) return;
    this.clr(v);
    this.s.delete(node);
  }

  clear(): void {
    for (const v of this.s.values()) this.clr(v);
    this.s.clear();
  }
}
