/** Fixed-window counter. A full map of unexpired keys fails closed. */
export class FixedWindowLimiter {
  private readonly hits = new Map<string, { start: number; count: number }>();

  constructor(
    private readonly limit: number,
    private readonly windowMs: number,
    private readonly maxKeys: number,
    private readonly now: () => number = Date.now,
  ) {
    if (!Number.isInteger(limit) || limit < 1) {
      throw new RangeError("rate limit must be a positive integer");
    }
    if (!Number.isFinite(windowMs) || windowMs < 1) {
      throw new RangeError("rate window must be positive");
    }
    if (!Number.isInteger(maxKeys) || maxKeys < 1) {
      throw new RangeError("rate limit map size must be a positive integer");
    }
  }

  take(key: string): { allowed: boolean; retryAfterSeconds: number } {
    const now = this.now();
    this.evict(now);
    const current = this.hits.get(key);
    if (current === undefined || now - current.start >= this.windowMs) {
      if (!this.hits.has(key) && this.hits.size >= this.maxKeys) {
        return { allowed: false, retryAfterSeconds: Math.max(1, Math.ceil(this.windowMs / 1000)) };
      }
      this.hits.set(key, { start: now, count: 1 });
      return { allowed: true, retryAfterSeconds: 0 };
    }
    if (current.count >= this.limit) {
      const retry = Math.ceil((this.windowMs - (now - current.start)) / 1000);
      return { allowed: false, retryAfterSeconds: Math.max(1, retry) };
    }
    current.count += 1;
    return { allowed: true, retryAfterSeconds: 0 };
  }

  private evict(now: number): void {
    for (const [key, entry] of this.hits) {
      if (now - entry.start >= this.windowMs) {
        this.hits.delete(key);
      }
    }
  }
}

export interface Limiters {
  ipRead: FixedWindowLimiter;
  ipWrite: FixedWindowLimiter;
  clientWrite: FixedWindowLimiter;
}
