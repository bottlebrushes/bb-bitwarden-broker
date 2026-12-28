export class BitwardenSessionStore {
  private sessionToken: string | null = null;
  private expiresAt: number = 0;
  private timer: NodeJS.Timeout | null = null;
  private readonly defaultTtlMs: number;
  private readonly waiters = new Set<() => void>();

  constructor(defaultTtlMs = 15 * 60 * 1000) {
    this.defaultTtlMs = defaultTtlMs;
  }

  setSession(token: string, ttlMs = this.defaultTtlMs): void {
    if (!token || typeof token !== "string") {
      throw new Error("Invalid session token string.");
    }
    this.sessionToken = token.trim();
    this.expiresAt = Date.now() + ttlMs;
    clearTimeout(this.timer ?? undefined);
    this.timer = setTimeout(() => {
      this.lock();
    }, ttlMs);
    if (typeof this.timer.unref === "function") {
      this.timer.unref();
    }
    for (const wake of [...this.waiters]) wake();
  }

  /** Resolves once a session is set (e.g. another thread's unlock card was submitted); rejects when `signal` aborts. */
  waitForSession(signal: AbortSignal): Promise<void> {
    const { promise, resolve, reject } = Promise.withResolvers<void>();
    if (this.getSession()) {
      resolve();
      return promise;
    }
    const done = () => {
      this.waiters.delete(done);
      signal.removeEventListener("abort", stop);
      resolve();
    };
    const stop = () => {
      this.waiters.delete(done);
      reject(signal.reason);
    };
    if (signal.aborted) {
      stop();
      return promise;
    }
    this.waiters.add(done);
    signal.addEventListener("abort", stop, { once: true });
    return promise;
  }

  getSession(): string | null {
    if (!this.sessionToken) return null;
    if (Date.now() >= this.expiresAt) {
      this.lock();
      return null;
    }
    return this.sessionToken;
  }

  touch(extendMs = this.defaultTtlMs): void {
    if (this.sessionToken && Date.now() < this.expiresAt) {
      this.setSession(this.sessionToken, extendMs);
    }
  }

  lock(): void {
    this.sessionToken = null;
    this.expiresAt = 0;
    if (this.timer) {
      clearTimeout(this.timer);
      this.timer = null;
    }
  }

  getRemainingTtlMs(): number {
    if (!this.sessionToken) return 0;
    const remaining = this.expiresAt - Date.now();
    return remaining > 0 ? remaining : 0;
  }
}

export const globalSessionStore = new BitwardenSessionStore();
