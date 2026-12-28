/**
 * Time-boxed blanket access: after one user approval, item requests from the
 * granted thread are disclosed without a per-item approval card until that
 * grant expires or is revoked. One grant per thread; threads never end each
 * other's grants. Held in memory only, so a plugin/daemon restart ends them all.
 */
export const MAX_GRANT_HOURS = 24;

export interface AccessGrant {
  threadId: string;
  purpose: string;
  grantedAt: number;
  expiresAt: number;
}

export class AccessGrantStore {
  private readonly grants = new Map<string, AccessGrant>();

  /** Starts or replaces `threadId`'s grant; other threads' grants are untouched. `hours` is clamped to (0, MAX_GRANT_HOURS]. */
  start(threadId: string, hours: number, purpose: string, now = Date.now()): AccessGrant {
    if (!threadId) throw new Error("A grant must be bound to a thread.");
    if (!Number.isFinite(hours) || hours <= 0) throw new Error("Grant duration must be a positive number of hours.");
    const grant = { threadId, purpose, grantedAt: now, expiresAt: now + Math.min(hours, MAX_GRANT_HOURS) * 3_600_000 };
    this.grants.set(threadId, grant);
    return grant;
  }

  /** The live grant for `threadId`, or null if none or expired. */
  activeFor(threadId: string | undefined, now = Date.now()): AccessGrant | null {
    if (!threadId) return null;
    const grant = this.grants.get(threadId);
    if (!grant) return null;
    if (now >= grant.expiresAt) {
      this.grants.delete(threadId);
      return null;
    }
    return grant;
  }

  /** Every live grant, soonest expiry first. */
  list(now = Date.now()): AccessGrant[] {
    for (const threadId of [...this.grants.keys()]) this.activeFor(threadId, now);
    return [...this.grants.values()].sort((a, b) => a.expiresAt - b.expiresAt);
  }

  /** Time left on `threadId`'s grant, or on the longest live grant when no thread is given. */
  remainingMs(threadId?: string, now = Date.now()): number {
    if (threadId) {
      const grant = this.activeFor(threadId, now);
      return grant ? grant.expiresAt - now : 0;
    }
    return Math.max(0, ...this.list(now).map((g) => g.expiresAt - now));
  }

  /** Ends `threadId`'s grant; returns it if one was live. */
  revoke(threadId: string, now = Date.now()): AccessGrant | null {
    const grant = this.activeFor(threadId, now);
    this.grants.delete(threadId);
    return grant;
  }

  /** Ends every grant; returns those that were live. */
  revokeAll(now = Date.now()): AccessGrant[] {
    const live = this.list(now);
    this.grants.clear();
    return live;
  }
}

export const globalAccessGrant = new AccessGrantStore();
