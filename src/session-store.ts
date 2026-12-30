// Where OpenID Connect sessions live (RG-12). Two stores behind one asynchronous interface:
//
// - `MemorySessionStore`: in this process. The default. One front-end replica, or several with
//   sticky sessions; a restart signs everyone out.
// - `RedisSessionStore`: in Redis, so any replica can serve any request, a restart signs nobody
//   out, and a session ends everywhere at once. Sessions hold the identity provider's tokens,
//   so use `rediss://` (TLS) and a password, and keep Redis off the public network.
//
// Which one is chosen by `OIDC_SESSION_STORE` (`memory` or `redis`) and `REDIS_URL`; see
// `session-store-instance.ts`.

import {
  OidcStore,
  type LoginTransaction,
  type NewSession,
  type OidcSession,
} from "./oidc-session.js";

/** The right to refresh one session's tokens. */
export interface RefreshLock {
  /** Whether enough of it is left to ask the provider and store the answer before it lapses. */
  timeToSpend(): boolean;
  release(): Promise<void>;
}

export interface SessionStore {
  startTransaction(
    state: string,
    tx: Omit<LoginTransaction, "expiresAt">,
  ): Promise<void>;
  /** Take (and spend) the login transaction for `state`; `null` if unknown, spent or expired. */
  takeTransaction(state: string): Promise<LoginTransaction | null>;
  createSession(p: NewSession): Promise<OidcSession>;
  /** The live session for a cookie value (and mark it used), or `null`. Throws when the store cannot say. */
  get(id: string | null | undefined): Promise<OidcSession | null>;
  /**
   * Write refreshed tokens back, only over the token generation they were made from (`revision`; none
   * counts as 0). `false`: the session ended, or a newer generation is stored, and nothing was written.
   */
  save(session: OidcSession, overRevision: number): Promise<boolean>;
  delete(id: string | null | undefined): Promise<void>;
  /** End the session only if it still holds this token generation; `false` if it does not. */
  deleteIfUnchanged(id: string, revision: number): Promise<boolean>;
  /**
   * Take the right to refresh this session's tokens, among every replica that shares the store.
   * `null` while another holds it. It lapses after `REFRESH_LOCK_MS`.
   */
  lockRefresh(id: string): Promise<RefreshLock | null>;
  /** Whether this session id ended because it was idle; asking forgets it. */
  endedIdle(id: string | null | undefined): Promise<boolean>;
  /** Idle seconds before sign-out; `0` turns the idle timeout off. */
  setIdleSeconds(seconds: number): void;
}

/** The in-process store, as the asynchronous interface. */
export class MemorySessionStore implements SessionStore {
  constructor(private readonly inner: OidcStore = new OidcStore()) {}
  async startTransaction(
    state: string,
    tx: Omit<LoginTransaction, "expiresAt">,
  ): Promise<void> {
    this.inner.startTransaction(state, tx);
  }
  async takeTransaction(state: string): Promise<LoginTransaction | null> {
    return this.inner.takeTransaction(state);
  }
  async createSession(p: NewSession): Promise<OidcSession> {
    return this.inner.createSession(p);
  }
  async get(id: string | null | undefined): Promise<OidcSession | null> {
    return this.inner.get(id);
  }
  async save(session: OidcSession, overRevision: number): Promise<boolean> {
    return this.inner.replace(session, overRevision);
  }
  async delete(id: string | null | undefined): Promise<void> {
    this.inner.delete(id);
  }
  async deleteIfUnchanged(id: string, revision: number): Promise<boolean> {
    if (this.inner.revisionOf(id) !== revision) return false;
    this.inner.delete(id);
    return true;
  }
  async lockRefresh(): Promise<RefreshLock> {
    // One process holds these sessions, and `accessTokenFor` already shares one refresh inside it.
    return { timeToSpend: () => true, release: async () => {} };
  }
  async endedIdle(id: string | null | undefined): Promise<boolean> {
    return this.inner.endedIdle(id);
  }
  setIdleSeconds(seconds: number): void {
    this.inner.setIdleSeconds(seconds);
  }
}
