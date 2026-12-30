// BFF server-side calls to the shared authentication service (never bundled into
// the browser). The server holds the session cookie and exchanges it for short-lived
// access tokens, always attaching `X-CSRF-Token` when present.

import { within } from "./patience.js";
import { SESSION_COOKIE } from "./session.js";

type FetchFn = typeof fetch;

/** How long one call from a page may take, all its requests to the authentication service together. */
export const AUTH_PATIENCE_MS = 5_000;
/** How long a magic link may take, asked for or used: the service sends an email before it answers, and a link works only once. */
export const LINK_PATIENCE_MS = 15_000;

/**
 * The authentication service cannot answer for now: it is down, too slow, or has a fault. It says nothing about who
 * is signed in, so a caller must not read it as "signed out" (AU-177).
 */
export class AuthUnavailable extends Error {
  override name = "AuthUnavailable";
  /** The status it answered with, if it answered. */
  status?: number;

  constructor(why: unknown, status?: number) {
    super(
      `the authentication service cannot answer: ${why instanceof Error ? why.message : String(why)}`,
    );
    this.status = status;
  }
}

export interface AuthClientOptions {
  /** Session cookie name expected by the upstream auth service (defaults to `SESSION_COOKIE`). */
  sessionCookie?: string;
  /** Time limit in ms for token exchange and signout (defaults to `5000`). */
  patienceMs?: number;
  /** Time limit in ms for magic-link requests and verification (defaults to `15000`). */
  linkPatienceMs?: number;
}

export interface AuthClient {
  verifyMagicLink(fetchFn: FetchFn, token: string): Promise<Response>;
  requestMagicLink(
    fetchFn: FetchFn,
    email: string,
    returnUrl: string,
  ): Promise<boolean>;
  exchangeToken(
    fetchFn: FetchFn,
    sid: string,
    csrf?: string | null,
  ): Promise<string | null>;
  signout(fetchFn: FetchFn, sid: string, csrf?: string | null): Promise<void>;
  oidcLoginUrl(originForReturn: string): string;
}

const noDecision = (status: number) =>
  status >= 500 || status === 408 || status === 429;

/** Creates a server-side client for the shared authentication service. */
export function createAuthClient(
  authApiUrl: () => string,
  options?: AuthClientOptions,
): AuthClient {
  const sessionCookie = options?.sessionCookie ?? SESSION_COOKIE;
  const patienceMs = options?.patienceMs ?? AUTH_PATIENCE_MS;
  const linkPatienceMs = options?.linkPatienceMs ?? LINK_PATIENCE_MS;

  const base = () => authApiUrl().replace(/\/+$/, "");

  async function ask<T>(
    fetchFn: FetchFn,
    path: string,
    init: RequestInit & { signal: AbortSignal },
    read: (res: Response) => T | Promise<T>,
  ): Promise<T> {
    try {
      const res = await fetchFn(`${base()}${path}`, init);
      if (noDecision(res.status))
        throw new AuthUnavailable(`it answered ${res.status}`, res.status);
      return await read(res);
    } catch (e) {
      throw e instanceof AuthUnavailable ? e : new AuthUnavailable(e);
    }
  }

  async function inTime<T>(
    ms: number,
    calls: (signal: AbortSignal) => Promise<T>,
  ): Promise<T> {
    try {
      return await within(ms, calls);
    } catch (e) {
      throw e instanceof AuthUnavailable ? e : new AuthUnavailable(e);
    }
  }

  async function exchange(
    fetchFn: FetchFn,
    sid: string,
    csrf: string | null | undefined,
    signal: AbortSignal,
  ): Promise<string | null> {
    return ask(
      fetchFn,
      "/api/auth/token",
      {
        method: "POST",
        headers: {
          cookie: `${sessionCookie}=${sid}`,
          // The session's synchroniser token: without it the service answers 403.
          ...(csrf ? { "x-csrf-token": csrf } : {}),
        },
        signal,
      },
      async (res) => {
        if (!res.ok) return null;
        const body = (await res.json()) as { token?: string };
        if (!body.token) throw new Error("it answered without a token");
        return body.token;
      },
    );
  }

  return {
    verifyMagicLink(fetchFn, token) {
      return inTime(linkPatienceMs, (signal) =>
        ask(
          fetchFn,
          `/api/auth/magic-link/${encodeURIComponent(token)}`,
          { signal },
          (res) => res,
        ),
      );
    },

    requestMagicLink(fetchFn, email, returnUrl) {
      return inTime(linkPatienceMs, (signal) =>
        ask(
          fetchFn,
          "/api/auth/magic-link",
          {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ email, return_url: returnUrl }),
            signal,
          },
          (res) => res.ok,
        ),
      );
    },

    exchangeToken(fetchFn, sid, csrf) {
      return inTime(patienceMs, (signal) =>
        exchange(fetchFn, sid, csrf, signal),
      );
    },

    async signout(fetchFn, sid, csrf) {
      await inTime(patienceMs, async (signal) => {
        const token = await exchange(fetchFn, sid, csrf, signal);
        if (!token) return;
        await fetchFn(`${base()}/api/auth/signout`, {
          method: "POST",
          headers: { authorization: `Bearer ${token}` },
          signal,
        });
      });
    },

    oidcLoginUrl(originForReturn) {
      const params = new URLSearchParams({ return_url: originForReturn });
      return `${base()}/api/auth/oidc/login?${params.toString()}`;
    },
  };
}
