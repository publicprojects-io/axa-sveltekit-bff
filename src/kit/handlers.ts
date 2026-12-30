// Thin SvelteKit factories built on top of `@axa/sveltekit-bff` core modules.
// Uses type-only imports from `@sveltejs/kit` and receives `redirect`/`error` from
// the host app so `instanceof Redirect` / `HttpError` always match the host runtime.

import type { RequestHandler } from "@sveltejs/kit";
import type { Handle } from "@sveltejs/kit/hooks";
import type { AuthClient } from "../auth-client.js";
import {
  cookiePolicy,
  ignoredOptInReason,
  type CookiePolicy,
  type CookiePolicyOptions,
  type CookiePolicySettings,
} from "../cookie-policy.js";
import {
  OidcError,
  authorizationUrl,
  exchangeCode,
  isOutage,
  loggableReason,
  pkcePair,
  randomToken,
  safeReturnPath,
  verifyIdToken,
  type OidcConfig,
} from "../oidc.js";
import {
  TX_TTL_MS,
  accessTokenFor,
  providerMetadata,
  signingKeys,
} from "../oidc-session.js";
import {
  allowedProxyPath,
  crossSiteRefusal,
  forwardedRequestHeaders,
  readBoundedBody,
  upstreamUrl,
  type ProxyPathOptions,
} from "../proxy-guard.js";
import { applySecurityHeaders, isHttps } from "../security-headers.js";
import type { SessionStore } from "../session-store.js";
import type {
  BffCookieAttributes,
  BffLocals,
  KitControl,
  OidcDeploymentOptions,
} from "./types.js";

/** Creates `cookiesFor` and `cookieOptions` bound to one app's cookie settings, warning once if an opt-in is ignored. */
export function createCookieHelpers(
  getSettings: () => CookiePolicySettings,
  options?: CookiePolicyOptions & { optInVarName?: string },
): {
  cookiesFor(url: URL): CookiePolicy;
  cookieOptions(url: URL): BffCookieAttributes;
} {
  let warned = false;
  const optInVar = options?.optInVarName ?? "LOCAL_HTTP_COOKIES";

  function cookiesFor(url: URL): CookiePolicy {
    const settings = getSettings();
    if (!warned) {
      const why = ignoredOptInReason(url, settings, options);
      if (why) {
        warned = true;
        console.warn(
          `${optInVar} is set and was ignored: ${why}. The secure cookies are used.`,
        );
      }
    }
    return cookiePolicy(url, settings, options);
  }

  function cookieOptions(url: URL): BffCookieAttributes {
    return {
      path: "/",
      httpOnly: true,
      secure: cookiesFor(url).secure,
      sameSite: "lax",
    } as const;
  }

  return { cookiesFor, cookieOptions };
}

/** Resolves a request's server-side sign-in state into a bearer token for upstream API calls. */
export function createBearerResolver(deps: {
  auth: AuthClient;
  oidcConfig: () => OidcConfig | null;
  sessions: () => SessionStore;
}): {
  bearerFor(locals: BffLocals, fetchFn: typeof fetch): Promise<string | null>;
  signedIn(locals: BffLocals): boolean;
} {
  async function bearerFor(
    locals: BffLocals,
    fetchFn: typeof fetch,
  ): Promise<string | null> {
    if (locals.sessionId) {
      return deps.auth.exchangeToken(fetchFn, locals.sessionId, locals.csrf);
    }
    if (locals.oidcUnavailable) throw new Error("the session store is away");
    const cfg = deps.oidcConfig();
    if (!locals.oidc || !cfg) return null;
    return accessTokenFor(deps.sessions(), locals.oidc, {
      fetchFn,
      cfg,
      meta: () => providerMetadata(fetchFn, cfg.issuer),
    });
  }

  function signedIn(locals: BffLocals): boolean {
    return Boolean(locals.sessionId || locals.oidc || locals.oidcUnavailable);
  }

  return { bearerFor, signedIn };
}

/** Creates the SvelteKit `handle` hook enforcing opaque session loading, idle timeout redirect, and security headers. */
export function createBffHandle(deps: {
  redirect: KitControl["redirect"];
  cookiesFor: (url: URL) => CookiePolicy;
  cookieOptions: (url: URL) => BffCookieAttributes;
  oidcOptions: () => Pick<OidcDeploymentOptions, "idleSeconds">;
  sessions: () => SessionStore;
  /** Paths accessible without a session (defaults to `["/signin", "/verify"]`). */
  openPaths?: readonly string[];
  /** Sign-in path for redirects (defaults to `"/signin"`). */
  signInPath?: string;
  /** Route prefixes that handle their own auth status codes (defaults to `["/api/"]`). */
  skipRedirectPrefixes?: readonly string[];
}): Handle {
  const openPaths = deps.openPaths ?? ["/signin", "/verify"];
  const signInPath = deps.signInPath ?? "/signin";
  const skipPrefixes = deps.skipRedirectPrefixes ?? ["/api/"];

  return async ({ event, resolve }) => {
    const locals = event.locals as unknown as BffLocals;
    const https = isHttps(
      event.url,
      event.request.headers.get("x-forwarded-proto"),
    );
    const names = deps.cookiesFor(event.url);
    const store = deps.sessions();
    store.setIdleSeconds(deps.oidcOptions().idleSeconds);

    locals.sessionId = event.cookies.get(names.session) ?? null;
    locals.csrf = event.cookies.get(names.csrf) ?? null;
    const oidcCookie = event.cookies.get(names.oidc);
    try {
      locals.oidc = await store.get(oidcCookie);
    } catch (e) {
      console.error(`session store unavailable: ${(e as Error).message}`);
      locals.oidc = null;
      locals.oidcUnavailable = true;
    }

    const { pathname } = event.url;
    const reading = event.request.method === "GET";
    const open = openPaths.some(
      (p) => pathname === p || pathname.startsWith(`${p}/`),
    );
    const skipped = skipPrefixes.some((p) => pathname.startsWith(p));
    const idle = !locals.oidc && (await store.endedIdle(oidcCookie));
    if (idle) event.cookies.delete(names.oidc, deps.cookieOptions(event.url));

    const isSignedIn = Boolean(
      locals.sessionId || locals.oidc || locals.oidcUnavailable,
    );
    if (
      reading &&
      !isSignedIn &&
      event.route.id !== null &&
      !open &&
      !skipped
    ) {
      deps.redirect(303, idle ? `${signInPath}?error=oidc_idle` : signInPath);
    }

    const response = await resolve(event);
    applySecurityHeaders(response.headers, https);
    return response;
  };
}

/** Creates the `GET /signin/oidc` handler starting an Authorization Code + PKCE transaction. */
export function createOidcStartHandler(deps: {
  redirect: KitControl["redirect"];
  error: KitControl["error"];
  oidcConfig: () => OidcConfig | null;
  oidcOptions: () => Pick<OidcDeploymentOptions, "redirectUri">;
  sessions: () => SessionStore;
  cookiesFor: (url: URL) => CookiePolicy;
  cookieOptions: (url: URL) => BffCookieAttributes;
  signInPath?: string;
  callbackPath?: string;
  locale?: string;
}): RequestHandler {
  const signInPath = deps.signInPath ?? "/signin";
  const callbackPath = deps.callbackPath ?? "/signin/oidc/callback";
  const locale = deps.locale ?? "en";

  return async ({ url, cookies, fetch }) => {
    const cfg = deps.oidcConfig();
    if (!cfg)
      deps.error(404, "Sign-in with an identity provider is not enabled");

    let meta;
    try {
      meta = await providerMetadata(fetch, cfg.issuer);
    } catch (e) {
      console.error(`oidc sign-in not started: ${(e as Error).message}`);
      deps.redirect(303, `${signInPath}?error=oidc_unavailable`);
    }

    const state = randomToken();
    const nonce = randomToken();
    const { verifier, challenge } = pkcePair();
    const redirectUri =
      deps.oidcOptions().redirectUri ?? `${url.origin}${callbackPath}`;
    const returnTo = safeReturnPath(url.searchParams.get("return"));
    try {
      await deps.sessions().startTransaction(state, {
        nonce,
        verifier,
        returnTo,
        redirectUri,
        locale,
      });
    } catch (e) {
      console.error(
        `oidc sign-in not started: session store: ${(e as Error).message}`,
      );
      deps.redirect(303, `${signInPath}?error=oidc_unavailable`);
    }
    cookies.set(deps.cookiesFor(url).oidcTx, state, {
      ...deps.cookieOptions(url),
      maxAge: TX_TTL_MS / 1000,
    });
    deps.redirect(
      303,
      authorizationUrl(meta, cfg, { state, nonce, challenge, redirectUri }),
      { external: true },
    );
  };
}

/** Creates the `GET /signin/oidc/callback` handler verifying state, PKCE exchange, and RS256 ID token. */
export function createOidcCallbackHandler(deps: {
  redirect: KitControl["redirect"];
  error: KitControl["error"];
  oidcConfig: () => OidcConfig | null;
  oidcOptions: () => Pick<OidcDeploymentOptions, "sessionSeconds">;
  sessions: () => SessionStore;
  cookiesFor: (url: URL) => CookiePolicy;
  cookieOptions: (url: URL) => BffCookieAttributes;
  signInPath?: string;
}): RequestHandler {
  const signInPath = deps.signInPath ?? "/signin";

  return async ({ url, cookies, fetch }) => {
    const cfg = deps.oidcConfig();
    if (!cfg)
      deps.error(404, "Sign-in with an identity provider is not enabled");

    const fail = (reason: string): never => {
      console.warn(`oidc sign-in refused: ${reason}`);
      deps.redirect(303, `${signInPath}?error=oidc`);
    };
    const unavailable = (reason: string): never => {
      console.error(`oidc sign-in not finished: ${reason}`);
      deps.redirect(303, `${signInPath}?error=oidc_unavailable`);
    };

    const state = url.searchParams.get("state") ?? "";
    const names = deps.cookiesFor(url);
    const bound = cookies.get(names.oidcTx) ?? "";
    cookies.delete(names.oidcTx, deps.cookieOptions(url));

    let tx;
    try {
      tx = state ? await deps.sessions().takeTransaction(state) : null;
    } catch (e) {
      unavailable(`session store: ${(e as Error).message}`);
    }
    if (!tx || !bound || bound !== state) fail("state");

    const denied = url.searchParams.get("error");
    if (denied) {
      const reason = `provider error ${loggableReason(denied)}`;
      if (["server_error", "temporarily_unavailable"].includes(denied)) {
        unavailable(reason);
      }
      if (denied !== "access_denied") fail(reason);
      console.warn(`oidc sign-in refused: ${reason}`);
      deps.redirect(303, `${signInPath}?error=oidc_denied`);
    }
    const code = url.searchParams.get("code");
    if (!code) fail("no code");

    let session;
    try {
      const meta = await providerMetadata(fetch, cfg.issuer);
      const tokens = await exchangeCode(fetch, meta, cfg, {
        code: code as string,
        verifier: tx!.verifier,
        redirectUri: tx!.redirectUri,
      });
      if (!tokens.id_token) throw new OidcError("id_token", "no ID token");
      const expect = {
        issuer: meta.issuer,
        audience: cfg.clientId,
        nonce: tx!.nonce,
        tenantId: cfg.tenantId,
      };
      let claims;
      try {
        claims = verifyIdToken(
          tokens.id_token,
          await signingKeys(fetch, meta),
          expect,
        );
      } catch (e) {
        if (
          !(e instanceof OidcError) ||
          e.message !== "no matching signing key"
        )
          throw e;
        claims = verifyIdToken(
          tokens.id_token,
          await signingKeys(fetch, meta, true),
          expect,
        );
      }
      session = await deps.sessions().createSession({
        accessToken: tokens.access_token,
        refreshToken: tokens.refresh_token,
        idToken: tokens.id_token,
        expiresInSeconds: tokens.expires_in,
        sessionSeconds: deps.oidcOptions().sessionSeconds,
        claims,
      });
    } catch (e) {
      const reason = e instanceof OidcError ? e.code : (e as Error).message;
      if (isOutage(e)) unavailable(reason);
      fail(reason);
    }

    cookies.set(names.oidc, session!.id, {
      ...deps.cookieOptions(url),
      maxAge: deps.oidcOptions().sessionSeconds,
    });
    deps.redirect(303, tx!.returnTo);
  };
}

/** Creates the `GET /signin/sso` handler redirecting to the shared auth service's OIDC federation entry point. */
export function createSsoHandler(deps: {
  redirect: KitControl["redirect"];
  error: KitControl["error"];
  enabled: () => boolean;
  auth: Pick<AuthClient, "oidcLoginUrl">;
}): RequestHandler {
  return ({ url }) => {
    if (!deps.enabled()) {
      deps.error(404, "SSO sign-in is not enabled for this deployment");
    }
    deps.redirect(303, deps.auth.oidcLoginUrl(url.origin), { external: true });
  };
}

function problem(status: number, detail: string): Response {
  return new Response(JSON.stringify({ status, detail }), {
    status,
    headers: {
      "content-type": "application/problem+json",
      "cache-control": "no-store",
    },
  });
}

/** Creates a SvelteKit BFF reverse proxy handler that attaches the server-side bearer token without exposing it to the browser. */
export function createProxyHandler(deps: {
  apiUrl: () => string;
  bearerFor: (
    locals: BffLocals,
    fetchFn: typeof fetch,
  ) => Promise<string | null>;
  pathOptions?: ProxyPathOptions;
  maxBodyBytes?: number;
  timeoutMs?: number;
  relayHeaders?: readonly string[];
  /** Custom upstream fetch (defaults to `globalThis.fetch` so app cookies/Origin are never forwarded). */
  upstreamFetch?: typeof fetch;
}): RequestHandler {
  const maxBodyBytes = deps.maxBodyBytes ?? 2 * 1024 * 1024;
  const timeoutMs = deps.timeoutMs ?? 30_000;
  const relayHeaders = deps.relayHeaders ?? [
    "content-type",
    "retry-after",
    "idempotent-replayed",
  ];

  return async ({ request, params, url, locals, fetch }) => {
    const refusal = crossSiteRefusal(
      request.method,
      request.headers,
      url.origin,
    );
    if (refusal) return problem(403, refusal);
    const targetPath = params.path ?? "";
    if (!allowedProxyPath(targetPath, deps.pathOptions)) {
      return problem(404, "unknown API path");
    }

    let token: string | null;
    try {
      token = await deps.bearerFor(locals as unknown as BffLocals, fetch);
    } catch (e) {
      console.error(`no token for a request: ${(e as Error).message}`);
      return problem(
        503,
        "your sign-in could not be checked just now; try again",
      );
    }
    if (!token) return problem(401, "authentication required");

    const headers = forwardedRequestHeaders(request.headers);
    headers.set("authorization", `Bearer ${token}`);

    const init: RequestInit = {
      method: request.method,
      headers,
      redirect: "manual",
      signal: AbortSignal.timeout(timeoutMs),
    };
    if (request.method !== "GET" && request.method !== "HEAD") {
      const body = await readBoundedBody(request, maxBodyBytes);
      if (body === null) return problem(413, "request body exceeds the limit");
      init.body = body;
    }

    let upstream: Response;
    const doFetch = deps.upstreamFetch ?? globalThis.fetch;
    try {
      upstream = await doFetch(
        upstreamUrl(deps.apiUrl(), targetPath, url.search),
        init,
      );
    } catch {
      return problem(502, "the service could not be reached");
    }

    const relayed = new Headers({ "cache-control": "no-store" });
    for (const name of relayHeaders) {
      const value = upstream.headers.get(name);
      if (value) relayed.set(name, value);
    }
    return new Response(upstream.body, {
      status: upstream.status,
      headers: relayed,
    });
  };
}
