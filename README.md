# `axa-sveltekit-bff`

Shared SvelteKit Backend-for-Frontend (BFF) security, OpenID Connect (PKCE + RS256 JWKS verification + single-flight token refresh), cookie policy, auth-service client (with `X-CSRF-Token`), reverse-proxy guard, response security headers, and container HTTP entry-point helpers.

Built so applications sharing the `axa` / Lily architecture keep their browser sessions strictly opaque (`HttpOnly` cookies only — bearer tokens never reach the browser) and apply security fixes once instead of copying server modules across repositories.

## Entry points

- **`axa-sveltekit-bff`** — pure Node modules with zero SvelteKit imports:
  - `oidc`: Authorization Code + PKCE, discovery, JWKS fetch, RS256 ID-token verification, `exchangeCode`, `refreshTokens`, `safeReturnPath`, `isOutage`, `loggableReason`
  - `oidc-session` & `session-store`: `OidcStore`, `MemorySessionStore`, `SessionStore`, `RefreshLock`, single-flight `accessTokenFor`, `providerMetadata`, `signingKeys`, `resetOidcCaches`
  - `auth-client`: `createAuthClient`, `AuthUnavailable` (magic-link verification/request, session-to-token exchange with `X-CSRF-Token`, signout, OIDC federation login URL)
  - `cookie-policy`: parameterised `__Host-` / `Secure` / `HttpOnly` cookie policy with fail-closed local-HTTP loopback opt-in
  - `proxy-guard`: `allowedProxyPath`, `forwardedRequestHeaders`, `upstreamUrl`, `crossSiteRefusal`, `readBoundedBody`
  - `security-headers`: `SECURITY_HEADERS`, `HSTS_VALUE`, `isHttps`, `applySecurityHeaders`
  - `session`, `secret-file`, `patience`: `SESSION_COOKIE`, `CSRF_COOKIE`, `parseCookie`, `cookieFromResponse`, `readEnvOrFile`, `within`
- **`axa-sveltekit-bff/kit`** — thin SvelteKit factories (type-only `@sveltejs/kit` imports; receive `{ redirect, error }` from the host app):
  - `createCookieHelpers`, `createBearerResolver`, `createBffHandle`, `createProxyHandler`, `createOidcStartHandler`, `createOidcCallbackHandler`, `createSsoHandler`
- **`axa-sveltekit-bff/server`** — Node HTTP entry-point helper:
  - `startContainerServer` (sets fallback `x-forwarded-proto` when absent behind local HTTP)

## Development

```bash
pnpm install
pnpm run lint
pnpm run check
pnpm run build
pnpm run test
```

## Status

Extracted from Enterprise Service Management (`enterprise-service-management-ui-with-svelte`). Not yet independently security-reviewed or verified against a live Entra ID / Keycloak provider or Redis session store.
