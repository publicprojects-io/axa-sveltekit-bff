# Changelog

## 0.1.0 (Unreleased)

Initial extraction of the shared SvelteKit BFF layer into `@axa/sveltekit-bff`:
- Pure Node core (`@axa/sveltekit-bff`): OIDC PKCE + RS256 ID-token/JWKS verification, single-flight session refresh with idle timeouts, parameterised `__Host-` cookie policy, proxy guard, security headers, `_FILE` secret loader, timeout helper, and auth-service client sending `X-CSRF-Token` on session-to-token exchange.
- SvelteKit helpers (`@axa/sveltekit-bff/kit`): hook, reverse proxy, bearer resolver, cookie helper, and `/signin/{oidc,oidc/callback,sso}` route factories.
- Container server helper (`@axa/sveltekit-bff/server`): `startContainerServer` with fallback `x-forwarded-proto`.

Not yet published to npm, not yet independently security-reviewed, and not yet verified against a live Entra ID, Keycloak, or Redis instance.
