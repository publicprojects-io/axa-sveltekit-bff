// Which cookies the browser gets, and how they are marked (RE-32).
//
// The session and sign-in cookies are `__Host-`, `Secure` and `HttpOnly`. There is one exception, an explicit opt-in that is
// never a default: Safari refuses `Secure` cookies over `http://localhost`, so a local sign-in loses its session there. The
// exception applies only when ALL THREE hold:
//   1. the environment is explicitly `local` (unset, empty or anything else is not),
//   2. a separate opt-in is set (`true`), and
//   3. the app's own origin is an `http://` loopback address (`localhost`, `127.0.0.1` or `[::1]`).
// Then the cookies drop `Secure` and the `__Host-` prefix and carry the port in their name, because cookies on `localhost`
// are shared across ports. If any one is missing the exception is ignored and the secure cookies are used; this never fails open.

export interface CookiePolicySettings {
  /** Environment name; must be `"local"` (case-insensitive) to allow relaxed local cookies. */
  env?: string;
  /** Explicit opt-in flag; must be `"true"` (case-insensitive) to allow relaxed local cookies. */
  localHttpCookies?: string;
}

export interface CookiePolicyOptions {
  /** Cookie base prefix (defaults to `"mxi"` -> `__Host-mxi_session`, etc.). */
  prefix?: string;
  /** Environment variable name shown in diagnostics when an opt-in is ignored (defaults to `"APP_ENV"`). */
  envVarName?: string;
}

export interface CookiePolicy {
  /** The `Secure` attribute. */
  secure: boolean;
  /** The session cookie the browser holds, when the authentication service's session id is used. */
  session: string;
  /** That session's CSRF token, which the authentication service wants back on a token exchange. */
  csrf: string;
  /** The OpenID Connect session cookie. */
  oidc: string;
  /** The cookie that binds an OpenID Connect callback to the browser that started it. */
  oidcTx: string;
  /** Whether the local-HTTP exception is in force. */
  relaxed: boolean;
}

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);

function isTrue(value: string | undefined): boolean {
  return (value ?? "").trim().toLowerCase() === "true";
}

function isLocalEnvironment(settings: CookiePolicySettings): boolean {
  return (settings.env ?? "").trim().toLowerCase() === "local";
}

function isHttpLoopback(url: URL): boolean {
  return url.protocol === "http:" && LOOPBACK_HOSTS.has(url.hostname);
}

/** Whether the exception is in force: the environment, the opt-in and the origin all agree. */
export function localHttpCookies(
  url: URL,
  settings: CookiePolicySettings,
): boolean {
  return (
    isLocalEnvironment(settings) &&
    isTrue(settings.localHttpCookies) &&
    isHttpLoopback(url)
  );
}

/** Why an opt-in that was set is not in force, or `null` when it was not set or is in force. */
export function ignoredOptInReason(
  url: URL,
  settings: CookiePolicySettings,
  options?: CookiePolicyOptions,
): string | null {
  if (!isTrue(settings.localHttpCookies)) return null;
  if (!isLocalEnvironment(settings)) {
    const name = options?.envVarName ?? "APP_ENV";
    return `${name} is not \`local\``;
  }
  if (!isHttpLoopback(url)) {
    return "the origin is not an http:// loopback address";
  }
  return null;
}

export function cookiePolicy(
  url: URL,
  settings: CookiePolicySettings,
  options?: CookiePolicyOptions,
): CookiePolicy {
  const prefix = options?.prefix ?? "mxi";
  if (localHttpCookies(url, settings)) {
    const port = url.port || "80";
    return {
      secure: false,
      session: `${prefix}_session_${port}`,
      csrf: `${prefix}_csrf_${port}`,
      oidc: `${prefix}_oidc_${port}`,
      oidcTx: `${prefix}_oidc_tx_${port}`,
      relaxed: true,
    };
  }
  return {
    secure: true,
    session: `__Host-${prefix}_session`,
    csrf: `__Host-${prefix}_csrf`,
    oidc: `__Host-${prefix}_oidc`,
    oidcTx: `__Host-${prefix}_oidc_tx`,
    relaxed: false,
  };
}
