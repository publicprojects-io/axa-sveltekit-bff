import type { error, redirect } from "@sveltejs/kit";
import type { OidcSession } from "../oidc-session.js";

/** Host app's SvelteKit control-flow helpers (passed in to avoid dual-package `instanceof` mismatches). */
export interface KitControl {
  redirect: typeof redirect;
  error: typeof error;
}

/** Minimum `App.Locals` fields managed by the BFF hook and bearer resolver. */
export interface BffLocals {
  sessionId: string | null;
  csrf: string | null;
  oidc: OidcSession | null;
  oidcUnavailable?: boolean;
}

/** Deployment options for the OIDC login flow that are not part of the OIDC protocol itself. */
export interface OidcDeploymentOptions {
  /** Fixed redirect URI; otherwise built from the request's origin. */
  redirectUri?: string;
  /** Hard session length in seconds (default 8 hours). */
  sessionSeconds: number;
  /** Sign out after this many seconds without a request; `0` turns it off (default 30 minutes). */
  idleSeconds: number;
  /** Also end the provider's session on sign-out (RP-initiated logout). */
  endProviderSession: boolean;
}

/** Standard cookie attributes returned by `cookieOptions`. */
export interface BffCookieAttributes {
  readonly path: "/";
  readonly httpOnly: true;
  readonly secure: boolean;
  readonly sameSite: "lax";
}
