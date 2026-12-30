import { describe, expect, it } from "vitest";
import {
  cookiePolicy,
  ignoredOptInReason,
  localHttpCookies,
  type CookiePolicySettings,
} from "../src/cookie-policy.js";

const LOCAL: CookiePolicySettings = {
  env: "local",
  localHttpCookies: "true",
};
const secureNames = {
  secure: true,
  session: "__Host-mxi_session",
  csrf: "__Host-mxi_csrf",
  oidc: "__Host-mxi_oidc",
  oidcTx: "__Host-mxi_oidc_tx",
  relaxed: false,
};

describe("cookiePolicy stays secure unless env=local, opt-in=true, and origin is http loopback", () => {
  const cases: [string, string, CookiePolicySettings][] = [
    ["nothing set", "http://localhost:5173", {}],
    [
      "env unset, opt-in set",
      "http://localhost:5173",
      { localHttpCookies: "true" },
    ],
    [
      "production",
      "http://localhost:5173",
      { env: "production", localHttpCookies: "true" },
    ],
    ["local without opt-in", "http://localhost:5173", { env: "local" }],
    [
      "local, opt-in not true",
      "http://localhost:5173",
      { env: "local", localHttpCookies: "1" },
    ],
    ["https loopback", "https://localhost:5173", LOCAL],
    ["non-loopback http", "http://example.org:5173", LOCAL],
    ["private IP", "http://192.168.1.20:5173", LOCAL],
  ];
  for (const [name, origin, settings] of cases) {
    it(name, () => {
      expect(localHttpCookies(new URL(origin), settings)).toBe(false);
      expect(cookiePolicy(new URL(origin), settings)).toEqual(secureNames);
    });
  }

  it("relaxes Secure and prefixes port when all three hold", () => {
    expect(cookiePolicy(new URL("http://localhost:5173"), LOCAL)).toEqual({
      secure: false,
      session: "mxi_session_5173",
      csrf: "mxi_csrf_5173",
      oidc: "mxi_oidc_5173",
      oidcTx: "mxi_oidc_tx_5173",
      relaxed: true,
    });
  });

  it("supports custom cookie prefixes and env var names", () => {
    expect(
      cookiePolicy(new URL("https://app.example.org"), {}, { prefix: "app" }),
    ).toMatchObject({
      session: "__Host-app_session",
      csrf: "__Host-app_csrf",
    });
    expect(
      ignoredOptInReason(
        new URL("http://localhost:5173"),
        { localHttpCookies: "true" },
        { envVarName: "ESM_ENV" },
      ),
    ).toMatch(/ESM_ENV/);
  });
});
