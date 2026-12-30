import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { readEnvOrFile } from "../src/secret-file.js";
import {
  HSTS_VALUE,
  applySecurityHeaders,
  isHttps,
} from "../src/security-headers.js";
import { cookieFromResponse, parseCookie } from "../src/session.js";

describe("security headers, secret files, and session cookie parsing", () => {
  it("applies security headers without overwriting existing ones and gates HSTS on HTTPS", () => {
    const httpHeaders = applySecurityHeaders(
      new Headers({ "X-Frame-Options": "SAMEORIGIN" }),
      false,
    );
    expect(httpHeaders.get("X-Frame-Options")).toBe("SAMEORIGIN");
    expect(httpHeaders.get("X-Content-Type-Options")).toBe("nosniff");
    expect(httpHeaders.get("Strict-Transport-Security")).toBeNull();

    const httpsHeaders = applySecurityHeaders(new Headers(), true);
    expect(httpsHeaders.get("Strict-Transport-Security")).toBe(HSTS_VALUE);
    expect(isHttps(new URL("http://app"), "https, http")).toBe(true);
    expect(isHttps(new URL("http://app"), "http")).toBe(false);
  });

  it("reads secrets from env or _FILE and fails closed when both or empty", () => {
    const dir = mkdtempSync(join(tmpdir(), "axa-bff-"));
    try {
      const file = join(dir, "secret");
      writeFileSync(file, "top-secret\n", "utf8");
      expect(readEnvOrFile(undefined, file, "S", "S_FILE")).toBe("top-secret");
      expect(readEnvOrFile("direct", undefined, "S", "S_FILE")).toBe("direct");
      expect(
        readEnvOrFile(undefined, undefined, "S", "S_FILE"),
      ).toBeUndefined();
      expect(() => readEnvOrFile("a", file, "S", "S_FILE")).toThrow(/not both/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("extracts named cookies from Set-Cookie headers", () => {
    expect(
      parseCookie(
        "__Host-mxi_session=abc; Path=/; HttpOnly",
        "__Host-mxi_session",
      ),
    ).toBe("abc");
    const res = new Response(null, {
      headers: { "set-cookie": "__Host-mxi_csrf=tok123; Path=/; Secure" },
    });
    expect(cookieFromResponse(res, "__Host-mxi_csrf")).toBe("tok123");
  });
});
