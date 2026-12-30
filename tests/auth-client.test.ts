import { describe, expect, it, vi } from "vitest";
import { createAuthClient } from "../src/auth-client.js";

const auth = createAuthClient(() => "http://auth.internal:5150");

describe("createAuthClient", () => {
  it("sends X-CSRF-Token alongside the session cookie on token exchange", async () => {
    const fetchFn = vi.fn().mockResolvedValue(new Response('{"token":"t"}'));
    const token = await auth.exchangeToken(fetchFn, "sid-1", "csrf-1");
    expect(token).toBe("t");
    expect(fetchFn.mock.calls[0]?.[1]?.headers).toEqual({
      cookie: "__Host-mxi_session=sid-1",
      "x-csrf-token": "csrf-1",
    });
  });

  it("treats 5xx, 408, 429, and network failures as AuthUnavailable", async () => {
    for (const status of [500, 502, 503, 504, 408, 429]) {
      const fetchFn = vi.fn().mockResolvedValue(new Response("x", { status }));
      await expect(auth.exchangeToken(fetchFn, "sid-1")).rejects.toMatchObject({
        name: "AuthUnavailable",
        status,
      });
    }
    const down = vi.fn().mockRejectedValue(new TypeError("fetch failed"));
    await expect(auth.exchangeToken(down, "sid-1")).rejects.toMatchObject({
      name: "AuthUnavailable",
    });
  });

  it("treats 401/403 refusals as null / false rather than outages", async () => {
    const no = () =>
      vi.fn().mockResolvedValue(new Response(null, { status: 403 }));
    expect(await auth.exchangeToken(no(), "sid-1")).toBeNull();
    expect(
      await auth.requestMagicLink(no(), "a@example.test", "https://app.test"),
    ).toBe(false);
  });

  it("builds oidcLoginUrl with encoded return_url", () => {
    const url = auth.oidcLoginUrl("https://app.example.test");
    expect(url).toBe(
      "http://auth.internal:5150/api/auth/oidc/login?return_url=https%3A%2F%2Fapp.example.test",
    );
  });
});
