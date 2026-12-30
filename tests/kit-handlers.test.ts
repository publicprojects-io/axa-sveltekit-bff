import { error, redirect } from "@sveltejs/kit";
import { describe, expect, it, vi } from "vitest";
import { createAuthClient } from "../src/auth-client.js";
import { MemorySessionStore } from "../src/session-store.js";
import {
  createBearerResolver,
  createCookieHelpers,
  createProxyHandler,
  createSsoHandler,
} from "../src/kit/index.js";
import { startContainerServer } from "../src/server.js";

describe("SvelteKit BFF factories and container server", () => {
  it("createProxyHandler enforces cross-site, path allow-list, auth, and strips browser headers", async () => {
    const auth = createAuthClient(() => "http://auth.internal");
    const { bearerFor } = createBearerResolver({
      auth,
      oidcConfig: () => null,
      sessions: () => new MemorySessionStore(),
    });
    const upstreamFetch = vi.fn().mockResolvedValue(
      new Response('{"ok":true}', {
        status: 200,
        headers: {
          "content-type": "application/json",
          "idempotent-replayed": "true",
        },
      }),
    );
    const handler = createProxyHandler({
      apiUrl: () => "http://api.internal",
      bearerFor,
      upstreamFetch,
    });

    const eventFetch = vi
      .fn()
      .mockResolvedValue(new Response('{"token":"tok-123"}'));
    const res = await handler({
      request: new Request("https://app.test/api/proxy/api/cases", {
        method: "POST",
        headers: {
          origin: "https://app.test",
          authorization: "Bearer browser-evil",
          cookie: "secret=1",
          "content-type": "application/json",
        },
        body: '{"subject":"Help"}',
      }),
      params: { path: "api/cases" },
      url: new URL("https://app.test/api/proxy/api/cases"),
      locals: { sessionId: "sid-1", csrf: "csrf-1", oidc: null },
      fetch: eventFetch,
    } as never);

    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(res.headers.get("idempotent-replayed")).toBe("true");
    const [calledUrl, calledInit] = upstreamFetch.mock.calls[0] as [
      string,
      RequestInit,
    ];
    expect(calledUrl).toBe("http://api.internal/api/cases");
    const sentHeaders = calledInit.headers as Headers;
    expect(sentHeaders.get("authorization")).toBe("Bearer tok-123");
    expect(sentHeaders.get("cookie")).toBeNull();
  });

  it("createCookieHelpers returns secure defaults and warns once on ignored opt-in", () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    try {
      const { cookiesFor, cookieOptions } = createCookieHelpers(
        () => ({ env: "production", localHttpCookies: "true" }),
        { envVarName: "ESM_ENV", optInVarName: "ESM_LOCAL_HTTP_COOKIES" },
      );
      expect(cookiesFor(new URL("http://localhost:5173")).secure).toBe(true);
      expect(cookieOptions(new URL("http://localhost:5173")).secure).toBe(true);
      expect(warn).toHaveBeenCalledTimes(1);
    } finally {
      warn.mockRestore();
    }
  });

  it("createSsoHandler returns 404 when disabled and 303 redirect when enabled", () => {
    const auth = createAuthClient(() => "http://auth.internal");
    const off = createSsoHandler({
      redirect,
      error,
      enabled: () => false,
      auth,
    });
    expect(() =>
      off({ url: new URL("https://app.test/signin/sso") } as never),
    ).toThrow();
    const on = createSsoHandler({
      redirect,
      error,
      enabled: () => true,
      auth,
    });
    try {
      on({ url: new URL("https://app.test/signin/sso") } as never);
      expect.unreachable("expected redirect");
    } catch (e) {
      expect(e).toMatchObject({
        status: 303,
        location:
          "http://auth.internal/api/auth/oidc/login?return_url=https%3A%2F%2Fapp.test",
      });
    }
  });

  it("startContainerServer injects fallback x-forwarded-proto when missing", async () => {
    let seenProto: string | string[] | undefined;
    let ready!: () => void;
    const listening = new Promise<void>((r) => {
      ready = r;
    });
    const server = startContainerServer(
      (req, res) => {
        seenProto = req.headers["x-forwarded-proto"];
        res.statusCode = 200;
        res.end("ok");
      },
      {
        host: "127.0.0.1",
        port: 0,
        fallbackProtocol: "http",
        onListen: () => ready(),
      },
    );
    try {
      await listening;
      const addr = server.address();
      if (!addr || typeof addr === "string") throw new Error("no address");
      const res = await fetch(`http://127.0.0.1:${addr.port}/`);
      expect(res.status).toBe(200);
      expect(seenProto).toBe("http");
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});
