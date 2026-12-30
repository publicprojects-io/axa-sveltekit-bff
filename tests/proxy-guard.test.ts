import { describe, expect, it } from "vitest";
import {
  allowedProxyPath,
  crossSiteRefusal,
  forwardedRequestHeaders,
  readBoundedBody,
  upstreamUrl,
} from "../src/proxy-guard.js";

describe("proxy guard", () => {
  it("forwards only api/ and blocks channels, scim, and traversal", () => {
    expect(allowedProxyPath("api/cases")).toBe(true);
    for (const path of [
      "api",
      "scim/v2/Users",
      "api/channels/email",
      "api/Channels/slack/command",
      "api/../scim/v2/Users",
      "api/./cases",
      "api//channels/email",
      "api\\..\\scim",
      "api/x\n",
      "",
    ]) {
      expect(allowedProxyPath(path), path).toBe(false);
    }
  });

  it("supports custom allowed roots and blocked second segments", () => {
    expect(
      allowedProxyPath("v1/items", {
        allowedRoots: ["v1"],
        blockedSecondSegments: ["internal"],
      }),
    ).toBe(true);
    expect(
      allowedProxyPath("v1/internal/x", {
        allowedRoots: ["v1"],
        blockedSecondSegments: ["internal"],
      }),
    ).toBe(false);
  });

  it("re-encodes every segment and drops auth/cookie headers", () => {
    expect(upstreamUrl("http://a/", "api/cases/x?y#z", "?q=1")).toBe(
      "http://a/api/cases/x%3Fy%23z?q=1",
    );
    const out = forwardedRequestHeaders(
      new Headers({
        authorization: "Bearer evil",
        cookie: "a=b",
        origin: "http://x",
        "content-type": "application/json",
      }),
    );
    expect([...out.keys()]).toEqual(["content-type"]);
  });

  it("refuses cross-site writes and bounds request bodies", async () => {
    expect(
      crossSiteRefusal(
        "POST",
        new Headers({ origin: "https://evil.test" }),
        "https://app.test",
      ),
    ).not.toBeNull();
    expect(
      crossSiteRefusal(
        "GET",
        new Headers({ origin: "https://evil.test" }),
        "https://app.test",
      ),
    ).toBeNull();
    const request = () =>
      new Request("http://x", { method: "POST", body: "12345" });
    expect(await readBoundedBody(request(), 4)).toBeNull();
    expect((await readBoundedBody(request(), 5))?.byteLength).toBe(5);
  });
});
