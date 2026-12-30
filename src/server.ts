// Container HTTP entry-point helper for `@sveltejs/adapter-node`.
//
// `adapter-node` infers the page's origin from request headers and assumes `https` unless
// `x-forwarded-proto` says otherwise. Over plain HTTP (local stack / demonstration) a form
// POST's `Origin: http://...` would otherwise mismatch `https://...` and fail SvelteKit's
// cross-site check with 403. Behind a TLS-terminating proxy that sets `x-forwarded-proto`,
// the incoming header is preserved unchanged.

import http from "node:http";

export type NodeHttpHandler = (
  req: http.IncomingMessage,
  res: http.ServerResponse,
  next: () => void,
) => void;

export interface ContainerServerOptions {
  host?: string;
  port?: number;
  fallbackProtocol?: string;
  onListen?: (url: string) => void;
}

export function startContainerServer(
  handler: NodeHttpHandler,
  options?: ContainerServerOptions,
): http.Server {
  const host = options?.host ?? process.env.HOST ?? "0.0.0.0";
  const port = options?.port ?? Number(process.env.PORT ?? 3000);
  const fallback = (
    options?.fallbackProtocol ??
    process.env.UI_PROTOCOL ??
    "http"
  ).toLowerCase();

  const server = http.createServer((req, res) => {
    if (!req.headers["x-forwarded-proto"]) {
      req.headers["x-forwarded-proto"] = fallback;
    }
    handler(req, res, () => {
      res.statusCode = 404;
      res.end();
    });
  });

  server.listen(port, host, () => {
    const url = `http://${host}:${port}`;
    if (options?.onListen) options.onListen(url);
    else console.log(`Listening on ${url}`);
  });

  return server;
}
