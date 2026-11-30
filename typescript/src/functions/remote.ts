/**
 * Minimal remote boundary for enterprise functions (`POST /call` and `GET /manifest`).
 *
 * `FunctionVerifier.handleRequest` is the boundary: one JSON object in, one
 * JSON object out. `functionHttpServer` (Node `node:http`) and
 * `functionFetchHandler` (standard Fetch API `Request -> Response`) expose that
 * same boundary. Neither terminates TLS.
 */

import http from "node:http";
import { AddressInfo } from "node:net";
import { CaarError, Malformed } from "../errors.js";
import {
  FUNCTIONS_VERSION,
  FunctionCallErrorResponse,
  FunctionCallRequest,
  FunctionVerifier,
} from "./dispatch.js";

export const MAX_HTTP_BODY = 1_048_576;
export const CALL_PATH = "/call";
export const MANIFEST_PATH = "/manifest";

export function boundaryError(code: string, message: string): FunctionCallErrorResponse {
  return {
    v: FUNCTIONS_VERSION,
    ok: false,
    caar_code: code,
    message,
  };
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function manifestResponse(verifier: FunctionVerifier): [number, Record<string, unknown>] {
  try {
    const manifest = verifier.publishedManifest({ refreshIfExpired: true });
    if (manifest === null) {
      return [404, boundaryError("malformed", "no tool manifest has been published") as unknown as Record<string, unknown>];
    }
    return [200, manifest as unknown as Record<string, unknown>];
  } catch (err) {
    if (err instanceof CaarError) {
      return [503, boundaryError(err.code, err.message) as unknown as Record<string, unknown>];
    }
    throw err;
  }
}

function outcomeFromRaw(verifier: FunctionVerifier, raw: Buffer): [Record<string, unknown>, number] {
  if (raw.length > MAX_HTTP_BODY) {
    return [boundaryError("malformed", "request body is too large") as unknown as Record<string, unknown>, 400];
  }
  let payload: unknown;
  try {
    payload = JSON.parse(raw.toString("utf-8"));
  } catch {
    return [boundaryError("malformed", "request body is not JSON") as unknown as Record<string, unknown>, 400];
  }
  if (!isPlainObject(payload)) {
    return [boundaryError("malformed", "request body must be a JSON object") as unknown as Record<string, unknown>, 400];
  }
  const outcome = verifier.handleRequest(payload);
  const status = outcome.ok === true ? 200 : 400;
  return [outcome as unknown as Record<string, unknown>, status];
}

export interface RunningFunctionHttpServer {
  readonly url: string;
  readonly manifestUrl: string;
  readonly server: http.Server;
  close(): Promise<void>;
  [Symbol.asyncDispose](): Promise<void>;
}

/** Start a Node HTTP server serving `POST /call` and `GET /manifest`. */
export async function startFunctionHttpServer(
  verifier: FunctionVerifier,
  options: { host?: string; port?: number } = {},
): Promise<RunningFunctionHttpServer> {
  if (!(verifier instanceof FunctionVerifier)) {
    throw new Malformed("verifier must be a FunctionVerifier");
  }
  const { host = "127.0.0.1", port = 0 } = options;

  const server = http.createServer((req, res) => {
    const pathname = (req.url ?? "").split("?", 1)[0];
    if (req.method === "GET") {
      if (pathname !== MANIFEST_PATH) {
        sendJson(res, 404, boundaryError("malformed", "function boundary path is /manifest"));
        return;
      }
      const [status, body] = manifestResponse(verifier);
      sendJson(res, status, body);
      return;
    }
    if (req.method === "POST") {
      if (pathname !== CALL_PATH) {
        sendJson(res, 404, boundaryError("malformed", "function boundary path is /call"));
        return;
      }
      const chunks: Buffer[] = [];
      let total = 0;
      let aborted = false;
      req.on("data", (chunk: Buffer) => {
        if (aborted) {
          return;
        }
        total += chunk.length;
        if (total > MAX_HTTP_BODY) {
          aborted = true;
          sendJson(res, 400, boundaryError("malformed", "request body is too large"));
          req.destroy();
          return;
        }
        chunks.push(chunk);
      });
      req.on("end", () => {
        if (aborted) {
          return;
        }
        try {
          const [outcome, status] = outcomeFromRaw(verifier, Buffer.concat(chunks));
          sendJson(res, status, outcome);
        } catch (err) {
          res.statusCode = 500;
          res.end(String(err));
        }
      });
      req.on("error", () => {
        // Client disconnected cleanly.
      });
      return;
    }
    sendJson(res, 404, boundaryError("malformed", "function boundary path is /call"));
  });

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, host, () => {
      server.removeListener("error", reject);
      resolve();
    });
  });

  const addr = server.address() as AddressInfo;
  const boundHost = addr.address.includes(":") ? `[${addr.address}]` : addr.address;
  const url = `http://${boundHost}:${addr.port}${CALL_PATH}`;
  const manifestUrl = serviceManifestUrl(url);

  const close = (): Promise<void> =>
    new Promise((resolve, reject) => {
      server.close((err) => (err ? reject(err) : resolve()));
    });

  return {
    url,
    manifestUrl,
    server,
    close,
    [Symbol.asyncDispose]: close,
  };
}

function sendJson(res: http.ServerResponse, status: number, body: unknown): void {
  const raw = Buffer.from(JSON.stringify(body), "utf-8");
  res.writeHead(status, {
    "Content-Type": "application/json",
    "Content-Length": String(raw.length),
  });
  res.end(raw);
}

/**
 * Standard Fetch API handler (`(req: Request) => Promise<Response>`), the
 * TypeScript/Node/Edge equivalent of Python's `function_asgi_app`.
 *
 * Handles `POST /call`, `GET /manifest`, body size limits, and clean
 * `AbortSignal` disconnect.
 */
export function functionFetchHandler(
  verifier: FunctionVerifier,
): (req: Request) => Promise<Response> {
  if (!(verifier instanceof FunctionVerifier)) {
    throw new Malformed("verifier must be a FunctionVerifier");
  }

  return async (req: Request): Promise<Response> => {
    const pathname = new URL(req.url).pathname;
    if (req.method === "GET" && pathname === MANIFEST_PATH) {
      const [status, body] = manifestResponse(verifier);
      return jsonResponse(status, body);
    }
    if (req.method !== "POST" || pathname !== CALL_PATH) {
      return jsonResponse(404, boundaryError("malformed", "function boundary path is /call"));
    }
    if (req.signal?.aborted) {
      return new Response(null, { status: 499 });
    }
    let buf: Buffer;
    try {
      const reader = req.body?.getReader();
      if (!reader) {
        buf = Buffer.alloc(0);
      } else {
        const chunks: Uint8Array[] = [];
        let total = 0;
        while (true) {
          if (req.signal?.aborted) {
            await reader.cancel().catch(() => undefined);
            return new Response(null, { status: 499 });
          }
          const { done, value } = await reader.read();
          if (done) {
            break;
          }
          total += value.byteLength;
          if (total > MAX_HTTP_BODY) {
            await reader.cancel().catch(() => undefined);
            return jsonResponse(400, boundaryError("malformed", "request body is too large"));
          }
          chunks.push(value);
        }
        buf = Buffer.concat(chunks);
      }
    } catch {
      if (req.signal?.aborted) {
        return new Response(null, { status: 499 });
      }
      return jsonResponse(400, boundaryError("malformed", "failed to read request body"));
    }
    const [outcome, status] = outcomeFromRaw(verifier, buf);
    return jsonResponse(status, outcome);
  };
}

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

/** POST a signed call. Returns `[httpStatus, body]` for both 200 and 400. */
export async function postFunctionCall(
  url: string,
  request: FunctionCallRequest | Record<string, unknown>,
  options: { timeoutMs?: number } = {},
): Promise<[number, Record<string, unknown>]> {
  const { timeoutMs = 5000 } = options;
  const response = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(request),
    signal: AbortSignal.timeout(timeoutMs),
  });
  let body: unknown;
  try {
    body = await response.json();
  } catch {
    throw new Malformed("function boundary did not return JSON");
  }
  if (!isPlainObject(body)) {
    throw new Malformed("function boundary did not return an object");
  }
  return [response.status, body];
}

/** `GET /manifest` URL for a `startFunctionHttpServer` call URL. */
export function serviceManifestUrl(callUrl: string): string {
  if (typeof callUrl !== "string" || !callUrl.endsWith(CALL_PATH)) {
    throw new Malformed("function call URL must end with /call");
  }
  return `${callUrl.slice(0, -CALL_PATH.length)}${MANIFEST_PATH}`;
}

/** GET a published tool manifest. Returns `[httpStatus, body]`. */
export async function getManifest(
  url: string,
  options: { timeoutMs?: number } = {},
): Promise<[number, Record<string, unknown>]> {
  const { timeoutMs = 5000 } = options;
  const response = await fetch(url, {
    method: "GET",
    signal: AbortSignal.timeout(timeoutMs),
  });
  let body: unknown;
  try {
    body = await response.json();
  } catch {
    throw new Malformed("function boundary did not return JSON");
  }
  if (!isPlainObject(body)) {
    throw new Malformed("function boundary did not return an object");
  }
  return [response.status, body];
}
