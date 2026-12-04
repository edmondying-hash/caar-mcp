/**
 * HTTP carriage for v1 hops.
 *
 * `X-CAAR-Hop` carries the compact token unchanged. `adg` is SHA-256 of the
 * raw request body and `ctx` is `http:<METHOD> <target>`, so a token cannot
 * move to another method, path, body or transport. `X-CAAR-Present`
 * optionally carries a `caar.present/v1` presentation (unpadded base64url of
 * its JCS bytes). A warm verifier needs only `X-CAAR-Hop`. When the
 * presentation does not fit the header budget, send it once as a preflight
 * (`acceptPresentation` on the server) and retry; `ArtifactUnknown` lists the
 * missing digests.
 */

import {
  type SignHopOptions,
  type SignedHop,
  type VerifiedHop,
  type VerifyHopAsyncOptions,
  type VerifyHopOptions,
  decodeToken,
  httpCtx,
  signHop,
  verifyHop,
  verifyHopAsync,
} from "./hop.js";
import type { AsyncNonceStore, NonceStore } from "./nonce.js";
import { PRESENT_HEADER, decodePresentHeader, encodePresentHeader } from "./present.js";

export const HOP_HEADER = "X-CAAR-Hop";
/** One header line under Nginx's default 8 KiB buffer, with room for the field name. */
export const DEFAULT_HEADER_BUDGET = 7680;

/** Claims of an `X-CAAR-Hop` token after strict syntax checks. Not a verification. */
export function decodeHopHeader(header: string): Record<string, unknown> {
  return decodeToken(header).claims as unknown as Record<string, unknown>;
}

export function signRequestHop(
  options: Omit<SignHopOptions, "arguments" | "requestBody" | "ctx"> & {
    body: Uint8Array;
    method: string;
    target: string;
  },
): SignedHop {
  const { body, method, target, ...rest } = options;
  return signHop({ ...rest, ctx: httpCtx(method, target), arguments: null, requestBody: body });
}

/**
 * Headers for `hop`. With `present`, add `X-CAAR-Present` if it fits `budget`.
 * Check `PRESENT_HEADER in` the result; when absent, preflight the presentation.
 */
export function requestHeaders(
  hop: SignedHop,
  options: { present?: boolean; budget?: number } = {},
): Record<string, string> {
  const { present = false, budget = DEFAULT_HEADER_BUDGET } = options;
  const headers: Record<string, string> = { [HOP_HEADER]: hop.token };
  if (present) {
    const value = encodePresentHeader(hop.presentation());
    if (PRESENT_HEADER.length + 2 + value.length <= budget) {
      headers[PRESENT_HEADER] = value;
    }
  }
  return headers;
}

type RequestVerifyOptions<T> = Omit<T, "arguments" | "body" | "expectedCtx" | "presentation"> & {
  body: Uint8Array;
  method: string;
  target: string;
  presentHeader?: string | null;
};

export function verifyRequestHop(header: string, options: RequestVerifyOptions<VerifyHopOptions>): VerifiedHop {
  const { body, method, target, presentHeader = null, ...rest } = options;
  return verifyHop(header, {
    ...rest,
    body,
    expectedCtx: httpCtx(method, target),
    presentation: presentHeader ? decodePresentHeader(presentHeader) : null,
  });
}

export async function verifyRequestHopAsync(
  header: string,
  options: RequestVerifyOptions<VerifyHopAsyncOptions>,
): Promise<VerifiedHop> {
  const { body, method, target, presentHeader = null, ...rest } = options;
  return verifyHopAsync(header, {
    ...rest,
    body,
    expectedCtx: httpCtx(method, target),
    presentation: presentHeader ? decodePresentHeader(presentHeader) : null,
  });
}

export type { AsyncNonceStore, NonceStore };
