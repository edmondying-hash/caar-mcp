/**
 * HTTP carriage for v1 hops.
 *
 * `X-CAAR-Hop` carries the compact token unchanged. `adg` is unpadded
 * base64url SHA-256 of the raw request body and `ctx` is
 * `http:<METHOD> <target>`, so a token cannot move to another method, path,
 * body or transport. `X-CAAR-Present` optionally carries a `caar.present/v1`
 * presentation (unpadded base64url of its JCS bytes). A warm verifier needs
 * only `X-CAAR-Hop`. When the presentation does not fit the header budget,
 * send it once as a preflight (`acceptPresentation` on the server) and retry;
 * `ArtifactUnknown` lists the missing digests.
 *
 * SLH-DSA subjects are body-only. This module refuses to emit or accept an
 * SLH-DSA hop token on `X-CAAR-Hop` or inside `X-CAAR-Present`. Carry those
 * hops in MCP `_meta.caar` or the function-call body.
 */

import { Malformed } from "./errors.js";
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
import { ALG_SLHDSA_SHA2_128F, ALG_SLHDSA_SHA2_128S } from "./pq.js";
import { PRESENT_HEADER, decodePresentHeader, encodePresentHeader } from "./present.js";

export const HOP_HEADER = "X-CAAR-Hop";
/** One header line under Nginx's default 8 KiB buffer, with room for the field name. */
export const DEFAULT_HEADER_BUDGET = 7680;

const SLH_ALGS = new Set<string>([ALG_SLHDSA_SHA2_128S, ALG_SLHDSA_SHA2_128F]);

function refuseSlhHeader(token: string, headerName: string): void {
  const alg = decodeToken(token).claims.alg;
  if (SLH_ALGS.has(alg)) {
    throw new Malformed(
      `SLH-DSA subjects are body-only; carry this hop in MCP _meta or the function-call body, not ${headerName}`,
    );
  }
}

/** Claims of an `X-CAAR-Hop` token after strict syntax checks. Not a verification. */
export function decodeHopHeader(header: string): Record<string, unknown> {
  refuseSlhHeader(header, HOP_HEADER);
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
  const hop = signHop({ ...rest, ctx: httpCtx(method, target), arguments: null, requestBody: body });
  refuseSlhHeader(hop.token, HOP_HEADER);
  return hop;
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
  refuseSlhHeader(hop.token, HOP_HEADER);
  const headers: Record<string, string> = { [HOP_HEADER]: hop.token };
  if (present) {
    const presentation = hop.presentation();
    for (const token of presentation.hops ?? []) {
      refuseSlhHeader(token, PRESENT_HEADER);
    }
    const value = encodePresentHeader(presentation);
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

function presentationForHeader(presentHeader: string | null): ReturnType<typeof decodePresentHeader> | null {
  if (!presentHeader) {
    return null;
  }
  const presentation = decodePresentHeader(presentHeader);
  for (const token of presentation.hops ?? []) {
    refuseSlhHeader(token, PRESENT_HEADER);
  }
  return presentation;
}

export function verifyRequestHop(header: string, options: RequestVerifyOptions<VerifyHopOptions>): VerifiedHop {
  const { body, method, target, presentHeader = null, ...rest } = options;
  refuseSlhHeader(header, HOP_HEADER);
  return verifyHop(header, {
    ...rest,
    body,
    expectedCtx: httpCtx(method, target),
    presentation: presentationForHeader(presentHeader),
  });
}

export async function verifyRequestHopAsync(
  header: string,
  options: RequestVerifyOptions<VerifyHopAsyncOptions>,
): Promise<VerifiedHop> {
  const { body, method, target, presentHeader = null, ...rest } = options;
  refuseSlhHeader(header, HOP_HEADER);
  return verifyHopAsync(header, {
    ...rest,
    body,
    expectedCtx: httpCtx(method, target),
    presentation: presentationForHeader(presentHeader),
  });
}

export type { AsyncNonceStore, NonceStore };
