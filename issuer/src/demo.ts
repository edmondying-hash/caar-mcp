/**
 * Optional toy tools. Mounted only when mode is demo and
 * `CAAR_ISSUER_DEMO_TOOLS=1`. No filesystem, shell, or network calls.
 *
 * Callers still obtain a CapCert from `POST /v1/capcerts`. This module only
 * verifies a v1 hop and runs echo, time, or add.
 *
 * `POST /demo/call` takes `X-CAAR-Hop` (the token, bound to `POST /demo/call`
 * and the raw body) and, on a cold cache, `X-CAAR-Present`. A presentation too
 * large for a header goes to `POST /demo/present` first; after either, the
 * bounded ArtifactCache resolves the CapCert by digest and later calls send
 * only the token.
 */

import {
  ArtifactCache,
  Ed25519Signer,
  FunctionRegistry,
  HOP_HEADER,
  PRESENT_HEADER,
  acceptPresentation,
  MemoryNonceStore,
  ScopeViolation,
  ToolPoisoned,
  certNotAfter,
  issueCapcertAsync,
  signReceiptAsync,
  verifyCapcert,
  signToolManifestAsync,
  sameSha256,
  verifyRequestHop,
  type CapCert,
  type SyncSigner,
  type ToolManifest,
  type TrustAnchorRegistry,
} from "caar-mcp";
import { HttpError } from "./http-error.js";
import { parseClientPolicy, type ClientPolicy } from "./policy.js";

export const DEMO_AUDIENCE = "caar-demo-server";
export const DEMO_CLIENT_ID = "demo";
export const DEMO_SUBJECT_ID = "demo-caller";
export const DEMO_CALL_TARGET = "/demo/call";
/** Bounds for the demo ArtifactCache: entries, bytes per artifact, lifetime. */
export const DEMO_CACHE = { maxEntries: 1_024, maxArtifactBytes: 65_536, maxTtlMs: 60 * 60 * 1000 } as const;
/**
 * Lifetime of the demo server's own CapCert. This is not
 * `CAAR_ISSUER_MAX_TTL_SECONDS`. The process re-issues before this ends.
 */
export const DEMO_SERVER_CERT_TTL_MS = 60 * 60 * 1000;
/** Re-issue when the server cert is this close to `not_after`, or already invalid. */
export const DEMO_SERVER_CERT_RENEW_BEFORE_MS = 5 * 60 * 1000;

export function echoTool(args: Record<string, unknown>): { text: string } {
  if (Object.keys(args).length !== 1 || !Object.prototype.hasOwnProperty.call(args, "text")) {
    throw new HttpError(400, "malformed", "echo only accepts text");
  }
  const text = args.text;
  if (typeof text !== "string" || text.length === 0 || text.length > 200) {
    throw new HttpError(400, "malformed", "echo text must be a string of at most 200 characters");
  }
  return { text };
}

export function timeTool(args: Record<string, unknown>): { unix_seconds: number } {
  if (Object.keys(args).length !== 0) {
    throw new HttpError(400, "malformed", "time does not accept arguments");
  }
  return { unix_seconds: Math.floor(Date.now() / 1000) };
}

export function addTool(args: Record<string, unknown>): { sum: number } {
  const keys = Object.keys(args).sort();
  if (keys.length !== 2 || keys[0] !== "a" || keys[1] !== "b") {
    throw new HttpError(400, "malformed", "add accepts a and b");
  }
  const a = requireSafeInt(args.a, "a");
  const b = requireSafeInt(args.b, "b");
  const sum = a + b;
  if (!Number.isSafeInteger(sum)) {
    throw new HttpError(400, "malformed", "sum is outside the safe integer range");
  }
  return { sum };
}

function requireSafeInt(value: unknown, name: string): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value)) {
    throw new HttpError(400, "malformed", `${name} must be a safe integer`);
  }
  return value;
}

const ECHO_SCHEMA = {
  type: "object",
  properties: { text: { type: "string" } },
  required: ["text"],
  additionalProperties: false,
};
const TIME_SCHEMA = { type: "object", properties: {}, additionalProperties: false };
const ADD_SCHEMA = {
  type: "object",
  properties: { a: { type: "integer" }, b: { type: "integer" } },
  required: ["a", "b"],
  additionalProperties: false,
};

export function demoCallerPolicy(maxTtlSeconds: number): ClientPolicy {
  const ttl = Math.min(600, maxTtlSeconds);
  return parseClientPolicy(
    {
      rules: [
        {
          subject_id: DEMO_SUBJECT_ID,
          allow_any_subject_key: true,
          roles: ["caller"],
          scopes: ["demo.add", "demo.echo", "demo.time"],
          tools: ["add", "echo", "time"],
          max_ttl_seconds: ttl,
          require_tool_digests: false,
        },
      ],
    },
    maxTtlSeconds,
  );
}

export interface DemoToolInfo {
  name: string;
  scope: string;
  digest: string;
  input_schema: Record<string, unknown>;
}

export interface DemoState {
  readonly audience: string;
  /** Current server CapCert, re-issued when it is near expiry or already invalid. */
  serverCapcert(): Promise<CapCert>;
  readonly tools: readonly DemoToolInfo[];
  readonly hopHeader: string;
  readonly presentHeader: string;
  manifest(): Promise<ToolManifest>;
  /** Preflight: verify every artifact and cache it, all or nothing. */
  present(presentation: unknown): { accepted: string[] };
  call(header: string, body: Buffer, presentHeader?: string | null): Promise<{
    tool: string;
    result: unknown;
    receipt: unknown;
    serverCapcert: CapCert;
  }>;
}

export async function createDemoState(options: {
  partyId: string;
  epoch: number;
  issuer: SyncSigner;
  anchor: TrustAnchorRegistry;
  /** Test clock. Production uses the wall clock. */
  now?: () => Date;
}): Promise<DemoState> {
  const registry = new FunctionRegistry();
  registry.register(echoTool, {
    name: "echo",
    description: "Return the text argument. A toy tool with no side effects.",
    parameters: ECHO_SCHEMA,
    scopes: ["demo.echo"],
  });
  registry.register(timeTool, {
    name: "time",
    description: "Return the process clock as unix seconds. A toy tool.",
    parameters: TIME_SCHEMA,
    scopes: ["demo.time"],
  });
  registry.register(addTool, {
    name: "add",
    description: "Add two safe integers. A toy tool.",
    parameters: ADD_SCHEMA,
    scopes: ["demo.add"],
  });
  const digests = {
    add: registry.digest("add"),
    echo: registry.digest("echo"),
    time: registry.digest("time"),
  };
  const serverSigner = new Ed25519Signer(null, "demo-server");
  const clock = options.now ?? ((): Date => new Date());

  async function issueServerCert(at: Date): Promise<CapCert> {
    const notBefore = new Date(Math.floor(at.getTime() / 1000) * 1000);
    const notAfter = new Date(notBefore.getTime() + DEMO_SERVER_CERT_TTL_MS);
    return issueCapcertAsync({
      issuerPrivateKey: options.issuer,
      issuerId: options.partyId,
      issuerPartyId: options.partyId,
      subjectId: DEMO_AUDIENCE,
      subjectPublicKey: serverSigner.publicKeyB64u(),
      epoch: options.epoch,
      notBefore,
      notAfter,
      allowedTools: ["add", "echo", "time"],
      allowedScopes: ["demo.add", "demo.echo", "demo.time"],
      toolDigests: digests,
      role: "server",
      anchor: "ten",
      includeAlg: true,
      issuerKeyId: options.issuer.keyId,
    });
  }

  let serverCert = await issueServerCert(clock());
  let renewing: Promise<CapCert> | null = null;
  let cached: { at: number; certId: string; manifest: ToolManifest } | null = null;

  function dueForRenewal(cert: CapCert, at: Date): boolean {
    try {
      verifyCapcert(cert, options.anchor, { now: at, expectedRole: "server" });
    } catch {
      return true;
    }
    const end = certNotAfter(cert as unknown as Record<string, unknown>).getTime();
    return at.getTime() + DEMO_SERVER_CERT_RENEW_BEFORE_MS >= end;
  }

  async function currentCert(): Promise<CapCert> {
    if (renewing !== null) {
      return renewing;
    }
    const at = clock();
    if (!dueForRenewal(serverCert, at)) {
      return serverCert;
    }
    const pending = (async (): Promise<CapCert> => {
      try {
        const cert = await issueServerCert(at);
        serverCert = cert;
        cached = null;
        return cert;
      } catch {
        throw new HttpError(503, "unavailable", "demo server certificate could not be renewed");
      }
    })();
    renewing = pending;
    try {
      return await pending;
    } finally {
      if (renewing === pending) {
        renewing = null;
      }
    }
  }

  const tools: DemoToolInfo[] = [
    { name: "echo", scope: "demo.echo", digest: digests.echo, input_schema: ECHO_SCHEMA },
    { name: "time", scope: "demo.time", digest: digests.time, input_schema: TIME_SCHEMA },
    { name: "add", scope: "demo.add", digest: digests.add, input_schema: ADD_SCHEMA },
  ];
  const nonces = new MemoryNonceStore({ maxEntries: 10_000 });
  const artifacts = new ArtifactCache(DEMO_CACHE);

  return {
    audience: DEMO_AUDIENCE,
    serverCapcert: currentCert,
    tools,
    hopHeader: HOP_HEADER,
    presentHeader: PRESENT_HEADER,
    present(presentation) {
      return acceptPresentation(presentation as never, { anchor: options.anchor, cache: artifacts, now: clock() });
    },
    async manifest() {
      const cert = await currentCert();
      const at = clock();
      if (cached !== null && cached.certId === cert.cert_id && at.getTime() - cached.at < 5 * 60 * 1000) {
        return cached.manifest;
      }
      const remaining = certNotAfter(cert as unknown as Record<string, unknown>).getTime() - at.getTime();
      const manifest = await signToolManifestAsync({
        privateKey: serverSigner,
        capcert: cert,
        anchor: options.anchor,
        registry,
        serviceId: DEMO_AUDIENCE,
        now: at,
        ttlMs: Math.max(1_000, Math.min(DEMO_SERVER_CERT_TTL_MS, remaining - 1_000)),
      });
      cached = { at: at.getTime(), certId: cert.cert_id, manifest };
      return manifest;
    },
    async call(header, body, presentHeader = null) {
      if (body.length > 4_096) {
        throw new HttpError(413, "body_too_large", "request body is too large");
      }
      const cert = await currentCert();
      const at = clock();
      const verified = verifyRequestHop(header, {
        body,
        method: "POST",
        target: DEMO_CALL_TARGET,
        presentHeader,
        anchor: options.anchor,
        nonceCache: nonces,
        cache: artifacts,
        expectedAudience: DEMO_AUDIENCE,
        now: at,
      });
      const spec = registry.get(verified.toolName);
      const live = registry.digest(verified.toolName);
      if (!sameSha256(verified.toolDigest, live)) {
        throw new ToolPoisoned("hop tool_digest does not match the live tool");
      }
      const pinned = cert.tool_digests[verified.toolName];
      if (pinned !== live) {
        throw new ToolPoisoned("live tool does not match the server CapCert tool digest");
      }
      for (const scope of spec.scopes) {
        if (!verified.scopes.includes(scope)) {
          throw new ScopeViolation("hop is missing a scope this tool requires");
        }
      }
      let parsed: unknown;
      try {
        parsed = JSON.parse(body.toString("utf8"));
      } catch {
        throw new HttpError(400, "malformed", "request body is not JSON");
      }
      if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
        throw new HttpError(400, "malformed", "tool arguments must be a JSON object");
      }
      const args = parsed as Record<string, unknown>;
      const result = spec.fn(args);
      const text = JSON.stringify(result);
      const wire = {
        content: [{ type: "text" as const, text }],
        isError: false,
        resultType: "complete",
        structuredContent: { result },
      };
      const receipt = await signReceiptAsync({
        privateKey: serverSigner,
        serverSubjectPublicKey: cert.subject_public_key,
        serverCertId: cert.cert_id,
        hop: verified,
        result: wire,
        now: at,
      });
      return { tool: verified.toolName, result, receipt, serverCapcert: cert };
    },
  };
}
