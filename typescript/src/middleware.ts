/**
 * MCP client and server middleware using `@modelcontextprotocol/sdk`.
 *
 * Attestation rides the official `_meta.caar` field (`caar.mcp/v1`):
 * `{v, hop: <token>, present?}`. On failure the server refuses `tools/call`
 * with an `McpError` carrying `data.caar_code` (and `data.missing` for an
 * `artifact_unknown` cache miss) before the tool runs. On success it appends a
 * signed `caar.receipt/v1` and `server_capcert` under `_meta.caar`.
 *
 * `tools/call` is gated and receipted; `tools/list` carries a signed
 * `caar.tool-manifest/v0` under `_meta.caar.manifest` so a client can pin the
 * listing before its first call. `resources/read` and `prompts/get` pass
 * through unsigned (same scope as Python `caar-mcp`).
 */

import { KeyObject } from "node:crypto";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import {
  CallToolRequestSchema,
  ErrorCode,
  ListToolsRequestSchema,
  McpError,
} from "@modelcontextprotocol/sdk/types.js";
import { toolBindingDigest } from "./binding.js";
import { canonicalize, jsonDigest, sameSha256 } from "./canonical.js";
import {
  CapCert,
  ROLE_CALLER,
  ROLE_SERVER,
  loadCapcertSet,
  serverCapcertsForCall,
  verifyCapcert,
} from "./capcert.js";
import {
  ArtifactUnknown,
  CaarError,
  Malformed,
  ReceiptInvalid,
  ScopeViolation,
  ToolPoisoned,
  UnknownTool,
} from "./errors.js";
import { type EventCallback, emit } from "./events.js";
import { FunctionRegistry } from "./functions/registry.js";
import { type ArgumentValidator, validateArguments } from "./functions/schema.js";
import { signToolManifest, verifyToolManifest } from "./functions/manifest.js";
import {
  DEFAULT_FUTURE_SKEW_MS,
  DownstreamGrant,
  CTX_MCP,
  type SignedHop,
  VerifiedHop,
  decodeToken,
  signHop,
  verifyHop,
} from "./hop.js";
import { ArtifactCache, type ArtifactStore, type PresentationWire } from "./present.js";
import { publicKeyB64u, sameDigest, samePublicKey } from "./keys.js";
import { DEFAULT_FRESHNESS_WINDOW_MS, NonceCache, NonceStore } from "./nonce.js";
import {
  ReceiptBody,
  WireToolResult,
  resultDigestFromWire,
  signReceipt,
  verifyReceipt,
} from "./receipt.js";
import { utcNow } from "./timeutil.js";

export const META_VERSION = "caar.mcp/v1";
export type NowFn = () => Date;

export type McpToolHandler = (
  args: Record<string, unknown>,
) => unknown | Promise<unknown>;

export interface LiveMcpTool {
  name: string;
  description: string;
  parameters: Record<string, unknown>;
  fn: McpToolHandler;
  scopes: ReadonlySet<string>;
  bindings?: Record<string, unknown>;
}

export interface RegisterMcpToolOptions {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
  scopes: string[];
  fn: McpToolHandler;
  bindings?: Record<string, unknown>;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/**
 * Tools whose live description, schema, and code are what CapCert pins.
 *
 * Registers `tools/list` on the provided MCP `Server` and tracks the live
 * mutable tool records so any post-issuance tamper is caught on `tools/call`.
 */
export class AttestedTools {
  readonly server: Server;
  readonly requiredScopes = new Map<string, ReadonlySet<string>>();
  private readonly _tools = new Map<string, LiveMcpTool>();

  constructor(server: Server) {
    this.server = server;
    this.server.setRequestHandler(ListToolsRequestSchema, async () => this.wireList());
  }

  /** The unsigned `tools/list` wire result for the currently live tools. */
  wireList(): {
    tools: Array<{
      name: string;
      description: string;
      inputSchema: {
        type: "object";
        properties?: Record<string, object>;
        required?: string[];
      };
    }>;
  } {
    return {
      tools: [...this._tools.values()].map((tool) => ({
        name: tool.name,
        description: tool.description,
        inputSchema: structuredClone(tool.parameters) as {
          type: "object";
          properties?: Record<string, object>;
          required?: string[];
        },
      })),
    };
  }

  /** Snapshot of the live tool records, in registration order. */
  liveTools(): LiveMcpTool[] {
    return [...this._tools.values()];
  }

  /** A temporary registry over the live tools, for signing `tools/list`. */
  liveRegistry(): FunctionRegistry {
    const registry = new FunctionRegistry();
    for (const tool of this._tools.values()) {
      registry.register(tool.fn as (args: Record<string, unknown>) => unknown, {
        name: tool.name,
        description: tool.description,
        parameters: tool.parameters,
        scopes: [...tool.scopes],
        bindings: tool.bindings,
      });
    }
    return registry;
  }

  register(options: RegisterMcpToolOptions): LiveMcpTool {
    const { name, description, inputSchema, scopes, fn, bindings } = options;
    if (typeof name !== "string" || !name) {
      throw new Malformed("tool name must be a non-empty string");
    }
    if (this._tools.has(name)) {
      throw new Malformed(`tool '${name}' is already registered`);
    }
    if (typeof description !== "string" || !description) {
      throw new Malformed("tool description must be a non-empty string");
    }
    if (!isPlainObject(inputSchema)) {
      throw new Malformed("tool inputSchema must be a JSON object");
    }
    canonicalize(inputSchema);
    if (!Array.isArray(scopes) || !scopes.every((s) => typeof s === "string" && s.length > 0)) {
      throw new Malformed("tool scopes must be non-empty strings");
    }
    // Fail early if fn cannot be bound.
    toolBindingDigest({
      name,
      description,
      inputSchema,
      fn,
      bindings,
    });
    const live: LiveMcpTool = {
      name,
      description,
      parameters: structuredClone(inputSchema),
      fn,
      scopes: new Set(scopes),
      bindings,
    };
    this._tools.set(name, live);
    this.requiredScopes.set(name, live.scopes);
    return live;
  }

  live(name: string): LiveMcpTool {
    const tool = this._tools.get(name);
    if (!tool) {
      throw new ScopeViolation(`tool '${name}' is not registered on this server`);
    }
    return tool;
  }

  digest(name: string): string {
    const tool = this.live(name);
    return toolBindingDigest({
      name: tool.name,
      description: tool.description,
      inputSchema: tool.parameters,
      fn: tool.fn,
      bindings: tool.bindings,
    });
  }
}

export interface CaarServerMiddlewareOptions {
  anchor: unknown;
  attested: AttestedTools;
  serverPrivateKey: KeyObject;
  serverCapcert: CapCert;
  nonceCache?: NonceStore;
  now?: NowFn;
  maxFutureSkewMs?: number;
  freshnessWindowMs?: number;
  revoked?: ReadonlySet<string> | null;
  serverBackingCapcerts?: readonly CapCert[] | null;
  /** Verified CapCerts and parent hops, so a client may omit `_meta.caar.present` once seen. */
  artifactCache?: ArtifactStore;
  /** Replaces the built-in JSON Schema argument check. It must throw on invalid arguments. */
  argumentValidator?: ArgumentValidator | null;
  /** Optional verification observability callback. */
  onEvent?: EventCallback | null;
}

function toWireResult(value: unknown): WireToolResult {
  if (isPlainObject(value) && Array.isArray(value.content)) {
    return {
      content: value.content,
      isError: Boolean(value.isError ?? false),
      resultType: typeof value.resultType === "string" && value.resultType ? value.resultType : "complete",
      structuredContent: value.structuredContent === undefined ? null : value.structuredContent,
    };
  }
  const text = typeof value === "string" ? value : canonicalize(value).toString("utf-8");
  return {
    content: [{ type: "text", text }],
    isError: false,
    resultType: "complete",
    structuredContent: { result: value },
  };
}

function extractCaarObject(params: Record<string, unknown>): Record<string, unknown> {
  const meta = params._meta;
  if (isPlainObject(meta) && isPlainObject(meta.caar)) {
    return meta.caar;
  }
  throw new Malformed("tools/call is missing _meta.caar");
}

function hopFromMeta(caar: Record<string, unknown>): string {
  if (caar.v !== META_VERSION) {
    throw new Malformed("unsupported _meta.caar version");
  }
  const unknown = Object.keys(caar).filter((key) => !["v", "hop", "present"].includes(key));
  if (unknown.length > 0) {
    throw new Malformed(`_meta.caar has unknown fields: ${unknown.sort().join(", ")}`);
  }
  if (typeof caar.hop !== "string") {
    throw new Malformed("_meta.caar.hop must be a hop token string");
  }
  return caar.hop;
}

function enforceServerPolicy(
  attested: AttestedTools,
  serverCert: CapCert,
  hop: VerifiedHop,
): LiveMcpTool {
  const required = attested.requiredScopes.get(hop.toolName);
  if (!required) {
    throw new ScopeViolation(`tool '${hop.toolName}' is not an attested tool`);
  }
  const hopScopes = new Set(hop.scopes);
  for (const scope of required) {
    if (!hopScopes.has(scope)) {
      throw new ScopeViolation("hop is missing a scope this tool requires");
    }
  }
  if (!serverCert.allowed_tools.includes(hop.toolName)) {
    throw new ScopeViolation("server CapCert does not allow this tool");
  }
  const serverScopes = new Set(serverCert.allowed_scopes);
  for (const scope of hop.scopes) {
    if (!serverScopes.has(scope)) {
      throw new ScopeViolation("hop scopes are not allowed by the server CapCert");
    }
  }
  const tool = attested.live(hop.toolName);
  const live = toolBindingDigest({
    name: tool.name,
    description: tool.description,
    inputSchema: tool.parameters,
    fn: tool.fn,
    bindings: tool.bindings,
  });
  const pinned = serverCert.tool_digests[hop.toolName];
  if (typeof pinned !== "string" || !sameDigest(pinned, live)) {
    throw new ToolPoisoned("live tool does not match the server CapCert tool digest");
  }
  if (!sameSha256(hop.toolDigest, live)) {
    throw new ToolPoisoned("hop tool_digest does not match the live tool");
  }
  return tool;
}

export type CaarCallToolHandler = (request: {
  params: {
    name: string;
    arguments?: Record<string, unknown>;
    _meta?: Record<string, unknown>;
  };
}) => Promise<WireToolResult & { _meta: Record<string, unknown> }>;

/**
 * Build a `tools/call` handler enforcing CAAR attestation and attaching a
 * signed receipt to `_meta.caar`. Throws `McpError` with `data.caar_code` on
 * failure before the tool executes.
 */
export function caarServerMiddleware(
  options: CaarServerMiddlewareOptions,
): CaarCallToolHandler {
  const {
    anchor,
    attested,
    serverPrivateKey,
    serverCapcert,
    nonceCache = new NonceCache(),
    now = utcNow,
    maxFutureSkewMs = DEFAULT_FUTURE_SKEW_MS,
    freshnessWindowMs = DEFAULT_FRESHNESS_WINDOW_MS,
    revoked = null,
    serverBackingCapcerts = null,
    artifactCache = new ArtifactCache(),
    argumentValidator = null,
    onEvent = null,
  } = options;
  const backing = [...(serverBackingCapcerts ?? [])];
  if (argumentValidator !== null && typeof argumentValidator !== "function") {
    throw new Malformed("argumentValidator must be callable");
  }
  const validateArgs: ArgumentValidator = argumentValidator ?? validateArguments;

  const serverBody = loadCapcertSet(serverCapcert, backing, anchor, {
    now: now(),
    revoked,
    expectedRole: ROLE_SERVER,
    applyServerPolicyToPrimary: true,
  })[0]!;
  if (!samePublicKey(serverBody.subject_public_key, publicKeyB64u(serverPrivateKey))) {
    throw new ReceiptInvalid("server signing key is not the CapCert subject");
  }
  const serverSubjectId = serverBody.subject_id;

  return async (request) => {
    try {
      const params = (request.params ?? {}) as Record<string, unknown>;
      const caar = extractCaarObject(params);
      const hop = hopFromMeta(caar);
      const rawArgs = params.arguments ?? {};
      if (!isPlainObject(rawArgs)) {
        throw new Malformed("tools/call arguments must be an object");
      }
      if (params.name !== decodeToken(hop).claims.tool) {
        throw new ScopeViolation("tools/call name does not match the signed hop");
      }
      const verified = verifyHop(hop, {
        anchor,
        now: now(),
        nonceCache,
        arguments: rawArgs,
        presentation: (caar.present ?? null) as PresentationWire | null,
        cache: artifactCache,
        expectedCtx: CTX_MCP,
        expectedAudience: serverSubjectId,
        maxFutureSkewMs,
        freshnessWindowMs,
        revoked,
        onEvent,
      });
      const serverCerts = serverCapcertsForCall(serverCapcert, backing, anchor, {
        now: now(),
        revoked,
        toolName: verified.toolName,
      });
      let tool: ReturnType<typeof enforceServerPolicy> | undefined;
      for (const serverNow of serverCerts) {
        tool = enforceServerPolicy(attested, serverNow, verified);
      }
      if (tool === undefined) {
        throw new Malformed("server CapCert list is empty");
      }
      validateArgs(rawArgs, tool.parameters);
      const serverNow = serverCerts[0]!;
      const rawOutcome = await tool.fn(rawArgs);
      const wire = toWireResult(rawOutcome);
      const receipt = signReceipt({
        privateKey: serverPrivateKey,
        serverSubjectPublicKey: serverNow.subject_public_key,
        serverCertId: serverNow.cert_id,
        hop: verified,
        result: wire,
        now: now(),
      });
      const meta: Record<string, unknown> = {
        ...(wire._meta ?? {}),
        caar: {
          v: META_VERSION,
          receipt,
          server_capcert: serverCapcert,
          ...(backing.length > 0 ? { server_backing_capcerts: backing } : {}),
        },
      };
      emit(onEvent, "tools_call_ok", { tool: verified.toolName, jti: verified.jti });
      return {
        ...wire,
        _meta: meta,
      };
    } catch (err) {
      if (err instanceof CaarError) {
        emit(onEvent, "tools_call_rejected", { code: err.code, message: err.message });
        throw new McpError(
          ErrorCode.InvalidParams,
          `caar: ${err.code}: ${err.message}`,
          err instanceof ArtifactUnknown ? { caar_code: err.code, missing: [...err.missing] } : { caar_code: err.code },
        );
      }
      throw err;
    }
  };
}

/**
 * Build a `tools/list` handler that stamps the signed `caar.tool-manifest/v0`
 * onto `_meta.caar` when the server CapCert allows at least one tool.
 */
export function caarServerListHandler(
  options: CaarServerMiddlewareOptions,
): () => Promise<Record<string, unknown>> {
  const {
    anchor,
    attested,
    serverPrivateKey,
    serverCapcert,
    now = utcNow,
    revoked = null,
    serverBackingCapcerts = null,
    onEvent = null,
  } = options;
  const backing = [...(serverBackingCapcerts ?? [])];
  const serverBody = loadCapcertSet(serverCapcert, backing, anchor, {
    now: now(),
    revoked,
    expectedRole: ROLE_SERVER,
    applyServerPolicyToPrimary: true,
  })[0]!;
  if (!samePublicKey(serverBody.subject_public_key, publicKeyB64u(serverPrivateKey))) {
    throw new ReceiptInvalid("server signing key is not the CapCert subject");
  }
  const serverSubjectId = serverBody.subject_id;
  return async () => {
    const result = attested.wireList() as Record<string, unknown>;
    if (serverBody.allowed_tools.length === 0) {
      return result;
    }
    try {
      const manifest = signToolManifest({
        privateKey: serverPrivateKey,
        capcert: serverCapcert,
        anchor,
        registry: attested.liveRegistry(),
        serviceId: serverSubjectId,
        now: now(),
        revoked,
      });
      const existingMeta = isPlainObject(result._meta) ? result._meta : {};
      result._meta = {
        ...existingMeta,
        caar: {
          v: META_VERSION,
          manifest,
          server_capcert: serverCapcert,
          ...(backing.length > 0 ? { server_backing_capcerts: backing } : {}),
        },
      };
      emit(onEvent, "tools_list_ok", { signed: true });
      return result;
    } catch (err) {
      if (err instanceof CaarError) {
        emit(onEvent, "tools_list_rejected", { code: err.code, message: err.message });
        throw new McpError(ErrorCode.InvalidParams, `caar: ${err.code}: ${err.message}`, {
          caar_code: err.code,
        });
      }
      throw err;
    }
  };
}

/** Attach CAAR `tools/call` and `tools/list` middleware directly onto `attested.server`. */
export function attachCaarServerMiddleware(options: CaarServerMiddlewareOptions): void {
  const handler = caarServerMiddleware(options);
  options.attested.server.setRequestHandler(CallToolRequestSchema, async (req) => {
    const result = await handler({
      params: {
        name: req.params.name,
        arguments: req.params.arguments as Record<string, unknown> | undefined,
        _meta: req.params._meta as Record<string, unknown> | undefined,
      },
    });
    return result as unknown as Record<string, unknown>;
  });
  const listHandler = caarServerListHandler(options);
  options.attested.server.setRequestHandler(
    ListToolsRequestSchema,
    async () => (await listHandler()) as never,
  );
}

export interface CaarClientMiddlewareOptions {
  privateKey: KeyObject;
  capcert: CapCert;
  anchor: unknown;
  serverCapcert: CapCert;
  now?: NowFn;
  hopTtlMs?: number;
  maxFutureSkewMs?: number;
  revoked?: ReadonlySet<string> | null;
  backingCapcerts?: readonly CapCert[] | null;
  serverBackingCapcerts?: readonly CapCert[] | null;
  /** Attach `_meta.caar.present` to every call (default true; it rides in the body). */
  present?: boolean;
  /** Optional verification observability callback. */
  onEvent?: EventCallback | null;
}

export interface BuildMetaOptions {
  toolName: string;
  arguments?: Record<string, unknown> | null;
  scopes: string[];
  downstream?: DownstreamGrant | null;
  parentHop?: SignedHop | VerifiedHop | null;
  present?: boolean;
}

export interface CaarMeta {
  [key: string]: unknown;
  caar: { v: typeof META_VERSION; hop: string; present?: PresentationWire };
}

export interface CallToolOptions {
  scopes: string[];
  downstream?: DownstreamGrant | null;
  parentHop?: SignedHop | VerifiedHop | null;
  extraMeta?: Record<string, unknown>;
}

/** Attach a signed hop to `tools/call` and verify the server receipt. */
export class CaarClientMiddleware {
  private readonly _privateKey: KeyObject;
  private readonly _capcert: CapCert;
  private readonly _anchor: unknown;
  private readonly _serverCapcert: CapCert;
  private readonly _backing: CapCert[];
  private readonly _serverBacking: CapCert[];
  private readonly _now: NowFn;
  private readonly _hopTtlMs: number;
  private readonly _maxFutureSkewMs: number;
  private readonly _revoked: ReadonlySet<string> | null;
  private readonly _present: boolean;
  private readonly _onEvent: EventCallback | null;

  constructor(options: CaarClientMiddlewareOptions) {
    const {
      privateKey,
      capcert,
      anchor,
      serverCapcert,
      now = utcNow,
      hopTtlMs = 60 * 1000,
      maxFutureSkewMs = DEFAULT_FUTURE_SKEW_MS,
      revoked = null,
      backingCapcerts = null,
      serverBackingCapcerts = null,
      present = true,
      onEvent = null,
    } = options;
    this._present = present;
    this._onEvent = onEvent;
    this._privateKey = privateKey;
    this._capcert = capcert;
    this._anchor = anchor;
    this._serverCapcert = serverCapcert;
    this._backing = [...(backingCapcerts ?? [])];
    this._serverBacking = [...(serverBackingCapcerts ?? [])];
    this._now = now;
    this._hopTtlMs = hopTtlMs;
    this._maxFutureSkewMs = maxFutureSkewMs;
    this._revoked = revoked;

    const caller = loadCapcertSet(capcert, this._backing, anchor, {
      now: this._now(),
      revoked,
      expectedRole: ROLE_CALLER,
      applyServerPolicyToPrimary: false,
    })[0]!;
    if (!samePublicKey(caller.subject_public_key, publicKeyB64u(privateKey))) {
      throw new ReceiptInvalid("client signing key is not the CapCert subject");
    }
    loadCapcertSet(serverCapcert, this._serverBacking, anchor, {
      now: this._now(),
      revoked,
      expectedRole: ROLE_SERVER,
      applyServerPolicyToPrimary: true,
    });
  }

  buildMeta(options: BuildMetaOptions): CaarMeta {
    const {
      toolName,
      arguments: args = null,
      scopes,
      downstream = null,
      parentHop = null,
      present = this._present,
    } = options;
    const server = verifyCapcert(this._serverCapcert, this._anchor, {
      now: this._now(),
      revoked: this._revoked,
      expectedRole: ROLE_SERVER,
    });
    const pinned = server.tool_digests[toolName];
    if (typeof pinned !== "string") {
      throw new ToolPoisoned(`server CapCert does not pin tool '${toolName}'`);
    }
    const hop = signHop({
      privateKey: this._privateKey,
      capcert: this._capcert,
      anchor: this._anchor,
      toolName,
      scopes,
      arguments: args,
      toolDigest: pinned,
      audience: server.subject_id,
      ctx: CTX_MCP,
      now: this._now(),
      ttlMs: this._hopTtlMs,
      downstream,
      parent: parentHop,
      maxFutureSkewMs: this._maxFutureSkewMs,
      backingCapcerts: this._backing.length > 0 ? this._backing : null,
    });
    return {
      caar: { v: META_VERSION, hop: hop.token, ...(present ? { present: hop.presentation() } : {}) },
    };
  }

  async listTools(
    client: Client,
    params?: Record<string, unknown>,
    options?: Record<string, unknown>,
  ): Promise<{ tools: Array<{ name: string; description?: string; inputSchema: unknown }>; _meta?: Record<string, unknown> }> {
    const result = await client.listTools(params as never, options as never);
    this.verifyToolsList(result);
    return result as never;
  }

  verifyToolsList(result: {
    tools: Array<{ name: string; description?: string; inputSchema: unknown }>;
    _meta?: Record<string, unknown>;
  }): unknown[] {
    const meta = result._meta ?? {};
    if (!isPlainObject(meta)) {
      throw new ReceiptInvalid("tool list meta is not an object");
    }
    const caar = meta.caar;
    if (caar === undefined) {
      return [...result.tools];
    }
    if (!isPlainObject(caar)) {
      throw new ReceiptInvalid("tool list _meta.caar is not an object");
    }
    const manifest = caar.manifest;
    if (!isPlainObject(manifest)) {
      throw new ReceiptInvalid("tool list _meta.caar is missing the manifest");
    }
    const presented = caar.server_capcert;
    if (!isPlainObject(presented)) {
      throw new ReceiptInvalid("tool list _meta.caar is missing the server CapCert");
    }
    if (!sameDigest(jsonDigest(presented), jsonDigest(this._serverCapcert))) {
      throw new ReceiptInvalid("server CapCert does not match the pinned cert");
    }
    if (this._serverBacking.length > 0) {
      const presentedBacking = caar.server_backing_capcerts;
      if (!Array.isArray(presentedBacking) || presentedBacking.length !== this._serverBacking.length) {
        throw new ReceiptInvalid("server backing CapCerts do not match the pinned certs");
      }
      for (let i = 0; i < presentedBacking.length; i += 1) {
        const got = presentedBacking[i];
        const expected = this._serverBacking[i]!;
        if (!isPlainObject(got) || !sameDigest(jsonDigest(got), jsonDigest(expected))) {
          throw new ReceiptInvalid("server backing CapCerts do not match the pinned certs");
        }
      }
    }
    const verified = verifyToolManifest(manifest, {
      anchor: this._anchor,
      now: this._now(),
      revoked: this._revoked,
      maxFutureSkewMs: this._maxFutureSkewMs,
      onEvent: this._onEvent,
    });
    const live = new Map(result.tools.map((tool) => [tool.name, tool]));
    for (const entry of verified.tools) {
      const tool = live.get(entry.name);
      if (tool === undefined) {
        throw new UnknownTool(
          `tool '${entry.name}' is signed in the manifest but missing from the live list`,
        );
      }
      if (tool.description !== entry.description) {
        throw new ToolPoisoned("live tool description does not match the signed manifest");
      }
      if (jsonDigest(tool.inputSchema) !== jsonDigest(entry.input_schema)) {
        throw new ToolPoisoned("live tool schema does not match the signed manifest");
      }
    }
    return [...result.tools];
  }

  async callTool(
    client: Client,
    name: string,
    argumentsObj: Record<string, unknown> = {},
    options: CallToolOptions,
  ): Promise<WireToolResult & { _meta?: Record<string, unknown> }> {
    const caarMeta = this.buildMeta({
      toolName: name,
      arguments: argumentsObj,
      scopes: options.scopes,
      downstream: options.downstream,
      parentHop: options.parentHop,
    });
    let meta: Record<string, unknown> = caarMeta;
    if (options.extraMeta) {
      if ("caar" in options.extraMeta) {
        throw new Malformed("extraMeta must not contain caar");
      }
      meta = { ...options.extraMeta, ...caarMeta };
    }
    const result = (await client.callTool({
      name,
      arguments: argumentsObj,
      _meta: meta,
    })) as WireToolResult & { _meta?: Record<string, unknown> };
    this.verifyResult(result, caarMeta.caar.hop);
    return result;
  }

  verifyResult(result: WireToolResult, hop: string | SignedHop | VerifiedHop): ReceiptBody {
    const meta = result._meta ?? {};
    if (!isPlainObject(meta)) {
      throw new ReceiptInvalid("tool result meta is not an object");
    }
    const caar = meta.caar;
    if (!isPlainObject(caar)) {
      throw new ReceiptInvalid("tool result is missing _meta.caar");
    }
    const presented = caar.server_capcert;
    if (!isPlainObject(presented)) {
      throw new ReceiptInvalid("tool result is missing the server CapCert");
    }
    if (!sameDigest(jsonDigest(presented), jsonDigest(this._serverCapcert))) {
      throw new ReceiptInvalid("server CapCert does not match the pinned cert");
    }
    if (this._serverBacking.length > 0) {
      const presentedBacking = caar.server_backing_capcerts;
      if (!Array.isArray(presentedBacking) || presentedBacking.length !== this._serverBacking.length) {
        throw new ReceiptInvalid("server backing CapCerts do not match the pinned certs");
      }
      for (let i = 0; i < presentedBacking.length; i += 1) {
        const got = presentedBacking[i];
        const expected = this._serverBacking[i]!;
        if (!isPlainObject(got) || !sameDigest(jsonDigest(got), jsonDigest(expected))) {
          throw new ReceiptInvalid("server backing CapCerts do not match the pinned certs");
        }
      }
    }
    const server = verifyCapcert(this._serverCapcert, this._anchor, {
      now: this._now(),
      revoked: this._revoked,
      expectedRole: ROLE_SERVER,
      onEvent: this._onEvent,
    });
    const receipt = caar.receipt;
    if (!isPlainObject(receipt)) {
      throw new ReceiptInvalid("tool result is missing a receipt");
    }
    const body = verifyReceipt(receipt, {
      serverSubjectPublicKey: server.subject_public_key,
      serverCertId: server.cert_id,
      hop,
      resultDigest: resultDigestFromWire(result),
      now: this._now(),
      maxFutureSkewMs: this._maxFutureSkewMs,
      onEvent: this._onEvent,
    });
    const status = result.isError ? "error" : "ok";
    if (body.status !== status) {
      throw new ReceiptInvalid("receipt status does not match the tool result");
    }
    return body;
  }
}
