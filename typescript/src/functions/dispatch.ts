/**
 * Signed function calls (`caar.functions/v1`).
 *
 * A model returns a function name and JSON arguments. The caller runtime signs
 * a `caar.hop/v1` token over the parsed arguments (`ctx` = `fn:call`). `FunctionVerifier` checks
 * that hop under the caller CapCert, checks freshness, replay, audience, scope,
 * argument schema binding, and the live function digest, and only then runs
 * the registered function and returns a signed `caar.receipt/v1`.
 */

import { KeyObject } from "node:crypto";
import { toolBindingDigest } from "../binding.js";
import { canonicalize, jsonDigest, sameSha256 } from "../canonical.js";
import { coerceRegistry } from "../anchor.js";
import {
  CapCert,
  ROLE_CALLER,
  ROLE_SERVER,
  loadCapcertSet,
  serverCapcertsForCall,
  verifyCapcert,
} from "../capcert.js";
import {
  ArtifactUnknown,
  CaarError,
  CapCertKeyMismatch,
  Malformed,
  ManifestExpired,
  ReceiptInvalid,
  ScopeViolation,
  ToolPoisoned,
} from "../errors.js";
import {
  CTX_FUNCTIONS,
  DEFAULT_FUTURE_SKEW_MS,
  VerifiedHop,
  argsDigest,
  decodeToken,
  signHop,
  verifyHop,
} from "../hop.js";
import { ArtifactCache, type ArtifactStore, type PresentationWire } from "../present.js";
import { publicKeyB64u, sameDigest, samePublicKey } from "../keys.js";
import { type SyncSigner, asSyncSigner } from "../signer.js";
import { DEFAULT_FRESHNESS_WINDOW_MS, NonceCache, NonceStore } from "../nonce.js";
import {
  ReceiptBody,
  SignedReceipt,
  WireToolResult,
  resultDigestFromWire,
  signReceipt,
  verifyReceipt,
} from "../receipt.js";
import { utcNow } from "../timeutil.js";
import {
  DEFAULT_MANIFEST_TTL_MS,
  ToolManifest,
  publishedBindingDigest,
  signToolManifest,
  verifyToolManifest,
} from "./manifest.js";
import { type EventCallback, emit } from "../events.js";
import { FunctionRegistry, RegisteredFunction } from "./registry.js";
import { type ArgumentValidator, validateArguments } from "./schema.js";

export const FUNCTIONS_VERSION = "caar.functions/v1";
export type NowFn = () => Date;

export interface FunctionCallRequest {
  v: typeof FUNCTIONS_VERSION;
  name: string;
  arguments: Record<string, unknown>;
  /** The v1 hop token. */
  hop: string;
  /** Optional `caar.present/v1` bundle; a warm verifier does not need it. */
  present?: PresentationWire;
}

export interface FunctionCallSuccessResponse {
  v: typeof FUNCTIONS_VERSION;
  ok: true;
  name: string;
  result: unknown;
  is_error: false;
  receipt: SignedReceipt;
  server_capcert: CapCert;
  server_backing_capcerts?: CapCert[];
}

export interface FunctionCallErrorResponse {
  v: typeof FUNCTIONS_VERSION;
  ok: false;
  caar_code: string;
  message: string;
  /** Present when `caar_code` is `artifact_unknown`. */
  missing?: string[];
}

export type FunctionCallResponse =
  | FunctionCallSuccessResponse
  | FunctionCallErrorResponse;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/** MCP-shaped result document whose digest the receipt signs. */
export function functionResultWire(
  value: unknown,
  isError: boolean = false,
): WireToolResult {
  if (typeof isError !== "boolean") {
    throw new Malformed("is_error must be a boolean");
  }
  const text = typeof value === "string" ? value : canonicalize(value).toString("utf-8");
  return {
    content: [{ type: "text", text }],
    isError,
    structuredContent: { result: value },
    resultType: "complete",
  };
}

/**
 * Read a name and argument object from one provider tool-call fixture
 * (OpenAI chat tool call or Anthropic `tool_use` block).
 */
export function parseModelCall(call: unknown): [string, Record<string, unknown>] {
  if (!isPlainObject(call)) {
    throw new Malformed("model function call must be an object");
  }
  if (call.type === "function" && isPlainObject(call.function)) {
    const fn = call.function;
    const name = fn.name;
    const raw = fn.arguments;
    let args: unknown;
    if (typeof raw === "string") {
      try {
        args = JSON.parse(raw);
      } catch {
        throw new Malformed("function arguments are not JSON");
      }
    } else if (isPlainObject(raw)) {
      args = raw;
    } else {
      throw new Malformed("function arguments must be a JSON object or a JSON string");
    }
    requireCall(name, args);
    return [name as string, args as Record<string, unknown>];
  }
  if (call.type === "tool_use") {
    const name = call.name;
    const args = call.input;
    requireCall(name, args);
    return [name as string, args as Record<string, unknown>];
  }
  throw new Malformed(
    "model function call is not an OpenAI tool call or an Anthropic tool_use block",
  );
}

function requireCall(name: unknown, args: unknown): void {
  if (typeof name !== "string" || !name) {
    throw new Malformed("function name must be a non-empty string");
  }
  if (!isPlainObject(args)) {
    throw new Malformed("function arguments must be a JSON object");
  }
}

export interface FunctionCallerOptions {
  privateKey: KeyObject | SyncSigner;
  capcert: CapCert;
  anchor: unknown;
  serverCapcert: CapCert;
  now?: NowFn;
  hopTtlMs?: number;
  maxFutureSkewMs?: number;
  freshnessWindowMs?: number;
  revoked?: ReadonlySet<string> | null;
  backingCapcerts?: readonly CapCert[] | null;
  serverBackingCapcerts?: readonly CapCert[] | null;
  /** Attach `present` to every signed call (default true). */
  present?: boolean;
}

/** Sign hops for model-selected calls and check the signed receipt. */
export class FunctionCaller {
  private readonly _privateKey: KeyObject | SyncSigner;
  private readonly _capcert: CapCert;
  private readonly _anchor: unknown;
  private readonly _serverCapcert: CapCert;
  private readonly _backing: CapCert[];
  private readonly _serverBacking: CapCert[];
  private readonly _now: NowFn;
  private readonly _hopTtlMs: number;
  private readonly _maxFutureSkewMs: number;
  private readonly _freshnessWindowMs: number;
  private readonly _present: boolean;
  private readonly _revoked: ReadonlySet<string> | null;

  constructor(options: FunctionCallerOptions) {
    const {
      privateKey,
      capcert,
      anchor,
      serverCapcert,
      now = utcNow,
      hopTtlMs = 60 * 1000,
      maxFutureSkewMs = DEFAULT_FUTURE_SKEW_MS,
      freshnessWindowMs = DEFAULT_FRESHNESS_WINDOW_MS,
      revoked = null,
      backingCapcerts = null,
      serverBackingCapcerts = null,
      present = true,
    } = options;
    this._present = present;

    asSyncSigner(privateKey);
    coerceRegistry(anchor);
    this._privateKey = privateKey;
    this._capcert = capcert;
    this._anchor = anchor;
    this._serverCapcert = serverCapcert;
    this._backing = [...(backingCapcerts ?? [])];
    this._serverBacking = [...(serverBackingCapcerts ?? [])];
    this._now = now;
    this._hopTtlMs = hopTtlMs;
    this._maxFutureSkewMs = maxFutureSkewMs;
    this._freshnessWindowMs = freshnessWindowMs;
    this._revoked = revoked;

    const caller = loadCapcertSet(capcert, this._backing, anchor, {
      now: this._now(),
      revoked,
      expectedRole: ROLE_CALLER,
      applyServerPolicyToPrimary: false,
    })[0]!;
    if (!samePublicKey(caller.subject_public_key, publicKeyB64u(privateKey))) {
      throw new CapCertKeyMismatch("caller signing key is not the CapCert subject");
    }
    loadCapcertSet(serverCapcert, this._serverBacking, anchor, {
      now: this._now(),
      revoked,
      expectedRole: ROLE_SERVER,
      applyServerPolicyToPrimary: true,
    });
  }

  /** Sign `arguments` under the caller CapCert. The model does not sign. */
  signCall(
    name: string,
    argumentsObj: Record<string, unknown> | null | undefined,
    scopes: string[],
  ): FunctionCallRequest {
    const effectiveArgs = argumentsObj === null || argumentsObj === undefined ? {} : argumentsObj;
    if (!isPlainObject(effectiveArgs)) {
      throw new Malformed("function arguments must be a JSON object");
    }
    const argsCopy = structuredClone(effectiveArgs);
    const now = this._now();
    const server = verifyCapcert(this._serverCapcert, this._anchor, {
      now,
      revoked: this._revoked,
      expectedRole: ROLE_SERVER,
    });
    if (!server.allowed_tools.includes(name)) {
      throw new ScopeViolation(`function '${name}' is not in the CapCert allowed_tools`);
    }
    const pinned = server.tool_digests[name];
    if (typeof pinned !== "string") {
      throw new ToolPoisoned(`server CapCert does not pin function '${name}'`);
    }
    const hop = signHop({
      privateKey: this._privateKey,
      capcert: this._capcert,
      anchor: this._anchor,
      toolName: name,
      scopes,
      arguments: argsCopy,
      toolDigest: pinned,
      audience: server.subject_id,
      ctx: CTX_FUNCTIONS,
      now,
      ttlMs: this._hopTtlMs,
      maxFutureSkewMs: this._maxFutureSkewMs,
      freshnessWindowMs: this._freshnessWindowMs,
      backingCapcerts: this._backing.length > 0 ? this._backing : null,
    });
    return {
      v: FUNCTIONS_VERSION,
      name,
      arguments: argsCopy,
      hop: hop.token,
      ...(this._present ? { present: hop.presentation() } : {}),
    };
  }

  /** Parse an OpenAI or Anthropic tool call, then `signCall`. */
  signModelCall(modelCall: unknown, scopes: string[]): FunctionCallRequest {
    const [name, args] = parseModelCall(modelCall);
    return this.signCall(name, args, scopes);
  }

  /** Check the receipt against this call's hop, arguments, and result. */
  verifyResponse(
    response: unknown,
    request: FunctionCallRequest,
  ): ReceiptBody {
    if (!isPlainObject(response) || response.v !== FUNCTIONS_VERSION) {
      throw new Malformed("function response has an unsupported version");
    }
    if (response.ok !== true) {
      throw new ReceiptInvalid("function response is not ok");
    }
    const presented = response.server_capcert;
    if (!isPlainObject(presented)) {
      throw new ReceiptInvalid("function response is missing the server CapCert");
    }
    if (!sameDigest(jsonDigest(presented), jsonDigest(this._serverCapcert))) {
      throw new ReceiptInvalid("server CapCert does not match the pinned cert");
    }
    if (this._serverBacking.length > 0) {
      const presentedBacking = response.server_backing_capcerts;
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
    const hop = isPlainObject(request) ? request.hop : undefined;
    const args = isPlainObject(request) ? request.arguments : undefined;
    if (typeof hop !== "string" || !isPlainObject(args)) {
      throw new Malformed("function request is missing the signed hop or arguments");
    }
    if (response.name !== decodeToken(hop).claims.tool) {
      throw new ReceiptInvalid("function name does not match the hop");
    }
    const isError = response.is_error;
    if (typeof isError !== "boolean") {
      throw new Malformed("is_error must be a boolean");
    }
    const wire = functionResultWire(response.result, isError);
    const now = this._now();
    const server = verifyCapcert(this._serverCapcert, this._anchor, {
      now,
      revoked: this._revoked,
      expectedRole: ROLE_SERVER,
    });
    const receipt = response.receipt;
    if (!isPlainObject(receipt)) {
      throw new ReceiptInvalid("function response is missing a receipt");
    }
    const body = verifyReceipt(receipt, {
      serverSubjectPublicKey: server.subject_public_key,
      serverCertId: server.cert_id,
      hop,
      resultDigest: resultDigestFromWire(wire),
      now,
      maxFutureSkewMs: this._maxFutureSkewMs,
    });
    if (!sameDigest(body.args_digest, argsDigest(args))) {
      throw new ReceiptInvalid("receipt args_digest does not match the call arguments");
    }
    const status = isError ? "error" : "ok";
    if (body.status !== status) {
      throw new ReceiptInvalid("receipt status does not match the function result");
    }
    return body;
  }
}

export interface FunctionVerifierOptions {
  registry: FunctionRegistry;
  anchor: unknown;
  serverPrivateKey: KeyObject | SyncSigner;
  serverCapcert: CapCert;
  nonceStore?: NonceStore;
  now?: NowFn;
  maxFutureSkewMs?: number;
  freshnessWindowMs?: number;
  revoked?: ReadonlySet<string> | null;
  serverBackingCapcerts?: readonly CapCert[] | null;
  artifactCache?: ArtifactStore;
  /** Replaces the built-in JSON Schema argument check. It must throw on invalid arguments. */
  argumentValidator?: ArgumentValidator | null;
  /** Optional verification observability callback. */
  onEvent?: EventCallback | null;
}

/** Check a signed call, run the live function, and sign a receipt. */
export class FunctionVerifier {
  readonly registry: FunctionRegistry;
  readonly anchor: unknown;
  readonly serverCapcert: CapCert;
  readonly serverBackingCapcerts: CapCert[];
  readonly nonceStore: NonceStore;
  readonly artifactCache: ArtifactStore;
  private readonly _serverPrivateKey: KeyObject | SyncSigner;
  private readonly _now: NowFn;
  private readonly _maxFutureSkewMs: number;
  private readonly _freshnessWindowMs: number;
  private readonly _revoked: ReadonlySet<string> | null;
  private readonly _argumentValidator: ArgumentValidator;
  private readonly _onEvent: EventCallback | null;
  private readonly _serverSubjectId: string;
  private _publishedManifest: ToolManifest | null = null;
  private _publishedManifestServiceId: string | null = null;
  private _publishedManifestTtlMs: number = DEFAULT_MANIFEST_TTL_MS;

  constructor(options: FunctionVerifierOptions) {
    const {
      registry,
      anchor,
      serverPrivateKey,
      serverCapcert,
      nonceStore = new NonceCache(),
      now = utcNow,
      maxFutureSkewMs = DEFAULT_FUTURE_SKEW_MS,
      freshnessWindowMs = DEFAULT_FRESHNESS_WINDOW_MS,
      revoked = null,
      serverBackingCapcerts = null,
      artifactCache = new ArtifactCache(),
      argumentValidator = null,
      onEvent = null,
    } = options;

    if (!(registry instanceof FunctionRegistry)) {
      throw new Malformed("registry must be a FunctionRegistry");
    }
    if (argumentValidator !== null && typeof argumentValidator !== "function") {
      throw new Malformed("argumentValidator must be callable");
    }
    coerceRegistry(anchor);
    asSyncSigner(serverPrivateKey);
    this.registry = registry;
    this.anchor = anchor;
    this._serverPrivateKey = serverPrivateKey;
    this.serverCapcert = serverCapcert;
    this.serverBackingCapcerts = [...(serverBackingCapcerts ?? [])];
    this.nonceStore = nonceStore;
    this.artifactCache = artifactCache;
    this._now = now;
    this._maxFutureSkewMs = maxFutureSkewMs;
    this._freshnessWindowMs = freshnessWindowMs;
    this._revoked = revoked;
    this._argumentValidator = argumentValidator ?? validateArguments;
    this._onEvent = onEvent;

    const server = loadCapcertSet(serverCapcert, this.serverBackingCapcerts, anchor, {
      now: this._now(),
      revoked,
      expectedRole: ROLE_SERVER,
      applyServerPolicyToPrimary: true,
    })[0]!;
    if (!samePublicKey(server.subject_public_key, publicKeyB64u(serverPrivateKey))) {
      throw new CapCertKeyMismatch("server signing key is not the CapCert subject");
    }
    this._serverSubjectId = server.subject_id;
  }

  /**
   * Verify `request` and call the function. Failures throw `CaarError`.
   *
   * The nonce is recorded inside `verifyHop` before server policy and live
   * digest checks run; a later refusal has already consumed that nonce and
   * does not run the function.
   */
  private _prepare(request: unknown): {
    verified: VerifiedHop;
    server: CapCert;
    spec: RegisteredFunction;
    args: Record<string, unknown>;
    now: Date;
  } {
    const [name, args, hop, present] = requestParts(request);
    const now = this._now();
    const verified = verifyHop(hop, {
      anchor: this.anchor,
      now,
      nonceCache: this.nonceStore,
      arguments: args,
      presentation: present,
      cache: this.artifactCache,
      expectedCtx: CTX_FUNCTIONS,
      expectedAudience: this._serverSubjectId,
      maxFutureSkewMs: this._maxFutureSkewMs,
      freshnessWindowMs: this._freshnessWindowMs,
      revoked: this._revoked,
      onEvent: this._onEvent,
    });
    if (name !== verified.toolName) {
      throw new ScopeViolation("function name does not match the signed hop");
    }
    const serverCerts = serverCapcertsForCall(
      this.serverCapcert,
      this.serverBackingCapcerts,
      this.anchor,
      {
        now,
        revoked: this._revoked,
        toolName: verified.toolName,
      },
    );
    const enforced = serverCerts.map((server) => this._enforce(server, verified, now));
    const server = serverCerts[0]!;
    const spec = enforced[0]!;
    this._argumentValidator(args, spec.parameters);
    return { verified, server, spec, args, now };
  }

  private _response(
    verified: VerifiedHop,
    server: CapCert,
    now: Date,
    value: unknown,
  ): FunctionCallSuccessResponse {
    const wire = functionResultWire(value, false);
    const receipt = signReceipt({
      privateKey: this._serverPrivateKey,
      serverSubjectPublicKey: server.subject_public_key,
      serverCertId: server.cert_id,
      hop: verified,
      result: wire,
      now,
    });
    const response: FunctionCallSuccessResponse = {
      v: FUNCTIONS_VERSION,
      ok: true,
      name: verified.toolName,
      result: value,
      is_error: false,
      receipt,
      server_capcert: this.serverCapcert,
    };
    if (this.serverBackingCapcerts.length > 0) {
      response.server_backing_capcerts = this.serverBackingCapcerts;
    }
    emit(this._onEvent, "function_call_ok", { tool: verified.toolName, jti: verified.jti });
    return response;
  }

  /**
   * Verify `request` and call a synchronous function. Async functions need
   * `dispatchAsync`.
   */
  dispatch(request: unknown): FunctionCallSuccessResponse {
    const { verified, server, spec, args, now } = this._prepare(request);
    if (spec.fn.constructor?.name === "AsyncFunction") {
      throw new Malformed("async function requires dispatchAsync");
    }
    const value = spec.fn(args);
    if (value instanceof Promise) {
      value.catch(() => undefined);
      throw new Malformed("async function requires dispatchAsync");
    }
    return this._response(verified, server, now, value);
  }

  /** Verify `request` and await the function (sync or async). */
  async dispatchAsync(request: unknown): Promise<FunctionCallSuccessResponse> {
    const { verified, server, spec, args, now } = this._prepare(request);
    const value = await spec.fn(args);
    return this._response(verified, server, now, value);
  }

  /** Remote-boundary form of `dispatch`. Returns an error object on `CaarError`. */
  handleRequest(request: unknown): FunctionCallResponse {
    try {
      if (!isPlainObject(request)) {
        throw new Malformed("function request must be an object");
      }
      return this.dispatch(request);
    } catch (err) {
      if (err instanceof CaarError) {
        return refusedResponse(err);
      }
      throw err;
    }
  }

  /** Async remote-boundary form of `dispatchAsync`. */
  async handleRequestAsync(request: unknown): Promise<FunctionCallResponse> {
    try {
      if (!isPlainObject(request)) {
        throw new Malformed("function request must be an object");
      }
      return await this.dispatchAsync(request);
    } catch (err) {
      if (err instanceof CaarError) {
        return refusedResponse(err);
      }
      throw err;
    }
  }

  publishManifest(options: { serviceId?: string | null; ttlMs?: number } = {}): ToolManifest {
    const { serviceId = null, ttlMs = DEFAULT_MANIFEST_TTL_MS } = options;
    const now = this._now();
    const server = verifyCapcert(this.serverCapcert, this.anchor, {
      now,
      revoked: this._revoked,
      expectedRole: ROLE_SERVER,
      onEvent: this._onEvent,
    });
    const manifest = signToolManifest({
      privateKey: this._serverPrivateKey,
      capcert: this.serverCapcert,
      anchor: this.anchor,
      registry: this.registry,
      serviceId: serviceId ?? server.subject_id,
      now,
      ttlMs,
      revoked: this._revoked,
    });
    this._publishedManifest = manifest;
    this._publishedManifestServiceId = serviceId;
    this._publishedManifestTtlMs = ttlMs;
    return manifest;
  }

  publishedManifest(options: { refreshIfExpired?: boolean } = {}): ToolManifest | null {
    const { refreshIfExpired = false } = options;
    if (this._publishedManifest === null) {
      return null;
    }
    if (!refreshIfExpired) {
      return this._publishedManifest;
    }
    const now = this._now();
    try {
      verifyToolManifest(this._publishedManifest, {
        anchor: this.anchor,
        now,
        revoked: this._revoked,
        maxFutureSkewMs: this._maxFutureSkewMs,
        checkExpiry: true,
      });
      return this._publishedManifest;
    } catch (err) {
      if (!(err instanceof ManifestExpired)) {
        throw err;
      }
      const previous = verifyToolManifest(this._publishedManifest, {
        anchor: this.anchor,
        now,
        revoked: this._revoked,
        maxFutureSkewMs: this._maxFutureSkewMs,
        checkExpiry: false,
      });
      for (const entry of previous.tools) {
        const spec = this.registry.get(entry.name);
        const live = toolBindingDigest({
          name: spec.name,
          description: spec.description,
          inputSchema: spec.parameters,
          fn: spec.fn,
          bindings: spec.bindings,
        });
        if (!sameDigest(entry.binding_digest, live)) {
          throw new ToolPoisoned(
            "live function does not match the published manifest binding digest",
          );
        }
      }
      return this.publishManifest({
        serviceId: this._publishedManifestServiceId,
        ttlMs: this._publishedManifestTtlMs,
      });
    }
  }

  private _enforce(server: CapCert, hop: VerifiedHop, now: Date): RegisteredFunction {
    const spec = this.registry.get(hop.toolName);
    const hopScopes = new Set(hop.scopes);
    for (const reqScope of spec.scopes) {
      if (!hopScopes.has(reqScope)) {
        throw new ScopeViolation("hop is missing a scope this function requires");
      }
    }
    if (!server.allowed_tools.includes(hop.toolName)) {
      throw new ScopeViolation("server CapCert does not allow this function");
    }
    const serverScopes = new Set(server.allowed_scopes);
    for (const scope of hop.scopes) {
      if (!serverScopes.has(scope)) {
        throw new ScopeViolation("hop scopes are not allowed by the server CapCert");
      }
    }
    const live = toolBindingDigest({
      name: spec.name,
      description: spec.description,
      inputSchema: spec.parameters,
      fn: spec.fn,
      bindings: spec.bindings,
    });
    if (this._publishedManifest !== null) {
      const manifest = verifyToolManifest(this._publishedManifest, {
        anchor: this.anchor,
        now,
        revoked: this._revoked,
        maxFutureSkewMs: this._maxFutureSkewMs,
        checkExpiry: false,
        onEvent: this._onEvent,
      });
      const published = publishedBindingDigest(manifest, hop.toolName);
      if (!sameDigest(published, live)) {
        throw new ToolPoisoned(
          "live function does not match the published manifest binding digest",
        );
      }
    }
    const pinned = server.tool_digests[hop.toolName];
    if (typeof pinned !== "string" || !sameDigest(pinned, live)) {
      throw new ToolPoisoned("live function does not match the server CapCert binding digest");
    }
    if (!sameSha256(hop.toolDigest, live)) {
      throw new ToolPoisoned("hop tool_digest does not match the live function");
    }
    return spec;
  }
}

function refusedResponse(err: CaarError): FunctionCallErrorResponse {
  return {
    v: FUNCTIONS_VERSION,
    ok: false,
    caar_code: err.code,
    message: err.message,
    ...(err instanceof ArtifactUnknown ? { missing: [...err.missing] } : {}),
  };
}

function requestParts(
  request: unknown,
): [string, Record<string, unknown>, string, PresentationWire | null] {
  if (!isPlainObject(request)) {
    throw new Malformed("function request must be an object");
  }
  if (request.v !== FUNCTIONS_VERSION) {
    throw new Malformed("unsupported function request version");
  }
  const keys = new Set(Object.keys(request));
  const allowed = new Set(["v", "name", "arguments", "hop", "present"]);
  if (
    !["v", "name", "arguments", "hop"].every((key) => keys.has(key)) ||
    ![...keys].every((key) => allowed.has(key))
  ) {
    throw new Malformed("function request has unknown or missing fields");
  }
  const name = request.name;
  const args = request.arguments;
  const hop = request.hop;
  if (typeof name !== "string" || !name) {
    throw new Malformed("function name must be a non-empty string");
  }
  if (!isPlainObject(args)) {
    throw new Malformed("function arguments must be a JSON object");
  }
  if (typeof hop !== "string") {
    throw new Malformed("function hop must be a token string");
  }
  if (decodeToken(hop).claims.tool !== name) {
    throw new ScopeViolation("function name does not match the signed hop");
  }
  const present = request.present ?? null;
  if (present !== null && !isPlainObject(present)) {
    throw new Malformed("function present must be an object");
  }
  return [name, args, hop, present as PresentationWire | null];
}
