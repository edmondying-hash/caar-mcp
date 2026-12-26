/**
 * Function registry and the tool-list check that runs before model exposure.
 *
 * `verifyToolList` recomputes `caar.tool-binding/v0` from the OpenAI or
 * Anthropic definition about to be sent to a model plus the registered
 * callable, and refuses the list on any name, description, schema, or extra
 * field drift.
 */

import { type KeyObject } from "node:crypto";
import { toolBindingDigest } from "../binding.js";
import { type SyncSigner } from "../signer.js";
import { canonicalize } from "../canonical.js";
import {
  CapCert,
  CapCertRole,
  DEFAULT_CAPCERT_LIFETIME_MS,
  ROLE_SERVER,
  VALID_ROLES,
  issueCapcert,
  verifyCapcert,
} from "../capcert.js";
import { Malformed, ScopeViolation, ToolPoisoned } from "../errors.js";
import { sameDigest } from "../keys.js";

export const OPENAI_FORMAT = "openai" as const;
export const ANTHROPIC_FORMAT = "anthropic" as const;
export type ToolFormat = typeof OPENAI_FORMAT | typeof ANTHROPIC_FORMAT;

const OPENAI_TOP = new Set(["type", "function"]);
const OPENAI_FUNCTION = new Set(["name", "description", "parameters"]);
const ANTHROPIC_TOP = new Set(["name", "description", "input_schema"]);

export type FunctionHandler = (
  args: Record<string, unknown>,
) => unknown | Promise<unknown>;
/** Backwards-compatible name; synchronous and async handlers are both allowed. */
export type SyncFunctionHandler = FunctionHandler;

export interface OpenAiToolDefinition {
  type: "function";
  function: {
    name: string;
    description: string;
    parameters: Record<string, unknown>;
  };
}

export interface AnthropicToolDefinition {
  name: string;
  description: string;
  input_schema: Record<string, unknown>;
}

export type ToolDefinition = OpenAiToolDefinition | AnthropicToolDefinition;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function sameKeySet(obj: Record<string, unknown>, expected: Set<string>): boolean {
  const keys = Object.keys(obj);
  if (keys.length !== expected.size) {
    return false;
  }
  return keys.every((k) => expected.has(k));
}

function normalizeSchema(parameters: unknown): Record<string, unknown> {
  if (!isPlainObject(parameters)) {
    throw new Malformed("function parameters must be a JSON object");
  }
  canonicalize(parameters);
  return structuredClone(parameters);
}

function normalizeScopes(scopes: unknown): readonly string[] {
  if (!Array.isArray(scopes) || scopes.length === 0) {
    throw new Malformed("function scopes must be non-empty strings");
  }
  if (!scopes.every((s) => typeof s === "string" && s.length > 0)) {
    throw new Malformed("function scopes must be non-empty strings");
  }
  const unique = new Set(scopes);
  if (unique.size !== scopes.length) {
    throw new Malformed("function scopes contain duplicates");
  }
  return Object.freeze([...scopes].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)));
}

/**
 * One attested callable. `fn` is the function the dispatcher invokes.
 *
 * Replacing `fn` after a CapCert is issued changes the live binding digest;
 * the call path refuses that swap with `tool_poisoned`.
 */
export class RegisteredFunction {
  name: string;
  description: string;
  parameters: Record<string, unknown>;
  fn: FunctionHandler;
  readonly scopes: readonly string[];
  bindings?: Record<string, unknown>;

  constructor(options: {
    name: string;
    description: string;
    parameters: Record<string, unknown>;
    fn: FunctionHandler;
    scopes: readonly string[];
    bindings?: Record<string, unknown>;
  }) {
    this.name = options.name;
    this.description = options.description;
    this.parameters = options.parameters;
    this.fn = options.fn;
    this.scopes = options.scopes;
    this.bindings = options.bindings;
  }
}

export interface RegisterFunctionOptions {
  name: string;
  description: string;
  parameters: Record<string, unknown>;
  scopes: string[];
  bindings?: Record<string, unknown>;
}

/** Named functions whose binding digest can be pinned in a CapCert. */
export class FunctionRegistry {
  private readonly _functions = new Map<string, RegisteredFunction>();

  has(name: string): boolean {
    return typeof name === "string" && this._functions.has(name);
  }

  names(): string[] {
    return [...this._functions.keys()].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  }

  get(name: string): RegisteredFunction {
    const spec = this._functions.get(name);
    if (!spec) {
      throw new ScopeViolation(`function '${name}' is not registered`);
    }
    return spec;
  }

  /** Register a callable. Async handlers are attested the same way; invoke them with `dispatchAsync`. */
  register(fn: FunctionHandler, options: RegisterFunctionOptions): RegisteredFunction {
    const { name, description, parameters, scopes, bindings } = options;
    if (typeof name !== "string" || !name) {
      throw new Malformed("function name must be a non-empty string");
    }
    if (this._functions.has(name)) {
      throw new Malformed(`function '${name}' is already registered`);
    }
    if (typeof fn !== "function") {
      throw new Malformed("function handler must be a callable function");
    }
    if (typeof description !== "string" || !description) {
      throw new Malformed("function description must be a non-empty string");
    }
    const schema = normalizeSchema(parameters);
    const scopeList = normalizeScopes(scopes);
    const spec = new RegisteredFunction({
      name,
      description,
      parameters: schema,
      fn,
      scopes: scopeList,
      bindings,
    });
    // Fail at registration if the source cannot be bound.
    toolBindingDigest({
      name: spec.name,
      description: spec.description,
      inputSchema: spec.parameters,
      fn: spec.fn,
      bindings: spec.bindings,
    });
    this._functions.set(name, spec);
    return spec;
  }

  digest(name: string): string {
    const spec = this.get(name);
    return toolBindingDigest({
      name: spec.name,
      description: spec.description,
      inputSchema: spec.parameters,
      fn: spec.fn,
      bindings: spec.bindings,
    });
  }

  /** Export tool definitions for a model. Call `verifyToolList` (or `expose`) before sending. */
  export(format: ToolFormat = OPENAI_FORMAT, names?: string[] | null): ToolDefinition[] {
    const fmt = requireFormat(format);
    const chosen = this._choose(names ?? null);
    const exported: ToolDefinition[] = [];
    for (const name of chosen) {
      const spec = this._functions.get(name)!;
      const schema = structuredClone(spec.parameters);
      if (fmt === OPENAI_FORMAT) {
        exported.push({
          type: "function",
          function: {
            name: spec.name,
            description: spec.description,
            parameters: schema,
          },
        });
      } else {
        exported.push({
          name: spec.name,
          description: spec.description,
          input_schema: schema,
        });
      }
    }
    return exported;
  }

  /** Export the CapCert's functions and refuse the list on any mismatch. */
  expose(
    capcert: CapCert,
    options: {
      anchor: unknown;
      format?: ToolFormat;
      now?: Date | null;
      revoked?: ReadonlySet<string> | null;
    },
  ): ToolDefinition[] {
    const { anchor, format = OPENAI_FORMAT, now = null, revoked = null } = options;
    const verified = verifyCapcert(capcert, anchor, { now, revoked });
    const defs = this.export(format, [...verified.allowed_tools]);
    return verifyToolList(defs, capcert, {
      registry: this,
      anchor,
      format,
      now,
      revoked,
    });
  }

  private _choose(names: string[] | null): string[] {
    if (names === null) {
      return this.names();
    }
    if (!Array.isArray(names)) {
      throw new Malformed("names must be a list of function names");
    }
    const seen = new Set<string>();
    for (const name of names) {
      if (typeof name !== "string" || !this._functions.has(name)) {
        throw new ScopeViolation(`function '${String(name)}' is not registered`);
      }
      if (seen.has(name)) {
        throw new Malformed("names contains duplicates");
      }
      seen.add(name);
    }
    return [...seen].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  }
}

export interface IssueFunctionCapcertOptions {
  issuerPrivateKey: KeyObject | SyncSigner;
  issuerId: string;
  subjectId: string;
  subjectPublicKey: string;
  epoch: number;
  notBefore: Date;
  allowedFunctions?: string[] | null;
  allowedScopes?: string[] | null;
  expiresAt?: Date | null;
  notAfter?: Date | null;
  lifetimeMs?: number;
  certId?: string | null;
  role?: CapCertRole;
  anchor?: string | null;
  issuerPartyId?: string | null;
  includeAlg?: boolean | null;
  issuerKeyId?: string | null;
}

/** Issue a CapCert whose tools are these functions and whose digests pin them. */
export function issueFunctionCapcert(
  registry: FunctionRegistry,
  options: IssueFunctionCapcertOptions,
): CapCert {
  if (!(registry instanceof FunctionRegistry)) {
    throw new Malformed("registry must be a FunctionRegistry");
  }
  const {
    issuerPrivateKey,
    issuerId,
    subjectId,
    subjectPublicKey,
    epoch,
    notBefore,
    allowedFunctions = null,
    allowedScopes = null,
    expiresAt = null,
    notAfter = null,
    lifetimeMs = DEFAULT_CAPCERT_LIFETIME_MS,
    certId = null,
    role = ROLE_SERVER,
    anchor = null,
    issuerPartyId = null,
    includeAlg = null,
    issuerKeyId = null,
  } = options;

  if (typeof role !== "string" || !VALID_ROLES.has(role)) {
    throw new Malformed("CapCert role must be 'caller' or 'server'");
  }
  let names: string[];
  if (allowedFunctions === null) {
    names = registry.names();
  } else {
    if (!Array.isArray(allowedFunctions) || allowedFunctions.length === 0) {
      throw new Malformed("allowed_functions must be a non-empty list of registered names");
    }
    const seen = new Set<string>();
    for (const fnName of allowedFunctions) {
      if (typeof fnName !== "string" || !registry.has(fnName)) {
        throw new ScopeViolation(`function '${String(fnName)}' is not registered`);
      }
      if (seen.has(fnName)) {
        throw new Malformed("allowed_functions contains duplicates");
      }
      seen.add(fnName);
    }
    names = [...allowedFunctions];
  }
  if (names.length === 0) {
    throw new Malformed("registry has no functions to certify");
  }
  let scopes: string[];
  if (allowedScopes === null) {
    scopes = [];
    for (const fnName of names) {
      for (const scope of registry.get(fnName).scopes) {
        if (!scopes.includes(scope)) {
          scopes.push(scope);
        }
      }
    }
  } else {
    scopes = allowedScopes;
  }
  const toolDigests: Record<string, string> = {};
  for (const fnName of names) {
    toolDigests[fnName] = registry.digest(fnName);
  }
  return issueCapcert({
    issuerPrivateKey,
    issuerId,
    subjectId,
    subjectPublicKey,
    epoch,
    notBefore,
    expiresAt,
    notAfter,
    lifetimeMs,
    allowedTools: names,
    allowedScopes: scopes,
    toolDigests,
    certId,
    role,
    anchor,
    issuerPartyId,
    includeAlg,
    issuerKeyId,
  });
}

export interface VerifyToolListOptions {
  registry: FunctionRegistry;
  anchor: unknown;
  format?: ToolFormat | null;
  now?: Date | null;
  revoked?: ReadonlySet<string> | null;
}

/** Refuse a tool list that must not be shown to a model. */
export function verifyToolList<T extends ToolDefinition>(
  defs: T[],
  capcert: CapCert,
  options: VerifyToolListOptions,
): T[] {
  const { registry, anchor, format = null, now = null, revoked = null } = options;
  if (!(registry instanceof FunctionRegistry)) {
    throw new Malformed("registry must be a FunctionRegistry");
  }
  if (!Array.isArray(defs)) {
    throw new Malformed("tool list must be a list");
  }
  const verified = verifyCapcert(capcert, anchor, { now, revoked });
  if (defs.length === 0) {
    return defs;
  }
  const fmt = format !== null ? requireFormat(format) : detectFormat(defs);
  const seen = new Set<string>();
  for (const item of defs) {
    const { name, description, schema } = parseDefinition(item, fmt);
    if (seen.has(name)) {
      throw new Malformed("tool list repeats a function name");
    }
    seen.add(name);
    if (!verified.allowed_tools.includes(name)) {
      throw new ScopeViolation(`function '${name}' is not in the CapCert allowed_tools`);
    }
    const spec = registry.get(name);
    const digest = toolBindingDigest({
      name,
      description,
      inputSchema: schema,
      fn: spec.fn,
      bindings: spec.bindings,
    });
    const pinned = verified.tool_digests[name];
    if (typeof pinned !== "string" || !sameDigest(pinned, digest)) {
      throw new ToolPoisoned("tool definition does not match the CapCert binding digest");
    }
  }
  return defs;
}

export function parseDefinition(
  item: unknown,
  fmt: ToolFormat,
): { name: string; description: string; schema: Record<string, unknown> } {
  if (!isPlainObject(item)) {
    throw new Malformed("tool definition must be an object");
  }
  let name: unknown;
  let description: unknown;
  let schema: unknown;
  if (fmt === OPENAI_FORMAT) {
    if (!sameKeySet(item, OPENAI_TOP) || item.type !== "function") {
      throw new ToolPoisoned("openai tool definition is not the signed shape");
    }
    const fn = item.function;
    if (!isPlainObject(fn) || !sameKeySet(fn, OPENAI_FUNCTION)) {
      throw new ToolPoisoned("openai tool definition is not the signed shape");
    }
    name = fn.name;
    description = fn.description;
    schema = fn.parameters;
  } else {
    if (!sameKeySet(item, ANTHROPIC_TOP)) {
      throw new ToolPoisoned("anthropic tool definition is not the signed shape");
    }
    name = item.name;
    description = item.description;
    schema = item.input_schema;
  }
  if (typeof name !== "string" || !name) {
    throw new Malformed("function name must be a non-empty string");
  }
  if (typeof description !== "string") {
    throw new Malformed("function description must be a string");
  }
  if (!isPlainObject(schema)) {
    throw new Malformed("function schema must be a JSON object");
  }
  return { name, description, schema };
}

export function detectFormat(defs: unknown[]): ToolFormat {
  const kinds = new Set<ToolFormat>();
  for (const item of defs) {
    if (!isPlainObject(item)) {
      throw new Malformed("tool definition must be an object");
    }
    if (item.type === "function" && "function" in item) {
      kinds.add(OPENAI_FORMAT);
    } else if ("input_schema" in item && "name" in item) {
      kinds.add(ANTHROPIC_FORMAT);
    } else {
      throw new Malformed("tool definition is not an OpenAI or Anthropic function");
    }
  }
  if (kinds.size !== 1) {
    throw new Malformed("tool list mixes OpenAI and Anthropic definitions");
  }
  return [...kinds][0];
}

export function requireFormat(format: unknown): ToolFormat {
  if (format !== OPENAI_FORMAT && format !== ANTHROPIC_FORMAT) {
    throw new Malformed("tool list format must be openai or anthropic");
  }
  return format;
}
