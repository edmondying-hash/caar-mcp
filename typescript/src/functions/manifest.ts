/**
 * Signed tool manifests (`caar.tool-manifest/v0`) for a gateway that does not
 * host the callables.
 *
 * A tool service signs the manifest with its `role="server"` CapCert subject
 * key over RFC 8785 bytes. A gateway verifies the manifest against the issuer
 * trust anchor and recomputes `caar.tool-binding/v0` from the model-facing
 * list plus the manifest's code commitment (`code_sha256`, `bytecode_sha256`,
 * `consts_sha256`).
 */

import { type KeyObject } from "node:crypto";
import { BINDING_VERSION, digestHexOk, toolBindingMaterial } from "../binding.js";
import { canonicalize, jsonDigest, sha256Hex } from "../canonical.js";
import { type EventCallback, emit } from "../events.js";
import {
  CapCert,
  ROLE_SERVER,
  certNotAfter,
  verifyCapcert,
} from "../capcert.js";
import {
  CapCertKeyMismatch,
  Malformed,
  ManifestExpired,
  ManifestNotYetValid,
  ScopeViolation,
  ToolPoisoned,
  UnknownTool,
} from "../errors.js";
import { DEFAULT_FUTURE_SKEW_MS } from "../hop.js";
import {
  bindAlgorithm,
  loadSubjectPublicKey,
  publicKeyB64u,
  sameDigest,
  samePublicKey,
  verifyBytes,
} from "../keys.js";
import {
  type Signer,
  type SyncSigner,
  asSigner,
  asSyncSigner,
  signEncodedAsync,
  signEncodedSync,
  signatureClaims,
} from "../signer.js";
import { ensureUtc, formatTime, parseTime, utcNow } from "../timeutil.js";
import {
  FunctionRegistry,
  ToolDefinition,
  ToolFormat,
  detectFormat,
  parseDefinition,
  requireFormat,
} from "./registry.js";

export const MANIFEST_VERSION = "caar.tool-manifest/v0" as const;
export const DEFAULT_MANIFEST_TTL_MS = 60 * 60 * 1000;

const MANIFEST_REQUIRED = new Set([
  "v",
  "service_id",
  "issued_at",
  "not_after",
  "capcert",
  "tools",
]);
const MANIFEST_OPTIONAL = new Set(["alg", "signer_key_id"]);
const MANIFEST_ALLOWED = new Set([...MANIFEST_REQUIRED, ...MANIFEST_OPTIONAL]);
const TOOL_FIELDS = new Set([
  "name",
  "description",
  "input_schema",
  "binding_digest",
  "code_sha256",
  "bytecode_sha256",
  "consts_sha256",
]);
const TOOL_FIELDS_WITH_RUNTIME = new Set([...TOOL_FIELDS, "runtime"]);

export interface ToolManifestEntry {
  name: string;
  description: string;
  input_schema: Record<string, unknown>;
  binding_digest: string;
  code_sha256: string;
  bytecode_sha256: string;
  consts_sha256: string;
  runtime?: string;
}

export interface ToolManifest {
  v: typeof MANIFEST_VERSION;
  service_id: string;
  issued_at: string;
  not_after: string;
  capcert: CapCert;
  tools: ToolManifestEntry[];
  alg?: string;
  signer_key_id?: string;
  signature: string;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function sameKeySet(obj: Record<string, unknown>, expected: Set<string>): boolean {
  const keys = Object.keys(obj);
  return keys.length === expected.size && keys.every((key) => expected.has(key));
}

function manifestShapeOk(body: Record<string, unknown>): boolean {
  const keys = Object.keys(body);
  if (!keys.every((key) => MANIFEST_ALLOWED.has(key))) {
    return false;
  }
  for (const required of MANIFEST_REQUIRED) {
    if (!keys.includes(required)) {
      return false;
    }
  }
  return true;
}

/** SHA-256 of the binding document, using published code hashes instead of a callable. */
export function bindingDigestFromCommitment(options: {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
  codeSha256: unknown;
  bytecodeSha256: unknown;
  constsSha256: unknown;
  runtime?: string | null;
}): string {
  const { name, description, inputSchema, codeSha256, bytecodeSha256, constsSha256 } = options;
  const runtime = options.runtime ?? null;
  for (const [label, value] of [
    ["code_sha256", codeSha256],
    ["bytecode_sha256", bytecodeSha256],
    ["consts_sha256", constsSha256],
  ] as const) {
    if (!digestHexOk(value)) {
      throw new Malformed(`${label} must be lowercase sha256 hex`);
    }
  }
  if (typeof name !== "string" || !name) {
    throw new Malformed("function name must be a non-empty string");
  }
  if (typeof description !== "string") {
    throw new Malformed("function description must be a string");
  }
  if (runtime !== null && (typeof runtime !== "string" || !runtime)) {
    throw new Malformed("runtime must be a non-empty string");
  }
  if (!isPlainObject(inputSchema)) {
    throw new Malformed("function schema must be a JSON object");
  }
  const material: Record<string, unknown> = {
    v: BINDING_VERSION,
    name,
    description,
    input_schema: inputSchema,
    code_sha256: codeSha256,
    bytecode_sha256: bytecodeSha256,
    consts_sha256: constsSha256,
  };
  if (runtime !== null) {
    material.runtime = runtime;
  }
  return sha256Hex(canonicalize(material));
}

export interface SignToolManifestOptions {
  privateKey: KeyObject | SyncSigner;
  capcert: CapCert;
  anchor: unknown;
  registry: FunctionRegistry;
  serviceId: string;
  now?: Date | null;
  ttlMs?: number;
  names?: string[] | null;
  revoked?: ReadonlySet<string> | null;
  includeAlg?: boolean | null;
  signerKeyId?: string | null;
}

/** Sign a manifest of the live functions with the service subject key. */
export function signToolManifest(options: SignToolManifestOptions): ToolManifest {
  const body = manifestBody(options);
  return {
    ...body,
    signature: signEncodedSync(asSyncSigner(options.privateKey), canonicalize(body)),
  };
}

/** Async `signToolManifest`. The signer may return a Promise from `sign`. */
export async function signToolManifestAsync(
  options: SignToolManifestOptions & { privateKey: KeyObject | Signer },
): Promise<ToolManifest> {
  const body = manifestBody(options);
  return {
    ...body,
    signature: await signEncodedAsync(asSigner(options.privateKey), canonicalize(body)),
  };
}

function manifestBody(options: SignToolManifestOptions): Omit<ToolManifest, "signature"> {
  const {
    privateKey,
    capcert,
    anchor,
    registry,
    serviceId,
    now = null,
    ttlMs = DEFAULT_MANIFEST_TTL_MS,
    names = null,
    revoked = null,
    includeAlg = null,
    signerKeyId = null,
  } = options;

  const signer = asSyncSigner(privateKey);
  if (!(registry instanceof FunctionRegistry)) {
    throw new Malformed("registry must be a FunctionRegistry");
  }
  if (typeof serviceId !== "string" || !serviceId) {
    throw new Malformed("service_id must be a non-empty string");
  }
  if (!Number.isFinite(ttlMs) || ttlMs <= 0) {
    throw new Malformed("manifest lifetime must be positive");
  }
  const nowDate = now === null ? utcNow() : ensureUtc(now, "now");
  const verified = verifyCapcert(capcert, anchor, {
    now: nowDate,
    revoked,
    expectedRole: ROLE_SERVER,
  });
  if (!samePublicKey(verified.subject_public_key, publicKeyB64u(signer))) {
    throw new CapCertKeyMismatch("manifest signing key is not the CapCert subject");
  }
  if (serviceId !== verified.subject_id) {
    throw new CapCertKeyMismatch("manifest service_id does not match the CapCert subject");
  }
  const certEnd = certNotAfter(verified as unknown as Record<string, unknown>);
  let notAfter = new Date(nowDate.getTime() + ttlMs);
  if (notAfter.getTime() > certEnd.getTime()) {
    notAfter = certEnd;
  }
  if (notAfter.getTime() <= nowDate.getTime()) {
    throw new ManifestExpired("CapCert expires before the manifest can be issued");
  }
  const tools = toolsFromRegistry(registry, verified, names);
  const body = {
    v: MANIFEST_VERSION,
    service_id: serviceId,
    issued_at: formatTime(nowDate),
    not_after: formatTime(notAfter),
    capcert: structuredClone(verified),
    tools,
    ...signatureClaims(signer, {
      includeAlg,
      keyId: signerKeyId,
      keyIdField: "signer_key_id",
    }),
  };
  return body;
}

export interface VerifyToolManifestOptions {
  anchor: unknown;
  now?: Date | null;
  revoked?: ReadonlySet<string> | null;
  maxFutureSkewMs?: number;
  checkExpiry?: boolean;
  onEvent?: EventCallback | null;
}

/** Verify a manifest under the issuer anchor and the service subject key. */
function verifyToolManifestInternal(
  manifest: unknown,
  options: VerifyToolManifestOptions,
): ToolManifest {
  const {
    anchor,
    now = null,
    revoked = null,
    maxFutureSkewMs = DEFAULT_FUTURE_SKEW_MS,
    checkExpiry = true,
  } = options;

  if (!isPlainObject(manifest)) {
    throw new Malformed("tool manifest must be an object");
  }
  const nowDate = now === null ? utcNow() : ensureUtc(now, "now");
  const signature = manifest.signature;
  if (typeof signature !== "string") {
    throw new Malformed("tool manifest signature is missing");
  }
  const body: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(manifest)) {
    if (key !== "signature") {
      body[key] = structuredClone(value);
    }
  }
  if (!manifestShapeOk(body)) {
    throw new Malformed("tool manifest has unknown fields");
  }
  if (body.v !== MANIFEST_VERSION) {
    throw new Malformed("unsupported tool manifest version");
  }
  if (Object.prototype.hasOwnProperty.call(body, "alg") && typeof body.alg !== "string") {
    throw new Malformed("alg must be a string");
  }
  if (Object.prototype.hasOwnProperty.call(body, "signer_key_id")) {
    const keyId = body.signer_key_id;
    if (typeof keyId !== "string" || !keyId) {
      throw new Malformed("signer_key_id must be a non-empty string");
    }
  }
  if (!isPlainObject(body.capcert)) {
    throw new Malformed("tool manifest capcert must be an object");
  }
  const verifiedCert = verifyCapcert(body.capcert, anchor, {
    now: nowDate,
    revoked,
    expectedRole: ROLE_SERVER,
  });
  const serviceId = body.service_id;
  if (typeof serviceId !== "string" || !serviceId) {
    throw new Malformed("service_id must be a non-empty string");
  }
  if (serviceId !== verifiedCert.subject_id) {
    throw new CapCertKeyMismatch("manifest service_id does not match the CapCert subject");
  }
  const subjectKey = loadSubjectPublicKey(verifiedCert as unknown as Record<string, unknown>);
  bindAlgorithm(body, subjectKey);
  verifyBytes(subjectKey, signature, canonicalize(body), "manifest");
  const issuedAt = parseTime(body.issued_at, "issued_at");
  const notAfter = parseTime(body.not_after, "not_after");
  const certStart = parseTime(verifiedCert.not_before, "not_before");
  const certEnd = certNotAfter(verifiedCert as unknown as Record<string, unknown>);
  if (notAfter.getTime() <= issuedAt.getTime()) {
    throw new Malformed("manifest not_after must be after issued_at");
  }
  if (issuedAt.getTime() < certStart.getTime() || notAfter.getTime() > certEnd.getTime()) {
    throw new Malformed("manifest lifetime is outside the CapCert lifetime");
  }
  if (issuedAt.getTime() > nowDate.getTime() + maxFutureSkewMs) {
    throw new ManifestNotYetValid("manifest issued_at is outside the future clock skew");
  }
  if (checkExpiry && nowDate.getTime() >= notAfter.getTime()) {
    throw new ManifestExpired("tool manifest not_after has passed");
  }
  const tools = verifiedTools(body.tools, verifiedCert);
  return {
    v: MANIFEST_VERSION,
    service_id: serviceId,
    issued_at: body.issued_at as string,
    not_after: body.not_after as string,
    capcert: verifiedCert,
    tools,
    signature,
  };
}

export interface VerifyPublishedToolListOptions {
  anchor: unknown;
  format?: ToolFormat | null;
  now?: Date | null;
  revoked?: ReadonlySet<string> | null;
  maxFutureSkewMs?: number;
}

/**
 * Check a model-facing tool list against signed manifests. No callables required.
 *
 * Identical replica manifests for the same `service_id` are accepted;
 * conflicting definitions across manifests raise `Malformed`.
 */
export function verifyPublishedToolList<T extends ToolDefinition>(
  defs: T[],
  manifests: unknown[],
  options: VerifyPublishedToolListOptions,
): T[] {
  const {
    anchor,
    format = null,
    now = null,
    revoked = null,
    maxFutureSkewMs = DEFAULT_FUTURE_SKEW_MS,
  } = options;

  if (!Array.isArray(defs)) {
    throw new Malformed("tool list must be a list");
  }
  if (!Array.isArray(manifests) || manifests.length === 0) {
    throw new Malformed("manifests must be a non-empty list");
  }
  const published = new Map<string, { serviceId: string; entry: ToolManifestEntry }>();
  for (const manifest of manifests) {
    const verified = verifyToolManifest(manifest, {
      anchor,
      now,
      revoked,
      maxFutureSkewMs,
    });
    const serviceId = verified.service_id;
    for (const entry of verified.tools) {
      const existing = published.get(entry.name);
      if (existing) {
        if (!samePublishedEntry(existing.serviceId, existing.entry, serviceId, entry)) {
          throw new Malformed(
            `function '${entry.name}' is published with conflicting definitions across manifests`,
          );
        }
        continue;
      }
      published.set(entry.name, { serviceId, entry });
    }
  }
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
    const found = published.get(name);
    if (!found) {
      throw new UnknownTool(`function '${name}' is not in a signed manifest`);
    }
    const { entry } = found;
    if (description !== entry.description) {
      throw new ToolPoisoned("tool description does not match the signed manifest");
    }
    if (jsonDigest(schema) !== jsonDigest(entry.input_schema)) {
      throw new ToolPoisoned("tool schema does not match the signed manifest");
    }
    const digest = bindingDigestFromCommitment({
      name,
      description,
      inputSchema: schema,
      codeSha256: entry.code_sha256,
      bytecodeSha256: entry.bytecode_sha256,
      constsSha256: entry.consts_sha256,
      runtime: entry.runtime ?? null,
    });
    if (!sameDigest(digest, entry.binding_digest)) {
      throw new ToolPoisoned("tool list does not match the signed manifest binding digest");
    }
  }
  return defs;
}

function samePublishedEntry(
  leftService: string,
  left: ToolManifestEntry,
  rightService: string,
  right: ToolManifestEntry,
): boolean {
  return (
    leftService === rightService &&
    sameDigest(left.binding_digest, right.binding_digest) &&
    left.description === right.description &&
    jsonDigest(left.input_schema) === jsonDigest(right.input_schema) &&
    sameDigest(left.code_sha256, right.code_sha256) &&
    sameDigest(left.bytecode_sha256, right.bytecode_sha256) &&
    sameDigest(left.consts_sha256, right.consts_sha256) &&
    (left.runtime ?? null) === (right.runtime ?? null)
  );
}

/** Binding digest a verified manifest publishes for `name`. */
export function publishedBindingDigest(manifest: unknown, name: string): string {
  if (!isPlainObject(manifest)) {
    throw new Malformed("tool manifest must be an object");
  }
  const tools = manifest.tools;
  if (!Array.isArray(tools)) {
    throw new Malformed("tool manifest tools must be a list");
  }
  for (const entry of tools) {
    if (isPlainObject(entry) && entry.name === name) {
      const digest = entry.binding_digest;
      if (!digestHexOk(digest)) {
        throw new Malformed("binding_digest must be lowercase sha256 hex");
      }
      return digest;
    }
  }
  throw new UnknownTool(`function '${name}' is not in a signed manifest`);
}

function toolsFromRegistry(
  registry: FunctionRegistry,
  capcert: CapCert,
  names: string[] | null,
): ToolManifestEntry[] {
  let chosen: string[];
  if (names === null) {
    const missing = capcert.allowed_tools.filter((name) => !registry.has(name));
    if (missing.length > 0) {
      throw new ScopeViolation(`function '${missing[0]}' is not registered`);
    }
    const allowedSet = new Set(capcert.allowed_tools);
    chosen = registry.names().filter((name) => allowedSet.has(name));
  } else {
    if (!Array.isArray(names) || names.length === 0) {
      throw new Malformed("names must be a non-empty list of function names");
    }
    const seen = new Set<string>();
    const list: string[] = [];
    for (const name of names) {
      if (typeof name !== "string" || !registry.has(name)) {
        throw new ScopeViolation(`function '${String(name)}' is not registered`);
      }
      if (!capcert.allowed_tools.includes(name)) {
        throw new ScopeViolation(`function '${name}' is not in the CapCert allowed_tools`);
      }
      if (seen.has(name)) {
        throw new Malformed("names contains duplicates");
      }
      seen.add(name);
      list.push(name);
    }
    chosen = list.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  }
  if (chosen.length === 0) {
    throw new Malformed("manifest has no tools");
  }
  const entries: ToolManifestEntry[] = [];
  for (const name of chosen) {
    const spec = registry.get(name);
    const material = toolBindingMaterial({
      name: spec.name,
      description: spec.description,
      inputSchema: spec.parameters,
      fn: spec.fn,
      bindings: spec.bindings,
    });
    const digest = sha256Hex(canonicalize(material));
    const pinned = capcert.tool_digests[name];
    if (typeof pinned !== "string" || !sameDigest(pinned, digest)) {
      throw new ToolPoisoned("live function does not match the CapCert binding digest");
    }
    entries.push({
      name: spec.name,
      description: spec.description,
      input_schema: structuredClone(spec.parameters),
      binding_digest: digest,
      code_sha256: material.code_sha256,
      bytecode_sha256: material.bytecode_sha256,
      consts_sha256: material.consts_sha256,
      runtime: material.runtime,
    });
  }
  return entries;
}

function verifiedTools(tools: unknown, capcert: CapCert): ToolManifestEntry[] {
  if (!Array.isArray(tools) || tools.length === 0) {
    throw new Malformed("tool manifest tools must be a non-empty list");
  }
  const entries: ToolManifestEntry[] = [];
  const seen = new Set<string>();
  for (const item of tools) {
    if (
      !isPlainObject(item) ||
      !(sameKeySet(item, TOOL_FIELDS) || sameKeySet(item, TOOL_FIELDS_WITH_RUNTIME))
    ) {
      throw new Malformed("tool manifest entry has unknown fields");
    }
    const runtime = item.runtime;
    if (Object.prototype.hasOwnProperty.call(item, "runtime") && (typeof runtime !== "string" || !runtime)) {
      throw new Malformed("tool manifest runtime must be a non-empty string");
    }
    const name = item.name;
    const description = item.description;
    const schema = item.input_schema;
    if (typeof name !== "string" || !name) {
      throw new Malformed("function name must be a non-empty string");
    }
    if (seen.has(name)) {
      throw new Malformed("tool manifest repeats a function name");
    }
    seen.add(name);
    if (typeof description !== "string") {
      throw new Malformed("function description must be a string");
    }
    if (!isPlainObject(schema)) {
      throw new Malformed("function schema must be a JSON object");
    }
    if (!capcert.allowed_tools.includes(name)) {
      throw new UnknownTool(`function '${name}' is not in the CapCert allowed_tools`);
    }
    const digest = bindingDigestFromCommitment({
      name,
      description,
      inputSchema: schema,
      codeSha256: item.code_sha256,
      bytecodeSha256: item.bytecode_sha256,
      constsSha256: item.consts_sha256,
      runtime: typeof runtime === "string" ? runtime : null,
    });
    const claimed = item.binding_digest;
    const pinned = capcert.tool_digests[name];
    if (!digestHexOk(claimed) || !sameDigest(claimed, digest)) {
      throw new ToolPoisoned("manifest binding digest does not match the published code commitment");
    }
    if (typeof pinned !== "string" || !sameDigest(pinned, digest)) {
      throw new ToolPoisoned("manifest binding digest does not match the CapCert pin");
    }
    entries.push(structuredClone(item) as unknown as ToolManifestEntry);
  }
  const names = entries.map((e) => e.name);
  const sorted = [...names].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  if (!names.every((n, idx) => n === sorted[idx])) {
    throw new Malformed("tool manifest entries must be sorted by name");
  }
  return entries;
}

/** Verify a manifest under the issuer anchor, with optional verification events. */
export function verifyToolManifest(
  manifest: unknown,
  options: VerifyToolManifestOptions,
): ToolManifest {
  const { onEvent = null, ...rest } = options;
  const serviceId = isPlainObject(manifest) ? manifest.service_id : null;
  try {
    const result = verifyToolManifestInternal(manifest, rest);
    emit(onEvent, "manifest_verified", {
      service_id: result.service_id,
      tools: result.tools.map((entry) => entry.name),
    });
    return result;
  } catch (err) {
    emit(onEvent, "manifest_rejected", {
      code: (err as { code?: string }).code ?? "error",
      message: err instanceof Error ? err.message : String(err),
      service_id: serviceId,
    });
    throw err;
  }
}
