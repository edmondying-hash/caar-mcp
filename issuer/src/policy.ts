/**
 * Per-client issuance policy. No matching rule means deny.
 *
 * A rule names one subject and the roles, scopes, tools, and max TTL that
 * subject may be granted. The requested grant must be a subset. Subject keys
 * are an allow-list unless the operator sets `allow_any_subject_key`.
 */

import {
  ALG_EDDSA,
  ALG_ES256,
  ALG_MLDSA65,
  ALG_MLDSA65_ED25519,
  ALG_SLHDSA_SHA2_128S,
  algorithmOfPublicKey,
  loadPublicKey,
  pqSupported,
  publicKeyB64u,
  type PublicKeyLike,
} from "caar-mcp";
import { HttpError } from "./http-error.js";

export type CapCertRole = "caller" | "server";

const ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const LABEL_RE = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$/;

export interface SubjectRule {
  subjectId: string;
  subjectPublicKeys: readonly string[];
  allowAnySubjectKey: boolean;
  roles: readonly CapCertRole[];
  scopes: readonly string[];
  tools: readonly string[];
  maxTtlSeconds: number;
  requireToolDigests: boolean;
}

export interface ClientPolicy {
  rules: readonly SubjectRule[];
}

export interface IssueGrant {
  subjectId: string;
  subjectPublicKey: string;
  role: CapCertRole;
  scopes: string[];
  tools: string[];
  toolDigests: Record<string, string>;
  ttlSeconds: number;
  notBefore: Date;
  issuerKeyId: string | null;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function requireId(value: unknown, what: string): string {
  if (typeof value !== "string" || !ID_RE.test(value)) {
    throw new HttpError(400, "malformed", `${what} must match ${ID_RE.source}`);
  }
  return value;
}

function uniqueLabels(value: unknown, what: string): string[] {
  if (!Array.isArray(value)) {
    throw new HttpError(400, "malformed", `${what} must be an array`);
  }
  if (value.length > 32) {
    throw new HttpError(400, "malformed", `${what} has too many entries`);
  }
  const seen = new Set<string>();
  for (const item of value) {
    if (typeof item !== "string" || !LABEL_RE.test(item)) {
      throw new HttpError(400, "malformed", `${what} entries must be short labels`);
    }
    if (seen.has(item)) {
      throw new HttpError(400, "malformed", `${what} contains duplicates`);
    }
    seen.add(item);
  }
  return [...seen].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

/**
 * Post-quantum subject algorithms demo mode may enable with
 * `CAAR_ISSUER_ALLOW_PQ_SUBJECTS=1`. Production ignores that variable.
 * SLH-DSA-SHA2-128f is left out on purpose:
 * its 17 KB signature fits neither an `X-CAAR-Pop` nor an `X-CAAR-Hop` header.
 */
export const PQ_SUBJECT_ALGS = [ALG_MLDSA65, ALG_MLDSA65_ED25519, ALG_SLHDSA_SHA2_128S] as const;
export type PqSubjectAlg = (typeof PQ_SUBJECT_ALGS)[number];
export type SubjectAlg = "EdDSA" | "ES256" | PqSubjectAlg;

export interface SubjectOptions {
  /** Accept the algorithms in `PQ_SUBJECT_ALGS`. Off unless the operator opts in. */
  allowPq?: boolean;
}

function isPqSubjectAlg(value: string): value is PqSubjectAlg {
  return (PQ_SUBJECT_ALGS as readonly string[]).includes(value);
}

/**
 * Validate a subject key. Ed25519 and P-256 are always allowed. A PQ subject
 * needs `allowPq` and an explicit `subject_alg`: its key is parsed under that
 * alg only, never inferred from length, so an SLH-DSA key (32 bytes) cannot
 * pass as Ed25519 or the reverse.
 */
export function requireSubject(
  value: unknown,
  declared: string | null,
  invalidKeyMessage: string,
  options: SubjectOptions = {},
): { publicKey: string; alg: SubjectAlg } {
  if (declared !== null && isPqSubjectAlg(declared)) {
    if (!options.allowPq) {
      throw new HttpError(400, "malformed", "post-quantum subject keys are not enabled on this issuer");
    }
    if (!pqSupported(declared)) {
      throw new HttpError(400, "malformed", "this issuer's runtime cannot verify that subject_alg");
    }
    let loaded: PublicKeyLike;
    try {
      loaded = loadPublicKey(value, declared);
    } catch {
      throw new HttpError(400, "malformed", invalidKeyMessage);
    }
    return { publicKey: publicKeyB64u(loaded), alg: declared };
  }
  return requireClassicalSubject(value, declared, invalidKeyMessage, options);
}

/**
 * Classical subject keys: Ed25519 or P-256. A post-quantum public key is
 * rejected from its algorithm, not accepted under a classical name.
 */
export function requireClassicalSubject(
  value: unknown,
  declared: string | null,
  invalidKeyMessage: string,
  options: SubjectOptions = {},
): { publicKey: string; alg: "EdDSA" | "ES256" } {
  if (declared !== null && declared !== ALG_EDDSA && declared !== ALG_ES256) {
    throw new HttpError(400, "malformed", subjectAlgMessage(options));
  }
  let loaded: PublicKeyLike;
  try {
    loaded = loadPublicKey(value);
  } catch {
    throw new HttpError(400, "malformed", invalidKeyMessage);
  }
  let alg: string;
  try {
    alg = algorithmOfPublicKey(loaded);
  } catch {
    throw new HttpError(400, "malformed", invalidKeyMessage);
  }
  if (alg !== ALG_EDDSA && alg !== ALG_ES256) {
    throw new HttpError(400, "malformed", invalidKeyMessage);
  }
  if (declared !== null && declared !== alg) {
    throw new HttpError(400, "malformed", "subject_alg does not match the subject key");
  }
  return { publicKey: publicKeyB64u(loaded), alg };
}

/** A policy pin: classical always; with `allowPq`, also any key one PQ subject alg loads. */
function canonicalPin(item: unknown, options: SubjectOptions): string {
  const message = options.allowPq
    ? "subject_public_keys must be Ed25519, P-256 or enabled post-quantum public keys"
    : "subject_public_keys must be Ed25519 or P-256 public keys";
  try {
    return requireClassicalSubject(item, null, message).publicKey;
  } catch (err) {
    if (!options.allowPq) {
      throw err;
    }
  }
  for (const alg of PQ_SUBJECT_ALGS) {
    if (!pqSupported(alg)) {
      continue;
    }
    try {
      return publicKeyB64u(loadPublicKey(item, alg));
    } catch {
      // try the next alg
    }
  }
  throw new HttpError(400, "malformed", message);
}

function canonicalKeys(value: unknown, options: SubjectOptions = {}): string[] {
  if (!Array.isArray(value)) {
    throw new HttpError(400, "malformed", "subject_public_keys must be an array");
  }
  if (value.length > 32) {
    throw new HttpError(400, "malformed", "subject_public_keys has too many entries");
  }
  const seen = new Set<string>();
  for (const item of value) {
    const canonical = canonicalPin(item, options);
    if (seen.has(canonical)) {
      throw new HttpError(400, "malformed", "subject_public_keys contains duplicates");
    }
    seen.add(canonical);
  }
  return [...seen].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

function parseRule(value: unknown, maxTtlCeiling: number, options: SubjectOptions): SubjectRule {
  if (!isPlainObject(value)) {
    throw new HttpError(400, "malformed", "policy rule must be an object");
  }
  const allowed = new Set([
    "subject_id",
    "subject_public_keys",
    "allow_any_subject_key",
    "roles",
    "scopes",
    "tools",
    "max_ttl_seconds",
    "require_tool_digests",
  ]);
  for (const key of Object.keys(value)) {
    if (!allowed.has(key)) {
      throw new HttpError(400, "malformed", "policy rule has unknown fields");
    }
  }
  const subjectId = requireId(value.subject_id, "subject_id");
  const allowAny = value.allow_any_subject_key === true;
  if (value.allow_any_subject_key !== undefined && typeof value.allow_any_subject_key !== "boolean") {
    throw new HttpError(400, "malformed", "allow_any_subject_key must be a boolean");
  }
  const keys = canonicalKeys(value.subject_public_keys ?? [], options);
  if (allowAny && keys.length > 0) {
    throw new HttpError(400, "malformed", "allow_any_subject_key cannot be combined with a key allow-list");
  }
  if (!allowAny && keys.length === 0) {
    throw new HttpError(400, "malformed", "subject_public_keys is required unless allow_any_subject_key is true");
  }
  const roles = uniqueLabels(value.roles, "roles");
  if (roles.length === 0 || roles.some((role) => role !== "caller" && role !== "server")) {
    throw new HttpError(400, "malformed", "roles must be caller, server, or both");
  }
  const scopes = uniqueLabels(value.scopes ?? [], "scopes");
  const tools = uniqueLabels(value.tools ?? [], "tools");
  if (scopes.length === 0 && tools.length === 0) {
    throw new HttpError(400, "malformed", "a rule must allow a scope or a tool");
  }
  const maxTtl = value.max_ttl_seconds;
  if (typeof maxTtl !== "number" || !Number.isInteger(maxTtl) || maxTtl < 1 || maxTtl > maxTtlCeiling) {
    throw new HttpError(400, "malformed", "max_ttl_seconds exceeds the issuer ceiling or is not a positive integer");
  }
  const requireDigests = value.require_tool_digests === true;
  if (value.require_tool_digests !== undefined && typeof value.require_tool_digests !== "boolean") {
    throw new HttpError(400, "malformed", "require_tool_digests must be a boolean");
  }
  return {
    subjectId,
    subjectPublicKeys: keys,
    allowAnySubjectKey: allowAny,
    roles: roles as CapCertRole[],
    scopes,
    tools,
    maxTtlSeconds: maxTtl,
    requireToolDigests: requireDigests,
  };
}

/**
 * `options.allowPq` lets a rule pin post-quantum subject keys. The admin write
 * path passes the issuer flag; reading a stored policy back passes true, since
 * issuance itself is still gated by the flag.
 */
export function parseClientPolicy(
  value: unknown,
  maxTtlCeiling: number,
  options: SubjectOptions = {},
): ClientPolicy {
  if (!isPlainObject(value)) {
    throw new HttpError(400, "malformed", "policy must be an object");
  }
  if (Object.keys(value).some((key) => key !== "rules")) {
    throw new HttpError(400, "malformed", "policy has unknown fields");
  }
  if (!Array.isArray(value.rules) || value.rules.length === 0 || value.rules.length > 32) {
    throw new HttpError(400, "malformed", "policy rules must be a non-empty list of at most 32");
  }
  const rules = value.rules.map((rule) => parseRule(rule, maxTtlCeiling, options));
  const seen = new Set<string>();
  for (const rule of rules) {
    for (const role of rule.roles) {
      const id = `${rule.subjectId}\0${role}`;
      if (seen.has(id)) {
        throw new HttpError(400, "malformed", "two rules cover the same subject and role");
      }
      seen.add(id);
    }
  }
  return { rules };
}

export function policyToJson(policy: ClientPolicy): Record<string, unknown> {
  return {
    rules: policy.rules.map((rule) => ({
      subject_id: rule.subjectId,
      subject_public_keys: [...rule.subjectPublicKeys],
      allow_any_subject_key: rule.allowAnySubjectKey,
      roles: [...rule.roles],
      scopes: [...rule.scopes],
      tools: [...rule.tools],
      max_ttl_seconds: rule.maxTtlSeconds,
      require_tool_digests: rule.requireToolDigests,
    })),
  };
}

const DIGEST_RE = /^[0-9a-f]{64}$/;

function parseDigests(value: unknown, tools: readonly string[]): Record<string, string> {
  if (value === undefined) {
    return {};
  }
  if (!isPlainObject(value)) {
    throw new HttpError(400, "malformed", "tool_digests must be an object");
  }
  const toolSet = new Set(tools);
  const out: Record<string, string> = {};
  for (const [name, digest] of Object.entries(value)) {
    if (!toolSet.has(name)) {
      throw new HttpError(400, "malformed", "tool_digests keys must be members of allowed_tools");
    }
    if (typeof digest !== "string" || !DIGEST_RE.test(digest)) {
      throw new HttpError(400, "malformed", "tool_digests values must be lowercase sha256 hex");
    }
    out[name] = digest;
  }
  return out;
}

export interface ParsedIssueRequest {
  subjectId: string;
  subjectPublicKey: string;
  subjectAlg: string | null;
  role: CapCertRole;
  scopes: string[];
  tools: string[];
  toolDigests: Record<string, string>;
  ttlSeconds: number;
  notBefore: string | null;
  issuerKeyId: string | null;
}

function subjectAlgMessage(options: SubjectOptions): string {
  return options.allowPq
    ? `subject_alg must be EdDSA, ES256, ${PQ_SUBJECT_ALGS.join(", ")}`
    : "subject_alg must be EdDSA or ES256";
}

export function parseIssueRequest(value: unknown, options: SubjectOptions = {}): ParsedIssueRequest {
  if (!isPlainObject(value)) {
    throw new HttpError(400, "malformed", "request body must be a JSON object");
  }
  const allowed = new Set([
    "subject_id",
    "subject_public_key",
    "subject_alg",
    "role",
    "allowed_scopes",
    "allowed_tools",
    "tool_digests",
    "ttl_seconds",
    "not_before",
    "issuer_key_id",
  ]);
  for (const key of Object.keys(value)) {
    if (!allowed.has(key)) {
      throw new HttpError(400, "malformed", "request has unknown fields");
    }
  }
  const subjectId = requireId(value.subject_id, "subject_id");
  let declaredAlg: string | null = null;
  if (value.subject_alg !== undefined) {
    if (typeof value.subject_alg !== "string") {
      throw new HttpError(400, "malformed", subjectAlgMessage(options));
    }
    declaredAlg = value.subject_alg;
  }
  const subject = requireSubject(
    value.subject_public_key,
    declaredAlg,
    options.allowPq
      ? "subject_public_key must be an Ed25519 or P-256 key, or a key of the declared post-quantum subject_alg"
      : "subject_public_key must be an Ed25519 or P-256 public key",
    options,
  );
  const subjectPublicKey = subject.publicKey;
  const subjectAlg = declaredAlg;
  if (value.role !== "caller" && value.role !== "server") {
    throw new HttpError(400, "malformed", "role must be caller or server");
  }
  const scopes = uniqueLabels(value.allowed_scopes ?? [], "allowed_scopes");
  const tools = uniqueLabels(value.allowed_tools ?? [], "allowed_tools");
  if (scopes.length === 0 && tools.length === 0) {
    throw new HttpError(400, "malformed", "certificate must grant a scope or a tool");
  }
  const ttl = value.ttl_seconds;
  if (typeof ttl !== "number" || !Number.isInteger(ttl) || ttl < 1) {
    throw new HttpError(400, "malformed", "ttl_seconds must be a positive integer");
  }
  let notBefore: string | null = null;
  if (value.not_before !== undefined) {
    if (typeof value.not_before !== "string" || value.not_before.length > 40) {
      throw new HttpError(400, "malformed", "not_before must be an RFC 3339 timestamp");
    }
    notBefore = value.not_before;
  }
  let issuerKeyId: string | null = null;
  if (value.issuer_key_id !== undefined) {
    issuerKeyId = requireId(value.issuer_key_id, "issuer_key_id");
  }
  return {
    subjectId,
    subjectPublicKey,
    subjectAlg,
    role: value.role,
    scopes,
    tools,
    toolDigests: parseDigests(value.tool_digests, tools),
    ttlSeconds: ttl,
    notBefore,
    issuerKeyId,
  };
}

function isSubset(requested: readonly string[], allowed: readonly string[]): boolean {
  const grant = new Set(allowed);
  return requested.every((item) => grant.has(item));
}

/**
 * Apply the client's rules. Throws HttpError on every refusal.
 * Server certificates must pin a digest for every tool they name.
 */
export function authorizeIssue(
  policy: ClientPolicy,
  request: ParsedIssueRequest,
  options: { maxTtlSeconds: number; issuerPublicKeys: ReadonlySet<string> },
): { rule: SubjectRule } {
  if (options.issuerPublicKeys.has(request.subjectPublicKey)) {
    throw new HttpError(400, "malformed", "subject key must not be an issuer key");
  }
  if (request.ttlSeconds > options.maxTtlSeconds) {
    throw new HttpError(403, "ttl_exceeds_policy", "requested ttl exceeds the issuer maximum");
  }
  const rule = policy.rules.find(
    (item) => item.subjectId === request.subjectId && item.roles.includes(request.role),
  );
  if (rule === undefined) {
    const subjectKnown = policy.rules.some((item) => item.subjectId === request.subjectId);
    if (!subjectKnown) {
      throw new HttpError(403, "subject_not_allowed", "subject is not allowed for this client");
    }
    throw new HttpError(403, "role_not_allowed", "requested role is not allowed for this subject");
  }
  if (!rule.allowAnySubjectKey && !rule.subjectPublicKeys.includes(request.subjectPublicKey)) {
    throw new HttpError(403, "subject_key_not_allowed", "subject public key is not allowed");
  }
  if (!isSubset(request.scopes, rule.scopes)) {
    throw new HttpError(403, "scope_not_allowed", "requested scope is not allowed");
  }
  if (!isSubset(request.tools, rule.tools)) {
    throw new HttpError(403, "tool_not_allowed", "requested tool is not allowed");
  }
  if (request.ttlSeconds > rule.maxTtlSeconds) {
    throw new HttpError(403, "ttl_exceeds_policy", "requested ttl exceeds the policy maximum");
  }
  const digestRequired = request.role === "server" || rule.requireToolDigests;
  if (digestRequired) {
    for (const tool of request.tools) {
      if (request.toolDigests[tool] === undefined) {
        throw new HttpError(403, "tool_digests_required", "every tool on this certificate needs a digest");
      }
    }
  }
  return { rule };
}
