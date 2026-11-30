/**
 * CAAR-MCP (TypeScript): CapCert, signed hops, receipts, and signed tool
 * manifests for MCP tool calls and plain LLM function calls.
 */

export const VERSION = "0.5.0";

export {
  BINDING_VERSION,
  digestHexOk,
  toolBindingDigest,
  toolBindingMaterial,
} from "./binding.js";
export type { ToolBindingMaterial, ToolBindingOptions } from "./binding.js";

export { canonicalize, jsonDigest, sha256Hex } from "./canonical.js";

export {
  CAPCERT_VERSION,
  DEFAULT_CAPCERT_LIFETIME_MS,
  ROLE_CALLER,
  ROLE_SERVER,
  TrustAnchor,
  VALID_ROLES,
  certNotAfter,
  defaultWindow,
  issueCapcert,
  loadRevocationList,
  verifyCapcert,
} from "./capcert.js";
export type {
  CapCert,
  CapCertRole,
  IssueCapCertOptions,
  VerifyCapCertOptions,
} from "./capcert.js";

export {
  ALG_EDDSA,
  ANCHOR_TEN,
  AcceptAnyOf,
  AcceptTenOnly,
  CachedGrant,
  CachedIssuer,
  CachedRegistryBackend,
  PartyIssuerKey,
  RequireAll,
  TenRelationship,
  TenTrustBackend,
  TrustAnchorRegistry,
  capcertAnchorId,
  coerceRegistry,
  parseAnchorId,
} from "./anchor.js";
export type { AnchorConfig, AnchorPolicy, TrustAnchorBackend, TrustQuery } from "./anchor.js";

export {
  ArgsDigestMismatch,
  AnchorCacheStale,
  AnchorKeyConflict,
  AnchorNotAccepted,
  IssuerPartyMismatch,
  AudienceMismatch,
  CaarError,
  CanonicalizationError,
  CapCertEpochMismatch,
  CapCertExpired,
  CapCertKeyMismatch,
  CapCertNotYetValid,
  CapCertRevoked,
  CapCertSignatureInvalid,
  DownstreamViolation,
  HopExpired,
  HopFuture,
  HopNotYetValid,
  HopSignatureInvalid,
  HopStale,
  IssuerKeyError,
  Malformed,
  ManifestExpired,
  ManifestNotYetValid,
  ManifestSignatureInvalid,
  NonceCacheFull,
  ReceiptInvalid,
  ReplayError,
  RoleViolation,
  ScopeViolation,
  ToolPoisoned,
  UnknownTool,
} from "./errors.js";

export {
  DEFAULT_FUTURE_SKEW_MS,
  HOP_VERSION,
  MAX_HOP_DEPTH,
  argsDigest,
  signHop,
  verifyHop,
} from "./hop.js";
export type {
  DownstreamGrant,
  HopEnvelope,
  SignHopOptions,
  VerifiedHop,
  VerifyHopOptions,
} from "./hop.js";

export {
  PASSPHRASE_ENV,
  b64uDecode,
  b64uEncode,
  defaultPublicKeyPath,
  generatePrivateKey,
  loadIssuerPrivateKey,
  loadIssuerPublicKey,
  loadPublicKey,
  publicKeyB64u,
  publicKeyOf,
  sameDigest,
  samePublicKey,
  signBytes,
  verifyBytes,
  writeIssuerKeypair,
  writeIssuerPublicKey,
} from "./keys.js";

export {
  AttestedTools,
  CaarClientMiddleware,
  META_VERSION,
  attachCaarServerMiddleware,
  caarServerMiddleware,
} from "./middleware.js";
export type {
  BuildMetaOptions,
  CaarCallToolHandler,
  CaarClientMiddlewareOptions,
  CaarServerMiddlewareOptions,
  CallToolOptions,
  LiveMcpTool,
  McpToolHandler,
  RegisterMcpToolOptions,
} from "./middleware.js";

export {
  DEFAULT_FRESHNESS_WINDOW_MS,
  MemoryNonceStore,
  NonceCache,
  SqliteNonceStore,
} from "./nonce.js";
export type {
  MemoryNonceStoreOptions,
  NonceStore,
  SqliteNonceStoreOptions,
} from "./nonce.js";

export {
  RECEIPT_VERSION,
  RESULT_VERSION,
  resultDigestFromWire,
  resultMaterial,
  signReceipt,
  verifyReceipt,
} from "./receipt.js";
export type {
  ReceiptBody,
  ResultMaterial,
  SignReceiptOptions,
  SignedReceipt,
  VerifyReceiptOptions,
  WireToolResult,
} from "./receipt.js";

export { ensureUtc, formatTime, parseTime, utcNow } from "./timeutil.js";

export * from "./functions/index.js";
