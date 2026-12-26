/**
 * CAAR-MCP (TypeScript): CapCert, signed hops, receipts, and signed tool
 * manifests for MCP tool calls and plain LLM function calls.
 */

export const VERSION = "0.7.0";

export {
  BINDING_RUNTIME,
  BINDING_VERSION,
  digestHexOk,
  toolBindingDigest,
  toolBindingMaterial,
} from "./binding.js";
export type { ToolBindingMaterial, ToolBindingOptions } from "./binding.js";

export {
  canonicalize,
  digestB64uOk,
  jsonDigest,
  jsonDigestB64u,
  sameSha256,
  sha256B64u,
  sha256Hex,
  toHopDigest,
} from "./canonical.js";

export {
  CAPCERT_VERSION,
  DEFAULT_CAPCERT_LIFETIME_MS,
  ROLE_CALLER,
  ROLE_SERVER,
  TrustAnchor,
  TrustAnchorKey,
  VALID_ROLES,
  certNotAfter,
  defaultWindow,
  REVOCATION_LIST_VERSION,
  issueCapcert,
  issueCapcertAsync,
  loadRevocationList,
  loadSignedRevocationList,
  signRevocationList,
  signRevocationListAsync,
  verifyCapcert,
  verifyRevocationList,
} from "./capcert.js";
export type {
  CapCert,
  CapCertRole,
  IssueCapCertAsyncOptions,
  IssueCapCertOptions,
  LoadRevocationListOptions,
  SignedRevocationList,
  SignRevocationListOptions,
  TrustAnchorOptions,
  VerifyCapCertOptions,
  VerifyRevocationListOptions,
} from "./capcert.js";

export {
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
  DEFAULT_MAX_DELEGATION_SECONDS,
  DELEGATION_VERSION,
  HARD_MAX_DELEGATION_SECONDS,
  ROOT_REVOCATION_VERSION,
  ROOT_SIGNING_PREFIX,
  RootKey,
  TRUST_DOCUMENT_VERSION,
  revocationCovers,
  rootSigningBytes,
  rootedTenBackend,
  signDelegation,
  signDelegationAsync,
  signRootRevocation,
  signRootRevocationAsync,
  verifyDelegation,
  verifyRootRevocation,
  verifyTrustDocument,
} from "./root.js";
export type {
  DelegationOptions,
  IssuingDelegation,
  RootRevocation,
  RootRevocationOptions,
  TrustDocumentSignature,
  TrustDocumentV1,
  VerifiedDelegation,
  VerifiedRootRevocation,
  VerifiedTrustDocument,
  VerifyDelegationOptions,
  VerifyTrustDocumentOptions,
} from "./root.js";

export {
  AlgMismatch,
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
  ArtifactUnknown,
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
  RevocationExpired,
  RevocationNotYetValid,
  RevocationSignatureInvalid,
  ReplayError,
  RoleViolation,
  ScopeViolation,
  DelegationExpired,
  DelegationInvalid,
  UnknownKeyId,
  UnsupportedAlg,
  ToolPoisoned,
  UnknownTool,
} from "./errors.js";

export {
  CTX_FUNCTIONS,
  CTX_MCP,
  DEFAULT_FUTURE_SKEW_MS,
  HOP_VERSION,
  MAX_HOP_DEPTH,
  SIGNING_PREFIX,
  acceptPresentation,
  argsDigest,
  decodeToken,
  encodeToken,
  httpCtx,
  requestBodyDigest,
  signHop,
  signHopAsync,
  verifyHop,
  verifyHopAsync,
} from "./hop.js";
export {
  ArtifactCache,
  MAX_TOKEN_CHARS,
  PRESENT_HEADER,
  PRESENT_VERSION,
  Presentation,
  buildPresentation,
  capcertDigest,
  decodePresentHeader,
  encodePresentHeader,
  parsePresentation,
  tokenDigest,
} from "./present.js";
export type { ArtifactCacheOptions, ArtifactStore, PresentationWire } from "./present.js";
export type {
  DownstreamGrant,
  AcceptPresentationOptions,
  HopClaims,
  SignHopOptions,
  SignedHop,
  VerifiedHop,
  VerifyHopAsyncOptions,
  VerifyHopOptions,
} from "./hop.js";

export {
  PASSPHRASE_ENV,
  b64uDecode,
  b64uEncode,
  canonicalEs256Signature,
  defaultPublicKeyPath,
  es256SignatureIsCanonical,
  ALG_EDDSA,
  ALG_ES256,
  algorithmOfPublicKey,
  generateEs256PrivateKey,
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
export type { Algorithm } from "./keys.js";

export {
  ES256Signer,
  Ed25519Signer,
  PqSigner,
  asSigner,
  asSyncSigner,
  generatePqSigner,
  signEncodedAsync,
  signEncodedSync,
} from "./signer.js";
export {
  ALG_MLDSA65,
  ALG_MLDSA65_ED25519,
  ALG_SLHDSA_SHA2_128F,
  ALG_SLHDSA_SHA2_128S,
  CompositePrivateKey,
  CompositePublicKey,
  PQ_ALGS,
  PUBLIC_KEY_SIZES,
  SIGNATURE_SIZES,
  compositeMessageRepresentative,
  generatePqPrivateKey,
  pqSupported,
} from "./pq.js";
export type { PqAlgorithm } from "./pq.js";
export type { PrivateKeyLike, PublicKeyLike } from "./keys.js";
export { loadSubjectPublicKey } from "./keys.js";
export type { Signer, SyncSigner } from "./signer.js";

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
  CaarMeta,
  CaarClientMiddlewareOptions,
  CaarServerMiddlewareOptions,
  CallToolOptions,
  LiveMcpTool,
  McpToolHandler,
  RegisterMcpToolOptions,
} from "./middleware.js";

export {
  DEFAULT_FRESHNESS_WINDOW_MS,
  AsyncMemoryNonceStore,
  AsyncSqliteNonceStore,
  MemoryNonceStore,
  NonceCache,
  PostgresNonceStore,
  SqliteNonceStore,
  SyncNonceStoreAdapter,
} from "./nonce.js";
export type {
  AsyncNonceStore,
  MemoryNonceStoreOptions,
  NonceStore,
  PostgresNonceStoreOptions,
  PostgresQueryExecutor,
  PostgresQueryResult,
  SqliteNonceStoreOptions,
} from "./nonce.js";

export {
  RECEIPT_VERSION,
  RESULT_VERSION,
  resultDigestFromWire,
  resultMaterial,
  signReceipt,
  signReceiptAsync,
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

export {
  HOP_HEADER,
  DEFAULT_HEADER_BUDGET,
  decodeHopHeader,
  requestHeaders,
  signRequestHop,
  verifyRequestHop,
  verifyRequestHopAsync,
} from "./transport.js";

export * from "./functions/index.js";
