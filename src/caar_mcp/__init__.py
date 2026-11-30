"""CAAR-MCP: CapCert, signed hops, and receipts for MCP and function calls."""

from caar_mcp.anchor import (
    ALG_EDDSA,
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
)
from caar_mcp.binding import tool_binding_digest, tool_binding_material
from caar_mcp.canonical import canonicalize, json_digest
from caar_mcp.capcert import (
    DEFAULT_CAPCERT_LIFETIME,
    ROLE_CALLER,
    ROLE_SERVER,
    VALID_ROLES,
    TrustAnchor,
    issue_capcert,
    load_revocation_list,
    verify_capcert,
)
from caar_mcp.hop import VerifiedHop, args_digest, sign_hop, verify_hop
from caar_mcp.keys import (
    generate_private_key,
    load_issuer_private_key,
    load_issuer_public_key,
    public_key_b64u,
    write_issuer_keypair,
)
from caar_mcp.middleware import AttestedTools, CaarClientMiddleware, caar_server_middleware
from caar_mcp.nonce import MemoryNonceStore, NonceCache, SqliteNonceStore
from caar_mcp.receipt import sign_receipt, verify_receipt
from caar_mcp.functions import (
    FunctionCaller,
    FunctionRegistry,
    FunctionVerifier,
    attested_function,
    issue_function_capcert,
    parse_model_call,
    sign_tool_manifest,
    verify_published_tool_list,
    verify_tool_list,
    verify_tool_manifest,
)

__all__ = [
    "ALG_EDDSA",
    "AcceptAnyOf",
    "AcceptTenOnly",
    "AttestedTools",
    "CachedGrant",
    "CachedIssuer",
    "CachedRegistryBackend",
    "CaarClientMiddleware",
    "DEFAULT_CAPCERT_LIFETIME",
    "FunctionCaller",
    "FunctionRegistry",
    "FunctionVerifier",
    "MemoryNonceStore",
    "PartyIssuerKey",
    "NonceCache",
    "ROLE_CALLER",
    "ROLE_SERVER",
    "RequireAll",
    "SqliteNonceStore",
    "TenRelationship",
    "TenTrustBackend",
    "TrustAnchor",
    "TrustAnchorRegistry",
    "VALID_ROLES",
    "VerifiedHop",
    "args_digest",
    "attested_function",
    "caar_server_middleware",
    "canonicalize",
    "generate_private_key",
    "issue_capcert",
    "issue_function_capcert",
    "json_digest",
    "load_issuer_private_key",
    "load_issuer_public_key",
    "load_revocation_list",
    "parse_model_call",
    "public_key_b64u",
    "sign_hop",
    "sign_receipt",
    "sign_tool_manifest",
    "tool_binding_digest",
    "tool_binding_material",
    "verify_capcert",
    "verify_hop",
    "verify_published_tool_list",
    "verify_receipt",
    "verify_tool_list",
    "verify_tool_manifest",
    "write_issuer_keypair",
]

__version__ = "0.5.0"
