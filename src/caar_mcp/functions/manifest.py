"""Signed tool manifests for a gateway that does not host the callables.

A tool service builds the manifest in the process that holds the functions.
Each entry carries the name, description, JSON Schema, the binding digest, and
the code commitment (source, bytecode, and constant hashes) that went into
that digest. The service signs the RFC 8785 bytes with its CapCert subject
key. The embedded CapCert still verifies under the issuer trust anchor.

A gateway compares a model-facing tool list to those signed fields and
recomputes ``caar.tool-binding/v0`` from the list plus the published code
commitment. It does not need the callables. The service, at call time,
recomputes the digest from the live function and refuses the call when that
digest differs from the manifest it published.
"""

from __future__ import annotations

import copy
from datetime import datetime, timedelta
from typing import Any

from caar_mcp.binding import BINDING_VERSION, digest_hex_ok, tool_binding_material
from caar_mcp.canonical import canonicalize, json_digest, sha256_hex
from caar_mcp.capcert import ROLE_SERVER, TrustAnchor, cert_not_after, verify_capcert
from caar_mcp.events import EventCallback, emit
from caar_mcp.errors import (
    CapCertKeyMismatch,
    Malformed,
    ManifestExpired,
    ManifestNotYetValid,
    ScopeViolation,
    ToolPoisoned,
    UnknownTool,
)
from caar_mcp.functions.registry import (
    FunctionRegistry,
    _detect_format,
    _parse_definition,
    _require_format,
)
from caar_mcp.hop import DEFAULT_FUTURE_SKEW
from caar_mcp.keys import (
    bind_algorithm,
    load_public_key,
    load_subject_public_key,
    public_key_b64u,
    same_digest,
    same_public_key,
    sign_bytes,
    sign_bytes_async,
    verify_bytes,
)
from caar_mcp.signer import as_signer, signature_claims
from caar_mcp.timeutil import ensure_utc, format_time, parse_time, utc_now

MANIFEST_VERSION = "caar.tool-manifest/v0"
DEFAULT_MANIFEST_TTL = timedelta(hours=1)

_MANIFEST_REQUIRED = frozenset({"v", "service_id", "issued_at", "not_after", "capcert", "tools"})
_MANIFEST_OPTIONAL = frozenset({"alg", "signer_key_id"})
_MANIFEST_ALLOWED = _MANIFEST_REQUIRED | _MANIFEST_OPTIONAL
_TOOL_FIELDS = frozenset(
    {
        "name",
        "description",
        "input_schema",
        "binding_digest",
        "code_sha256",
        "bytecode_sha256",
        "consts_sha256",
    }
)
_TOOL_FIELDS_WITH_RUNTIME = _TOOL_FIELDS | {"runtime"}


def binding_digest_from_commitment(
    *,
    name: str,
    description: str,
    input_schema: dict[str, Any],
    code_sha256: str,
    bytecode_sha256: str,
    consts_sha256: str,
    runtime: str | None = None,
) -> str:
    """SHA-256 of the binding document, using published code hashes instead of a callable.

    ``runtime`` scopes the bytecode commitment to the interpreter line that
    produced it. It is optional only so pre-runtime manifests keep verifying;
    new manifests always carry it.
    """
    for label, value in (
        ("code_sha256", code_sha256),
        ("bytecode_sha256", bytecode_sha256),
        ("consts_sha256", consts_sha256),
    ):
        if not digest_hex_ok(value):
            raise Malformed(f"{label} must be lowercase sha256 hex")
    if runtime is not None and (not isinstance(runtime, str) or not runtime):
        raise Malformed("runtime must be a non-empty string")
    if not isinstance(name, str) or not name:
        raise Malformed("function name must be a non-empty string")
    if not isinstance(description, str):
        raise Malformed("function description must be a string")
    if not isinstance(input_schema, dict):
        raise Malformed("function schema must be a JSON object")
    material: dict[str, Any] = {
        "v": BINDING_VERSION,
        "name": name,
        "description": description,
        "input_schema": input_schema,
        "code_sha256": code_sha256,
        "bytecode_sha256": bytecode_sha256,
        "consts_sha256": consts_sha256,
    }
    if runtime is not None:
        material["runtime"] = runtime
    return sha256_hex(canonicalize(material))


def sign_tool_manifest(
    *,
    private_key: object,
    capcert: dict[str, Any],
    anchor: TrustAnchor | Any,
    registry: FunctionRegistry,
    service_id: str,
    now: datetime | None = None,
    ttl: timedelta = DEFAULT_MANIFEST_TTL,
    names: list[str] | None = None,
    revoked: set[str] | None = None,
    include_alg: bool | None = None,
    signer_key_id: str | None = None,
) -> dict[str, Any]:
    """Sign a manifest of the live functions with the service subject key.

    The binding digest of each entry has to equal the CapCert pin. A code swap
    that happened before publication is refused here. The manifest ``not_after``
    cannot outlive the CapCert.
    """
    body = _manifest_body(
        private_key=private_key,
        capcert=capcert,
        anchor=anchor,
        registry=registry,
        service_id=service_id,
        now=now,
        ttl=ttl,
        names=names,
        revoked=revoked,
        include_alg=include_alg,
        signer_key_id=signer_key_id,
    )
    signed = dict(body)
    signed["signature"] = sign_bytes(as_signer(private_key), canonicalize(body))
    return signed


async def sign_tool_manifest_async(
    *,
    private_key: object,
    capcert: dict[str, Any],
    anchor: TrustAnchor,
    registry: FunctionRegistry,
    service_id: str,
    now: datetime | None = None,
    ttl: timedelta = DEFAULT_MANIFEST_TTL,
    names: list[str] | None = None,
    revoked: set[str] | None = None,
    include_alg: bool | None = None,
    signer_key_id: str | None = None,
) -> dict[str, Any]:
    """Async ``sign_tool_manifest``. The signer may implement ``sign_async``."""
    body = _manifest_body(
        private_key=private_key,
        capcert=capcert,
        anchor=anchor,
        registry=registry,
        service_id=service_id,
        now=now,
        ttl=ttl,
        names=names,
        revoked=revoked,
        include_alg=include_alg,
        signer_key_id=signer_key_id,
    )
    signed = dict(body)
    signed["signature"] = await sign_bytes_async(as_signer(private_key), canonicalize(body))
    return signed


def _manifest_body(
    *,
    private_key: object,
    capcert: dict[str, Any],
    anchor: TrustAnchor,
    registry: FunctionRegistry,
    service_id: str,
    now: datetime | None,
    ttl: timedelta,
    names: list[str] | None,
    revoked: set[str] | None,
    include_alg: bool | None,
    signer_key_id: str | None,
) -> dict[str, Any]:
    signer = as_signer(private_key)
    if not isinstance(registry, FunctionRegistry):
        raise Malformed("registry must be a FunctionRegistry")
    if not isinstance(service_id, str) or not service_id:
        raise Malformed("service_id must be a non-empty string")
    if ttl <= timedelta(0):
        raise Malformed("manifest lifetime must be positive")
    now = utc_now() if now is None else ensure_utc(now, what="now")
    verified = verify_capcert(
        capcert,
        anchor,
        now,
        revoked=revoked,
        expected_role=ROLE_SERVER,
    )
    if not same_public_key(verified["subject_public_key"], public_key_b64u(signer)):
        raise CapCertKeyMismatch("manifest signing key is not the CapCert subject")
    if service_id != verified["subject_id"]:
        raise CapCertKeyMismatch("manifest service_id does not match the CapCert subject")
    cert_end = cert_not_after(verified)
    not_after = now + ttl
    if not_after > cert_end:
        not_after = cert_end
    if not_after <= now:
        raise ManifestExpired("CapCert expires before the manifest can be issued")
    tools = _tools_from_registry(registry, verified, names)
    body: dict[str, Any] = {
        "v": MANIFEST_VERSION,
        "service_id": service_id,
        "issued_at": format_time(now),
        "not_after": format_time(not_after),
        "capcert": copy.deepcopy(verified),
        "tools": tools,
    }
    body.update(
        signature_claims(
            signer,
            include_alg=include_alg,
            key_id=signer_key_id,
            key_id_field="signer_key_id",
        )
    )
    return body


def verify_tool_manifest(
    manifest: dict[str, Any],
    *,
    anchor: TrustAnchor | Any,
    now: datetime | None = None,
    revoked: set[str] | None = None,
    max_future_skew: timedelta = DEFAULT_FUTURE_SKEW,
    check_expiry: bool = True,
    on_event: EventCallback | None = None,
) -> dict[str, Any]:
    service_id = manifest.get("service_id") if isinstance(manifest, dict) else None
    try:
        result = _verify_tool_manifest(
            manifest, anchor=anchor, now=now, revoked=revoked,
            max_future_skew=max_future_skew, check_expiry=check_expiry,
        )
    except Exception as exc:
        emit(
            on_event, "manifest_rejected",
            code=getattr(exc, "code", "error"), message=str(exc), service_id=service_id,
        )
        raise
    emit(
        on_event, "manifest_verified",
        service_id=result.get("service_id"),
        tools=[entry["name"] for entry in result.get("tools", [])],
    )
    return result


def _verify_tool_manifest(
    manifest: dict[str, Any],
    *,
    anchor: TrustAnchor | Any,
    now: datetime | None = None,
    revoked: set[str] | None = None,
    max_future_skew: timedelta = DEFAULT_FUTURE_SKEW,
    check_expiry: bool = True,
) -> dict[str, Any]:
    """Verify a manifest under the issuer anchor and the service subject key.

    Returns a deep copy. The CapCert is checked for issuer, epoch, revocation,
    role, and its own validity window before the manifest signature or the
    manifest window is accepted.
    """
    if not isinstance(manifest, dict):
        raise Malformed("tool manifest must be an object")
    now = utc_now() if now is None else ensure_utc(now, what="now")
    signature = manifest.get("signature")
    if not isinstance(signature, str):
        raise Malformed("tool manifest signature is missing")
    body = {key: copy.deepcopy(value) for key, value in manifest.items() if key != "signature"}
    if not _MANIFEST_REQUIRED <= set(body) <= _MANIFEST_ALLOWED:
        raise Malformed("tool manifest has unknown fields")
    if body.get("v") != MANIFEST_VERSION:
        raise Malformed("unsupported tool manifest version")
    if "alg" in body and not isinstance(body["alg"], str):
        raise Malformed("alg must be a string")
    if "signer_key_id" in body:
        key_id = body["signer_key_id"]
        if not isinstance(key_id, str) or not key_id:
            raise Malformed("signer_key_id must be a non-empty string")
    capcert = body.get("capcert")
    if not isinstance(capcert, dict):
        raise Malformed("tool manifest capcert must be an object")
    verified_cert = verify_capcert(
        capcert,
        anchor,
        now,
        revoked=revoked,
        expected_role=ROLE_SERVER,
    )
    service_id = body.get("service_id")
    if not isinstance(service_id, str) or not service_id:
        raise Malformed("service_id must be a non-empty string")
    if service_id != verified_cert["subject_id"]:
        raise CapCertKeyMismatch("manifest service_id does not match the CapCert subject")
    subject_key = load_subject_public_key(verified_cert)
    bind_algorithm(body, subject_key)
    verify_bytes(
        subject_key,
        signature,
        canonicalize(body),
        kind="manifest",
    )
    issued_at = parse_time(body.get("issued_at"), what="issued_at")
    not_after = parse_time(body.get("not_after"), what="not_after")
    cert_start = parse_time(verified_cert["not_before"], what="not_before")
    cert_end = cert_not_after(verified_cert)
    if not_after <= issued_at:
        raise Malformed("manifest not_after must be after issued_at")
    if issued_at < cert_start or not_after > cert_end:
        raise Malformed("manifest lifetime is outside the CapCert lifetime")
    if issued_at > now + max_future_skew:
        raise ManifestNotYetValid("manifest issued_at is outside the future clock skew")
    if check_expiry and now >= not_after:
        raise ManifestExpired("tool manifest not_after has passed")
    tools = _verified_tools(body.get("tools"), verified_cert)
    checked = dict(body)
    checked["capcert"] = verified_cert
    checked["tools"] = tools
    checked["signature"] = signature
    return checked


def verify_published_tool_list(
    defs: list[dict[str, Any]],
    manifests: list[dict[str, Any]],
    *,
    anchor: TrustAnchor | Any,
    format: str | None = None,
    now: datetime | None = None,
    revoked: set[str] | None = None,
    max_future_skew: timedelta = DEFAULT_FUTURE_SKEW,
) -> list[dict[str, Any]]:
    """Check a model-facing tool list against signed manifests. No callables.

    Each definition's name, description, and schema must match a manifest
    entry. The binding digest is recomputed from those list fields and the
    manifest's code commitment, then compared to the CapCert pin. A name with
    no manifest entry is ``unknown_tool``. A description or schema mismatch is
    ``tool_poisoned``. Two manifests from replicas of the same service that
    publish an identical tool definition are accepted; conflicting definitions
    raise ``malformed``.
    """
    if not isinstance(defs, list):
        raise Malformed("tool list must be a list")
    if not isinstance(manifests, list) or not manifests:
        raise Malformed("manifests must be a non-empty list")
    published: dict[str, tuple[str, dict[str, Any]]] = {}
    for manifest in manifests:
        verified = verify_tool_manifest(
            manifest,
            anchor=anchor,
            now=now,
            revoked=revoked,
            max_future_skew=max_future_skew,
        )
        service_id = verified["service_id"]
        for entry in verified["tools"]:
            name = entry["name"]
            if name in published:
                prev_service_id, prev_entry = published[name]
                if not _same_published_entry(prev_service_id, prev_entry, service_id, entry):
                    raise Malformed(
                        f"function {name!r} is published with conflicting definitions across manifests"
                    )
                continue
            published[name] = (service_id, entry)
    if not defs:
        return defs
    fmt = _require_format(format) if format is not None else _detect_format(defs)
    seen: set[str] = set()
    for item in defs:
        name, description, schema = _parse_definition(item, fmt)
        if name in seen:
            raise Malformed("tool list repeats a function name")
        seen.add(name)
        found = published.get(name)
        if found is None:
            raise UnknownTool(f"function {name!r} is not in a signed manifest")
        _service_id, entry = found
        if description != entry["description"]:
            raise ToolPoisoned("tool description does not match the signed manifest")
        if json_digest(schema) != json_digest(entry["input_schema"]):
            raise ToolPoisoned("tool schema does not match the signed manifest")
        digest = binding_digest_from_commitment(
            name=name,
            description=description,
            input_schema=schema,
            code_sha256=entry["code_sha256"],
            bytecode_sha256=entry["bytecode_sha256"],
            consts_sha256=entry["consts_sha256"],
            runtime=entry.get("runtime"),
        )
        if not same_digest(digest, entry["binding_digest"]):
            raise ToolPoisoned("tool list does not match the signed manifest binding digest")
    return defs


def _same_published_entry(
    left_service: str,
    left: dict[str, Any],
    right_service: str,
    right: dict[str, Any],
) -> bool:
    return (
        left_service == right_service
        and same_digest(left["binding_digest"], right["binding_digest"])
        and left["description"] == right["description"]
        and json_digest(left["input_schema"]) == json_digest(right["input_schema"])
        and same_digest(left["code_sha256"], right["code_sha256"])
        and same_digest(left["bytecode_sha256"], right["bytecode_sha256"])
        and same_digest(left["consts_sha256"], right["consts_sha256"])
        and left.get("runtime") == right.get("runtime")
    )


def published_binding_digest(manifest: dict[str, Any], name: str) -> str:
    """Binding digest a verified manifest publishes for ``name``."""
    if not isinstance(manifest, dict):
        raise Malformed("tool manifest must be an object")
    tools = manifest.get("tools")
    if not isinstance(tools, list):
        raise Malformed("tool manifest tools must be a list")
    for entry in tools:
        if isinstance(entry, dict) and entry.get("name") == name:
            digest = entry.get("binding_digest")
            if not digest_hex_ok(digest):
                raise Malformed("binding_digest must be lowercase sha256 hex")
            return digest
    raise UnknownTool(f"function {name!r} is not in a signed manifest")


def _tools_from_registry(
    registry: FunctionRegistry,
    capcert: dict[str, Any],
    names: list[str] | None,
) -> list[dict[str, Any]]:
    if names is None:
        missing = [name for name in capcert["allowed_tools"] if name not in registry]
        if missing:
            raise ScopeViolation(f"function {missing[0]!r} is not registered")
        chosen = [name for name in registry.names() if name in capcert["allowed_tools"]]
    else:
        if not isinstance(names, list) or not names:
            raise Malformed("names must be a non-empty list of function names")
        chosen = []
        seen: set[str] = set()
        for name in names:
            if not isinstance(name, str) or name not in registry:
                raise ScopeViolation(f"function {name!r} is not registered")
            if name not in capcert["allowed_tools"]:
                raise ScopeViolation(f"function {name!r} is not in the CapCert allowed_tools")
            if name in seen:
                raise Malformed("names contains duplicates")
            seen.add(name)
            chosen.append(name)
        chosen = sorted(chosen)
    if not chosen:
        raise Malformed("manifest has no tools")
    entries: list[dict[str, Any]] = []
    for name in chosen:
        spec = registry.get(name)
        material = tool_binding_material(
            name=spec.name,
            description=spec.description,
            input_schema=spec.parameters,
            fn=spec.fn,
        )
        digest = sha256_hex(canonicalize(material))
        pinned = capcert["tool_digests"].get(name)
        if not isinstance(pinned, str) or not same_digest(pinned, digest):
            raise ToolPoisoned("live function does not match the CapCert binding digest")
        entries.append(
            {
                "name": spec.name,
                "description": spec.description,
                "input_schema": copy.deepcopy(spec.parameters),
                "binding_digest": digest,
                "code_sha256": material["code_sha256"],
                "bytecode_sha256": material["bytecode_sha256"],
                "consts_sha256": material["consts_sha256"],
                "runtime": material["runtime"],
            }
        )
    return entries


def _verified_tools(tools: object, capcert: dict[str, Any]) -> list[dict[str, Any]]:
    if not isinstance(tools, list) or not tools:
        raise Malformed("tool manifest tools must be a non-empty list")
    entries: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in tools:
        if not isinstance(item, dict) or set(item) not in (_TOOL_FIELDS, _TOOL_FIELDS_WITH_RUNTIME):
            raise Malformed("tool manifest entry has unknown fields")
        runtime = item.get("runtime")
        if "runtime" in item and (not isinstance(runtime, str) or not runtime):
            raise Malformed("tool manifest runtime must be a non-empty string")
        name = item.get("name")
        description = item.get("description")
        schema = item.get("input_schema")
        if not isinstance(name, str) or not name:
            raise Malformed("function name must be a non-empty string")
        if name in seen:
            raise Malformed("tool manifest repeats a function name")
        seen.add(name)
        if not isinstance(description, str):
            raise Malformed("function description must be a string")
        if not isinstance(schema, dict):
            raise Malformed("function schema must be a JSON object")
        if name not in capcert["allowed_tools"]:
            raise UnknownTool(f"function {name!r} is not in the CapCert allowed_tools")
        digest = binding_digest_from_commitment(
            name=name,
            description=description,
            input_schema=schema,
            code_sha256=item.get("code_sha256"),
            bytecode_sha256=item.get("bytecode_sha256"),
            consts_sha256=item.get("consts_sha256"),
            runtime=runtime,
        )
        claimed = item.get("binding_digest")
        pinned = capcert["tool_digests"].get(name)
        if not digest_hex_ok(claimed) or not same_digest(claimed, digest):
            raise ToolPoisoned("manifest binding digest does not match the published code commitment")
        if not isinstance(pinned, str) or not same_digest(pinned, digest):
            raise ToolPoisoned("manifest binding digest does not match the CapCert pin")
        entries.append(copy.deepcopy(item))
    names = [entry["name"] for entry in entries]
    if names != sorted(names):
        raise Malformed("tool manifest entries must be sorted by name")
    return entries
