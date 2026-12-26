"""MCP client and server middleware.

Attestation rides the official ``_meta.caar`` field. This module does not
fork the protocol. Server middleware is the provisional ``MCPServer`` hook
``async (ctx, call_next)``. The client helper builds that same object and
passes it to ``Client.call_tool(..., meta=)``, which is the SDK's public
request-metadata argument. The SDK has no client middleware list.

``mcp`` 2.3 exposes the live tool function on ``MCPServer._tool_manager``.
That attribute is private. CAAR-MCP is pinned to this SDK so the code digest is
taken from the function the server will actually call.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from datetime import datetime, timedelta
from typing import Any

from mcp.server import MCPServer
from mcp.shared.exceptions import MCPError
from mcp.types import INVALID_PARAMS

from caar_mcp.binding import tool_binding_digest
from caar_mcp.canonical import json_digest, same_sha256
from caar_mcp.capcert import (
    ROLE_CALLER,
    ROLE_SERVER,
    TrustAnchor,
    load_capcert_set,
    server_capcerts_for_call,
    verify_capcert,
)
from caar_mcp.events import EventCallback, emit
from caar_mcp.errors import (
    ArtifactUnknown,
    CaarError,
    Malformed,
    ReceiptInvalid,
    ScopeViolation,
    ToolPoisoned,
    UnknownTool,
)
from caar_mcp.functions.manifest import sign_tool_manifest, verify_tool_manifest
from caar_mcp.functions.registry import FunctionRegistry, RegisteredFunction
from caar_mcp.functions.schema import ArgumentValidator, validate_arguments
from caar_mcp.hop import CTX_MCP, DEFAULT_FUTURE_SKEW, SignedHop, VerifiedHop, decode_token, sign_hop, verify_hop
from caar_mcp.present import ArtifactCache
from caar_mcp.keys import public_key_b64u, same_digest, same_public_key
from caar_mcp.nonce import DEFAULT_FRESHNESS_WINDOW, NonceCache, NonceStore
from caar_mcp.receipt import result_digest_from_client, sign_receipt, verify_receipt
from caar_mcp.timeutil import utc_now

META_VERSION = "caar.mcp/v1"
NowFn = Callable[[], datetime]


class AttestedTools:
    """Tools whose live description, schema, and code are what CapCert pins."""

    def __init__(self, server: MCPServer) -> None:
        self.server = server
        self.required_scopes: dict[str, frozenset[str]] = {}

    def tool(
        self,
        *scopes: str,
        name: str | None = None,
        description: str | None = None,
    ) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        if not all(isinstance(scope, str) and scope for scope in scopes):
            raise Malformed("tool scopes must be non-empty strings")

        def decorate(fn: Callable[..., Any]) -> Callable[..., Any]:
            tool_name = name or fn.__name__
            self.server.add_tool(fn, name=name, description=description)
            self.required_scopes[tool_name] = frozenset(scopes)
            return fn

        return decorate

    def live(self, name: str) -> Any:
        tool = self.server._tool_manager.get_tool(name)
        if tool is None:
            raise ScopeViolation(f"tool {name!r} is not registered on this server")
        return tool

    def digest(self, name: str) -> str:
        tool = self.live(name)
        return tool_binding_digest(
            name=tool.name,
            description=tool.description,
            input_schema=tool.parameters,
            fn=tool.fn,
        )


class _LiveRegistry(FunctionRegistry):
    """A read-only view of the server's live tools, for signing ``tools/list``.

    ``FunctionRegistry.register`` rejects async functions and empty descriptions
    and re-stamps ``parameters`` with its own schema shape. The middleware signs
    the tools the server actually serves, so live SDK tool objects are stored as
    they are, bypassing the registration policy.
    """

    def __init__(self, tools: dict[str, Any]) -> None:
        super().__init__()
        for name, tool in tools.items():
            self._functions[name] = RegisteredFunction(
                name=tool.name,
                description=tool.description,
                parameters=tool.parameters,
                fn=tool.fn,
                scopes=(),
            )


def caar_server_middleware(
    *,
    anchor: TrustAnchor | Any,
    attested: AttestedTools,
    server_private_key: object,
    server_capcert: dict[str, Any],
    nonce_cache: NonceStore | None = None,
    now: NowFn | None = None,
    max_future_skew: timedelta = DEFAULT_FUTURE_SKEW,
    freshness_window: timedelta = DEFAULT_FRESHNESS_WINDOW,
    revoked: set[str] | None = None,
    server_backing_capcerts: list[dict[str, Any]] | None = None,
    artifact_cache: ArtifactCache | None = None,
    argument_validator: ArgumentValidator | None = None,
    on_event: EventCallback | None = None,
) -> Callable[..., Awaitable[Any]]:
    """Return middleware that refuses ``tools/call`` unless the hop verifies.

    On success it runs the tool and appends a signed receipt to the result's
    ``_meta.caar``. On failure it raises ``MCPError`` and does not call the tool.
    ``artifact_cache`` keeps verified CapCerts and parent hops so a client may
    omit ``_meta.caar.present`` once this server has seen them.

    ``tools/list`` is signed too: when the server CapCert allows at least one
    tool, the live tool list rides ``_meta.caar.manifest`` as a signed
    ``caar.tool-manifest/v0`` document, so a client can pin the listing before
    its first call.
    """
    clock = now or utc_now
    if argument_validator is not None and not callable(argument_validator):
        raise Malformed("argument_validator must be callable")
    validator: ArgumentValidator = argument_validator or validate_arguments
    cache = nonce_cache if nonce_cache is not None else NonceCache()
    artifacts = artifact_cache if artifact_cache is not None else ArtifactCache()
    backing = list(server_backing_capcerts or [])
    server_body = load_capcert_set(
        server_capcert,
        backing,
        anchor,
        clock(),
        revoked=revoked,
        expected_role=ROLE_SERVER,
        apply_server_policy_to_primary=True,
    )[0]
    if not same_public_key(server_body["subject_public_key"], public_key_b64u(server_private_key)):
        raise ReceiptInvalid("server signing key is not the CapCert subject")
    server_subject_id = server_body["subject_id"]

    def stamp_list(result: Any) -> None:
        """Attach the signed tool manifest to a ``tools/list`` wire result.

        The manifest covers exactly the tools the server CapCert allows that are
        live on this server, sorted by name. When the CapCert allows no tools
        there is nothing to pin, and the listing passes through unsigned.
        """
        if not server_body["allowed_tools"]:
            return
        if not isinstance(result, dict):
            raise Malformed("tools/list result was not a wire object")
        live = _LiveRegistry(attested.server._tool_manager._tools)
        manifest = sign_tool_manifest(
            private_key=server_private_key,
            capcert=server_capcert,
            anchor=anchor,
            registry=live,
            service_id=server_subject_id,
            now=clock(),
            revoked=revoked,
        )
        meta = dict(result.get("_meta") or {})
        caar_meta: dict[str, Any] = {
            "v": META_VERSION,
            "manifest": manifest,
            "server_capcert": server_capcert,
        }
        if backing:
            caar_meta["server_backing_capcerts"] = backing
        meta["caar"] = caar_meta
        result["_meta"] = meta

    async def middleware(ctx: Any, call_next: Callable[[Any], Awaitable[Any]]) -> Any:
        if ctx.method == "tools/list":
            result = await call_next(ctx)
            try:
                stamp_list(result)
            except CaarError as exc:
                emit(on_event, "tools_list_rejected", code=exc.code, message=str(exc))
                raise MCPError(
                    INVALID_PARAMS,
                    f"caar: {exc.code}: {exc}",
                    data={"caar_code": exc.code},
                ) from exc
            emit(
                on_event, "tools_list_ok",
                signed=bool((result.get("_meta") or {}).get("caar")) if isinstance(result, dict) else False,
            )
            return result
        if ctx.method != "tools/call":
            return await call_next(ctx)
        try:
            params = dict(ctx.params or {})
            caar = _caar_object(ctx)
            hop = _hop_from_meta(caar)
            arguments = params.get("arguments") or {}
            if not isinstance(arguments, dict):
                raise Malformed("tools/call arguments must be an object")
            if params.get("name") != decode_token(hop)[0]["tool"]:
                raise ScopeViolation("tools/call name does not match the signed hop")
            verified = verify_hop(
                hop,
                anchor=anchor,
                now=clock(),
                nonce_cache=cache,
                arguments=arguments,
                presentation=caar.get("present"),
                cache=artifacts,
                expected_ctx=CTX_MCP,
                expected_audience=server_subject_id,
                max_future_skew=max_future_skew,
                freshness_window=freshness_window,
                revoked=revoked,
                on_event=on_event,
            )
            server_certs = server_capcerts_for_call(
                server_capcert,
                backing,
                anchor,
                clock(),
                revoked=revoked,
                tool_name=verified.tool_name,
            )
            tool = None
            for server_now in server_certs:
                tool = _enforce_server_policy(attested, server_now, verified)
            server_now = server_certs[0]
            if tool is None:
                raise Malformed("server CapCert list is empty")
            validator(arguments, tool.parameters)
            result = await call_next(ctx)
            if not isinstance(result, dict):
                raise Malformed("tools/call result was not a wire object")
            receipt = sign_receipt(
                private_key=server_private_key,
                server_subject_public_key=server_now["subject_public_key"],
                server_cert_id=server_now["cert_id"],
                hop=verified,
                result=result,
                now=clock(),
            )
            meta = dict(result.get("_meta") or {})
            caar_meta: dict[str, Any] = {
                "v": META_VERSION,
                "receipt": receipt,
                "server_capcert": server_capcert,
            }
            if backing:
                caar_meta["server_backing_capcerts"] = backing
            meta["caar"] = caar_meta
            result["_meta"] = meta
            emit(on_event, "tools_call_ok", tool=verified.tool_name, jti=verified.jti)
            return result
        except CaarError as exc:
            emit(on_event, "tools_call_rejected", code=exc.code, message=str(exc))
            data: dict[str, Any] = {"caar_code": exc.code}
            if isinstance(exc, ArtifactUnknown):
                data["missing"] = list(exc.missing)
            raise MCPError(
                INVALID_PARAMS,
                f"caar: {exc.code}: {exc}",
                data=data,
            ) from exc

    return middleware


class CaarClientMiddleware:
    """Attach a signed hop to ``tools/call``, verify the server receipt, and
    verify the signed ``tools/list`` manifest."""

    def __init__(
        self,
        *,
        private_key: object,
        capcert: dict[str, Any],
        anchor: TrustAnchor | Any,
        server_capcert: dict[str, Any],
        now: NowFn | None = None,
        hop_ttl: timedelta = timedelta(seconds=60),
        max_future_skew: timedelta = DEFAULT_FUTURE_SKEW,
        revoked: set[str] | None = None,
        backing_capcerts: list[dict[str, Any]] | None = None,
        server_backing_capcerts: list[dict[str, Any]] | None = None,
        present: bool = True,
        on_event: EventCallback | None = None,
    ) -> None:
        """``present`` attaches ``_meta.caar.present`` to every call (it rides in the body)."""
        self._present = bool(present)
        self._private_key = private_key
        self._capcert = capcert
        self._anchor = anchor
        self._server_capcert = server_capcert
        self._backing = list(backing_capcerts or [])
        self._server_backing = list(server_backing_capcerts or [])
        self._now = now or utc_now
        self._hop_ttl = hop_ttl
        self._max_future_skew = max_future_skew
        self._revoked = revoked
        self._on_event = on_event
        caller = load_capcert_set(
            capcert,
            self._backing,
            anchor,
            self._now(),
            revoked=revoked,
            expected_role=ROLE_CALLER,
            apply_server_policy_to_primary=False,
        )[0]
        if not same_public_key(caller["subject_public_key"], public_key_b64u(private_key)):
            raise ReceiptInvalid("client signing key is not the CapCert subject")
        load_capcert_set(
            server_capcert,
            self._server_backing,
            anchor,
            self._now(),
            revoked=revoked,
            expected_role=ROLE_SERVER,
            apply_server_policy_to_primary=True,
        )

    def build_meta(
        self,
        *,
        tool_name: str,
        arguments: dict[str, Any] | None,
        scopes: list[str],
        downstream: dict[str, Any] | None = None,
        parent_hop: SignedHop | VerifiedHop | None = None,
        present: bool | None = None,
    ) -> dict[str, Any]:
        server = verify_capcert(
            self._server_capcert,
            self._anchor,
            self._now(),
            revoked=self._revoked,
            expected_role=ROLE_SERVER,
            on_event=self._on_event,
        )
        pinned = server["tool_digests"].get(tool_name)
        if not isinstance(pinned, str):
            raise ToolPoisoned(f"server CapCert does not pin tool {tool_name!r}")
        hop = sign_hop(
            private_key=self._private_key,
            capcert=self._capcert,
            anchor=self._anchor,
            tool_name=tool_name,
            scopes=scopes,
            arguments=arguments,
            tool_digest=pinned,
            now=self._now(),
            ttl=self._hop_ttl,
            downstream=downstream,
            parent=parent_hop,
            audience=server["subject_id"],
            ctx=CTX_MCP,
            max_future_skew=self._max_future_skew,
            backing_capcerts=self._backing or None,
        )
        caar: dict[str, Any] = {"v": META_VERSION, "hop": hop.token}
        if self._present if present is None else present:
            caar["present"] = hop.presentation()
        return {"caar": caar}

    async def call_tool(
        self,
        client: Any,
        name: str,
        arguments: dict[str, Any] | None = None,
        *,
        scopes: list[str],
        downstream: dict[str, Any] | None = None,
        parent_hop: SignedHop | VerifiedHop | None = None,
        extra_meta: dict[str, Any] | None = None,
        **kwargs: Any,
    ) -> Any:
        meta = self.build_meta(
            tool_name=name,
            arguments=arguments,
            scopes=scopes,
            downstream=downstream,
            parent_hop=parent_hop,
        )
        if extra_meta:
            if "caar" in extra_meta:
                raise Malformed("extra_meta must not contain caar")
            meta = {**extra_meta, **meta}
        result = await client.call_tool(name, arguments, meta=meta, **kwargs)
        self.verify_result(result, meta["caar"]["hop"])
        return result

    async def list_tools(self, client: Any, **kwargs: Any) -> Any:
        """``client.list_tools(...)`` followed by manifest verification."""
        result = await client.list_tools(**kwargs)
        self.verify_tools_list(result)
        return result

    def verify_tools_list(self, result: Any) -> list[Any]:
        """Verify the signed manifest on a ``tools/list`` result.

        A server whose CapCert allows no tools signs nothing, and the listing
        passes through unverified; the first ``tools/call`` receipt is then the
        binding point. When a manifest is present it must verify under the
        issuer anchor, its embedded CapCert must be the pinned server CapCert,
        and every manifest entry must match a live tool in the result by name,
        description, and schema. Returns the live tool list.
        """
        meta = result.meta or {}
        if not isinstance(meta, dict):
            raise ReceiptInvalid("tool list meta is not an object")
        caar = meta.get("caar")
        if caar is None:
            return list(result.tools)
        if not isinstance(caar, dict):
            raise ReceiptInvalid("tool list _meta.caar is not an object")
        manifest = caar.get("manifest")
        if not isinstance(manifest, dict):
            raise ReceiptInvalid("tool list _meta.caar is missing the manifest")
        presented = caar.get("server_capcert")
        if not isinstance(presented, dict):
            raise ReceiptInvalid("tool list _meta.caar is missing the server CapCert")
        if not same_digest(json_digest(presented), json_digest(self._server_capcert)):
            raise ReceiptInvalid("server CapCert does not match the pinned cert")
        if self._server_backing:
            presented_backing = caar.get("server_backing_capcerts")
            if not isinstance(presented_backing, list) or len(presented_backing) != len(self._server_backing):
                raise ReceiptInvalid("server backing CapCerts do not match the pinned certs")
            for got, expected in zip(presented_backing, self._server_backing, strict=True):
                if not isinstance(got, dict) or not same_digest(json_digest(got), json_digest(expected)):
                    raise ReceiptInvalid("server backing CapCerts do not match the pinned certs")
        verified = verify_tool_manifest(
            manifest,
            anchor=self._anchor,
            now=self._now(),
            revoked=self._revoked,
            max_future_skew=self._max_future_skew,
            on_event=self._on_event,
        )
        live = {tool.name: tool for tool in result.tools}
        for entry in verified["tools"]:
            name = entry["name"]
            tool = live.get(name)
            if tool is None:
                raise UnknownTool(f"tool {name!r} is signed in the manifest but missing from the live list")
            if tool.description != entry["description"]:
                raise ToolPoisoned("live tool description does not match the signed manifest")
            if json_digest(tool.input_schema) != json_digest(entry["input_schema"]):
                raise ToolPoisoned("live tool schema does not match the signed manifest")
        return list(result.tools)

    def verify_result(self, result: Any, hop: str | SignedHop | VerifiedHop) -> dict[str, Any]:
        meta = result.meta or {}
        if not isinstance(meta, dict):
            raise ReceiptInvalid("tool result meta is not an object")
        caar = meta.get("caar")
        if not isinstance(caar, dict):
            raise ReceiptInvalid("tool result is missing _meta.caar")
        presented = caar.get("server_capcert")
        if not isinstance(presented, dict):
            raise ReceiptInvalid("tool result is missing the server CapCert")
        if not same_digest(json_digest(presented), json_digest(self._server_capcert)):
            raise ReceiptInvalid("server CapCert does not match the pinned cert")
        if self._server_backing:
            presented_backing = caar.get("server_backing_capcerts")
            if not isinstance(presented_backing, list) or len(presented_backing) != len(self._server_backing):
                raise ReceiptInvalid("server backing CapCerts do not match the pinned certs")
            for got, expected in zip(presented_backing, self._server_backing, strict=True):
                if not isinstance(got, dict) or not same_digest(json_digest(got), json_digest(expected)):
                    raise ReceiptInvalid("server backing CapCerts do not match the pinned certs")
        server = verify_capcert(
            self._server_capcert,
            self._anchor,
            self._now(),
            revoked=self._revoked,
            expected_role=ROLE_SERVER,
        )
        receipt = caar.get("receipt")
        if not isinstance(receipt, dict):
            raise ReceiptInvalid("tool result is missing a receipt")
        body = verify_receipt(
            receipt,
            server_subject_public_key=server["subject_public_key"],
            server_cert_id=server["cert_id"],
            hop=hop,
            result_digest=result_digest_from_client(result),
            now=self._now(),
            max_future_skew=self._max_future_skew,
            on_event=self._on_event,
        )
        status = "error" if result.is_error else "ok"
        if body["status"] != status:
            raise ReceiptInvalid("receipt status does not match the tool result")
        return body


def _caar_object(ctx: Any) -> dict[str, Any]:
    meta = getattr(ctx, "meta", None)
    if isinstance(meta, dict) and isinstance(meta.get("caar"), dict):
        return meta["caar"]
    params = getattr(ctx, "params", None) or {}
    raw = params.get("_meta") if isinstance(params, dict) else None
    if isinstance(raw, dict) and isinstance(raw.get("caar"), dict):
        return raw["caar"]
    raise Malformed("tools/call is missing _meta.caar")


def _hop_from_meta(caar: dict[str, Any]) -> str:
    if caar.get("v") != META_VERSION:
        raise Malformed("unsupported _meta.caar version")
    unknown = set(caar) - {"v", "hop", "present"}
    if unknown:
        raise Malformed(f"_meta.caar has unknown fields: {', '.join(sorted(unknown))}")
    hop = caar.get("hop")
    if not isinstance(hop, str):
        raise Malformed("_meta.caar.hop must be a hop token string")
    return hop


def _enforce_server_policy(
    attested: AttestedTools,
    server_cert: dict[str, Any],
    hop: VerifiedHop,
) -> Any:
    if hop.tool_name not in attested.required_scopes:
        raise ScopeViolation(f"tool {hop.tool_name!r} is not an attested tool")
    required = attested.required_scopes[hop.tool_name]
    if not required <= set(hop.scopes):
        raise ScopeViolation("hop is missing a scope this tool requires")
    if hop.tool_name not in server_cert["allowed_tools"]:
        raise ScopeViolation("server CapCert does not allow this tool")
    if not set(hop.scopes) <= set(server_cert["allowed_scopes"]):
        raise ScopeViolation("hop scopes are not allowed by the server CapCert")
    tool = attested.live(hop.tool_name)
    live = tool_binding_digest(
        name=tool.name,
        description=tool.description,
        input_schema=tool.parameters,
        fn=tool.fn,
    )
    pinned = server_cert["tool_digests"].get(hop.tool_name)
    if not isinstance(pinned, str) or not same_digest(pinned, live):
        raise ToolPoisoned("live tool does not match the server CapCert tool digest")
    if not same_sha256(hop.tool_digest, live):
        raise ToolPoisoned("hop tool_digest does not match the live tool")
    return tool
