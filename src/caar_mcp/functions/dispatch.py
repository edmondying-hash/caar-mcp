"""Signed function calls.

A model returns a function name and JSON arguments. This module does not
treat that output as authority. The caller runtime signs a ``caar.hop/v1``
token over the parsed arguments (``ctx = "fn:call"``). ``FunctionVerifier`` checks that hop
under the caller CapCert, then checks freshness, replay, scope, and the live
function digest, and only then calls the registered function. The response
carries a ``caar.receipt/v1`` signed by the server subject key.
"""

from __future__ import annotations

import copy
import inspect
import json
from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Any

from caar_mcp.binding import tool_binding_digest
from caar_mcp.canonical import canonicalize, json_digest, same_sha256
from caar_mcp.anchor import coerce_registry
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
    CapCertKeyMismatch,
    Malformed,
    ManifestExpired,
    ReceiptInvalid,
    ScopeViolation,
    ToolPoisoned,
)
from caar_mcp.functions.manifest import (
    DEFAULT_MANIFEST_TTL,
    published_binding_digest,
    sign_tool_manifest,
    verify_tool_manifest,
)
from caar_mcp.functions.registry import FunctionRegistry, RegisteredFunction
from caar_mcp.functions.schema import ArgumentValidator, validate_arguments
from caar_mcp.hop import (
    CTX_FUNCTIONS,
    DEFAULT_FUTURE_SKEW,
    VerifiedHop,
    args_digest,
    decode_token,
    sign_hop,
    verify_hop,
)
from caar_mcp.present import ArtifactCache
from caar_mcp.keys import public_key_b64u, same_digest, same_public_key
from caar_mcp.nonce import DEFAULT_FRESHNESS_WINDOW, NonceCache, NonceStore
from caar_mcp.receipt import result_digest_from_wire, sign_receipt, verify_receipt
from caar_mcp.signer import as_signer
from caar_mcp.timeutil import utc_now

FUNCTIONS_VERSION = "caar.functions/v1"
NowFn = Callable[[], datetime]


def function_result_wire(value: Any, *, is_error: bool = False) -> dict[str, Any]:
    """MCP-shaped result document whose digest the receipt signs.

    String results are stored as text. Any other return value must be an RFC
    8785 value and is also stored under ``structuredContent.result``.
    """
    if not isinstance(is_error, bool):
        raise Malformed("is_error must be a boolean")
    if isinstance(value, str):
        text = value
    else:
        text = canonicalize(value).decode("utf-8")
    return {
        "content": [{"type": "text", "text": text}],
        "isError": is_error,
        "structuredContent": {"result": value},
        "resultType": "complete",
    }


def parse_model_call(call: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    """Read a name and argument object from one provider tool-call fixture.

    OpenAI chat tool calls look like ``{type: function, function: {name,
    arguments}}`` and ``arguments`` is a JSON string. Anthropic tool use looks
    like ``{type: tool_use, name, input}`` and ``input`` is an object. The hop
    digests the parsed object, not the raw string.
    """
    if not isinstance(call, dict):
        raise Malformed("model function call must be an object")
    if call.get("type") == "function" and isinstance(call.get("function"), dict):
        function = call["function"]
        name = function.get("name")
        raw = function.get("arguments")
        if isinstance(raw, str):
            try:
                arguments = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise Malformed("function arguments are not JSON") from exc
        elif isinstance(raw, dict):
            arguments = raw
        else:
            raise Malformed("function arguments must be a JSON object or a JSON string")
        _require_call(name, arguments)
        return name, arguments
    if call.get("type") == "tool_use":
        name = call.get("name")
        arguments = call.get("input")
        _require_call(name, arguments)
        return name, arguments
    raise Malformed("model function call is not an OpenAI tool call or an Anthropic tool_use block")


class FunctionCaller:
    """Sign hops for model-selected calls and check the signed receipt."""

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
        freshness_window: timedelta = DEFAULT_FRESHNESS_WINDOW,
        revoked: set[str] | None = None,
        backing_capcerts: list[dict[str, Any]] | None = None,
        server_backing_capcerts: list[dict[str, Any]] | None = None,
        present: bool = True,
    ) -> None:
        as_signer(private_key)
        self._present = bool(present)
        coerce_registry(anchor)
        self._private_key = private_key
        self._capcert = capcert
        self._anchor = anchor
        self._server_capcert = server_capcert
        self._backing = list(backing_capcerts or [])
        self._server_backing = list(server_backing_capcerts or [])
        self._now = now or utc_now
        self._hop_ttl = hop_ttl
        self._max_future_skew = max_future_skew
        self._freshness_window = freshness_window
        self._revoked = revoked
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
            raise CapCertKeyMismatch("caller signing key is not the CapCert subject")
        load_capcert_set(
            server_capcert,
            self._server_backing,
            anchor,
            self._now(),
            revoked=revoked,
            expected_role=ROLE_SERVER,
            apply_server_policy_to_primary=True,
        )

    def sign_call(
        self,
        name: str,
        arguments: dict[str, Any] | None,
        scopes: list[str],
    ) -> dict[str, Any]:
        """Sign ``arguments`` under the caller CapCert. The model does not sign."""
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict) or any(not isinstance(key, str) for key in arguments):
            raise Malformed("function arguments must be a JSON object")
        arguments = copy.deepcopy(arguments)
        now = self._now()
        server = verify_capcert(
            self._server_capcert,
            self._anchor,
            now,
            revoked=self._revoked,
            expected_role=ROLE_SERVER,
        )
        if name not in server["allowed_tools"]:
            raise ScopeViolation(f"function {name!r} is not in the CapCert allowed_tools")
        pinned = server["tool_digests"].get(name)
        if not isinstance(pinned, str):
            raise ToolPoisoned(f"server CapCert does not pin function {name!r}")
        hop = sign_hop(
            private_key=self._private_key,
            capcert=self._capcert,
            anchor=self._anchor,
            tool_name=name,
            scopes=scopes,
            arguments=arguments,
            tool_digest=pinned,
            now=now,
            ttl=self._hop_ttl,
            audience=server["subject_id"],
            ctx=CTX_FUNCTIONS,
            max_future_skew=self._max_future_skew,
            freshness_window=self._freshness_window,
            backing_capcerts=self._backing or None,
        )
        request: dict[str, Any] = {
            "v": FUNCTIONS_VERSION,
            "name": name,
            "arguments": arguments,
            "hop": hop.token,
        }
        if self._present:
            request["present"] = hop.presentation()
        return request

    def sign_model_call(self, model_call: dict[str, Any], *, scopes: list[str]) -> dict[str, Any]:
        """Parse an OpenAI or Anthropic tool call, then :meth:`sign_call`."""
        name, arguments = parse_model_call(model_call)
        return self.sign_call(name, arguments, scopes)

    def verify_response(self, response: dict[str, Any], *, request: dict[str, Any]) -> dict[str, Any]:
        """Check the receipt against this call's hop, arguments, and result.

        The server public key is the subject key of the pinned server CapCert.
        A key inside the receipt is not consulted.
        """
        if not isinstance(response, dict) or response.get("v") != FUNCTIONS_VERSION:
            raise Malformed("function response has an unsupported version")
        if response.get("ok") is not True:
            raise ReceiptInvalid("function response is not ok")
        presented = response.get("server_capcert")
        if not isinstance(presented, dict):
            raise ReceiptInvalid("function response is missing the server CapCert")
        if not same_digest(json_digest(presented), json_digest(self._server_capcert)):
            raise ReceiptInvalid("server CapCert does not match the pinned cert")
        if self._server_backing:
            presented_backing = response.get("server_backing_capcerts")
            if not isinstance(presented_backing, list) or len(presented_backing) != len(self._server_backing):
                raise ReceiptInvalid("server backing CapCerts do not match the pinned certs")
            for got, expected in zip(presented_backing, self._server_backing, strict=True):
                if not isinstance(got, dict) or not same_digest(json_digest(got), json_digest(expected)):
                    raise ReceiptInvalid("server backing CapCerts do not match the pinned certs")
        hop = request.get("hop") if isinstance(request, dict) else None
        arguments = request.get("arguments") if isinstance(request, dict) else None
        if not isinstance(hop, str) or not isinstance(arguments, dict):
            raise Malformed("function request is missing the signed hop or arguments")
        if response.get("name") != decode_token(hop)[0]["tool"]:
            raise ReceiptInvalid("function name does not match the hop")
        is_error = response.get("is_error")
        if not isinstance(is_error, bool):
            raise Malformed("is_error must be a boolean")
        wire = function_result_wire(response.get("result"), is_error=is_error)
        now = self._now()
        server = verify_capcert(
            self._server_capcert,
            self._anchor,
            now,
            revoked=self._revoked,
            expected_role=ROLE_SERVER,
        )
        receipt = response.get("receipt")
        if not isinstance(receipt, dict):
            raise ReceiptInvalid("function response is missing a receipt")
        body = verify_receipt(
            receipt,
            server_subject_public_key=server["subject_public_key"],
            server_cert_id=server["cert_id"],
            hop=hop,
            result_digest=result_digest_from_wire(wire),
            now=now,
            max_future_skew=self._max_future_skew,
        )
        if not same_digest(body["args_digest"], args_digest(arguments)):
            raise ReceiptInvalid("receipt args_digest does not match the call arguments")
        status = "error" if is_error else "ok"
        if body["status"] != status:
            raise ReceiptInvalid("receipt status does not match the function result")
        return body


class FunctionVerifier:
    """Check a signed call, run the live function, and sign a receipt."""

    def __init__(
        self,
        *,
        registry: FunctionRegistry,
        anchor: TrustAnchor | Any,
        server_private_key: object,
        server_capcert: dict[str, Any],
        nonce_store: NonceStore | None = None,
        now: NowFn | None = None,
        max_future_skew: timedelta = DEFAULT_FUTURE_SKEW,
        freshness_window: timedelta = DEFAULT_FRESHNESS_WINDOW,
        revoked: set[str] | None = None,
        server_backing_capcerts: list[dict[str, Any]] | None = None,
        artifact_cache: ArtifactCache | None = None,
        argument_validator: ArgumentValidator | None = None,
        on_event: EventCallback | None = None,
    ) -> None:
        if not isinstance(registry, FunctionRegistry):
            raise Malformed("registry must be a FunctionRegistry")
        if argument_validator is not None and not callable(argument_validator):
            raise Malformed("argument_validator must be callable")
        coerce_registry(anchor)
        as_signer(server_private_key)
        self.registry = registry
        self.anchor = anchor
        self._server_private_key = server_private_key
        self.server_capcert = server_capcert
        self.server_backing_capcerts = list(server_backing_capcerts or [])
        self.nonce_store = nonce_store if nonce_store is not None else NonceCache()
        self.artifact_cache = artifact_cache if artifact_cache is not None else ArtifactCache()
        self._now = now or utc_now
        self._max_future_skew = max_future_skew
        self._freshness_window = freshness_window
        self._revoked = revoked
        self._argument_validator: ArgumentValidator = argument_validator or validate_arguments
        self._on_event = on_event
        self._published_manifest: dict[str, Any] | None = None
        self._published_manifest_service_id: str | None = None
        self._published_manifest_ttl: timedelta = DEFAULT_MANIFEST_TTL
        server = load_capcert_set(
            server_capcert,
            self.server_backing_capcerts,
            anchor,
            self._now(),
            revoked=revoked,
            expected_role=ROLE_SERVER,
            apply_server_policy_to_primary=True,
        )[0]
        if not same_public_key(server["subject_public_key"], public_key_b64u(server_private_key)):
            raise CapCertKeyMismatch("server signing key is not the CapCert subject")
        self._server_subject_id = server["subject_id"]

    def _prepare(
        self, request: dict[str, Any]
    ) -> tuple[VerifiedHop, dict[str, Any], RegisteredFunction, inspect.BoundArguments, datetime]:
        name, arguments, hop, present = _request_parts(request)
        now = self._now()
        verified = verify_hop(
            hop,
            anchor=self.anchor,
            now=now,
            nonce_cache=self.nonce_store,
            arguments=arguments,
            presentation=present,
            cache=self.artifact_cache,
            expected_ctx=CTX_FUNCTIONS,
            expected_audience=self._server_subject_id,
            max_future_skew=self._max_future_skew,
            freshness_window=self._freshness_window,
            revoked=self._revoked,
            on_event=self._on_event,
        )
        if name != verified.tool_name:
            raise ScopeViolation("function name does not match the signed hop")
        server_certs = server_capcerts_for_call(
            self.server_capcert,
            self.server_backing_capcerts,
            self.anchor,
            now,
            revoked=self._revoked,
            tool_name=verified.tool_name,
        )
        # Every presented server CapCert must authorize the live function.
        enforced = [self._enforce(server, verified, now) for server in server_certs]
        server = server_certs[0]
        spec = enforced[0]
        self._argument_validator(arguments, spec.parameters)
        try:
            bound = inspect.signature(spec.fn).bind(**arguments)
        except TypeError as exc:
            raise Malformed(f"arguments do not match function signature: {exc}") from exc
        return verified, server, spec, bound, now

    def _response(
        self,
        verified: VerifiedHop,
        server: dict[str, Any],
        now: datetime,
        value: Any,
    ) -> dict[str, Any]:
        wire = function_result_wire(value, is_error=False)
        receipt = sign_receipt(
            private_key=self._server_private_key,
            server_subject_public_key=server["subject_public_key"],
            server_cert_id=server["cert_id"],
            hop=verified,
            result=wire,
            now=now,
        )
        response: dict[str, Any] = {
            "v": FUNCTIONS_VERSION,
            "ok": True,
            "name": verified.tool_name,
            "result": value,
            "is_error": False,
            "receipt": receipt,
            "server_capcert": self.server_capcert,
        }
        if self.server_backing_capcerts:
            response["server_backing_capcerts"] = self.server_backing_capcerts
        emit(self._on_event, "function_call_ok", tool=verified.tool_name, jti=verified.jti)
        return response

    def dispatch(self, request: dict[str, Any]) -> dict[str, Any]:
        """Verify ``request`` and call a synchronous function.

        Failures raise ``CaarError``. The nonce is recorded when the hop
        verifies. A later refusal (poisoned code, missing scope, invalid
        arguments) has already consumed that nonce and the function does not
        run. Async functions need :meth:`dispatch_async`.
        """
        verified, server, spec, bound, now = self._prepare(request)
        if inspect.iscoroutinefunction(spec.fn):
            raise Malformed("async function requires dispatch_async")
        value = spec.fn(*bound.args, **bound.kwargs)
        if inspect.isawaitable(value):
            close = getattr(value, "close", None)
            if callable(close):
                close()
            raise Malformed("async function requires dispatch_async")
        return self._response(verified, server, now, value)

    async def dispatch_async(self, request: dict[str, Any]) -> dict[str, Any]:
        """Verify ``request`` and await the function (sync or async)."""
        verified, server, spec, bound, now = self._prepare(request)
        value = spec.fn(*bound.args, **bound.kwargs)
        if inspect.isawaitable(value):
            value = await value
        return self._response(verified, server, now, value)

    def handle_request(self, request: dict[str, Any]) -> dict[str, Any]:
        """Remote-boundary form of :meth:`dispatch`. Always returns a dict.

        ``ok`` is false and ``caar_code`` is set when verification refuses the
        call. The function does not run in that case. Unexpected exceptions are
        not caught.
        """
        try:
            if not isinstance(request, dict):
                raise Malformed("function request must be an object")
            return self.dispatch(request)
        except CaarError as exc:
            return _refused_response(exc)

    async def handle_request_async(self, request: dict[str, Any]) -> dict[str, Any]:
        """Async remote-boundary form of :meth:`dispatch_async`."""
        try:
            if not isinstance(request, dict):
                raise Malformed("function request must be an object")
            return await self.dispatch_async(request)
        except CaarError as exc:
            return _refused_response(exc)

    def publish_manifest(
        self,
        *,
        service_id: str | None = None,
        ttl: timedelta = DEFAULT_MANIFEST_TTL,
    ) -> dict[str, Any]:
        """Sign the live functions and keep that document for ``GET /manifest`` and call checks.

        Publication refuses a live digest that already differs from the CapCert
        pin. A later code swap does not rewrite this document.
        """
        now = self._now()
        server = verify_capcert(
            self.server_capcert,
            self.anchor,
            now,
            revoked=self._revoked,
            expected_role=ROLE_SERVER,
            on_event=self._on_event,
        )
        manifest = sign_tool_manifest(
            private_key=self._server_private_key,
            capcert=self.server_capcert,
            anchor=self.anchor,
            registry=self.registry,
            service_id=service_id or server["subject_id"],
            now=now,
            ttl=ttl,
            revoked=self._revoked,
        )
        self._published_manifest = manifest
        self._published_manifest_service_id = service_id
        self._published_manifest_ttl = ttl
        return manifest

    def published_manifest(self, *, refresh_if_expired: bool = False) -> dict[str, Any] | None:
        """The manifest last published by this process, or ``None``.

        When ``refresh_if_expired`` is True and the last published manifest has
        expired while ``server_capcert`` is still valid, this re-signs a fresh
        manifest if and only if the live registry still matches the CapCert pin
        and the previous published pin.
        """
        if self._published_manifest is None:
            return None
        if not refresh_if_expired:
            return self._published_manifest
        now = self._now()
        try:
            verify_tool_manifest(
                self._published_manifest,
                anchor=self.anchor,
                now=now,
                revoked=self._revoked,
                max_future_skew=self._max_future_skew,
                check_expiry=True,
            )
            return self._published_manifest
        except ManifestExpired:
            # Verify CapCert validity and previous manifest integrity before refreshing.
            previous = verify_tool_manifest(
                self._published_manifest,
                anchor=self.anchor,
                now=now,
                revoked=self._revoked,
                max_future_skew=self._max_future_skew,
                check_expiry=False,
            )
            for entry in previous["tools"]:
                spec = self.registry.get(entry["name"])
                live = tool_binding_digest(
                    name=spec.name,
                    description=spec.description,
                    input_schema=spec.parameters,
                    fn=spec.fn,
                )
                if not same_digest(entry["binding_digest"], live):
                    raise ToolPoisoned(
                        "live function does not match the published manifest binding digest"
                    ) from None
            return self.publish_manifest(
                service_id=self._published_manifest_service_id,
                ttl=self._published_manifest_ttl,
            )

    def _enforce(
        self, server: dict[str, Any], hop: VerifiedHop, now: datetime
    ) -> RegisteredFunction:
        spec = self.registry.get(hop.tool_name)
        if not set(spec.scopes) <= set(hop.scopes):
            raise ScopeViolation("hop is missing a scope this function requires")
        if hop.tool_name not in server["allowed_tools"]:
            raise ScopeViolation("server CapCert does not allow this function")
        if not set(hop.scopes) <= set(server["allowed_scopes"]):
            raise ScopeViolation("hop scopes are not allowed by the server CapCert")
        fn = spec.fn
        live = tool_binding_digest(
            name=spec.name,
            description=spec.description,
            input_schema=spec.parameters,
            fn=fn,
        )
        if self._published_manifest is not None:
            # Re-verify so a mutated in-memory document cannot change the pin.
            # Skip manifest TTL here: server_capcert is still checked with full
            # expiry and revocation, so calls do not break after 1h while the
            # service cert is valid.
            manifest = verify_tool_manifest(
                self._published_manifest,
                anchor=self.anchor,
                now=now,
                revoked=self._revoked,
                max_future_skew=self._max_future_skew,
                check_expiry=False,
                on_event=self._on_event,
            )
            published = published_binding_digest(manifest, hop.tool_name)
            if not same_digest(published, live):
                raise ToolPoisoned("live function does not match the published manifest binding digest")
        pinned = server["tool_digests"].get(hop.tool_name)
        if not isinstance(pinned, str) or not same_digest(pinned, live):
            raise ToolPoisoned("live function does not match the server CapCert binding digest")
        if not same_sha256(hop.tool_digest, live):
            raise ToolPoisoned("hop tool_digest does not match the live function")
        return spec


def _refused_response(exc: CaarError) -> dict[str, Any]:
    refused: dict[str, Any] = {
        "v": FUNCTIONS_VERSION,
        "ok": False,
        "caar_code": exc.code,
        "message": str(exc),
    }
    if isinstance(exc, ArtifactUnknown):
        refused["missing"] = list(exc.missing)
    return refused


def _request_parts(request: object) -> tuple[str, dict[str, Any], str, dict[str, Any] | None]:
    if not isinstance(request, dict):
        raise Malformed("function request must be an object")
    if request.get("v") != FUNCTIONS_VERSION:
        raise Malformed("unsupported function request version")
    if not {"v", "name", "arguments", "hop"} <= set(request) <= {"v", "name", "arguments", "hop", "present"}:
        raise Malformed("function request has unknown or missing fields")
    name = request.get("name")
    arguments = request.get("arguments")
    hop = request.get("hop")
    if not isinstance(name, str) or not name:
        raise Malformed("function name must be a non-empty string")
    if not isinstance(arguments, dict) or any(not isinstance(key, str) for key in arguments):
        raise Malformed("function arguments must be a JSON object")
    if not isinstance(hop, str):
        raise Malformed("function hop must be a token string")
    if decode_token(hop)[0]["tool"] != name:
        raise ScopeViolation("function name does not match the signed hop")
    present = request.get("present")
    if present is not None and not isinstance(present, dict):
        raise Malformed("function present must be an object")
    return name, arguments, hop, present


def _require_call(name: object, arguments: object) -> None:
    if not isinstance(name, str) or not name:
        raise Malformed("function name must be a non-empty string")
    if not isinstance(arguments, dict):
        raise Malformed("function arguments must be a JSON object")
