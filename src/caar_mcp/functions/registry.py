"""Function registry and the tool-list check that runs before model exposure.

MCP v0.2 pins a tool binding digest and checks it when the tool is called.
A model can still read a poisoned ``tools/list``. Function calling closes that
gap for ordinary Python callables: ``verify_tool_list`` recomputes the same
binding digest from the definition about to be sent to the model and refuses
the list when the name, description, or schema does not match the CapCert.

The digest is ``tool_binding_digest`` (``caar.tool-binding/v0``). The
definition contributes name, description, and JSON Schema. The registered
callable contributes source, bytecode, and constants. A gateway that does not
hold the callables verifies a signed tool manifest instead. That manifest
carries the code commitment so the gateway can recompute this same digest.
"""

from __future__ import annotations

import copy
import inspect
from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Any

from caar_mcp.binding import tool_binding_digest
from caar_mcp.canonical import canonicalize
from caar_mcp.capcert import (
    DEFAULT_CAPCERT_LIFETIME,
    ROLE_SERVER,
    VALID_ROLES,
    TrustAnchor,
    issue_capcert,
    verify_capcert,
)
from caar_mcp.errors import Malformed, ScopeViolation, ToolPoisoned
from caar_mcp.keys import same_digest

OPENAI_FORMAT = "openai"
ANTHROPIC_FORMAT = "anthropic"
_FORMATS = (OPENAI_FORMAT, ANTHROPIC_FORMAT)

_OPENAI_TOP = frozenset({"type", "function"})
_OPENAI_FUNCTION = frozenset({"name", "description", "parameters"})
_ANTHROPIC_TOP = frozenset({"name", "description", "input_schema"})


class RegisteredFunction:
    """One attested callable. ``fn`` is the object the dispatcher invokes.

    Replacing ``fn`` after a CapCert is issued changes the live binding digest.
    The call path refuses that swap. The description and schema stored here are
    the ones ``export`` will show a model, after ``verify_tool_list`` succeeds.
    """

    def __init__(
        self,
        *,
        name: str,
        description: str,
        parameters: dict[str, Any],
        fn: Callable[..., Any],
        scopes: tuple[str, ...],
    ) -> None:
        self.name = name
        self.description = description
        self.parameters = parameters
        self.fn = fn
        self.scopes = scopes


class FunctionRegistry:
    """Named functions whose binding digest can be pinned in a CapCert."""

    def __init__(self) -> None:
        self._functions: dict[str, RegisteredFunction] = {}

    def __contains__(self, name: object) -> bool:
        return isinstance(name, str) and name in self._functions

    def names(self) -> list[str]:
        return sorted(self._functions)

    def get(self, name: str) -> RegisteredFunction:
        try:
            return self._functions[name]
        except KeyError:
            raise ScopeViolation(f"function {name!r} is not registered") from None

    def attested_function(
        self,
        *scopes: str,
        name: str | None = None,
        description: str | None = None,
        parameters: dict[str, Any],
    ) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        """Register the decorated function. ``parameters`` is its JSON Schema.

        ``scopes`` are the scopes a hop must present. Membership is exact, the
        same rule as MCP tool scopes.
        """
        scope_list = _scopes(scopes)
        schema = _schema(parameters)

        def decorate(fn: Callable[..., Any]) -> Callable[..., Any]:
            fn_name = name or getattr(fn, "__name__", "")
            text = description if description is not None else _docstring(fn)
            self.register(
                fn,
                name=fn_name,
                description=text,
                parameters=schema,
                scopes=scope_list,
            )
            return fn

        return decorate

    def register(
        self,
        fn: Callable[..., Any],
        *,
        name: str,
        description: str,
        parameters: dict[str, Any],
        scopes: tuple[str, ...] | list[str],
    ) -> RegisteredFunction:
        """Register a callable. Async functions are attested the same way;
        invoke them with ``FunctionVerifier.dispatch_async``."""
        if not isinstance(name, str) or not name:
            raise Malformed("function name must be a non-empty string")
        if name in self._functions:
            raise Malformed(f"function {name!r} is already registered")
        if not callable(fn):
            raise Malformed("function handler must be callable")
        if not isinstance(description, str) or not description:
            raise Malformed("function description must be a non-empty string")
        schema = _schema(parameters)
        if isinstance(scopes, str) or not isinstance(scopes, (list, tuple)):
            raise Malformed("function scopes must be a list of non-empty strings")
        scope_list = _scopes(tuple(scopes))
        spec = RegisteredFunction(
            name=name,
            description=description,
            parameters=schema,
            fn=fn,
            scopes=scope_list,
        )
        # Fail at registration if the source cannot be bound. The digest the
        # issuer signs is this same function of name, description, schema, and code.
        tool_binding_digest(
            name=spec.name,
            description=spec.description,
            input_schema=spec.parameters,
            fn=spec.fn,
        )
        self._functions[name] = spec
        return spec

    def digest(self, name: str) -> str:
        spec = self.get(name)
        return tool_binding_digest(
            name=spec.name,
            description=spec.description,
            input_schema=spec.parameters,
            fn=spec.fn,
        )

    def export(
        self,
        format: str = OPENAI_FORMAT,
        *,
        names: list[str] | None = None,
    ) -> list[dict[str, Any]]:
        """Tool definitions for a model. This list is not safe to send yet.

        Call ``verify_tool_list`` (or ``expose``) before the definitions leave
        the process. ``format`` is ``openai`` or ``anthropic``.
        """
        fmt = _require_format(format)
        chosen = self._choose(names)
        exported: list[dict[str, Any]] = []
        for name in chosen:
            spec = self._functions[name]
            schema = copy.deepcopy(spec.parameters)
            if fmt == OPENAI_FORMAT:
                exported.append(
                    {
                        "type": "function",
                        "function": {
                            "name": spec.name,
                            "description": spec.description,
                            "parameters": schema,
                        },
                    }
                )
            else:
                exported.append(
                    {
                        "name": spec.name,
                        "description": spec.description,
                        "input_schema": schema,
                    }
                )
        return exported

    def expose(
        self,
        capcert: dict[str, Any],
        *,
        anchor: TrustAnchor,
        format: str = OPENAI_FORMAT,
        now: datetime | None = None,
        revoked: set[str] | None = None,
    ) -> list[dict[str, Any]]:
        """Export the CapCert's functions and refuse the list on any mismatch.

        The returned list is the one that may be placed in a model request.
        Functions registered here but absent from the cert are left out. A cert
        name that is not registered fails closed.
        """
        verified = verify_capcert(capcert, anchor, now, revoked=revoked)
        defs = self.export(format=format, names=list(verified["allowed_tools"]))
        return verify_tool_list(
            defs,
            capcert,
            registry=self,
            anchor=anchor,
            format=format,
            now=now,
            revoked=revoked,
        )

    def _choose(self, names: list[str] | None) -> list[str]:
        if names is None:
            return self.names()
        if not isinstance(names, list):
            raise Malformed("names must be a list of function names")
        seen: set[str] = set()
        for name in names:
            if not isinstance(name, str) or name not in self._functions:
                raise ScopeViolation(f"function {name!r} is not registered")
            if name in seen:
                raise Malformed("names contains duplicates")
            seen.add(name)
        return sorted(seen)


def attested_function(
    *scopes: str,
    registry: FunctionRegistry,
    name: str | None = None,
    description: str | None = None,
    parameters: dict[str, Any],
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """``@attested_function(..., registry=registry, parameters=schema)``."""
    if not isinstance(registry, FunctionRegistry):
        raise Malformed("registry must be a FunctionRegistry")
    return registry.attested_function(
        *scopes,
        name=name,
        description=description,
        parameters=parameters,
    )


def issue_function_capcert(
    registry: FunctionRegistry,
    *,
    issuer_private_key: Any,
    issuer_id: str,
    subject_id: str,
    subject_public_key: str,
    epoch: int,
    not_before: datetime,
    allowed_functions: list[str] | None = None,
    allowed_scopes: list[str] | None = None,
    expires_at: datetime | None = None,
    not_after: datetime | None = None,
    lifetime: timedelta = DEFAULT_CAPCERT_LIFETIME,
    cert_id: str | None = None,
    role: str = ROLE_SERVER,
    anchor: str | None = None,
    issuer_party_id: str | None = None,
    include_alg: bool | None = None,
    issuer_key_id: str | None = None,
) -> dict[str, Any]:
    """Issue a CapCert whose tools are these functions and whose digests pin them.

    The wire document is ``caar.capcert/v0``. Function names are
    ``allowed_tools``. Binding digests are ``tool_digests``. A server cert and
    a caller cert are issued with the same helper; both pin the digests taken
    at issue time.
    """
    if not isinstance(registry, FunctionRegistry):
        raise Malformed("registry must be a FunctionRegistry")
    if not isinstance(role, str) or role not in VALID_ROLES:
        raise Malformed("CapCert role must be 'caller' or 'server'")
    if allowed_functions is None:
        names = registry.names()
    else:
        if not isinstance(allowed_functions, list) or not allowed_functions:
            raise Malformed("allowed_functions must be a non-empty list of registered names")
        seen: set[str] = set()
        for fn_name in allowed_functions:
            if not isinstance(fn_name, str) or fn_name not in registry:
                raise ScopeViolation(f"function {fn_name!r} is not registered")
            if fn_name in seen:
                raise Malformed("allowed_functions contains duplicates")
            seen.add(fn_name)
        names = list(allowed_functions)
    if not names:
        raise Malformed("registry has no functions to certify")
    if allowed_scopes is None:
        scopes: list[str] = []
        for fn_name in names:
            for scope in registry.get(fn_name).scopes:
                if scope not in scopes:
                    scopes.append(scope)
    else:
        scopes = allowed_scopes
    return issue_capcert(
        issuer_private_key=issuer_private_key,
        issuer_id=issuer_id,
        subject_id=subject_id,
        subject_public_key=subject_public_key,
        epoch=epoch,
        not_before=not_before,
        expires_at=expires_at,
        not_after=not_after,
        lifetime=lifetime,
        allowed_tools=list(names),
        allowed_scopes=list(scopes),
        tool_digests={fn_name: registry.digest(fn_name) for fn_name in names},
        cert_id=cert_id,
        role=role,
        anchor=anchor,
        issuer_party_id=issuer_party_id,
        include_alg=include_alg,
        issuer_key_id=issuer_key_id,
    )


def verify_tool_list(
    defs: list[dict[str, Any]],
    capcert: dict[str, Any],
    *,
    registry: FunctionRegistry,
    anchor: TrustAnchor,
    format: str | None = None,
    now: datetime | None = None,
    revoked: set[str] | None = None,
) -> list[dict[str, Any]]:
    """Refuse a tool list that must not be shown to a model.

    Each definition's name, description, and schema are hashed with the
    registered callable's code. The result has to equal the CapCert
    ``tool_digests`` pin. A name that is not in the cert raises
    ``scope_violation``. A digest mismatch, including a hidden schema field or
    an extra key the model would see, raises ``tool_poisoned``. Returns
    ``defs`` when every entry matches.

    ``anchor`` is required. The digest pin is read only after the CapCert
    signature verifies under that trust anchor.
    """
    if not isinstance(registry, FunctionRegistry):
        raise Malformed("registry must be a FunctionRegistry")
    if not isinstance(defs, list):
        raise Malformed("tool list must be a list")
    verified = verify_capcert(capcert, anchor, now, revoked=revoked)
    if not defs:
        return defs
    fmt = _require_format(format) if format is not None else _detect_format(defs)
    seen: set[str] = set()
    for item in defs:
        name, description, schema = _parse_definition(item, fmt)
        if name in seen:
            raise Malformed("tool list repeats a function name")
        seen.add(name)
        if name not in verified["allowed_tools"]:
            raise ScopeViolation(f"function {name!r} is not in the CapCert allowed_tools")
        spec = registry.get(name)
        digest = tool_binding_digest(
            name=name,
            description=description,
            input_schema=schema,
            fn=spec.fn,
        )
        pinned = verified["tool_digests"].get(name)
        if not isinstance(pinned, str) or not same_digest(pinned, digest):
            raise ToolPoisoned("tool definition does not match the CapCert binding digest")
    return defs


def _parse_definition(item: object, fmt: str) -> tuple[str, str, dict[str, Any]]:
    if not isinstance(item, dict):
        raise Malformed("tool definition must be an object")
    if fmt == OPENAI_FORMAT:
        if set(item) != _OPENAI_TOP or item.get("type") != "function":
            raise ToolPoisoned("openai tool definition is not the signed shape")
        function = item.get("function")
        if not isinstance(function, dict) or set(function) != _OPENAI_FUNCTION:
            raise ToolPoisoned("openai tool definition is not the signed shape")
        name = function.get("name")
        description = function.get("description")
        schema = function.get("parameters")
    else:
        if set(item) != _ANTHROPIC_TOP:
            raise ToolPoisoned("anthropic tool definition is not the signed shape")
        name = item.get("name")
        description = item.get("description")
        schema = item.get("input_schema")
    if not isinstance(name, str) or not name:
        raise Malformed("function name must be a non-empty string")
    if not isinstance(description, str):
        raise Malformed("function description must be a string")
    if not isinstance(schema, dict):
        raise Malformed("function schema must be a JSON object")
    return name, description, schema


def _detect_format(defs: list[object]) -> str:
    kinds: set[str] = set()
    for item in defs:
        if not isinstance(item, dict):
            raise Malformed("tool definition must be an object")
        if item.get("type") == "function" and "function" in item:
            kinds.add(OPENAI_FORMAT)
        elif "input_schema" in item and "name" in item:
            kinds.add(ANTHROPIC_FORMAT)
        else:
            raise Malformed("tool definition is not an OpenAI or Anthropic function")
    if len(kinds) != 1:
        raise Malformed("tool list mixes OpenAI and Anthropic definitions")
    return kinds.pop()


def _require_format(format: str) -> str:
    if format not in _FORMATS:
        raise Malformed("tool list format must be openai or anthropic")
    return format


def _schema(parameters: object) -> dict[str, Any]:
    if not isinstance(parameters, dict):
        raise Malformed("function parameters must be a JSON object")
    canonicalize(parameters)
    return copy.deepcopy(parameters)


def _scopes(scopes: tuple[str, ...]) -> tuple[str, ...]:
    if not scopes or not all(isinstance(scope, str) and scope for scope in scopes):
        raise Malformed("function scopes must be non-empty strings")
    if len(set(scopes)) != len(scopes):
        raise Malformed("function scopes contain duplicates")
    return tuple(sorted(scopes))


def _docstring(fn: Callable[..., Any]) -> str:
    text = inspect.getdoc(fn)
    if not isinstance(text, str) or not text.strip():
        raise Malformed("function description must be a non-empty string")
    return text.strip()
