"""One signed digest over a tool's name, description, JSON schema, and code.

The outer digest is SHA-256 of the JCS document below. Code contributes three
commitments inside that document:

* ``code_sha256`` — SHA-256 of ``inspect.getsource`` text. This is the source
  the process can still read from disk. It does not see a ``__code__`` patch
  that leaves the file and line number alone.
* ``bytecode_sha256`` — SHA-256 of ``co_code``.
* ``consts_sha256`` — SHA-256 of a canonical fingerprint over the function's
  code metadata and captured runtime bindings: recursively for ``__code__``
  and every nested ``CodeType`` in ``co_consts`` (``co_code``, ``co_consts``,
  ``co_names``, ``co_freevars``, ``co_cellvars``, ``co_varnames``), plus
  ``__defaults__``, ``__kwdefaults__``, and ``__closure__`` cell contents.
  This catches in-memory constant, name-table, default-argument, nested-code,
  and closure swaps that leave ``co_code`` unchanged.

Together they are one digest. Changing the description, the schema, the source,
the bytecode, the symbol/variable tables, default arguments, nested code, or a
closure binding changes that digest. This is not a measured boot or a TEE
attestation of the interpreter.

The binding document also carries ``runtime`` (for example ``cpython-3.12``).
CPython bytecode changes between minor versions, so a binding pin is
intentionally scoped to the interpreter line that produced it. Re-issue the
CapCert when upgrading Python across minor versions; the manifest carries the
same ``runtime`` field so a gateway can verify the commitment without running
that interpreter.
"""

from __future__ import annotations

import inspect
import json
import sys
from collections.abc import Callable
from types import CellType, CodeType, FunctionType
from typing import Any

from caar_mcp.canonical import canonicalize, sha256_hex
from caar_mcp.errors import Malformed

BINDING_VERSION = "caar.tool-binding/v0"
#: Interpreter line that scopes bytecode commitments (for example ``cpython-3.12``).
BINDING_RUNTIME = f"{sys.implementation.name}-{sys.version_info.major}.{sys.version_info.minor}"


def _require_function(fn: Callable[..., Any]) -> CodeType:
    code = getattr(fn, "__code__", None)
    if not isinstance(code, CodeType):
        raise Malformed("tool binding requires a Python function with __code__")
    return code


def _fingerprint_code(code: CodeType, seen: dict[int, int]) -> Any:
    obj_id = id(code)
    if obj_id in seen:
        return ["cycle", seen[obj_id]]
    seen[obj_id] = len(seen)
    try:
        return [
            "code",
            {
                "co_code": code.co_code.hex(),
                "co_consts": [_fingerprint_value(const, seen) for const in code.co_consts],
                "co_names": list(code.co_names),
                "co_freevars": list(code.co_freevars),
                "co_cellvars": list(code.co_cellvars),
                "co_varnames": list(code.co_varnames),
            },
        ]
    finally:
        seen.pop(obj_id, None)


def _fingerprint_cell(cell: CellType, seen: dict[int, int]) -> Any:
    try:
        value = cell.cell_contents
    except ValueError:
        return ["empty_cell"]
    return ["cell", _fingerprint_value(value, seen)]


def _fingerprint_function(fn: Callable[..., Any], code: CodeType, seen: dict[int, int]) -> Any:
    obj_id = id(fn)
    if obj_id in seen:
        return ["cycle", seen[obj_id]]
    seen[obj_id] = len(seen)
    try:
        defaults = getattr(fn, "__defaults__", None)
        kwdefaults = getattr(fn, "__kwdefaults__", None)
        closure = getattr(fn, "__closure__", None)
        return [
            "function",
            {
                "code": _fingerprint_code(code, seen),
                "defaults": (
                    None
                    if defaults is None
                    else [_fingerprint_value(item, seen) for item in defaults]
                ),
                "kwdefaults": (
                    None
                    if kwdefaults is None
                    else [
                        [key, _fingerprint_value(val, seen)]
                        for key, val in sorted(kwdefaults.items())
                    ]
                ),
                "closure": (
                    None
                    if closure is None
                    else [_fingerprint_cell(cell, seen) for cell in closure]
                ),
            },
        ]
    finally:
        seen.pop(obj_id, None)


def _fingerprint_value(value: Any, seen: dict[int, int]) -> Any:
    if value is None:
        return ["none"]
    if isinstance(value, bool):
        return ["bool", value]
    if isinstance(value, int):
        return ["int", str(value)]
    if isinstance(value, float):
        return ["float", repr(value)]
    if isinstance(value, complex):
        return ["complex", repr(value.real), repr(value.imag)]
    if isinstance(value, str):
        return ["str", value]
    if isinstance(value, (bytes, bytearray)):
        return [type(value).__name__, bytes(value).hex()]
    if value is Ellipsis:
        return ["ellipsis"]
    if isinstance(value, CodeType):
        return _fingerprint_code(value, seen)
    if isinstance(value, FunctionType):
        return _fingerprint_function(value, value.__code__, seen)
    if isinstance(value, CellType):
        return _fingerprint_cell(value, seen)
    if isinstance(value, (tuple, list)):
        obj_id = id(value)
        if obj_id in seen:
            return ["cycle", seen[obj_id]]
        seen[obj_id] = len(seen)
        try:
            return [type(value).__name__, [_fingerprint_value(item, seen) for item in value]]
        finally:
            seen.pop(obj_id, None)
    if isinstance(value, (frozenset, set)):
        obj_id = id(value)
        if obj_id in seen:
            return ["cycle", seen[obj_id]]
        seen[obj_id] = len(seen)
        try:
            encoded = sorted(
                json.dumps(_fingerprint_value(item, seen), separators=(",", ":"), sort_keys=True)
                for item in value
            )
            return [type(value).__name__, encoded]
        finally:
            seen.pop(obj_id, None)
    if isinstance(value, dict):
        obj_id = id(value)
        if obj_id in seen:
            return ["cycle", seen[obj_id]]
        seen[obj_id] = len(seen)
        try:
            items = [
                (
                    json.dumps(_fingerprint_value(k, seen), separators=(",", ":"), sort_keys=True),
                    _fingerprint_value(v, seen),
                )
                for k, v in value.items()
            ]
            items.sort(key=lambda pair: pair[0])
            return ["dict", [[k, v] for k, v in items]]
        finally:
            seen.pop(obj_id, None)
    type_name = f"{type(value).__module__}.{type(value).__qualname__}"
    return ["repr", type_name, repr(value)]


def _consts_sha256(fn: Callable[..., Any], code: CodeType) -> str:
    payload = _fingerprint_function(fn, code, {})
    encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=False, sort_keys=True)
    return sha256_hex(encoded.encode("utf-8"))


def tool_binding_material(
    *,
    name: str,
    description: str,
    input_schema: dict[str, Any],
    fn: Callable[..., Any],
) -> dict[str, Any]:
    if not isinstance(name, str) or not name:
        raise Malformed("tool name must be a non-empty string")
    if not isinstance(description, str):
        raise Malformed("tool description must be a string")
    if not isinstance(input_schema, dict):
        raise Malformed("tool input_schema must be a JSON object")
    code = _require_function(fn)
    try:
        source = inspect.getsource(fn)
    except OSError as exc:
        raise Malformed("tool source is not available to bind") from exc
    return {
        "v": BINDING_VERSION,
        "runtime": BINDING_RUNTIME,
        "name": name,
        "description": description,
        "input_schema": input_schema,
        "code_sha256": sha256_hex(source.encode("utf-8")),
        "bytecode_sha256": sha256_hex(code.co_code),
        "consts_sha256": _consts_sha256(fn, code),
    }


def tool_binding_digest(
    *,
    name: str,
    description: str,
    input_schema: dict[str, Any],
    fn: Callable[..., Any],
) -> str:
    """SHA-256 hex of the JCS binding document. One digest covers all three inputs."""
    material = tool_binding_material(
        name=name,
        description=description,
        input_schema=input_schema,
        fn=fn,
    )
    return sha256_hex(canonicalize(material))


def digest_hex_ok(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(ch in "0123456789abcdef" for ch in value)
