"""One signed digest over a tool's name, description, JSON schema, and code.

The outer digest is SHA-256 of the JCS document below. Code contributes two
commitments inside that document:

* ``code_sha256`` — SHA-256 of ``inspect.getsource`` text. This is the source
  the process can still read from disk. It does not see a ``__code__`` patch
  that leaves the file and line number alone.
* ``bytecode_sha256`` — SHA-256 of ``co_code``.
* ``consts_sha256`` — SHA-256 of ``repr`` of ``co_consts`` (nested code objects
  contribute their bytecode). This catches an in-memory constant swap that
  leaves ``co_code`` unchanged.

Together they are one digest. Changing the description, the schema, the source,
the bytecode, or a captured constant changes that digest. This is not a measured
boot or a TEE attestation of the interpreter.
"""

from __future__ import annotations

import inspect
from collections.abc import Callable
from types import CodeType
from typing import Any

from caar_mcp.canonical import canonicalize, sha256_hex
from caar_mcp.errors import Malformed

BINDING_VERSION = "caar.tool-binding/v0"


def _require_function(fn: Callable[..., Any]) -> CodeType:
    code = getattr(fn, "__code__", None)
    if not isinstance(code, CodeType):
        raise Malformed("tool binding requires a Python function with __code__")
    return code


def _consts_sha256(code: CodeType) -> str:
    parts: list[str] = []
    for const in code.co_consts:
        if isinstance(const, CodeType):
            parts.append("code:" + const.co_code.hex())
        else:
            parts.append(repr(const))
    return sha256_hex("\n".join(parts).encode("utf-8"))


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
        "name": name,
        "description": description,
        "input_schema": input_schema,
        "code_sha256": sha256_hex(source.encode("utf-8")),
        "bytecode_sha256": sha256_hex(code.co_code),
        "consts_sha256": _consts_sha256(code),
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
