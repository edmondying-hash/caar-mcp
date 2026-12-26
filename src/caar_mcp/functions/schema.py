"""Lightweight JSON Schema checks for tool arguments.

No third-party validator is required. ``validate_arguments`` covers the
keywords tool schemas normally use: ``type`` (single or list), ``enum``,
``const``, object ``properties`` / ``required`` / ``additionalProperties``,
array ``items`` / length / uniqueness, string length / ``pattern``, numeric
bounds / ``multipleOf``, and ``allOf`` / ``anyOf`` / ``oneOf`` / ``not``.
Unknown annotation keywords (``title``, ``description``, ``$schema``, ...) are
ignored. Passing a callable as ``argument_validator`` to a verifier replaces
this default with an application's own validator.
"""

from __future__ import annotations

import math
import re
from collections.abc import Callable
from typing import Any

from caar_mcp.errors import Malformed

ArgumentValidator = Callable[[dict[str, Any], dict[str, Any]], None]


def _type_ok(value: Any, expected: str) -> bool:
    if expected == "object":
        return isinstance(value, dict)
    if expected == "array":
        return isinstance(value, list)
    if expected == "string":
        return isinstance(value, str)
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "null":
        return value is None
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    return False


def _json_equal(left: Any, right: Any) -> bool:
    if isinstance(left, bool) or isinstance(right, bool):
        return type(left) is type(right) and left == right
    if isinstance(left, (int, float)) and isinstance(right, (int, float)):
        return left == right
    if isinstance(left, dict) and isinstance(right, dict):
        if set(left) != set(right):
            return False
        return all(_json_equal(left[key], right[key]) for key in left)
    if isinstance(left, list) and isinstance(right, list):
        return len(left) == len(right) and all(_json_equal(a, b) for a, b in zip(left, right, strict=True))
    return type(left) is type(right) and left == right


def _fail(path: str, message: str) -> None:
    raise Malformed(f"arguments at {path}: {message}")


def _validate(value: Any, schema: Any, path: str) -> None:
    if isinstance(schema, bool):
        if not schema:
            _fail(path, "is not allowed by the schema")
        return
    if not isinstance(schema, dict):
        _fail(path, "has a schema that is not an object")
    if "const" in schema and not _json_equal(value, schema["const"]):
        _fail(path, "does not equal the required const value")
    if "enum" in schema:
        enum = schema["enum"]
        if not isinstance(enum, list) or not any(_json_equal(value, item) for item in enum):
            _fail(path, "is not one of the allowed enum values")
    if "type" in schema:
        expected = schema["type"]
        if isinstance(expected, str):
            allowed = [expected]
        elif isinstance(expected, list) and all(isinstance(item, str) for item in expected):
            allowed = expected
        else:
            _fail(path, "has an invalid type keyword")
        if not any(_type_ok(value, item) for item in allowed):
            _fail(path, f"must be of type {' or '.join(allowed)}")
    if "allOf" in schema:
        for item in schema["allOf"] if isinstance(schema["allOf"], list) else []:
            _validate(value, item, path)
    if "anyOf" in schema:
        options = schema["anyOf"]
        if not isinstance(options, list) or not options:
            _fail(path, "has an invalid anyOf keyword")
        if not any(_passes(value, item, path) for item in options):
            _fail(path, "does not match any allowed schema")
    if "oneOf" in schema:
        options = schema["oneOf"]
        if not isinstance(options, list) or not options:
            _fail(path, "has an invalid oneOf keyword")
        if sum(1 for item in options if _passes(value, item, path)) != 1:
            _fail(path, "must match exactly one allowed schema")
    if "not" in schema and _passes(value, schema["not"], path):
        _fail(path, "matches a disallowed schema")
    if isinstance(value, str):
        if "minLength" in schema and len(value) < schema["minLength"]:
            _fail(path, f"must be at least {schema['minLength']} characters")
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            _fail(path, f"must be at most {schema['maxLength']} characters")
        if "pattern" in schema:
            pattern = schema["pattern"]
            if not isinstance(pattern, str):
                _fail(path, "has an invalid pattern keyword")
            try:
                if re.search(pattern, value) is None:
                    _fail(path, "does not match the required pattern")
            except re.error as exc:
                raise Malformed(f"schema at {path} has an invalid pattern: {exc}") from exc
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            _fail(path, f"must be >= {schema['minimum']}")
        if "maximum" in schema and value > schema["maximum"]:
            _fail(path, f"must be <= {schema['maximum']}")
        if "exclusiveMinimum" in schema and value <= schema["exclusiveMinimum"]:
            _fail(path, f"must be > {schema['exclusiveMinimum']}")
        if "exclusiveMaximum" in schema and value >= schema["exclusiveMaximum"]:
            _fail(path, f"must be < {schema['exclusiveMaximum']}")
        if "multipleOf" in schema:
            step = schema["multipleOf"]
            if not isinstance(step, (int, float)) or step <= 0:
                _fail(path, "has an invalid multipleOf keyword")
            quotient = value / step
            if not math.isclose(quotient, round(quotient), rel_tol=1e-9, abs_tol=1e-9):
                _fail(path, f"must be a multiple of {step}")
    if isinstance(value, list):
        if "minItems" in schema and len(value) < schema["minItems"]:
            _fail(path, f"must contain at least {schema['minItems']} items")
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            _fail(path, f"must contain at most {schema['maxItems']} items")
        if schema.get("uniqueItems") is True:
            for index, item in enumerate(value):
                if any(_json_equal(item, other) for other in value[:index]):
                    _fail(path, "must contain unique items")
        items = schema.get("items")
        if isinstance(items, dict) or isinstance(items, bool):
            for index, item in enumerate(value):
                _validate(item, items, f"{path}[{index}]")
        elif isinstance(items, list):
            for index, item_schema in enumerate(items[: len(value)]):
                _validate(value[index], item_schema, f"{path}[{index}]")
    if isinstance(value, dict):
        properties = schema.get("properties")
        if properties is not None and not isinstance(properties, dict):
            _fail(path, "has an invalid properties keyword")
        props = properties if isinstance(properties, dict) else {}
        required = schema.get("required")
        if required is not None:
            if not isinstance(required, list) or not all(isinstance(key, str) for key in required):
                _fail(path, "has an invalid required keyword")
            for key in required:
                if key not in value:
                    _fail(path, f"is missing required parameter {key!r}")
        for key, item in value.items():
            child_path = f"{path}.{key}"
            if key in props:
                _validate(item, props[key], child_path)
                continue
            additional = schema.get("additionalProperties", True)
            if additional is False:
                _fail(child_path, "is an unexpected parameter")
            if isinstance(additional, dict):
                _validate(item, additional, child_path)


def _passes(value: Any, schema: Any, path: str) -> bool:
    try:
        _validate(value, schema, path)
        return True
    except Malformed:
        return False


def validate_arguments(arguments: dict[str, Any], schema: dict[str, Any]) -> None:
    """Raise ``Malformed`` when ``arguments`` violates ``schema``."""
    if not isinstance(arguments, dict):
        raise Malformed("function arguments must be a JSON object")
    if not isinstance(schema, dict):
        raise Malformed("function schema must be a JSON object")
    _validate(arguments, schema, "$")
