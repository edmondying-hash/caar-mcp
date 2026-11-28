"""UTC timestamps. Wire format is RFC 3339 with a ``Z`` suffix and second resolution."""

from __future__ import annotations

from datetime import datetime, timezone

from caar_mcp.errors import Malformed


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def ensure_utc(value: datetime, *, what: str) -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None:
        raise Malformed(f"{what} must be a timezone-aware datetime")
    return value.astimezone(timezone.utc)


def format_time(value: datetime) -> str:
    value = ensure_utc(value, what="timestamp").replace(microsecond=0)
    return value.strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_time(value: object, *, what: str) -> datetime:
    if not isinstance(value, str) or not value:
        raise Malformed(f"{what} must be an RFC 3339 string")
    text = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise Malformed(f"{what} is not RFC 3339") from exc
    if parsed.tzinfo is None:
        raise Malformed(f"{what} must include a timezone")
    return parsed.astimezone(timezone.utc)
