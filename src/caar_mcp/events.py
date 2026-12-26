"""Optional verification observability events.

``on_event`` takes one dict with an ``event`` key plus plain fields (tool
names, error codes, digests). Observer exceptions are swallowed so a broken
logger or alert sink cannot change a verification decision.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

EventCallback = Callable[[dict[str, Any]], None]


def emit(on_event: EventCallback | None, event: str, **fields: Any) -> None:
    if on_event is None:
        return
    try:
        on_event({"event": event, **fields})
    except Exception:
        # Observability must never break the verification path.
        pass
