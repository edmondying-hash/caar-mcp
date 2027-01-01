"""Prototype: one witness of the registry log.

A witness reads the published log, checks that it only grew since last time,
and signs its height and head with its own clock. It never signs two histories.
It takes no requests, so it needs no public address.

Only the standard library and ``rfc8785``, so it stays small enough to read
and runs unchanged as a local process or as an AWS Lambda function.
"""

from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Mapping, Protocol, Sequence

import rfc8785

VERSION = "caar.log-page/v1"
PREFIX = b"caar.log-page/v1\n"
FIELDS = {"time", "party", "digest", "writers", "prev"}
MAX_AHEAD = timedelta(minutes=2)


class WitnessError(Exception):
    """The witness did not sign."""


class LogRewritten(WitnessError):
    """The log no longer contains what this witness already signed. Raise an alarm."""


@dataclass(frozen=True)
class Position:
    height: int = 0
    head: str = ""


class Store(Protocol):
    def get(self) -> Position: ...

    def advance(self, old: Position, new: Position) -> bool:
        """Atomically replace ``old`` with ``new``. False if it was not ``old``."""


class MemoryStore:
    def __init__(self) -> None:
        self.position = Position()

    def get(self) -> Position:
        return self.position

    def advance(self, old: Position, new: Position) -> bool:
        if self.position != old:
            return False
        self.position = new
        return True


def entry_hash(entry: Mapping[str, Any]) -> str:
    value = [entry["time"], entry["party"], entry["digest"], list(entry["writers"] or ()), entry["prev"]]
    return hashlib.sha256(rfc8785.dumps(value)).hexdigest()


def _text(value: object) -> bool:
    return value is None or isinstance(value, str)


def check_chain(entries: Sequence[Mapping[str, Any]], log_id: str, now: datetime) -> list[str]:
    """Hash of every entry, or an error if the log is not one well-formed chain."""
    hashes: list[str] = []
    last: datetime | None = None
    for entry in entries:
        if not isinstance(entry, Mapping) or set(entry) != FIELDS:
            raise WitnessError("log entry has missing or unknown fields")
        try:
            time = datetime.fromisoformat(entry["time"])
            # One spelling only, or verifiers could compute a different hash than witnesses.
            if time.utcoffset() != timedelta(0) or time.isoformat() != entry["time"]:
                raise ValueError("time is not canonical UTC")
            writers = entry["writers"]
            if not _text(entry["party"]) or not _text(entry["digest"]):
                raise ValueError("party and digest must be strings")
            if writers is not None and not (isinstance(writers, list) and all(isinstance(w, str) for w in writers)):
                raise ValueError("writers must be a list of strings")
            late = time > now + MAX_AHEAD or (last is not None and time < last)
            digest = entry_hash(entry)
        except Exception as exc:
            raise WitnessError("log entry is malformed") from exc
        if late:
            raise WitnessError("log entry time goes backwards or is in the future")
        if entry["prev"] != (hashes[-1] if hashes else ""):
            raise WitnessError("log entries are not linked")
        hashes.append(digest)
        last = time
    if not hashes or hashes[0] != log_id:
        raise WitnessError("this is not the configured log")
    return hashes


def page_bytes(page: Mapping[str, Any]) -> bytes:
    return PREFIX + rfc8785.dumps({key: page[key] for key in ("v", "log", "witness", "height", "head", "time")})


def run_once(
    *, name: str, log_id: str, entries: Sequence[Mapping[str, Any]], store: Store, sign: Callable[[bytes], bytes], now: datetime
) -> dict[str, Any]:
    """Check the log, remember the new position, then sign it. In that order."""
    hashes = check_chain(entries, log_id, now)
    old = store.get()
    if old.height > len(hashes) or (old.height and hashes[old.height - 1] != old.head):
        raise LogRewritten("the log conflicts with what this witness signed before")
    new = Position(len(hashes), hashes[-1])
    # Two copies may run at once. Only the one whose write succeeds may sign a new head.
    if new != old and not store.advance(old, new):
        raise WitnessError("another copy of this witness moved first; the next run will catch up")
    stamp = now.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    page = {"v": VERSION, "log": log_id, "witness": name, "height": new.height, "head": new.head, "time": stamp}
    return {**page, "signature": base64.urlsafe_b64encode(sign(page_bytes(page))).rstrip(b"=").decode("ascii")}


def agreed(
    entries: Sequence[Mapping[str, Any]], pages: Sequence[Mapping[str, Any]], *, log_id: str,
    witnesses: Mapping[str, Callable[[bytes, bytes], bool]], quorum: int, now: datetime,
) -> tuple[int, datetime]:
    """Verifier side: how much of ``entries`` a quorum vouches for, and as of when.

    ``witnesses`` maps each pinned witness name to its signature check. A witness
    that signed height 12 of this chain also vouches for every height below it.
    """
    if not 0 < quorum <= len(witnesses) or 2 * quorum <= len(witnesses):
        raise WitnessError("quorum must be a majority of the witnesses")
    hashes = check_chain(entries, log_id, now)
    best: dict[str, tuple[int, datetime]] = {}
    for page in pages:
        try:
            if set(page) != {"v", "log", "witness", "height", "head", "time", "signature"}:
                continue
            name, height, head = page["witness"], page["height"], page["head"]
            if page["v"] != VERSION or page["log"] != log_id or type(height) is not int or not 1 <= height <= len(hashes):
                continue
            raw = base64.urlsafe_b64decode(page["signature"] + "=" * (-len(page["signature"]) % 4))
            time = datetime.strptime(page["time"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
            if hashes[height - 1] != head or time > now + MAX_AHEAD or not witnesses[name](page_bytes(page), raw):
                continue
        except Exception:  # an unreadable page is not a vote
            continue
        best[name] = max(best.get(name, (0, time)), (height, time))
    if len(best) < quorum:
        raise WitnessError("not enough witnesses vouch for this log")
    height = sorted((item[0] for item in best.values()), reverse=True)[quorum - 1]
    times = sorted((time for seen, time in best.values() if seen >= height), reverse=True)
    return height, min(times[quorum - 1], now)
