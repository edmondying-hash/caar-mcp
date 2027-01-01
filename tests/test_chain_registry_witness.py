"""Attacks against the log witnesses in prototypes/chain_registry."""

from __future__ import annotations

import base64
import importlib.util
import json
import sys
import threading
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from caar_mcp import public_key_b64u
from caar_mcp.errors import AnchorCacheStale
from caar_mcp.keys import sign_bytes, verify_bytes
from caar_mcp.signer import MLDSA65Signer

HERE = Path(__file__).resolve().parent
PROTOTYPE = HERE.parent / "prototypes" / "chain_registry"
sys.path[:0] = [str(PROTOTYPE), str(HERE)]

import registry as reg  # noqa: E402
import witness as wit  # noqa: E402
from test_chain_registry_prototype import World  # noqa: E402

SECOND = timedelta(seconds=1)
NAMES = ("w1", "w2", "w3", "w4")


def signer(key: MLDSA65Signer):
    """Raw signature bytes, as KMS returns them."""
    def sign(message: bytes) -> bytes:
        text = sign_bytes(key, message)
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    return sign


class Net:
    """One published log, four witnesses, and a verifier that needs three of them."""

    def __init__(self) -> None:
        self.world = World()
        self.log = self.published()
        self.log_id = wit.entry_hash(self.log[0])
        self.keys = {name: MLDSA65Signer() for name in NAMES}
        self.stores = {name: wit.MemoryStore() for name in NAMES}
        self.pages = {name: self.run(name) for name in NAMES}
        self.world.backend = reg.SyncedRegistryBackend(
            "proto", party=self.world.receiver.id, own_key=public_key_b64u(self.world.receiver.root.public_key()),
            nodes=1, quorum=1, max_age=timedelta(minutes=10),
        )

    @property
    def now(self) -> datetime:
        return self.world.now

    def published(self) -> list[dict]:
        # Through JSON, as a real download would be.
        return json.loads(json.dumps([reg.entry_to_wire(entry) for entry in self.world.ledger.entries]))

    def run(self, name: str, log=None, **extra) -> dict:
        fields = dict(name=name, log_id=self.log_id, entries=log or self.log, store=self.stores[name], sign=signer(self.keys[name]), now=self.now)
        return wit.run_once(**{**fields, **extra})

    def checks(self) -> dict:
        def check(key):
            def verify(message: bytes, signature: bytes) -> bool:
                raw = base64.urlsafe_b64encode(signature).rstrip(b"=").decode()
                verify_bytes(key.public_key(), raw, message, kind="root")
                return True
            return verify
        return {name: check(key) for name, key in self.keys.items()}

    def agree(self, pages=None, log=None, quorum: int = 3) -> tuple[int, datetime]:
        pages = list(self.pages.values()) if pages is None else pages
        return wit.agreed(log or self.log, pages, log_id=self.log_id, witnesses=self.checks(), quorum=quorum, now=self.now)

    def sync(self, pages=None, log=None) -> None:
        log = log or self.log
        height, as_of = self.agree(pages, log)
        self.world.backend.sync([[reg.entry_from_wire(e) for e in log[:height]]], self.world.docs, as_of=as_of)

    def grow(self) -> None:
        self.world.now += SECOND
        self.world.ledger.tick(self.now)
        self.log = self.published()


@pytest.fixture
def net() -> Net:
    return Net()


def relink(log: list[dict], start: int) -> list[dict]:
    """A well-formed chain after an edit at ``start``."""
    log = [dict(entry) for entry in log]
    for i in range(max(start, 1), len(log)):
        log[i]["prev"] = wit.entry_hash(log[i - 1])
    return log


def test_witnessed_log_verifies_a_call(net: Net) -> None:
    net.sync()
    net.world.check(net.world.cert())


def test_witness_and_registry_hash_entries_alike(net: Net) -> None:
    assert [wit.entry_hash(e) for e in net.log] == [e.hash for e in net.world.ledger.entries]
    assert [reg.entry_from_wire(e) for e in net.log] == net.world.ledger.entries


def test_quiet_log_stays_fresh_only_while_witnesses_sign(net: Net) -> None:
    net.world.now += timedelta(hours=1)
    net.sync()
    with pytest.raises(AnchorCacheStale):
        net.world.check(net.world.cert())
    net.pages = {name: net.run(name) for name in NAMES}
    net.sync()
    net.world.check(net.world.cert())


def test_one_stopped_witness_is_tolerated_and_two_are_not(net: Net) -> None:
    pages = list(net.pages.values())
    assert net.agree(pages[:3])[0] == len(net.log)
    with pytest.raises(wit.WitnessError):
        net.agree(pages[:2])


def test_one_witness_cannot_vote_twice(net: Net) -> None:
    with pytest.raises(wit.WitnessError):
        net.agree([net.pages["w1"]] * 4 + [net.pages["w2"]])


def test_forged_altered_or_misnamed_pages_do_not_count(net: Net) -> None:
    good = [net.pages["w1"], net.pages["w2"]]
    page = net.pages["w3"]
    stranger = net.run("w3", store=wit.MemoryStore(), sign=signer(MLDSA65Signer()))
    later = (net.now + SECOND).strftime("%Y-%m-%dT%H:%M:%SZ")
    bad = [
        stranger, {**page, "witness": "w4"}, {**page, "witness": "w9"}, {**page, "time": later}, {**page, "height": 1},
        {**page, "height": True}, {**page, "log": "0" * 64}, {**page, "extra": 1}, {**page, "signature": 5}, {}, None, "x",
    ]
    for item in bad:
        with pytest.raises(wit.WitnessError):
            net.agree([*good, item])
    assert net.agree([*good, page])


def test_page_dated_in_the_future_does_not_count(net: Net) -> None:
    early = net.run("w3", now=net.now + timedelta(hours=1))
    with pytest.raises(wit.WitnessError):
        net.agree([net.pages["w1"], net.pages["w2"], early])


def test_one_lying_witness_cannot_move_the_time_or_height(net: Net) -> None:
    signed_at = net.now
    net.grow()
    ahead = net.run("w4")
    height, as_of = net.agree([net.pages["w1"], net.pages["w2"], net.pages["w3"], ahead])
    assert (height, as_of) == (len(net.log) - 1, signed_at)


@pytest.mark.parametrize("attack", ["cut", "edit", "fork"])
def test_rewritten_log_is_refused_and_the_witness_recovers(net: Net, attack: str) -> None:
    if attack == "cut":
        bad = net.log[:-1]
    else:
        bad = [dict(entry) for entry in net.log]
        bad[2]["digest"] = "0" * 43
        bad = relink(bad, 2)
        if attack == "fork":
            tick = {"time": net.now.isoformat(), "party": None, "digest": None, "writers": None, "prev": wit.entry_hash(bad[-1])}
            bad.append(tick)
    signed = []
    with pytest.raises(wit.LogRewritten):
        net.run("w1", bad, sign=lambda m: signed.append(m) or b"")
    assert not signed
    net.grow()
    assert net.run("w1")["height"] == len(net.log)


def test_split_view_never_gets_two_quorums(net: Net) -> None:
    net.grow()
    real, fork = net.log, [dict(e) for e in net.log]
    fork[-1]["digest"] = "x"
    pages = [net.run("w1", real), net.run("w2", real), net.run("w3", fork), net.run("w4", fork)]
    for view in (real, fork):
        with pytest.raises(wit.WitnessError):
            net.agree(pages, view)


def test_quorum_must_be_a_majority(net: Net) -> None:
    for quorum in (0, 1, 2, 5):
        with pytest.raises(wit.WitnessError):
            net.agree(quorum=quorum)


def test_malformed_logs_are_refused(net: Net) -> None:
    def with_last(**change) -> list:
        return [*net.log[:-1], {**net.log[-1], **change}]

    other = [dict(entry) for entry in net.log]
    other[0]["digest"] = "y"
    zulu = net.log[-1]["time"].replace("+00:00", "Z")
    assert zulu.endswith("Z")
    bad = [
        [], [None], net.log[1:], relink(other, 0), with_last(prev="0" * 64), with_last(extra=1),
        with_last(time=zulu), with_last(time=net.log[-1]["time"][:-6]), with_last(time="2020-01-01T00:00:00+00:00"),
        with_last(time=(net.now + timedelta(hours=1)).isoformat()), with_last(digest=["x"]), with_last(party=7), with_last(writers="ab"),
    ]
    for log in bad:
        with pytest.raises(wit.WitnessError):
            wit.check_chain(log, net.log_id, net.now)


def test_two_copies_racing_never_sign_two_histories(net: Net) -> None:
    net.grow()
    fork = [dict(e) for e in net.log]
    fork[-1]["digest"] = "x"
    gate = threading.Barrier(2)

    class Slow(wit.MemoryStore):
        lock = threading.Lock()

        def get(self):
            position = super().get()
            gate.wait(5)  # both copies read before either writes
            return position

        def advance(self, old, new):
            with self.lock:
                return super().advance(old, new)

    store, signed, errors = Slow(), [], []
    store.position = net.stores["w1"].position

    def copy(log) -> None:
        try:
            net.run("w1", log, store=store, sign=lambda m: signed.append(m) or b"s")
        except wit.WitnessError as exc:
            errors.append(exc)

    threads = [threading.Thread(target=copy, args=(log,)) for log in (net.log, fork)]
    [t.start() for t in threads]
    [t.join(10) for t in threads]
    assert (len(signed), len(errors)) == (1, 1)


def test_position_is_saved_before_signing(net: Net) -> None:
    net.grow()

    def broken(message: bytes) -> bytes:
        raise RuntimeError("no signature")

    with pytest.raises(RuntimeError):
        net.run("w1", sign=broken)
    assert net.stores["w1"].position.height == len(net.log)
    assert net.run("w1")["height"] == len(net.log)


def test_verifier_never_silently_drops_part_of_a_witnessed_log(net: Net) -> None:
    view = [reg.entry_from_wire(e) for e in net.log]
    broken = [*view[:-1], reg.Entry(view[-1].time, None, None, None, "wrong")]
    with pytest.raises(reg.RegistryError, match="dropped"):
        net.world.backend.sync([broken], net.world.docs, as_of=net.now)


# --- the AWS wrapper, with stand-ins for AWS -------------------------------------


class ConditionFailed(Exception):
    pass


class FakeDynamo:
    exceptions = SimpleNamespace(ConditionalCheckFailedException=ConditionFailed)

    def __init__(self) -> None:
        self.items: dict[str, dict] = {}

    def get_item(self, *, TableName, Key, ConsistentRead):
        assert ConsistentRead is True
        item = self.items.get(Key["log"]["S"])
        return {"Item": item} if item else {}

    def put_item(self, *, TableName, Item, ConditionExpression, ExpressionAttributeValues=None):
        old = self.items.get(Item["log"]["S"])
        if ConditionExpression == "attribute_not_exists(height)":
            allowed = old is None
        else:
            assert ConditionExpression == "height = :height AND head = :head"
            want = ExpressionAttributeValues
            allowed = old is not None and (old["height"], old["head"]) == (want[":height"], want[":head"])
        if not allowed:
            raise ConditionFailed
        self.items[Item["log"]["S"]] = Item


@pytest.fixture
def aws():
    spec = importlib.util.spec_from_file_location("caar_witness_handler", PROTOTYPE / "aws" / "handler.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_dynamo_store_only_moves_from_the_position_it_read(aws) -> None:
    store = aws.DynamoStore(FakeDynamo(), "t", "log")
    one, two = wit.Position(1, "a"), wit.Position(2, "b")
    assert store.get() == wit.Position()
    assert store.advance(wit.Position(), one) and not store.advance(wit.Position(), two)
    assert store.advance(one, two) and not store.advance(one, wit.Position(2, "c"))
    assert store.get() == two


def test_lambda_handler_publishes_a_page_verifiers_accept(aws, net: Net, monkeypatch) -> None:
    puts, dynamo = [], FakeDynamo()

    def sign(*, KeyId, Message, MessageType, SigningAlgorithm):
        assert (KeyId, MessageType, SigningAlgorithm) == ("key", "RAW", "ML_DSA_SHAKE_256") and len(Message) <= 4096
        return {"Signature": signer(net.keys["w1"])(Message)}

    clients = {"kms": SimpleNamespace(sign=sign), "dynamodb": dynamo, "s3": SimpleNamespace(put_object=lambda **kw: puts.append(kw))}
    monkeypatch.setitem(sys.modules, "boto3", SimpleNamespace(client=clients.__getitem__))
    env = {"WITNESS_NAME": "w1", "LOG_ID": net.log_id, "LOG_URL": "https://log.invalid", "KEY_ID": "key", "TABLE": "t", "BUCKET": "b"}
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(aws, "fetch", lambda url: net.log)
    monkeypatch.setattr(aws, "datetime", SimpleNamespace(now=lambda zone: net.now))
    aws.handler({}, None)
    assert (puts[0]["Bucket"], puts[0]["Key"]) == ("b", "page.json")
    net.agree([json.loads(puts[0]["Body"]), net.pages["w2"], net.pages["w3"]])
    monkeypatch.setattr(aws, "fetch", lambda url: net.log[:-1])
    with pytest.raises(wit.LogRewritten):
        aws.handler({}, None)
    assert len(puts) == 1


def test_log_download_refuses_plain_http_and_redirects(aws) -> None:
    with pytest.raises(wit.WitnessError):
        aws.fetch("http://log.invalid")
    assert aws._NoRedirect().redirect_request(None, None, 302, "", {}, "http://x") is None
