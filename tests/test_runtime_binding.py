"""The binding document names the runtime line its bytecode hash belongs to."""

from __future__ import annotations

import asyncio
import copy

import pytest
from mcp import Client

from caar_mcp.binding import BINDING_RUNTIME, tool_binding_digest, tool_binding_material
from caar_mcp.errors import ManifestSignatureInvalid, ToolPoisoned
from caar_mcp.functions.manifest import binding_digest_from_commitment, verify_tool_manifest
from tests.conftest import Harness, ledger_balance, resign

SCHEMA = {
    "type": "object",
    "properties": {"account": {"type": "string"}},
    "required": ["account"],
    "additionalProperties": False,
}
DESCRIPTION = "Posted balance for a demo account."


def test_binding_material_and_commitment_agree_on_runtime() -> None:
    material = tool_binding_material(
        name="ledger_balance",
        description=DESCRIPTION,
        input_schema=SCHEMA,
        fn=ledger_balance,
    )
    assert material["runtime"] == BINDING_RUNTIME
    digest = tool_binding_digest(
        name="ledger_balance",
        description=DESCRIPTION,
        input_schema=SCHEMA,
        fn=ledger_balance,
    )
    assert digest == binding_digest_from_commitment(
        name="ledger_balance",
        description=DESCRIPTION,
        input_schema=SCHEMA,
        code_sha256=material["code_sha256"],
        bytecode_sha256=material["bytecode_sha256"],
        consts_sha256=material["consts_sha256"],
        runtime=BINDING_RUNTIME,
    )


def test_different_runtime_and_legacy_commitment_do_not_match() -> None:
    material = tool_binding_material(
        name="ledger_balance",
        description=DESCRIPTION,
        input_schema=SCHEMA,
        fn=ledger_balance,
    )
    common = {
        "name": "ledger_balance",
        "description": DESCRIPTION,
        "input_schema": SCHEMA,
        "code_sha256": material["code_sha256"],
        "bytecode_sha256": material["bytecode_sha256"],
        "consts_sha256": material["consts_sha256"],
    }
    with_runtime = binding_digest_from_commitment(**common, runtime=BINDING_RUNTIME)
    other_runtime = binding_digest_from_commitment(**common, runtime="cpython-99.0")
    legacy = binding_digest_from_commitment(**common)
    assert len({with_runtime, other_runtime, legacy}) == 3


def test_manifest_entry_carries_runtime_and_a_different_runtime_is_refused() -> None:
    harness = Harness()

    async def body():
        async with Client(harness.server) as client:
            result = await harness.client_mw.list_tools(client)
        return result.meta["caar"]["manifest"]

    manifest = asyncio.run(body())
    entry = manifest["tools"][0]
    assert entry["runtime"] == BINDING_RUNTIME
    assert entry["binding_digest"] == binding_digest_from_commitment(
        name=entry["name"],
        description=entry["description"],
        input_schema=entry["input_schema"],
        code_sha256=entry["code_sha256"],
        bytecode_sha256=entry["bytecode_sha256"],
        consts_sha256=entry["consts_sha256"],
        runtime=BINDING_RUNTIME,
    )

    tampered = copy.deepcopy(manifest)
    tampered["tools"][0]["runtime"] = "cpython-99.0"
    with pytest.raises(ManifestSignatureInvalid):
        verify_tool_manifest(tampered, anchor=harness.anchor, now=harness.clock())

    resigned = resign(tampered, harness.server_key, "signature")
    with pytest.raises(ToolPoisoned):
        verify_tool_manifest(resigned, anchor=harness.anchor, now=harness.clock())
