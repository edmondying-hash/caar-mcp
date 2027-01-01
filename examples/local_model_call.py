"""Attested function calls chosen by a real model on an OpenAI-compatible server.

    MODEL_URL=http://127.0.0.1:8000/v1 PYTHONPATH=src python examples/local_model_call.py

The model only sees tool definitions that matched the signed digests, and it
only picks a function and arguments. The caller key signs that choice and the
function server verifies it. Two altered uses of the same signed call are then
sent: one with changed arguments and one exact replay. Both must be refused
without running the function. Keys are generated here and never written out.

Optional: MODEL_API_KEY, MODEL_NAME (default: the first model listed).
"""

from __future__ import annotations

import copy
import json
import os
import urllib.request
from datetime import datetime, timedelta, timezone
from typing import Any

from caar_mcp import (
    FunctionCaller,
    FunctionRegistry,
    FunctionVerifier,
    TrustAnchor,
    generate_private_key,
    issue_function_capcert,
    public_key_b64u,
    verify_tool_list,
)
from caar_mcp.functions import function_http_server, post_function_call

BASE = os.environ.get("MODEL_URL", "http://127.0.0.1:8000/v1").rstrip("/")
BALANCES = {"acct-100": "1280.00", "acct-200": "75.50"}
runs: list[str] = []


def ledger_balance(account: str) -> str:
    """Posted balance for a demo account."""
    runs.append(account)
    return BALANCES.get(account, "0.00")


def api(path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
    headers = {"Content-Type": "application/json"}
    if os.environ.get("MODEL_API_KEY"):
        headers["Authorization"] = f"Bearer {os.environ['MODEL_API_KEY']}"
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(BASE + path, data=data, headers=headers)
    with urllib.request.urlopen(request, timeout=120) as response:
        return json.load(response)


def chat(model: str, messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> dict[str, Any]:
    body = {"model": model, "messages": messages, "tools": tools, "temperature": 0, "max_tokens": 2048}
    return api("/chat/completions", body)["choices"][0]["message"]


def expect_refused(label: str, url: str, request: dict[str, Any], code: str) -> None:
    before = len(runs)
    status, body = post_function_call(url, request)
    if status == 200 or body.get("ok") is True or len(runs) != before:
        raise SystemExit(f"{label}: NOT refused: {body}")
    if code not in json.dumps(body):
        raise SystemExit(f"{label}: refused for another reason: {body}")
    print(f"{label}: refused ({code}), function did not run")


def main() -> None:
    now = datetime.now(timezone.utc)
    registry = FunctionRegistry()
    registry.attested_function(
        "ledger.read",
        name="ledger_balance",
        description="Posted balance for a demo account.",
        parameters={
            "type": "object",
            "properties": {"account": {"type": "string"}},
            "required": ["account"],
            "additionalProperties": False,
        },
    )(ledger_balance)

    issuer, server_key, caller_key = (generate_private_key() for _ in range(3))
    anchor = TrustAnchor(issuer_id="caar-root-demo", public_key=issuer.public_key(), epoch=1)

    def cert(subject: str, key: Any, role: str) -> dict[str, Any]:
        return issue_function_capcert(
            registry,
            subject_id=subject,
            subject_public_key=public_key_b64u(key),
            role=role,
            issuer_private_key=issuer,
            issuer_id=anchor.issuer_id,
            epoch=anchor.epoch,
            not_before=now - timedelta(seconds=1),
            expires_at=now + timedelta(hours=1),
        )

    server_cert = cert("ledger-server", server_key, "server")
    caller = FunctionCaller(
        private_key=caller_key,
        capcert=cert("ledger-client", caller_key, "caller"),
        anchor=anchor,
        server_capcert=server_cert,
    )
    verifier = FunctionVerifier(
        registry=registry, anchor=anchor, server_private_key=server_key, server_capcert=server_cert
    )

    tools = registry.expose(server_cert, anchor=anchor, format="openai", now=now)
    verify_tool_list(tools, server_cert, registry=registry, anchor=anchor, now=now)

    model = os.environ.get("MODEL_NAME") or api("/models")["data"][0]["id"]
    messages: list[dict[str, Any]] = [{"role": "user", "content": "What is the balance of account acct-100?"}]
    reply = chat(model, messages, tools)
    calls = reply.get("tool_calls") or []
    if len(calls) != 1:
        raise SystemExit(f"expected one tool call from the model, got: {reply}")
    print(f"model chose: {calls[0]['function']['name']} {calls[0]['function']['arguments']}")

    signed = caller.sign_model_call(calls[0], scopes=["ledger.read"])
    with function_http_server(verifier) as url:
        tampered = copy.deepcopy(signed)
        tampered["arguments"] = {"account": "acct-200"}
        expect_refused("changed arguments", url, tampered, "args_digest_mismatch")

        status, response = post_function_call(url, signed)
        if status != 200 or response.get("ok") is not True:
            raise SystemExit(f"signed call was refused: {response}")
        receipt = caller.verify_response(response, request=signed)
        print(f"signed call: ran, result {response['result']}, receipt {receipt['receipt_id']} verified")

        expect_refused("replayed call", url, signed, "replay")

    messages += [
        {"role": "assistant", "content": reply.get("content") or "", "tool_calls": calls},
        {"role": "tool", "tool_call_id": calls[0]["id"], "content": str(response["result"])},
    ]
    print(f"model answer: {chat(model, messages, tools).get('content')}")
    if runs != ["acct-100"]:
        raise SystemExit(f"function ran an unexpected number of times: {runs}")


if __name__ == "__main__":
    main()
