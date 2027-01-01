"""AWS Lambda wrapper for ``witness.py``. Runs on a schedule and has no URL."""

from __future__ import annotations

import json
import os
import urllib.request
from datetime import datetime, timezone
from typing import Any

import witness

MAX_LOG_BYTES = 5_000_000


class DynamoStore:
    def __init__(self, client: Any, table: str, log_id: str) -> None:
        self._client, self._table, self._key = client, table, {"log": {"S": log_id}}

    def get(self) -> witness.Position:
        item = self._client.get_item(TableName=self._table, Key=self._key, ConsistentRead=True).get("Item")
        return witness.Position(int(item["height"]["N"]), item["head"]["S"]) if item else witness.Position()

    def advance(self, old: witness.Position, new: witness.Position) -> bool:
        item = {**self._key, "height": {"N": str(new.height)}, "head": {"S": new.head}}
        if old.height == 0:
            rule: dict[str, Any] = {"ConditionExpression": "attribute_not_exists(height)"}
        else:
            rule = {
                "ConditionExpression": "height = :height AND head = :head",
                "ExpressionAttributeValues": {":height": {"N": str(old.height)}, ":head": {"S": old.head}},
            }
        try:
            self._client.put_item(TableName=self._table, Item=item, **rule)
        except self._client.exceptions.ConditionalCheckFailedException:
            return False
        return True


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None  # a redirect becomes an error, so it cannot lead to plain http


def fetch(url: str) -> list[Any]:
    if not url.startswith("https://"):
        raise witness.WitnessError("LOG_URL must be https")
    with urllib.request.build_opener(_NoRedirect).open(url, timeout=15) as response:
        raw = response.read(MAX_LOG_BYTES + 1)
    if len(raw) > MAX_LOG_BYTES:
        raise witness.WitnessError("log is too large for this prototype")
    return [json.loads(line) for line in raw.splitlines() if line.strip()]


def handler(event: Any, context: Any) -> dict[str, Any]:
    import boto3  # provided by the Lambda runtime

    env, kms = os.environ, boto3.client("kms")

    def sign(message: bytes) -> bytes:
        out = kms.sign(KeyId=env["KEY_ID"], Message=message, MessageType="RAW", SigningAlgorithm="ML_DSA_SHAKE_256")
        return out["Signature"]

    page = witness.run_once(
        name=env["WITNESS_NAME"], log_id=env["LOG_ID"], entries=fetch(env["LOG_URL"]),
        store=DynamoStore(boto3.client("dynamodb"), env["TABLE"], env["LOG_ID"]), sign=sign, now=datetime.now(timezone.utc),
    )
    boto3.client("s3").put_object(
        Bucket=env["BUCKET"], Key="page.json", Body=json.dumps(page).encode(), ContentType="application/json", CacheControl="no-store",
    )
    return {"height": page["height"], "time": page["time"]}
