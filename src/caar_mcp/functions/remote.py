"""A minimal remote boundary for enterprise functions.

``FunctionVerifier.handle_request`` is the boundary: one JSON object in, one
JSON object out. ``function_http_server`` and ``function_asgi_app`` are the
same function behind stdlib HTTP and an ASGI callable. Neither is a model
client and neither terminates TLS. The hop signature is what authenticates
the caller to this process.
"""

from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from caar_mcp.errors import CaarError, Malformed
from caar_mcp.functions.dispatch import FUNCTIONS_VERSION, FunctionVerifier

MAX_HTTP_BODY = 1_048_576
CALL_PATH = "/call"
MANIFEST_PATH = "/manifest"


def boundary_error(code: str, message: str) -> dict[str, Any]:
    return {
        "v": FUNCTIONS_VERSION,
        "ok": False,
        "caar_code": code,
        "message": message,
    }


@contextmanager
def function_http_server(
    verifier: FunctionVerifier,
    host: str = "127.0.0.1",
    port: int = 0,
) -> Iterator[str]:
    """Serve ``POST /call`` and ``GET /manifest`` on localhost. Yields the call URL."""
    if not isinstance(verifier, FunctionVerifier):
        raise Malformed("verifier must be a FunctionVerifier")
    httpd = _make_server(verifier, host, port)
    thread = threading.Thread(
        target=httpd.serve_forever,
        name="caar-functions-http",
        daemon=True,
    )
    thread.start()
    bound_host, bound_port = httpd.server_address[:2]
    url = f"http://{bound_host}:{bound_port}{CALL_PATH}"
    try:
        _wait_until_listening(str(bound_host), int(bound_port))
        yield url
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=2)


def function_asgi_app(verifier: FunctionVerifier) -> Any:
    """ASGI application with the same ``POST /call`` contract as the HTTP server."""
    if not isinstance(verifier, FunctionVerifier):
        raise Malformed("verifier must be a FunctionVerifier")

    async def app(scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            return
        if scope.get("method") == "GET" and scope.get("path") == MANIFEST_PATH:
            await _asgi_send(send, *_manifest_response(verifier))
            return
        if scope.get("method") != "POST" or scope.get("path") != CALL_PATH:
            await _asgi_send(send, 404, boundary_error("malformed", "function boundary path is /call"))
            return
        raw = b""
        while True:
            message = await receive()
            msg_type = message.get("type")
            if msg_type == "http.disconnect":
                return
            if msg_type != "http.request":
                continue
            raw += message.get("body", b"")
            if len(raw) > MAX_HTTP_BODY:
                await _asgi_send(send, 400, boundary_error("malformed", "request body is too large"))
                return
            if not message.get("more_body", False):
                break
        outcome, status = _outcome(verifier, raw)
        await _asgi_send(send, status, outcome)

    return app


def post_function_call(
    url: str,
    request: dict[str, Any],
    *,
    timeout: float = 5.0,
) -> tuple[int, dict[str, Any]]:
    """POST a signed call. Returns ``(http_status, body)`` for both 200 and 400."""
    raw = json.dumps(request).encode("utf-8")
    http_request = urllib.request.Request(
        url,
        data=raw,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(http_request, timeout=timeout) as response:
            status = response.status
            payload = response.read()
    except urllib.error.HTTPError as exc:
        status = exc.code
        payload = exc.read()
    try:
        body = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise Malformed("function boundary did not return JSON") from exc
    if not isinstance(body, dict):
        raise Malformed("function boundary did not return an object")
    return status, body


def service_manifest_url(call_url: str) -> str:
    """``GET /manifest`` URL for a ``function_http_server`` call URL."""
    suffix = CALL_PATH
    if not isinstance(call_url, str) or not call_url.endswith(suffix):
        raise Malformed("function call URL must end with /call")
    return call_url[: -len(suffix)] + MANIFEST_PATH


def get_manifest(url: str, *, timeout: float = 5.0) -> tuple[int, dict[str, Any]]:
    """GET a published tool manifest. Returns ``(http_status, body)``."""
    http_request = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(http_request, timeout=timeout) as response:
            status = response.status
            payload = response.read()
    except urllib.error.HTTPError as exc:
        status = exc.code
        payload = exc.read()
    try:
        body = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise Malformed("function boundary did not return JSON") from exc
    if not isinstance(body, dict):
        raise Malformed("function boundary did not return an object")
    return status, body


def _manifest_response(verifier: FunctionVerifier) -> tuple[int, dict[str, Any]]:
    try:
        manifest = verifier.published_manifest(refresh_if_expired=True)
    except CaarError as exc:
        return 503, boundary_error(exc.code, str(exc))
    if manifest is None:
        return 404, boundary_error("malformed", "no tool manifest has been published")
    return 200, manifest


def _outcome(verifier: FunctionVerifier, raw: bytes) -> tuple[dict[str, Any], int]:
    if len(raw) > MAX_HTTP_BODY:
        return boundary_error("malformed", "request body is too large"), 400
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return boundary_error("malformed", "request body is not JSON"), 400
    if not isinstance(payload, dict):
        return boundary_error("malformed", "request body must be a JSON object"), 400
    outcome = verifier.handle_request(payload)
    status = 200 if outcome.get("ok") is True else 400
    return outcome, status


def _make_server(verifier: FunctionVerifier, host: str, port: int) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self) -> None:  # noqa: N802
            if self.path.split("?", 1)[0] != MANIFEST_PATH:
                _send(self, 404, boundary_error("malformed", "function boundary path is /manifest"))
                return
            status, body = _manifest_response(verifier)
            _send(self, status, body)

        def do_POST(self) -> None:  # noqa: N802
            if self.path.split("?", 1)[0] != CALL_PATH:
                _send(self, 404, boundary_error("malformed", "function boundary path is /call"))
                return
            try:
                length = int(self.headers.get("Content-Length", ""))
            except ValueError:
                _send(self, 400, boundary_error("malformed", "Content-Length is required"))
                return
            if length < 0 or length > MAX_HTTP_BODY:
                _send(self, 400, boundary_error("malformed", "request body is too large"))
                return
            outcome, status = _outcome(verifier, self.rfile.read(length))
            _send(self, status, outcome)

        def log_message(self, fmt: str, *args: object) -> None:
            return

    httpd = ThreadingHTTPServer((host, port), Handler)
    httpd.daemon_threads = True
    return httpd


def _send(handler: BaseHTTPRequestHandler, status: int, body: dict[str, Any]) -> None:
    raw = json.dumps(body).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(raw)))
    handler.end_headers()
    handler.wfile.write(raw)


async def _asgi_send(send: Any, status: int, body: dict[str, Any]) -> None:
    raw = json.dumps(body).encode("utf-8")
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(raw)).encode("ascii")),
            ],
        }
    )
    await send({"type": "http.response.body", "body": raw})


def _wait_until_listening(host: str, port: int) -> None:
    """Return once POST /call is answered. A raw connect can succeed before accept runs."""
    deadline = time.monotonic() + 2
    url = f"http://{host}:{port}{CALL_PATH}"
    while time.monotonic() < deadline:
        try:
            _status, body = post_function_call(url, {}, timeout=0.5)
        except (urllib.error.URLError, TimeoutError, OSError, Malformed):
            time.sleep(0.01)
            continue
        if body.get("caar_code") == "malformed":
            return
    raise RuntimeError("function HTTP server did not start listening")
