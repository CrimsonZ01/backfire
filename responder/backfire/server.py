"""HTTP front: a signed webhook for Wazuh and a small panel for the analyst."""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.resources import files

from .alert import InvalidAlert

log = logging.getLogger("backfire")
MAX_BODY = 256 * 1024
MAX_SKEW = 300
# A real alert has a few dozen brackets. Thousands of nested ones overflow the small
# thread stack of Alpine and kill the process before Python can raise RecursionError.
MAX_BRACKETS = 500


def sign(key: bytes, timestamp: str, body: bytes) -> str:
    return hmac.new(key, timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()


def make_server(engine, address: tuple[str, int], webhook_key: bytes, operator_token: str,
                clock=time.time) -> ThreadingHTTPServer:
    if len(webhook_key) < 16 or len(operator_token) < 16:
        raise ValueError("secrets must have at least 16 characters")
    panel = files("backfire").joinpath("panel.html").read_bytes()

    class Handler(BaseHTTPRequestHandler):
        server_version, sys_version = "backfire", ""
        timeout = 15

        def log_message(self, fmt, *args):
            log.info("%s %s", self.address_string(), fmt % args)

        def _reply(self, code: int, body: object, kind: str = "application/json") -> None:
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Content-Security-Policy",
                             "default-src 'none'; style-src 'unsafe-inline'; "
                             "script-src 'unsafe-inline'; connect-src 'self'")
            self.end_headers()
            self.wfile.write(data)

        def _operator(self) -> bool:
            given = self.headers.get("X-Operator-Token", "")
            return hmac.compare_digest(given.encode(), operator_token.encode())

        def _signed(self, body: bytes) -> bool:
            stamp = self.headers.get("X-Backfire-Time", "")
            if not (stamp.isascii() and stamp.isdigit()) or abs(clock() - int(stamp)) > MAX_SKEW:
                return False
            given = self.headers.get("X-Backfire-Signature", "")
            return hmac.compare_digest(given.encode(), sign(webhook_key, stamp, body).encode())

        def do_GET(self):
            if self.path == "/":
                return self._reply(200, panel, "text/html; charset=utf-8")
            if self.path == "/health":
                return self._reply(200, {"ok": True})
            if self.path != "/api/actions":
                return self._reply(404, {"error": "not found"})
            if not self._operator():
                return self._reply(401, {"error": "operator token required"})
            self._reply(200, {"profile": engine.policy.profile, "now": clock(),
                              "actions": engine.store.timeline()})

        def do_POST(self):
            try:
                length = int(self.headers.get("Content-Length", ""))
            except ValueError:
                length = -1
            if not 0 <= length <= MAX_BODY:
                self.close_connection = True
                return self._reply(413, {"error": "bad length"})
            body = self.rfile.read(length)
            if self.path == "/alerts":
                return self._alert(body)
            parts = self.path.strip("/").split("/")
            if (len(parts) != 4 or parts[:2] != ["api", "actions"]
                    or not (parts[2].isascii() and parts[2].isdigit())
                    or parts[3] not in ("approve", "reject", "revert")):
                return self._reply(404, {"error": "not found"})
            if not self._operator():
                return self._reply(401, {"error": "operator token required"})
            done = getattr(engine, parts[3])(int(parts[2]), "operator")
            self._reply(200 if done else 409, {"ok": done})

        def _alert(self, body: bytes):
            if not self._signed(body):
                return self._reply(401, {"error": "bad signature"})
            if body.count(b"[") + body.count(b"{") > MAX_BRACKETS:
                return self._reply(400, {"error": "too many nested values"})
            try:
                accepted = engine.accept(json.loads(body))
            except (InvalidAlert, ValueError, RecursionError) as exc:
                return self._reply(400, {"error": str(exc)[:200]})
            # Answer first: Wazuh delivers alerts one by one, so a slow host must not
            # hold up the next alert.
            try:
                self._reply(200, {"actions": len(accepted)})
            finally:
                engine.execute(accepted)

    return ThreadingHTTPServer(address, Handler)
