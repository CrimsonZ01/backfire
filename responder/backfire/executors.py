"""How an approved action reaches the domain controller."""
from __future__ import annotations

import base64
import json
import ssl
import urllib.error
import urllib.request


class DryRun:
    """Records what would happen. Used by the tests and by --dry-run."""

    def __init__(self):
        self.calls: list[tuple[str, str, str]] = []

    def apply(self, action: dict) -> None:
        self.calls.append(("apply", action["kind"], action["target"]))

    def revert(self, action: dict) -> None:
        self.calls.append(("revert", action["kind"], action["target"]))


class Wazuh:
    """Runs lab/windows/backfire-ar on the agent through the Wazuh API.

    The responder never holds domain credentials; the agent already runs as
    SYSTEM on the host and re-checks the protected accounts by SID.
    """

    def __init__(self, url: str, user: str, password: str, ca_file: str | None = None,
                 verify: bool = True, timeout: float = 10):
        self.url, self.timeout = url.rstrip("/"), timeout
        self._basic = base64.b64encode(f"{user}:{password}".encode()).decode()
        self._tls = ssl.create_default_context(cafile=ca_file)
        if not verify:  # the lab's Wazuh API ships a self-signed certificate
            self._tls.check_hostname = False
            self._tls.verify_mode = ssl.CERT_NONE

    def _call(self, method: str, path: str, auth: str, body: dict | None = None) -> dict:
        request = urllib.request.Request(
            self.url + path, method=method,
            data=None if body is None else json.dumps(body).encode(),
            headers={"Authorization": auth, "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(request, timeout=self.timeout, context=self._tls) as r:
                return json.load(r)
        except urllib.error.HTTPError as exc:
            raise RuntimeError(f"Wazuh API {exc.code}: {exc.read(200)!r}") from exc

    def _send(self, action: dict, verb: str) -> None:
        token = self._call("POST", "/security/user/authenticate",
                           "Basic " + self._basic)["data"]["token"]
        reply = self._call(
            "PUT", f"/active-response?agents_list={action['agent_id']}", "Bearer " + token,
            {"command": "!backfire-ar.cmd",
             "arguments": [verb, action["kind"], action["target"], str(action["id"])]})
        if reply.get("data", {}).get("total_affected_items") != 1:
            raise RuntimeError(f"agent did not take the order: {json.dumps(reply)[:200]}")

    def apply(self, action: dict) -> None:
        self._send(action, "apply")

    def revert(self, action: dict) -> None:
        self._send(action, "revert")
