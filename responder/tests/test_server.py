import http.client
import importlib.machinery
import importlib.util
import inspect
import json
import os
import re
import socket
import tempfile
import threading
import time
import unittest

from backfire import policy, store
from backfire.server import make_server, sign
from helpers import ROOT, alert, engine

KEY, TOKEN = b"k" * 32, "t" * 32


class Server(unittest.TestCase):
    def setUp(self):
        self.engine, _ = engine()
        self.server = make_server(self.engine, ("127.0.0.1", 0), KEY, TOKEN)
        threading.Thread(target=self.server.serve_forever, args=(0.02,), daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def ask(self, method, path, body=b"", headers=None):
        c = http.client.HTTPConnection(*self.server.server_address, timeout=5)
        try:
            c.request(method, path, body, headers or {})
            r = c.getresponse()
            return r.status, r.read(), r.headers
        finally:
            c.close()

    def post_alert(self, body, stamp=None, key=KEY):
        stamp = str(int(time.time()) if stamp is None else stamp)
        return self.ask("POST", "/alerts", body, {
            "X-Backfire-Time": stamp, "X-Backfire-Signature": sign(key, stamp, body)})[0]

    def wait_calls(self, count):
        limit = time.time() + 5
        while len(self.engine.executor.calls) < count and time.time() < limit:
            time.sleep(0.01)
        self.assertEqual(len(self.engine.executor.calls), count)

    def test_signed_alert_acts(self):
        self.assertEqual(self.post_alert(json.dumps(alert("100200")).encode()), 200)
        self.wait_calls(1)

    def test_a_slow_host_does_not_hold_up_wazuh(self):
        release, original = threading.Event(), self.engine.executor.apply

        def slow(action):
            release.wait(5)
            original(action)
        self.engine.executor.apply = slow
        began = time.time()
        self.assertEqual(self.post_alert(json.dumps(alert("100200")).encode()), 200)
        self.assertLess(time.time() - began, 2)
        self.assertEqual(self.engine.executor.calls, [])
        release.set()
        self.wait_calls(1)

    def test_forged_stale_or_unsigned_alerts_do_nothing(self):
        body = json.dumps(alert("100200")).encode()
        self.assertEqual(self.post_alert(body, key=b"x" * 32), 401)
        self.assertEqual(self.post_alert(body, stamp=int(time.time()) - 301), 401)
        self.assertEqual(self.ask("POST", "/alerts", body)[0], 401)
        self.assertEqual(self.ask("POST", "/alerts", body, {
            "X-Backfire-Time": "²", "X-Backfire-Signature": "a"})[0], 401)
        self.assertEqual(self.engine.executor.calls, [])

    def test_bad_bodies(self):
        for body in (b"", b"{", b"[]", b"\xff", b"[" * 100_000):
            self.assertEqual(self.post_alert(body), 400, body[:10])
        # The deepest nesting that is still parsed must not hurt either.
        deep = b'{"a":' * 499 + b"[]" + b"}" * 499
        self.assertEqual(self.post_alert(deep), 400)
        self.assertEqual(self.post_alert(json.dumps(alert("100200")).encode()), 200)

    def test_panel_api_needs_the_token(self):
        self.engine.handle(alert("100210"))
        for method, path in (("GET", "/api/actions"), ("POST", "/api/actions/2/approve")):
            self.assertEqual(self.ask(method, path)[0], 401)
            self.assertEqual(self.ask(method, path, headers={"X-Operator-Token": "no"})[0], 401)
        good = {"X-Operator-Token": TOKEN}
        self.assertEqual(self.ask("POST", "/api/actions/2/approve", headers=good)[0], 200)
        self.assertEqual(self.ask("POST", "/api/actions/2/approve", headers=good)[0], 409)
        for path in ("/api/actions/2/handle", "/api/actions/x/approve"):
            self.assertEqual(self.ask("POST", path, headers=good)[0], 404)

    def raw(self, request):
        with socket.create_connection(self.server.server_address, timeout=5) as s:
            s.sendall(request)
            return int(s.makefile("rb").readline().split()[1])

    def test_requests_no_client_library_would_send(self):
        head = b"Host: x\r\nX-Operator-Token: " + TOKEN.encode() + b"\r\nContent-Length: "
        self.assertEqual(self.raw("POST /api/actions/²/approve HTTP/1.1\r\n".encode()
                                  + head + b"0\r\n\r\n"), 404)
        for length in (b"262145", b"-1", b"abc"):
            self.assertEqual(self.raw(b"POST /alerts HTTP/1.1\r\n" + head + length + b"\r\n\r\n"), 413)

    def test_only_the_files_of_the_panel_are_served(self):
        for path, kind in (("/", "text/html"), ("/app.css", "text/css"),
                           ("/app.js", "text/javascript"), ("/text.js", "text/javascript"),
                           ("/icon.svg", "image/svg+xml")):
            status, body, headers = self.ask("GET", path)
            self.assertEqual((status, headers["Content-Type"].split(";")[0]), (200, kind))
            self.assertTrue(body)
        for path in ("/index.html", "/web/app.js", "/app.js/", "/../server.py", "/%2e%2e/server.py"):
            self.assertEqual(self.ask("GET", path)[0], 404, path)

    def test_panel_never_builds_html_from_data(self):
        script = self.ask("GET", "/app.js")[1].decode()
        for danger in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "Function("):
            self.assertNotIn(danger, script)
        _, page, headers = self.ask("GET", "/")
        self.assertIn("default-src 'none'", headers["Content-Security-Policy"])
        self.assertNotIn("unsafe", headers["Content-Security-Policy"])
        # That policy blocks inline code, so the page would stop working without a word.
        self.assertNotRegex(page.decode(), r"<script(?![^>]* src=)|<style|\sstyle=|\son\w+=")

    def test_the_panel_has_words_for_everything_the_engine_says(self):
        script, page, text = (self.ask("GET", path)[1].decode() for path in ("/app.js", "/", "/text.js"))
        words = json.loads(text.split("=", 1)[1].rstrip(";\n"))
        reasons = re.findall(r'(?:AUTO|APPROVAL|DENY), "([^"]+)"', inspect.getsource(policy))
        self.assertGreater(len(reasons), 5)
        states = {*store._OPEN, store.REVERTED, store.FAILED, store.DENIED, store.REJECTED}
        for language in words.values():
            self.assertLessEqual({*reasons, store._BY_ITSELF}, set(language["reasons"]))
            self.assertLessEqual(states, set(language["states"]))
            self.assertEqual(set(language["techniques"]), set(policy._HARDENED))
            self.assertEqual(set(language["kinds"]), set(policy.Policy().ttl))
        for technique in policy._HARDENED:
            self.assertIn(f"{technique}: \"T", script)
        for kind in policy.Policy().ttl:
            self.assertIn(f'id="i-{kind}"', page)

    def test_both_languages_of_the_panel_say_the_same(self):
        script, page, text = (self.ask("GET", path)[1].decode() for path in ("/app.js", "/", "/text.js"))
        words = json.loads(text.split("=", 1)[1].rstrip(";\n"))

        def outline(value):
            if isinstance(value, dict):
                return {key: outline(inner) for key, inner in value.items()}
            if isinstance(value, list):
                return [outline(inner) for inner in value]
            self.assertTrue(value.strip())
            return sorted(re.findall(r"\{\w+\}", value))
        self.assertEqual(outline(words["en"]), outline(words["es"]))
        # Every word the page asks for exists, and nothing is left written in the page itself.
        asked = {*re.findall(r'data-(?:t|label)="(\w+)"', page), *re.findall(r"\bL\.(\w+)", script)}
        self.assertLessEqual(asked, set(words["en"]))
        self.assertNotRegex(script.split("*/", 1)[-1], r'"[^"\n]*[áéíóúñ¿¡][^"\n]*"')

    def test_wazuh_integration_is_accepted(self):
        path = str(ROOT / "lab/docker/integrations/custom-backfire")
        loader = importlib.machinery.SourceFileLoader("custom_backfire", path)
        module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
        loader.exec_module(module)
        with tempfile.NamedTemporaryFile("w", delete=False, suffix=".json") as f:
            json.dump(alert("100200"), f)
        self.addCleanup(os.unlink, f.name)
        url = "http://127.0.0.1:%d/alerts" % self.server.server_address[1]
        self.assertEqual(module.main(["custom-backfire", f.name, KEY.decode(), url]), 0)
        self.wait_calls(1)

    def test_weak_secrets_are_refused(self):
        with self.assertRaises(ValueError):
            make_server(self.engine, ("127.0.0.1", 0), b"short", TOKEN)
