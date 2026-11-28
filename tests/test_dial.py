"""Dial-time charter re-check: DNS pin, out-of-scope resolution, and redirect gate."""
from pathlib import Path
from tempfile import TemporaryDirectory
import os
import unittest

import httpx

import lab
from app.capture import Gate
from app.dial import check_address, pin_destination, pin_upstream, select_pin, swap_host
from app.egress import EgressLimiter
from app.exchange import Client
from charter import Refused
from tests.fakes import MemoryStore
from mitmproxy.test import tflow
from mitmproxy import http


ORIGIN = "http://app.test/"


def allow_only(url):
    def enforce(candidate):
        host = httpx.URL(candidate).host
        allowed = httpx.URL(url).host
        if host != allowed:
            if host == "denied.test" or host.startswith("198.51.100."):
                raise Refused("matched a deny rule")
            raise Refused("no matching allow rule")
    return enforce


class ScriptedOrigin:
    def __init__(self):
        self.urls = []
        self.hosts = []
        self.steps = []

    def transport(self):
        return httpx.MockTransport(self.handle)

    def handle(self, request):
        self.urls.append(str(request.url))
        self.hosts.append(request.url.host)
        path = request.url.path or "/"
        if self.steps:
            status, headers, body = self.steps.pop(0)
            return httpx.Response(status, headers=headers, content=body)
        if path == "/go":
            location = request.url.params.get("next") or "/in"
            return httpx.Response(302, headers={"Location": location, "X-Charter-Run": "r1"})
        if path in {"/in", "/next"}:
            return httpx.Response(200, text="ok", headers={"X-Charter-Run": "r2"})
        return httpx.Response(200, text="ok", headers={"X-Charter-Run": "r0"})


class DialUnitTests(unittest.TestCase):
    def test_out_of_scope_resolution_is_refused(self):
        enforce = allow_only(ORIGIN)
        with self.assertRaises(Refused) as raised:
            select_pin(ORIGIN, ["169.254.169.254"], enforce)
        self.assertIn("outside the signed charter", str(raised.exception))

    def test_denied_address_is_refused(self):
        enforce = allow_only(ORIGIN)
        with self.assertRaises(Refused):
            check_address(enforce, ORIGIN, "198.51.100.9")

    def test_in_scope_hostname_pins_its_address(self):
        pin = select_pin(ORIGIN, ["192.0.2.10"], allow_only(ORIGIN))
        self.assertEqual(pin, "192.0.2.10")
        self.assertEqual(swap_host(ORIGIN + "path", "192.0.2.10"), "http://192.0.2.10/path")

    def test_pin_destination_uses_the_resolver(self):
        seen = []

        def resolve(host, port):
            seen.append((host, port))
            return ["192.0.2.10"]

        pin = pin_destination(ORIGIN, enforce=allow_only(ORIGIN), resolve=resolve)
        self.assertEqual(pin, "192.0.2.10")
        self.assertEqual(seen, [("app.test", 80)])

    def test_loopback_rebinding_is_refused_unless_the_host_is_loopback(self):
        with self.assertRaises(Refused):
            pin_upstream("app.test", 80, resolve=lambda host, port: ["127.0.0.1"])
        pin = pin_upstream("127.0.0.1", 80, resolve=lambda host, port: ["127.0.0.1"])
        self.assertEqual(pin, "127.0.0.1")


class DialClientTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        lab.approve(self.folder, "test-fixture", target=ORIGIN)
        self.previous = os.environ.get("CHARTER_OPEN")
        os.environ["CHARTER_OPEN"] = "0"
        self.addCleanup(self._restore)
        self.store = MemoryStore()
        self.origin = ScriptedOrigin()

    def _restore(self):
        if self.previous is None:
            os.environ.pop("CHARTER_OPEN", None)
        else:
            os.environ["CHARTER_OPEN"] = self.previous

    def _client(self, resolver, **kwargs):
        options = {"root": self.folder / "approved", "charter": {"allow": [ORIGIN], "deny": []},
                   "store": self.store, "transport": self.origin.transport(), "campaign_id": "c",
                   "target": ORIGIN, "resolver": resolver, "rewrite_pin": True,
                   "limiter": EgressLimiter.quiet(), "dial": True}
        options.update(kwargs)
        client = Client(**options)
        self.addCleanup(client.close)
        return client

    def test_hostname_that_resolves_out_of_scope_is_refused_at_dial_time(self):
        client = self._client(lambda host, port: ["169.254.169.254"])
        exchange = client.send("GET", ORIGIN)
        self.assertTrue(exchange.blocked)
        self.assertIn("outside the signed charter", exchange.reason)
        self.assertEqual(self.origin.urls, [])

    def test_pinned_address_is_the_one_dialed(self):
        client = self._client(lambda host, port: ["192.0.2.10"])
        exchange = client.send("GET", ORIGIN + "next")
        self.assertFalse(exchange.blocked)
        self.assertEqual(self.origin.hosts, ["192.0.2.10"])
        self.assertEqual(client.pinner.dialed, [("app.test", "192.0.2.10", None)])
        self.assertEqual(exchange.status, 200)

    def test_out_of_scope_redirect_is_refused_while_in_scope_is_followed(self):
        resolver = lambda host, port: ["192.0.2.10"]
        client = self._client(resolver)
        refused = client.send("GET", ORIGIN + "go?next=http://evil.example/steal")
        self.assertEqual(refused.status, 302)
        self.assertEqual(refused.headers.get("location"), "http://evil.example/steal")
        self.assertEqual(len(self.origin.urls), 1)
        self.assertIn("/go", self.origin.urls[0])
        self.assertNotIn("evil.example", self.origin.hosts)
        followed = client.send("GET", ORIGIN + "go?next=/next")
        self.assertEqual(followed.status, 200)
        self.assertTrue(any(url.endswith("/next") for url in self.origin.urls))


class CapturePinTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        lab.approve(self.folder, "test-fixture", target=ORIGIN)
        self.gate = Gate(self.folder / "approved")
        self.previous = os.environ.get("CHARTER_OPEN")
        os.environ["CHARTER_OPEN"] = "0"
        self.addCleanup(self._restore)

    def _restore(self):
        if self.previous is None:
            os.environ.pop("CHARTER_OPEN", None)
        else:
            os.environ["CHARTER_OPEN"] = self.previous

    def _approved(self, address):
        from unittest.mock import patch
        flow = tflow.tflow()
        flow.request = http.Request.make("GET", ORIGIN, headers={"Host": "app.test"})
        with patch("app.capture.storage.begin", return_value="demo-id"):
            self.gate.requestheaders(flow)
        class Server:
            def __init__(self, addr):
                self.address = addr
                self.error = None

        class Data:
            pass

        data = Data()
        data.client = flow.client_conn
        data.server = Server(address)
        self.gate.server_connect(data)
        return data

    def test_out_of_scope_resolution_is_refused_at_proxy_dial(self):
        self.gate.resolve = lambda host, port: ["169.254.169.254"]
        data = self._approved(("app.test", 80))
        self.assertEqual(data.server.error, "Unapproved upstream connection")

    def test_proxy_pins_the_resolved_address(self):
        self.gate.resolve = lambda host, port: ["192.0.2.10"]
        data = self._approved(("app.test", 80))
        self.assertIsNone(data.server.error)
        self.assertEqual(data.server.address, ("192.0.2.10", 80))


if __name__ == "__main__":
    unittest.main()
