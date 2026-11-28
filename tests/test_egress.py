"""Per-host token bucket, concurrency caps, and 429/503 backoff on the gated client."""
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
import os
import time
import unittest

import httpx

import lab
from app.egress import EgressLimiter, parse_retry_after
from app.exchange import Client
from tests.fakes import MemoryStore


ORIGIN = "http://app.test/"


class RetryOrigin:
    def __init__(self):
        self.urls = []
        self.statuses = []

    def transport(self):
        return httpx.MockTransport(self.handle)

    def handle(self, request):
        self.urls.append(str(request.url))
        if self.statuses:
            status, headers = self.statuses.pop(0)
            return httpx.Response(status, headers=headers, content=b"wait")
        return httpx.Response(200, text="ok", headers={"X-Charter-Run": "ok"})


class EgressLimiterTests(unittest.TestCase):
    def test_token_bucket_throttles(self):
        clock = {"now": 0.0}
        slept = []
        limiter = EgressLimiter(1, 1, 0, 4, 2, 0, 0, monotonic_fn=lambda: clock["now"],
                                sleep_fn=slept.append, random_fn=lambda _a, _b: 0)
        with limiter.slot(ORIGIN):
            pass
        clock["now"] = 0.25
        with limiter.slot(ORIGIN):
            pass
        self.assertTrue(slept)
        self.assertAlmostEqual(slept[0], 0.75, places=5)

    def test_jitter_is_applied_between_requests(self):
        slept = []
        limiter = EgressLimiter(0, 0, 0.2, 4, 2, 0, 0, monotonic_fn=lambda: 0,
                                sleep_fn=slept.append, random_fn=lambda _a, b: b)
        with limiter.slot(ORIGIN):
            pass
        self.assertEqual(slept, [0.2])

    def test_concurrency_caps_hold(self):
        limiter = EgressLimiter(0, 0, 0, 2, 1, 0, 0, sleep_fn=lambda _seconds: None)
        barrier = []

        def worker():
            with limiter.slot(ORIGIN):
                barrier.append("in")
                time.sleep(0.05)
                barrier.append("out")

        threads = [Thread(target=worker) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(limiter.peak(ORIGIN), 1)
        self.assertLessEqual(limiter.peak(), 2)

    def test_retry_after_header_is_honored(self):
        slept = []
        limiter = EgressLimiter(0, 0, 0, 4, 2, 3, 0.5, sleep_fn=slept.append,
                                random_fn=lambda _a, _b: 0)
        delay = limiter.wait_retry(0, "2.5")
        self.assertEqual(delay, 2.5)
        self.assertEqual(slept, [2.5])
        when = datetime.now(timezone.utc) + timedelta(seconds=4)
        parsed = parse_retry_after(format_datetime(when), now=datetime.now(timezone.utc), cap=60)
        self.assertGreater(parsed, 0)
        self.assertLessEqual(parsed, 4.5)

    def test_exponential_backoff_without_header(self):
        limiter = EgressLimiter(0, 0, 0, 4, 2, 3, 0.5, sleep_fn=lambda _seconds: None)
        self.assertEqual(limiter.retry_delay(0), 0.5)
        self.assertEqual(limiter.retry_delay(1), 1.0)
        self.assertEqual(limiter.retry_delay(2), 2.0)
        self.assertTrue(limiter.should_retry(429, 0))
        self.assertTrue(limiter.should_retry(503, 1))
        self.assertFalse(limiter.should_retry(503, 3))
        self.assertFalse(limiter.should_retry(404, 0))

    def test_from_env_defaults_are_polite(self):
        names = ("CHARTER_EGRESS", "CHARTER_EGRESS_RATE", "CHARTER_EGRESS_BURST",
                 "CHARTER_EGRESS_JITTER", "CHARTER_EGRESS_CONCURRENCY",
                 "CHARTER_EGRESS_HOST_CONCURRENCY", "CHARTER_EGRESS_RETRIES",
                 "CHARTER_EGRESS_BACKOFF")
        previous = {name: os.environ.get(name) for name in names}
        for name in names:
            os.environ.pop(name, None)
        try:
            limiter = EgressLimiter.from_env()
        finally:
            for name, value in previous.items():
                if value is None:
                    os.environ.pop(name, None)
                else:
                    os.environ[name] = value
        self.assertEqual((limiter.rate, limiter.burst, limiter.jitter), (2.0, 4.0, 0.1))
        self.assertEqual((limiter.retries, limiter.backoff), (3, 0.5))


class EgressClientTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        lab.approve(self.folder, "test-fixture", target=ORIGIN)
        self.previous = os.environ.get("CHARTER_OPEN")
        os.environ["CHARTER_OPEN"] = "0"
        self.addCleanup(self._restore)
        self.store = MemoryStore()
        self.origin = RetryOrigin()

    def _restore(self):
        if self.previous is None:
            os.environ.pop("CHARTER_OPEN", None)
        else:
            os.environ["CHARTER_OPEN"] = self.previous

    def test_429_and_503_retry_and_honor_retry_after(self):
        slept = []
        limiter = EgressLimiter(0, 0, 0, 4, 2, 3, 0.5, sleep_fn=slept.append,
                                random_fn=lambda _a, _b: 0)
        self.origin.statuses = [
            (429, {"Retry-After": "1.25", "X-Charter-Run": "a"}),
            (503, {"X-Charter-Run": "b"}),
        ]
        client = Client(root=self.folder / "approved", charter={"allow": [ORIGIN], "deny": []},
                        store=self.store, transport=self.origin.transport(), target=ORIGIN,
                        limiter=limiter, dial=False)
        self.addCleanup(client.close)
        exchange = client.send("GET", ORIGIN)
        self.assertEqual(exchange.status, 200)
        self.assertEqual(len(self.origin.urls), 3)
        self.assertEqual(slept[0], 1.25)
        self.assertEqual(slept[1], 1.0)


if __name__ == "__main__":
    unittest.main()
