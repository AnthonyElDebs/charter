"""Polite egress over the gated client: token bucket, jitter, concurrency, backoff."""
from collections import defaultdict
from contextlib import contextmanager
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import os
import random
import threading
from time import monotonic, sleep
from urllib.parse import urlsplit


RETRY_STATUSES = {429, 503}


def _int(name, default):
    try:
        value = int(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default
    return value if value >= 0 else default


def _float(name, default):
    try:
        value = float(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default
    return value if value >= 0 else default


def _flag(name, default=True):
    raw = os.environ.get(name)
    if raw is None or str(raw).strip() == "":
        return default
    return str(raw).strip().lower() in {"1", "true", "yes", "on"}


def host_key(url):
    parts = urlsplit(url if isinstance(url, str) else "")
    host = (parts.hostname or "").lower()
    port = parts.port or (443 if parts.scheme == "https" else 80)
    return f"{host}:{port}" if host else ""


def parse_retry_after(value, *, now=None, cap=60.0):
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    try:
        seconds = float(text)
        return min(cap, max(0.0, seconds))
    except ValueError:
        pass
    try:
        when = parsedate_to_datetime(text)
    except (TypeError, ValueError, OverflowError, IndexError):
        return None
    if when is None:
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    stamp = now if now is not None else datetime.now(timezone.utc)
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=timezone.utc)
    return min(cap, max(0.0, (when - stamp).total_seconds()))


class _Bucket:
    def __init__(self, burst):
        self.tokens = float(burst)
        self.updated = None


class EgressLimiter:
    """Per-host token bucket, jitter, and concurrency caps around one outbound hop."""

    def __init__(self, rate, burst, jitter, concurrency, host_concurrency, retries, backoff,
                 *, max_wait=60.0, monotonic_fn=None, sleep_fn=None, random_fn=None, now_fn=None):
        self.rate = max(0.0, float(rate))
        self.burst = max(0.0, float(burst))
        if self.burst == 0 and self.rate > 0:
            self.burst = 1.0
        self.jitter = max(0.0, float(jitter))
        self.retries = max(0, int(retries))
        self.backoff = max(0.0, float(backoff))
        self.max_wait = max(0.0, float(max_wait))
        self._monotonic = monotonic_fn or monotonic
        self._sleep = sleep_fn or sleep
        self._random = random_fn or random.uniform
        self._now = now_fn
        self._lock = threading.Lock()
        self._buckets = {}
        self._global = threading.BoundedSemaphore(max(1, int(concurrency)))
        self._host_limit = max(1, int(host_concurrency))
        self._hosts = defaultdict(lambda: threading.BoundedSemaphore(self._host_limit))
        self._inflight = 0
        self._host_inflight = defaultdict(int)
        self._peak = 0
        self._host_peak = defaultdict(int)

    @classmethod
    def from_env(cls):
        if not _flag("CHARTER_EGRESS", True):
            return cls.quiet()
        return cls(_float("CHARTER_EGRESS_RATE", 2), _float("CHARTER_EGRESS_BURST", 4),
                   _float("CHARTER_EGRESS_JITTER", 0.1), _int("CHARTER_EGRESS_CONCURRENCY", 4),
                   _int("CHARTER_EGRESS_HOST_CONCURRENCY", 2), _int("CHARTER_EGRESS_RETRIES", 3),
                   _float("CHARTER_EGRESS_BACKOFF", 0.5), max_wait=_float("CHARTER_EGRESS_MAX_WAIT", 60))

    @classmethod
    def quiet(cls):
        return cls(0, 0, 0, 32, 32, 0, 0, max_wait=0, monotonic_fn=lambda: 0,
                   sleep_fn=lambda _seconds: None, random_fn=lambda _a, _b: 0)

    def should_retry(self, status, attempt):
        return int(status or 0) in RETRY_STATUSES and attempt < self.retries

    def retry_delay(self, attempt, retry_after=None, *, now=None):
        header = parse_retry_after(retry_after, now=now if now is not None else (self._now() if self._now else None),
                                   cap=self.max_wait)
        if header is not None:
            return header
        delay = self.backoff * (2 ** max(0, int(attempt)))
        return min(self.max_wait, delay)

    def wait_retry(self, attempt, retry_after=None, *, now=None):
        delay = self.retry_delay(attempt, retry_after, now=now)
        if delay > 0:
            self._sleep(delay)
        return delay

    def _refill(self, bucket):
        now = self._monotonic()
        if bucket.updated is None:
            bucket.updated = now
            return
        if self.rate <= 0:
            bucket.tokens = max(bucket.tokens, 1.0)
            bucket.updated = now
            return
        elapsed = max(0.0, now - bucket.updated)
        bucket.tokens += elapsed * self.rate
        if self.burst > 0:
            bucket.tokens = min(self.burst, bucket.tokens)
        bucket.updated = now

    def _wait_token(self, host):
        if self.rate <= 0:
            return
        with self._lock:
            bucket = self._buckets.setdefault(host, _Bucket(self.burst if self.burst > 0 else 1.0))
            self._refill(bucket)
            if bucket.tokens >= 1:
                bucket.tokens -= 1
                return
            missing = 1 - bucket.tokens
            wait = missing / self.rate if self.rate else 0
        if wait > 0:
            self._sleep(wait)
        with self._lock:
            self._refill(bucket)
            bucket.tokens = max(bucket.tokens, 1.0)
            bucket.tokens -= 1

    def _jitter(self):
        if self.jitter <= 0:
            return
        self._sleep(self._random(0.0, self.jitter))

    @contextmanager
    def slot(self, url):
        host = host_key(url) or "unknown"
        self._wait_token(host)
        self._jitter()
        self._global.acquire()
        try:
            gate = self._hosts[host]
            gate.acquire()
            try:
                with self._lock:
                    self._inflight += 1
                    self._host_inflight[host] += 1
                    self._peak = max(self._peak, self._inflight)
                    self._host_peak[host] = max(self._host_peak[host], self._host_inflight[host])
                yield
            finally:
                with self._lock:
                    self._inflight -= 1
                    self._host_inflight[host] -= 1
                gate.release()
        finally:
            self._global.release()

    def peak(self, url=None):
        with self._lock:
            if url is None:
                return self._peak
            return self._host_peak.get(host_key(url), 0)
