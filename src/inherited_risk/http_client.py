"""HTTP access with an on-disk response cache, per-host rate limiting and retries.

Every response (including 404s, which are meaningful "no data" answers) is
written to ``data/cache`` so that a rerun reproduces the same results without
network access.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import random
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import requests

from . import config

log = logging.getLogger(__name__)

RETRYABLE_STATUS = {429, 500, 502, 503, 504}


class OfflineCacheMiss(RuntimeError):
    """Raised in offline mode when a request has no cached response."""


@dataclass(frozen=True)
class CachedResponse:
    """A cached HTTP result. ``data`` is None when the server answered 404."""

    status: int
    data: Any
    fetched_at: str

    @property
    def found(self) -> bool:
        return self.status == 200 and self.data is not None


class _HostRateLimiter:
    """Enforces a minimum interval between requests to the same host."""

    def __init__(self, intervals: dict[str, float]) -> None:
        self._intervals = intervals
        self._next_slot: dict[str, float] = {}
        self._lock = threading.Lock()

    def key_for(self, url: str) -> str:
        """The most specific configured ``host`` or ``host/path-prefix`` for ``url``."""
        parsed = urlparse(url)
        host = parsed.hostname or ""
        target = host + parsed.path
        prefixed = [k for k in self._intervals if "/" in k and target.startswith(k)]
        return max(prefixed, key=len) if prefixed else host

    def wait(self, key: str) -> None:
        interval = self._intervals.get(key, 0.2)
        with self._lock:
            now = time.monotonic()
            slot = max(now, self._next_slot.get(key, now))
            self._next_slot[key] = slot + interval
        delay = slot - time.monotonic()
        if delay > 0:
            time.sleep(delay)


class CachedClient:
    """GET/POST JSON client that reads from and writes to a file cache."""

    def __init__(
        self,
        cache_dir: Path = config.CACHE_DIR,
        offline: bool = False,
        session: requests.Session | None = None,
    ) -> None:
        self.cache_dir = cache_dir
        self.offline = offline
        self._session = session or requests.Session()
        self._session.headers["User-Agent"] = "inherited-risk-poc/0.1 (research)"
        self._limiter = _HostRateLimiter(config.RATE_LIMIT_SECONDS)
        self.network_calls = 0
        self.cache_hits = 0
        self._fetch_times: list[str] = []

    def collection_window(self) -> tuple[str | None, str | None]:
        """Earliest and latest fetch time of every response used in this run."""
        if not self._fetch_times:
            return None, None
        return min(self._fetch_times), max(self._fetch_times)

    def get(self, url: str, trim: Callable[[Any], Any] | None = None) -> CachedResponse:
        """GET ``url`` as JSON. ``trim`` reduces the payload before it is cached."""
        return self._request("GET", url, None, trim)

    def post(self, url: str, body: dict[str, Any]) -> CachedResponse:
        """POST ``body`` as JSON to ``url``."""
        return self._request("POST", url, body, None)

    def cache_path(self, method: str, url: str, body: dict[str, Any] | None) -> Path:
        key = json.dumps([method, url, body], sort_keys=True)
        digest = hashlib.sha256(key.encode("utf-8")).hexdigest()[:24]
        host = urlparse(url).hostname or "unknown"
        return self.cache_dir / host / f"{digest}.json"

    def _request(
        self,
        method: str,
        url: str,
        body: dict[str, Any] | None,
        trim: Callable[[Any], Any] | None,
    ) -> CachedResponse:
        path = self.cache_path(method, url, body)
        if path.exists():
            self.cache_hits += 1
            stored = json.loads(path.read_text(encoding="utf-8"))
            self._fetch_times.append(stored["fetched_at"])
            return CachedResponse(stored["status"], stored["data"], stored["fetched_at"])
        if self.offline:
            raise OfflineCacheMiss(f"No cached response for {method} {url}")

        status, data = self._fetch_with_retries(method, url, body)
        if trim is not None and data is not None:
            data = trim(data)
        fetched_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
        path.parent.mkdir(parents=True, exist_ok=True)
        record = {
            "request": {"method": method, "url": url, "body": body},
            "status": status,
            "fetched_at": fetched_at,
            "data": data,
        }
        path.write_text(json.dumps(record, indent=1, sort_keys=True), encoding="utf-8")
        self._fetch_times.append(fetched_at)
        return CachedResponse(status, data, fetched_at)

    def _fetch_with_retries(
        self, method: str, url: str, body: dict[str, Any] | None
    ) -> tuple[int, Any]:
        limit_key = self._limiter.key_for(url)
        headers = self._auth_headers(url)
        for attempt in range(1, config.MAX_RETRIES + 1):
            self._limiter.wait(limit_key)
            try:
                self.network_calls += 1
                response = self._session.request(
                    method, url, json=body, headers=headers,
                    timeout=config.REQUEST_TIMEOUT_SECONDS,
                )
            except (requests.ConnectionError, requests.Timeout) as exc:
                reason = f"{type(exc).__name__}"
                retry_after = None
            else:
                if response.status_code == 200:
                    return 200, response.json()
                if response.status_code == 404:
                    log.debug("404 for %s", url)
                    return 404, None
                rate_limited = _is_github_rate_limit(response)
                if response.status_code not in RETRYABLE_STATUS and not rate_limited:
                    response.raise_for_status()
                reason = f"HTTP {response.status_code}"
                retry_after = _parse_retry_after(response.headers.get("Retry-After"))
                if rate_limited and retry_after is None:
                    retry_after = _seconds_until_reset(response.headers.get("X-RateLimit-Reset"))

            if attempt == config.MAX_RETRIES:
                raise RuntimeError(f"Giving up on {method} {url} after {attempt} attempts ({reason})")
            delay = retry_after if retry_after is not None else _backoff(attempt)
            log.warning("%s for %s; retry %d in %.1fs", reason, url, attempt, delay)
            time.sleep(delay)
        raise AssertionError("unreachable")

    @staticmethod
    def _auth_headers(url: str) -> dict[str, str]:
        """Bearer token for api.github.com when GITHUB_TOKEN is set; nothing otherwise."""
        token = os.environ.get(config.GITHUB_TOKEN_ENV)
        if token and urlparse(url).hostname == "api.github.com":
            return {"Authorization": f"Bearer {token}"}
        return {}


def _is_github_rate_limit(response: requests.Response) -> bool:
    """GitHub signals an exhausted rate limit with 403 and zero remaining requests."""
    return response.status_code == 403 and response.headers.get("X-RateLimit-Remaining") == "0"


def _seconds_until_reset(value: str | None) -> float | None:
    """Wait until GitHub's X-RateLimit-Reset epoch time, capped at 60 seconds."""
    try:
        return min(max(float(value) - time.time(), 0.0) + 1.0, 60.0) if value else None
    except ValueError:
        return None


def _backoff(attempt: int) -> float:
    """Exponential backoff with jitter: about 1s, 2s, 4s, 8s ..."""
    return (2 ** (attempt - 1)) * (0.75 + random.random() / 2)


def _parse_retry_after(value: str | None) -> float | None:
    if not value:
        return None
    try:
        return min(float(value), 60.0)
    except ValueError:
        return None


def parallel_map(func: Callable[[Any], Any], items: list[Any]) -> list[Any]:
    """Apply ``func`` to ``items`` with a small thread pool, preserving order.

    The per-host rate limiter still applies, so this only overlaps network
    latency; it does not increase the request rate beyond the configured limit.
    """
    with ThreadPoolExecutor(max_workers=config.MAX_WORKERS) as pool:
        return list(pool.map(func, items))
