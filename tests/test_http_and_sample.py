import pytest

from inherited_risk.config import SamplingRule
from inherited_risk.http_client import CachedClient, OfflineCacheMiss
from inherited_risk.sample import classify_domain


class _FakeResponse:
    def __init__(self, status_code: int, payload=None):
        self.status_code = status_code
        self._payload = payload
        self.headers = {}

    def json(self):
        return self._payload


class _FakeSession:
    def __init__(self, responses):
        self.headers = {}
        self.calls = 0
        self._responses = list(responses)

    def request(self, method, url, json=None, headers=None, timeout=None):
        self.calls += 1
        return self._responses.pop(0)


def test_responses_including_404_are_cached_and_replayed_offline(tmp_path):
    session = _FakeSession([_FakeResponse(200, {"a": 1}), _FakeResponse(404)])
    online = CachedClient(cache_dir=tmp_path, session=session)
    assert online.get("https://api.example/x").data == {"a": 1}
    assert online.get("https://api.example/missing").found is False

    offline = CachedClient(cache_dir=tmp_path, offline=True, session=_FakeSession([]))
    assert offline.get("https://api.example/x").data == {"a": 1}
    replayed_404 = offline.get("https://api.example/missing")
    assert replayed_404.status == 404 and not replayed_404.found
    assert session.calls == 2


def test_offline_mode_refuses_uncached_requests(tmp_path):
    client = CachedClient(cache_dir=tmp_path, offline=True, session=_FakeSession([]))
    with pytest.raises(OfflineCacheMiss):
        client.get("https://api.example/never-fetched")


def test_post_body_is_part_of_the_cache_key(tmp_path):
    client = CachedClient(cache_dir=tmp_path, session=_FakeSession([]))
    first = client.cache_path("POST", "https://api.example/q", {"v": 1})
    second = client.cache_path("POST", "https://api.example/q", {"v": 2})
    assert first != second


def test_domain_is_first_matching_rule_in_priority_order():
    domains = SamplingRule().domains
    ml_and_data = ["Topic :: Scientific/Engineering :: Artificial Intelligence",
                   "Topic :: Scientific/Engineering :: Mathematics"]
    assert classify_domain(ml_and_data, domains) == "ml"
    assert classify_domain(["Topic :: Software Development :: Testing"], domains) == "devtools"
    assert classify_domain(["Environment :: Console"], domains) is None
