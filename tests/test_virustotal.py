from datetime import datetime, timedelta
from pathlib import Path

import pytest
import requests

from pyhunter.detection.engine import analyze
from pyhunter.enrichment.virustotal import VirusTotalClient, VirusTotalError, enrich_alerts
from pyhunter.models import Alert

NOW = datetime(2026, 11, 28, 12, 0, 0)


class FakeResponse:
    """A stand-in for a real HTTP response."""
    def __init__(self, status_code=200, payload=None):
        self.status_code = status_code
        self._payload = payload or {}

    def json(self):
        return self._payload


def vt_payload(malicious=7):
    return {"data": {"attributes": {
        "last_analysis_stats": {"malicious": malicious, "suspicious": 1, "harmless": 60, "undetected": 20},
        "country": "RU", "as_owner": "Example Hosting"}}}


class FakeInternet:
    """Records every call so tests can check how often VirusTotal was really asked."""
    def __init__(self, response=None, error=None):
        self.calls = []
        self.response = response or FakeResponse(200, vt_payload())
        self.error = error

    def __call__(self, url, headers=None, timeout=None):
        self.calls.append((url, headers))
        if self.error:
            raise self.error
        return self.response


def make_client(tmp_path, internet=None, **kwargs):
    kwargs.setdefault("api_key", "test-key")
    return VirusTotalClient(cache_path=str(tmp_path / "vt.json"),
                            http_get=internet or FakeInternet(),
                            sleep=lambda s: None, now=lambda: NOW, **kwargs)


def test_private_ip_is_never_sent_to_virustotal(tmp_path):
    internet = FakeInternet()
    record = make_client(tmp_path, internet).lookup("192.168.56.10")
    assert record["status"] == "private"
    assert internet.calls == []


def test_public_ip_is_looked_up_and_parsed(tmp_path):
    internet = FakeInternet()
    record = make_client(tmp_path, internet).lookup("8.8.8.8")
    assert record["status"] == "ok" and record["source"] == "virustotal"
    assert record["malicious"] == 7 and record["country"] == "RU"
    url, headers = internet.calls[0]
    assert url.endswith("/ip_addresses/8.8.8.8")
    assert headers == {"x-apikey": "test-key"}


def test_second_lookup_comes_from_the_cache(tmp_path):
    internet = FakeInternet()
    client = make_client(tmp_path, internet)
    client.lookup("8.8.8.8")
    second = client.lookup("8.8.8.8")
    assert len(internet.calls) == 1
    assert second["source"] == "cache" and second["malicious"] == 7


def test_cache_survives_a_restart(tmp_path):
    make_client(tmp_path, FakeInternet()).lookup("8.8.8.8")
    internet = FakeInternet()
    again = make_client(tmp_path, internet).lookup("8.8.8.8")   # a brand-new client
    assert internet.calls == [] and again["source"] == "cache"


def test_offline_mode_never_calls_the_internet(tmp_path):
    internet = FakeInternet()
    record = make_client(tmp_path, internet, offline=True).lookup("8.8.8.8")
    assert record["status"] == "offline_no_data"
    assert internet.calls == []


def test_offline_mode_still_uses_the_cache(tmp_path):
    make_client(tmp_path, FakeInternet()).lookup("8.8.8.8")           # fill the cache online
    internet = FakeInternet()
    record = make_client(tmp_path, internet, offline=True).lookup("8.8.8.8")
    assert record["status"] == "ok" and record["source"] == "cache"
    assert internet.calls == []


def test_missing_api_key_behaves_like_offline(tmp_path):
    internet = FakeInternet()
    record = make_client(tmp_path, internet, api_key=None).lookup("8.8.8.8")
    assert record["status"] == "no_api_key"
    assert internet.calls == []


def test_not_found_is_cached(tmp_path):
    internet = FakeInternet(FakeResponse(404))
    client = make_client(tmp_path, internet)
    assert client.lookup("8.8.8.8")["status"] == "not_found"
    client.lookup("8.8.8.8")
    assert len(internet.calls) == 1


def test_invalid_key_raises_a_clear_error(tmp_path):
    with pytest.raises(VirusTotalError):
        make_client(tmp_path, FakeInternet(FakeResponse(401))).lookup("8.8.8.8")


def test_rate_limit_and_network_errors_are_not_cached(tmp_path):
    limited = make_client(tmp_path, FakeInternet(FakeResponse(429)))
    assert limited.lookup("8.8.8.8")["status"] == "rate_limited"
    broken = make_client(tmp_path, FakeInternet(error=requests.ConnectionError("no network")))
    assert broken.lookup("1.1.1.1")["status"] == "error"
    assert not Path(tmp_path / "vt.json").exists()       # nothing bad was saved


def test_real_calls_wait_to_respect_the_rate_limit(tmp_path):
    waits = []
    client = VirusTotalClient(api_key="k", cache_path=str(tmp_path / "vt.json"),
                              http_get=FakeInternet(), sleep=waits.append,
                              clock=lambda: 100.0, now=lambda: NOW)    # the clock never moves
    client.lookup("8.8.8.8")
    client.lookup("1.1.1.1")
    assert waits == [15.0]       # no wait before the first call, a full 15 s before the second


def test_expired_cache_entry_is_refreshed(tmp_path):
    internet = FakeInternet()
    client = make_client(tmp_path, internet)
    client.lookup("8.8.8.8")
    later = VirusTotalClient(api_key="k", cache_path=str(tmp_path / "vt.json"), http_get=internet,
                             sleep=lambda s: None, now=lambda: NOW + timedelta(days=8))
    later.lookup("8.8.8.8")
    assert len(internet.calls) == 2                      # 8 days is older than the 7-day limit


def test_each_distinct_ip_is_looked_up_once(tmp_path):
    internet = FakeInternet()
    client = make_client(tmp_path, internet)
    t = NOW
    alerts = [Alert("a", "high", "T1", "8.8.8.8", t, t, 1),
              Alert("b", "high", "T1", "8.8.8.8", t, t, 1),
              Alert("c", "low", "T2", "9.9.9.9", t, t, 1)]
    enrich_alerts(alerts, client)
    assert len(internet.calls) == 2                      # 3 alerts, only 2 different IPs
    assert alerts[0].reputation["malicious"] == 7
    assert alerts[1].reputation is alerts[0].reputation


@pytest.mark.skipif(not Path("samples/demo/attack.pcap").exists(), reason="demo data not generated")
def test_lab_addresses_are_reported_as_private(tmp_path):
    _, alerts = analyze("rules", pcap="samples/demo/attack.pcap", authlog="samples/demo/auth_attack.log")
    internet = FakeInternet()
    enrich_alerts(alerts, make_client(tmp_path, internet))
    assert {a.reputation["status"] for a in alerts} == {"private"}
    assert internet.calls == []