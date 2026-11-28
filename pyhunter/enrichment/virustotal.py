import ipaddress
import json
import os
import time
from datetime import datetime, timedelta
from pathlib import Path

import requests

VT_URL = "https://www.virustotal.com/api/v3/ip_addresses/{ip}"


class VirusTotalError(Exception):
    """Raised when VirusTotal rejects our request in a way we cannot recover from (bad API key)."""


class VirusTotalClient:
    """Look up IP reputation on VirusTotal, with a local cache and an offline mode.

    Order of work for every IP:
      1. non-public address? -> answer locally, never ask VirusTotal
      2. already in cache? -> answer from the cache (no internet, no quota used)
      3. offline / no key? -> say "no data"
      4. otherwise         -> wait if needed (rate limit), ask VirusTotal, save the answer
    """

    def __init__(self, api_key=None, cache_path="cache/vt_cache.json", offline=False,
                 ttl_hours=168, min_interval=15.0,
                 http_get=None, sleep=time.sleep, clock=time.monotonic, now=datetime.now):
        self.api_key = api_key
        self.cache_path = Path(cache_path)
        self.offline = offline
        self.ttl = timedelta(hours=ttl_hours)      # how long a cached answer stays fresh (7 days)
        self.min_interval = min_interval           # seconds between real calls (4 per minute = 15 s)
        # These four are "plug-in points" so tests can replace the internet, the clock and sleep
        self._http_get = http_get or requests.get
        self._sleep = sleep
        self._clock = clock
        self._now = now
        self._last_call = None                     # when we last really called VirusTotal
        self.cache = self._load_cache()

    # ---------- cache ----------
    def _load_cache(self):
        try:
            return json.loads(self.cache_path.read_text(encoding="utf-8"))
        except (FileNotFoundError, json.JSONDecodeError):
            return {}                              # no file yet, or a damaged file: start empty

    def _save_cache(self):
        self.cache_path.parent.mkdir(parents=True, exist_ok=True)   # create cache/ if needed
        self.cache_path.write_text(json.dumps(self.cache, indent=2), encoding="utf-8")

    def _is_fresh(self, record):
        checked = datetime.fromisoformat(record["checked_at"])
        return self._now() - checked < self.ttl

    # ---------- helpers ----------
    def _record(self, ip, status, **extra):
        """Build one result record. Every status has the same fields, so reports stay simple."""
        record = {"ip": ip, "status": status, "malicious": 0, "suspicious": 0,
                  "harmless": 0, "undetected": 0, "country": None, "as_owner": None,
                  "checked_at": self._now().isoformat(timespec="seconds"), "source": "none"}
        record.update(extra)
        return record

    def _respect_rate_limit(self):
        """Free plan = 4 requests per minute, so wait until 'min_interval' seconds have passed."""
        if self._last_call is not None:
            elapsed = self._clock() - self._last_call
            if elapsed < self.min_interval:
                self._sleep(self.min_interval - elapsed)
        self._last_call = self._clock()

    # ---------- the main method ----------
    def lookup(self, ip):
        # 1. Only PUBLIC addresses exist for VirusTotal. Private/lab addresses (192.168.x.x, 10.x.x.x,
        #    172.16-31.x.x), loopback, link-local and documentation ranges are answered locally.
        try:
            if not ipaddress.ip_address(ip).is_global:
                return self._record(ip, "private", source="local")
        except ValueError:
            return self._record(ip, "invalid", source="local")

        # 2. Cache: offline mode accepts any cached answer, online mode only fresh ones
        cached = self.cache.get(ip)
        if cached and (self.offline or self._is_fresh(cached)):
            return {**cached, "source": "cache"}

        # 3. Cannot ask VirusTotal
        if self.offline:
            return self._record(ip, "offline_no_data", source="local")
        if not self.api_key:
            return self._record(ip, "no_api_key", source="local")

        # 4. Ask VirusTotal (politely)
        self._respect_rate_limit()
        try:
            response = self._http_get(VT_URL.format(ip=ip), headers={"x-apikey": self.api_key}, timeout=10)
        except requests.RequestException as error:
            return self._record(ip, "error", source="virustotal", error=str(error))   # not cached

        if response.status_code == 200:
            attrs = response.json()["data"]["attributes"]
            stats = attrs.get("last_analysis_stats", {})
            record = self._record(
                ip, "ok", source="virustotal",
                malicious=stats.get("malicious", 0), suspicious=stats.get("suspicious", 0),
                harmless=stats.get("harmless", 0), undetected=stats.get("undetected", 0),
                country=attrs.get("country"), as_owner=attrs.get("as_owner"))
        elif response.status_code == 404:
            record = self._record(ip, "not_found", source="virustotal")      # VirusTotal never saw it
        elif response.status_code == 401:
            raise VirusTotalError("VirusTotal rejected the API key (HTTP 401). Check VT_API_KEY.")
        elif response.status_code == 429:
            return self._record(ip, "rate_limited", source="virustotal")     # not cached
        else:
            return self._record(ip, "error", source="virustotal",
                                error=f"HTTP {response.status_code}")        # not cached

        self.cache[ip] = record          # remember good answers (ok / not_found) for next time
        self._save_cache()
        return record


def enrich_alerts(alerts, client):
    """Attach the VirusTotal answer to every Alert. Each distinct IP is looked up only once."""
    answers = {}
    for alert in alerts:
        if alert.src_ip not in answers:
            answers[alert.src_ip] = client.lookup(alert.src_ip)
        alert.reputation = answers[alert.src_ip]
    return alerts


def client_from_environment(offline=False, cache_path="cache/vt_cache.json"):
    """Build a client that reads the API key from the VT_API_KEY environment variable."""
    return VirusTotalClient(api_key=os.environ.get("VT_API_KEY"), cache_path=cache_path, offline=offline)