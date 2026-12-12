"""Threat-intel providers. API keys are read from environment variables, never hard-coded."""
import base64
import json
import os
import urllib.error
import urllib.parse
import urllib.request

TIMEOUT = 15


class ProviderError(Exception):
    pass


def _get_json(url: str, headers: dict) -> dict:
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return {}
        if e.code == 429:
            raise ProviderError("rate limit reached (HTTP 429), use --delay")
        raise ProviderError(f"HTTP {e.code}")
    except urllib.error.URLError as e:
        raise ProviderError(f"network error: {e.reason}")


class VirusTotal:
    name = "virustotal"
    supports = {"ip", "domain", "url", "md5", "sha1", "sha256"}

    def __init__(self, api_key: str):
        self.key = api_key

    def lookup(self, value: str, ioc_type: str) -> dict:
        if ioc_type == "ip":
            path = f"ip_addresses/{value}"
        elif ioc_type == "domain":
            path = f"domains/{value}"
        elif ioc_type == "url":
            path = "urls/" + base64.urlsafe_b64encode(value.encode()).decode().strip("=")
        else:
            path = f"files/{value}"
        data = _get_json(f"https://www.virustotal.com/api/v3/{path}", {"x-apikey": self.key})
        attrs = data.get("data", {}).get("attributes")
        if not attrs:
            return {"vt_found": False}
        stats = attrs.get("last_analysis_stats", {})
        return {
            "vt_found": True,
            "vt_malicious": stats.get("malicious", 0),
            "vt_suspicious": stats.get("suspicious", 0),
            "vt_harmless": stats.get("harmless", 0),
            "vt_reputation": attrs.get("reputation"),
            "country": attrs.get("country", ""),
            "as_owner": attrs.get("as_owner", ""),
        }


class AbuseIPDB:
    name = "abuseipdb"
    supports = {"ip"}

    def __init__(self, api_key: str):
        self.key = api_key

    def lookup(self, value: str, ioc_type: str) -> dict:
        q = urllib.parse.urlencode({"ipAddress": value, "maxAgeInDays": 90})
        data = _get_json(f"https://api.abuseipdb.com/api/v2/check?{q}",
                         {"Key": self.key, "Accept": "application/json"})
        d = data.get("data")
        if not d:
            return {}
        return {
            "abuse_score": d.get("abuseConfidenceScore", 0),
            "abuse_reports": d.get("totalReports", 0),
            "country": d.get("countryCode") or "",
            "isp": d.get("isp") or "",
            "usage_type": d.get("usageType") or "",
        }


class Mock:
    """OFFLINE DEMO provider. Returns deterministic FAKE data so you can try the tool without API keys."""
    name = "mock"
    supports = {"ip", "domain", "url", "md5", "sha1", "sha256"}

    def lookup(self, value: str, ioc_type: str) -> dict:
        n = sum(ord(c) for c in value)
        out = {"vt_found": True, "vt_malicious": n % 40, "vt_suspicious": n % 5,
               "vt_harmless": 60 - n % 40, "vt_reputation": -(n % 30), "country": "ZZ", "as_owner": "MOCK-DATA"}
        if ioc_type == "ip":
            out.update({"abuse_score": n % 101, "abuse_reports": n % 200, "isp": "MOCK-DATA"})
        return out


def build_providers(mock: bool):
    if mock:
        return [Mock()]
    providers = []
    if os.getenv("VT_API_KEY"):
        providers.append(VirusTotal(os.environ["VT_API_KEY"]))
    if os.getenv("ABUSEIPDB_API_KEY"):
        providers.append(AbuseIPDB(os.environ["ABUSEIPDB_API_KEY"]))
    return providers
