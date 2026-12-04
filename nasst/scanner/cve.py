"""Known-vulnerability lookup against the NVD (National Vulnerability Database).

nmap reports a CPE name for each service it identifies. When that CPE carries a
version number, the NVD API returns the CVEs recorded against that exact
product version. Answers are cached in the database for a week.
"""
from __future__ import annotations

import json
import re
import time
from datetime import timedelta
from urllib.parse import unquote

import requests

from ..db import now_str, parse_time, utcnow

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CACHE_DAYS = 7
MAX_LOOKUPS_PER_SCAN = 10
COMPONENT_RE = re.compile(r"^[a-z0-9._+-]+$")


def cpe22_to_23(cpe: str) -> str | None:
    """cpe:/a:apache:http_server:2.4.49 -> cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"""
    if not cpe.startswith("cpe:/"):
        return None
    parts = [unquote(part).lower() for part in cpe[5:].split(":")]
    if len(parts) < 4 or parts[0] not in ("a", "o", "h"):
        return None
    part, vendor, product, version = parts[:4]
    if not version or version in ("-", "*"):
        return None
    if not all(COMPONENT_RE.match(value) for value in (vendor, product, version)):
        return None
    version = version.replace("+", "\\+")
    return f"cpe:2.3:{part}:{vendor}:{product}:{version}:*:*:*:*:*:*:*"


def severity_from_score(score: float | None) -> str:
    if score is None:
        return "medium"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


def _score(metrics: dict) -> float | None:
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        primary = [entry for entry in entries if entry.get("type") == "Primary"] or entries
        if primary:
            try:
                return float(primary[0]["cvssData"]["baseScore"])
            except (KeyError, TypeError, ValueError):
                continue
    return None


def parse_nvd(payload: dict) -> list[dict]:
    items = []
    for wrapper in payload.get("vulnerabilities", []):
        cve = wrapper.get("cve", {})
        if cve.get("vulnStatus") == "Rejected" or not cve.get("id"):
            continue
        summary = next((d.get("value", "") for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
        score = _score(cve.get("metrics", {}))
        items.append({
            "id": cve["id"],
            "cvss": score,
            "severity": severity_from_score(score),
            "summary": " ".join(summary.split())[:400],
            "published": (cve.get("published") or "")[:10],
        })
    items.sort(key=lambda item: item["published"], reverse=True)     # newest first...
    items.sort(key=lambda item: item["cvss"] or 0, reverse=True)      # ...within each score
    return items


class CveClient:
    """One instance per scan; keeps count of lookups and remembers failures."""

    def __init__(self, config, conn):
        self.conn = conn
        self.api_key = config.get("NVD_API_KEY") or ""
        self.enabled = bool(config.get("CVE_LOOKUP"))
        self.delay = 0.7 if self.api_key else 6.5   # NVD rate limits
        self.lookups = 0
        self.failed = ""
        self.skipped = 0
        self._last_request = 0.0

    def _cached(self, cpe: str):
        row = self.conn.execute("SELECT fetched_at, data FROM cve_cache WHERE cpe = ?", (cpe,)).fetchone()
        if not row:
            return None
        fetched = parse_time(row["fetched_at"])
        if fetched is None or utcnow() - fetched > timedelta(days=CACHE_DAYS):
            return None
        try:
            return json.loads(row["data"])
        except ValueError:
            return None

    def lookup(self, cpe22: str) -> list[dict] | None:
        """Return CVEs for a CPE, or None when no answer is available."""
        if not self.enabled:
            return None
        cpe = cpe22_to_23(cpe22)
        if cpe is None:
            return None
        cached = self._cached(cpe)
        if cached is not None:
            return cached
        if self.failed:
            return None
        if self.lookups >= MAX_LOOKUPS_PER_SCAN:
            self.skipped += 1
            return None

        wait = self.delay - (time.monotonic() - self._last_request)
        if self._last_request and wait > 0:
            time.sleep(wait)
        self.lookups += 1
        self._last_request = time.monotonic()
        headers = {"User-Agent": "NASST-Scanner/2.0"}
        if self.api_key:
            headers["apiKey"] = self.api_key
        try:
            response = requests.get(NVD_URL, params={"cpeName": cpe}, headers=headers, timeout=20)
            if response.status_code == 404:
                items = []
            else:
                response.raise_for_status()
                items = parse_nvd(response.json())
        except (requests.RequestException, ValueError) as exc:
            self.failed = type(exc).__name__
            return None
        self.conn.execute(
            "INSERT INTO cve_cache (cpe, fetched_at, data) VALUES (?, ?, ?) "
            "ON CONFLICT(cpe) DO UPDATE SET fetched_at = excluded.fetched_at, data = excluded.data",
            (cpe, now_str(), json.dumps(items)),
        )
        self.conn.commit()
        return items

    def status(self) -> dict:
        if not self.enabled:
            return {"state": "off", "message": "CVE lookup is turned off (CVE_LOOKUP=false)."}
        if self.failed:
            return {"state": "unavailable",
                    "message": "The NVD service could not be reached, so known-CVE matching was skipped "
                               "for some services. Check the server's internet access and run the scan again."}
        if self.skipped:
            return {"state": "partial",
                    "message": f"CVE lookup was limited to {MAX_LOOKUPS_PER_SCAN} services per scan; "
                               f"{self.skipped} more were not checked."}
        return {"state": "ok", "message": ""}
