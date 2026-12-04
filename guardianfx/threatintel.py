"""Threat intelligence from free, no-key public sources.

The CISA Known Exploited Vulnerabilities catalogue is a public JSON feed of
vulnerabilities with confirmed in-the-wild exploitation. GuardianFX caches it,
shows how old the cache is, and never presents an offline cache as live data.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from pathlib import Path

from .util import atomic_write_json, now_iso, read_json

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


class ThreatIntel:
    def __init__(self, cache_path: Path, url: str = KEV_URL) -> None:
        self.cache_path = Path(cache_path)
        self.url = url

    def status(self) -> dict:
        cache = read_json(self.cache_path, None)
        if not isinstance(cache, dict):
            return {"available": False, "entries": 0, "fetchedAt": None, "source": self.url,
                    "message": "No threat feed has been synced yet. Sync while online; the feed is free and needs no key."}
        return {
            "available": True,
            "entries": len(cache.get("vulnerabilities", [])),
            "fetchedAt": cache.get("fetchedAt"),
            "catalogVersion": cache.get("catalogVersion"),
            "source": cache.get("source", self.url),
            "message": "CISA Known Exploited Vulnerabilities catalogue (cached copy).",
        }

    def sync(self, timeout: float = 60.0) -> dict:
        request = urllib.request.Request(self.url, headers={"User-Agent": "EchoCraft-GuardianFX/1.0"})
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                raw = response.read()
        except urllib.error.URLError as exc:
            raise RuntimeError(
                f"Could not reach the CISA KEV feed ({exc.reason}). GuardianFX kept the existing cache; "
                "threat matching still works against it, and the timestamp shown is the last successful sync."
            ) from exc
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise RuntimeError(f"The CISA KEV feed returned malformed JSON: {exc}") from exc
        vulnerabilities = payload.get("vulnerabilities")
        if not isinstance(vulnerabilities, list) or not vulnerabilities:
            raise RuntimeError("The CISA KEV feed contained no vulnerabilities; the cache was left untouched")

        rows = []
        for item in vulnerabilities:
            rows.append(
                {
                    "cveID": item.get("cveID", ""),
                    "vendorProject": item.get("vendorProject", ""),
                    "product": item.get("product", ""),
                    "name": item.get("vulnerabilityName", ""),
                    "dateAdded": item.get("dateAdded", ""),
                    "shortDescription": item.get("shortDescription", ""),
                    "requiredAction": item.get("requiredAction", ""),
                    "dueDate": item.get("dueDate", ""),
                    "ransomware": item.get("knownRansomwareCampaignUse", "Unknown"),
                }
            )
        cache = {
            "fetchedAt": now_iso(),
            "catalogVersion": payload.get("catalogVersion", ""),
            "source": self.url,
            "count": len(rows),
            "vulnerabilities": rows,
        }
        self.cache_path.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_json(self.cache_path, cache)
        return {"entries": len(rows), "bytes": len(raw), "fetchedAt": cache["fetchedAt"], "catalogVersion": cache["catalogVersion"]}

    def _rows(self) -> list[dict]:
        cache = read_json(self.cache_path, None)
        if not isinstance(cache, dict):
            return []
        return cache.get("vulnerabilities", []) or []

    def search(self, query: str, limit: int = 50) -> list[dict]:
        needle = (query or "").strip().lower()
        rows = self._rows()
        if not needle:
            return rows[:limit]
        hits = [
            row for row in rows
            if needle in row.get("cveID", "").lower()
            or needle in row.get("vendorProject", "").lower()
            or needle in row.get("product", "").lower()
            or needle in row.get("name", "").lower()
        ]
        return hits[:limit]

    def for_vendor(self, vendor: str, limit: int = 25) -> list[dict]:
        needle = (vendor or "").strip().lower()
        if not needle or needle == "unknown":
            return []
        return [row for row in self._rows() if needle in row.get("vendorProject", "").lower()][:limit]

    def match_products(self, names: list[str], limit: int = 50) -> list[dict]:
        """Heuristic: a cached KEV product name appears in an installed name.

        This is a string match, not a version comparison, so the UI labels the
        result as a lead to verify rather than a confirmed vulnerable install.
        """
        tokens = [re.sub(r"[^a-z0-9 ]", " ", name.lower()).strip() for name in names if name]
        tokens = [token for token in tokens if len(token) >= 4]
        matches: list[dict] = []
        seen: set[str] = set()
        for row in self._rows():
            product = re.sub(r"[^a-z0-9 ]", " ", row.get("product", "").lower()).strip()
            if len(product) < 4:
                continue
            for token in tokens:
                if product in token or token in product:
                    if row["cveID"] not in seen:
                        seen.add(row["cveID"])
                        matches.append({**row, "matchedOn": token, "confidence": "string match - verify the version"})
                    break
            if len(matches) >= limit:
                break
        return matches
