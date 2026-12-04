"""MAC address vendor lookup.

A curated subset ships so the first scan works with no network. ``sync_ieee``
downloads the public IEEE OUI registry (no key, no account) and replaces the
subset with the full assignment table.
"""

from __future__ import annotations

import csv
import io
import re
import urllib.error
import urllib.request
from pathlib import Path

IEEE_OUI_URL = "https://standards-oui.ieee.org/oui/oui.csv"

# Curated seed: well-known, long-standing assignments. Deliberately labelled a
# subset in the UI; run a registry sync for full coverage.
CURATED: dict[str, str] = {
    "000C29": "VMware",
    "005056": "VMware",
    "080027": "VirtualBox",
    "001C42": "Parallels",
    "00155D": "Microsoft (Hyper-V)",
    "0017FA": "Microsoft",
    "7C1E52": "Microsoft",
    "B827EB": "Raspberry Pi",
    "DCA632": "Raspberry Pi",
    "E45F01": "Raspberry Pi",
    "2CCF67": "Raspberry Pi",
    "001B63": "Apple",
    "3C22FB": "Apple",
    "A45E60": "Apple",
    "F0DBF8": "Apple",
    "AC87A3": "Apple",
    "9C207B": "Apple",
    "001451": "Apple",
    "001E52": "Apple",
    "F01898": "Apple",
    "D0817A": "Apple",
    "001C10": "Cisco-Linksys",
    "00188A": "Cisco",
    "001F33": "Cisco",
    "DC537C": "Cisco",
    "F4CFE2": "Cisco",
    "001E14": "Cisco-Linksys",
    "C46E1F": "TP-Link",
    "F4F26D": "TP-Link",
    "A42BB0": "TP-Link",
    "50C7BF": "TP-Link",
    "00184D": "Netgear",
    "A040A0": "Netgear",
    "C03F0E": "Netgear",
    "001E2A": "Netgear",
    "2C56DC": "ASUSTek",
    "1C872C": "ASUSTek",
    "F832E4": "ASUSTek",
    "00248C": "ASUSTek",
    "00E04C": "Realtek",
    "52540A": "QEMU",
    "001A11": "Google",
    "F4F5D8": "Google",
    "3C5AB4": "Google",
    "74C246": "Amazon Technologies",
    "F0272D": "Amazon Technologies",
    "44650D": "Amazon Technologies",
    "B47C9C": "Amazon Technologies",
    "00095B": "Netgear",
    "001788": "Philips Lighting",
    "ECB5FA": "Philips Lighting",
    "00124B": "Texas Instruments",
    "246F28": "Espressif",
    "7CDFA1": "Espressif",
    "84F3EB": "Espressif",
    "3C71BF": "Espressif",
    "0C4B54": "Espressif",
    "001DD3": "Ubiquiti",
    "245A4C": "Ubiquiti",
    "788A20": "Ubiquiti",
    "002722": "Ubiquiti",
    "B0BE76": "TP-Link",
    "3C2EFF": "Samsung",
    "8425DB": "Samsung",
    "E8508B": "Samsung",
    "FCC734": "Samsung",
    "C8BA94": "Samsung",
    "0024E4": "Withings",
    "F4F1E1": "Motorola",
    "D4C9EF": "HP",
    "3C52A1": "HP",
    "001E0B": "HP",
    "001A2B": "HP",
    "002590": "Super Micro",
    "18A905": "HP",
    "0021E9": "Apple",
    "002436": "Apple",
    "286AB8": "Apple",
    "FCA183": "Apple",
    "30F772": "Xiaomi",
    "640938": "Xiaomi",
    "78110F": "Xiaomi",
    "04CF8C": "Xiaomi",
    "8CBEBE": "Xiaomi",
    "001DD4": "Xiaomi",
    "0022B0": "D-Link",
    "1CBDB9": "D-Link",
    "001CF0": "D-Link",
    "002401": "D-Link",
    "F0B014": "AVM (FRITZ!)",
    "3810D5": "AVM (FRITZ!)",
    "980D2E": "Huawei",
    "00259E": "Huawei",
    "48DB50": "Huawei",
    "04BD70": "Huawei",
    "F4C714": "Huawei",
    "00408C": "Axis Communications",
    "ACCC8E": "Axis Communications",
    "B8A44F": "Axis Communications",
    "E063DA": "Ubiquiti",
    "000D93": "Apple",
    "001124": "Apple",
    "001F5B": "Apple",
    "0026BB": "Apple",
    "3451C9": "Apple",
    "40A6D9": "Apple",
    "6C709F": "Apple",
    "8863DF": "Apple",
    "9C04EB": "Apple",
    "A860B6": "Apple",
    "D49A20": "Apple",
}

_MAC_RE = re.compile(r"^[0-9A-F]{12}$")


def normalise_mac(value: str | None) -> str:
    """Return twelve uppercase hex digits, or an empty string."""
    if not value:
        return ""
    cleaned = re.sub(r"[^0-9A-Fa-f]", "", value).upper()
    return cleaned if _MAC_RE.match(cleaned) else ""


def is_locally_administered(mac: str) -> bool:
    """True for randomised/private addresses (locally administered bit)."""
    clean = normalise_mac(mac)
    if not clean:
        return False
    return bool(int(clean[0:2], 16) & 0b10)


def is_multicast(mac: str) -> bool:
    clean = normalise_mac(mac)
    return bool(clean) and bool(int(clean[0:2], 16) & 0b01)


def format_mac(mac: str) -> str:
    clean = normalise_mac(mac)
    if not clean:
        return ""
    return ":".join(clean[i : i + 2] for i in range(0, 12, 2))


class OuiRegistry:
    """Vendor lookup backed by the curated seed and an optional IEEE cache."""

    def __init__(self, cache_path: Path | None = None) -> None:
        self.cache_path = Path(cache_path) if cache_path else None
        self._table: dict[str, str] = dict(CURATED)
        self.source = "curated subset"
        if self.cache_path and self.cache_path.exists():
            loaded = self._load_csv(self.cache_path.read_text(encoding="utf-8", errors="replace"))
            if loaded:
                self._table.update(loaded)
                self.source = f"IEEE OUI registry ({len(loaded)} assignments)"

    @staticmethod
    def _load_csv(text: str) -> dict[str, str]:
        table: dict[str, str] = {}
        reader = csv.reader(io.StringIO(text))
        for row in reader:
            if len(row) < 3:
                continue
            assignment = row[1].strip().upper().replace("-", "")
            organisation = row[2].strip()
            if len(assignment) == 6 and organisation:
                table[assignment] = organisation
        return table

    def lookup(self, mac: str) -> str:
        clean = normalise_mac(mac)
        if not clean:
            return "Unknown"
        if is_locally_administered(clean):
            return "Private (randomised)"
        return self._table.get(clean[:6], "Unknown")

    def describe(self, mac: str) -> dict:
        clean = normalise_mac(mac)
        vendor = self.lookup(clean)
        return {
            "mac": format_mac(clean),
            "vendor": vendor,
            "randomised": is_locally_administered(clean),
            "multicast": is_multicast(clean),
            "source": self.source,
        }

    def sync_ieee(self, timeout: float = 45.0) -> dict:
        if not self.cache_path:
            raise ValueError("No OUI cache path configured")
        request = urllib.request.Request(IEEE_OUI_URL, headers={"User-Agent": "EchoCraft-GuardianFX/1.0"})
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                payload = response.read()
        except urllib.error.URLError as exc:
            raise RuntimeError(f"Could not download the IEEE OUI registry: {exc.reason}. Existing assignments are unchanged.") from exc
        text = payload.decode("utf-8", errors="replace")
        table = self._load_csv(text)
        if len(table) < 1000:
            raise RuntimeError(f"IEEE registry download looked truncated ({len(table)} assignments); kept the previous table")
        self.cache_path.parent.mkdir(parents=True, exist_ok=True)
        self.cache_path.write_text(text, encoding="utf-8")
        self._table = dict(CURATED)
        self._table.update(table)
        self.source = f"IEEE OUI registry ({len(table)} assignments)"
        return {"assignments": len(table), "bytes": len(payload), "source": self.source}
