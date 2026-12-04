import tempfile
import unittest
from pathlib import Path

from guardianfx.lan import (
    LanPatrol,
    assess_device,
    level_for,
    parse_arp,
    parse_ipconfig,
    render_banner,
    risk_of,
    subnet_hosts,
)
from guardianfx.oui import OuiRegistry
from guardianfx.util import atomic_write_json

IPCONFIG = """
Windows IP Configuration

Ethernet adapter Ethernet:

   Connection-specific DNS Suffix  . : lan
   Link-local IPv6 Address . . . . . : fe80::1234%12
   IPv4 Address. . . . . . . . . . . : 192.168.0.133
   Subnet Mask . . . . . . . . . . . : 255.255.255.0
   Default Gateway . . . . . . . . . : fe80::2c67:beff:fe70:6bbb%10
                                       192.168.0.1

Wireless LAN adapter Wi-Fi 2:

   IPv4 Address. . . . . . . . . . . : 10.0.5.9
   Subnet Mask . . . . . . . . . . . : 255.255.0.0
   Default Gateway . . . . . . . . . :

Ethernet adapter Bluetooth:

   Media State . . . . . . . . . . . : Media disconnected
"""

ARP = """
Interface: 192.168.0.133 --- 0x8
  Internet Address      Physical Address      Type
  192.168.0.1           5c-e9-31-29-6b-40     dynamic
  192.168.0.2           02-43-6c-2f-83-9f     dynamic
  192.168.0.255         ff-ff-ff-ff-ff-ff     static
  224.0.0.22            01-00-5e-00-00-16     static
"""


class ParsingTests(unittest.TestCase):
    def test_interfaces_with_gateway_and_without(self):
        interfaces = parse_ipconfig(IPCONFIG)
        self.assertEqual(len(interfaces), 2)
        self.assertEqual(interfaces[0].ip, "192.168.0.133")
        self.assertEqual(interfaces[0].gateway, "192.168.0.1")
        self.assertIsNone(interfaces[1].gateway)
        self.assertEqual(interfaces[1].mask, "255.255.0.0")

    def test_mac_table_skips_broadcast(self):
        table = parse_arp(ARP)
        self.assertEqual(table["192.168.0.1"], "5CE931296B40")
        self.assertEqual(table["192.168.0.2"], "02436C2F839F")
        self.assertNotIn("192.168.0.255", table)

    def test_subnet_is_capped(self):
        hosts, truncated = subnet_hosts("10.0.5.9", "255.255.0.0", limit=100)
        self.assertEqual(len(hosts), 100)
        self.assertTrue(truncated)

    def test_small_subnet_excludes_network_and_broadcast(self):
        hosts, truncated = subnet_hosts("192.168.0.133", "255.255.255.0")
        self.assertFalse(truncated)
        self.assertEqual(len(hosts), 254)
        self.assertNotIn("192.168.0.0", hosts)
        self.assertNotIn("192.168.0.255", hosts)


class RiskTests(unittest.TestCase):
    def device(self, ports, **extra):
        return {"ip": "192.168.0.20", "vendor": "Acme", "mac": "5CE931296B40",
                "ports": [{"port": p, "service": "x", "banner": "b"} for p in ports], **extra}

    def test_telnet_is_critical(self):
        findings = assess_device(self.device([23]))
        codes = {finding["code"]: finding["severity"] for finding in findings}
        self.assertEqual(codes["TELNET_OPEN"], "critical")
        score, level = risk_of(findings)
        self.assertEqual(level, "critical")

    def test_fingerprinter_open_ports_key_is_assessed(self):
        # Regression: the fingerprinter stores openPorts, and reading only
        # "ports" made every port rule silently miss. A switch with Telnet
        # open was reported clear on a real scan before this was fixed.
        device = {"ip": "192.168.1.200", "vendor": "TP-Link", "mac": "E4FAC48A6871",
                  "openPorts": [{"port": 23, "service": "telnet", "banner": "x"}]}
        findings = assess_device(device)
        self.assertIn("TELNET_OPEN", {finding["code"] for finding in findings})
        self.assertEqual(risk_of(findings)[1], "critical")

    def test_own_smb_listener_is_low_not_high(self):
        device = {"ip": "10.0.0.5", "vendor": "Acme", "mac": "5CE931296B40", "isSelf": True,
                  "openPorts": [{"port": 445, "service": "smb", "banner": "x"}]}
        finding = next(f for f in assess_device(device) if f["code"] == "SMB_EXPOSED")
        self.assertEqual(finding["severity"], "low")
        self.assertIn("computer running GuardianFX", finding["detail"])

    def test_clean_device_has_no_findings(self):
        findings = assess_device(self.device([]))
        self.assertEqual(findings, [])
        self.assertEqual(risk_of(findings), (0, "clear"))

    def test_plain_http_router_is_medium(self):
        findings = assess_device(self.device([80], isGateway=True, vendor="TP-Link"))
        codes = {finding["code"] for finding in findings}
        self.assertIn("ROUTER_HTTP_ONLY", codes)
        detail = next(finding for finding in findings if finding["code"] == "ROUTER_HTTP_ONLY")
        self.assertIn("192.168.0.20", detail["detail"])

    def test_router_with_https_is_not_flagged(self):
        findings = assess_device(self.device([80, 443], isGateway=True, vendor="TP-Link"))
        self.assertNotIn("ROUTER_HTTP_ONLY", {finding["code"] for finding in findings})

    def test_randomised_mac_is_information_only(self):
        findings = assess_device(self.device([], mac="02436C2F839F"))
        self.assertEqual([f["code"] for f in findings], ["RANDOMISED_MAC"])
        self.assertEqual(risk_of(findings)[1], "clear")

    def test_unknown_vendor_with_ports_is_low(self):
        findings = assess_device(self.device([8080], vendor="Unknown"))
        self.assertIn("UNKNOWN_VENDOR", {f["code"] for f in findings})

    def test_levels_are_ordered(self):
        self.assertEqual(level_for(0), "clear")
        self.assertEqual(level_for(5), "low")
        self.assertEqual(level_for(20), "medium")
        self.assertEqual(level_for(45), "high")
        self.assertEqual(level_for(90), "critical")


class BannerTests(unittest.TestCase):
    def test_text_greeting_is_collapsed(self):
        self.assertEqual(render_banner(b"SSH-2.0-OpenSSH_8.9\r\n"), "SSH-2.0-OpenSSH_8.9")

    def test_binary_greeting_is_shown_as_hex(self):
        result = render_banner(b"\xff\xfd\x18\x01")
        self.assertTrue(result.startswith("raw bytes ff fd 18"))

    def test_empty_greeting_says_so(self):
        self.assertEqual(render_banner(b""), "no banner")


class PersistenceTests(unittest.TestCase):
    def test_previous_scan_is_loaded_after_a_restart(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "last_scan.json"
            atomic_write_json(path, {"at": "2026-12-04T18:00:00+00:00", "devices": [
                {"ip": "192.168.0.1", "findings": [{"code": "UPNP_EXPOSED", "severity": "medium"}],
                 "riskLevel": "medium", "openPorts": []}]})
            patrol = LanPatrol(OuiRegistry(), path)
            self.assertEqual([device["ip"] for device in patrol.devices()], ["192.168.0.1"])
            self.assertEqual(patrol.last_result["at"], "2026-12-04T18:00:00+00:00")

    def test_corrupt_cache_does_not_stop_the_service(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "last_scan.json"
            path.write_text("{broken", encoding="utf-8")
            patrol = LanPatrol(OuiRegistry(), path)
            self.assertEqual(patrol.devices(), [])
            self.assertIsNone(patrol.last_result)


if __name__ == "__main__":
    unittest.main()
