"""LAN Patrol.

Real discovery and assessment on the machine running the service:

* interfaces and gateways from ``ipconfig`` (with a UDP-socket fallback);
* host discovery by bounded TCP connect against common service ports, seeded
  with the ARP table, which needs no administrator rights and sends no packets
  to hosts outside the local subnet;
* per-host port scan with service names and honest banners;
* MAC vendor lookup through :mod:`guardianfx.oui`;
* risk rules that quote the evidence they fired on.

Nothing is brute-forced, no credential is tried and no device is reconfigured.
See HONEST-STATUS.md for why router auto-login is not part of this build.
"""

from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
import ssl
import subprocess
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Iterable

from .oui import OuiRegistry, format_mac, is_locally_administered, normalise_mac
from .util import human_bytes, now_iso, read_json

# Ports that prove a host is alive without a privileged ICMP socket.
LIVENESS_PORTS = (80, 443, 22, 445, 3389, 8080, 554, 9100, 62078, 53, 631)

# A deliberately small, service-oriented set; this is a home LAN check, not a
# full-range penetration scan.
SERVICE_PORTS = (
    21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 554, 631, 993, 995,
    1433, 1883, 1900, 3306, 3389, 5000, 5432, 5900, 7547, 8008, 8080, 8081,
    8443, 8888, 9100, 32400, 49152, 62078,
)

SERVICE_NAMES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 135: "msrpc", 139: "netbios", 143: "imap", 443: "https",
    445: "smb", 554: "rtsp", 631: "ipp", 993: "imaps", 995: "pop3s",
    1433: "mssql", 1883: "mqtt", 1900: "upnp", 3306: "mysql", 3389: "rdp",
    5000: "upnp-web", 5432: "postgres", 5900: "vnc", 7547: "tr-069",
    8008: "http-alt", 8080: "http-proxy", 8081: "http-alt", 8443: "https-alt",
    8888: "http-alt", 9100: "jetdirect", 32400: "plex", 49152: "upnp",
    62078: "iphone-sync",
}

SEVERITY_WEIGHT = {"critical": 40, "high": 25, "medium": 10, "low": 3, "info": 0}
SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]


def level_for(score: int) -> str:
    if score >= 70:
        return "critical"
    if score >= 40:
        return "high"
    if score >= 15:
        return "medium"
    if score > 0:
        return "low"
    return "clear"


@dataclass
class Interface:
    name: str
    ip: str
    mask: str
    gateway: str | None = None

    @property
    def cidr(self) -> str:
        return f"{self.ip}/{self.mask}"


def _run(command: list[str], timeout: float = 15.0) -> str:
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(f"'{' '.join(command)}' could not run: {exc}") from exc
    if completed.returncode != 0 and not completed.stdout.strip():
        raise RuntimeError(f"'{' '.join(command)}' failed: {completed.stderr.strip() or completed.returncode}")
    return completed.stdout


def parse_ipconfig(text: str) -> list[Interface]:
    """Parse Windows ``ipconfig`` output into IPv4 interfaces."""
    interfaces: list[Interface] = []
    current: dict | None = None
    in_gateway = False
    for raw_line in text.splitlines():
        line = raw_line.strip()
        header = re.match(r"(?:Ethernet adapter|Wireless LAN adapter|Unknown adapter)\s+(.+?):$", line, re.IGNORECASE)
        if header:
            current = {"name": header.group(1).strip(), "ip": None, "mask": None, "gateway": None}
            interfaces.append(current)  # type: ignore[arg-type]
            in_gateway = False
            continue
        if current is None:
            continue
        if re.match(r"IPv4 Address", line, re.IGNORECASE):
            value = line.rsplit(":", 1)[-1].strip()
            if "(" in value:
                value = value.split("(", 1)[0].strip()
            current["ip"] = value
            in_gateway = False
        elif re.match(r"Subnet Mask", line, re.IGNORECASE):
            current["mask"] = line.rsplit(":", 1)[-1].strip()
            in_gateway = False
        elif re.match(r"Default Gateway", line, re.IGNORECASE):
            value = line.rsplit(":", 1)[-1].strip()
            in_gateway = True
            if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", value):
                current["gateway"] = value
        elif in_gateway and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", line):
            current["gateway"] = line
            in_gateway = False
    result: list[Interface] = []
    for item in interfaces:
        ip, mask = item.get("ip"), item.get("mask")
        if not ip or not mask:
            continue
        try:
            address = ipaddress.IPv4Address(ip)
        except ipaddress.AddressValueError:
            continue
        if address.is_loopback or address.is_link_local:
            continue
        result.append(Interface(name=item["name"], ip=ip, mask=mask, gateway=item.get("gateway")))
    return result


def local_interfaces() -> list[Interface]:
    if _is_windows():
        try:
            parsed = parse_ipconfig(_run(["ipconfig"]))
            if parsed:
                return parsed
        except RuntimeError:
            pass
    interfaces: list[Interface] = []
    try:
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            probe.connect(("192.0.2.1", 9))  # TEST-NET-1, no packet is sent for UDP connect
            address = probe.getsockname()[0]
        finally:
            probe.close()
        if address and not address.startswith("127."):
            interfaces.append(Interface(name="default", ip=address, mask="255.255.255.0"))
    except OSError as exc:
        raise RuntimeError(f"Could not determine a local IPv4 address: {exc}") from exc
    return interfaces


def _is_windows() -> bool:
    import os

    return os.name == "nt"


def parse_arp(text: str) -> dict[str, str]:
    """Map IP -> MAC from ``arp -a`` output."""
    table: dict[str, str] = {}
    for line in text.splitlines():
        match = re.match(r"\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F-]{17})\s+(\w+)", line)
        if not match:
            continue
        ip, mac, kind = match.groups()
        clean = normalise_mac(mac)
        if kind.lower() == "static" and clean in {normalise_mac("ff-ff-ff-ff-ff-ff"), normalise_mac("01-00-5e-00-00-01")}:
            continue
        if clean:
            table[ip] = clean
    return table


def arp_table() -> dict[str, str]:
    if not _is_windows():
        try:
            return parse_arp(_run(["arp", "-n"]))
        except RuntimeError:
            return {}
    try:
        return parse_arp(_run(["arp", "-a"]))
    except RuntimeError:
        return {}


def subnet_hosts(ip: str, mask: str, limit: int = 512) -> tuple[list[str], bool]:
    """Usable host addresses, capped so a /16 cannot stall a scan."""
    network = ipaddress.ip_network(f"{ip}/{mask}", strict=False)
    if network.prefixlen < 22:
        network = ipaddress.ip_network(f"{ip}/22", strict=False)
    hosts = [str(host) for host in network.hosts()]
    truncated = len(hosts) > limit
    return hosts[:limit], truncated


def service_name(port: int) -> str:
    return SERVICE_NAMES.get(port, "unknown")


async def _probe_host(ip: str, ports: Iterable[int], timeout: float, semaphore: asyncio.Semaphore) -> int | None:
    async with semaphore:
        for port in ports:
            writer = None
            try:
                reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout=timeout)
                return port
            except (OSError, asyncio.TimeoutError):
                continue
            finally:
                if writer is not None:
                    writer.close()
                    try:
                        await writer.wait_closed()
                    except (OSError, asyncio.TimeoutError):
                        pass
        return None


async def _port_probe(ip: str, port: int, timeout: float) -> dict | None:
    writer = None
    started = time.monotonic()
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout=timeout)
        banner = await _banner(reader, writer, port)
        return {
            "port": port,
            "service": service_name(port),
            "banner": banner,
            "responseMs": int((time.monotonic() - started) * 1000),
        }
    except (OSError, asyncio.TimeoutError):
        return None
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except (OSError, asyncio.TimeoutError):
                pass


def render_banner(raw: bytes) -> str:
    """Make a peer's greeting readable without pretending it was text.

    Telnet negotiators and TLS alerts are binary. Printing them through a text
    decoder produced replacement characters, so binary greetings are shown as
    hex and text greetings are whitespace-collapsed.
    """
    if not raw:
        return "no banner"
    printable = sum(1 for byte in raw if 32 <= byte < 127)
    if printable / len(raw) < 0.6:
        return "raw bytes " + raw[:24].hex(" ")
    text = "".join(chr(byte) if 32 <= byte < 127 else " " for byte in raw[:200])
    return " ".join(text.split())[:160] or "no banner"


async def _banner(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, port: int) -> str:
    """Return the device's own greeting, or an explicit 'no banner' string."""
    try:
        if port in (443, 8443):
            # A plaintext request to a TLS listener returns a TLS alert, not an
            # HTTP status; report the handshake instead of misreading bytes.
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            try:
                await asyncio.wait_for(writer.start_tls(context), timeout=2.0)
            except (ssl.SSLError, OSError, asyncio.TimeoutError):
                return "no TLS handshake"
            version = writer.get_extra_info("ssl_object").version() or "TLS"
            return f"{version} handshake completed (certificate not validated)"
        if port in (80, 8080, 8008, 5000, 8081, 8888, 32400):
            writer.write(b"HEAD / HTTP/1.0\r\nHost: guardianfx.local\r\nUser-Agent: EchoCraft-GuardianFX/1.0\r\n\r\n")
            await writer.drain()
            raw = await asyncio.wait_for(reader.read(2048), timeout=1.5)
            text = raw.decode("iso-8859-1", errors="replace")
            server = re.search(r"^Server:\s*(.+)$", text, re.IGNORECASE | re.MULTILINE)
            auth = re.search(r"^WWW-Authenticate:\s*(\w+)", text, re.IGNORECASE | re.MULTILINE)
            status = text.splitlines()[0] if text else ""
            parts = [status.strip()]
            if server:
                parts.append(f"Server: {server.group(1).strip()}")
            if auth:
                parts.append(f"Auth: {auth.group(1)}")
            return " | ".join(part for part in parts if part)
        raw = await asyncio.wait_for(reader.read(256), timeout=1.2)
        return render_banner(raw)
    except (OSError, asyncio.TimeoutError):
        return "no banner"


def assess_device(device: dict) -> list[dict]:
    """Rule-based findings, each naming the evidence that produced it."""
    findings: list[dict] = []
    # The fingerprinter calls the list openPorts; older callers pass ports.
    # Reading only one of the two silently disabled every port-based rule.
    raw_ports = device.get("ports") or device.get("openPorts") or []
    ports = {item["port"]: item for item in raw_ports if isinstance(item, dict) and "port" in item}
    ip = device.get("ip", "unknown")
    vendor = device.get("vendor") or "Unknown"
    is_self = bool(device.get("isSelf"))

    def add(code: str, severity: str, title: str, detail: str, recommendation: str) -> None:
        findings.append(
            {
                "code": code,
                "severity": severity,
                "title": title,
                "detail": detail,
                "recommendation": recommendation,
                "ip": ip,
                "evidence": {"ports": sorted(ports), "vendor": vendor},
            }
        )

    if 23 in ports:
        add("TELNET_OPEN", "critical", "Telnet is open",
            f"{ip} accepted a connection on port 23 (telnet). Telnet sends every keystroke, including the password, unencrypted.",
            "Disable Telnet on the device and use SSH or the vendor's app instead.")
    if 7547 in ports:
        add("TR069_OPEN", "critical", "TR-069 management port is reachable",
            f"{ip} exposes port 7547 (TR-069), the auto-configuration channel abused by the Mirai family to enrol routers into botnets.",
            "Turn off remote management / TR-069 in the router unless the ISP requires it, and block 7547 at the firewall.")
    if 21 in ports:
        add("FTP_OPEN", "high", "FTP is open",
            f"{ip} accepted a connection on port 21 (ftp), which transfers credentials and files in clear text.",
            "Replace FTP with SFTP or SMB signing, or disable the service.")
    # A file-sharing or remote-desktop listener on the machine running the
    # scan is normal; it is still reported, but as a low-severity note rather
    # than a high-severity LAN exposure it does not represent.
    self_note = " This is the computer running GuardianFX, so this is its own service." if is_self else ""
    if 445 in ports:
        add("SMB_EXPOSED", "low" if is_self else "high", "SMB file sharing is exposed",
            f"{ip} answers on port 445 (smb). SMB is the lateral-movement path used by ransomware such as WannaCry.{self_note}",
            "Keep SMB inside the trusted LAN, require SMB signing, and disable SMBv1.")
    if 3389 in ports:
        add("RDP_EXPOSED", "low" if is_self else "high", "Remote Desktop is reachable from the LAN",
            f"{ip} answers on port 3389 (rdp). Exposed RDP is a common brute-force and BlueKeep target.{self_note}",
            "Restrict RDP to a VPN or a specific source address, enable Network Level Authentication and account lockout.")
    if 5900 in ports:
        add("VNC_OPEN", "low" if is_self else "high", "VNC is open",
            f"{ip} answers on port 5900 (vnc). Many VNC servers ship without a password or with a short one.{self_note}",
            "Set a strong VNC password or tunnel VNC over SSH, or disable it.")
    if device.get("isGateway") and 80 in ports and 443 not in ports:
        add("ROUTER_HTTP_ONLY", "medium", "Router admin page is served over plain HTTP",
            f"The gateway at {ip} offers its web interface on port 80 with no HTTPS listener on 443. The admin password crosses the LAN in clear text.",
            "Enable HTTPS administration on the router, or administer it from a wired, trusted machine.")
    if 1900 in ports or 5000 in ports:
        add("UPNP_EXPOSED", "medium", "UPnP is answering",
            f"{ip} responds on {'1900' if 1900 in ports else '5000'} (UPnP). UPnP lets software open firewall ports without asking, and has a long record of router vulnerabilities.",
            "Disable UPnP on the router unless a specific application needs it.")
    if 554 in ports:
        add("RTSP_OPEN", "medium", "Camera stream endpoint is reachable",
            f"{ip} answers on port 554 (RTSP). Cameras with default or weak credentials are the most common home-network compromise.",
            "Change the camera's default password, disable remote access, and keep its firmware current.")
    if 9100 in ports:
        add("PRINTER_RAW", "low", "Printer accepts raw print jobs",
            f"{ip} answers on port 9100 (JetDirect), which lets anyone on the LAN print and, on some models, read the job queue.",
            "Put the printer on an isolated VLAN or restrict port 9100 to the print server.")
    if vendor == "Unknown" and not device.get("isGateway") and ports:
        add("UNKNOWN_VENDOR", "low", "Device vendor could not be identified",
            f"{ip} has a MAC address that is not in the vendor table and exposes {len(ports)} port(s). An unidentified device is worth naming.",
            "Check the router's client list for this MAC, rename the device, and confirm it is yours.")
    if is_locally_administered(device.get("mac", "")):
        add("RANDOMISED_MAC", "info", "Private (randomised) MAC address",
            f"{ip} uses a locally administered MAC, which phones and laptops do by default. It will change between visits.",
            "Identify the device by hostname or DHCP reservation rather than by MAC.")
    return findings


RISK_LEVELS = ["clear", "low", "medium", "high", "critical"]


def risk_of(findings: list[dict]) -> tuple[int, str]:
    """Score a device, never below the worst single finding it carries.

    A lone Telnet exposure scores 40, which the band table calls *high*; the
    finding itself is critical, and a device with a critical finding is a
    critical device. The floor keeps the two from disagreeing.
    """
    score = min(100, sum(SEVERITY_WEIGHT.get(str(f.get("severity", "info")), 0) for f in findings))
    level = level_for(score)
    worst = "clear"
    for finding in findings:
        severity = str(finding.get("severity", "info")).lower()
        if severity in RISK_LEVELS and RISK_LEVELS.index(severity) > RISK_LEVELS.index(worst):
            worst = severity
    return score, RISK_LEVELS[max(RISK_LEVELS.index(level), RISK_LEVELS.index(worst))]


@dataclass
class ScanState:
    id: str
    state: str = "running"
    phase: str = "starting"
    started: float = field(default_factory=time.monotonic)
    hosts_total: int = 0
    hosts_done: int = 0
    found: int = 0
    current: str = ""
    cancelled: bool = False
    error: str | None = None
    result: dict | None = None

    def snapshot(self) -> dict:
        return {
            "id": self.id,
            "state": self.state,
            "phase": self.phase,
            "elapsed": round(time.monotonic() - self.started, 1),
            "hostsTotal": self.hosts_total,
            "hostsDone": self.hosts_done,
            "found": self.found,
            "current": self.current,
            "cancelled": self.cancelled,
            "error": self.error,
            "percent": round(100 * self.hosts_done / self.hosts_total, 1) if self.hosts_total else 0,
        }


class LanPatrol:
    """Runs one bounded scan at a time and keeps the last result."""

    def __init__(self, oui: OuiRegistry, last_scan_path=None) -> None:
        self.oui = oui
        self.last_scan_path = last_scan_path
        self._lock = threading.RLock()
        self._scan: ScanState | None = None
        self._devices: dict[str, dict] = {}
        self._cancel = threading.Event()
        self.last_result: dict | None = None
        # A restart must not hide the previous scan: the UI and the API read
        # these two fields, and reporting "no scan yet" beside a saved result
        # would be a quiet lie about what the tool knows.
        if last_scan_path:
            try:
                saved = read_json(last_scan_path, None)
            except ValueError:
                saved = None
            if isinstance(saved, dict) and isinstance(saved.get("devices"), list):
                self.last_result = saved
                self._devices = {
                    device["ip"]: device
                    for device in saved["devices"]
                    if isinstance(device, dict) and device.get("ip")
                }

    def cancel(self) -> dict:
        with self._lock:
            if not self._scan or self._scan.state != "running":
                raise RuntimeError("No LAN Patrol scan is running")
            self._cancel.set()
            self._scan.phase = "stopping"
            return {"cancelled": True, "id": self._scan.id}

    def status(self) -> dict:
        with self._lock:
            scan = self._scan.snapshot() if self._scan else None
        return {"scan": scan, "devices": len(self._devices)}

    def start(self) -> dict:
        with self._lock:
            if self._scan and self._scan.state == "running":
                return self._scan.snapshot()
            self._cancel.clear()
            self._scan = ScanState(id=f"lan-{int(time.time())}")
            scan = self._scan
        threading.Thread(target=self._run, args=(scan,), name="lan-patrol", daemon=True).start()
        return scan.snapshot()

    def scan_sync(self) -> dict:
        with self._lock:
            self._cancel.clear()
            scan = ScanState(id=f"lan-{int(time.time())}")
            self._scan = scan
        self._run(scan)
        if scan.error:
            raise RuntimeError(scan.error)
        return scan.result or {}

    def devices(self) -> list[dict]:
        with self._lock:
            return sorted(self._devices.values(), key=lambda d: ipaddress.IPv4Address(d["ip"]))

    def device(self, ip: str) -> dict:
        with self._lock:
            device = self._devices.get(ip)
        if device is None:
            raise KeyError(ip)
        return device

    def rename(self, ip: str, name: str, actor: str) -> dict:
        clean = name.strip()
        if not clean or len(clean) > 64:
            raise ValueError("Device name must be between 1 and 64 characters")
        with self._lock:
            device = self._devices.get(ip)
            if device is None:
                raise KeyError(ip)
            device["name"] = clean
            device["renamedBy"] = actor
            device["renamedAt"] = now_iso()
            return device

    def _update(self, scan: ScanState, **changes) -> None:
        with self._lock:
            for key, value in changes.items():
                setattr(scan, key, value)

    def _run(self, scan: ScanState) -> None:
        try:
            interfaces = local_interfaces()
            if not interfaces:
                raise RuntimeError("No active IPv4 interface was found; connect to a network and retry")
            self._update(scan, phase="reading ARP table")
            arp_before = arp_table()

            targets: list[tuple[str, Interface]] = []
            seen: set[str] = set()
            truncated_any = False
            for interface in interfaces:
                hosts, truncated = subnet_hosts(interface.ip, interface.mask)
                truncated_any = truncated_any or truncated
                for host in hosts:
                    if host in seen or host == interface.ip:
                        continue
                    if interface.gateway and host == interface.gateway:
                        continue
                    seen.add(host)
                    targets.append((host, interface))

            self._update(scan, phase="discovering hosts", hosts_total=len(targets))
            live = asyncio.run(self._sweep(scan, targets))

            self._update(scan, phase="reading ARP table")
            arp_after = arp_table()
            merged = {**arp_before, **arp_after}

            # Include the gateway and this machine even when they expose no probe port.
            for interface in interfaces:
                if interface.gateway and interface.gateway not in live:
                    live[interface.gateway] = 0
                live.setdefault(interface.ip, 0)

            self._update(scan, phase="fingerprinting devices", hosts_done=scan.hosts_total, found=len(live))
            devices: list[dict] = []
            for ip, first_port in sorted(live.items(), key=lambda item: ipaddress.IPv4Address(item[0])):
                if self._cancel.is_set():
                    break
                self._update(scan, current=ip)
                device = self._fingerprint(ip, merged.get(ip, ""), interfaces, first_port)
                devices.append(device)
                with self._lock:
                    previous = self._devices.get(ip)
                    if previous:
                        device["firstSeen"] = previous.get("firstSeen", device["firstSeen"])
                        device["name"] = previous.get("renamedAt") and previous.get("name") or device["name"]
                    self._devices[ip] = device

            self._update(scan, phase="assessing risk")
            findings = [finding for device in devices for finding in device["findings"]]
            by_severity = {level: 0 for level in SEVERITY_ORDER}
            for finding in findings:
                by_severity[finding["severity"]] = by_severity.get(finding["severity"], 0) + 1
            result = {
                "scanId": scan.id,
                "at": now_iso(),
                "finishedAt": now_iso(),
                "elapsed": round(time.monotonic() - scan.started, 1),
                "interfaces": [{"name": i.name, "ip": i.ip, "mask": i.mask, "gateway": i.gateway} for i in interfaces],
                "gateway": next((i.gateway for i in interfaces if i.gateway), None),
                "hostsProbed": scan.hosts_total,
                "truncated": truncated_any,
                "devices": devices,
                "deviceCount": len(devices),
                "findings": findings,
                "findingCount": len(findings),
                "bySeverity": by_severity,
                "cancelled": self._cancel.is_set(),
                "method": "TCP connect discovery on common service ports plus the ARP cache; no privileged ICMP and no packet injection",
            }
            with self._lock:
                self.last_result = result
            if self.last_scan_path:
                from .util import atomic_write_json

                atomic_write_json(self.last_scan_path, result)
            self._update(scan, state="cancelled" if self._cancel.is_set() else "done", phase="finished", result=result, found=len(devices))
        except Exception as exc:  # stored on the scan so the UI can report it
            self._update(scan, state="failed", phase="failed", error=f"{type(exc).__name__}: {exc}")

    async def _sweep(self, scan: ScanState, targets: list[tuple[str, Interface]]) -> dict[str, int]:
        semaphore = asyncio.Semaphore(128)
        live: dict[str, int] = {}

        async def one(ip: str) -> None:
            if self._cancel.is_set():
                return
            port = await _probe_host(ip, LIVENESS_PORTS, timeout=0.35, semaphore=semaphore)
            with self._lock:
                scan.hosts_done += 1
            if port is not None:
                live[ip] = port
                self._update(scan, found=len(live))

        await asyncio.gather(*(one(ip) for ip, _ in targets))
        return live

    def _fingerprint(self, ip: str, mac: str, interfaces: list[Interface], first_port: int) -> dict:
        hostname = self._hostname(ip)
        instance = next((i for i in interfaces if i.ip == ip), None)
        is_gateway = any(i.gateway == ip for i in interfaces)
        ports = asyncio.run(self._scan_ports(ip))
        oui = self.oui.describe(mac)
        device = {
            "ip": ip,
            "mac": oui["mac"] or format_mac(mac),
            "vendor": oui["vendor"],
            "vendorSource": oui["source"],
            "randomisedMac": oui["randomised"],
            "hostname": hostname,
            "name": hostname or (oui["vendor"] if oui["vendor"] != "Unknown" else ip),
            "isGateway": is_gateway,
            "isSelf": bool(instance),
            "role": "Gateway / router" if is_gateway else ("This computer" if instance else "LAN device"),
            "firstSeen": now_iso(),
            "lastSeen": now_iso(),
            "openPorts": ports,
            "openPortCount": len(ports),
            "livenessPort": first_port,
        }
        device["findings"] = assess_device(device)
        device["riskScore"], device["riskLevel"] = risk_of(device["findings"])
        return device

    async def _scan_ports(self, ip: str) -> list[dict]:
        semaphore = asyncio.Semaphore(32)

        async def one(port: int) -> dict | None:
            async with semaphore:
                if self._cancel.is_set():
                    return None
                return await _port_probe(ip, port, timeout=0.7)

        results = await asyncio.gather(*(one(port) for port in SERVICE_PORTS))
        return [item for item in results if item]

    @staticmethod
    def _hostname(ip: str) -> str | None:
        result: dict[str, str] = {}

        def resolve() -> None:
            try:
                result["name"] = socket.gethostbyaddr(ip)[0]
            except (socket.herror, socket.gaierror, OSError):
                return

        thread = threading.Thread(target=resolve, daemon=True)
        thread.start()
        thread.join(timeout=1.0)
        name = result.get("name")
        return name.split(".")[0] if name else None


def summarize(result: dict) -> str:
    devices = result.get("devices", [])
    findings = result.get("findings", [])
    worst = max((f["severity"] for f in findings), key=lambda s: SEVERITY_ORDER.index(s), default="none")
    return (
        f"{len(devices)} device(s), {len(findings)} finding(s), worst {worst}, "
        f"{result.get('elapsed', 0)}s"
    )
