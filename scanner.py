"""
LAN Network Scanner & Security Analyzer
Discovers devices on the local network via ARP/ping sweeps,
performs port scanning, device fingerprinting, and security analysis.
"""

import asyncio
import ipaddress
import json
import socket
import struct
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, asdict
from typing import Optional

# ── MAC OUI Vendor Database (common prefixes) ─────────────────────────

OUI_DATABASE = {
    # Apple
    "00:1C:B3": "Apple", "3C:15:C2": "Apple", "A4:83:E7": "Apple",
    "AC:DE:48": "Apple", "F0:18:98": "Apple", "14:98:77": "Apple",
    "58:B0:35": "Apple", "7C:D1:C3": "Apple", "A8:51:AB": "Apple",
    "BC:52:B7": "Apple", "DC:A4:CA": "Apple", "28:6A:BA": "Apple",
    "40:A6:D9": "Apple", "68:5B:35": "Apple", "78:7E:61": "Apple",
    "8C:85:90": "Apple", "C8:69:CD": "Apple", "E0:5F:45": "Apple",
    "F4:31:C3": "Apple", "D0:81:7A": "Apple", "18:3E:EF": "Apple",
    # Samsung
    "00:1A:8A": "Samsung", "08:37:3D": "Samsung", "14:49:E0": "Samsung",
    "34:23:87": "Samsung", "50:01:BB": "Samsung", "64:77:91": "Samsung",
    "78:BD:BC": "Samsung", "8C:F5:A3": "Samsung", "A0:82:1F": "Samsung",
    "B4:3A:28": "Samsung", "C4:73:1E": "Samsung", "D8:90:E8": "Samsung",
    "EC:1F:72": "Samsung", "FC:A1:3E": "Samsung",
    # Google
    "30:FD:38": "Google", "54:60:09": "Google", "F4:F5:D8": "Google",
    "A4:77:33": "Google", "94:EB:2C": "Google", "48:D6:D5": "Google",
    # Amazon
    "00:FC:8B": "Amazon", "10:CE:A9": "Amazon", "34:D2:70": "Amazon",
    "40:A2:DB": "Amazon", "44:65:0D": "Amazon", "50:DC:E7": "Amazon",
    "68:37:E9": "Amazon", "74:C2:46": "Amazon", "84:D6:D0": "Amazon",
    "AC:63:BE": "Amazon", "FC:65:DE": "Amazon",
    # TP-Link
    "14:CC:20": "TP-Link", "30:DE:4B": "TP-Link", "50:C7:BF": "TP-Link",
    "60:32:B1": "TP-Link", "70:4F:57": "TP-Link", "98:DA:C4": "TP-Link",
    "B0:BE:76": "TP-Link", "C0:06:C3": "TP-Link", "D8:07:B6": "TP-Link",
    "E8:48:B8": "TP-Link", "F4:EC:38": "TP-Link",
    # Netgear
    "00:1E:2A": "Netgear", "00:1F:33": "Netgear", "20:4E:7F": "Netgear",
    "30:46:9A": "Netgear", "44:94:FC": "Netgear", "6C:B0:CE": "Netgear",
    "84:1B:5E": "Netgear", "A4:2B:8C": "Netgear", "C4:04:15": "Netgear",
    # Intel
    "00:1B:21": "Intel", "00:1E:64": "Intel", "3C:97:0E": "Intel",
    "48:51:B7": "Intel", "68:05:CA": "Intel", "8C:EC:4B": "Intel",
    "B4:96:91": "Intel",
    # Raspberry Pi
    "B8:27:EB": "Raspberry Pi", "DC:A6:32": "Raspberry Pi",
    "E4:5F:01": "Raspberry Pi", "28:CD:C1": "Raspberry Pi",
    # Sonos
    "00:0E:58": "Sonos", "34:7E:5C": "Sonos", "48:A6:B8": "Sonos",
    "5C:AA:FD": "Sonos", "78:28:CA": "Sonos", "94:9F:3E": "Sonos",
    "B8:E9:37": "Sonos",
    # Roku
    "00:0D:4B": "Roku", "10:59:32": "Roku", "20:EF:BD": "Roku",
    "B0:A7:37": "Roku", "C8:3A:6B": "Roku", "D0:4D:2C": "Roku",
    # Ring
    "34:3E:A4": "Ring", "50:DC:E7": "Ring",
    # Philips Hue
    "00:17:88": "Philips Hue", "EC:B5:FA": "Philips Hue",
    # Dell
    "00:14:22": "Dell", "18:03:73": "Dell", "24:6E:96": "Dell",
    "34:17:EB": "Dell", "50:9A:4C": "Dell", "B0:83:FE": "Dell",
    # HP
    "00:1A:4B": "HP", "10:60:4B": "HP", "28:92:4A": "HP",
    "3C:D9:2B": "HP", "64:51:06": "HP", "94:57:A5": "HP",
    # Lenovo
    "00:06:1B": "Lenovo", "28:D2:44": "Lenovo", "50:7B:9D": "Lenovo",
    "70:F1:A1": "Lenovo", "98:FA:9B": "Lenovo",
    # Microsoft (Xbox, Surface)
    "00:50:F2": "Microsoft", "28:18:78": "Microsoft", "60:45:BD": "Microsoft",
    "7C:1E:52": "Microsoft", "C8:3F:26": "Microsoft",
    # Nest / Google Home
    "18:B4:30": "Nest", "64:16:66": "Nest",
    # Tuya Smart
    "D8:F1:5B": "Tuya",
    # Wyze
    "2C:AA:8E": "Wyze",
    # Canon
    "00:1E:8F": "Canon", "18:0C:AC": "Canon",
    # Epson
    "00:1B:A9": "Epson", "44:D2:44": "Epson",
    # Brother
    "00:1B:A9": "Brother", "30:05:5C": "Brother",
    # ASUS
    "00:1A:2B": "ASUS", "04:D4:C4": "ASUS", "1C:87:2C": "ASUS",
    "2C:56:DC": "ASUS", "40:B0:76": "ASUS",
    # Linksys
    "00:1A:70": "Linksys", "20:AA:4B": "Linksys", "58:6D:8F": "Linksys",
    "C0:56:27": "Linksys",
}

# Vendor → device type mapping
VENDOR_DEVICE_TYPE = {
    "Apple": "computer_or_phone",
    "Samsung": "phone",
    "Google": "smart_home",
    "Amazon": "smart_home",
    "TP-Link": "router",
    "Netgear": "router",
    "Linksys": "router",
    "ASUS": "router",
    "Intel": "computer",
    "Dell": "computer",
    "HP": "computer",
    "Lenovo": "computer",
    "Microsoft": "computer",
    "Raspberry Pi": "computer",
    "Sonos": "smart_home",
    "Roku": "smart_home",
    "Ring": "smart_home",
    "Philips Hue": "smart_home",
    "Nest": "smart_home",
    "Tuya": "smart_home",
    "Wyze": "smart_home",
    "Canon": "printer",
    "Epson": "printer",
    "Brother": "printer",
}

# Common ports to scan
COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    135: "MSRPC",
    139: "NetBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    548: "AFP",
    554: "RTSP",
    631: "IPP (Printing)",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    1883: "MQTT",
    3306: "MySQL",
    3389: "RDP",
    5000: "UPnP/Flask",
    5353: "mDNS",
    5900: "VNC",
    8080: "HTTP Alt",
    8443: "HTTPS Alt",
    8883: "MQTT TLS",
    9100: "Printer RAW",
    49152: "UPnP",
    62078: "Apple iDevice",
}


@dataclass
class SecurityFinding:
    severity: str  # critical, high, medium, low, info
    title: str
    description: str
    port: Optional[int] = None
    remediation: str = ""


@dataclass
class DeviceInfo:
    ip: str
    mac: str = "Unknown"
    hostname: str = ""
    vendor: str = "Unknown"
    device_type: str = "unknown"
    open_ports: dict = field(default_factory=dict)  # port -> service name
    security_findings: list = field(default_factory=list)
    risk_score: int = 0  # 0-100
    is_gateway: bool = False
    last_seen: float = 0.0

    def to_dict(self):
        d = asdict(self)
        d["security_findings"] = [asdict(f) for f in self.security_findings]
        return d


def get_mac_vendor(mac: str) -> str:
    """Look up vendor from MAC OUI prefix."""
    prefix = mac.upper()[:8]
    return OUI_DATABASE.get(prefix, "Unknown")


def get_default_gateway() -> Optional[str]:
    """Get the default gateway IP address."""
    try:
        result = subprocess.run(
            ["route", "-n", "get", "default"],
            capture_output=True, text=True, timeout=5
        )
        for line in result.stdout.split("\n"):
            if "gateway:" in line:
                return line.split("gateway:")[-1].strip()
    except Exception:
        pass
    # Fallback: try netstat
    try:
        result = subprocess.run(
            ["netstat", "-rn"],
            capture_output=True, text=True, timeout=5
        )
        for line in result.stdout.split("\n"):
            parts = line.split()
            if parts and parts[0] == "default":
                return parts[1]
    except Exception:
        pass
    return None


def get_local_subnet() -> str:
    """Detect the local subnet CIDR."""
    try:
        result = subprocess.run(
            ["ifconfig"],
            capture_output=True, text=True, timeout=5
        )
        for line in result.stdout.split("\n"):
            if "inet " in line and "127.0.0.1" not in line:
                parts = line.strip().split()
                ip_idx = parts.index("inet") + 1
                ip = parts[ip_idx]
                mask_idx = parts.index("netmask") + 1
                mask_hex = parts[mask_idx]
                mask_int = int(mask_hex, 16)
                cidr = bin(mask_int).count("1")
                network = ipaddress.IPv4Network(f"{ip}/{cidr}", strict=False)
                return str(network)
    except Exception:
        pass
    return "192.168.0.0/24"


def arp_scan(subnet: str) -> list[dict]:
    """
    Discover devices using ARP. Try scapy first, fall back to
    system ARP table + ping sweep.
    """
    devices = []

    # Try scapy ARP scan first
    try:
        from scapy.all import ARP, Ether, srp, conf
        conf.verb = 0
        arp_request = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=subnet)
        answered, _ = srp(arp_request, timeout=3, retry=1, verbose=False)
        for sent, received in answered:
            devices.append({
                "ip": received.psrc,
                "mac": received.hwsrc.upper()
            })
        if devices:
            return devices
    except Exception:
        pass

    # Fallback: ping sweep + ARP table
    ping_sweep(subnet)
    devices = read_arp_table(subnet)
    return devices


def ping_sweep(subnet: str):
    """Ping all hosts in the subnet to populate ARP table."""
    network = ipaddress.IPv4Network(subnet, strict=False)
    hosts = list(network.hosts())

    def ping_host(ip):
        try:
            subprocess.run(
                ["ping", "-c", "1", "-W", "1", str(ip)],
                capture_output=True, timeout=3
            )
        except Exception:
            pass

    with ThreadPoolExecutor(max_workers=50) as executor:
        executor.map(ping_host, hosts)


def read_arp_table(subnet: str) -> list[dict]:
    """Read the system ARP table and filter by subnet."""
    devices = []
    network = ipaddress.IPv4Network(subnet, strict=False)
    try:
        result = subprocess.run(
            ["arp", "-a"],
            capture_output=True, text=True, timeout=5
        )
        for line in result.stdout.split("\n"):
            if "(" in line and ")" in line:
                try:
                    ip = line.split("(")[1].split(")")[0]
                    parts = line.split()
                    mac = ""
                    for p in parts:
                        if ":" in p and len(p) >= 11 and p[2] == ":":
                            mac = p.upper()
                            break
                    if mac and mac != "FF:FF:FF:FF:FF:FF" and mac != "(INCOMPLETE)":
                        if ipaddress.IPv4Address(ip) in network:
                            devices.append({"ip": ip, "mac": mac})
                except (IndexError, ValueError):
                    pass
    except Exception:
        pass
    return devices


def scan_port(ip: str, port: int, timeout: float = 1.0) -> bool:
    """Check if a TCP port is open on the given IP."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((ip, port))
        sock.close()
        return result == 0
    except Exception:
        return False


def scan_ports(ip: str, ports: dict = None) -> dict:
    """Scan common ports on a host. Returns dict of open port -> service name."""
    if ports is None:
        ports = COMMON_PORTS
    open_ports = {}

    def check(item):
        port, service = item
        if scan_port(ip, port, timeout=0.8):
            return (port, service)
        return None

    with ThreadPoolExecutor(max_workers=30) as executor:
        results = executor.map(check, ports.items())
        for r in results:
            if r:
                open_ports[r[0]] = r[1]

    return open_ports


def resolve_hostname(ip: str) -> str:
    """Try to resolve hostname via reverse DNS."""
    try:
        hostname = socket.gethostbyaddr(ip)[0]
        return hostname
    except Exception:
        return ""


def classify_device(vendor: str, open_ports: dict, hostname: str, is_gw: bool) -> str:
    """Determine device type based on vendor, ports, and hostname."""
    if is_gw:
        return "router"

    hostname_lower = hostname.lower()

    # Check hostname hints
    if any(kw in hostname_lower for kw in ["iphone", "ipad", "android", "galaxy", "pixel"]):
        return "phone"
    if any(kw in hostname_lower for kw in ["macbook", "imac", "desktop", "laptop", "pc", "surface"]):
        return "computer"
    if any(kw in hostname_lower for kw in ["printer", "canon", "epson", "brother", "hp-"]):
        return "printer"
    if any(kw in hostname_lower for kw in ["tv", "roku", "firestick", "chromecast", "appletv"]):
        return "media"
    if any(kw in hostname_lower for kw in ["nest", "ring", "echo", "alexa", "hue", "smartplug", "camera"]):
        return "smart_home"

    # Check vendor hint
    vendor_type = VENDOR_DEVICE_TYPE.get(vendor)
    if vendor_type == "computer_or_phone":
        # Apple: try to guess from ports
        if 62078 in open_ports:
            return "phone"
        if 22 in open_ports or 548 in open_ports:
            return "computer"
        return "computer"
    if vendor_type:
        return vendor_type

    # Check ports
    if 9100 in open_ports or 631 in open_ports:
        return "printer"
    if 3389 in open_ports or 22 in open_ports or 548 in open_ports:
        return "computer"
    if 1883 in open_ports or 8883 in open_ports:
        return "smart_home"
    if 554 in open_ports:
        return "camera"

    return "unknown"


def analyze_security(device: DeviceInfo) -> list[SecurityFinding]:
    """Analyze a device for security issues based on open ports and services."""
    findings = []
    ports = device.open_ports

    # Critical findings
    if 23 in ports:
        findings.append(SecurityFinding(
            severity="critical",
            title="Telnet Service Open",
            description="Telnet (port 23) transmits all data including credentials in plaintext. "
                        "This is a severe security risk as attackers on the network can easily intercept login credentials.",
            port=23,
            remediation="Disable Telnet and use SSH (port 22) for remote management instead."
        ))

    if 21 in ports:
        findings.append(SecurityFinding(
            severity="critical",
            title="FTP Service Open",
            description="FTP (port 21) transmits files and credentials without encryption. "
                        "Network attackers can intercept sensitive data and login credentials.",
            port=21,
            remediation="Use SFTP or SCP instead of FTP for file transfers."
        ))

    # High severity
    if 445 in ports:
        findings.append(SecurityFinding(
            severity="high",
            title="SMB/CIFS Service Exposed",
            description="SMB (port 445) is the protocol targeted by WannaCry and EternalBlue exploits. "
                        "Open SMB services can allow unauthorized file access and remote code execution.",
            port=445,
            remediation="Ensure SMB is updated to the latest version. Disable SMBv1. "
                        "Restrict access with firewall rules."
        ))

    if 3389 in ports:
        findings.append(SecurityFinding(
            severity="high",
            title="Remote Desktop Protocol (RDP) Open",
            description="RDP (port 3389) is a frequent target for brute-force attacks and has had "
                        "multiple critical vulnerabilities (BlueKeep). Exposed RDP is a major attack vector.",
            port=3389,
            remediation="Enable Network Level Authentication (NLA), use strong passwords, "
                        "and consider VPN access instead of direct RDP exposure."
        ))

    if 5900 in ports:
        findings.append(SecurityFinding(
            severity="high",
            title="VNC Service Open",
            description="VNC (port 5900) provides remote desktop access, often with weak authentication. "
                        "Many VNC implementations have known vulnerabilities.",
            port=5900,
            remediation="Use VNC only over encrypted tunnels (SSH/VPN). Set strong passwords."
        ))

    if 139 in ports:
        findings.append(SecurityFinding(
            severity="high",
            title="NetBIOS Session Service Open",
            description="NetBIOS (port 139) can leak system information and enable null session attacks. "
                        "It's commonly exploited for network reconnaissance.",
            port=139,
            remediation="Disable NetBIOS over TCP/IP if not needed. Use firewalls to restrict access."
        ))

    # Medium severity
    if 80 in ports and 443 not in ports:
        findings.append(SecurityFinding(
            severity="medium",
            title="Unencrypted HTTP Only",
            description="Device serves HTTP (port 80) without HTTPS (port 443). "
                        "Any admin credentials or configuration sent to this device are unencrypted.",
            port=80,
            remediation="Enable HTTPS on the device. Access admin panels over HTTPS only."
        ))

    if 80 in ports and 443 in ports:
        findings.append(SecurityFinding(
            severity="low",
            title="HTTP Redirects to HTTPS Recommended",
            description="Device serves both HTTP and HTTPS. Ensure HTTP automatically "
                        "redirects to HTTPS to prevent accidental unencrypted connections.",
            port=80,
            remediation="Configure HTTP to redirect to HTTPS."
        ))

    if 8080 in ports:
        findings.append(SecurityFinding(
            severity="medium",
            title="Alternative HTTP Service on Port 8080",
            description="Port 8080 is commonly used for web admin panels, proxy servers, or development servers. "
                        "These services may have weak default configurations.",
            port=8080,
            remediation="Verify this service is intentional. Ensure authentication is enabled."
        ))

    if 5353 in ports:
        findings.append(SecurityFinding(
            severity="medium",
            title="mDNS Service Exposed",
            description="mDNS (port 5353) broadcasts device information on the network. "
                        "Attackers can use this for network reconnaissance and service discovery.",
            port=5353,
            remediation="Disable mDNS if not needed, or restrict it with firewall rules."
        ))

    if 5000 in ports:
        findings.append(SecurityFinding(
            severity="medium",
            title="UPnP / Development Server on Port 5000",
            description="Port 5000 is commonly used for UPnP or development web servers. "
                        "UPnP can automatically open ports on your router, creating security holes.",
            port=5000,
            remediation="Disable UPnP on your router. If this is a dev server, restrict access."
        ))

    if 1883 in ports:
        findings.append(SecurityFinding(
            severity="medium",
            title="Unencrypted MQTT Broker",
            description="MQTT (port 1883) is used by IoT devices. Without TLS, sensor data and "
                        "commands are transmitted in plaintext.",
            port=1883,
            remediation="Use MQTT over TLS (port 8883) instead. Enable authentication."
        ))

    if 25 in ports:
        findings.append(SecurityFinding(
            severity="medium",
            title="SMTP Service Open",
            description="SMTP (port 25) could be used for spam relay if misconfigured.",
            port=25,
            remediation="Ensure SMTP requires authentication. Close if not needed."
        ))

    if 110 in ports:
        findings.append(SecurityFinding(
            severity="medium",
            title="Unencrypted POP3 Service",
            description="POP3 (port 110) retrieves email without encryption, exposing credentials.",
            port=110,
            remediation="Use POP3S (port 995) or IMAPS (port 993) instead."
        ))

    if 143 in ports:
        findings.append(SecurityFinding(
            severity="medium",
            title="Unencrypted IMAP Service",
            description="IMAP (port 143) handles email without encryption, exposing credentials.",
            port=143,
            remediation="Use IMAPS (port 993) instead."
        ))

    if 135 in ports:
        findings.append(SecurityFinding(
            severity="medium",
            title="Microsoft RPC Endpoint Mapper",
            description="MSRPC (port 135) is often targeted for Windows exploitation.",
            port=135,
            remediation="Block port 135 with firewall rules if not needed internally."
        ))

    if 1433 in ports:
        findings.append(SecurityFinding(
            severity="high",
            title="Microsoft SQL Server Exposed",
            description="MSSQL (port 1433) exposed on the network is a frequent brute-force target.",
            port=1433,
            remediation="Restrict access to authorized hosts only. Use strong SA passwords."
        ))

    if 3306 in ports:
        findings.append(SecurityFinding(
            severity="high",
            title="MySQL Database Exposed",
            description="MySQL (port 3306) exposed on the network could allow unauthorized database access.",
            port=3306,
            remediation="Bind MySQL to localhost. Use SSH tunnels for remote access."
        ))

    if 554 in ports:
        findings.append(SecurityFinding(
            severity="medium",
            title="RTSP Streaming Service Open",
            description="RTSP (port 554) is used for IP camera streaming. "
                        "Many cameras have default credentials or unpatched firmware.",
            port=554,
            remediation="Change default camera credentials. Update firmware. Restrict network access."
        ))

    # Check attack surface
    open_port_count = len(ports)
    if open_port_count >= 10:
        findings.append(SecurityFinding(
            severity="medium",
            title=f"Large Attack Surface ({open_port_count} Open Ports)",
            description=f"This device has {open_port_count} open ports, significantly increasing "
                        f"the potential attack surface. Each open port is a potential entry point.",
            remediation="Review all open services and close unnecessary ones."
        ))
    elif open_port_count >= 5:
        findings.append(SecurityFinding(
            severity="low",
            title=f"Multiple Open Ports ({open_port_count})",
            description=f"This device has {open_port_count} open ports. Review if all are necessary.",
            remediation="Close any services that are not actively needed."
        ))

    # Info findings
    if 22 in ports:
        findings.append(SecurityFinding(
            severity="info",
            title="SSH Service Available",
            description="SSH (port 22) is available. While encrypted, ensure key-based authentication "
                        "is used and password login is disabled for maximum security.",
            port=22,
            remediation="Use SSH key-based authentication. Disable root login."
        ))

    if 443 in ports:
        findings.append(SecurityFinding(
            severity="info",
            title="HTTPS Service Available",
            description="HTTPS (port 443) provides encrypted web access. Good security practice.",
            port=443,
        ))

    return findings


def calculate_risk_score(findings: list[SecurityFinding]) -> int:
    """Calculate a 0-100 risk score based on security findings."""
    score = 0
    severity_weights = {
        "critical": 30,
        "high": 20,
        "medium": 10,
        "low": 3,
        "info": 0,
    }
    for f in findings:
        score += severity_weights.get(f.severity, 0)
    return min(score, 100)


async def scan_network() -> list[dict]:
    """
    Main scanning function. Discovers devices, scans ports,
    classifies devices, and performs security analysis.
    Returns a list of device dicts.
    """
    subnet = get_local_subnet()
    gateway = get_default_gateway()

    # Step 1: Discover devices
    loop = asyncio.get_event_loop()
    raw_devices = await loop.run_in_executor(None, arp_scan, subnet)

    # De-duplicate by IP
    seen_ips = set()
    unique_devices = []
    for d in raw_devices:
        if d["ip"] not in seen_ips:
            seen_ips.add(d["ip"])
            unique_devices.append(d)

    # Step 2: Enrich each device
    devices = []

    async def enrich_device(raw):
        ip = raw["ip"]
        mac = raw.get("mac", "Unknown")

        # Resolve hostname
        hostname = await loop.run_in_executor(None, resolve_hostname, ip)

        # Vendor from MAC OUI
        vendor = get_mac_vendor(mac)

        # Port scan
        open_ports = await loop.run_in_executor(None, scan_ports, ip)

        # Classify
        is_gw = (ip == gateway)
        device_type = classify_device(vendor, open_ports, hostname, is_gw)

        # Build device info
        device = DeviceInfo(
            ip=ip,
            mac=mac,
            hostname=hostname,
            vendor=vendor,
            device_type=device_type,
            open_ports=open_ports,
            is_gateway=is_gw,
            last_seen=time.time(),
        )

        # Security analysis
        device.security_findings = analyze_security(device)
        device.risk_score = calculate_risk_score(device.security_findings)

        return device

    # Run enrichment concurrently (but with some throttling)
    semaphore = asyncio.Semaphore(10)

    async def throttled_enrich(raw):
        async with semaphore:
            return await enrich_device(raw)

    tasks = [throttled_enrich(d) for d in unique_devices]
    results = await asyncio.gather(*tasks)
    devices = sorted(results, key=lambda d: (
        0 if d.is_gateway else 1,
        {"critical": 0, "high": 1, "medium": 2}.get(
            d.security_findings[0].severity if d.security_findings else "low", 3
        ),
        -d.risk_score,
    ))

    return [d.to_dict() for d in devices]
