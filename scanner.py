import scapy.all as scapy
import socket
import json
import os
import sys
import threading
from concurrent.futures import ThreadPoolExecutor

# Common ports to check for protection/vulnerability
COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    135: "RPC",
    139: "NetBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    5000: "UPnP / Flask",
    5432: "PostgreSQL",
    5900: "VNC",
    62078: "iPhone/iOS Sync",
    8008: "Chromecast",
    8009: "Chromecast",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt"
}

RISKY_PORTS = [21, 23, 135, 139, 445, 3389, 5900]

def get_local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(('10.255.255.255', 1))
        IP = s.getsockname()[0]
    except Exception:
        IP = '127.0.0.1'
    finally:
        s.close()
    return IP

def scan_port(ip, port):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.5) # Reduced timeout for faster scanning
            result = s.connect_ex((ip, port))
            if result == 0:
                return port
    except:
        pass
    return None

def is_alive(ip):
    # Use system ping -c 1 (1 packet) with a short timeout
    # On macOS, -t is timeout in seconds
    try:
        output = subprocess.run(["ping", "-c", "1", "-t", "1", ip], capture_output=True, text=True)
        return output.returncode == 0
    except:
        return False

def get_arp_neighbors():
    """Retrieve neighbors from the system ARP cache."""
    neighbors = []
    try:
        output = subprocess.check_output(["arp", "-a"], text=True)
        for line in output.splitlines():
            # Typical arp -a line: ? (192.168.0.1) at 0:0:0:0:0:0 on en0 ifscope [ethernet]
            parts = line.split()
            if len(parts) > 1:
                ip_part = parts[1].strip("()")
                if ip_part.startswith("192.168."):
                    neighbors.append(ip_part)
    except:
        pass
    return list(set(neighbors))

def scan_host(ip):
    # Check if alive first via ping
    alive = is_alive(ip)
    
    open_ports = []
    # If alive or we want to be thorough, check ports
    # Checking ports even if ping fails because some devices block ICMP
    with ThreadPoolExecutor(max_workers=len(COMMON_PORTS)) as executor:
        results = list(executor.map(lambda p: scan_port(ip, p), COMMON_PORTS.keys()))
        open_ports = [p for p in results if p is not None]
    
    if open_ports or alive:
        # Determine protection status
        risky_found = [p for p in open_ports if p in RISKY_PORTS]
        is_protected = len(risky_found) == 0
        
        description = "Unknown Device"
        if 80 in open_ports or 443 in open_ports:
            description = "Web Server / Router Interface"
        elif 22 in open_ports:
            description = "SSH Server / Linux Device"
        elif 3389 in open_ports or 445 in open_ports:
            description = "Windows Machine"
        elif 62078 in open_ports:
            description = "Apple Device (iPhone/iPad)"
        elif 8008 in open_ports or 8009 in open_ports:
            description = "Google Cast / IoT Device"
        elif 5432 in open_ports or 3306 in open_ports:
            description = "Database Server"
        elif alive and not open_ports:
            description = "Pingable Device (No common services)"

        return {
            "ip": ip,
            "status": "Online",
            "open_ports": open_ports,
            "description": description,
            "is_protected": is_protected,
            "risky_ports": risky_found
        }
    return None

def get_network_range():
    local_ip = get_local_ip()
    base_ip = '.'.join(local_ip.split('.')[:-1])
    # Prioritize ARP neighbors then full range
    ips = get_arp_neighbors()
    full_range = [f"{base_ip}.{i}" for i in range(1, 255)]
    # Combine and preserve order (neighbors first)
    seen = set(ips)
    for ip in full_range:
        if ip not in seen:
            ips.append(ip)
    return ips

def main():
    import subprocess # Need this now
    print("Starting improved network scan...")
    network = get_network_range()
    devices = []
    
    # Check if we can do an ARP scan (faster, but needs root)
    try:
        # Attempt a small scapy check
        # scapy.arping(f"{get_local_ip()}/24", timeout=1, verbose=0)
        # If we reach here, we might have some scapy capability
        pass
    except:
        print("Scapy ARP scan failed (probably needs root). Falling back to socket-based scan.")

    with ThreadPoolExecutor(max_workers=50) as executor:
        results = list(executor.map(scan_host, network))
        devices = [r for r in results if r is not None]

    # Add vendor info if possible (MAC address is hard without root/ARP)
    
    with open('scan_results.json', 'w') as f:
        json.dump(devices, f, indent=4)
    
    print(f"Scan complete. Found {len(devices)} devices.")
    for d in devices:
        prot_str = "SAFE" if d['is_protected'] else f"VULNERABLE (Open risky ports: {d['risky_ports']})"
        print(f"{d['ip']} - {d['description']} - {prot_str}")

if __name__ == "__main__":
    main()
