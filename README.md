# LAN Device Scanner & Dashboard

A lightweight network security tool that scans your local network, identifies connected devices, and checks for potential security vulnerabilities.

## Features
- **Network Discovery**: Automatically detects active devices on your local network.
- **Device Fingerprinting**: Categorizes devices (Router, Windows, Linux, Database) based on open ports.
- **Security Auditing**: Flags devices as "Vulnerable" if risky services like Telnet, FTP, or SMB are exposed.
- **Web Dashboard**: Real-time interface to view results and trigger new scans.

## Prerequisites
- **Python 3.12+**
- (Optional) **Root/Administrator privileges**: Recommended for faster ARP-based scanning via Scapy. If run without root, the scanner automatically falls back to a socket-based port scan.

## Installation

1. Clone or navigate to the project directory:
   ```bash
   cd lan-scan
   ```

2. Install the required dependencies:
   ```bash
   pip install -r requirements.txt
   ```

## Usage

### 1. Run the Dashboard (Recommended)
Start the FastAPI server to access the web interface:
```bash
python3 main.py
```
Open your browser and go to: **[http://localhost:8000](http://localhost:8000)**

### 2. Run the Scanner Standalone
If you only want to perform a scan and see the results in the terminal:
```bash
python3 scanner.py
```
This will generate or update `scan_results.json`.

## How the Protection Check Works
The scanner evaluates "adequate protection" by checking for the following risky open ports:
- **21 (FTP)** & **23 (Telnet)**: Unencrypted protocols.
- **445 (SMB)** & **135/139 (RPC/NetBIOS)**: Common targets for network-based attacks.
- **3389 (RDP)** & **5900 (VNC)**: Remote desktop services that should not be exposed.

If any of these ports are open, the device is flagged as **Vulnerable** on the dashboard.

## File Structure
- `main.py`: The FastAPI web server and Dashboard UI.
- `scanner.py`: The multi-threaded network scanning engine.
- `requirements.txt`: Project dependencies.
- `scan_results.json`: Cached scan data.
