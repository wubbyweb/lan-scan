# LAN Scanner Dashboard

A premium, full-stack network security dashboard that scans your local network, identifies all connected devices (computers, phones, IoT, etc.), and analyzes them for security vulnerabilities.

![Dashboard Preview](https://raw.githubusercontent.com/username/lan-scan-tree/main/preview.png) *(Placeholder)*

## Features

- **Device Discovery:** Uses ARP and ICMP sweeps to find every IP-connected device on your subnet.
- **Fingerprinting:** Identifies device types (Router, Phone, PC, Printer, etc.) and manufacturers using MAC OUI databases and service discovery.
- **Security Analysis:** Scans 30+ common ports and flags critical vulnerabilities like:
    - Unencrypted services (Telnet, FTP, HTTP)
    - Exposed databases (MySQL, MSSQL)
    - Remote access risks (RDP, VNC, SMB)
    - IoT protocol exposures (MQTT, UPnP)
- **Interactive Dashboard:** Premium dark-mode UI with glassmorphism, real-time scanning radar, device filtering, and detailed security reports.

## Prerequisites

- **Python 3.12+**
- **Node.js 22+**
- **Sudo Privileges:** Required for certain raw-socket network scanning operations (especially ARP discovery).

## Installation

1. **Clone the repository:**
   ```bash
   git clone <repository-url>
   cd lan-scan-tree
   ```

2. **Install Python dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

3. **Install Frontend dependencies:**
   ```bash
   npm install
   ```

## Running the Application

You need to run both the backend API and the frontend development server.

### 1. Start the Backend (API)
```bash
# From the project root
python3 server.py
```
The API will be available at `http://localhost:8099`.

### 2. Start the Frontend
```bash
# In a new terminal
npm run dev
```
The dashboard will be available at `http://localhost:5173`.

## Security Rules Analyzed

| Severity | Finding | Description |
|---|---|---|
| 🔴 **Critical** | Telnet / FTP | Plaintext credentials exposure |
| 🟠 **High** | SMB (445) | Vulnerable to EternalBlue/WannaCry |
| 🟠 **High** | RDP / VNC | High-risk remote desktop exposure |
| 🟡 **Medium** | HTTP Only | No encryption for management panels |
| 🟡 **Medium** | Unencrypted MQTT | IoT data leakage |

## Tech Stack

- **Backend:** Python, FastAPI, Scapy, Uvicorn
- **Frontend:** Vanilla JS, Vite, CSS3 (Custom Design System)
- **Aesthetics:** Glassmorphism, CSS Gradients, Micro-animations

## Disclaimer

*This tool is for educational and authorized security auditing purposes only. Only scan networks you own or have explicit permission to audit.*
