# Network Traffic Analyzer

Real-time and offline packet capture analyzer with protocol breakdown, flow statistics, and anomaly detection. Parses packet data from either a text-formatted capture file (simulation mode) or a live network interface via `scapy` (live mode), computes flow statistics, and raises alerts on anomalous patterns such as port scans, SYN floods, and unusual protocol distributions.

---

## Table of Contents

- [Overview](#overview)
- [Architecture](#architecture)
- [Installation](#installation)
- [Usage](#usage)
- [Configuration](#configuration)
- [Detection Capabilities](#detection-capabilities)
- [Output Format](#output-format)
- [Security Considerations](#security-considerations)
- [Project Structure](#project-structure)
- [License](#license)

---

## Overview

**Network Traffic Analyzer** is a Python-based network forensics and monitoring tool. It reads packet data from a text-formatted capture file, a binary `.pcap`/`.pcapng` file, or a live network interface via `scapy`, computes flow statistics, and raises alerts on anomalous patterns such as port scans, SYN floods, and unusual protocol distributions.

### Key Features

| Feature | Description |
|---------|-------------|
| Offline PCAP text analysis | Parses `tcpdump`-style text output without root privileges |
| Offline binary PCAP analysis | Reads `.pcap`/`.pcapng` files via `scapy` |
| Live capture (optional) | Interfaces with `scapy` for real-time interface sniffing |
| Protocol statistics | Breakdown by IP, TCP, UDP, ICMP, and top ports |
| Flow tracking | Per-conversation byte and packet counts |
| Anomaly detection | Port scan detection, SYN flood detection, volume thresholding |
| Summary reports | JSON or formatted CLI output with top talkers and alerts |

### Use Cases

- **SOC training**: Understands PCAP analysis, flow correlation, and anomaly detection
- **Incident triage**: Rapidly characterize traffic captured during a security event
- **Network baseline**: Establish normal traffic profiles and detect deviations
- **Honeypot monitoring**: Analyze attacker network behavior post-compromise

---

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                   Network Traffic Analyzer                  │
├─────────────────────────────────────────────────────────────┤
│                                                             │
│  ┌──────────────┐    ┌──────────────┐    ┌──────────────┐   │
│  │ Input Layer  │───▶│ Parser       │───▶│ Analysis     │   │
│  │ (file/live)  │    │ Engine       │    │ Engine       │   │
│  └──────────────┘    └──────────────┘    └──────────────┘   │
│                             │                    │          │
│                             ▼                    ▼          │
│                      ┌──────────────┐    ┌──────────────┐   │
│                      │ Packet       │    │ Flow         │   │
│                      │ Registry     │    │ Statistics   │   │
│                      └──────────────┘    └──────────────┘   │
│                             │                    │          │
│                             ▼                    ▼          │
│                      ┌──────────────┐    ┌──────────────┐   │
│                      │ Anomaly      │    │ Reporter     │   │
│                      │ Detection    │    │ (JSON/CLI)   │   │
│                      └──────────────┘    └──────────────┘   │
│                                                             │
└─────────────────────────────────────────────────────────────┘
```

For detailed data flow, class design, and algorithmic details, see [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

---

## Installation

### Prerequisites

- Python 3.8 or higher
- For live capture: `scapy` and root privileges (`sudo`)
- For offline analysis: no external dependencies (stdlib only)

### Setup

```bash
git clone https://github.com/hannidmh/network-trafic-analyzer
cd network-traffic-analyzer
```

Install optional dependencies for live capture:

```bash
pip install -r requirements.txt
```

---

## Usage

### Offline Analysis (Simulation Mode)

Generate synthetic traffic and analyze:

```bash
python3 generate_traffic.py -n 500 -o traffic.txt
python3 network_analyzer.py --input traffic.txt --mode offline --threshold-pps 100
```

### Binary PCAP Analysis (Requires Scapy)

Analyze a `.pcap` file exported from Wireshark or captured with `tcpdump -w`:

```bash
python3 network_analyzer.py --input capture.pcap --mode pcap --format cli
```

### Live Capture (Requires Root + Scapy)

```bash
sudo python3 network_analyzer.py --interface eth0 --mode live --duration 60
```

For the full command reference, see [`docs/USAGE.md`](docs/USAGE.md).

---

## Configuration

| Parameter | Default | Description |
|-----------|---------|-------------|
| `--input` | `traffic.txt` | Path to offline capture file |
| `--mode` | `offline` | `offline` (text file), `pcap` (capture file), or `live` (interface) |
| `--interface` | `eth0` | Network interface for live capture |
| `--duration` | `0` | Capture duration in seconds (0 = infinite) |
| `--threshold-pps` | `100` | Packets-per-second threshold for volume alerts |
| `--threshold-ports` | `20` | Unique ports touched for port-scan alert |
| `--threshold-syn` | `50` | SYN packets without ACK for SYN-flood alert |
| `--output` | `report.json` | Path to structured report file |
| `--format` | `json` | `json` or `cli` output format |
| `--top-n` | `10` | Number of top talkers/ports to display |

For tuning guidance, see [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md).

---

## Detection Capabilities

### Port Scan Detection

Identifies horizontal and vertical port scans by counting unique destination ports per source IP within the analysis window.

### SYN Flood Detection

Flags sources emitting a high volume of TCP SYN packets without corresponding ACK responses, indicating a potential DoS or SYN flood attack.

### Volume Anomaly Detection

Triggers when total packets-per-second or bytes-per-second exceed the configured threshold, indicating traffic spikes or DDoS conditions.

### Protocol Distribution Analysis

Flags deviations from baseline protocol ratios (e.g., sudden spike in ICMP traffic suggesting a ping sweep or Smurf attack).

---

## Output Format

### JSON Report Structure

```json
{
  "summary": {
    "total_packets": 500,
    "total_bytes": 42000,
    "duration_seconds": 30,
    "pps": 16.7
  },
  "protocols": {
    "TCP": 350,
    "UDP": 120,
    "ICMP": 30
  },
  "top_talkers": [
    {"ip": "192.168.1.10", "packets": 200, "bytes": 18000}
  ],
  "top_ports": [
    {"port": 80, "protocol": "TCP", "packets": 150}
  ],
  "alerts": [
    {
      "type": "PORT_SCAN",
      "severity": "HIGH",
      "source": "192.168.1.55",
      "details": "Touched 45 unique ports in 10s"
    }
  ]
}
```

---

## Security Considerations

- **Live capture requires root** — `scapy` needs raw socket access. Always run with least privilege and audit `sudo` usage.
- **Sensitive data** — Packet captures may contain credentials, cookies, or PII. Treat capture files as confidential.
- **Production sniffing** — This tool is educational. For production network monitoring, use `tcpdump`, `Zeek`, or commercial NDR solutions.

---

## Project Structure

```
network-traffic-analyzer/
├── network_analyzer.py      # Main analysis engine
├── generate_traffic.py      # Synthetic traffic generator
├── requirements.txt         # Optional: scapy for live capture
├── README.md                # Project overview
└── docs/
    ├── ARCHITECTURE.md      # Detailed design & algorithms
    ├── USAGE.md             # Command reference & examples
    └── CONFIGURATION.md     # Tuning & environment guide
```

---

