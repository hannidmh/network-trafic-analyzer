# Usage Reference

## Table of Contents

- [Command Syntax](#command-syntax)
- [Arguments](#arguments)
- [Execution Modes](#execution-modes)
- [Examples](#examples)
- [Exit Codes](#exit-codes)
- [Troubleshooting](#troubleshooting)

---

## Command Syntax

```bash
python3 network_analyzer.py [OPTIONS]
```

All configuration is flag-based. No positional arguments are required.

---

## Arguments

### `--input`

| | |
|---|---|
| **Type** | `str` (filesystem path) |
| **Default** | `traffic.txt` |
| **Applies to** | `offline` and `pcap` modes |
| **Description** | Path to the capture file. Text file for `offline` mode; `.pcap`/`.pcapng` for `pcap` mode. |

---

### `--mode`

| | |
|---|---|
| **Type** | `choice`: `offline`, `pcap`, or `live` |
| **Default** | `offline` |
| **Description** | Selects the analysis mode. `offline` reads a text file; `pcap` reads a binary `.pcap`/`.pcapng`; `live` captures from a network interface. |

---

### `--interface`

| | |
|---|---|
| **Type** | `str` |
| **Default** | `eth0` |
| **Applies to** | `live` mode only |
| **Description** | Network interface to capture from (e.g., `eth0`, `wlan0`, `lo`). |

---

### `--duration`

| | |
|---|---|
| **Type** | `int` (seconds) |
| **Default** | `0` |
| **Applies to** | `live` mode only |
| **Description** | Capture duration. `0` means capture indefinitely until interrupted (`Ctrl+C`). |

---

### `--threshold-pps`

| | |
|---|---|
| **Type** | `int` |
| **Default** | `100` |
| **Description** | Global packets-per-second threshold. If exceeded, a `VOLUME_SPIKE` alert is raised. |

---

### `--threshold-ports`

| | |
|---|---|
| **Type** | `int` |
| **Default** | `20` |
| **Description** | Unique destination ports per source IP. If exceeded, a `PORT_SCAN` alert is raised. |

---

### `--threshold-syn`

| | |
|---|---|
| **Type** | `int` |
| **Default** | `50` |
| **Description** | Minimum SYN packet count from a single source before evaluating the SYN/ACK ratio for `SYN_FLOOD` detection. |

---

### `--output`

| | |
|---|---|
| **Type** | `str` (filesystem path) |
| **Default** | `report.json` |
| **Description** | Path to the structured report file. Only written when `--format json` is selected. |

---

### `--format`

| | |
|---|---|
| **Type** | `choice`: `json` or `cli` |
| **Default** | `json` |
| **Description** | Output format. `json` writes a structured file; `cli` prints a formatted table to stdout. |

---

### `--top-n`

| | |
|---|---|
| **Type** | `int` |
| **Default** | `10` |
| **Description** | Number of top talkers and top ports to include in the report. |

---

## Execution Modes

### Mode 1: Offline Analysis

Reads a pre-generated text capture file, processes every packet, computes statistics, and emits a report.

```bash
python3 network_analyzer.py --input traffic.txt --mode offline --format cli
```

Use cases: post-incident triage, training, baseline establishment, threshold tuning.

### Mode 3: PCAP Analysis

Reads a binary `.pcap` or `.pcapng` file using `scapy`'s `rdpcap()`, processes every packet, and emits a report.

```bash
python3 network_analyzer.py --input capture.pcap --mode pcap --format cli
```

Use cases: incident triage from Wireshark exports, `tcpdump -w` captures, CTF challenges, forensic evidence review.

### Mode 2: Live Capture

Opens a raw socket on the specified interface, captures packets in real time, and prints/saves a report upon termination.

```bash
sudo python3 network_analyzer.py --mode live --interface eth0 --duration 60 --format cli
```

Use cases: real-time monitoring, attack observation, network troubleshooting.

Terminate with `Ctrl+C` if `--duration 0`. The tool catches `KeyboardInterrupt` and generates the final report before exiting.

---

## Examples

### Generate and Analyze Synthetic Traffic

```bash
python3 generate_traffic.py -n 1000 -o traffic.txt
python3 network_analyzer.py --input traffic.txt --mode offline --format cli
```

Result: 1000 synthetic packets are generated with embedded attack patterns. The analyzer detects and reports port scans and SYN floods.

### Analyze a Wireshark PCAP Export

```bash
# In Wireshark: File → Export Specified Packets → save as capture.pcap
python3 network_analyzer.py \
  --input capture.pcap \
  --mode pcap \
  --threshold-ports 15 \
  --format cli
```

Result: Reads a binary `.pcap` file exported from Wireshark and applies the same detection heuristics.

### Aggressive Detection Profile

```bash
python3 network_analyzer.py \
  --input traffic.txt \
  --threshold-pps 50 \
  --threshold-ports 10 \
  --threshold-syn 20 \
  --format cli
```

Result: Lower thresholds trigger more alerts. Useful for high-security environments or honeypots.

### Conservative Detection Profile

```bash
python3 network_analyzer.py \
  --input traffic.txt \
  --threshold-pps 500 \
  --threshold-ports 50 \
  --threshold-syn 200 \
  --format cli
```

Result: Higher thresholds reduce false positives on busy networks. Suitable for corporate environments with mixed traffic.

### Live Capture with JSON Report

```bash
sudo python3 network_analyzer.py \
  --mode live \
  --interface eth0 \
  --duration 300 \
  --output capture_report.json \
  --format json
```

Result: 5 minutes of live traffic is captured. A structured JSON report is written to `capture_report.json` for downstream processing or SIEM ingestion.

### Analyze a Real tcpdump Output

```bash
tcpdump -nn -i eth0 -c 1000 > real_traffic.txt
python3 network_analyzer.py --input real_traffic.txt --mode offline --format cli
```

Result: Real network traffic is captured with `tcpdump` and analyzed without root access for the analysis phase.

---

## Exit Codes

| Code | Meaning |
|------|---------|
| `0` | Success (analysis completed or capture interrupted cleanly) |
| `1` | Fatal error (file not found, `scapy` missing, permission denied) |

---

## Troubleshooting

### "Input file not found: traffic.txt"

Generate synthetic traffic first:
```bash
python3 generate_traffic.py -n 500 -o traffic.txt
```

Or verify the path to your capture file.

### "scapy is required for live capture" or "scapy is required for PCAP reading"

Install the optional dependency:
```bash
pip install scapy
```

Or use `offline` mode with a pre-recorded text file.

### "Permission denied" during live capture

Raw socket capture requires root privileges:
```bash
sudo python3 network_analyzer.py --mode live --interface eth0
```

On macOS, you may need to grant permissions to Python in System Preferences → Security & Privacy.

### No alerts detected

Possible causes:
- Thresholds are too high for the traffic volume. Lower them for testing.
- The capture file contains no attack patterns. Use `generate_traffic.py` with `--ratio 0.5` for more aggressive traffic.
- For `offline` mode: the parser regex does not match your log format. Verify that your file matches the expected `tcpdump -nn` output style.
- For `pcap` mode: `scapy` may fail to decode certain link-layer types or encapsulated protocols.
