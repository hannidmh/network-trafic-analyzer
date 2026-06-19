# Architecture

## Table of Contents

- [System Overview](#system-overview)
- [Component Diagram](#component-diagram)
- [Data Flow](#data-flow)
- [Class Design](#class-design)
- [Detection Algorithms](#detection-algorithms)
- [Error Handling](#error-handling)
- [Design Decisions](#design-decisions)

---

## System Overview

The Network Traffic Analyzer is a single-process Python application that bridges offline network forensics and lightweight real-time monitoring. It ingests packets from either a text-formatted capture file or a live network interface, builds in-memory statistics, and applies heuristic anomaly detection.

Three operational modes are supported:

| Mode | Input Source | Privilege Level | Use Case |
|------|-------------|-----------------|----------|
| **Offline** | Text file (`tcpdump` style) | User | Forensic analysis, threshold tuning, training |
| **PCAP** | Binary `.pcap`/`.pcapng` via `scapy` | User | Wireshark exports, `tcpdump -w` captures, CTFs |
| **Live** | Raw socket via `scapy` | Root (`sudo`) | Real-time monitoring, incident response |

---

## Component Diagram

```
┌─────────────────────────────────────────────────────────────┐
│                   Network Traffic Analyzer                    │
├─────────────────────────────────────────────────────────────┤
│                                                             │
│  ┌──────────────┐    ┌──────────────┐    ┌──────────────┐  │
│  │ Input Layer  │───▶│ Log Parser   │───▶│ Traffic      │  │
│  │ (file/live)  │    │ (Regex)      │    │ Analyzer     │  │
│  └──────────────┘    └──────────────┘    └──────────────┘  │
│                             │                    │          │
│                             ▼                    ▼          │
│                      ┌──────────────┐    ┌──────────────┐  │
│                      │ Packet       │    │ Statistics   │  │
│                      │ Registry     │    │ Engine       │  │
│                      └──────────────┘    └──────────────┘  │
│                             │                    │          │
│                             ▼                    ▼          │
│                      ┌──────────────┐    ┌──────────────┐  │
│                      │ Anomaly      │    │ Reporter     │  │
│                      │ Detection    │    │ (JSON/CLI)   │  │
│                      └──────────────┘    └──────────────┘  │
│                                                             │
└─────────────────────────────────────────────────────────────┘
```

---

## Data Flow

### 1. Ingestion

```
Input Source
    │
    ├── Offline: text file line-by-line
    ├── PCAP: scapy rdpcap() iteration
    └── Live: scapy sniff callback per packet
    │
    ▼
[ Log Parser / Packet Converter ]
    │
    ├── Offline: regex-based text parsing
    ├── PCAP: scapy layer extraction (IP/TCP/UDP/ICMP)
    └── Live: scapy layer extraction (IP/TCP/UDP/ICMP)
    │
    └── Return standardized Packet object
    │
    ▼
Packet Object ──▶ {timestamp, src_ip, dst_ip, src_port, dst_port, protocol, length, flags}
```

### 2. Analysis

```
Packet Object
    │
    ▼
[ TrafficAnalyzer.ingest() ]
    │
    ├── Update per-source counters (packets, bytes)
    ├── Update per-destination counters
    ├── Update protocol distribution
    ├── Update top ports (TCP/UDP)
    ├── Update flow table (bidirectional conversation key)
    ├── Update per-source unique port set (port scan tracking)
    └── Update SYN/ACK counters (flood detection)
```

### 3. Detection & Reporting

```
Statistics Registry
    │
    ▼
[ detect_anomalies() ]
    │
    ├── Volume spike: global PPS > threshold
    ├── Port scan: unique dst ports per source > threshold
    ├── SYN flood: SYN count >> ACK count per source
    └── Protocol deviation: (future extension)
    │
    ▼
[ Reporter ]
    │
    ├── JSON: structured file with summary, stats, alerts
    └── CLI: formatted human-readable table
```

---

## Class Design

### `Packet`

Value object representing a single network packet.

| Field | Type | Description |
|-------|------|-------------|
| `timestamp` | `datetime` | Packet arrival time |
| `src_ip` | `str` | Source IPv4 address |
| `dst_ip` | `str` | Destination IPv4 address |
| `src_port` | `int` or `None` | Source port (TCP/UDP) |
| `dst_port` | `int` or `None` | Destination port (TCP/UDP) |
| `protocol` | `str` | `TCP`, `UDP`, `ICMP`, or `OTHER` |
| `length` | `int` | Packet payload length in bytes |
| `flags` | `str` | TCP flags (e.g., `S`, `SA`, `PA`, `A`) |

### `LogParser`

Parses `tcpdump`-style text lines into `Packet` objects using compiled regex patterns.

| Method | Responsibility |
|--------|---------------|
| `parse_timestamp(ts_str)` | Converts `HH:MM:SS.mmm` to `datetime` with today's date |
| `parse_line(line)` | Applies regexes in order (TCP → UDP → ICMP); returns `Packet` or `None` |

**Regex Patterns**:
- **TCP**: `HH:MM:SS.mmm IP src.sport > dst.dport: Flags [F], seq X, win Y, length Z`
- **UDP**: `HH:MM:SS.mmm IP src.sport > dst.dport: UDP, length Z`
- **ICMP**: `HH:MM:SS.mmm IP src > dst: ICMP ..., length Z`

### `TrafficAnalyzer`

Core statistics and detection engine.

| Attribute | Type | Description |
|-----------|------|-------------|
| `packets` | `list[Packet]` | Complete packet history (optional, for debugging) |
| `src_stats` | `dict[str, dict]` | Per-source IP: `{packets, bytes}` |
| `dst_stats` | `dict[str, dict]` | Per-destination IP: `{packets, bytes}` |
| `protocol_counter` | `Counter` | Protocol frequency distribution |
| `port_counter` | `Counter` | Frequency of `(port, protocol)` tuples |
| `flows` | `dict[tuple, dict]` | Per-conversation stats (5-tuple key) |
| `src_ports_touched` | `dict[str, set]` | Unique destination ports per source |
| `src_syn_count` | `dict[str, int]` | SYN-only packets per source |
| `src_ack_count` | `dict[str, int]` | ACK-containing packets per source |

| Method | Responsibility |
|--------|---------------|
| `ingest(packet)` | Updates all registries with a single packet |
| `detect_anomalies()` | Evaluates heuristics and returns alert list |
| `build_report()` | Compiles final JSON-ready report structure |

### `LiveCapture`

Thin wrapper around `scapy.all.sniff()`.

| Method | Responsibility |
|--------|---------------|
| `__init__(interface, duration)` | Validates `scapy` availability; stores capture params |
| `capture(callback)` | Starts sniffing; calls `callback` for each packet |

### `format_cli_report(report)`

Pure function. Converts the JSON report structure into a human-readable ASCII table for terminal display.

---

## Detection Algorithms

### Port Scan Detection

**Logic**: For each source IP, count the number of unique destination ports observed across all packets. If the count exceeds `threshold_ports`, raise a `PORT_SCAN` alert.

**Why this works**: Legitimate clients typically connect to a small number of well-known ports (80, 443, 22). A scanner probes many ports sequentially.

**Limitations**: 
- Does not distinguish horizontal vs. vertical scans
- A NAT gateway with many internal clients may appear as a single source with many ports

**Time Complexity**: `O(1)` per packet (set insertion). Space: `O(S × P)` where `S` is sources and `P` is average ports per source.

### SYN Flood Detection

**Logic**: For each source IP, compare `SYN_count` against `ACK_count`. If `SYN > threshold_syn` AND `SYN > 3 × ACK`, flag as `SYN_FLOOD`.

**Why this works**: A SYN flood sends many connection initiation packets (SYN) without completing the handshake (SYN-ACK → ACK). A legitimate client should have roughly balanced SYN and ACK counts.

**Threshold**: `threshold_syn` (default 50) is the minimum absolute SYN count before evaluating the ratio. Prevents false positives on low-volume legitimate traffic.

### Volume Spike Detection

**Logic**: Compute global packets-per-second (`total_packets / duration_seconds`). If `PPS > threshold_pps`, raise a `VOLUME_SPIKE` alert.

**Why this works**: DDoS attacks and network scans cause a sudden, sustained increase in packet rate. Baseline PPS is typically low for small servers.

---

## Error Handling

| Error Scenario | Handling Strategy |
|----------------|-------------------|
| Input file not found | Exit with error message |
| `scapy` not installed | `RuntimeError` with install instructions |
| Live capture without root | `scapy` raises `PermissionError`; propagated to user |
| Malformed log line | Silently skipped (returns `None` from parser) |
| Empty capture file | Returns empty report with zeroed statistics |
| `KeyboardInterrupt` during live capture | Graceful shutdown, final report generated |

---

## Design Decisions

### Text-Based Offline Format

The offline parser consumes `tcpdump -nn` text output rather than binary PCAP. This decision eliminates dependencies on `libpcap` and `scapy` for the simulation mode, making the tool accessible on any Python installation without compilation or root access.

### In-Memory Statistics

All counters, registries, and flow tables are stored in RAM. This provides zero-latency queries and simple deployment, at the cost of state loss on restart and memory growth proportional to traffic volume. For high-volume captures (>100k packets), consider streaming analysis or on-disk aggregation.

### No Persistent Flow Database

Flows are tracked as dictionary keys but not written to disk. This is appropriate for training and triage. A production-grade tool would persist flows to SQLite, Elasticsearch, or a dedicated flow collector (e.g., `nfdump`, `Zeek`).

### Optional `scapy` Dependency

`scapy` is listed in `requirements.txt` but is not imported at startup unless `--mode live` or `--mode pcap` is selected. The offline text mode runs entirely on the standard library. This lazy-loading pattern prevents dependency failures in restricted environments.

### Regex Over Structured Parser

Regex was chosen because:
- `tcpdump` text output is stable and well-documented
- No additional parser library is needed for the text mode
- The format is line-oriented, making regex efficient and readable

For binary `.pcap` and `.pcapng` files, the `--mode pcap` path uses `scapy`'s `rdpcap()` and layer extraction, bypassing the regex parser entirely.
