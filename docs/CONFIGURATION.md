# Configuration Guide

## Table of Contents

- [Parameter Reference](#parameter-reference)
- [Threshold Tuning](#threshold-tuning)
- [Environment Profiles](#environment-profiles)
- [Output Format Selection](#output-format-selection)
- [Performance Considerations](#performance-considerations)

---

## Parameter Reference

| Parameter | CLI Flag | Type | Default | Range | Notes |
|-----------|----------|------|---------|-------|-------|
| Input file | `--input` | path | `traffic.txt` | any readable file | Offline and PCAP modes |
| Mode | `--mode` | choice | `offline` | `offline`, `pcap`, `live` | Determines input source |
| Interface | `--interface` | string | `eth0` | any interface name | Live mode only |
| Duration | `--duration` | integer (s) | `0` | `0 – 86400` | `0` = infinite |
| PPS threshold | `--threshold-pps` | integer | `100` | `1 – 10000` | Global volume alert |
| Port threshold | `--threshold-ports` | integer | `20` | `1 – 65535` | Port scan alert |
| SYN threshold | `--threshold-syn` | integer | `50` | `1 – 10000` | SYN flood alert |
| Output file | `--output` | path | `report.json` | any writable path | JSON mode only |
| Format | `--format` | choice | `json` | `json`, `cli` | Report style |
| Top N | `--top-n` | integer | `10` | `1 – 100` | Ranked lists length |

---

## Threshold Tuning

### Port Scan Threshold (`--threshold-ports`)

| Value | Behavior | Best For |
|-------|----------|----------|
| `5 – 10` | Very aggressive | Honeypots, high-security networks |
| `15 – 25` | Balanced | Default; catches most scanners |
| `50 – 100` | Conservative | NAT gateways, busy servers |

A web crawler or legitimate multi-service client may touch 5–10 ports. A typical `nmap` scan touches 100–1000 ports.

### SYN Flood Threshold (`--threshold-syn`)

| Value | Behavior | Best For |
|-------|----------|----------|
| `10 – 20` | Aggressive | Immediate SYN flood detection |
| `30 – 60` | Balanced | Default; tolerates short bursts |
| `100+` | Conservative | High-traffic APIs, load balancers |

The SYN/ACK ratio check (`SYN > 3 × ACK`) provides additional filtering. A legitimate client with 50 SYNs should have at least 17 ACKs. An attacker with 50 SYNs and 0 ACKs triggers the alert.

### Volume Spike Threshold (`--threshold-pps`)

| Value | Context |
|-------|---------|
| `10 – 50` | Small server, low traffic baseline |
| `100 – 500` | Medium web server, API gateway |
| `1000+` | High-traffic CDN, DDoS mitigation appliance |

Measure your baseline PPS during normal operations and set the threshold to 2×–3× the baseline.

---

## Environment Profiles

### Honeypot / Lab Network

```bash
python3 network_analyzer.py \
  --mode live \
  --interface eth0 \
  --threshold-pps 10 \
  --threshold-ports 5 \
  --threshold-syn 10 \
  --format cli
```

Rationale: No legitimate traffic expected. Any scan or flood is an immediate alert.

### Small Web Server (VPS)

```bash
python3 network_analyzer.py \
  --input /var/log/tcpdump.txt \
  --threshold-pps 200 \
  --threshold-ports 25 \
  --threshold-syn 75 \
  --format json \
  --output /var/log/net_report.json
```

Rationale: Moderate web traffic with occasional bursts. Thresholds tuned to avoid false positives from legitimate crawlers and API clients.

### Corporate LAN (Multiple Users)

```bash
python3 network_analyzer.py \
  --input /captures/lan_traffic.txt \
  --threshold-pps 1000 \
  --threshold-ports 50 \
  --threshold-syn 200 \
  --top-n 25 \
  --format json
```

Rationale: High baseline traffic, many internal hosts. Focus on large-volume anomalies and widespread scanning rather than per-host port counts.

### Post-Incident Forensics

```bash
python3 network_analyzer.py \
  --input /evidence/incident_2024-06-01.pcap.txt \
  --threshold-pps 1 \
  --threshold-ports 1 \
  --threshold-syn 1 \
  --format cli
```

Rationale: Maximum sensitivity during investigation. Every anomalous pattern is surfaced for manual review.

---

## Output Format Selection

### JSON (`--format json`)

Best for:
- SIEM ingestion (Splunk, ELK, Wazuh)
- Automated downstream processing
- Historical comparison and trending
- Cron-scheduled batch analysis

### CLI (`--format cli`)

Best for:
- Interactive terminal sessions
- Training and demonstrations
- Quick triage during incident response
- Ad-hoc live capture sessions

---

## Performance Considerations

### Memory Scaling

Memory usage grows with the number of unique sources, destinations, and flows observed.

| Scale | Approx. Memory | Recommendation |
|-------|----------------|----------------|
| 1,000 packets | < 5 MB | Any machine |
| 10,000 packets | ~10 MB | Laptop/VM |
| 100,000 packets | ~50 MB | Dedicated process |
| 1,000,000+ packets | > 200 MB | Stream processing or on-disk storage |

For large captures, consider:
- Using `tcpdump` with BPF filters to pre-filter relevant traffic
- Running the analyzer on a subset (e.g., first 10,000 packets)
- Exporting to a database-backed flow collector

### CPU Scaling

Per-packet processing is dominated by regex matching and dictionary updates. Expected throughput:
- **Offline mode**: ~50,000 packets/second on a modern CPU
- **Live mode**: I/O bound by network interface speed; CPU is not the bottleneck

### Disk I/O

- **Input file**: Sequential read, OS-buffered
- **JSON output**: Single write at the end of analysis
- **No intermediate disk writes** during ingestion

---

## Integration with Other Tools

| Tool | Integration Pattern |
|------|---------------------|
| `tcpdump` | `tcpdump -nn -i eth0 > capture.txt` → analyze offline |
| `tshark` | `tshark -T fields -e ip.src -e ip.dst ...` → custom parser extension |
| `Zeek` | Use Zeek for production flow logs; this tool for quick triage |
| `ELK` | Ingest JSON reports via Filebeat or Logstash |
| `cron` | Schedule `--mode offline` with `--format json` for periodic baselines |
