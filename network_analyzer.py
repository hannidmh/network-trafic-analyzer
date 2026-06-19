import re
import json
import argparse
import time
from collections import defaultdict, Counter
from datetime import datetime, timedelta
from pathlib import Path


class Packet:
    """Represents a single network packet."""

    def __init__(self, timestamp, src_ip, dst_ip, src_port, dst_port, protocol, length, flags=""):
        self.timestamp = timestamp
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.src_port = src_port
        self.dst_port = dst_port
        self.protocol = protocol
        self.length = length
        self.flags = flags

    def to_dict(self):
        return {
            "timestamp": self.timestamp.isoformat(),
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "length": self.length,
            "flags": self.flags,
        }


class TrafficAnalyzer:
    """Analyzes network traffic for statistics and anomalies."""

    def __init__(self, threshold_pps=100, threshold_ports=20, threshold_syn=50, top_n=10):
        self.threshold_pps = threshold_pps
        self.threshold_ports = threshold_ports
        self.threshold_syn = threshold_syn
        self.top_n = top_n

        self.packets = []
        self.src_stats = defaultdict(lambda: {"packets": 0, "bytes": 0})
        self.dst_stats = defaultdict(lambda: {"packets": 0, "bytes": 0})
        self.protocol_counter = Counter()
        self.port_counter = Counter()
        self.flows = defaultdict(lambda: {"packets": 0, "bytes": 0})
        self.src_ports_touched = defaultdict(set)
        self.src_syn_count = defaultdict(int)
        self.src_ack_count = defaultdict(int)

    def ingest(self, packet):
        """Ingest a single packet and update all registries."""
        self.packets.append(packet)

        self.src_stats[packet.src_ip]["packets"] += 1
        self.src_stats[packet.src_ip]["bytes"] += packet.length
        self.dst_stats[packet.dst_ip]["packets"] += 1
        self.dst_stats[packet.dst_ip]["bytes"] += packet.length

        self.protocol_counter[packet.protocol] += 1

        if packet.dst_port is not None:
            self.port_counter[(packet.dst_port, packet.protocol)] += 1
            self.src_ports_touched[packet.src_ip].add(packet.dst_port)

        flow_key = tuple(sorted([packet.src_ip, packet.dst_ip]) + [packet.src_port or 0, packet.dst_port or 0, packet.protocol])
        self.flows[flow_key]["packets"] += 1
        self.flows[flow_key]["bytes"] += packet.length

        if "S" in packet.flags and "A" not in packet.flags:
            self.src_syn_count[packet.src_ip] += 1
        if "A" in packet.flags:
            self.src_ack_count[packet.src_ip] += 1

    def detect_anomalies(self):
        """Run detection heuristics and return a list of alerts."""
        alerts = []

        if not self.packets:
            return alerts

        duration = (self.packets[-1].timestamp - self.packets[0].timestamp).total_seconds()
        duration = max(duration, 1)
        pps = len(self.packets) / duration

        if pps > self.threshold_pps:
            alerts.append({
                "type": "VOLUME_SPIKE",
                "severity": "MEDIUM",
                "source": "aggregate",
                "details": f"Global PPS {pps:.1f} exceeds threshold {self.threshold_pps}",
            })

        for src_ip, ports in self.src_ports_touched.items():
            if len(ports) >= self.threshold_ports:
                alerts.append({
                    "type": "PORT_SCAN",
                    "severity": "HIGH",
                    "source": src_ip,
                    "details": f"Touched {len(ports)} unique destination ports",
                })

        for src_ip, syn_count in self.src_syn_count.items():
            ack_count = self.src_ack_count.get(src_ip, 0)
            if syn_count > self.threshold_syn and syn_count > ack_count * 3:
                alerts.append({
                    "type": "SYN_FLOOD",
                    "severity": "HIGH",
                    "source": src_ip,
                    "details": f"{syn_count} SYN vs {ack_count} ACK from this source",
                })

        return alerts

    def build_report(self):
        """Build the final analysis report."""
        if not self.packets:
            return {"summary": {}, "protocols": {}, "top_talkers": [], "top_ports": [], "alerts": []}

        duration = (self.packets[-1].timestamp - self.packets[0].timestamp).total_seconds()
        duration = max(duration, 1)
        total_bytes = sum(p.length for p in self.packets)

        top_talkers = sorted(
            [{"ip": ip, "packets": v["packets"], "bytes": v["bytes"]} for ip, v in self.src_stats.items()],
            key=lambda x: x["packets"],
            reverse=True,
        )[: self.top_n]

        top_ports = sorted(
            [{"port": port, "protocol": proto, "packets": count} for (port, proto), count in self.port_counter.items()],
            key=lambda x: x["packets"],
            reverse=True,
        )[: self.top_n]

        return {
            "summary": {
                "total_packets": len(self.packets),
                "total_bytes": total_bytes,
                "duration_seconds": round(duration, 2),
                "pps": round(len(self.packets) / duration, 2),
            },
            "protocols": dict(self.protocol_counter),
            "top_talkers": top_talkers,
            "top_ports": top_ports,
            "alerts": self.detect_anomalies(),
        }


class LogParser:
    """Parses tcpdump-style text logs into Packet objects."""

    PATTERN = re.compile(
        r"^(?P<ts>\d{2}:\d{2}:\d{2}\.\d+)\s+"
        r"IP\s+(?P<src>[\d\.]+)\.(?P<sport>\d+)\s+>\s+(?P<dst>[\d\.]+)\.(?P<dport>\d+):\s+"
        r"Flags\s+\[(?P<flags>[A-Z\s]+)\].*?"
        r"length\s+(?P<len>\d+)"
    )

    ICMP_PATTERN = re.compile(
        r"^(?P<ts>\d{2}:\d{2}:\d{2}\.\d+)\s+"
        r"IP\s+(?P<src>[\d\.]+)\s+>\s+(?P<dst>[\d\.]+):\s+"
        r"ICMP\s+.*?"
        r"length\s+(?P<len>\d+)"
    )

    UDP_PATTERN = re.compile(
        r"^(?P<ts>\d{2}:\d{2}:\d{2}\.\d+)\s+"
        r"IP\s+(?P<src>[\d\.]+)\.(?P<sport>\d+)\s+>\s+(?P<dst>[\d\.]+)\.(?P<dport>\d+):\s+"
        r"UDP,\s+length\s+(?P<len>\d+)"
    )

    @staticmethod
    def parse_timestamp(ts_str):
        today = datetime.now().strftime("%Y-%m-%d")
        try:
            dt = datetime.strptime(f"{today} {ts_str}", "%Y-%m-%d %H:%M:%S.%f")
            return dt
        except ValueError:
            return datetime.now()

    def parse_line(self, line):
        """Parse a single log line and return a Packet or None."""
        match = self.PATTERN.search(line)
        if match:
            return Packet(
                timestamp=self.parse_timestamp(match.group("ts")),
                src_ip=match.group("src"),
                dst_ip=match.group("dst"),
                src_port=int(match.group("sport")),
                dst_port=int(match.group("dport")),
                protocol="TCP",
                length=int(match.group("len")),
                flags=match.group("flags").replace(" ", ""),
            )

        match = self.UDP_PATTERN.search(line)
        if match:
            return Packet(
                timestamp=self.parse_timestamp(match.group("ts")),
                src_ip=match.group("src"),
                dst_ip=match.group("dst"),
                src_port=int(match.group("sport")),
                dst_port=int(match.group("dport")),
                protocol="UDP",
                length=int(match.group("len")),
                flags="",
            )

        match = self.ICMP_PATTERN.search(line)
        if match:
            return Packet(
                timestamp=self.parse_timestamp(match.group("ts")),
                src_ip=match.group("src"),
                dst_ip=match.group("dst"),
                src_port=None,
                dst_port=None,
                protocol="ICMP",
                length=int(match.group("len")),
                flags="",
            )

        return None


class LiveCapture:
    """Wrapper for scapy live capture. Requires root and scapy installed."""

    def __init__(self, interface="eth0", duration=0):
        self.interface = interface
        self.duration = duration
        self.scapy = None
        try:
            import scapy.all as scapy
            self.scapy = scapy
        except ImportError:
            raise RuntimeError("scapy is required for live capture. Install with: pip install scapy")

    def capture(self, callback):
        """Start live capture and call callback for each packet."""
        if self.duration > 0:
            self.scapy.sniff(iface=self.interface, prn=callback, timeout=self.duration, store=0)
        else:
            self.scapy.sniff(iface=self.interface, prn=callback, store=0)


def format_cli_report(report):
    """Format the report for CLI display."""
    lines = []
    lines.append("=" * 60)
    lines.append("NETWORK TRAFFIC ANALYSIS REPORT")
    lines.append("=" * 60)

    s = report.get("summary", {})
    lines.append(f"Total Packets : {s.get('total_packets', 0)}")
    lines.append(f"Total Bytes   : {s.get('total_bytes', 0)}")
    lines.append(f"Duration (s)  : {s.get('duration_seconds', 0)}")
    lines.append(f"PPS           : {s.get('pps', 0)}")
    lines.append("")

    lines.append("Protocol Distribution")
    lines.append("-" * 30)
    for proto, count in report.get("protocols", {}).items():
        lines.append(f"  {proto:<10} {count}")
    lines.append("")

    lines.append(f"Top Talkers (Top {len(report.get('top_talkers', []))})")
    lines.append("-" * 30)
    for t in report.get("top_talkers", []):
        lines.append(f"  {t['ip']:<20} {t['packets']} pkts  {t['bytes']} bytes")
    lines.append("")

    lines.append(f"Top Ports (Top {len(report.get('top_ports', []))})")
    lines.append("-" * 30)
    for p in report.get("top_ports", []):
        lines.append(f"  {p['protocol']:<6} {p['port']:<6} {p['packets']} pkts")
    lines.append("")

    alerts = report.get("alerts", [])
    if alerts:
        lines.append("ALERTS")
        lines.append("-" * 30)
        for a in alerts:
            lines.append(f"  [{a['severity']:<6}] {a['type']:<15} {a['source']:<20} {a['details']}")
    else:
        lines.append("No anomalies detected.")

    lines.append("=" * 60)
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(
        description="Network Traffic Analyzer — SOC Project",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Offline analysis of synthetic traffic
  python3 network_analyzer.py --input traffic.txt --mode offline --format cli

  # Live capture for 60 seconds (requires root + scapy)
  sudo python3 network_analyzer.py --mode live --interface eth0 --duration 60
        """,
    )
    parser.add_argument("--input", default="traffic.txt", help="Path to offline capture file")
    parser.add_argument("--mode", default="offline", choices=["offline", "live", "pcap"], help="Analysis mode: offline (text file), live (interface), pcap (capture file)")
    parser.add_argument("--interface", default="eth0", help="Network interface for live capture")
    parser.add_argument("--duration", type=int, default=0, help="Capture duration in seconds (0 = infinite)")
    parser.add_argument("--threshold-pps", type=int, default=100, help="PPS threshold for volume alerts")
    parser.add_argument("--threshold-ports", type=int, default=20, help="Unique ports threshold for port scan")
    parser.add_argument("--threshold-syn", type=int, default=50, help="SYN threshold for SYN flood")
    parser.add_argument("--output", default="report.json", help="Path to structured report file")
    parser.add_argument("--format", default="json", choices=["json", "cli"], help="Output format")
    parser.add_argument("--top-n", type=int, default=10, help="Number of top talkers/ports")

    args = parser.parse_args()

    analyzer = TrafficAnalyzer(
        threshold_pps=args.threshold_pps,
        threshold_ports=args.threshold_ports,
        threshold_syn=args.threshold_syn,
        top_n=args.top_n,
    )

    parser_obj = LogParser()

    if args.mode == "pcap":
        input_path = Path(args.input)
        if not input_path.exists():
            print(f"[ERROR] PCAP file not found: {input_path}")
            return

        print(f"[*] Reading PCAP file: {input_path}")
        try:
            from scapy.all import rdpcap
            scapy_packets = rdpcap(str(input_path))
            for scapy_pkt in scapy_packets:
                try:
                    if scapy_pkt.haslayer("IP"):
                        ip = scapy_pkt["IP"]
                        proto = "TCP" if scapy_pkt.haslayer("TCP") else "UDP" if scapy_pkt.haslayer("UDP") else "OTHER"
                        flags = ""
                        sport = None
                        dport = None
                        if scapy_pkt.haslayer("TCP"):
                            tcp = scapy_pkt["TCP"]
                            sport = tcp.sport
                            dport = tcp.dport
                            flags = str(tcp.flags)
                        elif scapy_pkt.haslayer("UDP"):
                            udp = scapy_pkt["UDP"]
                            sport = udp.sport
                            dport = udp.dport

                        pkt = Packet(
                            timestamp=datetime.now(),
                            src_ip=ip.src,
                            dst_ip=ip.dst,
                            src_port=sport,
                            dst_port=dport,
                            protocol=proto,
                            length=len(scapy_pkt),
                            flags=flags,
                        )
                        analyzer.ingest(pkt)
                except Exception:
                    pass
            print(f"[*] Parsed {len(scapy_packets)} packets from PCAP")
        except ImportError:
            print("[ERROR] scapy is required for PCAP reading. Install with: pip install scapy")
            return

        report = analyzer.build_report()

    elif args.mode == "offline":
        input_path = Path(args.input)
        if not input_path.exists():
            print(f"[ERROR] Input file not found: {input_path}")
            return

        with open(input_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                pkt = parser_obj.parse_line(line)
                if pkt:
                    analyzer.ingest(pkt)

        report = analyzer.build_report()

    else:
        print(f"[*] Starting live capture on {args.interface} ...")
        if args.duration > 0:
            print(f"[*] Duration: {args.duration} seconds")
        else:
            print(f"[*] Capturing indefinitely (Ctrl+C to stop)")

        try:
            capture = LiveCapture(interface=args.interface, duration=args.duration)

            def handle_packet(scapy_pkt):
                try:
                    if scapy_pkt.haslayer("IP"):
                        ip = scapy_pkt["IP"]
                        proto = "TCP" if scapy_pkt.haslayer("TCP") else "UDP" if scapy_pkt.haslayer("UDP") else "OTHER"
                        flags = ""
                        sport = None
                        dport = None
                        if scapy_pkt.haslayer("TCP"):
                            tcp = scapy_pkt["TCP"]
                            sport = tcp.sport
                            dport = tcp.dport
                            flags = str(tcp.flags)
                        elif scapy_pkt.haslayer("UDP"):
                            udp = scapy_pkt["UDP"]
                            sport = udp.sport
                            dport = udp.dport

                        pkt = Packet(
                            timestamp=datetime.now(),
                            src_ip=ip.src,
                            dst_ip=ip.dst,
                            src_port=sport,
                            dst_port=dport,
                            protocol=proto,
                            length=len(scapy_pkt),
                            flags=flags,
                        )
                        analyzer.ingest(pkt)
                except Exception:
                    pass

            capture.capture(handle_packet)
        except RuntimeError as e:
            print(f"[ERROR] {e}")
            return
        except KeyboardInterrupt:
            print("\n[!] Capture interrupted by user.")

        report = analyzer.build_report()

    if args.format == "json":
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)
        print(f"[+] Report saved to {args.output}")
    else:
        print(format_cli_report(report))


if __name__ == "__main__":
    main()
