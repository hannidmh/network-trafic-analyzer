import random
import argparse
from datetime import datetime, timedelta


def generate_traffic(filename="traffic.txt", num_packets=500, attacker_ratio=0.3):
    """Generate a synthetic tcpdump-style text log with normal and attack traffic."""
    
    ips = {
        "normal": ["192.168.1.10", "192.168.1.11", "192.168.1.12", "10.0.0.5"],
        "server": ["10.0.0.1", "10.0.0.2"],
        "attacker": ["192.168.1.55", "203.0.113.45"],
    }
    
    ports = {
        "web": [80, 443],
        "dns": [53],
        "ssh": [22],
        "ftp": [21],
        "mail": [25, 587],
        "random": list(range(1, 65535)),
    }
    
    now = datetime.now()
    
    with open(filename, "w", encoding="utf-8") as f:
        for i in range(num_packets):
            offset_ms = random.randint(0, 30000)
            ts = now - timedelta(milliseconds=offset_ms)
            ts_str = ts.strftime("%H:%M:%S.%f")[:-3]
            
            roll = random.random()
            
            if roll < attacker_ratio * 0.5:
                # Port scan traffic (SYN on many ports)
                src = random.choice(ips["attacker"])
                dst = random.choice(ips["server"])
                sport = random.randint(40000, 65000)
                dport = random.randint(1, 1000)
                length = random.randint(40, 60)
                f.write(f"{ts_str} IP {src}.{sport} > {dst}.{dport}: Flags [S], seq {random.randint(100000, 999999)}, win 64240, length {length}\n")
            
            elif roll < attacker_ratio:
                # SYN flood (many SYN, no ACK)
                src = random.choice(ips["attacker"])
                dst = random.choice(ips["server"])
                sport = random.randint(40000, 65000)
                dport = 80
                length = random.randint(40, 60)
                f.write(f"{ts_str} IP {src}.{sport} > {dst}.{dport}: Flags [S], seq {random.randint(100000, 999999)}, win 64240, length {length}\n")
            
            elif roll < 0.8:
                # Normal TCP traffic (HTTP/HTTPS)
                src = random.choice(ips["normal"])
                dst = random.choice(ips["server"])
                sport = random.randint(40000, 65000)
                dport = random.choice(ports["web"])
                length = random.randint(200, 1500)
                flags = random.choice(["S", "SA", "PA", "A", "FA"])
                f.write(f"{ts_str} IP {src}.{sport} > {dst}.{dport}: Flags [{flags}], seq {random.randint(100000, 999999)}, ack {random.randint(100000, 999999)}, win 502, length {length}\n")
            
            elif roll < 0.95:
                # DNS traffic (UDP)
                src = random.choice(ips["normal"])
                dst = random.choice(ips["server"])
                sport = random.randint(40000, 65000)
                dport = 53
                length = random.randint(50, 300)
                f.write(f"{ts_str} IP {src}.{sport} > {dst}.{dport}: UDP, length {length}\n")
            
            else:
                # ICMP (ping)
                src = random.choice(ips["normal"] + ips["attacker"])
                dst = random.choice(ips["server"])
                length = random.randint(84, 100)
                f.write(f"{ts_str} IP {src} > {dst}: ICMP echo request, id {random.randint(1, 65535)}, seq {random.randint(1, 100)}, length {length}\n")
    
    print(f"[+] Generated {num_packets} packets into {filename}")
    print(f"[+] Attackers simulated: {ips['attacker']}")
    print(f"[+] Traffic mix: port scan + SYN flood + normal web/DNS/ICMP")
    print(f"[+] Run: python3 network_analyzer.py --input {filename} --mode offline --format cli")


def main():
    parser = argparse.ArgumentParser(description="Synthetic network traffic generator")
    parser.add_argument("-o", "--output", default="traffic.txt", help="Output filename")
    parser.add_argument("-n", "--num-packets", type=int, default=500, help="Number of packets")
    parser.add_argument("-r", "--ratio", type=float, default=0.3, help="Ratio of attack traffic")
    args = parser.parse_args()
    
    generate_traffic(args.output, args.num_packets, args.ratio)


if __name__ == "__main__":
    main()
