"""
CodeAlpha Task 1 - Basic Network Sniffer
Captures live packets and shows: time, source/destination IP, protocol,
ports, TCP flags, packet size, DNS names and payload preview.

Install : pip install scapy
Run     : sudo python3 sniffer.py            (Linux/Mac)
          python sniffer.py                  (Windows, terminal as Administrator, Npcap installed)
Options : --count 30   --iface "Wi-Fi"   --filter "tcp port 80"   --save capture.pcap

Use only on networks you own or have permission to monitor.
"""

import argparse
import sys
from collections import Counter
from datetime import datetime

from scapy.all import sniff, wrpcap, conf, IP, TCP, UDP, ICMP, DNS, Raw

PROTOCOLS = {1: "ICMP", 6: "TCP", 17: "UDP"}
SERVICES = {80: "HTTP", 443: "HTTPS", 53: "DNS", 22: "SSH", 21: "FTP",
            25: "SMTP", 110: "POP3", 143: "IMAP", 3389: "RDP"}

packets = []
counts = Counter()


def payload_preview(data, limit=60):
    """Return readable text if possible, otherwise hex."""
    data = bytes(data)[:limit]
    text = "".join(chr(b) if 32 <= b < 127 else "." for b in data)
    if sum(c != "." for c in text) >= len(text) * 0.6:
        return f"text | {text}"
    return f"hex  | {data.hex(' ')}"


def process_packet(packet):
    if IP not in packet:
        return

    packets.append(packet)
    number = len(packets)
    ip = packet[IP]
    proto = PROTOCOLS.get(ip.proto, f"Other({ip.proto})")
    counts[proto] += 1

    now = datetime.now().strftime("%H:%M:%S")
    print(f"\n[{number}] {now}  {proto}")
    print(f"  Source IP      : {ip.src}")
    print(f"  Destination IP : {ip.dst}")
    print(f"  Packet size    : {len(packet)} bytes   TTL: {ip.ttl}")

    encrypted = False
    if TCP in packet:
        tcp = packet[TCP]
        service = SERVICES.get(tcp.dport) or SERVICES.get(tcp.sport) or "-"
        print(f"  Ports          : {tcp.sport} -> {tcp.dport}  ({service})")
        print(f"  TCP flags      : {tcp.sprintf('%TCP.flags%')}")
        encrypted = 443 in (tcp.sport, tcp.dport)
    elif UDP in packet:
        udp = packet[UDP]
        service = SERVICES.get(udp.dport) or SERVICES.get(udp.sport) or "-"
        print(f"  Ports          : {udp.sport} -> {udp.dport}  ({service})")
    elif ICMP in packet:
        kind = {0: "Echo reply", 8: "Echo request (ping)"}.get(packet[ICMP].type, packet[ICMP].type)
        print(f"  ICMP type      : {kind}")

    if packet.haslayer(DNS) and packet[DNS].qd is not None:
        name = packet[DNS].qd.qname.decode(errors="replace")
        print(f"  DNS query      : {name}")

    if Raw in packet:
        print(f"  Payload        : {payload_preview(packet[Raw].load)}")
        if encrypted:
            print("                   (HTTPS is encrypted, so the payload looks like random bytes)")


FILTERS = {"1": ("All traffic", None), "2": ("TCP only", "tcp"), "3": ("UDP only", "udp"),
           "4": ("ICMP (ping) only", "icmp"), "5": ("DNS lookups only", "udp port 53"),
           "6": ("HTTP only", "tcp port 80")}


def ask_user():
    """Ask the user what to capture (used when no options are given)."""
    print("=" * 60)
    print(" CodeAlpha Task 1 - Basic Network Sniffer  (INPUT)")
    print("=" * 60)

    ifaces = [str(i.name) for i in conf.ifaces.values()]
    print("\nAvailable interfaces:")
    for n, name in enumerate(ifaces, 1):
        print(f"  {n}. {name}")
    choice = input("Choose interface number (Enter = default): ").strip()
    iface = ifaces[int(choice) - 1] if choice.isdigit() and 0 < int(choice) <= len(ifaces) else None

    count = input("How many packets to capture? (Enter = 20): ").strip()
    count = int(count) if count.isdigit() else 20

    print("\nWhat do you want to capture?")
    for key, (label, _) in FILTERS.items():
        print(f"  {key}. {label}")
    pick = input("Choose 1-6 (Enter = 1): ").strip()
    label, bpf = FILTERS.get(pick, FILTERS["1"])
    print(f"\nOK: capturing {count} packets | {label} | interface: {iface or 'default'}")
    print("Now generate traffic (open a website or run: ping google.com)\n")
    return count, iface, bpf, "capture.pcap"


def main():
    parser = argparse.ArgumentParser(description="Basic network sniffer")
    parser.add_argument("--count", type=int, default=20, help="packets to capture (0 = until Ctrl+C)")
    parser.add_argument("--iface", default=None, help="network interface name")
    parser.add_argument("--filter", default=None, help='BPF filter, e.g. "tcp port 80"')
    parser.add_argument("--save", default="capture.pcap", help="save packets to this .pcap file")
    args = parser.parse_args()

    if len(sys.argv) == 1:                      # no options -> ask questions
        count, iface, bpf, save = ask_user()
    else:
        count, iface, bpf, save = args.count, args.iface, args.filter, args.save

    print("=" * 60)
    print(" OUTPUT - Capture started")
    print(f" Started : {datetime.now():%Y-%m-%d %H:%M:%S}")
    print(" Press Ctrl+C to stop")
    print("=" * 60)

    try:
        sniff(prn=process_packet, store=False, count=count,
              iface=iface, filter=bpf)
    except PermissionError:
        print("Permission denied: run as Administrator / with sudo.")
        return
    except KeyboardInterrupt:
        pass

    print("\n" + "=" * 60)
    print(f" Capture finished: {len(packets)} IP packets")
    for name, n in counts.most_common():
        print(f"   {name:<10}: {n}")
    if packets:
        wrpcap(save, packets)
        print(f" Saved to {save} (open it in Wireshark)")
    print("=" * 60)


if __name__ == "__main__":
    main()
