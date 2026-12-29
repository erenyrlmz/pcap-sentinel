#!/usr/bin/env python3
"""
Generates a deterministic synthetic PCAP using RFC documentation ranges
and locally administered MAC addresses (no host hardware info leaked).
"""

from scapy.all import ARP, DNS, DNSQR, Ether, IP, IPv6, TCP, UDP, wrpcap

BASE_TS = 1767225600.0  # Fixed UTC epoch (2026-01-01 00:00:00 UTC)

MAC_GW = "02:00:00:00:00:01"
MAC_SPOOFER = "02:00:00:00:00:02"
MAC_HOST = "02:00:00:00:00:10"
MAC_DNS_CLIENT = "02:00:00:00:00:25"
MAC_SCANNER = "02:00:00:00:00:50"
MAC_BURST = "02:00:00:00:00:66"

packets = []


def add_pkt(pkt, offset: float) -> None:
    pkt.time = BASE_TS + offset
    packets.append(pkt)


# 1. Normal HTTPS traffic (IPv4 + IPv6)
for i in range(5):
    add_pkt(
        Ether(src=MAC_HOST, dst=MAC_GW)
        / IP(src="192.168.1.10", dst="203.0.113.10")
        / TCP(sport=50000 + i, dport=443, flags="S"),
        offset=i * 0.5,
    )

for i in range(2):
    add_pkt(
        Ether(src=MAC_HOST, dst=MAC_GW)
        / IPv6(src="2001:db8::10", dst="2001:db8::20")
        / TCP(sport=51000 + i, dport=443, flags="S"),
        offset=3.0 + i * 0.5,
    )

# 2. Normal DNS queries (including a long, low-entropy CDN label -> should NOT alert)
normal_domains = [
    "example.com",
    "docs.example.org",
    "cdn.example.net",
    "static-assets-eu-west-1.delivery.example.net",
]
for i, domain in enumerate(normal_domains):
    add_pkt(
        Ether(src=MAC_HOST, dst=MAC_GW)
        / IP(src="192.168.1.10", dst="198.51.100.53")
        / UDP(sport=53000 + i, dport=53)
        / DNS(rd=1, qd=DNSQR(qname=domain)),
        offset=5.0 + i * 0.5,
    )

# 3. Normal periodic SSH connections (22 SYNs, 30s apart -> should NOT alert in 60s window)
for i in range(22):
    add_pkt(
        Ether(src=MAC_HOST, dst=MAC_GW)
        / IP(src="192.168.1.10", dst="192.168.1.20")
        / TCP(sport=42000 + i, dport=22, flags="S"),
        offset=10.0 + i * 30.0,
    )

# 4. Simulated SYN Port Scan (25 unique ports within ~5s -> SHOULD alert)
for i, port in enumerate(range(20, 45)):
    add_pkt(
        Ether(src=MAC_SCANNER, dst=MAC_HOST)
        / IP(src="192.168.1.50", dst="192.168.1.10")
        / TCP(sport=44444, dport=port, flags="S"),
        offset=700.0 + i * 0.2,
    )

# 5. Simulated ARP Spoofing (Gateway IP claimed by two different MACs -> SHOULD alert)
add_pkt(
    Ether(src=MAC_GW, dst=MAC_HOST)
    / ARP(op=2, psrc="192.168.1.1", hwsrc=MAC_GW, pdst="192.168.1.10", hwdst=MAC_HOST),
    offset=710.0,
)
add_pkt(
    Ether(src=MAC_SPOOFER, dst=MAC_HOST)
    / ARP(op=2, psrc="192.168.1.1", hwsrc=MAC_SPOOFER, pdst="192.168.1.10", hwdst=MAC_HOST),
    offset=710.5,
)

# 6. Simulated High SYN Rate to SSH (25 SYNs within ~5s -> SHOULD alert)
for i in range(25):
    add_pkt(
        Ether(src=MAC_BURST, dst=MAC_HOST)
        / IP(src="192.168.1.66", dst="192.168.1.10")
        / TCP(sport=40000 + i, dport=22, flags="S"),
        offset=720.0 + i * 0.2,
    )

# 7. Simulated high-entropy DNS query -> SHOULD alert
add_pkt(
    Ether(src=MAC_DNS_CLIENT, dst=MAC_GW)
    / IP(src="192.168.1.25", dst="198.51.100.53")
    / UDP(sport=53123, dport=53)
    / DNS(rd=1, qd=DNSQR(qname="7f3a9c1e5b82d406a94e1f8c30b7d2659e4a.sub.example.com")),
    offset=730.0,
)

wrpcap("sample_traffic.pcap", packets)
print(f"[+] Generated sample_traffic.pcap with {len(packets)} packets.")