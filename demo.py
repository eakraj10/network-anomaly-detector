"""
Generate a synthetic attack pcap and replay it through the analyzer.
This is what you demo on screen — no need for real attack traffic.

Usage:
    python demo.py
"""
import os
from scapy.all import wrpcap, Ether, IP, TCP, UDP, ARP
from scapy.layers.dns import DNS, DNSQR

os.makedirs("samples", exist_ok=True)
packets = []

# === Scenario 1: port scan ===
print("Building port scan traffic...")
for port in range(1, 30):
    packets.append(
        Ether() / IP(src="192.168.1.50", dst="192.168.1.1") /
        TCP(sport=12345, dport=port, flags="S")
    )

# === Scenario 2: ARP spoofing ===
print("Building ARP spoof traffic...")
# Normal mapping
packets.append(
    Ether() / ARP(op=2, psrc="192.168.1.1",
                  hwsrc="aa:aa:aa:aa:aa:aa",
                  pdst="192.168.1.50", hwdst="bb:bb:bb:bb:bb:bb")
)
# Conflicting mapping from a different MAC — the attacker
packets.append(
    Ether() / ARP(op=2, psrc="192.168.1.1",
                  hwsrc="ee:ee:ee:ee:ee:ee",   # different!
                  pdst="192.168.1.50", hwdst="bb:bb:bb:bb:bb:bb")
)

# === Scenario 3: DNS DGA-like long domain ===
print("Building suspicious DNS traffic...")
long_subdomain = "a" * 60
packets.append(
    Ether() / IP(src="192.168.1.50", dst="8.8.8.8") /
    UDP(sport=33333, dport=53) /
    DNS(rd=1, qd=DNSQR(qname=f"{long_subdomain}.suspicious-domain.com"))
)

wrpcap("samples/attack-sample.pcap", packets)
print(f"\nWrote {len(packets)} packets to samples/attack-sample.pcap")
print("\nNow run:  python -m analyzer --pcap samples/attack-sample.pcap --output alerts.jsonl")
