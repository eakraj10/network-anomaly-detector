"""
Scapy adapter. Converts raw Scapy packets to the normalized dict format the
detectors consume.

By keeping detectors free of Scapy, the unit tests don't need any networking
or root privileges — they just pass in dicts.
"""
import time
from typing import Optional


def packet_to_summary(pkt) -> Optional[dict]:
    """Convert a Scapy packet into a normalized summary dict, or None to skip."""
    from scapy.layers.inet import IP, TCP, UDP
    from scapy.layers.l2 import ARP
    from scapy.layers.dns import DNS, DNSQR

    ts = time.time()

    # ARP — no IP layer
    if pkt.haslayer(ARP):
        arp = pkt[ARP]
        op_map = {1: "request", 2: "reply"}
        return {
            "ts": ts,
            "protocol": "ARP",
            "arp_op": op_map.get(arp.op),
            "arp_psrc": arp.psrc,
            "arp_pdst": arp.pdst,
            "arp_hwsrc": arp.hwsrc,
            "arp_hwdst": arp.hwdst,
        }

    if not pkt.haslayer(IP):
        return None

    ip = pkt[IP]
    base = {"ts": ts, "src_ip": ip.src, "dst_ip": ip.dst}

    # DNS over UDP
    if pkt.haslayer(DNS):
        dns = pkt[DNS]
        qname = ""
        if dns.qdcount and pkt.haslayer(DNSQR):
            try:
                qname = pkt[DNSQR].qname.decode("utf-8", errors="ignore").rstrip(".")
            except Exception:
                qname = ""
        return {**base, "protocol": "DNS", "dns_qname": qname}

    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        # Scapy gives flags as a FlagValue; str() yields e.g. "S", "SA", "PA"
        flags = str(tcp.flags) if tcp.flags is not None else ""
        return {
            **base,
            "protocol": "TCP",
            "src_port": tcp.sport,
            "dst_port": tcp.dport,
            "tcp_flags": flags,
        }

    if pkt.haslayer(UDP):
        udp = pkt[UDP]
        return {
            **base,
            "protocol": "UDP",
            "src_port": udp.sport,
            "dst_port": udp.dport,
        }

    return None
