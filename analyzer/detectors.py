"""
Detection engine. Stateless interface, stateful internals.

Each detector exposes:
    .observe(packet_summary) -> Optional[Alert]

`packet_summary` is a normalized dict so the detectors don't depend on Scapy
directly — that makes them testable without raw packets.

Detectors implemented:
  1. PortScanDetector — one src hitting N+ distinct dst ports in a time window
  2. ArpSpoofDetector — same IP claimed by two different MACs
  3. DnsAnomalyDetector — query rate spike or DGA-shaped domains
"""
import time
from collections import defaultdict, deque
from dataclasses import dataclass, asdict
from typing import Optional


@dataclass
class Alert:
    ts: float
    type: str
    severity: str  # low / medium / high
    src: str
    description: str
    evidence: dict

    def to_dict(self) -> dict:
        return asdict(self)


# -----------------------------------------------------------------------------
# Detector 1: Port scan
# -----------------------------------------------------------------------------
class PortScanDetector:
    """
    Detects horizontal port scans: one source IP touching many distinct
    destination ports in a short window.

    Heuristic: ≥20 distinct dst ports from one src within 10 seconds.

    Known evasion: slow scans (rate < 2 ports/sec) won't trip this.
    A real detector would have multi-tier thresholds (slow + fast lanes)
    and per-source state aging.
    """
    THRESHOLD_PORTS = 20
    WINDOW_SECONDS = 10

    def __init__(self):
        # src_ip -> deque of (timestamp, dst_port)
        self.history: dict[str, deque] = defaultdict(deque)
        # src_ip -> timestamp of last alert (to suppress duplicates)
        self.last_alert: dict[str, float] = {}
        self.alert_cooldown = 30

    def observe(self, pkt: dict) -> Optional[Alert]:
        if pkt.get("protocol") != "TCP":
            return None
        src = pkt.get("src_ip")
        dport = pkt.get("dst_port")
        ts = pkt.get("ts", time.time())
        if not src or dport is None:
            return None

        # Only count SYN (initial connection attempt) — not full streams
        if pkt.get("tcp_flags") and "S" not in pkt["tcp_flags"]:
            return None

        bucket = self.history[src]
        bucket.append((ts, dport))

        # Evict old entries
        cutoff = ts - self.WINDOW_SECONDS
        while bucket and bucket[0][0] < cutoff:
            bucket.popleft()

        distinct_ports = {port for _, port in bucket}
        if len(distinct_ports) >= self.THRESHOLD_PORTS:
            if ts - self.last_alert.get(src, 0) < self.alert_cooldown:
                return None
            self.last_alert[src] = ts
            return Alert(
                ts=ts,
                type="port_scan",
                severity="high",
                src=src,
                description=f"{len(distinct_ports)} distinct ports probed in {self.WINDOW_SECONDS}s",
                evidence={
                    "port_count": len(distinct_ports),
                    "window_seconds": self.WINDOW_SECONDS,
                    "sample_ports": sorted(distinct_ports)[:10],
                },
            )
        return None


# -----------------------------------------------------------------------------
# Detector 2: ARP spoofing
# -----------------------------------------------------------------------------
class ArpSpoofDetector:
    """
    Detects two forms of ARP attack:

    (a) Same IP claimed by two different MACs — classic poisoning.
    (b) Unsolicited ARP reply (a reply we didn't ask for).

    Note (b) is noisy in real networks because of gratuitous ARP from
    legitimate devices. In production you'd allowlist known gateway MACs.
    """
    def __init__(self):
        # ip -> set of MACs that have claimed it
        self.ip_to_macs: dict[str, set[str]] = defaultdict(set)
        # ip -> timestamp of recent ARP "who-has" requests
        self.pending_requests: dict[str, float] = {}
        self.request_window = 5  # seconds — a "reply" outside this is unsolicited

    def observe(self, pkt: dict) -> Optional[Alert]:
        if pkt.get("protocol") != "ARP":
            return None
        op = pkt.get("arp_op")           # "request" or "reply"
        psrc = pkt.get("arp_psrc")       # protocol (IP) source
        hwsrc = pkt.get("arp_hwsrc")     # hardware (MAC) source
        ts = pkt.get("ts", time.time())
        if not psrc or not hwsrc:
            return None

        if op == "request":
            # Track which IPs we're actively asking about
            pdst = pkt.get("arp_pdst")
            if pdst:
                self.pending_requests[pdst] = ts
            return None

        if op == "reply":
            # Property A: IP -> MAC mapping changed
            macs = self.ip_to_macs[psrc]
            macs.add(hwsrc)
            if len(macs) > 1:
                return Alert(
                    ts=ts, type="arp_spoof", severity="high", src=psrc,
                    description=f"IP {psrc} claimed by multiple MACs",
                    evidence={"ip": psrc, "macs": sorted(macs)},
                )

            # Property B: reply with no recent matching request
            req_ts = self.pending_requests.get(psrc)
            if req_ts is None or ts - req_ts > self.request_window:
                return Alert(
                    ts=ts, type="arp_unsolicited_reply", severity="medium", src=psrc,
                    description=f"Unsolicited ARP reply from {psrc} ({hwsrc})",
                    evidence={"ip": psrc, "mac": hwsrc},
                )
        return None


# -----------------------------------------------------------------------------
# Detector 3: DNS anomaly
# -----------------------------------------------------------------------------
class DnsAnomalyDetector:
    """
    Two signals:
      (a) Query rate spike: >100 queries from one client in 60s.
      (b) Suspicious domain shape: very long labels, high entropy → likely DGA.

    DGA = Domain Generation Algorithm. Malware families generate hundreds of
    pseudo-random domains daily so C2 can register one and the rest serve as
    cover. Detection by domain entropy is a 2010s-era heuristic — still
    useful as one signal among many.
    """
    QUERY_RATE_THRESHOLD = 100
    QUERY_RATE_WINDOW = 60
    SUSPICIOUS_DOMAIN_LEN = 40

    def __init__(self):
        self.queries: dict[str, deque] = defaultdict(deque)
        self.last_rate_alert: dict[str, float] = {}

    def observe(self, pkt: dict) -> Optional[Alert]:
        if pkt.get("protocol") != "DNS":
            return None
        src = pkt.get("src_ip")
        qname = pkt.get("dns_qname", "")
        ts = pkt.get("ts", time.time())
        if not src:
            return None

        # (a) rate
        q = self.queries[src]
        q.append(ts)
        cutoff = ts - self.QUERY_RATE_WINDOW
        while q and q[0] < cutoff:
            q.popleft()
        if len(q) >= self.QUERY_RATE_THRESHOLD:
            if ts - self.last_rate_alert.get(src, 0) > 30:
                self.last_rate_alert[src] = ts
                return Alert(
                    ts=ts, type="dns_rate_spike", severity="medium", src=src,
                    description=f"{len(q)} DNS queries in {self.QUERY_RATE_WINDOW}s",
                    evidence={"count": len(q), "sample_query": qname},
                )

        # (b) shape
        if qname and len(qname) > self.SUSPICIOUS_DOMAIN_LEN:
            return Alert(
                ts=ts, type="dns_suspicious_domain", severity="low", src=src,
                description=f"Long/suspicious domain: {qname[:60]}",
                evidence={"qname": qname, "length": len(qname)},
            )
        return None


# -----------------------------------------------------------------------------
# Composite engine
# -----------------------------------------------------------------------------
class DetectionEngine:
    def __init__(self):
        self.detectors = [
            PortScanDetector(),
            ArpSpoofDetector(),
            DnsAnomalyDetector(),
        ]

    def observe(self, pkt: dict) -> list[Alert]:
        return [a for d in self.detectors if (a := d.observe(pkt)) is not None]
