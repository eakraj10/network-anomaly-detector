"""
Detector tests. No Scapy, no root, no network — we feed normalized dicts
directly into the detectors. This is the payoff of the adapter pattern.
"""
import time
from analyzer.detectors import (
    PortScanDetector, ArpSpoofDetector, DnsAnomalyDetector, DetectionEngine,
)


def _tcp(src, dport, ts=None, flags="S"):
    return {
        "ts": ts or time.time(),
        "protocol": "TCP",
        "src_ip": src, "dst_ip": "10.0.0.1",
        "src_port": 12345, "dst_port": dport,
        "tcp_flags": flags,
    }


def _arp(op, psrc, hwsrc, ts=None, pdst="10.0.0.1"):
    return {
        "ts": ts or time.time(),
        "protocol": "ARP",
        "arp_op": op, "arp_psrc": psrc, "arp_pdst": pdst,
        "arp_hwsrc": hwsrc, "arp_hwdst": "ff:ff:ff:ff:ff:ff",
    }


def _dns(src, qname, ts=None):
    return {
        "ts": ts or time.time(),
        "protocol": "DNS",
        "src_ip": src, "dst_ip": "8.8.8.8",
        "dns_qname": qname,
    }


# === Port scan ===============================================================

class TestPortScan:
    def test_below_threshold_no_alert(self):
        d = PortScanDetector()
        for port in range(10):
            assert d.observe(_tcp("1.1.1.1", port, ts=100 + port * 0.1)) is None

    def test_threshold_triggers_alert(self):
        d = PortScanDetector()
        alert = None
        for port in range(25):
            a = d.observe(_tcp("1.1.1.1", port, ts=100 + port * 0.1))
            if a:
                alert = a
        assert alert is not None
        assert alert.type == "port_scan"
        assert alert.src == "1.1.1.1"
        assert alert.evidence["port_count"] >= 20

    def test_window_expires(self):
        """20 ports spread over 30 seconds should NOT trigger (window is 10s)."""
        d = PortScanDetector()
        for i in range(20):
            assert d.observe(_tcp("1.1.1.1", i, ts=100 + i * 2)) is None

    def test_non_syn_packets_ignored(self):
        """Established stream traffic shouldn't trigger a scan alert."""
        d = PortScanDetector()
        for port in range(25):
            assert d.observe(_tcp("1.1.1.1", port, ts=100 + port * 0.1, flags="A")) is None

    def test_per_source_isolation(self):
        """One src hitting 19 ports + another src hitting 19 ports = no alert."""
        d = PortScanDetector()
        for port in range(19):
            assert d.observe(_tcp("1.1.1.1", port, ts=100 + port * 0.1)) is None
            assert d.observe(_tcp("2.2.2.2", port, ts=100 + port * 0.1)) is None


# === ARP spoof ===============================================================

class TestArpSpoof:
    def test_normal_request_reply_cycle(self):
        d = ArpSpoofDetector()
        assert d.observe(_arp("request", "10.0.0.1", "aa:aa:aa:aa:aa:aa", ts=100, pdst="10.0.0.5")) is None
        # Reply from 10.0.0.5 within the request window
        alert = d.observe(_arp("reply", "10.0.0.5", "bb:bb:bb:bb:bb:bb", ts=101))
        assert alert is None

    def test_conflicting_macs_alerts(self):
        d = ArpSpoofDetector()
        d.observe(_arp("request", "x", "x", ts=100, pdst="10.0.0.5"))
        d.observe(_arp("reply", "10.0.0.5", "aa:aa:aa:aa:aa:aa", ts=101))
        alert = d.observe(_arp("reply", "10.0.0.5", "cc:cc:cc:cc:cc:cc", ts=102))
        assert alert is not None
        assert alert.type == "arp_spoof"
        assert alert.severity == "high"

    def test_unsolicited_reply_alerts(self):
        d = ArpSpoofDetector()
        # Reply with no prior request
        alert = d.observe(_arp("reply", "10.0.0.5", "aa:aa:aa:aa:aa:aa", ts=100))
        assert alert is not None
        assert alert.type == "arp_unsolicited_reply"


# === DNS =====================================================================

class TestDns:
    def test_normal_query_no_alert(self):
        d = DnsAnomalyDetector()
        assert d.observe(_dns("1.1.1.1", "google.com")) is None

    def test_rate_spike_alerts(self):
        d = DnsAnomalyDetector()
        alert = None
        for i in range(105):
            a = d.observe(_dns("1.1.1.1", f"q{i}.test", ts=100 + i * 0.1))
            if a and a.type == "dns_rate_spike":
                alert = a
        assert alert is not None

    def test_long_domain_alerts(self):
        d = DnsAnomalyDetector()
        long_domain = "x" * 60 + ".evil.com"
        alert = d.observe(_dns("1.1.1.1", long_domain))
        assert alert is not None
        assert alert.type == "dns_suspicious_domain"


# === Engine integration ======================================================

class TestEngine:
    def test_engine_routes_to_correct_detector(self):
        engine = DetectionEngine()
        # Trigger a port scan
        alerts = []
        for port in range(25):
            alerts.extend(engine.observe(_tcp("1.1.1.1", port, ts=100 + port * 0.1)))
        assert any(a.type == "port_scan" for a in alerts)

    def test_engine_handles_mixed_traffic(self):
        engine = DetectionEngine()
        engine.observe(_dns("1.1.1.1", "google.com"))
        engine.observe(_tcp("2.2.2.2", 80, ts=100))
        alerts = engine.observe(_arp("reply", "10.0.0.5", "aa:aa:aa:aa:aa:aa", ts=101))
        # The ARP reply was unsolicited → alert
        assert len(alerts) == 1
