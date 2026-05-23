# Network Packet Analyzer & Anomaly Detector

A live network traffic monitor that flags suspicious patterns indicating endpoint compromise — port scans, ARP spoofing, and DNS anomalies. Outputs structured JSON alerts designed to feed into a SIEM-style review workflow.

## Quickstart

```bash
pip install scapy pytest

# Run the test suite (no root needed)
pytest tests/ -v

# Generate a synthetic attack pcap and replay it through the analyzer
python demo.py
python -m analyzer --pcap samples/attack-sample.pcap --output alerts.jsonl

# Live capture (requires root)
sudo python -m analyzer --iface en0 --output live.jsonl
```

## What it detects

| Detector | Signal | Severity |
|---|---|---|
| **Port scan** | One source touching ≥20 distinct destination ports in 10 seconds (SYN packets only) | High |
| **ARP spoof** | Same IP claimed by two different MAC addresses in a session | High |
| **ARP unsolicited reply** | ARP reply with no preceding request from the same host | Medium |
| **DNS rate spike** | One client making >100 DNS queries in 60 seconds | Medium |
| **DNS suspicious domain** | Query for a domain longer than 40 characters (DGA-shaped) | Low |

## Architecture

```
[Scapy live capture or pcap] → packet_to_summary() → {normalized dict}
                                                              │
                                                              ▼
                                                  ┌─────────────────────┐
                                                  │  DetectionEngine    │
                                                  │   ├─ PortScan       │
                                                  │   ├─ ArpSpoof       │
                                                  │   └─ DnsAnomaly     │
                                                  └──────────┬──────────┘
                                                             │
                                                             ▼
                                                     JSON alerts → stdout
                                                                 → JSONL file
```

The Scapy layer is isolated in `sniffer.py`. Detectors only see normalized dicts, so they're fully testable without raw packets or root privileges.

## Detector design notes

### Port scan
Counts only TCP SYN packets so established session traffic doesn't create false positives. Uses a sliding window so a slow scan (under 2 ports/second) won't trigger — this is a known limitation, and a production detector would have multi-tier thresholds for slow scans, randomized-source scans, and decoy scans.

### ARP spoof
Two independent signals: (a) any IP seen mapped to more than one MAC in a session, (b) ARP replies that don't match a recent request from the same host. Signal (b) is noisy in real networks because of legitimate gratuitous ARP — production would allowlist known gateway MACs.

### DNS anomaly
Domain-length heuristic is a 2010s-era detection for Domain Generation Algorithms (DGA) — malware families that generate hundreds of pseudo-random C2 domains daily. A real DGA detector would use n-gram entropy, character distribution, or a trained classifier; length is the simplest rough proxy.

## Output format

Every alert is one JSON object per line:

```json
{
  "ts": 1715900123.45,
  "type": "port_scan",
  "severity": "high",
  "src": "192.168.1.50",
  "description": "20 distinct ports probed in 10s",
  "evidence": {
    "port_count": 20,
    "window_seconds": 10,
    "sample_ports": [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]
  }
}
```

JSONL is intentional — line-delimited JSON streams cleanly into Splunk, Elastic, or any SIEM pipeline without needing a parser to handle arbitrary nesting.

## Limitations

- **Heuristic-based.** Every detector has known evasions (slow scans, allowlisted gateways, short DGA domains). Real detection systems layer heuristics with statistical baselines and ML.
- **Single-host view.** A real fleet-wide detector would aggregate across endpoints to catch lateral movement.
- **No process attribution.** We see network traffic but not what process generated it. Modern EDR ties this together — that's what the companion endpoint-agent project does.
- **In-memory state.** Detector state isn't persisted across restarts; a real system would checkpoint to disk.

## File tree

```
packet-analyzer/
├── analyzer/
│   ├── __init__.py
│   ├── __main__.py
│   ├── cli.py            # argparse + live/pcap modes
│   ├── detectors.py      # port scan, ARP spoof, DNS anomaly
│   └── sniffer.py        # Scapy → normalized dict adapter
├── tests/
│   └── test_detectors.py # 13 tests, no root needed
└── demo.py               # generates a synthetic attack pcap
```

## Tests

```bash
pytest tests/ -v   # 13 tests
```

All detector tests pass normalized dicts directly, so the suite has no networking or privilege requirements. The Scapy adapter is exercised end-to-end through the demo script.
