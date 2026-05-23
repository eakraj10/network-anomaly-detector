"""
CLI entry point.

Live mode (needs root/sudo on macOS+Linux):
    sudo python -m analyzer --iface en0 --output session.jsonl

Offline (replay a pcap file — great for demos):
    python -m analyzer --pcap sample.pcap --output session.jsonl
"""
import sys
import json
import argparse
from pathlib import Path

from .detectors import DetectionEngine
from .sniffer import packet_to_summary


def _emit(alert, log_file, quiet: bool):
    line = json.dumps(alert.to_dict())
    log_file.write(line + "\n")
    log_file.flush()
    if not quiet:
        sev_color = {"high": "\033[91m", "medium": "\033[93m", "low": "\033[96m"}
        reset = "\033[0m"
        c = sev_color.get(alert.severity, "")
        print(f"{c}[ALERT][{alert.severity.upper()}]{reset} {alert.type}: {alert.description}")


def run_live(iface: str, log_path: Path, quiet: bool):
    from scapy.all import sniff
    engine = DetectionEngine()
    print(f"Sniffing on {iface}. Writing alerts to {log_path}. Ctrl+C to stop.")
    with log_path.open("a") as log_file:
        def handle(pkt):
            summary = packet_to_summary(pkt)
            if summary is None:
                return
            for alert in engine.observe(summary):
                _emit(alert, log_file, quiet)
        try:
            sniff(iface=iface, prn=handle, store=False)
        except KeyboardInterrupt:
            print("\nstopped.")


def run_pcap(pcap_path: Path, log_path: Path, quiet: bool):
    from scapy.all import rdpcap
    engine = DetectionEngine()
    print(f"Replaying {pcap_path}. Writing alerts to {log_path}.")
    pkts = rdpcap(str(pcap_path))
    alert_count = 0
    with log_path.open("a") as log_file:
        for pkt in pkts:
            summary = packet_to_summary(pkt)
            if summary is None:
                continue
            for alert in engine.observe(summary):
                _emit(alert, log_file, quiet)
                alert_count += 1
    print(f"Done. {alert_count} alert(s) emitted.")


def build_parser():
    p = argparse.ArgumentParser(prog="analyzer", description="Network packet analyzer & anomaly detector.")
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--iface", help="live-capture interface (e.g. en0)")
    g.add_argument("--pcap", help="offline pcap file to replay")
    p.add_argument("--output", default="session.jsonl", help="path for alert log (JSONL)")
    p.add_argument("--quiet", action="store_true", help="don't print alerts to stdout")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    log_path = Path(args.output)
    if args.iface:
        run_live(args.iface, log_path, args.quiet)
    else:
        run_pcap(Path(args.pcap), log_path, args.quiet)
    return 0


if __name__ == "__main__":
    sys.exit(main())
