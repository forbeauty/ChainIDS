"""Command line: pcap, live and report.

Sources: Python stdlib (argparse, time, sys); Scapy (error classes).
"""
import argparse
import sys
import time

from scapy.error import Scapy_Exception

from nids.alerts import AlertWriter, get_hmac_key, read_alerts, verify_chain
from nids.capture import DEFAULT_FILTER, read_pcap, sniff_live
from nids.decoder import decode_packet
from nids.engine import Engine
from nids.report import write_csv, write_html
from nids.rules import RulesError, load_rules


def build_parser():
    parser = argparse.ArgumentParser(description="Educational signature-based network IDS")
    commands = parser.add_subparsers(dest="command", required=True)

    pcap = commands.add_parser("pcap", help="analyse a PCAP file")
    pcap.add_argument("file", help="path to a .pcap or .pcapng file")

    live = commands.add_parser("live", help="listen on a network interface")
    live.add_argument("-i", "--interface", required=True, help="for example, enp0s8")
    live.add_argument("--filter", default=DEFAULT_FILTER, help="BPF filter")

    for command in (pcap, live):
        command.add_argument("--rules", default="rules/rules.yaml", help="rules file")
        command.add_argument("--out", default="alerts.jsonl", help="alert log file")

    report = commands.add_parser("report", help="build a report from the alert log")
    report.add_argument("--alerts", default="alerts.jsonl", help="alert log file")
    report.add_argument("--out", default="report.html", help="where to save the HTML")
    report.add_argument("--csv", help="also save the table as CSV")
    return parser


def print_alert(record):
    target = str(record["dst"])
    if record["dport"] is not None:
        target += f":{record['dport']}"
    print(f"[{record['severity'].upper()}] {record['timestamp']} "
          f"{record['rule_name']}: {record['src']} -> {target} | {record['details']}",
          flush=True)


def handle_packet(pkt, engine, writer, stats):
    """The full path of one packet: decode -> detectors -> log."""
    stats["total"] += 1
    info = decode_packet(pkt, stats)
    if info is None:
        return
    for alert in engine.process(info):
        record = writer.write(alert)
        if record:
            print_alert(record)


def print_stats(stats, writer, seconds):
    speed = stats["total"] / seconds if seconds > 0 else 0
    lines = (
        ("Packets processed:", stats["total"]),
        ("Broken packets skipped:", stats["broken"]),
        ("Other packets skipped:", f"{stats['skipped']} (not IPv4, fragments, etc.)"),
        ("Alerts written:", writer.written),
        ("Repeats suppressed:", writer.suppressed),
        ("Run time:", f"{seconds:.2f} s"),
        ("Speed:", f"{speed:.0f} packets/s"),
    )
    print("\n--- Statistics ---")
    for label, value in lines:
        print(f"{label:<26}{value}")


def run_detection(args):
    rules, settings = load_rules(args.rules)
    if args.command == "pcap":
        # Check the file first, so a typo does not leave behind an empty log
        open(args.file, "rb").close()
    engine = Engine(rules, settings["max_keys"])
    writer = AlertWriter(args.out, settings["cooldown_sec"], settings["max_keys"])
    stats = {"total": 0, "broken": 0, "skipped": 0}

    def handler(pkt):
        handle_packet(pkt, engine, writer, stats)

    # The system clock is fine here: we measure program speed, not attack time
    started = time.perf_counter()
    try:
        if args.command == "pcap":
            for pkt in read_pcap(args.file):
                handler(pkt)
        else:
            print(f"Listening on {args.interface}, press Ctrl+C to stop", flush=True)
            sniff_live(args.interface, handler, args.filter)
    except KeyboardInterrupt:
        print("\nStopped by user")
    finally:
        writer.close()
    print_stats(stats, writer, time.perf_counter() - started)


def run_report(args):
    alerts, bad_lines = read_alerts(args.alerts)
    key = get_hmac_key()
    if key:
        valid, message = verify_chain(args.alerts, key)
        integrity = ("OK, " if valid else "TAMPERED, ") + message
    else:
        integrity = "not checked (NIDS_HMAC_KEY is not set)"
    write_html(alerts, args.out, integrity, bad_lines)
    print(f"Alerts: {len(alerts)}, corrupted lines: {bad_lines}")
    print(f"Log integrity: {integrity}")
    print(f"HTML report: {args.out}")
    if args.csv:
        write_csv(alerts, args.csv)
        print(f"CSV: {args.csv}")


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        # The old Windows console does not know some characters, which must not crash us
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    args = build_parser().parse_args(argv)
    try:
        if args.command == "report":
            run_report(args)
        else:
            run_detection(args)
    except PermissionError as error:
        print(f"Error: permission denied ({error}). Live capture needs root or "
              "setcap, see README.md", file=sys.stderr)
        return 1
    except (RulesError, Scapy_Exception, OSError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    return 0
