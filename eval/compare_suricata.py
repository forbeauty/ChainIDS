"""Compare our alerts with Suricata's eve.json for the same traffic.

Run: python eval/compare_suricata.py --alerts alerts.jsonl --eve eve.json

Events are matched by addresses and time. Suricata signature names are different
from ours, so check the attack type by eye in the printed list.

Sources: Python stdlib (argparse); Suricata's EVE JSON output format
(event_type, src_ip, dest_ip, alert.signature fields).
"""
import argparse
import sys
from pathlib import Path

# So that "import nids" works when the script is run from the project root
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from nids.alerts import format_time, read_alerts
from nids.report import get_time, group_events


def load_our_events(path):
    alerts, bad_lines = read_alerts(path)
    items = []
    for alert in alerts:
        ts = get_time(alert)
        if ts is None:
            bad_lines += 1
            continue
        key = (alert.get("src"), alert.get("dst"), alert.get("rule_name"))
        items.append({"ts": ts, "key": key})
    return group_events(items), bad_lines


def load_suricata_events(path):
    # eve.json is also JSON Lines, so the same reader function works
    records, bad_lines = read_alerts(path)
    items = []
    for record in records:
        # Besides alerts it has dns, http, flow and statistics records
        if record.get("event_type") != "alert":
            continue
        ts = get_time(record)
        alert = record.get("alert")
        if ts is None or not isinstance(alert, dict):
            bad_lines += 1
            continue
        key = (record.get("src_ip"), record.get("dest_ip"), alert.get("signature"))
        items.append({"ts": ts, "key": key})
    return group_events(items), bad_lines


def same_address(first, second):
    return first == second or "multiple" in (first, second)


def is_same_attack(ours, theirs, tolerance):
    if (ours["start"] > theirs["end"] + tolerance
            or theirs["start"] > ours["end"] + tolerance):
        return False
    our_src, our_dst, _ = ours["key"]
    src, dst, _ = theirs["key"]
    direct = same_address(our_src, src) and same_address(our_dst, dst)
    # Suricata may fire on the victim's reply, then the addresses are swapped
    reverse = same_address(our_src, dst) and same_address(our_dst, src)
    return direct or reverse


def describe(event):
    src, dst, name = event["key"]
    return f"{format_time(event['start'])} {src} -> {dst}: {name}"


def print_events(title, events):
    print(f"\n{title}: {len(events)}")
    for event in events:
        print(f"  {describe(event)}")


def compare(ours, theirs, tolerance):
    print("Found by both systems:")
    only_ours, matched = [], set()
    for event in ours:
        pairs = [number for number, other in enumerate(theirs)
                 if is_same_attack(event, other, tolerance)]
        if not pairs:
            only_ours.append(event)
            continue
        matched.update(pairs)
        print(f"  {describe(event)}")
        for name in sorted({str(theirs[number]["key"][2]) for number in pairs}):
            print(f"      Suricata: {name}")
    print(f"  total: {len(ours) - len(only_ours)}")
    print_events("Only our IDS", only_ours)
    print_events("Only Suricata",
                 [event for number, event in enumerate(theirs) if number not in matched])


def main():
    parser = argparse.ArgumentParser(description="Compare with Suricata")
    parser.add_argument("--alerts", default="alerts.jsonl")
    parser.add_argument("--eve", default="eve.json")
    parser.add_argument("--tolerance", type=float, default=5.0,
                        help="allowed time difference, in seconds")
    args = parser.parse_args()
    try:
        ours, our_bad = load_our_events(args.alerts)
        theirs, their_bad = load_suricata_events(args.eve)
    except OSError as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    if our_bad or their_bad:
        print(f"Warning: skipped corrupted records: {our_bad} in ours, "
              f"{their_bad} in Suricata's", file=sys.stderr)
    compare(ours, theirs, args.tolerance)
    return 0


if __name__ == "__main__":
    sys.exit(main())
