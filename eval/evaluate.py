"""IDS metrics at the attack-event level. The ground_truth.csv format is in README.md.

Run: python eval/evaluate.py --alerts alerts.jsonl --truth ground_truth.csv

Sources: Python stdlib (csv, ipaddress, argparse).
"""
import argparse
import csv
import ipaddress
import sys
from pathlib import Path

# So that "import nids" works when the script is run from the project root
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from nids.alerts import read_alerts
from nids.report import calc_metrics, get_time, group_events, parse_time
from nids.rules import NUMBER_FIELDS, RulesError, load_rules

COLUMNS = ("event_id", "attack_type", "start", "end", "src", "dst")


def load_truth(path):
    events = []
    with open(path, encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file)
        missing = [name for name in COLUMNS if name not in (reader.fieldnames or [])]
        if missing:
            raise ValueError(f"{path} has no columns: {', '.join(missing)}")
        for number, row in enumerate(reader, start=2):
            try:
                events.append(parse_row(row))
            except ValueError as error:
                raise ValueError(f"{path}, line {number}: {error}")
    return events


def parse_row(row):
    event = {name: (row[name] or "").strip() for name in COLUMNS}
    if event["attack_type"] != "benign" and event["attack_type"] not in NUMBER_FIELDS:
        raise ValueError(f"unknown attack_type '{event['attack_type']}'")
    event["start"] = parse_time(event["start"])
    event["end"] = parse_time(event["end"])
    if event["end"] < event["start"]:
        raise ValueError("end is earlier than start")
    for field in ("src", "dst"):
        if event[field]:
            # A single IP becomes a /32 network, so one check below covers both cases
            event[field] = ipaddress.ip_network(event[field], strict=False)
    return event


def address_fits(network, address):
    """An empty field in the truth file and "multiple" in an alert match any address."""
    if not network or address in (None, "", "multiple"):
        return True
    try:
        return ipaddress.ip_address(address) in network
    except ValueError:
        return False


def alert_fits(alert, event, tolerance=0):
    return (event["start"] - tolerance <= alert["ts"] <= event["end"] + tolerance
            and address_fits(event["src"], alert.get("src"))
            and address_fits(event["dst"], alert.get("dst")))


def prepare_alerts(alerts, rules):
    """Add time in seconds, the attack type and a key for merging into events."""
    types = {rule["id"]: rule["type"] for rule in rules}
    ready = []
    for alert in alerts:
        ts = get_time(alert)
        if ts is None:
            continue
        key = (alert.get("rule_id"), alert.get("src"), alert.get("dst"))
        ready.append(dict(alert, ts=ts, key=key, type=types.get(alert.get("rule_id"))))
    return ready


def evaluate(alerts, truth, tolerance):
    """Return (metrics, counts, found attacks with delay, missed attacks)."""
    attacks = [event for event in truth if event["attack_type"] != "benign"]
    benign = [event for event in truth if event["attack_type"] == "benign"]
    found, missed, used = [], [], set()

    for event in attacks:
        matched = [number for number, alert in enumerate(alerts)
                   if alert["type"] == event["attack_type"]
                   and alert_fits(alert, event, tolerance)]
        used.update(matched)
        if matched:
            first = min(alerts[number]["ts"] for number in matched)
            found.append((event["event_id"], first - event["start"]))
        else:
            missed.append(event["event_id"])

    false_alerts = [alert for number, alert in enumerate(alerts) if number not in used]
    # Repeats of one false alarm are merged: attacks are counted as events too
    false_events = group_events(false_alerts)
    benign_hit = sum(1 for event in benign
                     if any(alert_fits(alert, event) for alert in false_alerts))
    counts = {"TP": len(found), "FN": len(missed), "FP": len(false_events),
              "benign_hit": benign_hit, "benign_total": len(benign)}
    metrics = calc_metrics(*counts.values())
    return metrics, counts, found, missed


def print_result(metrics, counts, found, missed):
    print(f"Attacks found (TP): {counts['TP']}, missed (FN): {counts['FN']}, "
          f"false events (FP): {counts['FP']}")
    print(f"Benign intervals with an alert: "
          f"{counts['benign_hit']} of {counts['benign_total']}")
    for name, value in metrics.items():
        print(f"{name}: " + ("n/a (not enough data to calculate)" if value is None
                             else f"{value:.3f}"))
    for event_id, delay in found:
        print(f"  found {event_id}, detection delay {delay:.3f} s")
    for event_id in missed:
        print(f"  missed {event_id}")
    if found:
        print(f"Average delay: {sum(d for _, d in found) / len(found):.3f} s")


def main():
    parser = argparse.ArgumentParser(description="IDS metrics per attack event")
    parser.add_argument("--alerts", default="alerts.jsonl")
    parser.add_argument("--truth", default="ground_truth.csv")
    parser.add_argument("--rules", default="rules/rules.yaml")
    parser.add_argument("--tolerance", type=float, default=2.0,
                        help="allowance for inexact attack times, in seconds")
    args = parser.parse_args()
    try:
        rules, _ = load_rules(args.rules)
        truth = load_truth(args.truth)
        alerts, bad_lines = read_alerts(args.alerts)
    except (RulesError, OSError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    ready = prepare_alerts(alerts, rules)
    skipped = bad_lines + len(alerts) - len(ready)
    if skipped:
        print(f"Warning: skipped corrupted alerts: {skipped}", file=sys.stderr)
    print_result(*evaluate(ready, truth, args.tolerance))
    return 0


if __name__ == "__main__":
    sys.exit(main())
