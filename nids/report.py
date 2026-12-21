"""Offline HTML report, CSV and event-level metric calculation.

Sources: Python stdlib (html.escape, csv, collections.Counter). The HTML report is
fully offline: CSS and SVG are embedded, there are no external links or CDNs.
"""
import csv
from collections import Counter
from html import escape

from nids.alerts import format_time, parse_time

FIELDS = ("timestamp", "rule_id", "rule_name", "severity", "mitre",
          "src", "dst", "dport", "details")
MAX_TABLE_ROWS = 1000
BINS = 30

STYLE = """
body { font-family: system-ui, sans-serif; max-width: 1100px; margin: 24px auto;
       padding: 0 16px; color: #0b0b0b; background: #fcfcfb; }
h2 { margin-top: 32px; font-size: 1.2em; }
table { border-collapse: collapse; width: 100%; }
th, td { border-bottom: 1px solid #e1e0d9; padding: 6px 8px; text-align: left; }
th { color: #52514e; }
.cards, .columns { display: flex; flex-wrap: wrap; gap: 16px; }
.cards div { border: 1px solid #e1e0d9; border-radius: 6px; padding: 12px 20px; }
.cards b { display: block; font-size: 1.6em; }
.columns section { flex: 1; min-width: 300px; }
.scroll { overflow-x: auto; }
svg { width: 100%; height: auto; }
svg rect { fill: #2a78d6; }
svg rect:hover { fill: #184f95; }
svg text { font-size: 12px; fill: #52514e; }
"""


def get_time(alert):
    """Alert time in seconds, or None if the field is corrupted."""
    try:
        return parse_time(str(alert.get("timestamp")))
    except (ValueError, OverflowError, OSError):
        return None


def make_table(headers, rows):
    """All tables are built here, so escape() cannot be forgotten."""
    head = "".join(f"<th>{escape(str(name))}</th>" for name in headers)
    body = ""
    for row in rows:
        cells = ["" if value is None else str(value) for value in row]
        body += "<tr>" + "".join(f"<td>{escape(cell)}</td>" for cell in cells) + "</tr>\n"
    return f'<div class="scroll"><table><tr>{head}</tr>\n{body}</table></div>'


def count_field(alerts, field):
    # str(): in a forged log a list may appear instead of a string
    return Counter(str(alert[field]) for alert in alerts
                   if alert.get(field) is not None)


def make_timeline(times):
    """Histogram: how many alerts fall into each time interval."""
    if not times:
        return "<p>No data for the chart.</p>"
    start = min(times)
    step = max((max(times) - start) / BINS, 1)
    counts = [0] * BINS
    for ts in times:
        counts[min(int((ts - start) / step), BINS - 1)] += 1

    top = max(counts)
    bars = ""
    for number, count in enumerate(counts):
        if count == 0:
            continue
        height = 150 * count / top
        label = escape(f"{format_time(start + number * step)}: {count}")
        bars += (f'<rect x="{42 + number * 31}" y="{170 - height:.1f}" width="24" '
                 f'height="{height:.1f}"><title>{label}</title></rect>\n')
    first, last = format_time(start)[:19], format_time(start + BINS * step)[:19]
    return (f'<svg viewBox="0 0 980 200" role="img" aria-label="Alerts over time">\n'
            f'<text x="34" y="25" text-anchor="end">{top}</text>\n'
            f'<text x="34" y="174" text-anchor="end">0</text>\n'
            f'<line x1="40" y1="170" x2="972" y2="170" stroke="#c3c2b7"/>\n{bars}'
            f'<text x="40" y="190">{first}</text>\n'
            f'<text x="972" y="190" text-anchor="end">{last}</text></svg>\n'
            f'<p>One bar = {step:.0f} s, time in UTC.</p>')


def make_summary(alerts, times, integrity, bad_lines):
    period = "no data"
    if times:
        period = f"{format_time(min(times))[:19]} - {format_time(max(times))[:19]} UTC"
    high = sum(1 for alert in alerts if alert.get("severity") in ("high", "critical"))
    rules_count = len(count_field(alerts, "rule_id"))
    return (f'<div class="cards"><div><b>{len(alerts)}</b>alerts</div>'
            f'<div><b>{high}</b>high severity</div>'
            f'<div><b>{rules_count}</b>rules triggered</div>'
            f'<div><b>{bad_lines}</b>corrupted lines</div></div>\n'
            f'<p>Period: {escape(period)}<br>'
            f'Log integrity: {escape(integrity)}</p>')


def write_html(alerts, path, integrity="not checked", bad_lines=0):
    times = [ts for ts in map(get_time, alerts) if ts is not None]
    shown = alerts[-MAX_TABLE_ROWS:]
    rows = [[alert.get(field) for field in FIELDS] for alert in shown]
    sections = ""
    for title, field in (("Top IPs: sources", "src"), ("Top IPs: targets", "dst"),
                         ("By rule", "rule_name"), ("By MITRE ATT&CK", "mitre")):
        table = make_table((field, "alerts"), count_field(alerts, field).most_common(10))
        sections += f"<section><h2>{escape(title)}</h2>{table}</section>\n"

    page = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy"
      content="default-src 'none'; style-src 'unsafe-inline'">
<title>IDS report</title><style>{STYLE}</style></head><body>
<h1>Network IDS report</h1>
{make_summary(alerts, times, integrity, bad_lines)}
<h2>Alerts over time</h2>
{make_timeline(times)}
<div class="columns">{sections}</div>
<h2>Alerts (showing {len(shown)} of {len(alerts)})</h2>
{make_table(FIELDS, rows)}
</body></html>"""
    # errors="replace": a forged log may contain characters that cannot be encoded
    with open(path, "w", encoding="utf-8", errors="replace") as file:
        file.write(page)


def safe_cell(value):
    """Excel runs cells that start with =, +, -, @ as formulas."""
    if isinstance(value, str) and value.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + value
    return value


def write_csv(alerts, path):
    # utf-8-sig, so Excel shows non-ASCII characters correctly
    with open(path, "w", encoding="utf-8-sig", errors="replace", newline="") as file:
        writer = csv.writer(file)
        writer.writerow(FIELDS)
        for alert in alerts:
            writer.writerow([safe_cell(alert.get(field)) for field in FIELDS])


def group_events(items, gap_sec=60):
    """Merge alerts (dicts with ts and key) into events.

    A long attack produces many alerts, but it is one event. A new event starts
    if more than gap_sec passed since the previous alert with the same key.
    """
    events, last_event = [], {}
    for item in sorted(items, key=lambda item: item["ts"]):
        event = last_event.get(item["key"])
        if event is None or item["ts"] - event["end"] > gap_sec:
            event = {"key": item["key"], "start": item["ts"], "items": []}
            events.append(event)
            last_event[item["key"]] = event
        event["end"] = item["ts"]
        event["items"].append(item)
    return events


def divide(top, bottom):
    # None means "cannot be calculated", which is not the same as 0
    return top / bottom if bottom else None


def calc_metrics(tp, fn, fp, benign_hit, benign_total):
    """Metrics at the event level, not the packet level."""
    return {
        "Recall": divide(tp, tp + fn),
        "Precision": divide(tp, tp + fp),
        "F1": divide(2 * tp, 2 * tp + fp + fn),
        "FPR": divide(benign_hit, benign_total),
    }
