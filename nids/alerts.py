"""Alert log: JSON Lines, repeat suppression and an HMAC chain.

Sources: Python stdlib (json, hmac, hashlib, datetime, os, re, sys).
"""
import hashlib
import hmac
import json
import os
import re
import sys
from datetime import datetime, timezone

from nids.engine import LRUDict

KEY_VARIABLE = "NIDS_HMAC_KEY"
# prev_hmac of the very first record, which has no previous one
FIRST_HMAC = "0" * 64


def format_time(ts):
    """Unix seconds -> UTC ISO 8601 string."""
    text = datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="microseconds")
    return text.replace("+00:00", "Z")


def parse_time(text):
    """ISO 8601 string -> Unix seconds. Time without a time zone is treated as UTC."""
    # Older Python versions do not understand "Z" and "+0000" (Suricata writes it)
    text = text.strip().replace("Z", "+00:00")
    text = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", text)
    value = datetime.fromisoformat(text)
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.timestamp()


def get_hmac_key():
    """The key comes only from the environment, so it never ends up in the repository."""
    return os.environ.get(KEY_VARIABLE, "").encode("utf-8") or None


def calc_hmac(key, record):
    """HMAC over prev_hmac + the record JSON (without the hmac field itself)."""
    body = {name: value for name, value in record.items() if name != "hmac"}
    # sort_keys: the string must come out exactly the same during verification
    text = json.dumps(body, sort_keys=True)
    message = (str(record["prev_hmac"]) + text).encode("utf-8")
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def read_alerts(path):
    """Return (list of alerts, number of corrupted lines)."""
    alerts, bad_lines = [], 0
    with open(path, encoding="utf-8", errors="replace") as file:
        for line in file:
            if not line.strip():
                continue
            try:
                alert = json.loads(line)
            except ValueError:
                alert = None
            if isinstance(alert, dict):
                alerts.append(alert)
            else:
                bad_lines += 1
    return alerts, bad_lines


def verify_chain(path, key):
    """Check the chain. Return (True/False, explanation)."""
    previous, count = FIRST_HMAC, 0
    with open(path, encoding="utf-8", errors="replace") as file:
        for number, line in enumerate(file, start=1):
            try:
                record = json.loads(line)
                saved, prev = record["hmac"], record["prev_hmac"]
            except (ValueError, KeyError, TypeError):
                return False, f"line {number}: record is corrupted"
            if not isinstance(saved, str):
                return False, f"line {number}: record has no signature"
            if prev != previous:
                return False, f"line {number}: chain is broken"
            expected = calc_hmac(key, record)
            # compare_digest does not leak through timing how many characters matched
            if not hmac.compare_digest(ascii(saved), ascii(expected)):
                return False, f"line {number}: signature does not match"
            previous = saved
            count += 1
    return True, f"chain is intact, records: {count}"


def find_last_hmac(path):
    """Find the end of the chain, so it can continue after a restart."""
    if not os.path.exists(path) or os.path.getsize(path) == 0:
        return FIRST_HMAC
    print(f"File {path} already exists, new alerts will be appended to it",
          file=sys.stderr)
    last_line = ""
    with open(path, encoding="utf-8", errors="replace") as file:
        for line in file:
            last_line = line
    try:
        record = json.loads(last_line)
        if not last_line.endswith("\n"):
            raise ValueError("record is cut off")
        return record["hmac"] or FIRST_HMAC
    except (ValueError, KeyError, TypeError):
        raise ValueError(f"the last line of {path} is corrupted, choose another --out")


class AlertWriter:
    def __init__(self, path, cooldown_sec=10, max_keys=10000):
        self.cooldown_sec = cooldown_sec
        self.last_alerts = LRUDict(max_keys)
        self.written = 0
        self.suppressed = 0
        self.key = get_hmac_key()
        if self.key is None:
            print(f"Warning: {KEY_VARIABLE} is not set, the log is not protected "
                  "against tampering (hmac: null)", file=sys.stderr)
        self.prev_hmac = find_last_hmac(path)
        # Append instead of overwrite: an IDS log must not be lost on restart
        self.file = open(path, "a", encoding="utf-8", newline="\n")

    def is_repeat(self, alert):
        key = (alert["rule_id"], alert["group_key"])
        last_ts = self.last_alerts.get(key)
        if last_ts is not None and abs(alert["ts"] - last_ts) < self.cooldown_sec:
            return True
        self.last_alerts.set(key, alert["ts"])
        return False

    def write(self, alert):
        """Write an alert and return the record, or None if it is a repeat."""
        if self.is_repeat(alert):
            self.suppressed += 1
            return None
        record = {"timestamp": format_time(alert["ts"])}
        for name in ("rule_id", "rule_name", "severity", "mitre",
                     "src", "dst", "dport", "details"):
            record[name] = alert[name]
        record["prev_hmac"] = self.prev_hmac if self.key else None
        record["hmac"] = None
        if self.key:
            record["hmac"] = calc_hmac(self.key, record)
            self.prev_hmac = record["hmac"]
        self.file.write(json.dumps(record, ensure_ascii=False) + "\n")
        # flush right away: if the program crashes, found alerts stay on disk
        self.file.flush()
        self.written += 1
        return record

    def close(self):
        self.file.close()
