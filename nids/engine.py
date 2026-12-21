"""Attack detectors. Time always comes from the packet (ts), not from the computer
clock, otherwise old PCAP files would be analysed incorrectly.

Sources: Python stdlib (collections: OrderedDict, deque); TCP flags per RFC 9293;
SYN flood background in RFC 4987; MITRE ATT&CK T1046 (Network Service Discovery),
T1018 (Remote System Discovery), T1498 (Network Denial of Service).
"""
from collections import OrderedDict, deque

SYN = 0x02
SYN_ACK_MASK = 0x12
PURE_ACK = 0x10
ICMP_ECHO_REQUEST = 8
STEALTH_FLAGS = {0x00: "NULL", 0x01: "FIN", 0x29: "Xmas"}

# Limits inside one key, so a single source cannot take all the memory
MAX_VALUES_PER_KEY = 1000
MAX_EVENTS_PER_KEY = 100000


class LRUDict:
    """Dict with a size limit: when full, it drops the least recently used entry."""

    def __init__(self, max_keys):
        self.max_keys = max_keys
        self.data = OrderedDict()

    def __len__(self):
        return len(self.data)

    def __contains__(self, key):
        return key in self.data

    def get(self, key):
        if key not in self.data:
            return None
        self.data.move_to_end(key)
        return self.data[key]

    def set(self, key, value):
        self.data[key] = value
        self.data.move_to_end(key)
        if len(self.data) > self.max_keys:
            self.data.popitem(last=False)


def is_old(event_ts, now, window):
    # abs is needed if time suddenly jumps backwards in a merged PCAP
    return abs(now - event_ts) >= window


class Engine:
    def __init__(self, rules, max_keys=10000):
        self.rules = rules
        # Each rule has its own table, so rules do not evict each other's data
        self.tables = {rule["id"]: LRUDict(max_keys) for rule in rules}
        self.detectors = {
            "portscan": self.check_portscan,
            "stealth_scan": self.check_stealth_scan,
            "syn_flood": self.check_syn_flood,
            "icmp_sweep": self.check_icmp_sweep,
        }

    def process(self, info):
        """Run one decoded packet through all rules."""
        alerts = []
        for rule in self.rules:
            alert = self.detectors[rule["type"]](rule, info)
            if alert:
                alerts.append(alert)
        return alerts

    def make_alert(self, rule, info, group_key, details):
        return {
            "ts": info["ts"],
            "rule_id": rule["id"],
            "rule_name": rule["name"],
            "severity": rule["severity"],
            "mitre": rule["mitre"],
            "src": info["src"],
            "dst": info["dst"],
            "dport": info["dport"],
            "details": details,
            "group_key": group_key,
        }

    def count_unique(self, rule, key, value, ts):
        """How many different values (ports or hosts) key had during the window."""
        table = self.tables[rule["id"]]
        seen = table.get(key)
        if seen is None:
            seen = OrderedDict()
            table.set(key, seen)
        # A repeated value moves to the end, so the oldest are always at the start
        seen[value] = ts
        seen.move_to_end(value)
        while is_old(next(iter(seen.values())), ts, rule["window_sec"]):
            seen.popitem(last=False)
        if len(seen) > max(MAX_VALUES_PER_KEY, rule["threshold"]):
            seen.popitem(last=False)
        return len(seen)

    def check_portscan(self, rule, info):
        if info["proto"] != "TCP" or info["flags"] & SYN_ACK_MASK != SYN:
            return None
        key = (info["src"], info["dst"])
        count = self.count_unique(rule, key, info["dport"], info["ts"])
        if count < rule["threshold"]:
            return None
        details = f"{count} different ports in {rule['window_sec']} s"
        alert = self.make_alert(rule, info, key, details)
        # Many ports were hit, so one random dport in the alert would be confusing
        alert["dport"] = None
        return alert

    def check_stealth_scan(self, rule, info):
        if info["proto"] != "TCP" or info["flags"] not in STEALTH_FLAGS:
            return None
        scan = STEALTH_FLAGS[info["flags"]]
        # The scan type is part of the key: a FIN scan right after NULL must not be lost
        key = (info["src"], info["dst"], scan)
        details = f"{scan} scan, TCP flags=0x{info['flags']:02x}"
        return self.make_alert(rule, info, key, details)

    def check_icmp_sweep(self, rule, info):
        if info["proto"] != "ICMP" or info["icmp_type"] != ICMP_ECHO_REQUEST:
            return None
        key = info["src"]
        count = self.count_unique(rule, key, info["dst"], info["ts"])
        if count < rule["threshold"]:
            return None
        details = f"pinged {count} different hosts in {rule['window_sec']} s"
        alert = self.make_alert(rule, info, key, details)
        alert["dst"] = "multiple"
        return alert

    def check_syn_flood(self, rule, info):
        if info["proto"] != "TCP":
            return None
        is_syn = info["flags"] & SYN_ACK_MASK == SYN
        if not is_syn and info["flags"] != PURE_ACK:
            return None

        # src is not in the key: attackers spoof it, and the counter would never grow
        key = (info["dst"], info["dport"])
        state = self.update_flood_state(rule, key, is_syn, info)
        if not is_syn:
            return None

        syn_count = len(state["syn"])
        rate = syn_count / rule["window_sec"]
        # A normal client answers the server's SYN+ACK with an ACK, a flooder does not
        ratio = syn_count / max(len(state["ack"]), 1)
        if rate < rule["threshold"] or ratio < rule["min_syn_ack_ratio"]:
            return None
        sources = len(state["sources"])
        details = f"{rate:.0f} SYN/s, SYN/ACK ratio={ratio:.1f}, sources: {sources}"
        alert = self.make_alert(rule, info, key, details)
        if sources > 1:
            alert["src"] = "multiple"
        return alert

    def update_flood_state(self, rule, key, is_syn, info):
        table = self.tables[rule["id"]]
        state = table.get(key)
        if state is None:
            # An ACK without a SYN does not create an entry, or normal traffic
            # would fill the table
            if not is_syn:
                return None
            state = {"syn": deque(), "ack": deque(), "sources": {}}
            table.set(key, state)

        if is_syn:
            state["syn"].append((info["ts"], info["src"]))
            # Keep a per-src counter up to date: recounting on every packet would be slow
            state["sources"][info["src"]] = state["sources"].get(info["src"], 0) + 1
        else:
            state["ack"].append(info["ts"])
        self.clean_flood_state(state, info["ts"], rule)
        return state

    def clean_flood_state(self, state, now, rule):
        """Remove old packets from the window and keep memory under the limit."""
        window = rule["window_sec"]
        syn, ack, sources = state["syn"], state["ack"], state["sources"]
        limit = max(MAX_EVENTS_PER_KEY, rule["threshold"] * window)
        while syn and (is_old(syn[0][0], now, window) or len(syn) > limit):
            old_src = syn.popleft()[1]
            sources[old_src] -= 1
            if sources[old_src] == 0:
                del sources[old_src]
        while ack and (is_old(ack[0], now, window) or len(ack) > limit):
            ack.popleft()
