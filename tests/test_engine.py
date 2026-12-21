"""Tests on synthetic Scapy packets. Run from the project root: pytest

Sources: pytest (fixtures tmp_path, monkeypatch, capsys, parametrize); Scapy
(packet building and wrpcap).
"""
import json
import re
import sys
from pathlib import Path

import pytest
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.utils import wrpcap

ROOT = Path(__file__).resolve().parent.parent
# So that both "pytest" and "python -m pytest" work
sys.path.insert(0, str(ROOT))

from nids.alerts import AlertWriter, parse_time, read_alerts, verify_chain
from nids.cli import main
from nids.decoder import decode_packet
from nids.engine import Engine, LRUDict
from nids.report import calc_metrics, group_events, write_csv, write_html
from nids.rules import RulesError, load_rules

# An old date on purpose: if a detector uses time.time(), the tests fail
START = 1_000_000_000.0
ATTACKER, VICTIM = "10.0.0.5", "10.0.0.10"
RULES, SETTINGS = load_rules(ROOT / "rules" / "rules.yaml")


def tcp(ts, flags="S", src=ATTACKER, dst=VICTIM, sport=40000, dport=80):
    pkt = IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags)
    pkt.time = ts
    return pkt


def ping(ts, dst, icmp_type=8):
    pkt = IP(src=ATTACKER, dst=dst) / ICMP(type=icmp_type)
    pkt.time = ts
    return pkt


def run(packets, engine=None):
    engine = engine or Engine(RULES)
    alerts = []
    for pkt in packets:
        alerts += engine.process(decode_packet(pkt))
    return alerts


def rule_ids(alerts):
    return {alert["rule_id"] for alert in alerts}


# --- Packet decoding ---

def test_decoder_fields():
    info = decode_packet(tcp(START, flags="SA"))
    assert info == {"ts": START, "src": ATTACKER, "dst": VICTIM, "proto": "TCP",
                    "sport": 40000, "dport": 80, "flags": 0x12, "icmp_type": None}
    assert type(info["ts"]) is float
    json.dumps(info)


def test_decoder_udp_icmp_and_non_ip():
    udp = decode_packet(IP() / UDP(sport=1, dport=53))
    assert (udp["proto"], udp["dport"]) == ("UDP", 53)
    assert decode_packet(ping(START, VICTIM))["icmp_type"] == 8
    stats = {}
    assert decode_packet(Ether() / ARP(), stats) is None
    assert stats == {"skipped": 1}


@pytest.mark.parametrize("size", range(1, 40))
def test_truncated_packet_is_broken(size):
    # 20 bytes of IP + 20 bytes of TCP: cut at every possible place
    raw = bytes(Ether() / tcp(START, flags=0))[:14 + size]
    stats = {}
    assert decode_packet(Ether(raw), stats) is None
    assert stats == {"broken": 1}


def test_garbage_object_does_not_crash():
    stats = {}
    assert decode_packet(None, stats) is None
    assert stats == {"broken": 1}


# --- Detectors ---

def test_portscan():
    packets = [tcp(START + i * 0.1, dport=i + 1) for i in range(20)]
    assert run(packets[:19]) == []
    alerts = run(packets)
    assert rule_ids(alerts) == {1001}
    assert alerts[0]["src"] == ATTACKER


def test_portscan_slow_or_same_port_is_ignored():
    assert run([tcp(START + i, dport=i + 1) for i in range(50)]) == []
    assert run([tcp(START + i * 0.1, dport=80) for i in range(50)]) == []


def test_syn_ack_is_not_portscan():
    assert run([tcp(START + i * 0.1, "SA", dport=i + 1) for i in range(50)]) == []


@pytest.mark.parametrize("flags, name", [(0, "NULL"), ("F", "FIN"), ("FPU", "Xmas")])
def test_stealth_scan_one_packet(flags, name):
    alerts = run([tcp(START, flags)])
    assert rule_ids(alerts) == {1002}
    assert name in alerts[0]["details"]


@pytest.mark.parametrize("flags", ["S", "SA", "A", "PA", "FA", "R", "RA"])
def test_normal_flags_are_not_stealth(flags):
    assert run([tcp(START, flags)]) == []


def test_syn_flood_with_spoofed_sources():
    packets = [tcp(START + i * 0.001, src=f"172.16.{i // 250}.{i % 250 + 1}")
               for i in range(300)]
    assert run(packets[:199]) == []
    alerts = run(packets)
    assert rule_ids(alerts) == {1003}
    assert alerts[0]["src"] == "multiple"
    assert (alerts[0]["dst"], alerts[0]["dport"]) == (VICTIM, 80)


def test_syn_flood_single_source():
    alerts = run([tcp(START + i * 0.001) for i in range(250)])
    assert alerts[0]["src"] == ATTACKER


def test_busy_http_server_is_not_flood():
    packets = []
    for i in range(500):
        ts, port = START + i * 0.002, 20000 + i
        packets += [
            tcp(ts, "S", sport=port),
            tcp(ts + 0.0001, "SA", src=VICTIM, dst=ATTACKER, sport=80, dport=port),
            tcp(ts + 0.0002, "A", sport=port),
            tcp(ts + 0.0003, "PA", sport=port),
        ]
    assert run(packets) == []


def test_slow_syn_is_not_flood():
    assert run([tcp(START + i * 0.01) for i in range(1000)]) == []


def test_icmp_sweep():
    packets = [ping(START + i * 0.1, f"10.0.0.{i + 1}") for i in range(10)]
    assert run(packets[:9]) == []
    assert rule_ids(run(packets)) == {1004}


def test_ping_one_host_and_replies_are_ignored():
    assert run([ping(START + i * 0.1, VICTIM) for i in range(50)]) == []
    assert run([ping(START + i * 0.1, f"10.0.0.{i + 1}", 0) for i in range(50)]) == []


# --- Memory limit ---

def test_lru_removes_oldest():
    table = LRUDict(2)
    table.set("a", 1)
    table.set("b", 2)
    table.get("a")  # now the least recently used entry is "b"
    table.set("c", 3)
    assert "a" in table and "c" in table and "b" not in table


def test_engine_memory_limit():
    engine = Engine(RULES, max_keys=100)
    run([tcp(START + i * 0.001, src=f"172.16.{i // 250}.{i % 250 + 1}",
             dst=f"10.1.{i // 250}.{i % 250 + 1}") for i in range(1000)], engine)
    assert len(engine.tables[1001]) == 100
    assert len(engine.tables[1003]) == 100


# --- Alert log ---

def make_log(path, times, cooldown=10):
    writer = AlertWriter(path, cooldown)
    for ts in times:
        for alert in run([tcp(ts, 0)]):
            writer.write(alert)
    writer.close()
    return writer


def test_deduplication(tmp_path):
    path = tmp_path / "alerts.jsonl"
    writer = make_log(path, [START, START + 1, START + 9.9, START + 10])
    assert (writer.written, writer.suppressed) == (2, 2)
    alerts, bad_lines = read_alerts(path)
    assert (len(alerts), bad_lines) == (2, 0)
    assert alerts[0]["timestamp"] == "2001-09-09T01:46:40.000000Z"


def test_no_key_writes_null(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("NIDS_HMAC_KEY", raising=False)
    make_log(tmp_path / "a.jsonl", [START])
    assert read_alerts(tmp_path / "a.jsonl")[0][0]["hmac"] is None
    assert "NIDS_HMAC_KEY" in capsys.readouterr().err


def test_hmac_chain(tmp_path, monkeypatch):
    monkeypatch.setenv("NIDS_HMAC_KEY", "test-only-key")
    path, key = tmp_path / "a.jsonl", b"test-only-key"
    make_log(path, [START, START + 20])
    make_log(path, [START + 40])  # a restart must continue the chain
    assert verify_chain(path, key)[0]
    assert not verify_chain(path, b"other-key")[0]

    lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    path.write_text("".join(lines).replace(ATTACKER, "1.2.3.4", 1), encoding="utf-8")
    assert not verify_chain(path, key)[0]
    path.write_text(lines[0] + lines[2], encoding="utf-8")
    assert "chain is broken" in verify_chain(path, key)[1]


# --- Rules, report, metrics ---

@pytest.mark.parametrize("old, new", [
    ("threshold: 20 ", "threshold: 0 "),
    ("threshold: 20 ", "threshold: many "),
    ("window_sec: 10", "window_sec: -1"),
    ("type: portscan", "type: unknown"),
    ("    mitre: T1018\n", ""),
    ("id: 1002", "id: 1001"),
])
def test_bad_rules_are_rejected(tmp_path, old, new):
    text = (ROOT / "rules" / "rules.yaml").read_text(encoding="utf-8")
    assert old in text
    path = tmp_path / "rules.yaml"
    path.write_text(text.replace(old, new, 1), encoding="utf-8")
    with pytest.raises(RulesError):
        load_rules(path)


def test_report_escapes_html(tmp_path):
    alert = {"timestamp": "bad", "rule_name": "<script>alert(1)</script>",
             "src": "=cmd()", "dst": ["<b>"], "details": None}
    write_html([alert], tmp_path / "r.html")
    write_csv([alert], tmp_path / "r.csv")
    page = (tmp_path / "r.html").read_text(encoding="utf-8")
    assert "<script" not in page and "<b>&" not in page and "['<b>']" not in page
    assert "&lt;script&gt;" in page
    assert "'=cmd()" in (tmp_path / "r.csv").read_text(encoding="utf-8")


def test_event_metrics():
    items = [{"ts": ts, "key": "a"} for ts in (0, 10, 200)]
    assert len(group_events(items)) == 2
    metrics = calc_metrics(tp=3, fn=1, fp=1, benign_hit=0, benign_total=0)
    assert metrics["Recall"] == metrics["Precision"] == metrics["F1"] == 0.75
    assert metrics["FPR"] is None


def test_parse_time_formats():
    for text in ("2001-09-09T01:46:40Z", "2001-09-09T01:46:40.000000+0000",
                 "2001-09-09 01:46:40", "2001-09-09T03:46:40+02:00"):
        assert parse_time(text) == START


def test_cli_pcap_and_report(tmp_path, capsys):
    pcap, log = tmp_path / "t.pcap", tmp_path / "a.jsonl"
    packets = [Ether() / tcp(0, dport=i + 1) for i in range(25)]
    for i, pkt in enumerate(packets):
        pkt.time = START + i * 0.1
    wrpcap(str(pcap), packets)
    rules = str(ROOT / "rules" / "rules.yaml")
    assert main(["pcap", str(pcap), "--rules", rules, "--out", str(log)]) == 0
    assert re.search(r"Packets processed:\s+25\b", capsys.readouterr().out)
    assert len(read_alerts(log)[0]) == 1

    html, table = tmp_path / "r.html", tmp_path / "r.csv"
    assert main(["report", "--alerts", str(log), "--out", str(html),
                 "--csv", str(table)]) == 0
    assert "T1046" in html.read_text(encoding="utf-8")
    assert main(["pcap", str(tmp_path / "none.pcap"), "--rules", rules]) == 1
