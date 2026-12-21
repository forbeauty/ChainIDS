# Educational Network IDS (Topic 16)

The program reads network traffic (from a PCAP file or a live interface) and looks
for four kinds of attacks using the rules in [rules/rules.yaml](rules/rules.yaml).

| ID | Attack | Fires when | MITRE |
|---|---|---|---|
| 1001 | TCP port scan | SYN packets to 20 or more different ports of one host within 10 s | T1046 |
| 1002 | NULL / FIN / Xmas scan | one packet with TCP flags exactly 0x00, 0x01 or 0x29 | T1046 |
| 1003 | SYN flood | 200+ SYN/s to one port, and SYN outnumbers ACK at least 3 to 1 | T1498 |
| 1004 | ICMP sweep | ping to 10 or more different hosts within 5 s | T1018 |

> Run scans and floods only in your own isolated lab.

## Lab setup

- **Victim: Ubuntu VM.** Run `ids.py live` here. It sees the attack traffic
  on the victim's own network interface.
- **Attacker: Kali VM.** Run `nmap` and `hping3` from here.
- Put both VMs in the same VirtualBox Host-only or Internal network. Find the
  interface name with `ip a`. In VirtualBox it is often `enp0s3` (the first
  adapter, usually NAT) or `enp0s8` (the second adapter, usually Host-only).
  Use the adapter that is connected to the lab network.
- If the IDS runs on a third VM, enable "Promiscuous Mode: Allow All" on its
  adapter in the VirtualBox network settings.

## Installation (on the Ubuntu victim)

```bash
sudo apt install python3-venv libpcap0.8 tcpdump
python3 -m venv --copies .venv
source .venv/bin/activate
pip install -r requirements.txt
pytest
```

The `--copies` option puts a real copy of the Python binary into `.venv`. This
matters for the `setcap` step below.

## Running

First set the key that signs the log. Save it: without it you cannot verify
the log later. Never put the key in the repository.

```bash
export NIDS_HMAC_KEY="$(openssl rand -hex 32)"

# 1. Analyse a file
python ids.py pcap samples/test.pcap --rules rules/rules.yaml --out alerts.jsonl

# 2. Listen on an interface, stop with Ctrl+C
python ids.py live -i enp0s8 --rules rules/rules.yaml --out alerts.jsonl

# 3. Build a report (if the key is set, log integrity is checked too)
python ids.py report --alerts alerts.jsonl --out report.html --csv report.csv
```

New alerts are **appended** to the end of the log. Use a new `--out` file for each
experiment, otherwise results of different runs get mixed.

### Running `live` without full root (recommended)

Packet capture needs special permissions. Give them to the Python binary of the
virtual environment, so you do not need `sudo` to run the IDS:

```bash
sudo setcap cap_net_raw,cap_net_admin+eip "$(readlink -f .venv/bin/python)"
getcap "$(readlink -f .venv/bin/python)"
```

Then run it as a normal user, in the same shell where you exported the key:

```bash
python ids.py live -i enp0s8 --out alerts.jsonl
```

Why not `sudo -E`? On newer Ubuntu versions `sudo` may ignore `-E` and drop
environment variables. Then `NIDS_HMAC_KEY` would not reach the program, and the
log would be written with `hmac: null`. With `setcap` the key stays in your shell.

Notes:

- `readlink` must point to a file inside `.venv`. If it shows `/usr/bin/python3...`,
  the venv was created without `--copies`, and the capability would be given to the
  system Python. Do not do that: recreate the venv with `--copies`.
- The capability applies to every script run by this Python binary. Remove it after
  the lab with `sudo setcap -r <path>`.
- If you still use `sudo`, pass the key explicitly:
  `sudo NIDS_HMAC_KEY="$NIDS_HMAC_KEY" .venv/bin/python ids.py live -i enp0s8`.

## Testing in VirtualBox

Run `ids.py live` on the Ubuntu victim, then start the attacks from Kali.
In the examples the victim's address is 192.168.56.10.

```bash
sudo nmap -sS -p 1-1000 192.168.56.10                # 1001
sudo nmap -sN -p 1-100 192.168.56.10                 # 1002, NULL
sudo nmap -sF -p 1-100 192.168.56.10                 # 1002, FIN
sudo nmap -sX -p 1-100 192.168.56.10                 # 1002, Xmas
sudo hping3 -S -p 80 -i u1000 -c 5000 192.168.56.10  # 1003, about 1000 SYN/s
sudo nmap -sn -PE --send-ip 192.168.56.100-120       # 1004
```

**About ICMP sweep.** In a local network `nmap -sn` finds hosts with ARP and does
not send ping at all. The options `-PE --send-ip` make it send ICMP echo requests
(`-PE`) as real IP packets (`--send-ip`).

There is a second trap: if an address is not used by anybody, ARP cannot find its MAC
address, and the ping is not sent either. So to reach the threshold of 10 you need 10
live addresses. The easiest way is to add extra IP addresses to the victim for a
while:

```bash
for i in $(seq 100 120); do sudo ip addr add 192.168.56.$i/24 dev enp0s8; done
# remove them after the experiment
for i in $(seq 100 120); do sudo ip addr del 192.168.56.$i/24 dev enp0s8; done
```

Record traffic to check it again later or to give it to Suricata:

```bash
sudo tcpdump -i enp0s8 -w samples/test.pcap
```

## Evaluating quality

During the experiments write down in `ground_truth.csv` when each attack ran.
File header:

```csv
event_id,attack_type,start,end,src,dst
```

| Column | What to write |
|---|---|
| `event_id` | any name, for example A1 |
| `attack_type` | `portscan`, `stealth_scan`, `syn_flood`, `icmp_sweep` or `benign` |
| `start`, `end` | ISO 8601 time; `date -u +%Y-%m-%dT%H:%M:%SZ` is handy |
| `src`, `dst` | an IP or a subnet (`192.168.56.0/24`); empty means any address |

`benign` rows are intervals of normal traffic (web browsing, SSH, updates). Without
them FPR cannot be calculated, and the script prints "n/a".

```bash
python eval/evaluate.py --alerts alerts.jsonl --truth ground_truth.csv
```

We count events, not packets:

- **TP**: an attack that has at least one alert of the right type with matching
  time and addresses. **FN**: an attack with no such alert.
- **FP**: a false event: alerts that match no attack. Identical alerts with gaps
  of up to 60 s count as one event.
- **Recall** = TP / (TP + FN), **Precision** = TP / (TP + FP),
  **F1** = 2·TP / (2·TP + FP + FN).
- **FPR** = `benign` intervals with a false alarm / all `benign` intervals.
- **Detection delay** = time of the first alert minus `start`. It is only as accurate
  as the recorded `start`, and the clocks of the machines must be synchronised.

Compare with Suricata on the same PCAP:

```bash
suricata -r samples/test.pcap -l /tmp/suricata
python eval/compare_suricata.py --alerts alerts.jsonl --eve /tmp/suricata/eve.json
```

Events are matched by addresses and time, so check the attack type by the signature
name. The result depends on the Suricata rule set, so state it in your report.
This repository contains no measured results: run the experiments yourself.

## How it works

```
capture.py -> decoder.py -> engine.py -> alerts.py -> report.py
 packets       dict          detectors    log          HTML and CSV
```

## Questions for the defence

**Why is time taken from the packet and not from `time.time()`?**
A day of traffic in a PCAP is read in seconds. By the system clock all packets
would fall into one window, and the thresholds would make no sense.

**Why is SYN flood counted by (dst, dport) and not by src?**
A flooder spoofs the source address. Each src would send only one packet, and the
threshold would never be reached.

**Why use the SYN to ACK ratio?**
A popular website also receives many SYN packets. But a normal client finishes the
handshake with an ACK, while a flooder does not.

**What does `flags & 0x12 == 0x02` mean?**
0x12 is the SYN and ACK bits together. The condition is true when SYN is set and
ACK is not, that is, a client is opening a connection. Other bits do not matter.

**How is memory protected?**
Each table keeps at most `max_keys` entries, and when it overflows the least
recently used entry is removed (LRU). The number of values inside one entry is
limited too.

**What does the HMAC chain protect against?**
Each signature depends on the previous one, so without the key you cannot quietly
change a line, delete one from the middle or swap lines. The chain does **not**
notice cutting off the **end** of the log, and it does not help if the key is stolen.

**Why `yaml.safe_load` and `html.escape`?**
Plain `yaml.load` with an unsafe loader can run code from a file. Without `escape`,
a string from the log could run a script in the browser (XSS).

**Why `PcapReader` and not `rdpcap`?**
`rdpcap` loads the whole file into memory, while `PcapReader` reads one packet at a
time.

## Limitations

- IPv4 only. All fragments except the first one are skipped.
- A slow scan (fewer than 20 ports in 10 s) and a scan from many addresses are not
  detected.
- A flood spread over many ports, or a flood together with forged ACKs, can also go
  unnoticed.
- If a very large number of addresses is spoofed, LRU may evict the data about a real
  scan.
- Scapy is slow: under a heavy flood in `live` mode some packets will be lost. For
  accuracy, record the traffic with `tcpdump` and analyse it with the `pcap` command.
- On the `lo` interface Scapy may see every packet twice.

## Sources

- Libraries: Scapy, PyYAML, pytest and the Python standard library.
- Standards: RFC 9293 (TCP flags), RFC 4987 (TCP SYN flooding).
- MITRE ATT&CK: T1046 (Network Service Discovery), T1018 (Remote System Discovery),
  T1498 (Network Denial of Service).
