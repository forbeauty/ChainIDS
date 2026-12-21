"""Turns a Scapy packet into a simple dict.

Sources: Scapy (IP, TCP, UDP, ICMP layers); TCP flag bits follow RFC 9293.
"""
from scapy.layers.inet import ICMP, IP, TCP, UDP

PROTO_NAMES = {1: "ICMP", 6: "TCP", 17: "UDP"}
ETHERTYPE_IPV4 = 0x0800


def parse_packet(pkt):
    """Return a dict, None for an unsuitable packet, or raise ValueError if broken."""
    if IP not in pkt:
        if getattr(pkt, "type", None) == ETHERTYPE_IPV4:
            raise ValueError("frame says IPv4, but the IP header could not be parsed")
        return None

    ip = pkt[IP]
    # Ports and flags exist only in the first fragment, the rest cannot be parsed
    if ip.frag:
        return None

    info = {
        "ts": float(pkt.time),  # Scapy's EDecimal cannot be saved to JSON
        "src": ip.src, "dst": ip.dst, "proto": None,
        "sport": None, "dport": None, "flags": None, "icmp_type": None,
    }
    layer = ip.payload
    if isinstance(layer, TCP):
        # For a truncated header Scapy may fill in flags=0,
        # which would look like a NULL scan
        if layer.original and len(layer.original) < 20:
            raise ValueError("TCP header is truncated")
        info.update(proto="TCP", sport=int(layer.sport), dport=int(layer.dport),
                    flags=int(layer.flags))
    elif isinstance(layer, UDP):
        info.update(proto="UDP", sport=int(layer.sport), dport=int(layer.dport))
    elif isinstance(layer, ICMP):
        info.update(proto="ICMP", icmp_type=int(layer.type))
    elif ip.proto in PROTO_NAMES:
        # Scapy could not parse the header and left raw bytes
        raise ValueError(f"broken {PROTO_NAMES[ip.proto]} header")
    else:
        return None
    return info


def decode_packet(pkt, stats=None):
    """Safe wrapper: returns None instead of an error and counts skipped packets."""
    reason = "skipped"
    try:
        info = parse_packet(pkt)
    except Exception:
        # Catch everything: an attacker controls packet content,
        # and the IDS must not crash because of it
        info = None
        reason = "broken"
    if info is None and stats is not None:
        stats[reason] = stats.get(reason, 0) + 1
    return info
