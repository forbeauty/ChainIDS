"""Packet sources: a PCAP file and a live network interface.

Sources: Scapy (PcapReader, sniff); BPF filter syntax as used by libpcap.
"""
from scapy.sendrecv import sniff
from scapy.utils import PcapReader

DEFAULT_FILTER = "ip and (tcp or udp or icmp)"


def read_pcap(path):
    """Yield packets one by one: rdpcap() would load the whole file into memory."""
    with PcapReader(path) as reader:
        for pkt in reader:
            yield pkt


def sniff_live(interface, handler, bpf_filter=DEFAULT_FILTER):
    """Listen on an interface until Ctrl+C and pass every packet to handler."""
    # store=False, otherwise Scapy keeps every packet and runs out of memory.
    # Scapy catches Ctrl+C itself and simply ends sniff().
    sniff(iface=interface, filter=bpf_filter, prn=handler, store=False)
