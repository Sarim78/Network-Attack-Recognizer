"""
Read packets from a capture file or a network interface with Scapy.

Only capture on networks and devices you own or have permission to use.
"""

import queue

from scapy.layers.inet import IP, TCP, UDP
from scapy.sendrecv import AsyncSniffer
from scapy.utils import PcapReader

import features

TICK_SECONDS = 1.0


def parse_packet(raw):
    """Turn a Scapy packet into a features.Packet, or None to skip it."""
    if IP not in raw:
        return None
    ip = raw[IP]
    if ip.len is None:  # a packet built in code, not yet serialized
        ip = IP(bytes(ip))
    if ip.frag:  # later fragments carry no TCP or UDP header
        return None

    # The length from the IP header leaves out Ethernet padding. It is 0
    # when the network card splits large segments itself.
    total = ip.len or len(bytes(ip))
    layer = ip.payload
    flags, window = 0, features.NO_WINDOW
    if isinstance(layer, TCP):
        protocol = features.TCP
        payload = total - ip.ihl * 4 - layer.dataofs * 4
        flags, window = int(layer.flags), layer.window
    elif isinstance(layer, UDP):
        protocol = features.UDP
        payload = (layer.len or total - ip.ihl * 4) - 8
    else:
        return None

    return features.Packet(
        time_us=int(round(float(raw.time) * 1_000_000)),
        src=ip.src,
        dst=ip.dst,
        sport=layer.sport,
        dport=layer.dport,
        protocol=protocol,
        payload=max(payload, 0),
        flags=flags,
        window=window,
    )


def read_pcap(path):
    """Yield the usable packets of a .pcap or .pcapng file."""
    with PcapReader(str(path)) as reader:
        for raw in reader:
            packet = parse_packet(raw)
            if packet is not None:
                yield packet


def sniff_live(interface):
    """
    Yield packets from an interface until interrupted.

    Yields None about once a second while the network is quiet, so the
    caller can finish old flows.
    """
    received = queue.Queue()
    sniffer = AsyncSniffer(iface=interface, prn=received.put, store=False)
    sniffer.start()
    try:
        while True:
            try:
                raw = received.get(timeout=TICK_SECONDS)
            except queue.Empty:
                if not sniffer.thread.is_alive():
                    reason = getattr(sniffer, "exception", None)
                    raise RuntimeError(
                        f"Capture on {interface!r} stopped. {reason or ''} "
                        "Check that Npcap is installed and the interface "
                        "name is right (see LIVE.md)."
                    )
                yield None
                continue
            packet = parse_packet(raw)
            if packet is not None:
                yield packet
    finally:
        if sniffer.running and sniffer.thread.is_alive():
            sniffer.stop()
