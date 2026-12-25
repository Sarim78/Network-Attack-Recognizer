"""
Group packets into flows and compute the live features.

The rules and definitions are listed in config.yaml. They follow the
CICFlowMeter version that produced the CICIDS2017 dataset.
"""

from dataclasses import dataclass
from pathlib import Path
from statistics import mean, stdev

import yaml

CONFIG_PATH = Path(__file__).resolve().parent.parent / "config.yaml"

TCP = 6
UDP = 17
FIN = 0x01
NO_WINDOW = -1


def load_config(path=CONFIG_PATH):
    return yaml.safe_load(Path(path).read_text(encoding="utf-8"))


def feature_names(path=CONFIG_PATH):
    """The live feature names, in model input order."""
    return [feature["name"] for feature in load_config(path)["features"]]


@dataclass
class Packet:
    """The parts of a packet that the features need."""

    time_us: int
    src: str
    dst: str
    sport: int
    dport: int
    protocol: int
    payload: int
    flags: int = 0
    window: int = NO_WINDOW


def flow_key(packet):
    """The same key for both directions of a connection."""
    ends = sorted([(packet.src, packet.sport), (packet.dst, packet.dport)])
    return (packet.protocol, *ends[0], *ends[1])


class Flow:
    def __init__(self, first):
        self.src, self.sport = first.src, first.sport
        self.dst, self.dport = first.dst, first.dport
        self.protocol = first.protocol
        self.start_us = self.last_us = first.time_us
        self.fwd_sizes, self.bwd_sizes = [first.payload], []
        self.fwd_times, self.bwd_times = [first.time_us], []
        self.gaps = []
        self.fwd_window = first.window if first.protocol == TCP else NO_WINDOW
        self.bwd_window = NO_WINDOW

    def add(self, packet):
        forward = (packet.src, packet.sport) == (self.src, self.sport)
        self.gaps.append(packet.time_us - self.last_us)
        self.last_us = packet.time_us
        (self.fwd_sizes if forward else self.bwd_sizes).append(packet.payload)
        (self.fwd_times if forward else self.bwd_times).append(packet.time_us)
        if not forward and self.protocol == TCP:
            self.bwd_window = packet.window

    @property
    def packet_count(self):
        return len(self.fwd_sizes) + len(self.bwd_sizes)

    def features(self):
        """Every feature listed in config.yaml, as a name to value dict."""
        duration = self.last_us - self.start_us

        def rate(count):
            return count / (duration / 1_000_000) if duration > 0 else 0.0

        def gaps_between(times):
            return [later - earlier for earlier, later in zip(times, times[1:])]

        def average(values):
            return mean(values) if values else 0.0

        fwd_gaps = gaps_between(self.fwd_times)
        bwd_gaps = gaps_between(self.bwd_times)
        return {
            "Protocol": self.protocol,
            "Flow Duration": duration,
            "Total Fwd Packets": len(self.fwd_sizes),
            "Total Backward Packets": len(self.bwd_sizes),
            "Fwd Packets Length Total": sum(self.fwd_sizes),
            "Bwd Packets Length Total": sum(self.bwd_sizes),
            "Fwd Packet Length Max": max(self.fwd_sizes, default=0),
            "Fwd Packet Length Min": min(self.fwd_sizes, default=0),
            "Fwd Packet Length Mean": average(self.fwd_sizes),
            "Bwd Packet Length Max": max(self.bwd_sizes, default=0),
            "Bwd Packet Length Min": min(self.bwd_sizes, default=0),
            "Bwd Packet Length Mean": average(self.bwd_sizes),
            "Flow IAT Mean": average(self.gaps),
            "Flow IAT Std": stdev(self.gaps) if len(self.gaps) > 1 else 0.0,
            "Flow IAT Max": max(self.gaps, default=0),
            "Flow IAT Min": min(self.gaps, default=0),
            "Fwd IAT Total": sum(fwd_gaps),
            "Fwd IAT Mean": average(fwd_gaps),
            "Bwd IAT Total": sum(bwd_gaps),
            "Bwd IAT Mean": average(bwd_gaps),
            "Init Fwd Win Bytes": self.fwd_window,
            "Init Bwd Win Bytes": self.bwd_window,
            "Fwd Packets/s": rate(len(self.fwd_sizes)),
            "Bwd Packets/s": rate(len(self.bwd_sizes)),
        }


class FlowTable:
    """The flows still open. Each method returns the flows it finished."""

    def __init__(self, timeout_us=None):
        if timeout_us is None:
            timeout_us = load_config()["flow"]["timeout_us"]
        self.timeout_us = timeout_us
        self.flows = {}

    def add(self, packet):
        key = flow_key(packet)
        flow = self.flows.get(key)
        if flow is None:
            self.flows[key] = Flow(packet)
            return []
        if packet.time_us - flow.start_us > self.timeout_us:
            self.flows[key] = Flow(packet)
            return [flow] if flow.packet_count > 1 else []
        flow.add(packet)
        if packet.protocol == TCP and packet.flags & FIN:
            del self.flows[key]
            return [flow]
        return []

    def expire(self, now_us):
        """
        Finish flows older than the timeout.

        This does not change any feature: the next packet of such a flow
        would have started a new one anyway. It only reports them sooner.
        """
        old = [
            key
            for key, flow in self.flows.items()
            if now_us - flow.start_us > self.timeout_us
        ]
        finished = [self.flows.pop(key) for key in old]
        return [flow for flow in finished if flow.packet_count > 1]

    def flush(self):
        """Finish everything, at the end of a capture."""
        finished = [f for f in self.flows.values() if f.packet_count > 1]
        self.flows.clear()
        return finished
