"""Flow rules and feature values, checked on small made-up packets."""

import json
import math
import sys
from pathlib import Path

import pytest
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Padding, Raw

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

import capture  # noqa: E402
import features  # noqa: E402

CLIENT = "192.0.2.1"
SERVER = "192.0.2.2"
MAC = {"src": "02:00:00:00:00:01", "dst": "02:00:00:00:00:02"}


def packet(microseconds, layer, forward=True, payload=0, padding=0):
    """A parsed packet sent the given time after second 1000."""
    source, target = (CLIENT, SERVER) if forward else (SERVER, CLIENT)
    built = Ether(**MAC) / IP(src=source, dst=target) / layer
    if payload:
        built = built / Raw(b"x" * payload)
    if padding:
        built = built / Padding(b"\x00" * padding)
    raw = Ether(bytes(built))
    raw.time = 1000 + microseconds / 1_000_000
    return capture.parse_packet(raw)


def tcp(microseconds, forward=True, flags="A", payload=0, window=1000):
    ports = (40000, 80) if forward else (80, 40000)
    layer = TCP(sport=ports[0], dport=ports[1], flags=flags, window=window)
    return packet(microseconds, layer, forward, payload)


def feed(packets, table=None):
    """Return the table and every flow finished while adding the packets."""
    table = table or features.FlowTable()
    finished = []
    for item in packets:
        finished += table.add(item)
    return table, finished


def test_every_feature_value():
    _, finished = feed([
        tcp(0, flags="S", window=1000),
        tcp(100, forward=False, flags="SA", window=2000),
        tcp(300, flags="PA", payload=10, window=900),
        tcp(600, forward=False, flags="PA", payload=30, window=1900),
        tcp(1000, flags="FA", window=800),
    ])
    assert len(finished) == 1
    expected = {
        "Protocol": 6,
        "Flow Duration": 1000,
        "Total Fwd Packets": 3,
        "Total Backward Packets": 2,
        "Fwd Packets Length Total": 10,
        "Bwd Packets Length Total": 30,
        "Fwd Packet Length Max": 10,
        "Fwd Packet Length Min": 0,
        "Fwd Packet Length Mean": 10 / 3,
        "Bwd Packet Length Max": 30,
        "Bwd Packet Length Min": 0,
        "Bwd Packet Length Mean": 15,
        "Flow IAT Mean": 250,  # gaps 100, 200, 300, 400
        "Flow IAT Std": math.sqrt(50000 / 3),
        "Flow IAT Max": 400,
        "Flow IAT Min": 100,
        "Fwd IAT Total": 1000,  # gaps 300, 700
        "Fwd IAT Mean": 500,
        "Bwd IAT Total": 500,
        "Bwd IAT Mean": 500,
        "Init Fwd Win Bytes": 1000,
        "Init Bwd Win Bytes": 1900,  # the last backward window
        "Fwd Packets/s": 3000,
        "Bwd Packets/s": 2000,
    }
    assert finished[0].features() == pytest.approx(expected)


def test_features_match_the_training_definitions():
    names = features.feature_names()
    assert 15 <= len(names) <= 25
    assert len(set(names)) == len(names)

    table, _ = feed([tcp(0), tcp(10)])
    assert set(table.flush()[0].features()) == set(names)

    # The column list saved by prepare_data.py, when it has been run.
    columns = ROOT / "models" / "feature_columns.json"
    if not columns.is_file():
        pytest.skip("models/feature_columns.json is not there")
    assert set(names) <= set(json.loads(columns.read_text()))


def test_first_fin_ends_the_flow():
    table, finished = feed(
        [tcp(0), tcp(10, flags="FA"), tcp(20, forward=False)]
    )
    assert [flow.packet_count for flow in finished] == [2]
    assert table.flush() == []  # the late ACK is alone, so it is dropped


def test_fin_as_first_packet_does_not_end_the_flow():
    table, finished = feed([tcp(0, flags="FA"), tcp(10, forward=False)])
    assert finished == []
    assert table.flush()[0].packet_count == 2


def test_rst_does_not_end_the_flow():
    table, finished = feed([tcp(0), tcp(10, flags="R"), tcp(20)])
    assert finished == []
    assert table.flush()[0].packet_count == 3


def test_timeout_is_measured_from_the_first_packet():
    second = 1_000_000
    table, finished = feed([tcp(0), tcp(120 * second)])
    assert finished == []  # exactly 120 s is still the same flow

    table, finished = feed([tcp(120 * second + 1)], table)
    assert [flow.packet_count for flow in finished] == [2]
    assert table.flush() == []


def test_expire_reports_only_flows_older_than_the_timeout():
    table, _ = feed([tcp(0), tcp(10)])
    start = 1000 * 1_000_000
    assert table.expire(start + 120_000_000) == []
    assert len(table.expire(start + 120_000_001)) == 1
    assert table.flows == {}


def test_udp_payload_ignores_ethernet_padding_and_has_no_window():
    layer = UDP(sport=5000, dport=53)
    parsed = packet(0, layer, payload=4, padding=14)
    assert parsed.payload == 4

    table, _ = feed([parsed, packet(10, layer, payload=4)])
    values = table.flush()[0].features()
    assert values["Protocol"] == 17
    assert values["Init Fwd Win Bytes"] == -1
    assert values["Init Bwd Win Bytes"] == -1


def test_zero_duration_gives_zero_rates():
    table, _ = feed([tcp(0), tcp(0)])
    values = table.flush()[0].features()
    assert values["Fwd Packets/s"] == 0
    assert values["Flow IAT Std"] == 0


def test_packets_without_ip_are_skipped():
    assert capture.parse_packet(Ether(**MAC) / ARP(psrc=CLIENT, pdst=SERVER)) is None
