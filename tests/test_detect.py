"""detect.py on a made-up capture file, with stand-in and tiny models."""

import json
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import torch
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.utils import wrpcap
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.preprocessing import StandardScaler

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

import capture  # noqa: E402
import detect  # noqa: E402
import features  # noqa: E402
from train import Autoencoder  # noqa: E402


def write_capture(path):
    """Two short connections, to ports 80 and 22."""
    packets = []
    for index, port in enumerate([80, 22]):
        for step, (flags, forward) in enumerate([("S", True), ("SA", False)]):
            ends = [("192.0.2.1", 40000 + index), ("192.0.2.2", port)]
            (source, sport), (target, dport) = ends if forward else ends[::-1]
            built = (
                Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
                / IP(src=source, dst=target)
                / TCP(sport=sport, dport=dport, flags=flags)
            )
            built.time = 1000 + index + step / 1000
            packets.append(built)
    wrpcap(str(path), packets)


class SecondScorer:
    """Stands in for the models: flags the second connection."""

    def __init__(self):
        self.seen = 0

    def score(self, values):
        self.seen += 1
        alert = self.seen == 2
        return {
            "autoencoder_error": 0.5 if alert else 0.1,
            "autoencoder_threshold": 0.3,
            "autoencoder_alert": alert,
            "gb_probability": 0.2,
            "gb_alert": False,
        }


def test_every_connection_is_logged_and_only_alerts_go_to_alerts(tmp_path):
    write_capture(tmp_path / "made_up.pcap")
    logger = detect.Logger(tmp_path / "logs")
    detect.run(capture.read_pcap(tmp_path / "made_up.pcap"), SecondScorer(), logger)

    records = [
        json.loads(line)
        for line in logger.connections.read_text().splitlines()
    ]
    assert [r["destination_port"] for r in records] == [80, 22]
    assert all("autoencoder_error" in r and "gb_probability" in r for r in records)

    alerts = logger.alerts.read_text().splitlines()
    assert len(alerts) == 1
    assert "192.0.2.2:22" in alerts[0]
    assert "error 0.5" in alerts[0] and "probability 0.2000" in alerts[0]


def test_missing_models_give_a_clear_message(tmp_path, capsys):
    write_capture(tmp_path / "made_up.pcap")
    code = detect.main(
        ["--pcap", str(tmp_path / "made_up.pcap")],
        model_dir=tmp_path / "none",
        logs_dir=tmp_path / "logs",
    )
    assert code == 1
    message = capsys.readouterr().err
    assert "live models are not there" in message
    assert "train.py --live" in message
    assert not (tmp_path / "logs").exists()


def test_saved_models_score_a_capture(tmp_path):
    """The whole path with tiny models trained on random numbers."""
    names = features.feature_names()
    random = np.random.default_rng(0)
    table = pd.DataFrame(random.normal(size=(200, len(names))), columns=names)

    models = tmp_path / "models"
    models.mkdir()
    scaler = StandardScaler().fit(table)
    joblib.dump(scaler, models / "scaler.joblib")
    scaled = pd.DataFrame(scaler.transform(table), columns=names)
    baseline = HistGradientBoostingClassifier(max_iter=5)
    baseline.fit(scaled.astype("float32"), np.arange(200) % 2 == 0)
    joblib.dump(baseline, models / "baseline.joblib")
    torch.save(
        {
            "state_dict": Autoencoder(len(names), [4]).state_dict(),
            "n_features": len(names),
            "layers": [4],
            "clip": 10.0,
            "threshold": 1.0,
        },
        models / "autoencoder.pt",
    )
    (models / "feature_columns.json").write_text(json.dumps(names))

    write_capture(tmp_path / "made_up.pcap")
    code = detect.main(
        ["--pcap", str(tmp_path / "made_up.pcap")],
        model_dir=models,
        logs_dir=tmp_path / "logs",
    )
    assert code == 0
    lines = (tmp_path / "logs" / "connections.jsonl").read_text().splitlines()
    assert len(lines) == 2
    assert 0 <= json.loads(lines[0])["gb_probability"] <= 1
