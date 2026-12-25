"""
Score each connection with the live models and log the result.

Run from the project root:
    python src/detect.py --list-interfaces
    python src/detect.py --interface "Wi-Fi"
    python src/detect.py --pcap capture.pcap

See LIVE.md. The live models come from train.py --live.
"""

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import features

ROOT = Path(__file__).resolve().parent.parent
LIVE_MODELS_DIR = ROOT / "models" / "live"
LOGS_DIR = ROOT / "logs"

MODEL_FILES = [
    "autoencoder.pt",
    "baseline.joblib",
    "scaler.joblib",
    "feature_columns.json",
]
SWEEP_US = 1_000_000  # how often to look for timed-out flows


def missing_models(model_dir):
    return [name for name in MODEL_FILES if not (model_dir / name).is_file()]


class Scorer:
    """Both live models. Only load model files that you trained yourself."""

    def __init__(self, model_dir):
        # Imported here so the missing-model message needs none of them.
        import joblib
        import pandas as pd
        import torch

        from train import Autoencoder, reconstruction_errors, to_tensor

        self.pd = pd
        self.to_tensor = to_tensor
        self.errors = reconstruction_errors

        self.names = json.loads((model_dir / "feature_columns.json").read_text())
        if self.names != features.feature_names():
            raise SystemExit(
                "The live models were trained on a different feature list "
                "than config.yaml. Run prepare_data.py --live and "
                "train.py --live again."
            )

        saved = torch.load(model_dir / "autoencoder.pt")
        self.autoencoder = Autoencoder(saved["n_features"], saved["layers"])
        self.autoencoder.load_state_dict(saved["state_dict"])
        self.threshold = float(saved["threshold"])
        self.scaler = joblib.load(model_dir / "scaler.joblib")
        self.baseline = joblib.load(model_dir / "baseline.joblib")

    def score(self, values):
        row = self.pd.DataFrame(
            [[values[name] for name in self.names]], columns=self.names
        )
        scaled = self.pd.DataFrame(
            self.scaler.transform(row), columns=self.names
        ).astype("float32")
        error = float(self.errors(self.autoencoder, self.to_tensor(scaled))[0])
        return {
            "autoencoder_error": error,
            "autoencoder_threshold": self.threshold,
            "autoencoder_alert": error > self.threshold,
            "gb_probability": float(self.baseline.predict_proba(scaled)[0, 1]),
            "gb_alert": bool(self.baseline.predict(scaled)[0]),
        }


class Logger:
    """Write every connection to connections.jsonl, alerts to alerts.log."""

    def __init__(self, logs_dir):
        self.logs_dir = logs_dir
        self.connections = logs_dir / "connections.jsonl"
        self.alerts = logs_dir / "alerts.log"
        self.checked = 0
        self.alerted = 0

    def write(self, flow, values, scores):
        self.logs_dir.mkdir(parents=True, exist_ok=True)
        started = datetime.fromtimestamp(flow.start_us / 1_000_000, timezone.utc)
        record = {
            "time": started.isoformat(),
            "source": flow.src,
            "source_port": flow.sport,
            "destination": flow.dst,
            "destination_port": flow.dport,
            "protocol": "TCP" if flow.protocol == features.TCP else "UDP",
            "features": values,
            **scores,
        }
        with self.connections.open("a", encoding="utf-8") as file:
            file.write(json.dumps(record) + "\n")
        self.checked += 1

        if not (scores["autoencoder_alert"] or scores["gb_alert"]):
            return
        verdict = {True: "ALERT", False: "ok"}
        line = (
            f"{record['time']} {record['protocol']} "
            f"{flow.src}:{flow.sport} -> {flow.dst}:{flow.dport} "
            f"autoencoder={verdict[scores['autoencoder_alert']]} "
            f"(error {scores['autoencoder_error']:.6g}, "
            f"threshold {scores['autoencoder_threshold']:.6g}) "
            f"gradient_boosting={verdict[scores['gb_alert']]} "
            f"(probability {scores['gb_probability']:.4f})"
        )
        with self.alerts.open("a", encoding="utf-8") as file:
            file.write(line + "\n")
        print(line, flush=True)
        self.alerted += 1


def run(packets, scorer, logger, table=None):
    """
    Feed packets into flows and score each flow as it finishes.

    A None in packets means "nothing arrived"; old flows are then checked
    against the clock. Ctrl+C scores the flows still open, then stops.
    """
    table = table or features.FlowTable()
    last_sweep = 0

    def check(flows):
        for flow in flows:
            values = flow.features()
            logger.write(flow, values, scorer.score(values))

    try:
        for packet in packets:
            now = packet.time_us if packet else int(time.time() * 1_000_000)
            if packet:
                check(table.add(packet))
            if now - last_sweep >= SWEEP_US:
                check(table.expire(now))
                last_sweep = now
    except KeyboardInterrupt:
        print("\nStopping.")
    check(table.flush())


def main(argv=None, model_dir=LIVE_MODELS_DIR, logs_dir=LOGS_DIR):
    parser = argparse.ArgumentParser(
        description="Score connections with the live models (see LIVE.md)."
    )
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--interface", help="capture live on this interface")
    source.add_argument("--pcap", type=Path, help="read a capture file")
    source.add_argument("--list-interfaces", action="store_true",
                        help="show the interfaces to choose from")
    args = parser.parse_args(argv)

    if args.list_interfaces:
        from scapy.all import conf

        print(conf.ifaces)
        return 0

    missing = missing_models(model_dir)
    if missing:
        print(
            f"The live models are not there. Missing from {model_dir}:\n"
            f"  {', '.join(missing)}\n"
            "Train them first (see LIVE.md):\n"
            "  python src/prepare_data.py --live\n"
            "  python src/train.py --live",
            file=sys.stderr,
        )
        return 1
    if args.pcap and not args.pcap.is_file():
        print(f"No such file: {args.pcap}", file=sys.stderr)
        return 1

    import capture

    scorer = Scorer(model_dir)
    logger = Logger(logs_dir)
    if args.pcap:
        packets = capture.read_pcap(args.pcap)
    else:
        packets = capture.sniff_live(args.interface)
        print(f"Watching {args.interface}. Press Ctrl+C to stop.", flush=True)

    try:
        run(packets, scorer, logger)
    except (RuntimeError, OSError) as problem:
        print(problem, file=sys.stderr)
        return 1
    print(f"Checked {logger.checked} connections, {logger.alerted} alerts.")
    print(f"Logs are in {logs_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
