"""
Train the autoencoder and the gradient boosting baseline.

Run from the project root:  python src/train.py
The test set is left alone here; evaluate.py uses it later.

With --live, train on the output of prepare_data.py --live and save to
models/live/, leaving the full models as they are.
"""

import argparse
import copy
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import torch
from sklearn.ensemble import HistGradientBoostingClassifier
from torch import nn

ROOT = Path(__file__).resolve().parent.parent
PROCESSED_DIR = ROOT / "data" / "processed"
MODELS_DIR = ROOT / "models"

SEED = 42
LABEL = "Label"
BENIGN = "Benign"

CLIP = 10.0  # scaled values are limited to [-CLIP, CLIP]
LAYERS = [64, 32, 16]  # encoder sizes; the decoder mirrors them
BATCH_SIZE = 1024
LEARNING_RATE = 1e-3
MAX_EPOCHS = 100
PATIENCE = 5  # epochs without improvement before stopping
THRESHOLD_PERCENTILE = 99


class Autoencoder(nn.Module):
    def __init__(self, n_features, layers):
        super().__init__()
        sizes = [n_features] + layers
        sizes += sizes[-2::-1]  # mirror for the decoder
        parts = []
        for size_in, size_out in zip(sizes[:-1], sizes[1:]):
            parts += [nn.Linear(size_in, size_out), nn.ReLU()]
        self.net = nn.Sequential(*parts[:-1])  # no ReLU on the output

    def forward(self, x):
        return self.net(x)


def load(name, directory=PROCESSED_DIR):
    """Return the features and labels of one processed split."""
    data = pd.read_parquet(directory / f"{name}.parquet")
    labels = data.pop(LABEL)
    return data.astype("float32"), labels


def to_tensor(features):
    return torch.from_numpy(np.clip(features.to_numpy(), -CLIP, CLIP))


def reconstruction_errors(model, x):
    """Mean squared error of each row."""
    model.eval()
    with torch.no_grad():
        return torch.cat(
            [((model(batch) - batch) ** 2).mean(dim=1) for batch in x.split(8192)]
        ).numpy()


def train_autoencoder(train_x, val_x):
    model = Autoencoder(train_x.shape[1], LAYERS)
    optimizer = torch.optim.Adam(model.parameters(), lr=LEARNING_RATE)
    loss_fn = nn.MSELoss()
    shuffle = torch.Generator().manual_seed(SEED)

    best_loss, best_state, waited = float("inf"), None, 0
    for epoch in range(1, MAX_EPOCHS + 1):
        model.train()
        order = torch.randperm(len(train_x), generator=shuffle)
        for index in order.split(BATCH_SIZE):
            batch = train_x[index]
            optimizer.zero_grad()
            loss_fn(model(batch), batch).backward()
            optimizer.step()

        val_loss = float(reconstruction_errors(model, val_x).mean())
        print(f"epoch {epoch:3d}  validation loss {val_loss:.6f}", flush=True)

        if val_loss < best_loss:
            best_loss, waited = val_loss, 0
            best_state = copy.deepcopy(model.state_dict())
        else:
            waited += 1
            if waited == PATIENCE:
                break

    model.load_state_dict(best_state)
    return model


def train_baseline(train_x, train_attack):
    # Early stopping holds out part of the training set, so the
    # validation set is only used to report results.
    model = HistGradientBoostingClassifier(
        max_iter=1000,
        learning_rate=0.1,
        early_stopping=True,
        validation_fraction=0.1,
        n_iter_no_change=20,
        random_state=SEED,
        verbose=1,
    )
    model.fit(train_x, train_attack)
    return model


def report(name, predicted, labels):
    """Print precision, recall and false positive rate for one model."""
    attack = (labels != BENIGN).to_numpy()
    true_pos = (predicted & attack).sum()
    false_pos = (predicted & ~attack).sum()
    print(f"\n{name} (validation set)")
    print(f"  precision           {true_pos / (true_pos + false_pos):.4f}")
    print(f"  recall              {true_pos / attack.sum():.4f}")
    print(f"  false positive rate {false_pos / (~attack).sum():.4f}")
    print("  recall per attack:")
    for label, count in labels[attack].value_counts().items():
        caught = predicted[(labels == label).to_numpy()].sum()
        print(f"    {label:28s} {caught:6d} of {count:6d}")


def main(live=False):
    processed_dir = PROCESSED_DIR / "live" if live else PROCESSED_DIR
    models_dir = MODELS_DIR / "live" if live else MODELS_DIR
    torch.manual_seed(SEED)
    torch.use_deterministic_algorithms(True)
    models_dir.mkdir(parents=True, exist_ok=True)

    val_x, val_labels = load("val", processed_dir)

    # Autoencoder: Benign traffic only.
    benign_train = to_tensor(load("train_benign", processed_dir)[0])
    benign_val = to_tensor(load("val_benign", processed_dir)[0])
    autoencoder = train_autoencoder(benign_train, benign_val)

    threshold = float(
        np.percentile(
            reconstruction_errors(autoencoder, benign_val), THRESHOLD_PERCENTILE
        )
    )
    torch.save(
        {
            "state_dict": autoencoder.state_dict(),
            "n_features": val_x.shape[1],
            "layers": LAYERS,
            "clip": CLIP,
            "threshold": threshold,
        },
        models_dir / "autoencoder.pt",
    )
    print(f"Alert threshold: {threshold:.6f}")
    del benign_train, benign_val

    # Baseline: Benign against attack, on the full training set.
    train_x, train_labels = load("train", processed_dir)
    baseline = train_baseline(train_x, train_labels != BENIGN)
    joblib.dump(baseline, models_dir / "baseline.joblib")
    print(f"Gradient boosting iterations: {baseline.n_iter_}")

    errors = reconstruction_errors(autoencoder, to_tensor(val_x))
    report("Autoencoder", errors > threshold, val_labels)
    report("Gradient boosting", baseline.predict(val_x), val_labels)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Train both models.")
    parser.add_argument("--live", action="store_true",
                        help="train the live models")
    main(parser.parse_args().live)
