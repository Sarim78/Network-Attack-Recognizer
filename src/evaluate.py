"""
Evaluate both models on the test set and save the charts.

Run from the project root:  python src/evaluate.py
Nothing is tuned here. The models and the alert threshold come
from train.py as they are.
"""

import joblib
import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt
import numpy as np
import torch
from sklearn.inspection import permutation_importance
from sklearn.model_selection import train_test_split

from train import (
    BENIGN,
    MODELS_DIR,
    ROOT,
    SEED,
    Autoencoder,
    load,
    reconstruction_errors,
    to_tensor,
)

ASSETS_DIR = ROOT / "assets"
SPLIT = "test"
IMPORTANCE_ROWS = 20_000
IMPORTANCE_REPEATS = 5
TOP_FEATURES = 15

BLUE = "#2a78d6"  # Benign
ORANGE = "#eb6834"  # attack


def load_autoencoder():
    saved = torch.load(MODELS_DIR / "autoencoder.pt")
    model = Autoencoder(saved["n_features"], saved["layers"])
    model.load_state_dict(saved["state_dict"])
    return model, saved


def print_metrics(results, labels):
    """Print the overall metrics and recall per attack for both models."""
    attack = (labels != BENIGN).to_numpy()
    print(f"\n{SPLIT} set: {len(labels):,} rows, {attack.sum():,} attacks")
    for name, predicted in results.items():
        true_pos = (predicted & attack).sum()
        false_pos = (predicted & ~attack).sum()
        precision = true_pos / (true_pos + false_pos)
        recall = true_pos / attack.sum()
        print(f"\n{name}")
        print(f"  precision           {precision:.4f}")
        print(f"  recall              {recall:.4f}")
        print(f"  F1 score            "
              f"{2 * precision * recall / (precision + recall):.4f}")
        print(f"  false positive rate {false_pos / (~attack).sum():.4f}")

    print(f"\n{'attack type':28s} {'rows':>7s}", end="")
    print("".join(f" {name:>18s}" for name in results))
    for label, count in labels[attack].value_counts().items():
        rows = (labels == label).to_numpy()
        print(f"{label:28s} {count:7d}", end="")
        for predicted in results.values():
            caught = predicted[rows].sum()
            print(f" {caught:8d} ({caught / count:6.1%})", end="")
        print()


def plot_confusion_matrices(results, labels):
    attack = (labels != BENIGN).to_numpy()
    figure, axes = plt.subplots(1, 2, figsize=(10, 4.2), layout="constrained")
    for axis, (name, predicted) in zip(axes, results.items()):
        counts = np.array(
            [
                [(~attack & ~predicted).sum(), (~attack & predicted).sum()],
                [(attack & ~predicted).sum(), (attack & predicted).sum()],
            ]
        )
        shares = counts / counts.sum(axis=1, keepdims=True)
        axis.imshow(shares, cmap="Blues", vmin=0, vmax=1)
        for (row, column), count in np.ndenumerate(counts):
            axis.text(
                column,
                row,
                f"{count:,}\n{shares[row, column]:.1%}",
                ha="center",
                va="center",
                color="white" if shares[row, column] > 0.5 else "black",
            )
        axis.set_title(name)
        axis.set_xticks([0, 1], ["Benign", "Attack"])
        axis.set_yticks([0, 1], ["Benign", "Attack"])
        axis.set_xlabel("Predicted")
        axis.set_ylabel("Actual")
    figure.suptitle(f"Confusion matrices ({SPLIT} set, shares are per row)")
    figure.savefig(ASSETS_DIR / "confusion_matrices.png", dpi=150)
    plt.close(figure)


def plot_errors(errors, threshold, labels):
    attack = (labels != BENIGN).to_numpy()
    logs = np.log10(np.maximum(errors, 1e-8))
    bins = np.linspace(logs.min(), logs.max(), 120)

    figure, axis = plt.subplots(figsize=(10, 4.5), layout="constrained")
    for name, rows, color in (
        ("Benign", ~attack, BLUE),
        ("Attack", attack, ORANGE),
    ):
        axis.hist(
            logs[rows],
            bins=bins,
            weights=np.full(rows.sum(), 100 / rows.sum()),
            histtype="stepfilled",
            alpha=0.55,
            color=color,
            label=name,
        )
    axis.axvline(np.log10(threshold), color="black", linestyle="--",
                 label=f"Alert threshold ({threshold:.4g})")
    axis.set_xlabel("Reconstruction error (log10)")
    axis.set_ylabel("Share of each class (%)")
    axis.set_title(f"Autoencoder reconstruction error ({SPLIT} set)")
    axis.spines[["top", "right"]].set_visible(False)
    axis.legend(frameon=False)
    figure.savefig(ASSETS_DIR / "autoencoder_errors.png", dpi=150)
    plt.close(figure)


def plot_importance(model, features, labels):
    """Permutation importance on a sample with the same share of attacks."""
    sample_x, _, sample_labels, _ = train_test_split(
        features,
        labels,
        train_size=IMPORTANCE_ROWS,
        stratify=labels != BENIGN,  # some attack types have one row
        random_state=SEED,
    )
    result = permutation_importance(
        model,
        sample_x,
        sample_labels != BENIGN,
        scoring="f1",
        n_repeats=IMPORTANCE_REPEATS,
        random_state=SEED,
    )
    order = np.argsort(result.importances_mean)[-TOP_FEATURES:]

    print(f"\nTop features (drop in F1, {len(sample_x):,} sampled rows):")
    for index in order[::-1]:
        print(f"  {features.columns[index]:28s} "
              f"{result.importances_mean[index]:.4f}")

    figure, axis = plt.subplots(figsize=(9, 5.5), layout="constrained")
    axis.barh(
        features.columns[order],
        result.importances_mean[order],
        xerr=result.importances_std[order],
        color=BLUE,
        height=0.7,
    )
    axis.set_xlabel("Drop in F1 score when the feature is shuffled")
    axis.set_title(
        f"Gradient boosting: top {TOP_FEATURES} features ({SPLIT} set sample)"
    )
    axis.spines[["top", "right"]].set_visible(False)
    figure.savefig(ASSETS_DIR / "feature_importance.png", dpi=150)
    plt.close(figure)


def main():
    ASSETS_DIR.mkdir(exist_ok=True)
    features, labels = load(SPLIT)

    autoencoder, saved = load_autoencoder()
    errors = reconstruction_errors(autoencoder, to_tensor(features))
    baseline = joblib.load(MODELS_DIR / "baseline.joblib")
    results = {
        "Autoencoder": errors > saved["threshold"],
        "Gradient boosting": baseline.predict(features),
    }

    print_metrics(results, labels)
    plot_confusion_matrices(results, labels)
    plot_errors(errors, saved["threshold"], labels)
    plot_importance(baseline, features, labels)
    print(f"\nCharts saved to {ASSETS_DIR}")


if __name__ == "__main__":
    main()
