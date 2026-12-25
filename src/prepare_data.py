"""
Clean the raw traffic data, split it and scale it.

Run from the project root:  python src/prepare_data.py

With --live, keep only the features in config.yaml and write to
data/processed/live/ and models/live/ instead.
"""

import argparse
import json
from pathlib import Path

import joblib
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

ROOT = Path(__file__).resolve().parent.parent
RAW_DIR = ROOT / "data" / "raw"
PROCESSED_DIR = ROOT / "data" / "processed"
MODELS_DIR = ROOT / "models"

SEED = 42
LABEL = "Label"
BENIGN = "Benign"


def load_raw():
    """Load every Parquet file in data/raw/ as one table."""
    files = sorted(RAW_DIR.glob("*.parquet"))
    if not files:
        raise FileNotFoundError(f"No .parquet files in {RAW_DIR}")
    return pd.concat([pd.read_parquet(f) for f in files], ignore_index=True)


def clean(df):
    """Remove duplicate rows and repair the Web Attack labels."""
    # Some files store these two rates at higher precision than others.
    # Round to float32 first so copies of the same flow match.
    rates = ["Flow Bytes/s", "Flow Packets/s"]
    df = df.astype({column: "float32" for column in rates})
    df = df.drop_duplicates(ignore_index=True)
    # The raw labels hold the Unicode replacement character.
    df[LABEL] = df[LABEL].str.replace("\ufffd", "-", regex=False)
    return df


def split(df):
    """Split into 70% train, 15% validation and 15% test, by label."""
    train, rest = train_test_split(
        df, test_size=0.30, stratify=df[LABEL], random_state=SEED
    )
    val, test = train_test_split(
        rest, test_size=0.50, stratify=rest[LABEL], random_state=SEED
    )
    return {"train": train, "val": val, "test": test}


def scale(data, scaler, features):
    """Return a copy of the table with the features scaled."""
    scaled = pd.DataFrame(
        scaler.transform(data[features]), columns=features, index=data.index
    )
    scaled[LABEL] = data[LABEL]
    return scaled


def main(live=False):
    df = clean(load_raw())
    features = [column for column in df.columns if column != LABEL]
    processed_dir, models_dir = PROCESSED_DIR, MODELS_DIR
    if live:
        from features import feature_names

        # Select after cleaning, so the rows and splits match the full run.
        features = feature_names()
        df = df[features + [LABEL]]
        processed_dir, models_dir = PROCESSED_DIR / "live", MODELS_DIR / "live"
    splits = split(df)

    # Fit on normal training traffic only, so nothing leaks from
    # the attacks or from the validation and test sets.
    train = splits["train"]
    scaler = StandardScaler().fit(train.loc[train[LABEL] == BENIGN, features])

    processed_dir.mkdir(parents=True, exist_ok=True)
    models_dir.mkdir(parents=True, exist_ok=True)

    for name, data in splits.items():
        scaled = scale(data, scaler, features)
        scaled.to_parquet(processed_dir / f"{name}.parquet", index=False)
        if name != "test":
            benign = scaled[scaled[LABEL] == BENIGN]
            benign.to_parquet(
                processed_dir / f"{name}_benign.parquet", index=False
            )

    joblib.dump(scaler, models_dir / "scaler.joblib")
    (models_dir / "feature_columns.json").write_text(
        json.dumps(features, indent=2)
    )
    print(f"Saved {len(df):,} rows with {len(features)} features")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Clean, split and scale.")
    parser.add_argument("--live", action="store_true",
                        help="prepare the data for the live models")
    main(parser.parse_args().live)
