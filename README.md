# Network Attack Recognizer

![Status](https://img.shields.io/badge/Status-In%20Development-d4a017)
![Built with](https://img.shields.io/badge/Built%20with-Python%20%2B%20PyTorch-007ec6)
![Model](https://img.shields.io/badge/Model-Autoencoder-8a2be2)
![Parameters](https://img.shields.io/badge/Parameters-15%2C261-e05d26)

A machine learning system that analyzes network traffic and flags
connections that look like attacks.

## Overview

Checking thousands of network connections by hand is not practical.
This project trains an autoencoder on normal traffic only. When a
connection is very different from what it learned, the model flags
it. A scikit-learn gradient boosting classifier trained on labeled
attacks is used as a baseline for comparison.

**Note:** the code for live packet capture, live detection and the API
is written but has not been run or tested. See [LIVE.md](LIVE.md). The
results below come from the CICIDS2017 test set, not from live traffic.

## Dataset

This project uses a preprocessed Parquet version of CICIDS2017,
[shared on Kaggle by dhoogla](https://www.kaggle.com/datasets/dhoogla/cicids2017).
Download it and place the eight `.parquet` files directly in
`data/raw/`.

| Property                 | Value             |
|--------------------------|-------------------|
| Raw rows                 | 2,313,810         |
| Rows after cleaning      | 2,199,213         |
| Numeric features         | 77                |
| Attack types             | 14                |
| Missing/infinite values  | None              |

Some attacks, such as Heartbleed, SQL Injection and Infiltration,
have very few rows, so results for them will not be reliable.

## Architecture

```
Network traffic
      ↓
Packet capture
      ↓
Feature extraction
      ↓
Autoencoder (high reconstruction error = alert)
      ↓
API and alert log
      ↓
Dashboard
```

## Tech Stack

| Area             | Tools                          |
|------------------|--------------------------------|
| Language         | Python                         |
| Machine learning | PyTorch, scikit-learn          |
| Data and charts  | pandas, NumPy, Matplotlib      |
| Packet capture   | Scapy                          |
| Backend          | FastAPI, Uvicorn               |
| Frontend         | HTML, CSS, JavaScript          |

## Setup

```bash
git clone https://github.com/Sarim78/Network-Attack-Recognizer.git
cd Network-Attack-Recognizer
python -m venv venv
venv\Scripts\activate          # macOS/Linux: source venv/bin/activate
pip install -r requirements.txt
```

## Usage

```bash
python src/prepare_data.py     # clean and split the data
python src/train.py            # train both models
python src/evaluate.py         # test set metrics and charts
```

## Results

Measured on the test set of 329,882 flows (50,474 of them attacks),
which was not used for training or for choosing the models.

| Metric              | Autoencoder | Gradient boosting |
|---------------------|-------------|-------------------|
| Precision           | 93.05%      | 99.67%            |
| Recall              | 73.87%      | 99.49%            |
| F1 score            | 82.36%      | 99.58%            |
| False positive rate | 1.00%       | 0.06%             |

The autoencoder raises an alert when the reconstruction error is above
the 99th percentile of normal validation traffic.

### Recall per attack type

| Attack type              | Test rows | Autoencoder | Gradient boosting |
|--------------------------|----------:|------------:|------------------:|
| DoS Hulk                 |    25,927 |       89.7% |             99.5% |
| DDoS                     |    19,202 |       63.5% |             99.9% |
| DoS GoldenEye            |     1,543 |       67.1% |            100.0% |
| FTP-Patator              |       889 |        0.2% |             99.7% |
| DoS slowloris            |       808 |       61.1% |             99.6% |
| DoS Slowhttptest         |       784 |       32.4% |             99.5% |
| SSH-Patator              |       483 |        0.0% |             99.6% |
| PortScan                 |       294 |       17.0% |             98.3% |
| Web Attack - Brute Force |       220 |        0.5% |             95.5% |
| Bot                      |       216 |        1.4% |             59.7% |
| Web Attack - XSS         |        98 |        3.1% |             94.9% |
| Infiltration             |         5 |       40.0% |             60.0% |
| Web Attack - Sql Injection |       3 |        0.0% |             33.3% |
| Heartbleed               |         2 |      100.0% |            100.0% |

![Confusion matrices for both models](assets/confusion_matrices.png)

### What the autoencoder misses

It misses 13,187 of the 50,474 attacks, about one in four.

- **Password guessing and web attacks are almost invisible to it.**
  FTP-Patator, SSH-Patator, Brute Force, XSS and SQL Injection are all
  caught about 3% of the time or less.
- **Bot and PortScan traffic mostly gets through** (1.4% and 17.0%
  recall).
- **The largest number of misses are DDoS flows** (about 7,000),
  followed by DoS Hulk (about 2,700).

The missed attacks have errors as low as normal traffic, as the left
side of the chart shows. A likely reason is that each of these flows
looks ordinary on its own, and the pattern only shows across many
connections, which this model does not see.

![Autoencoder reconstruction error for normal and attack traffic](assets/autoencoder_errors.png)

### Improvement attempts

Four variations were compared on validation data: a bottleneck of 8,
a signed log1p transform of the scaled values, and the transform with
bottlenecks of 8 and 4. **None improved overall recall**, so the
original model (layers 64, 32, 16) was kept.

| Autoencoder (validation)  | Overall recall | Mean recall per type |
|---------------------------|---------------:|---------------------:|
| Original                  |          73.9% |                32.6% |
| Bottleneck 8              |          71.3% |                38.3% |
| log1p                     |          71.3% |                34.6% |
| log1p, bottleneck 8       |          59.5% |                35.8% |
| log1p, bottleneck 4       |          61.5% |                32.9% |

The higher mean per type for bottleneck 8 comes mostly from
Infiltration, which has only 6 validation rows.

### What gradient boosting relies on

![Permutation feature importance for gradient boosting](assets/feature_importance.png)

The most important feature is the initial TCP window size in the
forward direction. It may reflect the machines used in the lab more
than the attacks themselves.

## Limitations

- Results from lab data may differ on a real network
- Attacks that look like normal traffic may be missed
- The test flows come from the same captures as the training flows,
  so the gradient boosting scores say little about new kinds of attack
- A learning project, not a production security tool

## Responsible Use

Only capture and test traffic on networks and devices you own or
have written permission to use.

## Acknowledgements

CICIDS2017, Canadian Institute for Cybersecurity. Sharafaldin,
Lashkari and Ghorbani, "Toward Generating a New Intrusion Detection
Dataset and Intrusion Traffic Characterization", ICISSP 2018.

## License

See the [LICENSE](LICENSE) file.
