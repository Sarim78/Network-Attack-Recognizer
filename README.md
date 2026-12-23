# Network Attack Recognizer

![Status](https://img.shields.io/badge/Status-In%20Development-007ec6)
![Built with](https://img.shields.io/badge/Built%20with-Python%20%2B%20PyTorch-4c9a2a)
![Model](https://img.shields.io/badge/Model-Autoencoder-e05d26)

A machine learning system that analyzes network traffic and flags
connections that look like attacks.

## Overview

Checking thousands of network connections by hand is not practical.
This project trains an autoencoder on normal traffic only. When a
connection is very different from what it learned, the model flags
it. A scikit-learn gradient boosting classifier trained on labeled
attacks is used as a baseline for comparison.

## Progress

- [x] Project structure
- [x] Data exploration
- [x] Data cleaning
- [x] Model training
- [ ] Test set evaluation and charts
- [ ] Live packet capture
- [ ] API and dashboard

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
```

## Results

Test set results will be added after evaluation.

| Metric              | Autoencoder | Gradient boosting |
|---------------------|-------------|-------------------|
| Precision           | TBD         | TBD               |
| Recall              | TBD         | TBD               |
| F1 score            | TBD         | TBD               |
| False positive rate | TBD         | TBD               |

## Limitations

- Results from lab data may differ on a real network
- Attacks that look like normal traffic may be missed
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
