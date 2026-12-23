# Network Attack Recognizer

![Status](https://img.shields.io/badge/Status-In%20Development-007ec6)
![Built with](https://img.shields.io/badge/Built%20with-Python%20%2B%20PyTorch-4c9a2a)
![Model](https://img.shields.io/badge/Model-Autoencoder-e05d26)

A machine learning system that analyzes network traffic and flags
connections that look like attacks.

## Overview

Checking thousands of network connections by hand is not practical.
<<<<<<< HEAD
This project trains an autoencoder on normal traffic only. When a
connection is very different from what it learned, the model flags
it. A scikit-learn gradient boosting classifier trained on labeled
attacks is used as a baseline for comparison.
=======
This project will train an autoencoder on normal traffic only, so
that connections very different from normal get flagged. An XGBoost
classifier trained on labeled attacks will be the baseline.
>>>>>>> ba73ede25d607dd098329099fe833cd3c88e8500

## Progress

<<<<<<< HEAD
- Data cleaning pipeline for CICIDS2017
- Autoencoder for anomaly detection
- scikit-learn gradient boosting baseline classifier
- Live packet capture with Scapy
- Alert logging and a FastAPI backend
- Web dashboard for alerts
- Charts comparing both models
=======
- [x] Project structure
- [x] Data exploration
- [ ] Data cleaning
- [ ] Model training and evaluation
- [ ] Live packet capture
- [ ] API and dashboard

## Dataset

This project uses a preprocessed Parquet version of CICIDS2017,
[shared on Kaggle by dhoogla](https://www.kaggle.com/datasets/dhoogla/cicids2017).
Download it and place the eight `.parquet` files directly in
`data/raw/`.

| Property               | Value              |
|------------------------|--------------------|
| Rows                   | 2,313,810          |
| Numeric features       | 77                 |
| Normal (Benign) rows   | 1,977,318 (85.5%)  |
| Attack rows            | 336,492 (14.5%)    |
| Attack types           | 14                 |
| Duplicate rows         | 82,004 (3.5%)      |
| Missing/infinite values| None               |

Some attacks, such as Heartbleed, SQL Injection and Infiltration,
have very few rows, so results for them will not be reliable.
>>>>>>> ba73ede25d607dd098329099fe833cd3c88e8500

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

<<<<<<< HEAD
| Area             | Tools                                     |
|------------------|-------------------------------------------|
| Language         | Python                                    |
| Machine learning | PyTorch, scikit-learn gradient boosting   |
| Data and charts  | pandas, NumPy, Matplotlib                 |
| Packet capture   | Scapy                                     |
| Backend          | FastAPI, Uvicorn                          |
| Frontend         | HTML, CSS, JavaScript                     |
=======
Python, PyTorch, XGBoost, scikit-learn, pandas, Matplotlib, Scapy,
FastAPI, HTML, CSS, JavaScript
>>>>>>> ba73ede25d607dd098329099fe833cd3c88e8500

## Setup

```bash
git clone https://github.com/Sarim78/Network-Attack-Recognizer.git
cd Network-Attack-Recognizer
python -m venv venv
venv\Scripts\activate          # macOS/Linux: source venv/bin/activate
pip install -r requirements.txt
```

Then open `notebooks/01_explore.ipynb` to explore the data.

## Results

| Metric              | Autoencoder | scikit-learn gradient boosting |
|---------------------|-------------|--------------------------------|
| Precision           | TBD         | TBD                            |
| Recall              | TBD         | TBD                            |
| F1 score            | TBD         | TBD                            |
| False positive rate | TBD         | TBD                            |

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
