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

## Planned Features

- Data cleaning pipeline for CICIDS2017
- Autoencoder for anomaly detection
- scikit-learn gradient boosting baseline classifier
- Live packet capture with Scapy
- Alert logging and a FastAPI backend
- Web dashboard for alerts
- Charts comparing both models

## Architecture

```
Network traffic
      ↓
Packet capture
      ↓
Feature extraction
      ↓
Autoencoder (reconstruction error above threshold = alert)
      ↓
API and alert log
      ↓
Dashboard
```

## Tech Stack

| Area             | Tools                                     |
|------------------|-------------------------------------------|
| Language         | Python                                    |
| Machine learning | PyTorch, scikit-learn gradient boosting   |
| Data and charts  | pandas, NumPy, Matplotlib                 |
| Packet capture   | Scapy                                     |
| Backend          | FastAPI, Uvicorn                          |
| Frontend         | HTML, CSS, JavaScript                     |

## Getting Started

### Prerequisites

- Python 3.10 or newer
- Administrator or root access for packet capture
- Npcap, if you are on Windows

### Installation

```bash
git clone https://github.com/Sarim78/network-attack-recognizer.git
cd network-attack-recognizer
python -m venv venv
source venv/bin/activate      # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

### Dataset

Download the CICIDS2017 CSV files from the Canadian Institute for
Cybersecurity and place them in `data/raw/`.

## Usage

```bash
python src/prepare_data.py    # clean and split the data
python src/train.py           # train both models
python src/evaluate.py        # compare performance
sudo venv/bin/python src/detect.py   # monitor live traffic
uvicorn src.api:app           # start the API
```

Then open `dashboard/index.html` in your browser.
On Windows, run `python src/detect.py` from an administrator terminal.

## Results

| Metric              | Autoencoder | scikit-learn gradient boosting |
|---------------------|-------------|--------------------------------|
| Precision           | TBD         | TBD                            |
| Recall              | TBD         | TBD                            |
| F1 score            | TBD         | TBD                            |
| False positive rate | TBD         | TBD                            |

Charts will be added after testing: confusion matrices,
reconstruction error distribution and feature importance.

## Limitations

- Unusual but harmless traffic may raise false alarms
- Attacks that look like normal traffic may be missed
- Results from lab data may differ on a real network
- A learning project, not a production security tool

## Responsible Use

Only capture and test traffic on networks and devices you own or
have written permission to use.

## Acknowledgements

Dataset: CICIDS2017, Canadian Institute for Cybersecurity.
Sharafaldin, Lashkari and Ghorbani, "Toward Generating a New
Intrusion Detection Dataset and Intrusion Traffic
Characterization", ICISSP 2018.

## License

See the [LICENSE](LICENSE) file.
