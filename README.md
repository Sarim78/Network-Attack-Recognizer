# Network Attack Recognizer

A machine learning system that analyzes network traffic and
classifies each connection as normal or an attack.

**Status:** In development

## Overview

Networks carry thousands of connections, and checking them by hand
is not practical. This project trains a model on labeled traffic,
then applies it to live traffic and raises an alert when a
connection looks suspicious.

## Planned Features

- Data cleaning and preparation pipeline for CICIDS2017
- Random forest classifier for normal and attack traffic
- Live packet capture with Scapy
- Alert logging
- REST API built with FastAPI
- Web dashboard for viewing alerts

## Architecture

```
Network traffic
      ↓
Packet capture (capture.py)
      ↓
Feature extraction (features.py)
      ↓
Model prediction (detect.py)
      ↓
API and alert log (api.py)
      ↓
Dashboard
```

## Tech Stack

| Area             | Tools                       |
|------------------|-----------------------------|
| Language         | Python                      |
| Machine learning | pandas, NumPy, scikit-learn |
| Packet capture   | Scapy                       |
| Backend          | FastAPI, Uvicorn            |
| Frontend         | HTML, CSS, JavaScript       |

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
python src/train.py           # train and save the model
python src/evaluate.py        # measure performance
sudo venv/bin/python src/detect.py   # monitor live traffic
uvicorn src.api:app           # start the API
```

Then open `dashboard/index.html` in your browser.
On Windows, run `python src/detect.py` from an administrator terminal.

## Evaluation

Accuracy alone is misleading because most traffic is normal, so the
model is judged on:

| Metric              | Result |
|---------------------|--------|
| Precision           | TBD    |
| Recall              | TBD    |
| F1 score            | TBD    |
| False positive rate | TBD    |

## Limitations

- Trained on recorded lab traffic, so results may differ on other
  networks
- May not detect new types of attacks
- A learning project, not a replacement for a production security tool

## Responsible Use

Only capture and test traffic on networks and devices you own or
have written permission to use.

## Acknowledgements

Dataset: CICIDS2017, Canadian Institute for Cybersecurity.
Sharafaldin, Lashkari and Ghorbani, "Toward Generating a New
Intrusion Detection Dataset and Intrusion Traffic
Characterization", ICISSP 2018.

## License

This project is licensed under the terms in the [LICENSE](LICENSE) file.
