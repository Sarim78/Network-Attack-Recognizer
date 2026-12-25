# Live detection

> **This code is untested.** None of it has been run: not the capture, the
> feature extraction, the `--live` training options, the API or the tests.
> Python was blocked on the computer it was written on. Run the tests first
> and expect to fix things.

Live detection uses its own pair of models, trained on the 24 features in
[config.yaml](config.yaml) that can be computed from packets. They are saved
in `models/live/`, so the full 77-feature models are not touched.

Only capture traffic on networks and devices you own or have written
permission to use.

## 1. Set up

You need a computer where Python can run, with the eight CICIDS2017
`.parquet` files in `data/raw/`.

```powershell
py -3.13 -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python -m pytest tests
```

## 2. Train the live models

```powershell
python src/prepare_data.py --live
python src/train.py --live
```

This writes `data/processed/live/` and `models/live/`. `train.py` prints
precision, recall and false positive rate on the **validation** set. There
is no test set evaluation for the live models: `evaluate.py` covers only the
full models.

Expect the live models to score lower than the full ones, since they see
less than a third of the features.

## 3. Install Npcap

Only needed for live capture. Reading a capture file works without it.

1. Download the installer from <https://npcap.com> and run it. It installs a
   network driver and needs administrator rights.
2. If you tick "Restrict Npcap driver's access to Administrators only", run
   detection from a terminal opened with **Run as administrator**.

## 4. Run detection

```powershell
python src/detect.py --list-interfaces
python src/detect.py --interface "Wi-Fi"
```

Use a name from the list in place of `Wi-Fi`. Press `Ctrl+C` to stop; the
connections still open are scored before it exits.

To score a capture file instead:

```powershell
python src/detect.py --pcap capture.pcap
```

Every checked connection is added to `logs/connections.jsonl` and every
alert to `logs/alerts.log`, with both models' scores. A connection is an
alert if either model flags it. These logs hold real addresses; Git ignores
the `logs/` folder.

A connection is scored when it ends: at its first TCP FIN, or once it is 120
seconds old. UDP and reset connections therefore show up as much as two
minutes late.

## 5. View the logs

```powershell
python src/api.py
```

It listens on this computer only:

- <http://127.0.0.1:8000/api/connections>
- <http://127.0.0.1:8000/api/alerts>
- <http://127.0.0.1:8000/dashboard/> (the replay of test data; it does not
  show live connections)

## Where live features can differ from the training data

The rules follow the CICFlowMeter source code and
[Engelen et al.'s study](https://intrusion-detection.distrinet-research.be/WTMC2021/extended_doc.html)
of the tool behind CICIDS2017, but they have never been compared against
that tool's output on the same capture.

- The source code consulted is newer than the version that made the dataset.
  Where it says nothing else, such as which window `Init Bwd Win Bytes`
  holds, the newer behavior is assumed.
- Only IPv4 TCP and UDP are read. The dataset also has a few flows of other
  protocols, and CICFlowMeter handled IPv6 with the wrong time unit.
- Network cards often merge or split packets before the capture sees them
  ("offloading"), which changes packet counts and sizes.
- The models learned from a 2017 lab network. Normal traffic today may look
  unusual to them and raise false alarms.
