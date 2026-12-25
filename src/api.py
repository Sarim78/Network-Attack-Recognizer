"""
Serve the detection logs and the dashboard on this computer only.

Run from the project root:  python src/api.py
Then open http://127.0.0.1:8000/
"""

import json
from collections import deque
from pathlib import Path

import uvicorn
from fastapi import FastAPI, Query
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles

ROOT = Path(__file__).resolve().parent.parent
LOGS_DIR = ROOT / "logs"
HOST = "127.0.0.1"
PORT = 8000

app = FastAPI(title="Network Attack Recognizer")
# The logs hold real addresses. Refusing other host names stops a web page
# from reaching them by pointing its own domain at 127.0.0.1.
app.add_middleware(TrustedHostMiddleware, allowed_hosts=[HOST, "localhost"])


def last_lines(path, limit):
    """The last lines of a log file, or none if it does not exist yet."""
    if not path.is_file():
        return []
    with path.open(encoding="utf-8") as file:
        return [line.rstrip("\n") for line in deque(file, maxlen=limit)]


@app.get("/")
def home():
    return RedirectResponse("/dashboard/")


@app.get("/api/connections")
def connections(limit: int = Query(100, ge=1, le=1000)):
    """The latest checked connections, oldest first."""
    records = []
    for line in last_lines(LOGS_DIR / "connections.jsonl", limit):
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError:  # a line still being written
            continue
    return records


@app.get("/api/alerts")
def alerts(limit: int = Query(100, ge=1, le=1000)):
    """The latest alert lines, oldest first."""
    return last_lines(LOGS_DIR / "alerts.log", limit)


# The dashboard reads its charts from ../assets.
app.mount("/dashboard", StaticFiles(directory=ROOT / "dashboard", html=True))
app.mount("/assets", StaticFiles(directory=ROOT / "assets"))


if __name__ == "__main__":
    uvicorn.run(app, host=HOST, port=PORT)
