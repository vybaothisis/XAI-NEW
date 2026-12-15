"""FR-7: alert records (plan §3.7) in SQLite. Features are stored too so LIME can run on demand."""
import json
import sqlite3
import uuid
from pathlib import Path

from xai_ids.config import ALERT_DB

SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
  alert_id TEXT PRIMARY KEY, timestamp TEXT, flow_time TEXT,
  src_ip TEXT, src_port INTEGER, dst_ip TEXT, dst_port INTEGER, protocol INTEGER, duration_ms REAL,
  predicted_class TEXT, confidence REAL, source TEXT, model TEXT,
  explanation TEXT, features TEXT
);
CREATE INDEX IF NOT EXISTS ix_alerts_ts ON alerts(timestamp);
"""


def connect(path: Path = ALERT_DB) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path, timeout=30)
    con.execute("PRAGMA journal_mode=WAL")  # web app reads while the service writes
    con.executescript(SCHEMA)
    return con


def make_alert(meta: dict, cls: str, conf: float, explanation: dict, features: dict,
               source: str, model: str, now: str) -> dict:
    return {
        "alert_id": f"a-{uuid.uuid4().hex[:10]}", "timestamp": now, "flow_time": str(meta.get("Timestamp", "")),
        "src_ip": meta.get("Src IP"), "src_port": _int(meta.get("Src Port")),
        "dst_ip": meta.get("Dst IP"), "dst_port": _int(meta.get("Dst Port")),
        "protocol": _int(meta.get("Protocol")), "duration_ms": _float(meta.get("Flow Duration")) / 1000,
        "predicted_class": cls, "confidence": round(float(conf), 4), "source": source, "model": model,
        "explanation": json.dumps(explanation, ensure_ascii=False), "features": json.dumps(features),
    }


def insert(con: sqlite3.Connection, alerts: list[dict]) -> None:
    if alerts:
        cols = list(alerts[0])
        con.executemany(f"INSERT INTO alerts ({','.join(cols)}) VALUES ({','.join('?' * len(cols))})",
                        [tuple(a[c] for c in cols) for a in alerts])
        con.commit()


def _int(v):
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return None


def _float(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return 0.0
