"""XAI-IDS SOC web app backend.

Stdlib http.server only: no new dependency, so the pinned xgboost env on the VM is untouched.
Serves the React single-page app (index.html) and a JSON API built on the existing pipeline:
alerts.db (store), the deployed model (Detector), SHAP (explain_batch), LIME (LimeExplainer),
the live service (Service) for replay / the continuous traffic generator, and reports/*.json.

  XAI_ROOT=/root/ids_project .venv/bin/python -m webapp.server --port 8600
"""
import argparse
import csv
import io
import json
import math
import re
import subprocess
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import numpy as np
import pandas as pd

from xai_ids.alerting.store import connect
from xai_ids.config import ALERT_DB, ARTIFACTS, CLASSES, LAB, LAB_ATTACKER_IP, REPORTS
from xai_ids.explain.shap_explainer import explain_batch
from xai_ids.live.inference_service import Service
from xai_ids.models.predict import Detector

HERE = Path(__file__).resolve().parent
TAG = "B"  # deployed model: XGBoost on CICIDS2017 + lab-train, without Dst Port and host TCP-stack features
STARTED = time.time()
ATTACKS = ["DoS", "PortScan", "BruteForce", "WebAttack"]
STATUSES = ["new", "investigating", "resolved", "false_positive"]

# --- threat context -------------------------------------------------------------------------
MITRE = {
    "PortScan": {"id": "T1046", "name": "Network Service Discovery", "tactic": "Discovery (TA0007)"},
    "DoS": {"id": "T1499", "name": "Endpoint Denial of Service", "tactic": "Impact (TA0040)"},
    "BruteForce": {"id": "T1110", "name": "Brute Force", "tactic": "Credential Access (TA0006)"},
    "WebAttack": {"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access (TA0001)"},
}
PLAYBOOK = {
    "PortScan": ["Xác minh IP nguồn có phải scanner/tài sản nội bộ được phép không",
                 "Nếu không được phép: chặn IP nguồn tại firewall/ACL",
                 "Rà soát các cổng và dịch vụ đang mở trên máy đích, tắt dịch vụ thừa",
                 "Theo dõi IP nguồn: quét thường là bước trinh sát trước tấn công"],
    "DoS": ["Bật rate-limit / giới hạn kết nối đồng thời cho dịch vụ bị nhắm",
            "Chặn hoặc giới hạn băng thông IP nguồn tại biên",
            "Kiểm tra tài nguyên máy đích (CPU, socket, worker HTTP)",
            "Với DoS tầng ứng dụng (slowloris/slowhttp): giảm timeout header/body"],
    "BruteForce": ["Khóa tạm thời tài khoản bị thử, buộc đổi mật khẩu nếu bị lộ",
                   "Bật fail2ban / giới hạn số lần đăng nhập sai cho SSH/FTP",
                   "Chặn IP nguồn; bật MFA, tắt đăng nhập root bằng mật khẩu",
                   "Rà soát log xác thực để tìm phiên đăng nhập thành công bất thường"],
    "WebAttack": ["Kiểm tra log ứng dụng web quanh thời điểm cảnh báo (SQLi/XSS/brute force form)",
                  "Bật/siết luật WAF cho endpoint bị nhắm",
                  "Rà soát và vá lỗ hổng đầu vào (prepared statement, escape output)",
                  "Kiểm tra dữ liệu/phiên có bị truy cập trái phép không"],
}
# severity = base by attack type, downgraded one level when the model is not confident (< 0.7)
SEV_SQL = """CASE
  WHEN a.predicted_class='WebAttack' THEN CASE WHEN a.confidence>=0.7 THEN 'critical' ELSE 'high' END
  WHEN a.predicted_class IN ('DoS','BruteForce') THEN CASE WHEN a.confidence>=0.7 THEN 'high' ELSE 'medium' END
  WHEN a.predicted_class='PortScan' THEN CASE WHEN a.confidence>=0.7 THEN 'medium' ELSE 'low' END
  ELSE 'low' END"""
SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}
HOSTS = {
    LAB_ATTACKER_IP: {"role": "attacker", "name": "Kali (attacker)"},
    "10.10.10.20": {"role": "victim", "name": "Victim (DVWA, SSH, FTP)"},
    "10.10.10.30": {"role": "client", "name": "Client (benign)"},
}

# --- model + data ---------------------------------------------------------------------------
det = Detector(TAG)
_DETS = {TAG: det}
_LIME = {}

_te = pd.read_parquet(LAB / "lab_test.parquet")
_keep = [c for c in _te.columns if not (c.startswith("meta_") and c.removeprefix("meta_") in _te.columns)]
LABELED = _te[_keep].rename(columns=lambda c: c.removeprefix("meta_")).reset_index(drop=True)
FLOW_COLS = [c for c in LABELED.columns if c not in ("y", "run_id", "split", "origin")]

SIM = {"running": False, "last": None}
GEN = {"running": False, "rate": 20, "attack_ratio": 0.15, "focus": "mix", "started": None,
       "started_iso": None, "flows": 0, "alerts": 0, "error": None}

STATUS_SCHEMA = """CREATE TABLE IF NOT EXISTS alert_status (
  alert_id TEXT PRIMARY KEY, status TEXT, assignee TEXT, note TEXT, updated TEXT, history TEXT)"""


def db():
    con = connect()
    con.execute(STATUS_SCHEMA)
    return con


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


RANGES = {"15m": timedelta(minutes=15), "1h": timedelta(hours=1), "6h": timedelta(hours=6),
          "24h": timedelta(hours=24), "7d": timedelta(days=7), "all": None}
FREQS = [("30s", 30), ("1min", 60), ("2min", 120), ("5min", 300), ("10min", 600), ("30min", 1800),
         ("1h", 3600), ("3h", 10800), ("6h", 21600), ("12h", 43200), ("1D", 86400)]


def cutoff(rng):
    d = RANGES.get(rng, RANGES["24h"])
    return "" if d is None else (datetime.now(timezone.utc) - d).isoformat(timespec="milliseconds")


def pick_freq(span_s):
    for f, s in FREQS:
        if span_s / s <= 60:
            return f
    return "1D"


def read_json(name):
    p = REPORTS / name
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else None


def tail_csv(path, n=300):
    if not path.exists():
        return pd.DataFrame()
    with path.open("rb") as f:
        head = f.readline().decode()
        f.seek(0, 2)
        size = f.tell()
        f.seek(max(0, size - 120_000))
        lines = f.read().decode(errors="ignore").splitlines()[1:]
    try:
        return pd.read_csv(io.StringIO(head + "\n".join(lines[-n:])))
    except Exception:
        return pd.DataFrame()


BASE_Q = f"""SELECT a.alert_id, a.timestamp, a.src_ip, a.src_port, a.dst_ip, a.dst_port, a.protocol,
  a.predicted_class AS cls, a.confidence AS conf, a.source, a.model, {SEV_SQL} AS severity,
  COALESCE(s.status,'new') AS status, s.assignee AS assignee
  FROM alerts a LEFT JOIN alert_status s ON s.alert_id = a.alert_id"""


def window_df(rng, extra_cols=""):
    con = db()
    c = cutoff(rng)
    q = BASE_Q.replace("SELECT a.alert_id", f"SELECT {extra_cols} a.alert_id") + " WHERE a.timestamp >= ?"
    d = pd.read_sql(q + " ORDER BY a.timestamp DESC LIMIT 400000", con, params=[c])
    con.close()
    return d


def latency_stats():
    lat = tail_csv(REPORTS / "latency.csv", 400)
    if lat.empty:
        return {"series": [], "ms_per_flow": None, "flows_per_s": 0.0, "shap_ms_per_alert": None}
    lat["t"] = pd.to_datetime(lat["processed_at"], utc=True, format="ISO8601", errors="coerce")
    lat = lat.dropna(subset=["t"])
    recent = lat[lat.t >= pd.Timestamp.now(tz="UTC") - pd.Timedelta(seconds=60)]
    tail = lat.tail(120)
    return {
        "series": [{"t": r.t.isoformat(), "ms": round(float(r.ms_per_flow), 3), "n": int(r.n_flows),
                    "origin": str(r.origin)} for r in tail.itertuples()],
        "ms_per_flow": round(float((tail.ms_per_flow * tail.n_flows).sum() / max(tail.n_flows.sum(), 1)), 3),
        "flows_per_s": round(float(recent.n_flows.sum()) / 60.0, 1),
        "shap_ms_per_alert": round(float(tail.shap_ms_per_alert.mean()), 2) if "shap_ms_per_alert" in tail else None,
    }


# --- endpoints: SOC overview ------------------------------------------------------------------
def stats(rng):
    d = window_df(rng)
    end = pd.Timestamp.now(tz="UTC")
    if RANGES.get(rng, RANGES["24h"]) is None:
        start = pd.to_datetime(d.timestamp.min(), utc=True, format="ISO8601") if len(d) else end - pd.Timedelta(hours=1)
    else:
        start = end - pd.Timedelta(RANGES.get(rng, RANGES["24h"]))
    freq = pick_freq(max((end - start).total_seconds(), 60))
    buckets = pd.date_range(start.floor(freq), end.floor(freq), freq=freq)
    timeline = []
    if len(d):
        d["t"] = pd.to_datetime(d.timestamp, utc=True, format="ISO8601").dt.floor(freq)
        pv = d.pivot_table(index="t", columns="cls", values="alert_id", aggfunc="count", fill_value=0)
        pv = pv.reindex(buckets, fill_value=0)
    else:
        pv = pd.DataFrame(index=buckets)
    for t, r in pv.iterrows():
        timeline.append({"t": t.isoformat(), **{c: int(r.get(c, 0)) for c in ATTACKS}})

    top_src = []
    if len(d):
        g = d.groupby("src_ip")
        for ip, grp in sorted(g, key=lambda kv: -len(kv[1]))[:8]:
            top_src.append({"ip": ip, "count": int(len(grp)), "cls": grp.cls.mode().iat[0],
                            "last": grp.timestamp.max(), "max_sev": max(grp.severity, key=lambda s: SEV_RANK[s]),
                            "role": HOSTS.get(ip, {}).get("role", "unknown")})
    ports = d.groupby("dst_port").size().sort_values(ascending=False).head(10) if len(d) else pd.Series(dtype=int)
    five = (pd.Timestamp.now(tz="UTC") - pd.Timedelta(minutes=5)).isoformat()
    lat = latency_stats()
    lab = read_json("lab_eval.json") or {}
    labB = next((m for m in lab.get("models", []) if m["model"] == "B"), {})
    return {
        "range": rng, "freq": freq, "now": now_iso(),
        "total": int(len(d)),
        "by_class": {c: int((d.cls == c).sum()) for c in ATTACKS} if len(d) else {c: 0 for c in ATTACKS},
        "by_severity": {s: int((d.severity == s).sum()) for s in SEV_RANK} if len(d) else {s: 0 for s in SEV_RANK},
        "by_status": {s: int((d.status == s).sum()) for s in STATUSES} if len(d) else {s: 0 for s in STATUSES},
        "open": int(d.status.isin(["new", "investigating"]).sum()) if len(d) else 0,
        "last5m": int((d.timestamp >= five).sum()) if len(d) else 0,
        "unique_src": int(d.src_ip.nunique()) if len(d) else 0,
        "timeline": timeline,
        "top_src": top_src,
        "top_ports": [{"port": str(int(p)) if pd.notna(p) else "?", "count": int(n)} for p, n in ports.items()],
        "mitre": [{**MITRE[c], "cls": c, "count": int((d.cls == c).sum()) if len(d) else 0} for c in ATTACKS],
        "throughput": lat["flows_per_s"], "ms_per_flow": lat["ms_per_flow"],
        "model": {"tag": TAG, "name": "XGBoost (CICIDS2017 + lab)", "lab_macro_f1": labB.get("macro_f1"),
                  "fpr": labB.get("fpr_benign")},
        "generator": {k: GEN[k] for k in ("running", "rate", "attack_ratio", "focus", "flows", "alerts")},
    }


def events(since, limit=30):
    con = db()
    d = pd.read_sql(BASE_Q.replace("COALESCE(s.status", "json_extract(a.explanation,'$.summary') AS why, COALESCE(s.status")
                    + " WHERE a.timestamp > ? ORDER BY a.timestamp DESC LIMIT ?", con, params=[since or now_iso(), limit])
    con.close()
    return {"now": now_iso(), "rows": d.to_dict(orient="records")}


# --- endpoints: alerts list / triage ---------------------------------------------------------
def build_where(q):
    where, params = ["timestamp >= ?"], [cutoff(q.get("range", ["24h"])[0])]
    for key, col in (("cls", "cls"), ("severity", "severity"), ("status", "status"), ("source", "source")):
        vals = [v for v in q.get(key, []) if v]
        if vals:
            where.append(f"{col} IN ({','.join('?' * len(vals))})")
            params += vals
    mc = float(q.get("min_conf", [0])[0] or 0)
    if mc:
        where.append("conf >= ?")
        params.append(mc)
    s = (q.get("q", [""])[0] or "").strip()
    if s:
        where.append("(src_ip LIKE ? OR dst_ip LIKE ? OR alert_id LIKE ? OR CAST(dst_port AS TEXT) = ? "
                     "OR CAST(src_port AS TEXT) = ? OR cls LIKE ? OR why LIKE ?)")
        params += [f"%{s}%", f"%{s}%", f"%{s}%", s, s, f"%{s}%", f"%{s}%"]
    return " AND ".join(where), params


def list_alerts(q, export=False):
    inner = BASE_Q.replace("COALESCE(s.status", "json_extract(a.explanation,'$.summary') AS why, COALESCE(s.status")
    where, params = build_where(q)
    sort = {"time": "timestamp", "conf": "conf", "severity": "sev_rank"}.get(q.get("sort", ["time"])[0], "timestamp")
    order = "ASC" if q.get("order", ["desc"])[0] == "asc" else "DESC"
    sev_rank = "CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END"
    base = f"SELECT *, {sev_rank} AS sev_rank FROM ({inner}) t WHERE {where}"
    con = db()
    if export:
        d = pd.read_sql(base + f" ORDER BY {sort} {order} LIMIT 50000", con, params=params)
        con.close()
        return d
    size = min(int(q.get("size", [50])[0]), 500)
    page = max(int(q.get("page", [1])[0]), 1)
    total = con.execute(f"SELECT count(*) FROM ({base})", params).fetchone()[0]
    d = pd.read_sql(base + f" ORDER BY {sort} {order}, timestamp DESC LIMIT ? OFFSET ?", con,
                    params=params + [size, (page - 1) * size])
    con.close()
    d["mitre"] = d.cls.map(lambda c: MITRE.get(c, {}).get("id"))
    return {"total": int(total), "page": page, "size": size,
            "rows": d.drop(columns=["sev_rank"]).to_dict(orient="records")}


def alert_detail(aid):
    con = db()
    d = pd.read_sql(BASE_Q.replace("COALESCE(s.status", "a.explanation, a.features, a.duration_ms, a.flow_time, "
                                   "s.note AS note, s.history AS history, s.updated AS updated, COALESCE(s.status")
                    + " WHERE a.alert_id = ?", con, params=[aid])
    con.close()
    if d.empty:
        return None
    r = d.iloc[0].to_dict()
    r["explanation"] = json.loads(r["explanation"])
    feats = json.loads(r.pop("features") or "{}")
    imp = r["explanation"]["top_features"]
    r["features"] = feats
    r["top_feature_names"] = [t["feature"] for t in imp]
    r["history"] = json.loads(r["history"]) if r.get("history") else []
    r["mitre"] = MITRE.get(r["cls"])
    r["playbook"] = PLAYBOOK.get(r["cls"], [])
    r["src_role"] = HOSTS.get(r["src_ip"], {}).get("name", "Không rõ / bên ngoài")
    r["dst_role"] = HOSTS.get(r["dst_ip"], {}).get("name", "Không rõ / bên ngoài")
    # related: other alerts from the same source in the last hour around this one
    con = db()
    rel = pd.read_sql(BASE_Q + " WHERE a.src_ip = ? AND a.alert_id != ? ORDER BY a.timestamp DESC LIMIT 8",
                      con, params=[r["src_ip"], aid])
    cnt = con.execute("SELECT count(*) FROM alerts WHERE src_ip = ?", [r["src_ip"]]).fetchone()[0]
    con.close()
    r["related"] = rel.to_dict(orient="records")
    r["src_total_alerts"] = int(cnt)
    return r


def set_status(ids, status=None, note=None, assignee=None):
    if status and status not in STATUSES:
        raise ValueError(f"status phải thuộc {STATUSES}")
    con = db()
    t = now_iso()
    for aid in ids:
        cur = con.execute("SELECT status, assignee, note, history FROM alert_status WHERE alert_id=?", [aid]).fetchone()
        old_status, old_as, old_note, hist = cur if cur else ("new", None, None, "[]")
        hist = json.loads(hist or "[]")
        new_status = status or old_status
        entry = {"t": t, "status": new_status}
        if note:
            entry["note"] = note
        if assignee is not None:
            entry["assignee"] = assignee
        hist.append(entry)
        con.execute("INSERT INTO alert_status(alert_id,status,assignee,note,updated,history) VALUES(?,?,?,?,?,?) "
                    "ON CONFLICT(alert_id) DO UPDATE SET status=excluded.status, assignee=excluded.assignee, "
                    "note=excluded.note, updated=excluded.updated, history=excluded.history",
                    [aid, new_status, assignee if assignee is not None else old_as, note or old_note, t, json.dumps(hist)])
    con.commit()
    con.close()
    return {"ok": True, "updated": len(ids)}


# --- endpoints: XAI ---------------------------------------------------------------------------
def get_det(tag):
    if tag not in _DETS:
        _DETS[tag] = Detector(tag)
    return _DETS[tag]


def lime_explain(feats, cls_name, tag):
    from xai_ids.explain.lime_explainer import LimeExplainer
    d = get_det(tag)
    if tag not in _LIME:
        sfx = f"_{tag}" if tag else ""
        bg = pd.read_parquet(ARTIFACTS / f"background{sfx}.parquet")
        _LIME[tag] = LimeExplainer(d.model, bg[d.features])
    row = pd.Series(feats)[d.features].astype(float)
    t = time.perf_counter()
    le = _LIME[tag].explain(row, CLASSES.index(cls_name))
    le["ms"] = round((time.perf_counter() - t) * 1000, 1)
    return le


def predict_one(cls):
    pool = LABELED[LABELED.y == cls] if cls and cls != "any" else LABELED
    if pool.empty:
        return {"error": f"không có flow lab-test lớp {cls}"}
    idx = int(pool.sample(1).index[0])
    return analyze_idx(idx)


def analyze_idx(idx):
    row = LABELED.loc[idx]
    x = det.matrix(row[FLOW_COLS].to_frame().T)
    t = time.perf_counter()
    pi, proba = det.predict(x)
    expl = explain_batch(det.model, x, pi, 8)[0]
    ms = (time.perf_counter() - t) * 1000
    pred = CLASSES[pi[0]]
    conf = float(proba[0].max())
    sev = None
    if pred != "BENIGN":
        base = {"WebAttack": "critical", "DoS": "high", "BruteForce": "high", "PortScan": "medium"}[pred]
        sev = base if conf >= 0.7 else ["critical", "high", "medium", "low"][min(["critical", "high", "medium", "low"].index(base) + 1, 3)]
    return {"idx": idx, "actual": row["y"], "predicted": pred, "confidence": round(conf, 4), "severity": sev,
            "proba": {c: round(float(p), 4) for c, p in zip(CLASSES, proba[0])}, "ms": round(ms, 2),
            "flow": {"src_ip": row.get("Src IP"), "src_port": int(row.get("Src Port", 0) or 0),
                     "dst_ip": row.get("Dst IP"), "dst_port": int(row.get("Dst Port", 0) or 0),
                     "proto": int(row.get("Protocol", 0) or 0), "run": row.get("run_id")},
            "mitre": MITRE.get(pred), "explanation": expl,
            "features": {k: float(v) for k, v in x.iloc[0].items()}}


def flow_lime(idx, cls_name):
    row = LABELED.loc[int(idx)]
    x = det.matrix(row[FLOW_COLS].to_frame().T)
    return lime_explain(x.iloc[0].to_dict(), cls_name, TAG)


def batch_test(cls, n):
    pool = LABELED[LABELED.y == cls] if cls and cls != "any" else LABELED
    b = pool.sample(min(n, len(pool)), random_state=None)
    x = det.matrix(b[FLOW_COLS])
    t = time.perf_counter()
    pi, proba = det.predict(x)
    ms = (time.perf_counter() - t) * 1000 / max(len(b), 1)
    pred = np.array([CLASSES[i] for i in pi])
    y = b.y.to_numpy()
    wrong = np.where(pred != y)[0][:10]
    per = {}
    for c in CLASSES:
        m = y == c
        if m.any():
            per[c] = {"n": int(m.sum()), "correct": int((pred[m] == c).sum())}
    return {"n": int(len(b)), "accuracy": round(float((pred == y).mean()), 4), "ms_per_flow": round(ms, 3),
            "pred_dist": {c: int((pred == c).sum()) for c in CLASSES}, "per_class": per,
            "fpr": round(float((pred[y == "BENIGN"] != "BENIGN").mean()), 4) if (y == "BENIGN").any() else None,
            "errors": [{"idx": int(b.index[i]), "actual": y[i], "predicted": pred[i],
                        "conf": round(float(proba[i].max()), 3)} for i in wrong]}


# --- endpoints: simulation --------------------------------------------------------------------
def run_simulation(cls, n):
    SIM["running"] = True
    try:
        svc = Service(TAG, "simulate", LAB / "predictions_sim.csv", min_conf=0.5)  # SQLite con lives in this thread
        pool = LABELED[LABELED.y == cls] if cls and cls != "any" else LABELED
        batch = pool.sample(min(n, len(pool))) if len(pool) else pool
        if len(batch):
            svc.process(batch[FLOW_COLS], f"replay-sim:{cls}")  # 'replay' prefix keeps it out of lab_eval throughput
        SIM["last"] = {"class": cls, "flows": int(len(batch)), "when": now_iso()}
    except Exception as e:
        SIM["last"] = {"error": str(e)}
    finally:
        SIM["running"] = False


def gen_loop():
    """Continuous synthetic sensor feed: every second, `rate` real lab-test flows (mostly benign,
    `attack_ratio` attacks) go through the same Service the live sensor path uses."""
    try:
        svc = Service(TAG, "live-sim", LAB / "predictions_gen.csv", min_conf=0.5)
        con = db()
        benign = LABELED[LABELED.y == "BENIGN"]
        attacks = LABELED[LABELED.y != "BENIGN"]
        rng = np.random.default_rng()
        while GEN["running"]:
            t0 = time.time()
            n = max(1, int(GEN["rate"]))
            k = int(rng.binomial(n, float(GEN["attack_ratio"])))
            pool = attacks if GEN["focus"] == "mix" else LABELED[LABELED.y == GEN["focus"]]
            parts = [benign.sample(n - k, replace=True)] if n - k else []
            if k and len(pool):
                parts.append(pool.sample(k, replace=True))
            batch = pd.concat(parts).sample(frac=1) if parts else benign.head(0)
            if len(batch):
                svc.process(batch[FLOW_COLS], "replay-gen")
                GEN["flows"] += len(batch)
                GEN["alerts"] = con.execute("SELECT count(*) FROM alerts WHERE source='live-sim' AND timestamp >= ?",
                                            [GEN["started_iso"]]).fetchone()[0]
            time.sleep(max(0.0, 1.0 - (time.time() - t0)))
        con.close()
    except Exception as e:
        GEN["error"] = str(e)
        GEN["running"] = False


def generator(body):
    act = body.get("action", "status")
    for k, cast in (("rate", float), ("attack_ratio", float)):
        if k in body:
            GEN[k] = max(0.0, cast(body[k]))
    GEN["rate"] = min(GEN["rate"], 300)
    GEN["attack_ratio"] = min(GEN["attack_ratio"], 1.0)
    if body.get("focus") in ["mix"] + ATTACKS:
        GEN["focus"] = body["focus"]
    if act == "start" and not GEN["running"]:
        GEN.update(running=True, started=time.time(), started_iso=now_iso(), flows=0, alerts=0, error=None)
        threading.Thread(target=gen_loop, daemon=True).start()
    elif act == "stop":
        GEN["running"] = False
    return gen_status()


def gen_status():
    s = dict(GEN)
    s["uptime_s"] = int(time.time() - GEN["started"]) if GEN["running"] and GEN["started"] else 0
    return s


def trigger_attack(scenario):
    if scenario not in ("S1", "S2", "S3", "S4"):
        raise ValueError("scenario phải là S1..S4")
    t = time.perf_counter()
    out = subprocess.run(["docker", "exec", "xai-lab-attacker-1", "bash", f"/attacks/{scenario}.sh", "2", "30"],
                         capture_output=True, text=True, timeout=240)
    return {"scenario": scenario, "rc": out.returncode, "seconds": round(time.perf_counter() - t, 1),
            "tail": (out.stdout + out.stderr)[-1500:]}


def reset_sim():
    con = db()
    con.execute("DELETE FROM alert_status WHERE alert_id IN (SELECT alert_id FROM alerts WHERE source IN ('simulate','live-sim'))")
    n = con.execute("DELETE FROM alerts WHERE source IN ('simulate','live-sim')").rowcount
    con.commit()
    con.close()
    return {"ok": True, "deleted": n}


# --- endpoints: network map, model, health -----------------------------------------------------
def graph(rng):
    d = window_df(rng)
    nodes, edges = {}, []
    for ip, h in HOSTS.items():
        nodes[ip] = {"ip": ip, **h, "out": 0, "in": 0}
    if len(d):
        active_cut = (pd.Timestamp.now(tz="UTC") - pd.Timedelta(minutes=2)).isoformat()
        for (s, t), g in d.groupby(["src_ip", "dst_ip"]):
            for ip in (s, t):
                nodes.setdefault(ip, {"ip": ip, "role": "unknown", "name": "Không rõ", "out": 0, "in": 0})
            nodes[s]["out"] += len(g)
            nodes[t]["in"] += len(g)
            edges.append({"src": s, "dst": t, "count": int(len(g)), "cls": g.cls.mode().iat[0],
                          "by_class": g.cls.value_counts().to_dict(), "last": g.timestamp.max(),
                          "active": bool(g.timestamp.max() >= active_cut),
                          "max_sev": max(g.severity, key=lambda x: SEV_RANK[x]),
                          "ports": [int(p) for p in g.dst_port.dropna().value_counts().head(5).index]})
    return {"nodes": list(nodes.values()), "edges": sorted(edges, key=lambda e: -e["count"])}


def performance():
    lab = read_json("lab_eval.json") or {}
    gi = REPORTS / "global_importance_B.csv"
    imp = None
    if gi.exists():
        t = pd.read_csv(gi, index_col=0)
        imp = {"columns": list(t.columns),
               "features": {c: t[c].sort_values(ascending=False).head(15).round(5).to_dict() for c in t.columns}}
    return {
        "offline": [{"model": n, **{k: v for k, v in (read_json(f"metrics_{n}.json") or {}).items()
                                    if k in ("accuracy", "macro_f1", "per_class", "confusion_matrix", "n_train", "n_lab")}}
                    for n in ["rf", "xgb", "xgb_B"] if read_json(f"metrics_{n}.json")],
        "lab_models": lab.get("models", []),
        "live_latency": lab.get("live_latency", []),
        "unseen": lab.get("unseen", []),
        "explanation": read_json("explanation_eval_lab_B.json"),
        "importance": imp,
        "classes": CLASSES,
    }


def sh(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=5).stdout.strip()
    except Exception:
        return ""


def running(pattern):
    return bool(sh(["pgrep", "-f", pattern]))


def health():
    con = db()
    rows = con.execute("SELECT count(*) FROM alerts").fetchone()[0]
    sims = con.execute("SELECT count(*) FROM alerts WHERE source IN ('simulate','live-sim')").fetchone()[0]
    con.close()
    lab_ps = [l.split("|", 1) for l in sh(["docker", "ps", "-a", "--format", "{{.Names}}|{{.Status}}"]).splitlines()
              if l.startswith("xai-lab")]
    model_file = ARTIFACTS / f"xgb_{TAG}.joblib"
    p = det.model.get_params()
    services = [
        {"key": "api", "name": "Web API / SOC UI", "ok": True, "detail": f"uptime {int(time.time() - STARTED)}s · cổng 8600"},
        {"key": "model", "name": "Mô hình phát hiện", "ok": model_file.exists(),
         "detail": f"XGBoost {TAG} (CICIDS2017 + lab) · {len(det.features)} đặc trưng · depth {p.get('max_depth')}"},
        {"key": "db", "name": "CSDL cảnh báo (SQLite WAL)", "ok": ALERT_DB.exists(),
         "detail": f"{rows:,} alert · {sims:,} mô phỏng · {ALERT_DB.stat().st_size / 1e6:.1f} MB"},
        {"key": "sensor", "name": "Sensor (tcpdump → CICFlowMeter)", "ok": running("tcpdump -i br-xailab"),
         "detail": "bắt gói trên bridge lab br-xailab", "optional": True},
        {"key": "live", "name": "Live inference service", "ok": running("inference_service --mode live"),
         "detail": "đọc flow CSV từ sensor", "optional": True},
        {"key": "gen", "name": "Bộ sinh traffic mô phỏng", "ok": GEN["running"],
         "detail": f"{GEN['rate']:.0f} flow/s · {GEN['attack_ratio'] * 100:.0f}% tấn công · {GEN['focus']}", "optional": True},
    ] + [{"key": n, "name": f"Lab: {n.replace('xai-lab-', '').removesuffix('-1')}", "ok": s.startswith("Up"),
          "detail": s, "optional": True} for n, s in lab_ps]
    return {"services": services, "latency": latency_stats(), "generator": gen_status(), "sim": SIM,
            "config": {"model": f"xgb_{TAG}", "alert_min_confidence": 0.5, "classes": CLASSES,
                       "lab_network": "10.10.10.0/24 (internal, không route Internet)",
                       "attacker": LAB_ATTACKER_IP, "lab_test_flows": int(len(LABELED)),
                       "severity_rule": "WebAttack=critical · DoS/BruteForce=high · PortScan=medium; hạ 1 bậc nếu tin cậy < 0.7",
                       "n_features": len(det.features)}}


# --- HTTP -------------------------------------------------------------------------------------
def jsonable(o):
    """NaN/inf (pandas fills missing cells with NaN) are not valid JSON: browsers reject the whole body."""
    if isinstance(o, float) and not math.isfinite(o):
        return None
    if isinstance(o, dict):
        return {k: jsonable(v) for k, v in o.items()}
    if isinstance(o, (list, tuple)):
        return [jsonable(v) for v in o]
    return o


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _send(self, obj, ctype="application/json; charset=utf-8", code=200, extra=None):
        body = obj if isinstance(obj, bytes) else json.dumps(jsonable(obj), ensure_ascii=False, default=str, allow_nan=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlparse(self.path)
        q, p = parse_qs(u.query), u.path
        rng = q.get("range", ["24h"])[0]
        try:
            if p in ("/", "/index.html"):
                return self._send((HERE / "index.html").read_bytes(), "text/html; charset=utf-8")
            if p == "/network.svg":   # topology drawn with Graphviz from docs/diagrams/web_network.dot
                return self._send((HERE / "network.svg").read_bytes(), "image/svg+xml")
            if p == "/api/stats":
                return self._send(stats(rng))
            if p == "/api/events":
                return self._send(events(q.get("since", [""])[0]))
            if p == "/api/alerts":
                return self._send(list_alerts(q))
            if p == "/api/export.csv":
                d = list_alerts(q, export=True)
                buf = io.StringIO()
                d.drop(columns=["sev_rank"], errors="ignore").assign(
                    mitre=d.cls.map(lambda c: MITRE.get(c, {}).get("id"))).to_csv(buf, index=False, quoting=csv.QUOTE_MINIMAL)
                return self._send(("﻿" + buf.getvalue()).encode("utf-8"), "text/csv; charset=utf-8",
                                  extra={"Content-Disposition": f"attachment; filename=xai-ids-alerts-{rng}.csv"})
            if p.startswith("/api/alert/"):
                r = alert_detail(p.split("/")[3])
                return self._send(r if r else {"error": "không tìm thấy"}, code=200 if r else 404)
            if p == "/api/graph":
                return self._send(graph(rng))
            if p == "/api/performance":
                return self._send(performance())
            if p == "/api/health":
                return self._send(health())
            if p == "/api/generator":
                return self._send(gen_status())
            if p == "/api/sim_status":
                return self._send(SIM)
            return self._send({"error": "not found"}, code=404)
        except Exception as e:
            return self._send({"error": f"{type(e).__name__}: {e}"}, code=500)

    def do_POST(self):
        u = urlparse(self.path)
        n = int(self.headers.get("Content-Length", 0) or 0)
        try:
            body = json.loads(self.rfile.read(n) or b"{}") if n else {}
        except json.JSONDecodeError:
            return self._send({"error": "JSON không hợp lệ"}, code=400)
        p = u.path
        try:
            if p == "/api/predict":
                if "idx" in body:
                    return self._send(analyze_idx(int(body["idx"])))
                return self._send(predict_one(body.get("cls", "any")))
            if p == "/api/flow_lime":
                return self._send(flow_lime(body["idx"], body["cls"]))
            if p == "/api/batch_test":
                return self._send(batch_test(body.get("cls", "any"), int(body.get("n", 500))))
            if p == "/api/simulate":
                if SIM["running"]:
                    return self._send({"error": "đang có đợt bơm khác chạy"}, code=409)
                threading.Thread(target=run_simulation, args=(body.get("cls", "any"), int(body.get("n", 200))),
                                 daemon=True).start()
                return self._send({"started": True})
            if p == "/api/generator":
                return self._send(generator(body))
            if p == "/api/attack":
                return self._send(trigger_attack(body.get("scenario", "S1")))
            if p == "/api/reset":
                return self._send(reset_sim())
            if p == "/api/alerts/bulk":
                return self._send(set_status(body.get("ids", []), body.get("status")))
            m = re.fullmatch(r"/api/alert/([\w-]+)/(status|lime)", p)
            if m and m.group(2) == "status":
                return self._send(set_status([m.group(1)], body.get("status"), body.get("note"), body.get("assignee")))
            if m and m.group(2) == "lime":
                r = alert_detail(m.group(1))
                if not r:
                    return self._send({"error": "không tìm thấy"}, code=404)
                tag = "" if r["model"] == "A" else r["model"]
                return self._send(lime_explain(r["features"], r["cls"], tag))
            return self._send({"error": "not found"}, code=404)
        except Exception as e:
            return self._send({"error": f"{type(e).__name__}: {e}"}, code=500)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8600)
    ap.add_argument("--host", default="0.0.0.0")
    a = ap.parse_args()
    db().close()  # make sure alert_status exists before the first request
    print(f"XAI-IDS SOC on http://{a.host}:{a.port}  (model {TAG}, {len(LABELED)} lab-test flows)", flush=True)
    ThreadingHTTPServer((a.host, a.port), H).serve_forever()


if __name__ == "__main__":
    main()
