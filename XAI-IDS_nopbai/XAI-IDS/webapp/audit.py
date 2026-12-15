"""Independent correctness audit of the running SOC web app.

Recomputes, straight from alerts.db / lab_test.parquet / predictions_*.csv, what the API reports and
checks they agree; then scores every flow the web app classified against its ground-truth label.

  XAI_ROOT=/root/ids_project .venv/bin/python -m webapp.audit [--base http://localhost:8600]

Stop the traffic generator first: alerts written between the API call and the DB read make section 1 differ.
"""
import argparse
import json
import sqlite3
import urllib.request
from collections import Counter

import pandas as pd
from sklearn.metrics import classification_report, f1_score

from xai_ids.config import ALERT_DB, CLASSES, LAB

OK, BAD = "PASS", "FAIL"
results = []


def check(name, got, want):
    good = got == want
    results.append(good)
    print(f"[{OK if good else BAD}] {name}: api={got} db={want}")


def get(base, path):
    with urllib.request.urlopen(base + path, timeout=60) as r:
        # strict like a browser's JSON.parse: NaN/Infinity make the whole response unusable in the UI
        return json.loads(r.read(), parse_constant=lambda c: (_ for _ in ()).throw(ValueError(f"{path}: invalid JSON {c}")))


def sev(cls, conf):
    hi = conf >= 0.7
    if cls == "WebAttack":
        return "critical" if hi else "high"
    if cls in ("DoS", "BruteForce"):
        return "high" if hi else "medium"
    return "medium" if hi else "low"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://localhost:8600")
    base = ap.parse_args().base

    # 1) API aggregates vs the database (range=all, snapshot taken right after the API call)
    s = get(base, "/api/stats?range=all")
    con = sqlite3.connect(ALERT_DB)
    a = pd.read_sql("SELECT a.alert_id, a.timestamp, a.src_ip, a.dst_port, a.predicted_class cls, a.confidence conf,"
                    " COALESCE(s.status,'new') status FROM alerts a LEFT JOIN alert_status s USING(alert_id)"
                    " WHERE a.timestamp <= ?", con, params=[s["now"]])
    print(f"\n== 1. Tổng hợp API vs CSDL ({len(a)} alert tới {s['now']}) ==")
    check("total", s["total"], len(a))
    check("by_class", s["by_class"], {c: int((a.cls == c).sum()) for c in s["by_class"]})
    a["sev"] = [sev(c, f) for c, f in zip(a.cls, a.conf)]
    check("by_severity", s["by_severity"], {k: int((a.sev == k).sum()) for k in s["by_severity"]})
    check("by_status", s["by_status"], {k: int((a.status == k).sum()) for k in s["by_status"]})
    check("unique_src", s["unique_src"], int(a.src_ip.nunique()))
    check("timeline sum == total", sum(sum(b.get(c, 0) for c in s["by_class"]) for b in s["timeline"]), len(a))
    top = a.src_ip.value_counts()
    check("top_src[0]", (s["top_src"][0]["ip"], s["top_src"][0]["count"]), (top.index[0], int(top.iloc[0])))
    check("mitre counts", {m["cls"]: m["count"] for m in s["mitre"]}, {m["cls"]: int((a.cls == m["cls"]).sum()) for m in s["mitre"]})

    # 2) list endpoint filters vs SQL
    print("\n== 2. Bộ lọc danh sách cảnh báo ==")
    for qs, mask in [("cls=WebAttack", a.cls == "WebAttack"), ("severity=critical", a.sev == "critical"),
                     ("status=investigating", a.status == "investigating"),
                     ("cls=DoS&min_conf=0.9", (a.cls == "DoS") & (a.conf >= 0.9))]:
        r = get(base, f"/api/alerts?range=all&size=1&{qs}")
        # rows inserted after the snapshot can only add to the API count
        good = r["total"] >= int(mask.sum()) and r["total"] - int(mask.sum()) <= 2000
        results.append(good)
        print(f"[{OK if good else BAD}] filter {qs}: api={r['total']} db(snapshot)={int(mask.sum())}")
    one = get(base, "/api/alerts?range=all&size=5&sort=conf&order=desc")["rows"]
    check("sort conf desc", [x["conf"] for x in one], sorted([x["conf"] for x in one], reverse=True))

    # 3) Every flow the web app classified, scored against its ground-truth label
    te = pd.read_parquet(LAB / "lab_test.parquet")
    col = lambda n: f"meta_{n}" if f"meta_{n}" in te.columns else n
    key = ["Src IP", "Src Port", "Dst IP", "Dst Port", "Timestamp"]
    truth = pd.DataFrame({k: te[col(k)] for k in key})
    truth["y"] = te["y"].values
    truth["Dst Port"] = truth["Dst Port"].astype(float)
    truth["Src Port"] = truth["Src Port"].astype(int)
    truth["Timestamp"] = truth["Timestamp"].astype(str)
    truth = truth.drop_duplicates(key)
    for name in ("predictions_gen.csv", "predictions_sim.csv"):
        p = LAB / name
        if not p.exists():
            continue
        pr = pd.read_csv(p)
        pr["Dst Port"] = pr["Dst Port"].astype(float)
        pr["Timestamp"] = pr["Timestamp"].astype(str)
        m = pr.merge(truth, on=key, how="left")
        miss = int(m.y.isna().sum())
        m = m.dropna(subset=["y"])
        print(f"\n== 3. Độ chính xác thực tế trên web: {name} ({len(m)} flow có nhãn, {miss} không ghép được) ==")
        print(classification_report(m.y, m.pred, labels=CLASSES, digits=3, zero_division=0))
        f1 = f1_score(m.y, m.pred, labels=CLASSES, average="macro", zero_division=0)
        ben = m[m.y == "BENIGN"]
        fpr = float((ben.pred != "BENIGN").mean()) if len(ben) else float("nan")
        print(f"macro-F1={f1:.3f}  FPR={fpr:.4f}  accuracy={(m.y == m.pred).mean():.4f}")
        cm = pd.crosstab(m.y, m.pred, rownames=["thật"], colnames=["dự đoán"])
        print(cm.to_string())
        results.append(miss == 0)

    # 4) Alerts raised by the generator really correspond to classified attack flows (no phantom alerts)
    if (LAB / "predictions_gen.csv").exists():   # only after the traffic generator has run
        g = pd.read_sql("SELECT predicted_class cls, count(*) n FROM alerts WHERE source='live-sim' GROUP BY 1", con)
        pr = pd.read_csv(LAB / "predictions_gen.csv")
        hit = pr[(pr.pred != "BENIGN") & (pr.confidence >= 0.5)].pred.value_counts().to_dict()
        print("\n== 4. Cảnh báo sinh ra khớp với flow bị phân loại là tấn công (conf ≥ 0,5) ==")
        check("live-sim alerts per class", dict(zip(g.cls, g.n.astype(int))), {k: int(v) for k, v in hit.items()})

    print(f"\nKẾT QUẢ: {sum(results)}/{len(results)} kiểm tra đạt")


if __name__ == "__main__":
    main()
