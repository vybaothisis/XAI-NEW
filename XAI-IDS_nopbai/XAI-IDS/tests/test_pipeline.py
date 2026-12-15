import json

import numpy as np
import pandas as pd
import pytest

from xai_ids.alerting import store
from xai_ids.data.features import candidate_features, to_matrix
from xai_ids.data.label_lab import label
from xai_ids.data.preprocess import map_labels


def test_to_matrix_order_inf_and_missing():
    df = pd.DataFrame({" Flow Bytes/s": [np.inf, 5], "Dst Port": [22, 80], "Src IP": ["a", "b"]})
    x = to_matrix(df, ["Dst Port", "Flow Bytes/s"])
    assert list(x.columns) == ["Dst Port", "Flow Bytes/s"]
    assert x.dtypes.unique().tolist() == [np.float32]
    assert x["Flow Bytes/s"].tolist() == [-1.0, 5.0]
    with pytest.raises(ValueError):
        to_matrix(df, ["Nope"])


def test_identity_columns_never_features():
    df = pd.DataFrame(columns=["id", "Flow ID", "Src IP", "Src Port", "Dst IP", "Timestamp", "Dst Port",
                               "Flow Duration", "Label", "Attempted Category"])
    assert candidate_features(df) == ["Dst Port", "Flow Duration"]
    assert candidate_features(df, drop_dst_port=True) == ["Flow Duration"]


def test_attempted_flows_become_benign_and_unmapped_dropped():
    df = pd.DataFrame({"Label": ["DoS Hulk", "DoS Hulk - Attempted", "Heartbleed", "Portscan"],
                       "Attempted Category": [-1, 0, -1, -1]})
    assert map_labels(df).fillna("DROP").tolist() == ["DoS", "BENIGN", "DROP", "PortScan"]


def test_label_lab_windows():
    runs = pd.DataFrame({"run_id": ["L01", "L02"], "label": ["BENIGN", "PortScan"], "split": ["lab-train", "lab-test"],
                         "start_utc": ["2026-12-04T10:00:00Z", "2026-12-04T10:10:00Z"],
                         "end_utc": ["2026-12-04T10:05:00Z", "2026-12-04T10:12:00Z"]})
    flows = pd.DataFrame({
        "Timestamp": ["2026-12-04 10:01:00", "2026-12-04 10:11:00", "2026-12-04 10:11:00", "2026-12-04 11:00:00"],
        "Src IP": ["10.10.10.30", "10.10.10.10", "10.10.10.30", "10.10.10.10"],
        "Dst IP": ["10.10.10.20"] * 4})
    out = label(flows, runs)
    assert out["y"].tolist() == ["BENIGN", "PortScan", "BENIGN"]
    assert out["split"].tolist() == ["lab-train", "lab-test", "lab-test"]


def test_store_roundtrip(tmp_path):
    con = store.connect(tmp_path / "a.db")
    a = store.make_alert({"Src IP": "10.10.10.10", "Src Port": "5", "Dst IP": "10.10.10.20", "Dst Port": 22.0,
                          "Protocol": 6, "Flow Duration": 2000}, "BruteForce", 0.9,
                         {"method": "shap", "top_features": [], "summary": "x"}, {"f": 1.0}, "live", "A", "t")
    store.insert(con, [a])
    row = con.execute("SELECT predicted_class, dst_port, duration_ms, explanation FROM alerts").fetchone()
    assert row[:3] == ("BruteForce", 22, 2.0)
    assert json.loads(row[3])["method"] == "shap"


def test_time_block_split_keeps_blocks_whole_and_every_class():
    from xai_ids.data.preprocess import split_by_time_block
    ts = pd.date_range("2017-07-06 09:00", periods=6000, freq="2s")   # 200 one-minute blocks
    y = np.where(np.arange(6000) % 3 == 0, "DoS", "BENIGN")
    out = pd.DataFrame({"meta_Timestamp": ts.astype(str), "day": "thursday", "y": y})
    parts = split_by_time_block(out)
    assert sum(map(len, parts)) == len(out)
    blocks = [set(p["meta_Timestamp"].str[:16] + p["y"]) for p in parts]
    assert not (blocks[0] & blocks[1]) and not (blocks[0] & blocks[2]) and not (blocks[1] & blocks[2])
    for p, share in zip(parts, (0.70, 0.15, 0.15)):
        assert set(p["y"]) == {"DoS", "BENIGN"}
        assert abs(len(p) / len(out) - share) < 0.05


def test_lab_splits_cap_val_and_holdout():
    from xai_ids.data import label_lab
    runs = pd.DataFrame({"run_id": [f"L{i}" for i in range(1, 6)], "scenario": ["S4", "S4", "S4", "S4", "S3"],
                         "variant": [2, 1, 2, 2, 4], "split": ["lab-train"] * 4 + ["lab-test"]})
    lab = pd.DataFrame({"run_id": np.repeat(runs["run_id"], 5000), "y": "WebAttack"})
    lab["split"] = lab["run_id"].map(runs.set_index("run_id")["split"])
    lab.loc[lab.run_id == "L5", "y"] = "BruteForce"
    s = label_lab.build_splits(lab.reset_index(drop=True), runs)
    assert set(s["lab_val"]["run_id"]) == {"L4"}                        # 3rd train run of S4 variant 2
    assert s["lab_train"].groupby("run_id").size().max() == label_lab.MAX_PER_RUN
    assert "L2" not in set(s["lab_unseen_train"]["run_id"])              # S4 variant 1 (sqlmap) held out
    assert set(s["lab_unseen_test"]["run_id"]) == {"L2"}
    assert len(s["lab_test"]) == label_lab.MAX_PER_RUN


def test_f1_ci_brackets_point_estimate():
    from sklearn.metrics import f1_score
    from xai_ids.models.train import f1_ci
    y = np.array([0] * 50 + [1] * 10 + [2] * 40)
    p = y.copy(); p[:5] = 1; p[55:58] = 0
    ci, ref = f1_ci(y, p, [0, 1, 2]), f1_score(y, p, labels=[0, 1, 2], average=None)
    assert all(ci[str(i)][0] <= ref[i] <= ci[str(i)][1] for i in range(3))
    assert f1_ci(["a", "b"], ["a", "c"], ["a", "b"])["b"] == [0.0, 0.0]   # unknown prediction = miss
