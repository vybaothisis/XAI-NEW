"""FR-1: clean improved CICIDS2017, map labels to 5 classes, train/val/test parquet.

Exact duplicate rows are dropped before splitting, and the split is by 1-minute time block (per day and class)
rather than by flow: neighbouring flows of one attack session are near-copies, so a per-flow random
split lets the test set mostly re-check memorised training rows.

Usage: python -m xai_ids.data.preprocess
"""
import hashlib
import json
import urllib.request
import zipfile

import numpy as np
import pandas as pd

from xai_ids.config import CLASSES, LABEL_MAP, META_COLS, PROCESSED, RAW, REPORTS
from xai_ids.data.features import candidate_features, normalize_columns, save_features, to_matrix

BLOCK = "1min"
SPLIT = (0.70, 0.15)   # train, val; test gets the rest
ZIP_URL = "https://intrusion-detection.distrinet-research.be/CNS2022/Datasets/CICIDS2017_improved.zip"
ZIP_SHA256 = "97fdb91d339e2d8cf5627f981b831e5e7e400b981c58181c451a38fd03c48883"


def ensure_raw() -> None:
    """Download and unpack the improved CICIDS2017 CSVs (Engelen et al.) when data/raw/cicids2017 is empty."""
    if any(RAW.glob("*.csv")):
        return
    z = RAW.parent / "CICIDS2017_improved.zip"
    z.parent.mkdir(parents=True, exist_ok=True)
    if not z.exists():
        print(f"downloading {ZIP_URL} (~330 MB)")
        urllib.request.urlretrieve(ZIP_URL, z.with_suffix(".part"))
        z.with_suffix(".part").rename(z)
    h = hashlib.sha256()
    with open(z, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    if h.hexdigest() != ZIP_SHA256:
        z.unlink()
        raise SystemExit(f"{z.name}: checksum mismatch, deleted; run again to re-download")
    with zipfile.ZipFile(z) as zf:
        zf.extractall(RAW)


def map_labels(df: pd.DataFrame) -> pd.Series:
    # Authors' rule: "Attempted" flows (Attempted Category != -1) carry no attack behaviour -> BENIGN.
    label = df["Label"].where(df["Attempted Category"] == -1, "BENIGN")
    return label.map(LABEL_MAP)


def load_raw() -> pd.DataFrame:
    frames = []
    for f in sorted(RAW.glob("*.csv")):
        d = normalize_columns(pd.read_csv(f, low_memory=False))
        d["day"] = f.stem
        frames.append(d)
    return pd.concat(frames, ignore_index=True)


def split_by_time_block(out: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Per class, shuffle its time blocks and cut them 70/15/15 by row count, so every class keeps
    its share in each split while no block is spread over two splits."""
    ts = pd.to_datetime(out["meta_Timestamp"], format="mixed")
    block = out["day"] + "_" + ts.dt.floor(BLOCK).astype(str)
    rng = np.random.default_rng(42)
    part = pd.Series("", index=out.index)
    for _, g in out.groupby("y"):
        sizes = block[g.index].value_counts()
        sizes = sizes.iloc[rng.permutation(len(sizes))]
        mid = (sizes.cumsum() - sizes / 2) / sizes.sum()   # where each block sits in the class
        to = pd.Series(np.select([mid < SPLIT[0], mid < SPLIT[0] + SPLIT[1]], ["train", "val"], "test"), sizes.index)
        part[g.index] = block[g.index].map(to)
    return out[part == "train"], out[part == "val"], out[part == "test"]


def main() -> None:
    ensure_raw()
    df = load_raw()
    n_raw = len(df)
    df["y"] = map_labels(df)
    df = df[df["y"].notna()].reset_index(drop=True)

    feats = [c for c in candidate_features(df) if c not in ("y", "day")]
    x = to_matrix(df, feats)
    constant = [c for c in feats if x[c].nunique() <= 1]
    seen, duplicated = {}, []
    for c in feats:
        h = int(pd.util.hash_array(x[c].to_numpy()).sum())
        if h in seen and x[c].equals(x[seen[h]]):
            duplicated.append(c)
        else:
            seen.setdefault(h, c)
    feats = [c for c in feats if c not in constant and c not in duplicated]
    save_features(feats)

    out = pd.concat([x[feats], df[META_COLS].rename(columns=lambda c: f"meta_{c}"), df[["y", "day"]]], axis=1)
    n_before = len(out)
    out = out.drop_duplicates(subset=feats + ["y"]).reset_index(drop=True)
    train, val, test = split_by_time_block(out)

    PROCESSED.mkdir(parents=True, exist_ok=True)
    for name, part in [("train", train), ("val", val), ("test", test)]:
        part.to_parquet(PROCESSED / f"{name}.parquet", index=False)

    counts = {n: p["y"].value_counts().reindex(CLASSES, fill_value=0).to_dict() for n, p in
              [("train", train), ("val", val), ("test", test)]}
    summary = {"raw_rows": n_raw, "duplicate_rows_dropped": n_before - len(out), "kept_rows": len(out),
               "split": f"per-class time blocks of {BLOCK}, 70/15/15 by rows", "n_features": len(feats),
               "dropped_constant": constant, "dropped_duplicate": duplicated, "class_counts": counts}
    REPORTS.mkdir(parents=True, exist_ok=True)
    (REPORTS / "preprocess_summary.json").write_text(json.dumps(summary, indent=1))
    print(json.dumps(summary, indent=1))


if __name__ == "__main__":
    main()
