"""Paths, class map and column roles shared by every module."""
import os
from pathlib import Path

ROOT = Path(os.environ.get("XAI_ROOT", Path(__file__).resolve().parents[2]))
DATA = ROOT / "data"
RAW = DATA / "raw" / "cicids2017"
PROCESSED = DATA / "processed"
LAB = DATA / "lab"
ARTIFACTS = ROOT / "artifacts"
REPORTS = ROOT / "reports"
ALERT_DB = Path(os.environ.get("XAI_ALERT_DB", DATA / "alerts.db"))

CLASSES = ["BENIGN", "DoS", "PortScan", "BruteForce", "WebAttack"]

# Improved CICIDS2017 (DistriNet) label -> model class. Labels not listed are dropped (plan §3.5).
# "... - Attempted" rows are relabeled BENIGN before this map, as the dataset authors require.
LABEL_MAP = {
    "BENIGN": "BENIGN",
    "DoS Hulk": "DoS",
    "DoS GoldenEye": "DoS",
    "DoS Slowloris": "DoS",
    "DoS Slowhttptest": "DoS",
    "DDoS": "DoS",
    "Portscan": "PortScan",
    "Infiltration - Portscan": "PortScan",
    "FTP-Patator": "BruteForce",
    "SSH-Patator": "BruteForce",
    "Web Attack - Brute Force": "WebAttack",
    "Web Attack - XSS": "WebAttack",
    "Web Attack - SQL Injection": "WebAttack",
}

# Identity columns: kept for alerts, never fed to the model (plan §3.3 rule 4).
META_COLS = ["Src IP", "Src Port", "Dst IP", "Dst Port", "Protocol", "Timestamp", "Flow Duration"]
NON_FEATURE_COLS = ["id", "Flow ID", "Src IP", "Src Port", "Dst IP", "Timestamp", "Label", "Attempted Category"]

LAB_ATTACKER_IP = "10.10.10.10"
LAB_NET_PREFIX = "10.10.10."
