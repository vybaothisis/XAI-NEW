#!/bin/bash
# Run attack scenarios from the attacker container and append [scenario, start, end] to runs.csv (plan §4.3).
# Each run's split is decided here so label_lab.py can split lab-train / lab-test by run.
# Usage (inside attacker container): bash /attacks/campaign.sh /data/lab/runs.csv
set -u
RUNS=${1:-/data/lab/runs.csv}
mkdir -p "$(dirname "$RUNS")"
[ -f "$RUNS" ] || echo "run_id,scenario,label,split,variant,start_utc,end_utc" > "$RUNS"
n=$(tail -1 "$RUNS" | cut -d, -f1 | tr -dc 0-9); n=$((10#${n:-0} + 1))   # continue after the last run id

now() { date -u +%Y-%m-%dT%H:%M:%SZ; }
record() { echo "L$(printf %02d $n),$1,$2,$3,$4,$5,$(now)" >> "$RUNS"; n=$((n+1)); }

# scenario label split variant script
run() {
  local scen=$1 label=$2 split=$3 var=$4 dur=${5:-}
  echo ">> $scen (variant $var, $split) $(now)"
  local start=$(now)
  bash /attacks/$scen.sh "$var" "$dur" || true
  record "$scen" "$label" "$split" "$var" "$start"
  sleep 20   # let flows close and the sensor flush before the next run
}

# Balanced campaign: every class appears in BOTH lab-train and lab-test, with the SAME attack
# subtype the test run uses, so the model can learn each label's lab signature (split is by run,
# so there is still no flow-level leakage). Train gets 2 runs/scenario, test 1 run.

# S0 BENIGN: long quiet windows (only the benign client runs) to give plenty of lab BENIGN and cut FPR.
benign_window() { echo ">> S0 BENIGN ($2) $(now)"; local s=$(now); sleep "${3:-120}"; record S0 BENIGN "$2" 0 "$s"; }

# Extra campaign: every variant of every scenario per round, so lab-test can also hold variants out
# entirely (label_lab.py HOLDOUT) and so DoS covers HTTP floods, not only SYN. Every 3rd round goes
# to lab-test. Usage: campaign.sh <runs.csv> extra [rounds]
if [ "${2:-}" = extra ]; then
  for r in $(seq 1 "${3:-3}"); do
    split=lab-train; [ $((r % 3)) -eq 0 ] && split=lab-test
    for v in 1 2 3 4 4; do run S3 BruteForce $split $v; done   # FTP (4) yields the most flows per minute
    for v in 1 2 3 4 5 6 0; do run S4 WebAttack $split $v; done
    for v in 1 2 3 4; do run S2 DoS $split $v 60; done
    for v in 1 2 0; do run S1 PortScan $split $v; done
    benign_window _ $split 150
  done
  echo "extra campaign done $(now)"; exit 0
fi
benign_window _ lab-train 240

run S1 PortScan   lab-train 1; run S1 PortScan   lab-train 2; run S1 PortScan   lab-test 2
run S3 BruteForce lab-train 1; run S3 BruteForce lab-train 2; run S3 BruteForce lab-test 2
run S4 WebAttack  lab-train 1; run S4 WebAttack  lab-train 2; run S4 WebAttack  lab-test 2
run S2 DoS        lab-train 1 60; run S2 DoS     lab-train 4 60; run S2 DoS      lab-test 1 60

benign_window _ lab-train 180
benign_window _ lab-test 240
echo "campaign done $(now)"
