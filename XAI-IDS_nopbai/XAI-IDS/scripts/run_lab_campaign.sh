#!/bin/bash
# Orchestrate one lab campaign on the VM: sensor + live inference + attack scenarios.
# Usage: bash scripts/run_lab_campaign.sh <model_tag> [extra [rounds]]   (tag "" = model A; extra = minority-class runs only)
set -u
cd /root/ids_project
export PATH=/root/.local/bin:$PATH
PY=/root/ids_project/.venv/bin/python   # use the venv directly; `uv run` re-syncs to the locked GPU xgboost
TAG=${1:-}
DATA=/root/ids_project/data/lab
mkdir -p "$DATA/flows" "$DATA/pcap"

docker compose -f lab/docker-compose.yml up -d
sleep 5
# a fresh DVWA container has no database: every page redirects to setup.php until it is created
docker exec xai-lab-attacker-1 bash -c 'J=/tmp/setup.c; T=http://10.10.10.20
  for i in $(seq 1 40); do   # MySQL inside DVWA takes a while to accept connections
    rm -f $J; tok=$(curl -s -c $J -b $J $T/setup.php | grep -oP "user_token. value=.\K[0-9a-f]+")
    curl -s -c $J -b $J -o /dev/null -d "create_db=Create+%2F+Reset+Database&user_token=$tok" $T/setup.php
    rm -f $J; tok=$(curl -s -c $J -b $J $T/login.php | grep -oP "user_token. value=.\K[0-9a-f]+")
    loc=$(curl -s -c $J -b $J -o /dev/null -w "%{redirect_url}" -d "username=admin&password=password&Login=Login&user_token=$tok" $T/login.php)
    case "$loc" in *index.php) echo "DVWA ready"; break;; esac; sleep 3
  done'

echo "[1] sensor (tcpdump br-xailab -> CICFlowMeter)"
nohup bash lab/sensor/run_sensor.sh br-xailab "$DATA" 25 > /root/sensor.log 2>&1 &
SENSOR=$!

echo "[2] live inference (model '${TAG:-A}')"
nohup "$PY" -m xai_ids.live.inference_service --mode live --flows "$DATA/flows" --tag "$TAG" --poll 1 \
  > /root/inference.log 2>&1 &
INFER=$!
sleep 3

echo "[3] attack campaign from Kali container"
docker exec xai-lab-attacker-1 bash /attacks/campaign.sh /data/runs.csv "${2:-}" "${3:-}" 2>&1 | tail -40 || true
# campaign writes runs.csv to the mounted /data (= host data/lab), already shared

echo "[4] drain: let final flows close and the sensor flush"
sleep 90
kill $SENSOR 2>/dev/null; pkill -f tcpdump 2>/dev/null
pkill -f lab/sensor/run_sensor.sh 2>/dev/null   # its extraction loop outlives the exec'd tcpdump
sleep 20
kill $INFER 2>/dev/null

echo "flows: $(ls "$DATA/flows" | wc -l) csv files; runs:"; cat "$DATA/runs.csv"
echo CAMPAIGN_DONE
