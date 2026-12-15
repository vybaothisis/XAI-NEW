#!/bin/bash
# XAI-IDS demo, all in one: isolated attack lab + sensor + live detection + SOC web UI.
# Needs Linux (Ubuntu/Debian, or WSL2 Ubuntu on Windows), root and Internet for the first build.
#
#   sudo bash demo.sh            set up (first time only) and start everything -> http://localhost:8600
#   sudo bash demo.sh attack S1  run a real attack from the Kali container (S1 PortScan, S2 DoS,
#                                S3 BruteForce, S4 WebAttack); the web page has the same buttons
#   sudo bash demo.sh status     what is running
#   sudo bash demo.sh stop       stop the lab, sensor, detector and web UI
set -euo pipefail
ROOT=$(cd "$(dirname "$0")" && pwd)
cd "$ROOT"
export PATH="$HOME/.local/bin:$PATH"
export UV_PROJECT_ENVIRONMENT="$ROOT/.venv-linux"   # never touch a Windows .venv in the same folder
PY="$UV_PROJECT_ENVIRONMENT/bin/python"
LAB=data/lab
RUN=data/run
LOG=logs
mkdir -p "$LAB/flows" "$LAB/pcap" "$RUN" "$LOG"

[ "$(id -u)" = 0 ] || { echo "Chạy bằng root: sudo bash demo.sh $*"; exit 1; }

start_bg() {   # name, command...: one background process with its pid file and log
  local name=$1; shift
  if [ -f "$RUN/$name.pid" ] && kill -0 "$(cat "$RUN/$name.pid")" 2>/dev/null; then return; fi
  nohup "$@" > "$LOG/$name.log" 2>&1 &
  echo $! > "$RUN/$name.pid"
}

stop_all() {
  for n in web inference sensor; do
    [ -f "$RUN/$n.pid" ] && kill "$(cat "$RUN/$n.pid")" 2>/dev/null || true
    rm -f "$RUN/$n.pid"
  done
  pkill -f "lab/sensor/run_sensor.sh" 2>/dev/null || true   # its extraction loop outlives the tcpdump it execs
  pkill -x tcpdump 2>/dev/null || true
  docker compose -f lab/docker-compose.yml down
}

status() {
  for n in sensor inference web; do
    if [ -f "$RUN/$n.pid" ] && kill -0 "$(cat "$RUN/$n.pid")" 2>/dev/null; then echo "$n: chạy (log $LOG/$n.log)"
    else echo "$n: dừng"; fi
  done
  docker compose -f lab/docker-compose.yml ps --format "{{.Service}}: {{.Status}}"
  echo "flow CSV đã trích: $(ls "$LAB/flows" | wc -l)"
}

setup() {
  if ! command -v docker >/dev/null || ! command -v tcpdump >/dev/null || ! docker compose version >/dev/null 2>&1; then
    echo "[setup] cài docker, compose, tcpdump"
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq docker.io docker-compose-v2 docker-buildx tcpdump git curl ca-certificates
  fi
  docker info >/dev/null 2>&1 || { systemctl start docker 2>/dev/null || service docker start; sleep 3; }
  command -v uv >/dev/null || curl -LsSf https://astral.sh/uv/install.sh | sh
  if ! docker image inspect cicflowmeter >/dev/null 2>&1; then
    echo "[setup] build CICFlowMeter bản đã sửa (cùng công cụ tạo dataset huấn luyện)"
    local d=/opt/CICFlowMeter
    [ -d $d ] || git clone -q https://github.com/GintsEngelen/CICFlowMeter.git $d
    git -C $d checkout -q 91140973f6
    # the pinned commit predates the repo's Dockerfile; the later one builds it unchanged
    [ -f $d/Dockerfile ] || git -C $d show origin/HEAD:Dockerfile > $d/Dockerfile
    docker build -q -t cicflowmeter $d
  fi
  [ -x "$PY" ] || { echo "[setup] môi trường Python"; uv sync --frozen --no-dev; }
  docker compose -f lab/docker-compose.yml build -q
}

dvwa_ready() {   # a fresh DVWA container has no database: create it, then check that admin can log in
  docker exec xai-lab-attacker-1 bash -c 'J=/tmp/setup.c; T=http://10.10.10.20
    for i in $(seq 1 40); do
      rm -f $J; tok=$(curl -s -c $J -b $J $T/setup.php | grep -oP "user_token. value=.\K[0-9a-f]+")
      curl -s -c $J -b $J -o /dev/null -d "create_db=Create+%2F+Reset+Database&user_token=$tok" $T/setup.php
      rm -f $J; tok=$(curl -s -c $J -b $J $T/login.php | grep -oP "user_token. value=.\K[0-9a-f]+")
      loc=$(curl -s -c $J -b $J -o /dev/null -w "%{redirect_url}" -d "username=admin&password=password&Login=Login&user_token=$tok" $T/login.php)
      case "$loc" in *index.php) echo "DVWA sẵn sàng"; exit 0;; esac; sleep 3
    done; echo "DVWA chưa sẵn sàng, S4 có thể thất bại"'
}

up() {
  setup
  echo "[1/4] lab cô lập 10.10.10.0/24: Kali 10.10.10.10, victim 10.10.10.20 (DVWA/SSH/FTP), client 10.10.10.30"
  docker compose -f lab/docker-compose.yml up -d
  dvwa_ready
  echo "[2/4] sensor: tcpdump br-xailab -> pcap 25 s -> CICFlowMeter -> $LAB/flows"
  start_bg sensor bash lab/sensor/run_sensor.sh br-xailab "$ROOT/$LAB" 25
  echo "[3/4] phát hiện live: model B + SHAP -> data/alerts.db"
  start_bg inference "$PY" -m xai_ids.live.inference_service --mode live --flows "$LAB/flows" --tag B --poll 1
  echo "[4/4] giao diện SOC"
  start_bg web "$PY" -m webapp.server --port 8600
  for _ in $(seq 1 60); do curl -s -o /dev/null http://127.0.0.1:8600/ && break; sleep 1; done
  echo
  echo "Mở http://localhost:8600"
  echo "Tấn công thật: trang 'Mô phỏng tấn công' -> 'Tấn công thật trong lab', hoặc: sudo bash demo.sh attack S1"
  echo "Cảnh báo xuất hiện sau khoảng 30-60 giây (sensor cắt pcap 25 giây một lần)."
}

attack() {
  case "${1:-}" in S1|S2|S3|S4) ;; *) echo "Dùng: sudo bash demo.sh attack S1|S2|S3|S4"; exit 1;; esac
  docker exec xai-lab-attacker-1 bash "/attacks/$1.sh" 2 30
}

case "${1:-up}" in
  up) up ;;
  attack) attack "${2:-}" ;;
  status) status ;;
  stop) stop_all ;;
  *) sed -n 2,10p "$0"; exit 1 ;;
esac
