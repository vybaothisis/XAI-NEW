#!/bin/bash
# Run once on the Vast.ai VM. Builds the fixed CICFlowMeter image, the lab, and the Python env.
set -euxo pipefail
export DEBIAN_FRONTEND=noninteractive
cd /root

apt-get update
apt-get install -y git tcpdump ca-certificates curl python3-pip
curl -LsSf https://astral.sh/uv/install.sh | sh
export PATH="/root/.local/bin:$PATH"

# Fixed CICFlowMeter at the commit whose columns match the improved CICIDS2017 (ICMP build, 2022-06).
if [ ! -d CICFlowMeter ]; then
  git clone https://github.com/GintsEngelen/CICFlowMeter.git
  git -C CICFlowMeter checkout 91140973f6
fi
# the pinned commit predates the repo's Dockerfile; the later one builds it unchanged
[ -f CICFlowMeter/Dockerfile ] || git -C CICFlowMeter show origin/HEAD:Dockerfile > CICFlowMeter/Dockerfile
docker build -t cicflowmeter CICFlowMeter

# Project files are rsynced to /root/ids_project by the driver; build runtime + lab images.
cd /root/ids_project
uv sync --frozen
docker compose -f lab/docker-compose.yml build
mkdir -p data/lab/flows data/lab/pcap

echo "BOOTSTRAP_DONE"
