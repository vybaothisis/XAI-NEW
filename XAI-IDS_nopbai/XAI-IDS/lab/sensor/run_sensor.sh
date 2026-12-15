#!/bin/bash
# Sensor on máy A: capture the lab bridge in rotating pcaps, extract flows with the FIXED CICFlowMeter.
# Live CICFlowMeter needs libpcap on the host NIC; here we rotate pcaps and extract each chunk, which the
# plan lists as the fallback that is far easier to install and gives identical features. (plan §10, R03)
set -e
IFACE=${1:-br-xailab}
OUT=${2:-/data/lab}
CHUNK=${3:-30}          # seconds per pcap
PCAP=$OUT/pcap; FLOW=$OUT/flows; INBOX=$OUT/_cfm_in
mkdir -p "$PCAP" "$FLOW" "$INBOX"

( while true; do
    for f in "$PCAP"/*.pcap; do
      [ -e "$f" ] || continue
      base=$(basename "$f" .pcap)
      [ -e "$INBOX/$base.pcap" ] && continue
      [ -e "$FLOW/$base.csv" ] && { rm -f "$f"; continue; }   # already extracted by an earlier sensor run
      # only hand over pcaps tcpdump has finished rotating. Newest by name, not mtime: right after a
      # rotation the closed file's final flush makes it look newer than the one being written.
      newest=$(ls "$PCAP"/*.pcap 2>/dev/null | tail -1)
      [ "$f" = "$newest" ] && continue
      cp "$f" "$INBOX/$base.pcap"
      docker run --rm -v "$INBOX":/tmp/pcap/input -v "$FLOW.tmp":/tmp/pcap/output \
        cicflowmeter /tmp/pcap/input/$base.pcap /tmp/pcap/output >/dev/null 2>&1 || true
      # publish atomically so inference_service only ever reads complete CSVs
      [ -f "$FLOW.tmp/$base.pcap_Flow.csv" ] && mv "$FLOW.tmp/$base.pcap_Flow.csv" "$FLOW/$base.csv"
      rm -f "$INBOX/$base.pcap" "$f"   # only the flows are used; kept pcaps of DoS runs fill the disk
    done
    sleep 2
  done ) &

echo "capturing $IFACE -> $PCAP (${CHUNK}s chunks). Ctrl-C to stop."
exec tcpdump -i "$IFACE" -n -s 0 -w "$PCAP/cap_%Y%m%d_%H%M%S.pcap" -G "$CHUNK" -Z root 'not (host 10.10.10.30 and port 2049)'
