#!/bin/bash
# Chạy Suricata (trong Docker) trên một file pcap với bộ luật tự viết.
#   bash scripts/run_suricata.sh [file.pcap] [thư_mục_kết_quả]
set -e
cd "$(dirname "$0")/.."
export MSYS_NO_PATHCONV=1
export PYTHONUTF8=1   # console Windows (cp1258) không in được tiếng Việt
PCAP=${1:-pcap/attack.pcap}
OUT=${2:-results}
mkdir -p "$OUT"
P=$(pwd -W 2>/dev/null || pwd)
rm -f "$OUT/eve.json" "$OUT/fast.log"
docker run --rm -v "$P:/lab" jasonish/suricata:7.0 -r "/lab/$PCAP" -S /lab/rules/local.rules -l "/lab/$OUT" -k none --set vars.address-groups.HOME_NET=any --set vars.address-groups.EXTERNAL_NET=any
python scripts/analyze_eve.py "$OUT/eve.json" --out "$OUT/summary.md"
