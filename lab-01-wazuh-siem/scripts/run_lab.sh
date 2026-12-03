#!/bin/bash
# Chạy trọn bài lab: bắt gói tin trên web01 -> tấn công -> xuất bằng chứng -> thống kê cảnh báo.
#   bash scripts/run_lab.sh
set -e
cd "$(dirname "$0")/.."
export MSYS_NO_PATHCONV=1
mkdir -p evidence/pcap
echo "[1/4] Bắt đầu bắt gói tin trên web01"
docker compose exec -d victim sh -c 'tcpdump -i eth0 -s 0 -w /pcap/attack.pcap not port 1514 and not port 1515'
sleep 3
echo "[2/4] Chạy chuỗi tấn công từ máy kali"
docker compose exec attacker bash /scenarios/attack_chain.sh all
echo "[3/4] Chờ Wazuh xử lý log (90 giây)"
sleep 90
docker compose exec victim pkill -INT tcpdump || true
sleep 2
echo "[4/4] Xuất bằng chứng"
docker compose exec -T wazuh.manager cat /var/ossec/logs/alerts/alerts.json > evidence/alerts_full.json
docker compose exec -T victim cat /var/log/auth.log > evidence/auth.log
docker compose exec -T victim cat /var/log/nginx/access.log > evidence/access.log
python scripts/analyze_alerts.py evidence/alerts_full.json --out evidence
