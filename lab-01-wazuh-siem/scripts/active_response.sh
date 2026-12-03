#!/bin/bash
# Bật/tắt phản ứng tự động (Active Response): chặn IP dò mật khẩu SSH trong 10 phút.
#   bash scripts/active_response.sh on|off
set -e
cd "$(dirname "$0")/.."
CONF=wazuh/config/wazuh_cluster/wazuh_manager.conf
case "${1:-}" in
  on)  sed -i 's/^  <!--AR$/  <!--AR-ON-->/; s/^  AR-->$/  <!--AR-END-->/' "$CONF" ;;
  off) sed -i 's/^  <!--AR-ON-->$/  <!--AR/; s/^  <!--AR-END-->$/  AR-->/' "$CONF" ;;
  *) echo "usage: $0 on|off"; exit 1 ;;
esac
docker compose up -d --force-recreate wazuh.manager
echo "Active Response: $1"
