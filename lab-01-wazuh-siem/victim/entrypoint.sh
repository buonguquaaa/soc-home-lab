#!/bin/bash
# Configure the Wazuh agent, then start syslog, sshd, nginx and the agent.
set -e
CONF=/var/ossec/etc/ossec.conf
sed -i "s|<address>.*</address>|<address>${WAZUH_MANAGER:-wazuh.manager}</address>|" "$CONF"
if ! grep -q "LAB-LOCALFILES" "$CONF"; then
  # log sources: SSH/sudo/useradd (auth.log), syslog, nginx access + error
  cat >> "$CONF" <<'XML'
<!-- LAB-LOCALFILES -->
<ossec_config>
  <client><enrollment><agent_name>web01</agent_name></enrollment></client>
  <localfile><log_format>syslog</log_format><location>/var/log/auth.log</location></localfile>
  <localfile><log_format>syslog</log_format><location>/var/log/syslog</location></localfile>
  <localfile><log_format>apache</log_format><location>/var/log/nginx/access.log</location></localfile>
  <localfile><log_format>syslog</log_format><location>/var/log/nginx/error.log</location></localfile>
  <syscheck>
    <frequency>3600</frequency>
    <!-- real-time File Integrity Monitoring on persistence / web-shell locations -->
    <directories realtime="yes" check_all="yes" report_changes="yes">/etc/cron.d,/var/www/html,/root/.ssh,/home</directories>
  </syscheck>
</ossec_config>
XML
fi
touch /var/log/auth.log /var/log/syslog
chown syslog:adm /var/log/auth.log /var/log/syslog
chmod 640 /var/log/auth.log /var/log/syslog
rsyslogd
/usr/sbin/sshd
nginx
/var/ossec/bin/wazuh-control start
echo "web01 ready"
exec tail -F /var/ossec/logs/ossec.log
