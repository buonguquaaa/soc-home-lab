# web01 — Ubuntu server with SSH + nginx, monitored by a Wazuh agent
FROM ubuntu:24.04
ARG WAZUH_AGENT_VERSION=4.14.11-1
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        openssh-server rsyslog nginx sudo iptables curl gnupg ca-certificates procps cron tcpdump \
 && curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --dearmor -o /usr/share/keyrings/wazuh.gpg \
 && echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" > /etc/apt/sources.list.d/wazuh.list \
 && apt-get update && apt-get install -y --no-install-recommends wazuh-agent=${WAZUH_AGENT_VERSION} \
 && rm -rf /var/lib/apt/lists/*
# deliberately weak account for the lab (password is in the attacker's wordlist)
RUN useradd -m -s /bin/bash deploy && echo 'deploy:Summer2024!' | chpasswd \
 && echo 'deploy ALL=(ALL) ALL' > /etc/sudoers.d/deploy \
 && mkdir -p /run/sshd \
 && sed -i 's/^#\?PasswordAuthentication .*/PasswordAuthentication yes/' /etc/ssh/sshd_config \
 && sed -i 's/^module(load="imklog"/#module(load="imklog"/' /etc/rsyslog.conf
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
EXPOSE 22 80
ENTRYPOINT ["/entrypoint.sh"]
