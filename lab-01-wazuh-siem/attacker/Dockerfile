# kali — attacker box (only ever targets the lab network)
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        nmap hydra sshpass openssh-client curl dnsutils netcat-openbsd iproute2 iputils-ping python3 ca-certificates \
 && rm -rf /var/lib/apt/lists/*
