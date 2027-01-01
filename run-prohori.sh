#!/usr/bin/env bash
cd ~/Desktop/prohori-ai
set -a; . ~/.config/prohori/env 2>/dev/null; set +a
export WAZUH_INDEXER_URL="https://127.0.0.1:9200"
export WAZUH_INDEXER_USER="admin"
export WAZUH_INDEXER_PASSWORD=$(grep -oP 'INDEXER_PASSWORD=\K[^ ]+' ~/Desktop/wazuh-fresh/single-node/docker-compose.yml | head -1)
export PROHORI_AUTO_RESPONSE=1
export SOAR_FIREWALL_CMD="sudo -n iptables -I INPUT -s {ip} -j DROP"
export SOAR_FIREWALL_UNBLOCK_CMD="sudo -n iptables -D INPUT -s {ip} -j DROP"
exec python -m backend.prohori.server --host 100.78.15.113 --port 8002
