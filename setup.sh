#!/usr/bin/env bash
# SOCUBI one-command setup + full self-test
# Usage: git clone https://github.com/MdRafiuzzamanSowrov/Socubi.git && cd Socubi && bash setup.sh
set -e
cd "$(dirname "$0")"
PORT="${SOCUBI_PORT:-8002}"
BASE="http://127.0.0.1:$PORT"

echo "=== SOCUBI setup ==="
command -v python3 >/dev/null || { echo "python3 lagbe, install kore abar chalao"; exit 1; }
python3 --version

echo "=== Unit tests ==="
SOCUBI_USE_OLLAMA=0 python3 -m unittest discover -s tests 2>&1 | tail -3

echo "=== Starting server on $BASE ==="
pkill -f 'backend[.]socubi[.]server' 2>/dev/null || true
sleep 1
nohup python3 -m backend.socubi.server --host 127.0.0.1 --port "$PORT" > /tmp/socubi.log 2>&1 &
for i in $(seq 1 15); do curl -s "$BASE/api/health" >/dev/null && break; sleep 1; done
curl -s "$BASE/api/health"; echo

echo "=== Demo seed (multi-stage intrusion) ==="
curl -s -X POST -H 'Content-Type: application/json' -d '{}' "$BASE/api/demo/seed"; echo

echo "=== Overview ==="
curl -s "$BASE/api/overview"; echo

echo "=== Labeled dataset evaluate ==="
curl -s "$BASE/api/dataset/evaluate"; echo

echo "=== Prompt-injection benchmark ==="
curl -s "$BASE/api/benchmark/injection"; echo

echo "=== Purple-team scenarios ==="
for s in ssh_intrusion ransomware credential_theft; do
  echo -n "$s: "; curl -s -X POST -H 'Content-Type: application/json' -d "{\"scenario\":\"$s\"}" "$BASE/api/purple/run"; echo
done

echo "=== Simulated real attack (8 failed SSH logins ingested) ==="
python3 - <<'PY'
import json, urllib.request
events=[{"source":"auth","action":"auth_failure","service":"ssh","user":"fakeuser",
 "src_ip":"203.0.113.50","host":"demo-host",
 "message":"Failed password for fakeuser from 203.0.113.50 port 22 ssh2",
 "ts":f"2027-01-01T10:00:0{i}+00:00"} for i in range(8)]
import os
req=urllib.request.Request(f"http://127.0.0.1:{os.environ.get('SOCUBI_PORT','8002')}/api/ingest",
  data=json.dumps({"events":events}).encode(),
  headers={"Content-Type":"application/json"})
try:
    print(urllib.request.urlopen(req,timeout=10).read().decode())
except Exception as e:
    print("ingest endpoint:",e)
PY
curl -s "$BASE/api/alerts" | head -c 500; echo

echo "=== AI investigation (evidence-cited) ==="
curl -s --max-time 60 -X POST -H 'Content-Type: application/json' -d '{}' "$BASE/api/ai/investigate" | head -c 600; echo

echo "=== Hybrid RAG query ==="
curl -s --max-time 60 -X POST -H 'Content-Type: application/json' -d '{"query":"ssh brute force block ip"}' "$BASE/api/ai/rag" | head -c 400; echo

echo "=== Guarded SOAR plan ==="
curl -s "$BASE/api/soar/auto" | head -c 500; echo

echo ""
echo "=== DONE ==="
echo "Dashboard: $BASE"
echo "Optional full power: install Wazuh + Ollama, set WAZUH_INDEXER_* and threat-intel API keys (see README)."
