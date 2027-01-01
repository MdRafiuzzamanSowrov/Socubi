#!/usr/bin/env bash
cd "$(dirname "$0")"
echo "PROHORI AI start hocche..."
echo "Browser e khulo: http://127.0.0.1:8000"
echo "Bondho korte Ctrl+C chap dao"
python3 -m backend.prohori.server --port 8000
