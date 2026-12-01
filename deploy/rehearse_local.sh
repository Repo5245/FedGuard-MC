#!/usr/bin/env bash
# Rehearse the real deployment on one machine: 1 server + AWS/Azure/GCP clients on localhost (no TLS).
set -e
cd "$(dirname "$0")/.."
PY=.venv/bin/python
L=data/live_fake
$PY deploy/server.py --address 127.0.0.1:8080 --rounds ${ROUNDS:-5} --min-clients 3 > logs_server.txt 2>&1 &
SERVER=$!
sleep 4
$PY deploy/client.py --provider aws   --logs "$L/aws/*.txt"    --schedule $L/attack_schedule.csv --server 127.0.0.1:8080 --name aws-1   > logs_aws.txt 2>&1 &
$PY deploy/client.py --provider azure --logs "$L/azure/*.json" --schedule $L/attack_schedule.csv --server 127.0.0.1:8080 --name azure-1 > logs_azure.txt 2>&1 &
$PY deploy/client.py --provider gcp   --logs "$L/gcp/*.jsonl"  --schedule $L/attack_schedule.csv --server 127.0.0.1:8080 --name gcp-1   > logs_gcp.txt 2>&1 &
wait $SERVER
grep -E "reputation|History|macro_f1" logs_server.txt | tail -20
