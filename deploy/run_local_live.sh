#!/usr/bin/env bash
# Run the WHOLE system live on one laptop, no cloud accounts needed:
#   1. federated training: 1 server + 6 clients (2 per cloud: AWS, Azure, GCP log formats), CATA aggregation
#   2. each cloud's detector loads its trained model and watches that cloud's log folder
#   3. a simulator streams new flow logs every few seconds with a scripted attack scenario
#   4. the dashboard shows it all, refreshing by itself
#
#   bash deploy/run_local_live.sh            # then open http://localhost:8501   (Ctrl+C stops everything)
#
# Env: ROUNDS (default 10), INTERVAL seconds between log batches (5), FLOWS per batch per cloud (200),
#      CYCLE minutes per attack scenario (10), MALICIOUS=<client, e.g. azure-2> to make one client send
#      sign-flipped (poisoned) updates and watch CATA exclude it in the 'Live federation' tab,
#      DASH_PORT (8501), FL_PORT (8080), DASHBOARD_PASSWORD (optional login).
set -euo pipefail
cd "$(dirname "$0")/.."
PY=.venv/bin/python
ROUNDS=${ROUNDS:-10}; FLOWS=${FLOWS:-200}; INTERVAL=${INTERVAL:-5}; CYCLE=${CYCLE:-10}; DASH_PORT=${DASH_PORT:-8501}; FL_PORT=${FL_PORT:-8080}
EXT_aws=txt; EXT_azure=json; EXT_gcp=jsonl

for port in "$DASH_PORT" "$FL_PORT"; do
  if ss -ltn 2>/dev/null | grep -q ":$port "; then echo "port $port is already in use - stop what uses it or set DASH_PORT/FL_PORT"; exit 1; fi
done

mkdir -p logs models alerts federation
rm -rf alerts/aws alerts/azure alerts/gcp federation/* data/live_sim data/live_train   # fresh live state
# labelled training history from the same traffic generator (exfiltration left out: it stays a never-seen attack)
$PY scripts/simulate_traffic.py --out data/live_train --backfill 12 --cycle 10 --interval "$INTERVAL" --flows "$FLOWS" \
  --no-novel --seed 1 > logs/backfill.log 2>&1
rm -f models/aws_detector.pt models/azure_detector.pt models/gcp_detector.pt        # detectors wait for new ones

PIDS=()
cleanup() { echo; echo "stopping..."; kill "${PIDS[@]}" 2>/dev/null || true; wait 2>/dev/null || true; }
trap cleanup EXIT INT TERM

echo "[1/4] dashboard            -> http://localhost:$DASH_PORT   (log: logs/dashboard.log)"
ALERTS_DIR=alerts FEDERATION_DIR=federation $PY -m streamlit run dashboard/app.py --server.headless true \
  --server.port "$DASH_PORT" -- --config configs/default.yaml > logs/dashboard.log 2>&1 & PIDS+=($!)

echo "[2/4] federated training   $ROUNDS rounds, 6 clients   (logs: logs/server.log, logs/client_*.log)"
$PY deploy/server.py --address 127.0.0.1:$FL_PORT --rounds "$ROUNDS" --min-clients 6 --log-dir federation \
  > logs/server.log 2>&1 & PIDS+=($!)
sleep 5
for p in aws azure gcp; do
  ext_var=EXT_$p; ext=${!ext_var}
  for k in 0 1; do
    save=(); [ "$k" = 0 ] && save=(--save-detector "models/${p}_detector.pt")
    atk=(); [ "$p-$((k + 1))" = "${MALICIOUS:-}" ] && atk=(--attack sign_flip)
    $PY deploy/client.py --provider "$p" --logs "data/live_train/$p/*.$ext" --schedule data/live_train/attack_schedule.csv \
      --server 127.0.0.1:$FL_PORT --name "$p-$((k + 1))" --shard "$k/2" "${save[@]}" "${atk[@]}" \
      > "logs/client_${p}_$k.log" 2>&1 & PIDS+=($!)
  done
done

echo "[3/4] live traffic         new log batch every ${INTERVAL}s, attack scenario every ${CYCLE} min (log: logs/simulator.log)"
$PY scripts/simulate_traffic.py --out data/live_sim --interval "$INTERVAL" --cycle "$CYCLE" --flows "$FLOWS" > logs/simulator.log 2>&1 & PIDS+=($!)

echo "[4/4] detectors            start as soon as training saves each cloud's model (logs: logs/detector_*.log)"
for p in aws azure gcp; do
  ext_var=EXT_$p; ext=${!ext_var}
  ( until [ -f "models/${p}_detector.pt" ]; do sleep 5; done
    exec $PY scripts/live_detect.py --bundle "models/${p}_detector.pt" --logs "data/live_sim/$p/*.$ext" \
      --out "alerts/$p" --interval "$INTERVAL" ) > "logs/detector_$p.log" 2>&1 & PIDS+=($!)
done

echo
echo "Running. Open http://localhost:$DASH_PORT  -  'Live federation' fills during training (~1-2 min per round),"
echo "'Live alerts' fills once the detectors start. Press Ctrl+C to stop everything."
wait
