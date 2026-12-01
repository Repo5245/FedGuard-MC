#!/usr/bin/env bash
# Live site for ONE real cloud: keeps pulling that cloud's flow logs and runs its detector on them.
# Run one per cloud, each in its own terminal, with that cloud's CLI logged in:
#
#   PROVIDER=aws   BUCKET=<terraform output log_bucket>      bash deploy/run_cloud_site.sh
#   PROVIDER=azure ACCOUNT=<terraform output storage_account> bash deploy/run_cloud_site.sh
#   PROVIDER=gcp   PROJECT=<your project id>                  bash deploy/run_cloud_site.sh
#
# The detector starts once models/<provider>_detector.pt exists (saved by deploy/client.py --save-detector after
# federated training) and reloads it automatically whenever you retrain. Alerts go to alerts/<provider>/, which the
# dashboard reads (ALERTS_DIR=alerts).
# Optional: MODEL_DIR (default models) and ALERTS_DIR (default alerts), e.g. MODEL_DIR=models/real ALERTS_DIR=alerts_real.
set -euo pipefail
cd "$(dirname "$0")/.."
PY=.venv/bin/python
P=${PROVIDER:?set PROVIDER=aws|azure|gcp}
case "$P" in
  aws)   SRC=(--bucket "${BUCKET:?set BUCKET}");   EXT=txt ;;
  azure) SRC=(--account "${ACCOUNT:?set ACCOUNT}"); EXT=json ;;
  gcp)   SRC=(--project "${PROJECT:?set PROJECT}"); EXT=jsonl ;;
  *) echo "PROVIDER must be aws, azure or gcp"; exit 1 ;;
esac
MD=${MODEL_DIR:-models}; AD=${ALERTS_DIR:-alerts}
mkdir -p logs "data/live/$P" "$AD/$P"
PIDS=()
trap 'kill "${PIDS[@]}" 2>/dev/null || true' EXIT INT TERM

$PY scripts/sync_cloud_logs.py --provider "$P" "${SRC[@]}" --out "data/live/$P" --interval "${SYNC_INTERVAL:-60}" \
  2>&1 | tee "logs/sync_$P.log" & PIDS+=($!)
( until [ -f "$MD/${P}_detector.pt" ]; do echo "waiting for $MD/${P}_detector.pt (run federated training first)"; sleep 30; done
  exec $PY scripts/live_detect.py --bundle "$MD/${P}_detector.pt" --logs "data/live/$P/*.$EXT" --out "$AD/$P" \
    --interval "${POLL_INTERVAL:-30}" ) 2>&1 | tee "logs/detector_$P.log" & PIDS+=($!)
wait
