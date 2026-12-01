#!/usr/bin/env bash
# Pull each cloud's flow logs ONCE into data/live/<provider>/ (for training). For continuous pulling use
# deploy/run_cloud_site.sh or scripts/sync_cloud_logs.py without --once.
#   AWS_BUCKET=fedguard-flowlogs-xxxx  AZ_ACCOUNT=fgflowxxxx  GCP_PROJECT=my-project  bash deploy/collect_logs.sh
set -euo pipefail
cd "$(dirname "$0")/.."
PY=.venv/bin/python
[ -n "${AWS_BUCKET:-}" ]  && $PY scripts/sync_cloud_logs.py --provider aws   --bucket  "$AWS_BUCKET"  --out data/live/aws   --once
[ -n "${AZ_ACCOUNT:-}" ]  && $PY scripts/sync_cloud_logs.py --provider azure --account "$AZ_ACCOUNT"  --out data/live/azure --once
[ -n "${GCP_PROJECT:-}" ] && $PY scripts/sync_cloud_logs.py --provider gcp   --project "$GCP_PROJECT" --out data/live/gcp   --once
ls data/live/*/ 2>/dev/null | head -n 20 || true
