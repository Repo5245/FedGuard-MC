"""Live intrusion detection service for one cloud.

Watches a folder of exported flow logs (AWS VPC Flow Logs / Azure VNet flow logs / GCP VPC Flow Logs),
scores every new flow with the trained FedGuard-MC detector and writes alerts.

    # continuous service (default every 30 s)
    python scripts/live_detect.py --bundle models/aws_detector.pt --logs "data/live/aws/*.txt" --out alerts/aws

    # one pass, e.g. from cron or a test
    python scripts/live_detect.py --bundle models/aws_detector.pt --logs "data/live/aws/*.txt" --out alerts/aws --once

Outputs in --out:  alerts.jsonl (one line per alerting flow), incidents_latest.csv (grouped), watch_state.json.
Set SLACK_WEBHOOK_URL (or --webhook) to also post incident summaries to Slack/Teams-compatible webhooks.
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from fedguard.live import Watcher  # noqa: E402

if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--bundle", required=True, help="detector bundle saved by deploy/client.py --save-detector")
    ap.add_argument("--logs", required=True, help="glob of flow-log files to watch")
    ap.add_argument("--out", default="alerts")
    ap.add_argument("--interval", type=float, default=float(os.environ.get("POLL_INTERVAL", 30)))
    ap.add_argument("--webhook", default=os.environ.get("SLACK_WEBHOOK_URL") or None)
    ap.add_argument("--once", action="store_true", help="score the current files once and exit")
    a = ap.parse_args()
    w = Watcher(a.bundle, a.logs, a.out, webhook=a.webhook)
    if a.once:
        alerts = w.poll_once()
        print(f"{len(alerts)} alerting flows written to {a.out}/alerts.jsonl")
    else:
        w.run(a.interval)
