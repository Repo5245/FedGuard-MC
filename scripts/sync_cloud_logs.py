"""Continuously pull one cloud's flow logs into a local folder that scripts/live_detect.py watches.

Each new log object becomes its own local file, so the detector scores only what is new.
Run one process per cloud, with that cloud's CLI already logged in (aws configure / az login / gcloud auth login):

    python scripts/sync_cloud_logs.py --provider aws   --bucket fedguard-flowlogs-xxxx --out data/live/aws
    python scripts/sync_cloud_logs.py --provider azure --account fgflowxxxx            --out data/live/azure
    python scripts/sync_cloud_logs.py --provider gcp   --project my-project            --out data/live/gcp

Bucket / account names are the `terraform output` values of deploy/terraform/<provider>.
Clouds deliver flow logs with a delay (AWS ~1-10 min, Azure ~1-10 min, GCP ~1-5 min); --interval 60 is plenty.
Add --once to pull a single time (what deploy/collect_logs.sh used to do).
"""
import argparse
import gzip
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone


def run(cmd):
    """Run a CLI command given as an argument list (no shell); return stdout or raise with its stderr."""
    p = subprocess.run(cmd, capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(f"{cmd[0]} failed: {p.stderr.strip()[:500]}")
    return p.stdout


def flat_name(rel_path, ext):
    """Stable, unique, flat file name for a remote object path."""
    return hashlib.sha1(rel_path.encode()).hexdigest()[:16] + ext


# --------------------------------------------------------------------------- #
# AWS: VPC Flow Logs delivered to S3 as .log.gz objects                       #
# --------------------------------------------------------------------------- #
def flatten_aws(raw_dir, out_dir):
    """Decompress every new *.log.gz under raw_dir into out_dir/<hash>.txt. Returns number of new files."""
    n = 0
    for root, _, files in os.walk(raw_dir):
        for fn in files:
            if not fn.endswith(".log.gz"):
                continue
            src = os.path.join(root, fn)
            dst = os.path.join(out_dir, flat_name(os.path.relpath(src, raw_dir), ".txt"))
            if os.path.exists(dst):
                continue
            tmp = dst + ".part"
            with gzip.open(src, "rt") as fi, open(tmp, "w") as fo:
                shutil.copyfileobj(fi, fo)
            os.replace(tmp, dst)                               # the watcher never sees half a file
            n += 1
    return n


def pull_aws(a, raw_dir):
    run(["aws", "s3", "sync", f"s3://{a.bucket}/AWSLogs", raw_dir, "--only-show-errors"])
    return flatten_aws(raw_dir, a.out)


# --------------------------------------------------------------------------- #
# Azure: VNet flow logs delivered to a storage container as JSON blobs        #
# --------------------------------------------------------------------------- #
def flatten_azure(raw_dir, out_dir):
    """Copy each new or grown PT1H.json blob to out_dir/<hash>.json (Azure appends to the hourly blob)."""
    n = 0
    for root, _, files in os.walk(raw_dir):
        for fn in files:
            if not fn.endswith(".json"):
                continue
            src = os.path.join(root, fn)
            dst = os.path.join(out_dir, flat_name(os.path.relpath(src, raw_dir), ".json"))
            if os.path.exists(dst) and os.path.getsize(dst) == os.path.getsize(src):
                continue
            try:
                json.load(open(src))                           # skip a blob caught mid-write
            except ValueError:
                continue
            shutil.copyfile(src, dst + ".part")
            os.replace(dst + ".part", dst)
            n += 1
    return n


def pull_azure(a, raw_dir):
    cmd = ["az", "storage", "blob", "download-batch", "--account-name", a.account, "--source", a.container,
           "--destination", raw_dir, "--overwrite", "true", "--only-show-errors"]
    try:
        run(cmd + ["--auth-mode", "login"])
    except Exception as e:
        # Subscription Owner/Contributor can read the account key but has no blob *data* role by default.
        # Fall back to key auth (the CLI looks the key up with your login) instead of changing role assignments.
        if "required permissions" not in str(e):
            raise
        run(cmd + ["--auth-mode", "key"])
    return flatten_azure(raw_dir, a.out)


# --------------------------------------------------------------------------- #
# GCP: VPC Flow Logs live in Cloud Logging                                    #
# --------------------------------------------------------------------------- #
def pull_gcp(a, state):
    since = state.get("gcp_since") or a.since or \
        (datetime.now(timezone.utc) - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    flt = f'logName:"compute.googleapis.com%2Fvpc_flows" AND timestamp>="{since}"'
    out = run(["gcloud", "logging", "read", flt, "--project", a.project, "--format=json", "--limit=100000",
               "--order=asc"])
    entries = json.loads(out or "[]")
    seen = set(state.get("gcp_ids", []))
    new = [e for e in entries if e.get("insertId") not in seen]
    if new:
        dst = os.path.join(a.out, f"gcp_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S')}.jsonl")
        with open(dst + ".part", "w") as f:
            for e in new:
                f.write(json.dumps(e) + "\n")
        os.replace(dst + ".part", dst)
        state["gcp_since"] = max(e.get("timestamp", since) for e in new)
    # remember ids at the boundary second so the >= filter never re-delivers them
    state["gcp_ids"] = [e.get("insertId") for e in entries if e.get("timestamp") == state.get("gcp_since")]
    return len(new)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--provider", choices=["aws", "azure", "gcp"], required=True)
    ap.add_argument("--out", required=True, help="folder the detector watches")
    ap.add_argument("--bucket", help="AWS: S3 bucket receiving VPC flow logs")
    ap.add_argument("--account", help="Azure: storage account receiving VNet flow logs")
    ap.add_argument("--since", help="GCP: first pull starts here (UTC, e.g. 2026-11-30T21:00:00Z); default 1 h ago")
    ap.add_argument("--container", default="insights-logs-flowlogflowevent", help="Azure: blob container")
    ap.add_argument("--project", help="GCP: project id")
    ap.add_argument("--interval", type=float, default=60)
    ap.add_argument("--once", action="store_true")
    a = ap.parse_args()
    need = {"aws": a.bucket, "azure": a.account, "gcp": a.project}[a.provider]
    if not need:
        ap.error({"aws": "--bucket", "azure": "--account", "gcp": "--project"}[a.provider] + " is required")
    os.makedirs(a.out, exist_ok=True)
    raw_dir = os.path.join(os.path.dirname(os.path.abspath(a.out)), f".raw_{a.provider}")
    os.makedirs(raw_dir, exist_ok=True)
    state_path = os.path.join(raw_dir, "sync_state.json")
    state = json.load(open(state_path)) if os.path.exists(state_path) else {}
    while True:
        try:
            if a.provider == "aws":
                n = pull_aws(a, raw_dir)
            elif a.provider == "azure":
                n = pull_azure(a, raw_dir)
            else:
                n = pull_gcp(a, state)
            json.dump(state, open(state_path, "w"))
            print(f"[{time.strftime('%H:%M:%S')}] {a.provider}: {n} new log file(s) -> {a.out}", flush=True)
        except (RuntimeError, FileNotFoundError) as ex:
            print(f"[{time.strftime('%H:%M:%S')}] {a.provider}: sync error: {ex}", flush=True)
            if a.once:
                sys.exit(1)
        if a.once:
            break
        time.sleep(a.interval)


if __name__ == "__main__":
    main()
