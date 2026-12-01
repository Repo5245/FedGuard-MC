"""LOCAL REHEARSAL ONLY: writes fake AWS / Azure / GCP flow-log files in the providers' real formats plus an
attack schedule, so the server + 3 clients can be rehearsed on one laptop before touching the clouds.

    python deploy/make_fake_cloud_logs.py && bash deploy/rehearse_local.sh
"""
import json
import os
from datetime import datetime, timedelta, timezone

import numpy as np

rng = np.random.default_rng(1)
OUT = "data/live_fake"
T0 = datetime(2026, 11, 26, 10, 0, tzinfo=timezone.utc)
ATTACKER = "203.0.113.10"
SCHED = [("Recon", 600, 900, 22), ("BruteForce", 1200, 1500, 22), ("WebExploit", 1800, 2100, 80)]


def flows(victim, hosts, n=6000):
    out = []
    for _ in range(n):
        t = int(rng.integers(0, 2400))
        lab = next((c for c, a, b, _ in SCHED if a <= t < b and rng.random() < .5), None)
        if lab:
            port = dict(Recon=int(rng.integers(1, 1024)), BruteForce=22, WebExploit=80)[lab]
            out.append(dict(t=t, src=ATTACKER, dst=victim, port=port, pk=int(rng.integers(1, 4)) if lab == "Recon" else int(rng.integers(8, 30)),
                            by=int(rng.integers(40, 120)) if lab == "Recon" else int(rng.integers(800, 4000)), dur=int(rng.integers(0, 3))))
        else:
            out.append(dict(t=t, src=str(rng.choice(hosts)), dst=victim if rng.random() < .5 else str(rng.choice(hosts)),
                            port=int(rng.choice([443, 80, 53, 5432])), pk=int(rng.integers(5, 200)),
                            by=int(rng.lognormal(9, 1)), dur=int(rng.integers(0, 30))))
    return sorted(out, key=lambda f: f["t"])


def ts(s):
    return T0 + timedelta(seconds=s)


os.makedirs(f"{OUT}/aws", exist_ok=True), os.makedirs(f"{OUT}/azure", exist_ok=True), os.makedirs(f"{OUT}/gcp", exist_ok=True)
with open(f"{OUT}/aws/flows.txt", "w") as f:
    f.write("version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status\n")
    for x in flows("10.0.1.5", [f"10.0.1.{i}" for i in range(10, 40)]):
        s = int(ts(x["t"]).timestamp())
        f.write(f"2 123456789012 eni-0abc {x['src']} {x['dst']} {rng.integers(1024, 65535)} {x['port']} 6 {x['pk']} {x['by']} {s} {s + x['dur']} ACCEPT OK\n")
tuples = []
for x in flows("10.1.0.4", [f"10.1.0.{i}" for i in range(10, 40)]):
    ms = int(ts(x["t"]).timestamp() * 1000)
    tuples.append(f"{ms},{x['src']},{x['dst']},{rng.integers(1024, 65535)},{x['port']},6,I,E,NX,{x['pk']},{x['by']},{x['pk'] // 2},{x['by'] // 3}")
json.dump({"records": [{"flowRecords": {"flows": [{"aclID": "acl-1", "flowGroups": [{"flowTuples": tuples}]}]}}]},
          open(f"{OUT}/azure/flowlog.json", "w"))
with open(f"{OUT}/gcp/flows.jsonl", "w") as f:
    for x in flows("10.2.0.3", [f"10.2.0.{i}" for i in range(10, 40)]):
        f.write(json.dumps({"jsonPayload": {"connection": {"src_ip": x["src"], "dest_ip": x["dst"], "dest_port": x["port"], "protocol": 6},
                                            "bytes_sent": str(x["by"]), "packets_sent": str(x["pk"]), "start_time": ts(x["t"]).isoformat(),
                                            "end_time": ts(x["t"] + x["dur"]).isoformat(), "rtt_msec": str(int(rng.integers(1, 80))),
                                            "reporter": "DEST"}}) + "\n")
with open(f"{OUT}/attack_schedule.csv", "w") as f:
    f.write("start_utc,end_utc,attacker_ip,victim_ip,class\n")
    for c, a, b, _ in SCHED:
        for v in ["10.0.1.5", "10.1.0.4", "10.2.0.3"]:
            f.write(f"{ts(a).strftime('%Y-%m-%dT%H:%M:%S')},{ts(b).strftime('%Y-%m-%dT%H:%M:%S')},{ATTACKER},{v},{c}\n")
print("fake provider logs written to", OUT)
