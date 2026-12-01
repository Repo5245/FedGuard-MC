"""LOCAL DEMO ONLY: stream simulated AWS / Azure / GCP flow logs so the live pipeline can run without the cloud.

Every --interval seconds it writes one new batch file per provider, in that provider's real log format,
timestamped "now". A scripted scenario runs on a loop of --cycle minutes:

    phase          share of cycle   what happens
    normal         0.0 - 0.2        benign service traffic only
    Recon          0.2 - 0.4        attacker scans many ports on the victim
    BruteForce     0.4 - 0.6        attacker hammers SSH (22)
    WebExploit     0.6 - 0.8        attacker sends heavy requests to the web app (80)
    exfiltration   0.8 - 1.0        victim uploads large volumes to an unseen host on port 4444
                                    (an attack family the detector was never trained on -> unknown / drift)

Ground truth for each phase is appended to <out>/attack_schedule.csv.

    python scripts/simulate_traffic.py --out data/live_sim --interval 10 --cycle 10

--backfill MIN writes MIN minutes of past traffic at once (same density, labelled) and exits: the training history
for the federated clients. With --no-novel the exfiltration phase is replaced by normal traffic, so exfiltration
stays an attack the detector has never seen.
"""
import argparse
import json
import os
import time
from datetime import datetime, timezone

import numpy as np

SITES = {"aws": ("10.0.1.5", "10.0.1"), "azure": ("10.1.0.4", "10.1.0"), "gcp": ("10.2.0.3", "10.2.0")}
ATTACKER, EXFIL_DST = "203.0.113.10", "198.51.100.77"
PHASES = [(0.0, "normal"), (0.2, "Recon"), (0.4, "BruteForce"), (0.6, "WebExploit"), (0.8, "exfiltration")]


def phase_at(elapsed_s, cycle_s):
    f = (elapsed_s % cycle_s) / cycle_s
    return [name for start, name in PHASES if f >= start][-1]


def make_flows(rng, victim, net, phase, n, t0, t1):
    hosts = [f"{net}.{i}" for i in range(10, 40)]
    out = []
    for _ in range(n):
        t = float(rng.uniform(t0, t1))
        r = rng.random()
        if phase == "Recon" and r < 0.35:
            out.append(dict(t=t, src=ATTACKER, dst=victim, port=int(rng.integers(1, 1024)), pk=int(rng.integers(1, 4)),
                            by=int(rng.integers(40, 120)), dur=0))
        elif phase == "BruteForce" and r < 0.35:
            out.append(dict(t=t, src=ATTACKER, dst=victim, port=22, pk=int(rng.integers(8, 30)),
                            by=int(rng.integers(800, 4000)), dur=int(rng.integers(0, 3))))
        elif phase == "WebExploit" and r < 0.35:
            out.append(dict(t=t, src=ATTACKER, dst=victim, port=80, pk=int(rng.integers(8, 30)),
                            by=int(rng.integers(800, 4000)), dur=int(rng.integers(0, 3))))
        elif phase == "exfiltration" and r < 0.25:
            out.append(dict(t=t, src=victim, dst=EXFIL_DST, port=4444, pk=int(rng.integers(2000, 9000)),
                            by=int(rng.integers(5_000_000, 40_000_000)), dur=int(rng.integers(30, 120))))
        else:
            out.append(dict(t=t, src=str(rng.choice(hosts)), dst=victim if rng.random() < .5 else str(rng.choice(hosts)),
                            port=int(rng.choice([443, 80, 53, 5432])), pk=int(rng.integers(5, 200)),
                            by=int(rng.lognormal(9, 1)), dur=int(rng.integers(0, 30))))
    return sorted(out, key=lambda f: f["t"])


def write_aws(path, flows, rng):
    with open(path, "w") as f:
        f.write("version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status\n")
        for x in flows:
            s = int(x["t"])
            f.write(f"2 123456789012 eni-0abc {x['src']} {x['dst']} {rng.integers(1024, 65535)} {x['port']} 6 "
                    f"{x['pk']} {x['by']} {s} {s + x['dur']} ACCEPT OK\n")


def write_azure(path, flows, rng):
    tuples = [f"{int(x['t'] * 1000)},{x['src']},{x['dst']},{rng.integers(1024, 65535)},{x['port']},6,I,E,NX,"
              f"{x['pk']},{x['by']},{x['pk'] // 2},{x['by'] // 3}" for x in flows]
    json.dump({"records": [{"flowRecords": {"flows": [{"aclID": "acl-1", "flowGroups": [{"flowTuples": tuples}]}]}}]},
              open(path, "w"))


def write_gcp(path, flows, rng):
    iso = lambda s: datetime.fromtimestamp(s, timezone.utc).isoformat()
    with open(path, "w") as f:
        for x in flows:
            f.write(json.dumps({"jsonPayload": {
                "connection": {"src_ip": x["src"], "dest_ip": x["dst"], "dest_port": x["port"], "protocol": 6},
                "bytes_sent": str(x["by"]), "packets_sent": str(x["pk"]), "start_time": iso(x["t"]),
                "end_time": iso(x["t"] + x["dur"]), "rtt_msec": str(int(rng.integers(1, 80))), "reporter": "DEST"}}) + "\n")


WRITERS = {"aws": (write_aws, "txt"), "azure": (write_azure, "json"), "gcp": (write_gcp, "jsonl")}


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", default="data/live_sim")
    ap.add_argument("--interval", type=float, default=10, help="seconds between batches")
    ap.add_argument("--cycle", type=float, default=10, help="minutes for one full scenario loop")
    ap.add_argument("--flows", type=int, default=400, help="flows per batch per cloud")
    ap.add_argument("--batches", type=int, default=0, help="stop after this many batches (0 = run forever)")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--backfill", type=float, default=0, help="write this many minutes of past traffic, then exit")
    ap.add_argument("--no-novel", action="store_true", help="replace the exfiltration phase by normal traffic")
    a = ap.parse_args()
    rng = np.random.default_rng(a.seed)
    for p in SITES:
        os.makedirs(os.path.join(a.out, p), exist_ok=True)
    sched_path = os.path.join(a.out, "attack_schedule.csv")
    if not os.path.exists(sched_path):
        open(sched_path, "w").write("start_utc,end_utc,attacker_ip,victim_ip,class\n")
    k, last_phase = 0, None
    if a.backfill:
        start = time.time() - a.backfill * 60
        n_batches = int(a.backfill * 60 / a.interval)
        clock = lambda i: start + (i + 1) * a.interval
        print(f"backfilling {a.backfill} min ({n_batches} batches per cloud) into {a.out}/<provider>/", flush=True)
    else:
        start, n_batches = time.time(), a.batches
        clock = lambda i: time.time()
        print(f"simulating traffic into {a.out}/<provider>/ every {a.interval}s; scenario loops every {a.cycle} min",
              flush=True)
    while not n_batches or k < n_batches:
        t1 = clock(k)
        t0 = t1 - a.interval
        phase = phase_at(t1 - start, a.cycle * 60)
        if a.no_novel and phase == "exfiltration":
            phase = "normal"
        if phase != last_phase:
            print(f"[{time.strftime('%H:%M:%S')}] phase: {phase}", flush=True)
            last_phase = phase
        stamp = datetime.fromtimestamp(t1, timezone.utc).strftime("%Y%m%dT%H%M%S")
        for p, (victim, net) in SITES.items():
            flows = make_flows(rng, victim, net, phase, a.flows, t0, t1)
            writer, ext = WRITERS[p]
            dst = os.path.join(a.out, p, f"batch_{stamp}_{k:05d}.{ext}")
            writer(dst + ".part", flows, rng)
            os.replace(dst + ".part", dst)
            if phase in ("Recon", "BruteForce", "WebExploit"):
                iso = lambda s: datetime.fromtimestamp(s, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
                with open(sched_path, "a") as f:
                    f.write(f"{iso(t0)},{iso(t1)},{ATTACKER},{victim},{phase}\n")
        k += 1
        if not a.backfill:
            time.sleep(max(0.0, a.interval - (time.time() - t1)))


if __name__ == "__main__":
    main()
