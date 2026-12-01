"""Ground-truth labels for live cloud traffic.

You run each attack yourselves from a known attacker VM during a known time window and record it in
attack_schedule.csv:

    start_utc,end_utc,attacker_ip,victim_ip,class
    2026-11-26T10:00:00,2026-11-26T10:20:00,203.0.113.10,10.0.1.5,Recon
    2026-11-26T10:30:00,2026-11-26T10:50:00,203.0.113.10,10.0.1.5,BruteForce

Every flow between attacker and victim inside the window (either direction) gets that class;
all other flows are Benign.
"""
import numpy as np
import pandas as pd

from fedguard.schema import CLASS_ID


def apply_schedule(d: pd.DataFrame, sched: pd.DataFrame, pad_s: float = 60) -> np.ndarray:
    """pad_s widens every window on both sides: cloud flow logs aggregate flows (AWS: 60 s records), so a
    record's timestamp can start before the attack began. Safe as long as the attacker sends nothing else to the
    victim and attacks are more than 2*pad_s apart (run_attacks.sh leaves 120 s gaps)."""
    y = np.zeros(len(d), dtype=np.int64)
    ts = pd.to_datetime(d["ts"])
    pad = pd.Timedelta(seconds=pad_s)
    for _, r in sched.iterrows():
        t = (ts >= pd.to_datetime(r["start_utc"]) - pad) & (ts <= pd.to_datetime(r["end_utc"]) + pad)
        pair = ((d["src_ip"] == r["attacker_ip"]) & (d["dst_ip"] == r["victim_ip"])) | \
               ((d["src_ip"] == r["victim_ip"]) & (d["dst_ip"] == r["attacker_ip"]))
        y[(t & pair).to_numpy()] = CLASS_ID[r["class"]]
    return y
