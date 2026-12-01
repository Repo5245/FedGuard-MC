"""SMOKE-TEST DATA ONLY. Writes small fake raw files in the exact UNSW-NB15 / CIC-IDS2017 / ToN-IoT
formats so the whole pipeline can be tested before the real datasets are downloaded.
Never report numbers produced from this data.

    python scripts/make_synthetic.py && python scripts/prepare_data.py --config configs/smoke.yaml
"""
import os
import sys

import numpy as np
import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from fedguard.schema import UNSW_COLS  # noqa: E402

rng = np.random.default_rng(0)
OUT = "data/synthetic_raw"
N = 12000
ATT = {  # raw label per dataset for each synthetic behaviour
    "unsw": ["", "DoS", "Reconnaissance", "Exploits", "Backdoor", "Generic"],
    "cicids": ["BENIGN", "DoS Hulk", "PortScan", "FTP-Patator", "Web Attack \x96 XSS", "Bot"],
    "toniot": ["normal", "ddos", "scanning", "password", "injection", "backdoor"],
}
PORT = [443, 80, 22, 21, 80, 4444]


def base(n, k):
    """behaviour k -> flow statistics"""
    dur = rng.exponential([1, .01, .001, .5, .3, 5][k], n)
    sb = rng.lognormal([7, 5, 3, 6, 8, 6][k], 1, n)
    db = rng.lognormal([9, 3, 2, 5, 7, 6][k], 1, n)
    sp = rng.poisson([10, 3, 1, 8, 12, 6][k], n) + 1
    dp = rng.poisson([12, 1, 1, 6, 10, 6][k], n)
    return dur, sb, db, sp, dp


def labels(n):
    return rng.choice(6, n, p=[.6, .12, .1, .07, .06, .05])


def ips(k, n, pref):
    hosts = [f"{pref}.0.{i}" for i in range(40)]
    att = [f"{pref}.9.{i}" for i in range(4)]
    src = np.where(k == 0, rng.choice(hosts, n), rng.choice(att, n))
    dst = rng.choice(hosts[:10], n)
    return src, dst


def unsw():
    k = labels(N)
    df = pd.DataFrame(rng.random((N, len(UNSW_COLS))), columns=UNSW_COLS)
    src, dst = ips(k, N, "10.1")
    dur, sb, db, sp, dp = zip(*[base(1, int(x)) for x in k])
    df["srcip"], df["dstip"], df["sport"] = src, dst, rng.integers(1024, 65535, N)
    df["dsport"] = [PORT[x] for x in k]
    df["proto"], df["state"], df["service"] = "tcp", "FIN", "-"
    df["dur"], df["sbytes"], df["dbytes"] = np.r_[dur], np.r_[sb], np.r_[db]
    df["Spkts"], df["Dpkts"] = np.r_[sp], np.r_[dp]
    df["Stime"] = 1424242424 + np.sort(rng.integers(0, 86400, N))
    df["attack_cat"] = [ATT["unsw"][x] for x in k]
    df["Label"] = (k > 0).astype(int)
    for c in ["sloss", "Sload", "smeansz", "tcprtt"]:
        df[c] = df[c] * (1 + k)
    os.makedirs(f"{OUT}/unsw", exist_ok=True)
    df.to_csv(f"{OUT}/unsw/UNSW-NB15_1.csv", header=False, index=False)


def cicids():
    k = labels(N)
    src, dst = ips(k, N, "192.168")
    dur, sb, db, sp, dp = (np.r_[a] for a in zip(*[base(1, int(x)) for x in k]))
    t0 = pd.Timestamp("2017-07-05 09:00")
    ts = [(t0 + pd.Timedelta(seconds=int(s))).strftime("%d/%m/%Y %H:%M:%S") for s in np.sort(rng.integers(0, 28800, N))]
    df = pd.DataFrame({"Flow ID": "x", " Source IP": src, " Source Port": rng.integers(1024, 65535, N),
                       " Destination IP": dst, " Destination Port": [PORT[x] for x in k], " Protocol": 6,
                       " Timestamp": ts, " Flow Duration": dur * 1e6, " Total Fwd Packets": sp,
                       " Total Backward Packets": dp, "Total Length of Fwd Packets": sb,
                       " Total Length of Bwd Packets": db})
    for j, c in enumerate([" Flow IAT Mean", " Fwd Packet Length Max", " SYN Flag Count", "Init_Win_bytes_forward",
                           " Bwd Packet Length Std", " Active Mean"]):
        df[c] = rng.random(N) * (1 + (k == j % 6) * 3)
    df[" Label"] = [ATT["cicids"][x] for x in k]
    os.makedirs(f"{OUT}/cicids", exist_ok=True)
    df.to_csv(f"{OUT}/cicids/Wednesday-workingHours.pcap_ISCX.csv", index=False)


def toniot():
    k = labels(N)
    src, dst = ips(k, N, "172.16")
    dur, sb, db, sp, dp = (np.r_[a] for a in zip(*[base(1, int(x)) for x in k]))
    df = pd.DataFrame({"ts": 1556000000 + np.sort(rng.integers(0, 86400, N)), "src_ip": src,
                       "src_port": rng.integers(1024, 65535, N), "dst_ip": dst, "dst_port": [PORT[x] for x in k],
                       "proto": "tcp", "service": rng.choice(["http", "-", "dns"], N), "duration": dur,
                       "src_bytes": sb, "dst_bytes": db, "conn_state": rng.choice(["SF", "S0", "REJ"], N),
                       "missed_bytes": 0, "src_pkts": sp, "src_ip_bytes": sb + 40 * sp, "dst_pkts": dp,
                       "dst_ip_bytes": db + 40 * dp, "dns_qtype": rng.integers(0, 3, N) * (k == 2),
                       "http_trans_depth": rng.integers(0, 3, N) * (k == 4),
                       "label": (k > 0).astype(int), "type": [ATT["toniot"][x] for x in k]})
    os.makedirs(f"{OUT}/toniot", exist_ok=True)
    df.to_csv(f"{OUT}/toniot/train_test_network.csv", index=False)


unsw(), cicids(), toniot()
print("synthetic smoke-test files written to", OUT)
