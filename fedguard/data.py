"""Dataset preparation, cloud/region partitioning and time-windowed flow graphs."""
from __future__ import annotations

import glob
import json
import os

import numpy as np
import pandas as pd
import torch

from . import schema as S

CLOUD_OF = {"unsw": "cloudA", "cicids": "cloudB", "toniot": "cloudC"}   # dataset -> simulated provider


# --------------------------------------------------------------------------- #
# Reading raw benchmark files                                                 #
# --------------------------------------------------------------------------- #
def _cap_per_class(d: pd.DataFrame, native: pd.DataFrame, caps: dict, rng) -> tuple[pd.DataFrame, pd.DataFrame]:
    keep = []
    for lab, idx in d.groupby("label").groups.items():
        idx = np.asarray(idx)
        cap = caps.get("benign" if lab == 0 else "attack")
        if len(idx) > cap:
            idx = rng.choice(idx, cap, replace=False)
        keep.append(idx)
    keep = np.sort(np.concatenate(keep))
    return d.loc[keep].reset_index(drop=True), native.loc[keep].reset_index(drop=True)


def read_raw(name: str, raw_dir: str, caps: dict, seed: int = 0):
    rng = np.random.default_rng(seed)
    if not os.path.isdir(raw_dir):                       # accept e.g. data/raw/cicids2017 for data/raw/cicids
        alt = sorted(glob.glob(raw_dir.rstrip("/") + "*"))
        raw_dir = alt[0] if alt else raw_dir
    if name == "unsw":
        files = sorted(glob.glob(os.path.join(raw_dir, "UNSW-NB15_[1-4].csv")))
        reader = lambda f: pd.read_csv(f, header=None, names=S.UNSW_COLS, low_memory=False, encoding="utf-8-sig",
                                       encoding_errors="replace")
    elif name == "cicids":
        files = sorted(glob.glob(os.path.join(raw_dir, "*.pcap_ISCX.csv")) or glob.glob(os.path.join(raw_dir, "*.csv")))
        reader = lambda f: pd.read_csv(f, low_memory=False, encoding="latin-1").dropna(subset=[" Label"])
    elif name == "toniot":
        files = sorted(glob.glob(os.path.join(raw_dir, "*network*.csv")) or glob.glob(os.path.join(raw_dir, "*.csv")))
        reader = lambda f: pd.read_csv(f, low_memory=False, encoding="utf-8-sig")
    else:
        raise ValueError(name)
    if not files:
        raise FileNotFoundError(f"no raw files for {name} in {raw_dir} (see README 'Datasets')")
    # benign traffic is spread over all files -> split its cap; attacks sit in 1-2 files -> keep the full cap
    per_file_caps = {"benign": max(1, caps["benign"] // max(1, len(files) // 2)), "attack": caps["attack"]}
    ds, ns = [], []
    for f in files:
        raw = reader(f)
        d, n = S.SOURCES[name](raw)
        d, n = _cap_per_class(d, n, per_file_caps, rng)
        ds.append(d), ns.append(n)
        print(f"  {os.path.basename(f)}: kept {len(d)} flows")
    d = pd.concat(ds, ignore_index=True)
    n = pd.concat(ns, ignore_index=True).fillna(0)
    d, n = _cap_per_class(d, n, caps, rng)
    ok = d["ts"].notna().to_numpy()
    return d[ok].reset_index(drop=True), n[ok].reset_index(drop=True)


def process(d: pd.DataFrame, native: pd.DataFrame, cloud: str) -> dict:
    d = d.copy()
    d["_row"] = np.arange(len(d))
    d = S.add_temporal_context(d)
    native = native.iloc[d["_row"].to_numpy()].reset_index(drop=True)
    Xc = S.build_canonical(d)
    Xn, native_names = S.native_matrix(native)
    return dict(cloud=cloud, Xc=Xc, Xn=Xn, y=d["label"].to_numpy(np.int64),
                ts=(d["ts"].astype("int64") // 10**6).to_numpy(), src=d["src_ip"].astype(str).to_numpy(),
                dst=d["dst_ip"].astype(str).to_numpy(),
                canon_names=S.canonical_feature_names(), native_names=native_names)


# --------------------------------------------------------------------------- #
# Graph windows                                                               #
# --------------------------------------------------------------------------- #
def make_windows(p: dict, window: int = 512) -> list[dict]:
    """Consecutive time windows of `window` flows -> one directed multigraph each.
    Nodes = endpoints (IP addresses), edges = flows (the objects we classify)."""
    order = np.argsort(p["ts"], kind="stable")
    wins = []
    for s in range(0, len(order) - window // 4, window):
        idx = order[s:s + window]
        ips, inv = np.unique(np.concatenate([p["src"][idx], p["dst"][idx]]), return_inverse=True)
        e = len(idx)
        ei = np.stack([inv[:e], inv[e:]])
        deg_out = np.bincount(ei[0], minlength=len(ips))
        deg_in = np.bincount(ei[1], minlength=len(ips))
        node_x = np.stack([np.log1p(deg_out), np.log1p(deg_in), np.ones(len(ips))], 1).astype(np.float32)
        wins.append(dict(xc=torch.from_numpy(p["Xc"][idx]), xn=torch.from_numpy(p["Xn"][idx]),
                         y=torch.from_numpy(p["y"][idx]), edge_index=torch.from_numpy(ei).long(),
                         node_x=torch.from_numpy(node_x), ts=torch.from_numpy(p["ts"][idx])))
    return wins


def partition_clients(wins: list[dict], n_clients: int, alpha: float, rng) -> list[list[int]]:
    """Non-IID split of a cloud's windows across its regions/tenants: each window's dominant
    class is distributed with a Dirichlet(alpha) prior over clients."""
    dom = np.array([int(torch.bincount(w["y"], minlength=len(S.CLASSES))[1:].argmax() + 1)
                    if (w["y"] > 0).any() else 0 for w in wins])
    parts = [[] for _ in range(n_clients)]
    for c in np.unique(dom):
        idx = rng.permutation(np.where(dom == c)[0])
        prop = rng.dirichlet([alpha] * n_clients)
        cuts = (np.cumsum(prop) * len(idx)).astype(int)[:-1]
        for k, chunk in enumerate(np.split(idx, cuts)):
            parts[k] += chunk.tolist()
    # make sure no client is empty
    for k in range(n_clients):
        if len(parts[k]) < 3:
            donor = int(np.argmax([len(p) for p in parts]))
            parts[k] += [parts[donor].pop() for _ in range(3)]
    return parts


def split_train_val_test(ids: list[int], rng, frac=(0.7, 0.1, 0.2)):
    ids = rng.permutation(ids)
    n = len(ids)
    n_te = max(1, int(round(frac[2] * n)))
    n_va = max(1, int(round(frac[1] * n)))
    a = n - n_te - n_va
    return ids[:a].tolist(), ids[a:a + n_va].tolist(), ids[a + n_va:].tolist()


def load_processed(proc_dir: str, names: list[str]) -> dict:
    out = {}
    for n in names:
        path = os.path.join(proc_dir, f"{n}.pt")
        if not os.path.exists(path):
            raise FileNotFoundError(f"{path} missing - run scripts/prepare_data.py first")
        out[n] = torch.load(path, weights_only=False)
    return out


def save_processed(proc_dir: str, name: str, p: dict, window: int):
    os.makedirs(proc_dir, exist_ok=True)
    wins = make_windows(p, window)
    torch.save(dict(cloud=p["cloud"], windows=wins, canon_names=p["canon_names"],
                    native_names=p["native_names"]), os.path.join(proc_dir, f"{name}.pt"))
    counts = np.bincount(p["y"], minlength=len(S.CLASSES)).tolist()
    meta = dict(name=name, cloud=p["cloud"], flows=int(len(p["y"])), windows=len(wins),
                canonical_dim=int(p["Xc"].shape[1]), native_dim=int(p["Xn"].shape[1]),
                class_counts=dict(zip(S.CLASSES, counts)))
    with open(os.path.join(proc_dir, f"{name}.json"), "w") as f:
        json.dump(meta, f, indent=1)
    return meta
