"""Run a named experiment suite in parallel, resumable (already finished runs are skipped).

    python scripts/run_suite.py --suite main        # baselines vs FedGuard, no attack
    python scripts/run_suite.py --suite robust      # poisoning: label_flip / sign_flip / alie @ 20%, 33%
    python scripts/run_suite.py --suite ablation    # remove C1 / C2 / C3 one at a time
    python scripts/run_suite.py --suite zeroday     # leave-one-attack-family-out
    python scripts/run_suite.py --suite drift       # static vs periodic vs FedGuard continual adaptation
    python scripts/run_suite.py --suite drift_matched  # periodic retraining with an equal round budget
    python scripts/run_suite.py --suite personal    # local fine-tuning / private head after federation
    python scripts/run_suite.py --suite transfer    # one cloud lacks an attack class: does federation teach it?
    python scripts/run_suite.py --suite all
    python scripts/run_suite.py --suite main --dry  # just list the runs
"""
import argparse
import hashlib
import json
import os
import sys
import traceback
from multiprocessing import Pool

import yaml

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

OURS = dict(method="fl", aggregator="cata", arch="gnn", schema_mode="adapter")


def grid(suite, base):
    seeds = base["seeds"]
    runs = []

    def add(name, **kw):
        for s in seeds:
            runs.append(dict(base, suite=suite, name=name, seed=s, attack="none", n_malicious=0, **kw))

    if suite == "main":
        add("Centralised (upper bound)", method="central", aggregator="-", arch="gnn", schema_mode="adapter")
        add("Local-only (no collaboration)", method="local", aggregator="-", arch="gnn", schema_mode="adapter")
        add("Typical FL-IDS (union schema + MLP + FedAvg)", method="fl", aggregator="fedavg", arch="mlp",
            schema_mode="union")
        for agg in ["fedavg", "fedprox", "krum", "median", "trimmed_mean", "cosine_filter"]:
            add(f"{agg}", method="fl", aggregator=agg, arch="gnn", schema_mode="adapter")
        add("FedGuard-MC (ours)", **OURS)
    elif suite == "robust":
        n = base["clients_per_cloud"] * len(base["datasets"])
        for attack in ["label_flip", "sign_flip", "alie"]:
            for frac in [0.2, 0.33]:
                nm = max(1, round(frac * n))
                for agg in ["fedavg", "krum", "median", "trimmed_mean", "cosine_filter", "cata"]:
                    for s in seeds:
                        runs.append(dict(base, suite=suite, name=agg, seed=s, method="fl", aggregator=agg,
                                         arch="gnn", schema_mode="adapter", attack=attack, n_malicious=nm,
                                         mal_frac=frac))
    elif suite == "ablation":
        variants = {"FedGuard-MC (full)": {},
                    "- C1 (union schema)": dict(schema_mode="union"),
                    "- C1 (canonical only)": dict(schema_mode="canonical"),
                    "- C2 (MLP, no graph)": dict(arch="mlp"),
                    "- C3 (FedAvg)": dict(aggregator="fedavg")}
        n = base["clients_per_cloud"] * len(base["datasets"])
        for attack, nm in [("none", 0), ("alie", max(1, round(0.2 * n)))]:
            for name, ov in variants.items():
                for s in seeds:
                    runs.append(dict(base, suite=suite, name=name, seed=s, attack=attack, n_malicious=nm,
                                     **{**OURS, **ov}))
    elif suite == "zeroday":
        for cls in ["Recon", "BruteForce", "Malware"]:
            for arch in ["gnn", "mlp"]:
                for s in seeds:
                    runs.append(dict(base, suite=suite, name=f"{arch}", seed=s, zero_day=cls, attack="none",
                                     n_malicious=0, **{**OURS, "arch": arch}))
    elif suite == "personal":         # exp 1: personalisation on top of federation (no attack)
        add("FedGuard-MC + local fine-tuning", **OURS, finetune_epochs=5)
        add("FedGuard-MC + private head", **OURS, private_head=True)
        add("FedAvg + local fine-tuning", method="fl", aggregator="fedavg", arch="gnn", schema_mode="adapter",
            finetune_epochs=5)
    elif suite == "transfer":         # exp 2: one cloud lacks an attack class the other clouds have
        variants = {"Local-only (no collaboration)": dict(method="local", aggregator="-"),
                    "FedAvg": dict(aggregator="fedavg"),
                    "FedGuard-MC (ours)": {},
                    "FedGuard-MC + local fine-tuning": dict(finetune_epochs=5)}
        for ds, cls in [("cicids", "BruteForce"), ("unsw", "WebExploit"), ("toniot", "Malware")]:
            for name, ov in variants.items():
                for s in seeds:
                    runs.append(dict(base, suite=suite, name=name, seed=s, attack="none", n_malicious=0,
                                     holdout_dataset=ds, holdout_class=cls, **{**OURS, **ov}))
    elif suite == "drift":
        add("drift", method="drift", aggregator="cata", arch="gnn", schema_mode="adapter")
    elif suite == "drift_matched":     # periodic retraining with the same federated-round budget as FedGuard
        add("drift_matched", method="drift", aggregator="cata", arch="gnn", schema_mode="adapter",
            drift_strategies=["periodic_matched"])
    else:
        raise ValueError(suite)
    return runs


def key(cfg):
    k = {x: cfg.get(x) for x in ["suite", "name", "seed", "method", "aggregator", "arch", "schema_mode", "attack",
                                 "n_malicious", "zero_day", "rounds", "datasets", "processed_dir"]}
    if cfg.get("holdout_dataset"):    # only added when set, so keys of earlier suites do not change
        k["holdout"] = [cfg["holdout_dataset"], cfg["holdout_class"]]
    return hashlib.md5(json.dumps(k, sort_keys=True).encode()).hexdigest()[:12]


def worker(cfg):
    import torch
    torch.set_num_threads(1)
    from fedguard.experiment import append_jsonl, run
    tag = (f"{cfg['suite']}|{cfg['name']}|{cfg['attack']}|{cfg['n_malicious']}|{cfg.get('zero_day')}|"
           f"{cfg.get('holdout_dataset')}:{cfg.get('holdout_class')}|seed{cfg['seed']}")
    try:
        rec = run(cfg, log=lambda *a: None)
        rec["key"] = key(cfg)
        append_jsonl(os.path.join(cfg["results_dir"], f"{cfg['suite']}.jsonl"), rec)
        f = rec.get("final", {})
        return f"OK   {tag}  macroF1={f.get('macro_f1', float('nan')):.4f}  ({rec['seconds']}s)"
    except Exception:
        return f"FAIL {tag}\n{traceback.format_exc()}"


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default="configs/default.yaml")
    ap.add_argument("--suite", default="main")
    ap.add_argument("--dry", action="store_true")
    ap.add_argument("--workers", type=int)
    a = ap.parse_args()
    base = yaml.safe_load(open(a.config))
    suites = ["main", "robust", "ablation", "zeroday", "drift"] if a.suite == "all" else [a.suite]
    for suite in suites:
        runs = grid(suite, base)
        path = os.path.join(base["results_dir"], f"{suite}.jsonl")
        done = set()
        if os.path.exists(path):
            done = {json.loads(l).get("key") for l in open(path) if l.strip()}
        todo = [r for r in runs if key(r) not in done]
        print(f"== suite {suite}: {len(runs)} runs, {len(todo)} to do")
        if a.dry:
            for r in todo:
                print("  ", r["name"], r["attack"], r["n_malicious"], r.get("zero_day"), r["seed"])
            continue
        with Pool(a.workers or base.get("workers", 4)) as pool:
            for msg in pool.imap_unordered(worker, todo):
                print(msg, flush=True)
