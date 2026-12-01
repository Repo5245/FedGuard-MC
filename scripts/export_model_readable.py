"""Export the trained model (results/models/fedguard_mc.pt) to human-readable text files.

The .pt file only holds learned numbers (weights), never code - the code is in fedguard/*.py.
This script writes those numbers as plain text so they can be opened and inspected:

  <out>/README.txt                what each file is
  <out>/model_architecture.txt    layer-by-layer structure + parameter counts
  <out>/model_summary.json        config, input dimensions, energy threshold, per-tensor shape/stats
  <out>/weights/global/*.csv      weights shared by all clouds (the federated model)
  <out>/weights/<client>/*.csv    weights each client keeps private (its native-schema adapter)

usage: python scripts/export_model_readable.py [--model results/models/fedguard_mc.pt] [--out results/models/readable]
"""
import argparse
import json
import os
import sys

import numpy as np
import torch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from fedguard.model import FedGuardNet  # noqa: E402


def write_tensor_csv(path, t):
    a = t.detach().cpu().numpy()
    if a.ndim == 0:
        a = a.reshape(1, 1)
    elif a.ndim == 1:
        a = a.reshape(1, -1)
    elif a.ndim > 2:
        a = a.reshape(a.shape[0], -1)
    np.savetxt(path, a, delimiter=",", fmt="%.6g")


def stats(t):
    a = t.detach().cpu().float().numpy()
    return dict(shape=list(a.shape), n=int(a.size), mean=float(a.mean()), std=float(a.std()),
                min=float(a.min()), max=float(a.max()))


def dump_group(state, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    info = {}
    for name, t in state.items():
        if not torch.is_tensor(t):
            continue
        write_tensor_csv(os.path.join(out_dir, name.replace("/", "_") + ".csv"), t)
        info[name] = stats(t)
    return info


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="results/models/fedguard_mc.pt")
    ap.add_argument("--out", default="results/models/readable")
    a = ap.parse_args()

    ck = torch.load(a.model, weights_only=False)
    os.makedirs(a.out, exist_ok=True)
    cfg = ck["cfg"]

    # rebuild the network from the source code to print its structure
    model = FedGuardNet(ck["cdim"], ck["ndims"], hidden=cfg.get("hidden", 64), arch=cfg.get("arch", "gnn"),
                        schema_mode=cfg.get("schema_mode", "adapter"))
    with open(os.path.join(a.out, "model_architecture.txt"), "w") as f:
        f.write("FedGuard-MC network (defined in fedguard/model.py)\n\n")
        f.write(str(model) + "\n\nParameters:\n")
        total = 0
        for n, p in model.named_parameters():
            total += p.numel()
            shared = "shared (federated)" if model.is_shared(n) else "private (stays in its cloud)"
            f.write(f"  {n:60s} {str(list(p.shape)):16s} {p.numel():>8d}  {shared}\n")
        f.write(f"\nTotal parameters: {total}\n")

    summary = dict(config={k: v for k, v in cfg.items() if isinstance(v, (int, float, str, bool, list, type(None)))},
                   canonical_dim=ck["cdim"], native_dims=ck["ndims"], clouds=ck["clouds"],
                   energy_threshold=ck["energy_thr"], feature_names=ck["names"])
    summary["global_weights"] = dump_group(ck["global_shared"], os.path.join(a.out, "weights", "global"))
    summary["private_weights"] = {}
    for cid, st in ck["private"].items():
        summary["private_weights"][str(cid)] = dump_group(st, os.path.join(a.out, "weights", f"client_{cid}"))
    with open(os.path.join(a.out, "model_summary.json"), "w") as f:
        json.dump(summary, f, indent=1, default=str)

    with open(os.path.join(a.out, "README.txt"), "w") as f:
        f.write(__doc__.split("usage:")[0].strip() + "\n\n"
                "Each CSV is one weight tensor: a 2-D matrix is written row by row, a bias vector as one row.\n"
                "The program logic that uses these numbers is in fedguard/model.py (network), fedguard/fl.py\n"
                "(federated training + CATA aggregation) and fedguard/metrics.py (energy-based zero-day score).\n")
    n = sum(len(fs) for _, _, fs in os.walk(a.out))
    print(f"wrote {n} readable files to {a.out}/")


if __name__ == "__main__":
    main()
