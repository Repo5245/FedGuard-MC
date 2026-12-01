"""Train the full FedGuard-MC model once and save it for the dashboard's alert explorer.

    python scripts/train_demo_model.py [--config configs/default.yaml]
"""
import argparse
import os
import sys

import yaml

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from fedguard.experiment import run  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--config", default="configs/default.yaml")
ap.add_argument("--attack", default="alie", help="poisoning active during the demo run (none|label_flip|sign_flip|alie)")
ap.add_argument("--n-malicious", type=int, default=3)
a = ap.parse_args()
cfg = yaml.safe_load(open(a.config))
out = os.path.join(cfg["results_dir"], "models", "fedguard_mc.pt")
cfg.update(method="fl", aggregator="cata", arch="gnn", schema_mode="adapter", seed=cfg["seeds"][0],
           attack=a.attack, n_malicious=a.n_malicious, save_model=out, suite="demo", name="demo")
rec = run(cfg)
print("final:", {k: v for k, v in rec["final"].items() if isinstance(v, float)})
print("saved", out)
