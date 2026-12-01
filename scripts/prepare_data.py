"""Raw benchmark CSVs -> harmonised, windowed graph tensors in data/processed/.

    python scripts/prepare_data.py                      # all datasets in configs/default.yaml
    python scripts/prepare_data.py --only cicids
"""
import argparse
import json
import os
import sys

import yaml

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from fedguard import data as D  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--config", default="configs/default.yaml")
ap.add_argument("--only", nargs="*")
a = ap.parse_args()
cfg = yaml.safe_load(open(a.config))
for name in a.only or cfg["datasets"]:
    print(f"[{name}] reading raw files ...")
    d, n = D.read_raw(name, os.path.join(cfg["raw_dir"], name), cfg["caps"])
    p = D.process(d, n, D.CLOUD_OF[name])
    meta = D.save_processed(cfg["processed_dir"], name, p, cfg["window"])
    print(json.dumps(meta, indent=1))
