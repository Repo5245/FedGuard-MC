"""FedGuard-MC federated client running inside one cloud (AWS, Azure or GCP).

It reads that cloud's *native* flow logs, harmonises them (C1), builds flow graphs (C2), trains
locally and sends ONLY the shared model part to the server. Raw logs and the native adapter never
leave the cloud.

    python deploy/client.py --provider aws   --logs data/live/aws/flows.txt   --schedule deploy/attack_schedule.csv \
                            --server COORDINATOR_IP:8080 --name aws-region1 --ca deploy/certs/ca.crt \
                            --save-detector models/aws_detector.pt
"""
import argparse
import os
import sys

import flwr as fl
import numpy as np
import pandas as pd
import torch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from fedguard import data as D, schema as S  # noqa: E402
from fedguard.fl import Client, local_train, predict, standardise  # noqa: E402
from fedguard.live import build_bundle, read_provider_logs, save_bundle  # noqa: E402
from fedguard.metrics import summarise  # noqa: E402
from fedguard.model import FedGuardNet  # noqa: E402

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from label_from_schedule import apply_schedule  # noqa: E402




class FedGuardClient(fl.client.NumPyClient):
    def __init__(self, c: Client, model: FedGuardNet, epochs=1, lr=2e-3):
        self.c, self.m, self.epochs, self.lr = c, model, epochs, lr
        self.keys = [k for k in model.state_dict() if model.is_shared(k)]

    def get_parameters(self, config):
        sd = self.m.state_dict()
        return [sd[k].cpu().numpy() for k in self.keys]

    def set_parameters(self, params):
        sd = self.m.state_dict()
        for k, v in zip(self.keys, params):
            sd[k] = torch.from_numpy(np.asarray(v))
        self.m.load_state_dict(sd)

    def fit(self, params, config):
        self.set_parameters(params)
        local_train(self.m, self.c, self.epochs, self.lr)     # adapter stays local
        out = self.get_parameters({})
        if ATTACK == "sign_flip":                              # DEMO ONLY: a poisoned participant
            out = [g - 5.0 * (o - g) for g, o in zip((np.asarray(p) for p in params), out)]
        return out, self.c.n_train, {"cloud": self.c.cloud, "client_name": NAME}

    def evaluate(self, params, config):
        self.set_parameters(params)
        out = predict(self.m, {k: v for k, v in self.m.state_dict().items() if self.m.is_shared(k)}, [self.c])
        m = summarise(out)
        n = int(len(out["y"]))
        res = {"macro_f1": m["macro_f1"], "fpr": m["fpr"], "client_name": NAME, "cloud": self.c.cloud}
        if (out["y"] > 0).any():                  # attack-F1 is undefined on a test set with no attacks
            res["attack_f1"] = m["binary_f1"]
        return 0.0, n, res


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--provider", choices=["aws", "azure", "gcp"], required=True)
    ap.add_argument("--logs", required=True, help="glob of exported flow-log files")
    ap.add_argument("--schedule", required=True, help="attack schedule CSV used for ground-truth labels")
    ap.add_argument("--server", required=True)
    ap.add_argument("--name", required=True)
    ap.add_argument("--ca", default=None)
    ap.add_argument("--window", type=int, default=256)
    ap.add_argument("--epochs", type=int, default=2, help="local epochs per federated round")
    ap.add_argument("--attack", choices=["none", "sign_flip"], default="none",
                    help="DEMO ONLY: make this client send poisoned updates, to show CATA excluding it")
    ap.add_argument("--shard", default="0/1",
                    help="K/N: use every N-th time window starting at K, so N clients can share one cloud's logs")
    ap.add_argument("--save-detector", default=None,
                    help="after training, save a detector bundle here for scripts/live_detect.py")
    a = ap.parse_args()
    NAME, ATTACK = a.name, a.attack
    d, native = read_provider_logs(a.provider, a.logs)
    d["label"] = apply_schedule(d, pd.read_csv(a.schedule))
    print(f"{len(d)} flows, label counts: {np.bincount(d['label'], minlength=len(S.CLASSES)).tolist()}")
    p = D.process(d, native, a.provider)
    wins = D.make_windows(p, a.window)
    k, n = (int(x) for x in a.shard.split("/"))
    wins = [w for i, w in enumerate(wins) if i % n == k]
    print(f"shard {k}/{n}: {len(wins)} windows")
    rng = np.random.default_rng(0)
    tr, va, te = D.split_train_val_test(list(range(len(wins))), rng)
    c = Client(0, a.provider, [wins[i] for i in tr], [wins[i] for i in va], [wins[i] for i in te])
    standardise([c])
    model = FedGuardNet(p["Xc"].shape[1], {a.provider: p["Xn"].shape[1]})
    ca = open(a.ca, "rb").read() if a.ca else None
    fl.client.start_client(server_address=a.server, client=FedGuardClient(c, model, epochs=a.epochs).to_client(),
                           root_certificates=ca, insecure=ca is None)
    if a.save_detector:                       # model now holds the final federated weights + local adapter
        save_bundle(build_bundle(model, c, a.provider, p["native_names"], a.window), a.save_detector)
        print("detector bundle saved to", a.save_detector)
