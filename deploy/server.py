"""FedGuard-MC federation server for the real multi-cloud deployment (Flower, gRPC + TLS).

Run it on the coordinator VM (any one cloud):
    python deploy/server.py --rounds 25 --min-clients 3 --certs deploy/certs
"""
import argparse
import json
import os
import time
import sys
from pathlib import Path

import flwr as fl
import numpy as np
import torch
from flwr.common import FitIns, ndarrays_to_parameters, parameters_to_ndarrays

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from fedguard.fl import CATA  # noqa: E402


class CATAStrategy(fl.server.strategy.FedAvg):
    """Flower strategy that aggregates the *shared* part of the model with Cloud-Aware Trust Aggregation."""

    def __init__(self, log_dir=None, total_rounds=None, **kw):
        super().__init__(**kw)
        self.cata, self.global_nd, self.log = CATA(), None, []
        self.log_dir, self.total_rounds = log_dir, total_rounds
        if log_dir:
            os.makedirs(log_dir, exist_ok=True)
            open(os.path.join(log_dir, "rounds.jsonl"), "w").close()     # one file per federation run
            self._status(round=0, state="waiting for clients")

    # ---- live log read by the dashboard's "Live federation" tab ------------ #
    def _append(self, rec):
        if self.log_dir:
            rec = dict(time_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), **rec)
            with open(os.path.join(self.log_dir, "rounds.jsonl"), "a") as f:
                f.write(json.dumps(rec) + "\n")

    def _status(self, **kw):
        if self.log_dir:
            st = dict(updated_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), total_rounds=self.total_rounds, **kw)
            tmp = os.path.join(self.log_dir, "status.json.tmp")
            json.dump(st, open(tmp, "w"), indent=1)
            os.replace(tmp, os.path.join(self.log_dir, "status.json"))

    def configure_fit(self, server_round, parameters, client_manager):
        self.global_nd = parameters_to_ndarrays(parameters)
        cfg = {"round": server_round}
        clients = client_manager.sample(num_clients=max(self.min_fit_clients, client_manager.num_available()),
                                        min_num_clients=self.min_fit_clients)
        return [(c, FitIns(parameters, cfg)) for c in clients]

    def aggregate_fit(self, server_round, results, failures):
        if not results:
            return None, {}
        g = torch.cat([torch.from_numpy(a).flatten().float() for a in self.global_nd])
        U = []
        for proxy, res in results:
            nd = parameters_to_ndarrays(res.parameters)
            v = torch.cat([torch.from_numpy(a).flatten().float() for a in nd])
            U.append(dict(vec=v - g, n=res.num_examples, cloud=res.metrics.get("cloud", "unknown"),
                          cid=res.metrics.get("client_name", proxy.cid), malicious=False))
        delta, info = self.cata(U)
        new = g + delta
        out, i = [], 0
        for a in self.global_nd:
            out.append(new[i:i + a.size].numpy().reshape(a.shape).astype(a.dtype))
            i += a.size
        rep = {str(k): round(float(v), 3) for k, v in info["reputation"].items()}
        print(f"[round {server_round}] reputation: {rep}", flush=True)
        self.log.append(rep)
        clouds = {str(u["cid"]): u["cloud"] for u in U}
        self._append(dict(round=server_round, phase="fit", reputation=rep,
                          trust={str(k): round(float(v), 3) for k, v in info["trust"].items()},
                          cloud=clouds, excluded=[k for k, v in rep.items() if v < self.cata.drop]))
        self._status(round=server_round, state="training", clients=len(U))
        return ndarrays_to_parameters(out), {"min_reputation": float(min(rep.values()))}


    def aggregate_evaluate(self, server_round, results, failures):
        loss, metrics = super().aggregate_evaluate(server_round, results, failures)
        per_client = {}
        for _, res in results:
            m = dict(res.metrics)
            per_client[str(m.pop("client_name", "?"))] = {k: round(float(v), 4) for k, v in m.items()
                                                       if isinstance(v, (int, float))}
        self._append(dict(round=server_round, phase="eval", metrics={k: round(float(v), 4) for k, v in metrics.items()},
                          per_client=per_client))
        done = self.total_rounds is not None and server_round >= self.total_rounds
        self._status(round=server_round, state="finished" if done else "training", clients=len(results))
        return loss, metrics


def weighted(metrics):
    """Example-weighted mean of each numeric metric over the clients that reported it."""
    keys = {k for _, m in metrics for k, v in m.items() if isinstance(v, (int, float)) and k not in ("cloud", "client_name")}
    out = {}
    for k in keys:
        pairs = [(n, m[k]) for n, m in metrics if isinstance(m.get(k), (int, float))]
        out[k] = sum(n * v for n, v in pairs) / max(1, sum(n for n, _ in pairs))
    return out

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--address", default="0.0.0.0:8080")
    ap.add_argument("--rounds", type=int, default=25)
    ap.add_argument("--min-clients", type=int, default=3)
    ap.add_argument("--certs", default=None, help="dir with ca.crt server.pem server.key (TLS)")
    ap.add_argument("--log-dir", default="federation", help="per-round log for the dashboard (Live federation tab)")
    a = ap.parse_args()
    strategy = CATAStrategy(log_dir=a.log_dir, total_rounds=a.rounds,min_fit_clients=a.min_clients, min_available_clients=a.min_clients,
                            min_evaluate_clients=a.min_clients, fit_metrics_aggregation_fn=weighted,
                            evaluate_metrics_aggregation_fn=weighted)
    certs = None
    if a.certs:
        d = Path(a.certs)
        certs = ((d / "ca.crt").read_bytes(), (d / "server.pem").read_bytes(), (d / "server.key").read_bytes())
    hist = fl.server.start_server(server_address=a.address, strategy=strategy,
                                  config=fl.server.ServerConfig(num_rounds=a.rounds), certificates=certs)
    np.save("server_reputation_log.npy", np.array(strategy.log, dtype=object), allow_pickle=True)
    print(hist)
