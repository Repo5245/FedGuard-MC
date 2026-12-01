"""C4 - label-free drift detection + drift-triggered federated continual adaptation with replay."""
from __future__ import annotations

import numpy as np
import torch
from scipy.stats import ks_2samp

from .fl import Client, load_client_state, local_train, make_aggregator
from .model import energy, flat, shared_state, unflat


def filter_window(w: dict, keep: torch.Tensor) -> dict:
    """Remove flows (edges) from a window graph; endpoints are kept."""
    out = {k: v for k, v in w.items()}
    for k in ("xc", "xn", "y", "ts"):
        out[k] = w[k][keep]
    out["edge_index"] = w["edge_index"][:, keep]
    return out


class ReservoirBuffer:
    """Uniform reservoir sample of past windows -> rehearsal against catastrophic forgetting."""

    def __init__(self, capacity: int, rng):
        self.cap, self.rng, self.items, self.seen = capacity, rng, [], 0

    def add(self, w):
        self.seen += 1
        if len(self.items) < self.cap:
            self.items.append(w)
        else:
            j = self.rng.integers(0, self.seen)
            if j < self.cap:
                self.items[j] = w


class EnergyDriftDetector:
    """Compares the distribution of energy scores (no labels needed) of incoming traffic with a
    reference window using a two-sample Kolmogorov-Smirnov test, plus a shift in alert rate."""

    def __init__(self, alpha=1e-3, min_effect=0.2):
        self.alpha, self.min_effect, self.ref = alpha, min_effect, None

    def set_reference(self, e: np.ndarray, alert_rate: float):
        self.ref, self.ref_rate = e, alert_rate

    def check(self, e: np.ndarray, alert_rate: float) -> tuple[bool, float, float]:
        res = ks_2samp(self.ref, e)
        drift = (res.pvalue < self.alpha and res.statistic > self.min_effect) and \
                (abs(alert_rate - self.ref_rate) > 0.05 or res.statistic > 2 * self.min_effect)
        return bool(drift), float(res.statistic), float(res.pvalue)


@torch.no_grad()
def _scores(model, g, client, windows):
    load_client_state(model, g, client)
    model.eval()
    lg = [model(w, client.cloud) for w in windows]
    e = torch.cat([energy(l) for l in lg]).numpy()
    rate = float(torch.cat([l.argmax(1) > 0 for l in lg]).float().mean())
    return e, rate


def adapt_rounds(model, g, clients, data_for, cfg, rounds):
    agg = make_aggregator(cfg["aggregator"])
    for _ in range(rounds):
        U = []
        for c in clients:
            wins = data_for(c)
            if not wins:
                continue
            load_client_state(model, g, c)
            local_train(model, c, cfg.get("adapt_epochs", 3), cfg["lr"], windows=wins)
            U.append(dict(vec=flat(shared_state(model)) - flat(g), n=sum(len(w["y"]) for w in wins),
                          cloud=c.cloud, cid=c.cid, malicious=False))
        if U:
            delta, _ = agg(U)
            g = unflat(flat(g) + delta, g)
    return g


def run_drift_scenario(model, g, clients: list[Client], streams: dict, strategy: str, cfg, rng, eval_fn, log=print):
    """streams[cid] = list of T batches (each a list of labelled windows) arriving over time.
    strategy: 'static' | 'periodic' (retrain every step on newest data, no replay, 1 round/step) |
    'periodic_matched' (same, but adapt_rounds rounds/step = same round budget as fedguard) | 'fedguard'."""
    T = len(next(iter(streams.values())))
    buffers = {c.cid: ReservoirBuffer(cfg.get("replay_capacity", 40), rng) for c in clients}
    for c in clients:
        for w in c.train:
            buffers[c.cid].add(w)
    dets = {}
    for c in clients:
        dets[c.cid] = EnergyDriftDetector()
        e, rate = _scores(model, g, c, c.val)
        dets[c.cid].set_reference(e, rate)
    timeline, comm_rounds, triggers = [], 0, []
    for t in range(T):
        flagged = []
        for c in clients:
            e, rate = _scores(model, g, c, streams[c.cid][t])
            drift, stat, p = dets[c.cid].check(e, rate)
            if drift:
                flagged.append(c)
        if strategy == "periodic":
            g = adapt_rounds(model, g, clients, lambda c: streams[c.cid][t], cfg, 1)
            comm_rounds += 1
        elif strategy == "periodic_matched":
            k = cfg.get("adapt_rounds", 3)
            g = adapt_rounds(model, g, clients, lambda c: streams[c.cid][t], cfg, k)
            comm_rounds += k
        elif strategy == "fedguard" and flagged:
            fl_ids = {c.cid for c in flagged}
            k = cfg.get("adapt_rounds", 3)

            def data_for(c):
                # newest traffic + rehearsal of past traffic (replay prevents catastrophic forgetting).
                # The drift alarm decides WHEN the federation adapts; every client then contributes.
                old = [buffers[c.cid].items[i] for i in rng.choice(len(buffers[c.cid].items),
                       min(len(buffers[c.cid].items), 2 * len(streams[c.cid][t])), replace=False)]
                return streams[c.cid][t] + old
            g = adapt_rounds(model, g, clients, data_for, cfg, k)
            comm_rounds += k
            triggers.append(dict(step=t, clients=sorted(fl_ids)))
            for c in flagged:                                   # new normal -> new reference
                e, rate = _scores(model, g, c, streams[c.cid][t])
                dets[c.cid].set_reference(e, rate)
        for c in clients:
            for w in streams[c.cid][t]:
                buffers[c.cid].add(w)
        m = eval_fn(model, g, clients)
        m.update(step=t, n_flagged=len(flagged), comm_rounds=comm_rounds)
        timeline.append(m)
        log(f"    [{strategy}] step {t}: flagged={len(flagged)} newF1={m.get('new_class_f1', float('nan')):.3f} "
            f"oldF1={m.get('old_macro_f1', float('nan')):.3f} comm={comm_rounds}")
    return g, timeline, triggers
