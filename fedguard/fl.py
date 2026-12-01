"""Federated training across clouds: clients, poisoning attacks, baseline aggregators
and C3 - Cloud-Aware Trust Aggregation (CATA)."""
from __future__ import annotations

import copy
from dataclasses import dataclass, field

import numpy as np
import torch
import torch.nn.functional as F

from .model import FedGuardNet, energy, flat, shared_state, unflat
from .schema import CLASSES

K = len(CLASSES)


# --------------------------------------------------------------------------- #
# Client                                                                      #
# --------------------------------------------------------------------------- #
@dataclass
class Client:
    cid: int
    cloud: str
    train: list
    val: list
    test: list
    malicious: bool = False
    private: dict = field(default_factory=dict)   # params that never leave the cloud (adapter)
    replay: list = field(default_factory=list)     # C4 replay buffer

    @property
    def n_train(self):
        return int(sum(len(w["y"]) for w in self.train))

    def class_weights(self, windows=None):
        y = torch.cat([w["y"] for w in (windows or self.train)])
        cnt = torch.bincount(y, minlength=K).float()
        w = torch.where(cnt > 0, (cnt.sum() / (K * cnt.clamp(min=1))) ** 0.5, torch.ones(K))
        return w.clamp(0.2, 10.0)


def standardise(clients: list[Client]):
    """Each client z-scores its own features with its own training statistics (no data sharing)."""
    for c in clients:
        xc = torch.cat([w["xc"] for w in c.train])
        xn = torch.cat([w["xn"] for w in c.train])
        mc, sc = xc.mean(0), xc.std(0).clamp(min=1e-3)
        mn, sn = xn.mean(0), xn.std(0).clamp(min=1e-3)
        c.norm = dict(mc=mc, sc=sc, mn=mn, sn=sn)          # kept so a deployed detector scales new traffic the same way
        for split in (c.train, c.val, c.test):
            for i, w in enumerate(split):
                w = dict(w)
                w["xc"] = ((w["xc"] - mc) / sc).clamp(-10, 10)
                w["xn"] = ((w["xn"] - mn) / sn).clamp(-10, 10)
                split[i] = w


def load_client_state(model: FedGuardNet, global_shared: dict, client: Client):
    sd = model.state_dict()
    sd.update(global_shared)
    sd.update(client.private)
    model.load_state_dict(sd)


def local_train(model: FedGuardNet, client: Client, epochs: int, lr: float, prox_mu: float = 0.0,
                label_flip: bool = False, windows=None, global_shared=None):
    model.train()
    opt = torch.optim.Adam(model.parameters(), lr=lr, weight_decay=1e-5)
    wins = windows if windows is not None else client.train
    cw = client.class_weights(wins)
    g_ref = None
    if prox_mu > 0 and global_shared is not None:
        g_ref = {k: v.clone() for k, v in global_shared.items()}
    for _ in range(epochs):
        for i in np.random.permutation(len(wins)):
            w = wins[i]
            y = torch.zeros_like(w["y"]) if label_flip else w["y"]
            logits = model(w, client.cloud)
            loss = F.cross_entropy(logits, y, weight=cw)
            if g_ref is not None:
                params = dict(model.named_parameters())
                loss = loss + prox_mu / 2 * sum(((params[k] - g_ref[k]) ** 2).sum() for k in g_ref if k in params)
            opt.zero_grad()
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 5.0)
            opt.step()
    client.private = {k: v.detach().clone() for k, v in model.state_dict().items() if not model.is_shared(k)}


# --------------------------------------------------------------------------- #
# Model-poisoning transforms (applied by malicious clients to their update)   #
# --------------------------------------------------------------------------- #
def poison_updates(updates: list[dict], attack: str, rng, scale: float = 5.0):
    mal = [u for u in updates if u["malicious"]]
    if not mal or attack in ("none", "label_flip"):
        return
    if attack == "sign_flip":
        for u in mal:
            u["vec"] = -scale * u["vec"]
    elif attack == "gaussian":
        for u in mal:
            u["vec"] = torch.randn_like(u["vec"]) * u["vec"].norm() / np.sqrt(u["vec"].numel()) * scale
    elif attack == "alie":       # "A Little Is Enough" (Baruch et al., NeurIPS 2019) - stealthy, colluding,
        V = torch.stack([u["vec"] for u in updates])   # omniscient: knows mean/std of all genuine updates
        mu, sd = V.mean(0), V.std(0, unbiased=False)
        for u in mal:
            u["vec"] = mu - 1.5 * sd
    else:
        raise ValueError(attack)


# --------------------------------------------------------------------------- #
# Aggregators                                                                 #
# --------------------------------------------------------------------------- #
def agg_fedavg(U, **_):
    n = torch.tensor([u["n"] for u in U], dtype=torch.float)
    w = n / n.sum()
    return sum(wi * u["vec"] for wi, u in zip(w, U)), {"weights": w.tolist()}


def agg_median(U, **_):
    return torch.stack([u["vec"] for u in U]).median(0).values, {}


def agg_trimmed_mean(U, beta=0.2, **_):
    V = torch.stack([u["vec"] for u in U]).sort(0).values
    k = int(np.floor(beta * len(U)))
    return V[k:len(U) - k].mean(0), {}


def agg_krum(U, f=None, multi=False, **_):
    V = torch.stack([u["vec"] for u in U])
    n = len(U)
    f = f if f is not None else max(1, n // 4)
    D = torch.cdist(V, V) ** 2
    m = max(1, n - f - 2)
    scores = torch.stack([D[i][torch.arange(n) != i].sort().values[:m].sum() for i in range(n)])
    if multi:
        sel = scores.argsort()[: n - f]
        return V[sel].mean(0), {"selected": sel.tolist()}
    i = int(scores.argmin())
    return V[i], {"selected": [i]}


def agg_cosine_filter(U, thr=0.0, **_):
    """Cosine-similarity defence (a common FL-IDS filter): keep clients whose update has cosine similarity > thr to the mean update."""
    V = torch.stack([u["vec"] for u in U])
    ref = V.mean(0)
    cos = F.cosine_similarity(V, ref[None], dim=1)
    keep = cos > thr
    if keep.sum() == 0:
        keep = cos >= cos.max()
    n = torch.tensor([u["n"] for u in U], dtype=torch.float) * keep
    return (V * (n / n.sum())[:, None]).sum(0), {"kept": keep.tolist(), "cos": cos.tolist()}


class CATA:
    """C3 - Cloud-Aware Trust Aggregation (ours).

    1. Group updates by cloud provider (the server knows which cloud a client lives in). Clouds differ
       a lot (non-IID), so outliers are judged *inside* each cloud, never against other clouds -
       this is what breaks Krum / cosine filtering on heterogeneous multi-cloud data.
    2. Inside a cloud: clip every update to the cloud's median norm, measure its distance to the
       cloud's coordinate-wise median, convert it to a robust z-score (median/MAD), and penalise
       updates that point away from the median direction.
    3. Keep a reputation per client (EMA of past instantaneous trust) so that a stealthy attacker
       cannot reset its trust each round; clients below `drop` reputation are excluded.
    4. Cloud aggregate = trust-and-size weighted mean; global = mean of cloud aggregates weighted by
       their trusted data volume.
    """

    def __init__(self, ema=0.7, drop=0.3, z_tau=2.0):
        self.rep, self.ema, self.drop, self.z_tau = {}, ema, drop, z_tau
        self.history = []

    def __call__(self, U, **_):
        clouds = sorted({u["cloud"] for u in U})
        cloud_vecs, cloud_mass, info = [], [], {"trust": {}, "reputation": {}}
        global_med = torch.stack([u["vec"] for u in U]).median(0).values
        for c in clouds:
            G = [u for u in U if u["cloud"] == c]
            V = torch.stack([u["vec"] for u in G])
            norms = V.norm(dim=1)
            V = V * (norms.median() / norms.clamp(min=1e-12)).clamp(max=1.0)[:, None]
            if len(G) < 3:
                # One or two peers cannot give a spread estimate (with two, the median sits exactly between
                # them and the MAD is ~0, so an honest client would look like an outlier at random). Fall back
                # to the direction test against the median of ALL updates, which still catches sign flips.
                s = (F.cosine_similarity(V, global_med[None], dim=1) > 0).float()
            else:
                med = V.median(0).values
                dist = (V - med).norm(dim=1)
                mad = (dist - dist.median()).abs().median() * 1.4826 + 1e-8
                z = (dist - dist.median()) / mad
                s = torch.exp(-F.relu(z - 1.0) ** 2 / (2 * self.z_tau ** 2))
                cos = F.cosine_similarity(V, med[None], dim=1)
                s = s * (cos > 0).float()
            ws = []
            for u, si in zip(G, s.tolist()):
                r = self.ema * self.rep.get(u["cid"], 1.0) + (1 - self.ema) * si
                self.rep[u["cid"]] = r
                info["trust"][u["cid"]], info["reputation"][u["cid"]] = si, r
                ws.append(0.0 if r < self.drop else r * si * u["n"])
            ws = torch.tensor(ws)
            if ws.sum() <= 0:                         # whole cloud distrusted this round -> skip it
                continue
            cloud_vecs.append((V * (ws / ws.sum())[:, None]).sum(0))
            cloud_mass.append(float(sum(w for w in ws.tolist() if w > 0)))
        m = torch.tensor(cloud_mass)
        m = m / m.sum()
        self.history.append(info)
        return sum(mi * v for mi, v in zip(m, cloud_vecs)), info


AGGREGATORS = {"fedavg": agg_fedavg, "fedprox": agg_fedavg, "median": agg_median,
               "trimmed_mean": agg_trimmed_mean, "krum": agg_krum,
               "multikrum": lambda U, **k: agg_krum(U, multi=True, **k),
               "cosine_filter": agg_cosine_filter}


def make_aggregator(name):
    return CATA() if name == "cata" else AGGREGATORS[name]


# --------------------------------------------------------------------------- #
# Evaluation                                                                  #
# --------------------------------------------------------------------------- #
@torch.no_grad()
def predict(model, global_shared, clients, split="test"):
    model.eval()
    ys, ps, probs, es, clouds = [], [], [], [], []
    for c in clients:
        load_client_state(model, global_shared, c)
        for w in getattr(c, split) if isinstance(split, str) else split[c.cid]:
            lg = model(w, c.cloud)
            ys.append(w["y"]), ps.append(lg.argmax(1)), probs.append(lg.softmax(1))
            es.append(energy(lg))
            clouds += [c.cloud] * len(w["y"])
    return dict(y=torch.cat(ys).numpy(), pred=torch.cat(ps).numpy(), prob=torch.cat(probs).numpy(),
                energy=torch.cat(es).numpy(), cloud=np.array(clouds))


# --------------------------------------------------------------------------- #
# Federated simulation                                                        #
# --------------------------------------------------------------------------- #
def run_federated(model, clients, cfg, rng, log=print, eval_fn=None):
    """cfg keys: rounds, local_epochs, lr, aggregator, attack, prox_mu, eval_every"""
    agg = make_aggregator(cfg["aggregator"])
    g = shared_state(model)
    for c in clients:                                       # every client starts from the same init
        c.private = {k: v.clone() for k, v in model.state_dict().items() if not model.is_shared(k)}
    curve, n_params = [], int(flat(g).numel())
    for r in range(1, cfg["rounds"] + 1):
        U = []
        for c in clients:
            load_client_state(model, g, c)
            local_train(model, c, cfg["local_epochs"], cfg["lr"],
                        prox_mu=cfg.get("prox_mu", 0.0) if cfg["aggregator"] == "fedprox" else 0.0,
                        label_flip=c.malicious and cfg["attack"] == "label_flip", global_shared=g)
            new = shared_state(model)
            U.append(dict(vec=flat(new) - flat(g), n=c.n_train, cloud=c.cloud, cid=c.cid, malicious=c.malicious))
        poison_updates(U, cfg["attack"], rng)
        delta, info = agg(U)
        g = unflat(flat(g) + delta, g)
        if eval_fn is not None and (r % cfg.get("eval_every", 5) == 0 or r == cfg["rounds"]):
            m = eval_fn(model, g, clients)
            curve.append(dict(round=r, **m))
            log(f"    round {r:3d}  macroF1={m['macro_f1']:.4f}  attackF1={m['binary_f1']:.4f}")
    comm = dict(params_shared=n_params, bytes_per_round=n_params * 4 * 2 * len(clients),
                bytes_total=n_params * 4 * 2 * len(clients) * cfg["rounds"])
    return g, curve, comm, getattr(agg, "history", None)


def run_local_only(model, clients, cfg):
    """Each client trains alone (no collaboration). Afterwards each client's whole model is private."""
    init = copy.deepcopy(model.state_dict())
    for c in clients:
        model.load_state_dict(init)
        local_train(model, c, cfg["rounds"] * cfg["local_epochs"], cfg["lr"])
        c.private = copy.deepcopy(model.state_dict())


def run_centralised(model, clients, cfg):
    """Upper bound: all clouds pool their raw data in one place (privacy-violating)."""
    pooled = [(c, w) for c in clients for w in c.train]
    opt = torch.optim.Adam(model.parameters(), lr=cfg["lr"], weight_decay=1e-5)
    cw = torch.ones(K)
    y = torch.cat([w["y"] for _, w in pooled])
    cnt = torch.bincount(y, minlength=K).float()
    cw = torch.where(cnt > 0, (cnt.sum() / (K * cnt.clamp(min=1))) ** 0.5, cw).clamp(0.2, 10)
    model.train()
    epochs = max(1, cfg["rounds"] * cfg["local_epochs"] // 3)
    for _ in range(epochs):
        for i in np.random.permutation(len(pooled)):
            c, w = pooled[i]
            loss = F.cross_entropy(model(w, c.cloud), w["y"], weight=cw)
            opt.zero_grad()
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 5.0)
            opt.step()
    return model.state_dict()
