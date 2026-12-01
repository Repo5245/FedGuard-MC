"""One experiment = one JSON record. Used by scripts/run_suite.py."""
from __future__ import annotations

import copy
import json
import os
import random
import time

import numpy as np
import torch

from . import data as D
from .drift import filter_window, run_drift_scenario
from .fl import (Client, load_client_state, local_train, predict, run_centralised, run_federated, run_local_only,
                 standardise)
from .metrics import energy_threshold, summarise
from .model import FedGuardNet, shared_state
from .schema import CLASS_ID, CLASSES


def set_seed(s):
    random.seed(s), np.random.seed(s), torch.manual_seed(s)


def build_clients(cfg, rng, exclude_class: int | None = None, holdout: tuple | None = None):
    """holdout = (cloud, class id): that class is removed from the training and validation data of every
    client in that one cloud only; the other clouds keep it (cross-cloud knowledge-transfer experiment)."""
    procs = D.load_processed(cfg["processed_dir"], cfg["datasets"])
    clients, native_dims, names = [], {}, {}
    cid = 0
    for ds, p in procs.items():
        cloud = D.CLOUD_OF.get(ds, ds)
        wins = p["windows"]
        native_dims[cloud] = wins[0]["xn"].shape[1]
        names[cloud] = (p["canon_names"], p["native_names"])
        parts = D.partition_clients(wins, cfg["clients_per_cloud"], cfg["dirichlet_alpha"], rng)
        for ids in parts:
            tr, va, te = D.split_train_val_test(ids, rng)
            tr, va, te = ([wins[i] for i in s] for s in (tr, va, te))
            if exclude_class is not None:      # class never seen during training (zero-day / future drift)
                tr = [filter_window(w, w["y"] != exclude_class) for w in tr]
                va = [filter_window(w, w["y"] != exclude_class) for w in va]
                tr, va = [w for w in tr if len(w["y"])], [w for w in va if len(w["y"])]
            if holdout is not None and cloud == holdout[0]:
                tr = [filter_window(w, w["y"] != holdout[1]) for w in tr]
                va = [filter_window(w, w["y"] != holdout[1]) for w in va]
                tr, va = [w for w in tr if len(w["y"])], [w for w in va if len(w["y"])]
            clients.append(Client(cid, cloud, tr, va, te))
            cid += 1
    standardise(clients)
    canon_dim = clients[0].train[0]["xc"].shape[1]
    return clients, canon_dim, native_dims, names


def assign_malicious(clients, n_mal, rng):
    by_cloud = {}
    for c in clients:
        by_cloud.setdefault(c.cloud, []).append(c)
    order = [rng.permutation(v).tolist() for v in by_cloud.values()]
    k = 0
    while k < n_mal:
        for lst in order:
            if k < n_mal and lst:
                lst.pop().malicious = True
                k += 1


def make_eval(unseen=None, thr_holder=None):
    def ev(model, g, clients):
        out = predict(model, g, clients, "test")
        if thr_holder is not None:
            thr_holder["thr"] = energy_threshold(predict(model, g, clients, "val"))
        return summarise(out, thr_holder["thr"] if thr_holder else None, unseen)
    return ev


@torch.no_grad()
def _val_macro_f1(model, c):
    from sklearn.metrics import f1_score
    model.eval()
    ys, ps = [], []
    for w in c.val:
        ys.append(w["y"]), ps.append(model(w, c.cloud).argmax(1))
    if not ys:
        return None
    y, p = torch.cat(ys).numpy(), torch.cat(ps).numpy()
    return float(f1_score(y, p, labels=sorted(set(y.tolist())), average="macro", zero_division=0))


def personalise(model, g, clients, cfg):
    """After federation each client fine-tunes the whole model on its own training data for up to
    `finetune_epochs` epochs and keeps the epoch (0 = no fine-tuning) with the best macro-F1 on its OWN
    validation data. The test data is never used for this choice. The result stays private to the client."""
    lr = cfg["lr"] * cfg.get("finetune_lr_scale", 0.5)
    for c in clients:
        load_client_state(model, g, c)
        best, best_f1 = copy.deepcopy(model.state_dict()), _val_macro_f1(model, c)
        if best_f1 is not None:
            for _ in range(cfg["finetune_epochs"]):
                local_train(model, c, 1, lr)
                f = _val_macro_f1(model, c)
                if f > best_f1:
                    best, best_f1 = copy.deepcopy(model.state_dict()), f
        c.private = best


def transfer_metrics(model, g, clients, cloud, cls, thr):
    """How well the held-out cloud detects the attack class it never had in its own training data."""
    from sklearn.metrics import f1_score
    tc = [c for c in clients if c.cloud == cloud]
    out = predict(model, g, tc, "test")
    y, p = out["y"], out["pred"]
    u = y == cls
    tp = int(((p == cls) & u).sum())
    prec, rec = tp / max(1, int((p == cls).sum())), tp / max(1, int(u.sum()))
    m = dict(n_flows=int(u.sum()), recall_exact=rec, f1_exact=2 * prec * rec / max(1e-9, prec + rec),
             detect_as_attack=float((p[u] > 0).mean()) if u.any() else float("nan"),
             target_macro_f1=float(f1_score(y, p, labels=sorted(set(y.tolist())), average="macro", zero_division=0)),
             target_fpr=float(((p > 0) & (y == 0)).sum() / max(1, (y == 0).sum())))
    if thr is not None and u.any():
        m["detect_incl_energy"] = float(((p[u] > 0) | (out["energy"][u] > thr)).mean())
    return m


def run(cfg: dict, log=print) -> dict:
    t0 = time.time()
    set_seed(cfg["seed"])
    rng = np.random.default_rng(cfg["seed"])
    unseen = CLASS_ID[cfg["zero_day"]] if cfg.get("zero_day") else None
    if cfg["method"] == "drift":
        unseen = CLASS_ID[cfg["new_class"]]
    holdout = None
    if cfg.get("holdout_dataset"):
        holdout = (D.CLOUD_OF.get(cfg["holdout_dataset"], cfg["holdout_dataset"]), CLASS_ID[cfg["holdout_class"]])
    clients, cdim, ndims, names = build_clients(cfg, rng, exclude_class=unseen, holdout=holdout)
    assign_malicious(clients, cfg.get("n_malicious", 0), rng)
    model = FedGuardNet(cdim, ndims, cfg["hidden"], cfg["arch"], cfg["schema_mode"],
                        private_head=cfg.get("private_head", False))
    rec = dict(config=cfg)
    thr = {"thr": None}
    g = {}
    if cfg["method"] == "local":
        run_local_only(model, clients, cfg)
        ev = make_eval(unseen, thr)
        rec["final"] = ev(model, {}, clients)
    elif cfg["method"] == "central":
        g = run_centralised(model, clients, cfg)
        for c in clients:
            c.private = {}
        rec["final"] = make_eval(unseen, thr)(model, g, clients)
    elif cfg["method"] == "fl":
        g, curve, comm, hist = run_federated(model, clients, cfg, rng, log, eval_fn=make_eval(unseen, thr))
        rec.update(final=curve[-1], curve=curve, comm=comm)
        if cfg.get("finetune_epochs"):
            personalise(model, g, clients, cfg)
            rec["final_before_finetune"] = curve[-1]
            rec["final"] = make_eval(unseen, thr)(model, g, clients)
        if hist:
            rec["trust_last"] = {str(k): v for k, v in hist[-1]["reputation"].items()}
            rec["malicious_ids"] = [c.cid for c in clients if c.malicious]
            rec["trust_history"] = [{str(k): round(v, 4) for k, v in h["reputation"].items()} for h in hist]
        if cfg.get("save_model"):
            os.makedirs(os.path.dirname(cfg["save_model"]), exist_ok=True)
            torch.save(dict(global_shared=g, private={c.cid: c.private for c in clients},
                            clouds={c.cid: c.cloud for c in clients}, cdim=cdim, ndims=ndims, names=names,
                            cfg=cfg, energy_thr=thr["thr"]), cfg["save_model"])
    elif cfg["method"] == "drift":
        rec.update(run_drift(cfg, model, clients, unseen, rng, log))
    if holdout is not None:
        rec["transfer"] = transfer_metrics(model, g, clients, *holdout, thr["thr"])
    rec["seconds"] = round(time.time() - t0, 1)
    return rec


def run_drift(cfg, model, clients, new_cls, rng, log):
    """Phase A: federated training without `new_class`. Phase B: traffic stream in which the new attack
    appears at step `drift_step`; compare static / periodic retraining / FedGuard (drift-triggered + replay)."""
    full_cfg = dict(cfg, aggregator="cata", attack="none")
    g0, _, _, _ = run_federated(model, clients, full_cfg, rng, log=lambda *a: None)
    priv0 = {c.cid: copy.deepcopy(c.private) for c in clients}
    T, t_drift = cfg["stream_steps"], cfg["drift_step"]
    streams = {}
    for c in clients:                     # stream = re-arrival of this client's own traffic incl. new class
        pool = [w for w in c.test]
        half = len(pool) // 2
        if half == 0:                     # tiny client: stream and evaluate on the same window
            stream_src = pool
        else:
            stream_src, c.test = pool[:half], pool[half:]
        old_only = [filter_window(w, w["y"] != new_cls) for w in stream_src]
        batches = []
        per = max(1, len(stream_src) // T)
        for t in range(T):
            src = stream_src if t >= t_drift else old_only
            b = [src[(t * per + i) % len(src)] for i in range(per)]
            batches.append([w for w in b if len(w["y"])])
        streams[c.cid] = batches

    def ev(model_, g_, cl):
        out = predict(model_, g_, cl, "test")
        m = summarise(out, None, None)
        y, p = out["y"], out["pred"]
        u = y == new_cls
        tp = ((p == new_cls) & u).sum()
        prec = tp / max(1, (p == new_cls).sum())
        rec_ = tp / max(1, u.sum())
        m["new_class_f1"] = float(2 * prec * rec_ / max(1e-9, prec + rec_))
        m["new_class_detect"] = float((p[u] > 0).mean()) if u.any() else float("nan")
        from sklearn.metrics import f1_score
        k = ~u
        labs = sorted(set(np.unique(y[k]).tolist()))
        m["old_macro_f1"] = float(f1_score(y[k], p[k], labels=labs, average="macro", zero_division=0))
        return m

    res = {}
    for strat in cfg.get("drift_strategies", ("static", "periodic", "fedguard")):
        for c in clients:
            c.private = copy.deepcopy(priv0[c.cid])
        _, tl, trig = run_drift_scenario(model, {k: v.clone() for k, v in g0.items()}, clients, streams, strat,
                                         cfg, rng, ev, log)
        res[strat] = dict(timeline=tl, triggers=trig)
    return {"drift": res}


def append_jsonl(path, rec):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "a") as f:
        f.write(json.dumps(rec, default=float) + "\n")
