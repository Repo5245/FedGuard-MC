"""Live detection: score new cloud flow logs with a trained FedGuard-MC model and raise alerts.

A *detector bundle* is everything one cloud needs to run detection on its own traffic:
the federated (shared) weights, that cloud's private adapter, its feature-scaling statistics,
the native feature names and the energy threshold for unknown (zero-day) traffic.
"""
from __future__ import annotations

import glob
import json
import os
import time
import urllib.request
import warnings
from collections import deque

import numpy as np
import pandas as pd
import torch

from . import data as D, schema as S
from scipy.stats import binomtest, ks_2samp

from .drift import EnergyDriftDetector
from .metrics import energy_threshold
from .model import FedGuardNet, energy

PROVIDERS = ("aws", "azure", "gcp")
DRIFT_EFFECT = 0.10     # live drift: unknown-traffic share must exceed its training level by 10 points
RANGE_MARGIN = 1.0      # standard deviations beyond the training min/max before a feature counts as out of range


# --------------------------------------------------------------------------- #
# Reading provider flow logs                                                  #
# --------------------------------------------------------------------------- #
def read_raw_items(provider: str, f: str) -> list:
    """The raw records of one log file, in file order: lines (AWS), `records` entries (Azure), log entries (GCP).
    Clouds only ever append to a log file, so the first n items of a grown file are the ones already read."""
    if provider == "aws":
        return [l.strip() for l in open(f)]
    if provider == "azure":
        return json.load(open(f)).get("records", [])
    if provider == "gcp":
        return [json.loads(l) for l in open(f) if l.strip()]
    raise ValueError(f"unknown provider {provider!r}, expected one of {PROVIDERS}")


def parse_raw_items(provider: str, items: list):
    return {"aws": S.from_aws_vpc_flow_logs, "azure": S.from_azure_vnet_flow_logs,
            "gcp": S.from_gcp_vpc_flow_logs}[provider](items)


def read_provider_files(provider: str, files: list[str]):
    return parse_raw_items(provider, [it for f in files for it in read_raw_items(provider, f)])


def read_provider_logs(provider: str, pattern: str):
    return read_provider_files(provider, sorted(glob.glob(pattern)))


# --------------------------------------------------------------------------- #
# Detector bundle                                                             #
# --------------------------------------------------------------------------- #
def build_bundle(model: FedGuardNet, client, provider: str, native_names: list[str], window: int) -> dict:
    """Package a trained client model for deployment (call after federated training)."""
    model.eval()
    val_out = _predict_windows(model, provider, client.val)
    rng = np.random.default_rng(0)
    # drift reference (C4, no labels): energies of the validation flows the model calls normal. Live batches are
    # compared on the same subset, so known attacks don't count as drift but unfamiliar "normal" traffic does.
    e = val_out["energy"][val_out["pred"] == 0]
    e = e if len(e) else val_out["energy"]
    ref = e if len(e) <= 5000 else rng.choice(e, 5000, replace=False)
    # per-feature range of the (standardised) canonical training features: a flow far outside it is "unknown"
    # even when the classifier is confident (energy scores can be over-confident on extreme inputs)
    xc = torch.cat([w["xc"] for w in client.train])
    normal = val_out["pred"] == 0
    thr = energy_threshold(val_out)
    ref_unknown = float((val_out["energy"][normal] > thr).mean()) if normal.any() else 0.05
    return dict(state=model.state_dict(), provider=provider, canon_dim=model.canon.in_features,
                z_min=xc.min(0).values.clone(), z_max=xc.max(0).values.clone(),
                native_dims={provider: len(native_names)}, native_names=native_names,
                norm={k: v.clone() for k, v in client.norm.items()}, window=window,
                energy_thr=thr, ref_unknown_rate=ref_unknown, hidden=model.canon.out_features,
                ref_energy=np.asarray(ref, dtype=np.float32), ref_alert_rate=float((val_out["pred"] > 0).mean()),
                arch=model.arch, schema_mode=model.schema_mode, created=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))


def save_bundle(bundle: dict, path: str):
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    torch.save(bundle, path)


def load_bundle(path: str) -> tuple[dict, FedGuardNet]:
    b = torch.load(path, weights_only=False)
    with warnings.catch_warnings():               # an empty native schema (e.g. AWS v2) gives a 0-width adapter
        warnings.simplefilter("ignore", UserWarning)
        m = FedGuardNet(b["canon_dim"], b["native_dims"], hidden=b["hidden"], arch=b["arch"],
                        schema_mode=b["schema_mode"])
    m.load_state_dict(b["state"])
    m.eval()
    return b, m


# --------------------------------------------------------------------------- #
# Scoring                                                                     #
# --------------------------------------------------------------------------- #
def _native_fixed(native: pd.DataFrame, names: list[str]) -> np.ndarray:
    """Same transform as schema.native_matrix, but with the column set fixed at training time."""
    X = native.reindex(columns=names).apply(pd.to_numeric, errors="coerce").astype(float)
    X = X.replace([np.inf, -np.inf], np.nan).fillna(0.0).to_numpy()
    return (np.sign(X) * np.log1p(np.abs(X))).astype(np.float32).reshape(len(native), len(names))


def _windows(p: dict, window: int):
    """Like data.make_windows but keeps every flow (the last window may be short) and returns row indices."""
    order = np.argsort(p["ts"], kind="stable")
    for s in range(0, len(order), window):
        idx = order[s:s + window]
        ips, inv = np.unique(np.concatenate([p["src"][idx], p["dst"][idx]]), return_inverse=True)
        e = len(idx)
        ei = np.stack([inv[:e], inv[e:]])
        deg_out = np.bincount(ei[0], minlength=len(ips))
        deg_in = np.bincount(ei[1], minlength=len(ips))
        node_x = np.stack([np.log1p(deg_out), np.log1p(deg_in), np.ones(len(ips))], 1).astype(np.float32)
        yield idx, dict(xc=torch.from_numpy(p["Xc"][idx]), xn=torch.from_numpy(p["Xn"][idx]),
                        edge_index=torch.from_numpy(ei).long(), node_x=torch.from_numpy(node_x))


@torch.no_grad()
def _predict_windows(model, cloud, windows):
    ys, es, ps = [], [], []
    for w in windows:
        lg = model(w, cloud)
        ys.append(w["y"]), es.append(energy(lg)), ps.append(lg.argmax(1))
    return dict(y=torch.cat(ys).numpy(), energy=torch.cat(es).numpy(), pred=torch.cat(ps).numpy())


@torch.no_grad()
def score_flows(bundle: dict, model: FedGuardNet, d: pd.DataFrame, native: pd.DataFrame) -> pd.DataFrame:
    """Return one row per flow: time, endpoints, predicted class, confidence, energy, alert flags."""
    if len(d) == 0:
        return pd.DataFrame()
    d = d.copy()
    d["_row"] = np.arange(len(d))
    d = S.add_temporal_context(d)
    native = native.iloc[d["_row"].to_numpy()].reset_index(drop=True)
    port = pd.to_numeric(d["dst_port"], errors="coerce").fillna(-1).astype(int).to_numpy()
    p = dict(Xc=S.build_canonical(d), Xn=_native_fixed(native, bundle["native_names"]),
             ts=d["ts"].astype("datetime64[ms]").astype("int64").to_numpy(), src=d["src_ip"].astype(str).to_numpy(),
             dst=d["dst_ip"].astype(str).to_numpy())
    n = bundle["norm"]
    p["Xc"] = ((torch.from_numpy(p["Xc"]) - n["mc"]) / n["sc"]).clamp(-10, 10).numpy()
    if p["Xn"].shape[1]:
        p["Xn"] = ((torch.from_numpy(p["Xn"]) - n["mn"]) / n["sn"]).clamp(-10, 10).numpy()
    rows = []
    for idx, w in _windows(p, bundle["window"]):
        lg = model(w, bundle["provider"])
        prob = lg.softmax(1)
        conf, pred = prob.max(1)
        e = energy(lg)
        rows.append(pd.DataFrame(dict(ts=p["ts"][idx], src_ip=p["src"][idx], dst_ip=p["dst"][idx],
                                      dst_port=port[idx], predicted=[S.CLASSES[i] for i in pred.tolist()],
                                      confidence=conf.numpy().round(4), energy=e.numpy().round(4))))
    out = pd.concat(rows, ignore_index=True)
    out["out_of_range"] = False
    if bundle.get("z_max") is not None:                                 # features well beyond anything trained on
        z = torch.from_numpy(p["Xc"])
        oor = ((z > bundle["z_max"] + RANGE_MARGIN) | (z < bundle["z_min"] - RANGE_MARGIN)).any(1).numpy()
        out["out_of_range"] = np.concatenate([oor[idx] for idx, _ in _windows(p, bundle["window"])])
    high_energy = out["energy"] > bundle["energy_thr"]
    out["novel"] = high_energy | out["out_of_range"]                    # unfamiliar traffic -> possible zero-day
    out["alert"] = (out["predicted"] != "Benign") | out["novel"]
    out["reason"] = np.where(out["predicted"] != "Benign", "known attack: " + out["predicted"],
                    np.where(out["out_of_range"], "unknown traffic (features outside training range)",
                    np.where(high_energy, "unknown traffic (energy above threshold)", "")))
    out["time_utc"] = pd.to_datetime(out["ts"], unit="ms").dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    return out.drop(columns="ts")


def summarise_alerts(alerts: pd.DataFrame) -> pd.DataFrame:
    """Group per-flow alerts into incidents: one row per (source, destination, reason)."""
    if alerts.empty:
        return alerts
    g = alerts.groupby(["src_ip", "dst_ip", "reason"])
    return g.agg(first_seen=("time_utc", "min"), last_seen=("time_utc", "max"), flows=("reason", "size"),
                 ports=("dst_port", lambda x: ",".join(map(str, sorted(set(x))[:10]))),
                 max_confidence=("confidence", "max")).reset_index().sort_values("flows", ascending=False)


# --------------------------------------------------------------------------- #
# Notification                                                                #
# --------------------------------------------------------------------------- #
def post_webhook(url: str, text: str, timeout=5) -> bool:
    """POST text to a Slack-compatible incoming webhook. Failures are logged, never fatal."""
    req = urllib.request.Request(url, data=json.dumps({"text": text}).encode(),
                                 headers={"Content-Type": "application/json"})
    try:
        urllib.request.urlopen(req, timeout=timeout).read()
        return True
    except Exception as ex:                                   # noqa: BLE001
        print(f"[warn] webhook failed: {ex}", flush=True)
        return False


def notify_webhook(url: str, incidents: pd.DataFrame, provider: str, timeout=5):
    lines = [f"*FedGuard-MC* ({provider}): {len(incidents)} incident(s)"]
    for _, r in incidents.head(10).iterrows():
        lines.append(f"- {r['reason']} | {r['src_ip']} -> {r['dst_ip']} | {r['flows']} flows | ports {r['ports']}")
    return post_webhook(url, "\n".join(lines), timeout)


# --------------------------------------------------------------------------- #
# Watch loop                                                                  #
# --------------------------------------------------------------------------- #
def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


class Watcher:
    """Polls a glob of flow-log files; each new or grown file is scored once and alerts are appended.

    Also (C4, live): runs the label-free energy drift test on every batch, and reloads the detector
    bundle automatically when a retrained one is saved over it.

    Files written to out_dir: alerts.jsonl, incidents_latest.csv, drift.jsonl, status.json, watch_state.json.
    """

    def __init__(self, bundle_path, pattern, out_dir, webhook=None, state_file=None, min_drift_flows=200,
                 drift_window=600, drift_confirm=2):
        self.bundle_path, self.pattern, self.out_dir, self.webhook = bundle_path, pattern, out_dir, webhook
        self.min_drift_flows = min_drift_flows
        self.drift_window, self.drift_confirm = drift_window, drift_confirm   # flows per test, checks per alarm
        self.recent = deque(maxlen=drift_window)
        self.recent_rate = deque(maxlen=drift_window)
        self.positives = 0
        self.pending = None                                   # flows waiting to fill a graph window
        os.makedirs(out_dir, exist_ok=True)
        self.state_file = state_file or os.path.join(out_dir, "watch_state.json")
        self.seen = json.load(open(self.state_file)) if os.path.exists(self.state_file) else {}
        sp = os.path.join(out_dir, "status.json")
        prev = json.load(open(sp)) if os.path.exists(sp) else {}
        self.stats = {k: prev.get(k, 0) for k in ("polls", "files_total", "flows_total", "alerts_total", "drift_alarms")}
        self.in_drift = False
        self._load_model()

    def _load_model(self):
        self.bundle, self.model = load_bundle(self.bundle_path)
        self.bundle_mtime = os.stat(self.bundle_path).st_mtime
        self.drift = None
        if self.bundle.get("ref_energy") is not None:
            self.drift = EnergyDriftDetector()
            self.drift.set_reference(np.asarray(self.bundle["ref_energy"]), float(self.bundle.get("ref_alert_rate", 0.0)))
        self.model_loaded_utc = _now()

    def _maybe_reload(self):
        try:
            m = os.stat(self.bundle_path).st_mtime
        except FileNotFoundError:
            return False
        if m != self.bundle_mtime:
            time.sleep(1)                                    # let the writer finish
            self._load_model()
            self.in_drift, self.positives = False, 0
            self.recent.clear(), self.recent_rate.clear()
            print(f"[{time.strftime('%H:%M:%S')}] retrained detector loaded (created {self.bundle.get('created')})",
                  flush=True)
            return True
        return False

    def _new_files(self):
        """Files that are new or changed since the last poll. watch_state.json stores "size:mtime|items read"."""
        out = []
        for f in sorted(glob.glob(self.pattern)):
            st = os.stat(f)
            sig = f"{st.st_size}:{int(st.st_mtime)}"
            if self.seen.get(f, "").split("|")[0] != sig:
                out.append((f, sig))
        return out

    def _read_new_items(self, new):
        """Raw items not scored before. Azure appends to its hourly blob, so a grown file must not be rescored from
        the start (that duplicated every alert of the hour on each poll); only the items after those already read
        are returned. A file that shrank was replaced and is read in full."""
        items, counts = [], {}
        for f, _ in new:
            its = read_raw_items(self.bundle["provider"], f)
            prev = self.seen.get(f, "")
            done = int(prev.split("|")[1]) if "|" in prev else 0
            if done > len(its):
                done = 0
            items += its[done:]
            counts[f] = len(its)
        return items, counts

    def _check_drift(self, scored: pd.DataFrame):
        """Live drift test (C4) over the last `drift_window` flows the model calls normal.

        Alarm: the share of those flows flagged as unknown traffic is more than `DRIFT_EFFECT` above its training
        level (binomial test, p < 0.001), in `drift_confirm` checks in a row. Known attacks are excluded by
        construction, so an attack in progress is not "drift"; traffic the model has never seen is.
        The KS statistic of their energies against the training reference is logged alongside for inspection.
        """
        if self.drift is None or not len(scored):
            return None
        normal = scored[scored["predicted"] == "Benign"]
        self.recent.extend(normal["energy"].to_numpy().tolist())
        self.recent_rate.extend(normal["novel"].astype(float).tolist())
        if len(self.recent) < min(self.drift_window, self.min_drift_flows):
            return None
        n = len(self.recent_rate)
        k = int(sum(self.recent_rate))
        ref = float(self.bundle.get("ref_unknown_rate", 0.05))
        p = float(binomtest(k, n, ref, alternative="greater").pvalue)
        share = k / n
        test = (p < 1e-3) and (share - ref > DRIFT_EFFECT)
        ks = ks_2samp(np.asarray(self.recent), self.drift.ref).statistic
        self.positives = self.positives + 1 if test else 0
        alarm = self.positives >= self.drift_confirm
        rec = dict(time_utc=_now(), flows=n, unknown_share=round(share, 4), ref_unknown_share=round(ref, 4),
                   p_value=p, ks_stat=round(float(ks), 4), test=bool(test), drift=bool(alarm))
        with open(os.path.join(self.out_dir, "drift.jsonl"), "a") as f:
            f.write(json.dumps(rec) + "\n")
        if alarm and not self.in_drift:
            self.stats["drift_alarms"] += 1
            if self.webhook:
                post_webhook(self.webhook, f"*FedGuard-MC* ({self.bundle['provider']}): traffic drift detected "
                                           f"({share:.0%} of normal-looking traffic is unfamiliar, expected "
                                           f"{ref:.0%}). Recommend federated retraining.")
        self.in_drift = bool(alarm)
        return rec

    def _write_status(self, last_drift=None):
        st = dict(provider=self.bundle["provider"], model_created=self.bundle.get("created"),
                  model_loaded_utc=self.model_loaded_utc, last_poll_utc=_now(), in_drift=self.in_drift,
                  watching=self.pattern, **self.stats)
        if last_drift is not None:
            st["last_drift_check"] = last_drift
        tmp = os.path.join(self.out_dir, "status.json.tmp")
        json.dump(st, open(tmp, "w"), indent=1)
        os.replace(tmp, os.path.join(self.out_dir, "status.json"))

    def _take_batch(self, d, native, flush):
        """Add new flows to the carry-over buffer and return the flows to score now: whole graph windows only
        (the model was trained on windows of `window` flows; a smaller graph has different host degrees and
        looks unfamiliar). The newest remainder waits for the next poll unless `flush`."""
        if self.pending is not None:
            d = pd.concat([self.pending[0], d], ignore_index=True)
            native = pd.concat([self.pending[1], native], ignore_index=True).fillna(0)
        order = np.argsort(pd.to_datetime(d["ts"]).to_numpy(), kind="stable")
        d, native = d.iloc[order].reset_index(drop=True), native.iloc[order].reset_index(drop=True)
        w = int(self.bundle["window"])
        n = len(d) if flush else (len(d) // w) * w
        self.pending = (d.iloc[n:].reset_index(drop=True), native.iloc[n:].reset_index(drop=True)) if n < len(d) else None
        return d.iloc[:n].reset_index(drop=True), native.iloc[:n].reset_index(drop=True)

    def poll_once(self, flush: bool = True) -> pd.DataFrame:
        """Score new files. flush=True (one-off use) scores every flow now; the service loop passes flush=False
        so flows short of a full window wait for the next poll (and are flushed once the folder goes quiet)."""
        self._maybe_reload()
        self.stats["polls"] += 1
        new = self._new_files()
        if not new and (self.pending is None or not flush):
            self._write_status()
            return pd.DataFrame()
        counts = {}
        items = []
        if new:
            items, counts = self._read_new_items(new)
        if items:
            d, native = parse_raw_items(self.bundle["provider"], items)
        elif self.pending is None or not flush:              # files only touched, nothing new in them
            for f, sig in new:
                self.seen[f] = f"{sig}|{counts[f]}"
            json.dump(self.seen, open(self.state_file, "w"), indent=1)
            self._write_status()
            return pd.DataFrame()
        else:
            d, native = pd.DataFrame(columns=self.pending[0].columns), pd.DataFrame(columns=self.pending[1].columns)
        d, native = self._take_batch(d, native, flush)
        scored = score_flows(self.bundle, self.model, d, native) if len(d) else pd.DataFrame()
        alerts = scored[scored["alert"]] if len(scored) else scored
        if len(alerts):
            with open(os.path.join(self.out_dir, "alerts.jsonl"), "a") as f:
                for rec in alerts.to_dict("records"):
                    f.write(json.dumps(rec, default=str) + "\n")
            incidents = summarise_alerts(alerts)
            incidents.to_csv(os.path.join(self.out_dir, "incidents_latest.csv"), index=False)
            if self.webhook:
                notify_webhook(self.webhook, incidents, self.bundle["provider"])
        drift_rec = self._check_drift(scored) if len(scored) else None
        for f, sig in new:
            self.seen[f] = f"{sig}|{counts[f]}"
        json.dump(self.seen, open(self.state_file, "w"), indent=1)
        self.stats["files_total"] += len(new)
        self.stats["flows_total"] += int(len(scored))
        self.stats["alerts_total"] += int(len(alerts))
        self._write_status(drift_rec)
        msg = f"[{time.strftime('%H:%M:%S')}] {len(new)} file(s), {len(scored)} flows scored, {len(alerts)} alerts"
        if drift_rec is not None:
            msg += (f", drift={'YES' if drift_rec['drift'] else 'no'} "
                    f"(unknown {drift_rec['unknown_share']:.1%} vs {drift_rec['ref_unknown_share']:.1%})")
        print(msg, flush=True)
        return alerts

    def run(self, interval: float = 30.0):
        print(f"watching {self.pattern} every {interval}s (provider={self.bundle['provider']}) -> {self.out_dir}",
              flush=True)
        quiet = 0
        while True:
            try:
                had_new = bool(self._new_files())
                quiet = 0 if had_new else quiet + 1
                self.poll_once(flush=quiet >= 2)          # flush a partial window once no new logs for 2 polls
            except Exception as ex:                           # noqa: BLE001 - keep the service alive
                print(f"[error] {type(ex).__name__}: {ex}", flush=True)
            time.sleep(interval)
