"""End-to-end: AWS flow logs -> train a small detector -> bundle -> live watcher -> alerts."""
import json

import numpy as np
import pandas as pd

from fedguard import data as D, schema as S
from fedguard.fl import Client, local_train, standardise
from fedguard.live import Watcher, build_bundle, save_bundle, summarise_alerts
from fedguard.model import FedGuardNet

ATTACKER, VICTIM = "203.0.113.10", "10.0.1.5"


def _write_aws_log(path, seed, n=3000, t0=1764150000):
    rng = np.random.default_rng(seed)
    hosts = [f"10.0.1.{i}" for i in range(10, 30)]
    lines = ["version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status"]
    labels = []
    for i in range(n):
        t = t0 + i // 3
        if rng.random() < 0.2:                                       # port scan: many ports, tiny flows
            src, dst, port, pk, by = ATTACKER, VICTIM, int(rng.integers(1, 1024)), 1, 44
            labels.append(1)
        else:
            src, dst = str(rng.choice(hosts)), VICTIM
            port, pk, by = int(rng.choice([443, 53, 5432])), int(rng.integers(5, 200)), int(rng.lognormal(9, 1))
            labels.append(0)
        lines.append(f"2 1 eni-1 {src} {dst} {rng.integers(1024, 65535)} {port} 6 {pk} {by} {t} {t + 1} ACCEPT OK")
    path.write_text("\n".join(lines) + "\n")
    return lines


def _train_bundle(tmp_path):
    log = tmp_path / "train.txt"
    _write_aws_log(log, seed=0)
    d, native = S.from_aws_vpc_flow_logs(log.read_text().splitlines())
    d["label"] = np.where(d["src_ip"] == ATTACKER, S.CLASSES.index("Recon"), 0)
    p = D.process(d, native, "aws")
    wins = D.make_windows(p, 256)
    tr, va, te = D.split_train_val_test(list(range(len(wins))), np.random.default_rng(0))
    c = Client(0, "aws", [wins[i] for i in tr], [wins[i] for i in va], [wins[i] for i in te])
    standardise([c])
    m = FedGuardNet(p["Xc"].shape[1], {"aws": p["Xn"].shape[1]})
    local_train(m, c, epochs=8, lr=5e-3)
    path = tmp_path / "aws_detector.pt"
    save_bundle(build_bundle(m, c, "aws", p["native_names"], 256), str(path))
    return path


def test_watcher_detects_scan_and_is_incremental(tmp_path):
    bundle = _train_bundle(tmp_path)
    logs = tmp_path / "incoming"
    logs.mkdir()
    _write_aws_log(logs / "batch1.txt", seed=7)
    out = tmp_path / "alerts"
    w = Watcher(str(bundle), str(logs / "*.txt"), str(out))

    alerts = w.poll_once()
    recs = [json.loads(l) for l in open(out / "alerts.jsonl")]
    assert len(recs) == len(alerts) > 0
    scan = alerts[alerts["src_ip"] == ATTACKER]
    benign = alerts[alerts["src_ip"] != ATTACKER]
    n_attack = sum(1 for l in (logs / "batch1.txt").read_text().splitlines() if ATTACKER in l)
    assert len(scan) / n_attack > 0.9                                # scan is caught
    assert (scan["predicted"] == "Recon").mean() > 0.9
    assert len(benign) < 0.15 * (3000 - n_attack)                    # few false alarms
    assert (out / "incidents_latest.csv").exists()
    inc = summarise_alerts(alerts)
    assert inc.iloc[0]["src_ip"] == ATTACKER

    assert w.poll_once().empty                                       # nothing new -> nothing rescored
    _write_aws_log(logs / "batch2.txt", seed=8)
    assert len(w.poll_once()) > 0                                    # new file picked up
    assert len(pd.read_json(out / "alerts.jsonl", lines=True)) > len(recs)


def test_watcher_drift_status_and_hot_reload(tmp_path):
    import os
    import time as _t
    from fedguard.live import load_bundle
    bundle = _train_bundle(tmp_path)
    b, _ = load_bundle(str(bundle))
    assert len(b["ref_energy"]) > 0 and 0.0 <= b["ref_alert_rate"] <= 1.0
    logs = tmp_path / "incoming"
    logs.mkdir()
    _write_aws_log(logs / "b1.txt", seed=3)
    out = tmp_path / "alerts"
    w = Watcher(str(bundle), str(logs / "*.txt"), str(out), min_drift_flows=100)
    w.poll_once()
    st = json.load(open(out / "status.json"))
    assert st["flows_total"] > 0 and st["provider"] == "aws" and "last_drift_check" in st
    assert (out / "drift.jsonl").exists()
    created_before = w.bundle["created"]
    _t.sleep(1.1)
    b["created"] = "retrained"
    save_bundle(b, str(bundle))                                       # operator retrains -> new bundle
    os.utime(bundle, None)
    w.poll_once()
    assert w.bundle["created"] == "retrained" != created_before


def test_simulator_writes_all_providers_and_detector_reads_them(tmp_path):
    import subprocess
    import sys
    from fedguard.live import read_provider_files
    subprocess.run([sys.executable, "scripts/simulate_traffic.py", "--out", str(tmp_path), "--interval", "0.2",
                    "--cycle", "0.02", "--batches", "3", "--flows", "50"], check=True, capture_output=True)
    for p, ext in [("aws", "txt"), ("azure", "json"), ("gcp", "jsonl")]:
        files = sorted(str(f) for f in (tmp_path / p).glob(f"*.{ext}"))
        assert len(files) == 3
        d, _ = read_provider_files(p, files)
        assert len(d) == 150


def test_watcher_scores_only_appended_part_of_grown_file(tmp_path):
    """Azure appends to one blob per hour: a grown file must not be rescored from the start (duplicate alerts)."""
    bundle = _train_bundle(tmp_path)
    logs = tmp_path / "incoming"
    logs.mkdir()
    _write_aws_log(logs / "hour.txt", seed=7)
    first = (logs / "hour.txt").read_text()
    w = Watcher(str(bundle), str(logs / "*.txt"), str(tmp_path / "alerts"))
    n1 = int(w.poll_once()["alert"].sum())
    assert n1 > 0
    _write_aws_log(tmp_path / "more.txt", seed=8)
    extra = (tmp_path / "more.txt").read_text().splitlines()[1:]          # same file, more records (no header)
    (logs / "hour.txt").write_text(first + "\n".join(extra) + "\n")
    w.poll_once()
    assert w.stats["flows_total"] == len(first.splitlines()) - 1 + len(extra)   # every flow scored exactly once
    assert w.poll_once().empty
