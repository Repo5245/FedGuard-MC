"""FedGuard-MC SOC dashboard.

    streamlit run dashboard/app.py -- --config configs/default.yaml

Set DASHBOARD_PASSWORD to require a login (always do this when the dashboard is reachable from a network).
Set ALERTS_DIR (default: alerts) to the folder where scripts/live_detect.py writes its output.
"""
import argparse
import glob
import hmac
import json
import os
import sys

import numpy as np
import pandas as pd
import plotly.express as px
import streamlit as st
import torch
import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
os.chdir(ROOT)
from fedguard.experiment import build_clients, set_seed  # noqa: E402
from fedguard.explain import explain_alert  # noqa: E402
from fedguard.fl import load_client_state  # noqa: E402
from fedguard.model import FedGuardNet, energy  # noqa: E402
from fedguard.schema import CLASSES  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--config", default="configs/default.yaml")
args, _ = ap.parse_known_args()
cfg = yaml.safe_load(open(args.config))
RES, REP = cfg["results_dir"], os.path.join(cfg["results_dir"], "report")

st.set_page_config(page_title="FedGuard-MC", layout="wide")


def require_login():
    pw = os.environ.get("DASHBOARD_PASSWORD", "")
    if not pw:
        st.sidebar.warning("No DASHBOARD_PASSWORD set - dashboard is open. Fine for a local demo only.")
        return
    if st.session_state.get("auth_ok"):
        if st.sidebar.button("Log out"):
            st.session_state["auth_ok"] = False
            st.rerun()
        return
    st.title("FedGuard-MC · sign in")
    with st.form("login"):
        entered = st.text_input("Password", type="password")
        if st.form_submit_button("Sign in"):
            if hmac.compare_digest(entered.encode(), pw.encode()):
                st.session_state["auth_ok"] = True
                st.rerun()
            st.error("Wrong password")
    st.stop()


require_login()
st.title("FedGuard-MC · Federated multi-cloud intrusion detection")
if "synthetic" in cfg["raw_dir"]:
    st.warning("Smoke-test configuration on SYNTHETIC data - numbers are not meaningful.")


def load(suite):
    p = os.path.join(RES, f"{suite}.jsonl")
    return [json.loads(l) for l in open(p) if l.strip()] if os.path.exists(p) else []


tab_live, tab_fed, tab_res, tab_trust, tab_drift, tab_alerts = st.tabs(
    ["Live alerts", "Live federation", "Results", "Trust monitor", "Drift", "Alert explorer"])

ADIR = os.environ.get("ALERTS_DIR", "alerts")
FDIR = os.environ.get("FEDERATION_DIR", "federation")
st.sidebar.subheader("Live view")
REFRESH = st.sidebar.select_slider("Auto-refresh", options=[0, 5, 10, 30, 60], value=10,
                                   format_func=lambda v: "off" if v == 0 else f"every {v} s")
WINDOW = st.sidebar.selectbox("Show alerts from", ["last 15 min", "last hour", "last 24 h", "all"], index=3)
st.sidebar.caption(f"Alerts folder: `{ADIR}` · Federation log: `{FDIR}`")


def _read_jsonl(path, tail=None):
    if not os.path.exists(path):
        return pd.DataFrame()
    with open(path) as f:
        lines = f.readlines()
    if tail:
        lines = lines[-tail:]
    rows = []
    for l in lines:
        try:
            rows.append(json.loads(l))
        except ValueError:                      # a line still being written
            pass
    return pd.DataFrame(rows)


def _read_json(path):
    try:
        return json.load(open(path))
    except (OSError, ValueError):
        return None


@st.fragment(run_every=REFRESH or None)
def live_alerts():
    clouds_dirs = sorted(d for d in glob.glob(os.path.join(ADIR, "*")) if os.path.isdir(d))
    status = [(os.path.basename(d), _read_json(os.path.join(d, "status.json"))) for d in clouds_dirs]
    status = [(c, s_) for c, s_ in status if s_]
    if not status and not glob.glob(os.path.join(ADIR, "*", "alerts.jsonl")):
        st.info(f"No live detectors are writing to `{ADIR}/` yet. Start the live stack "
                "(`bash deploy/run_local_live.sh`, or see README 'Running it live').")
        return
    st.caption(f"Updated {pd.Timestamp.now(tz='UTC'):%Y-%m-%d %H:%M:%S} UTC"
               + ("" if REFRESH else " · auto-refresh off"))
    if status:
        rows = []
        for c, s_ in status:
            age = (pd.Timestamp.now(tz="UTC") - pd.Timestamp(s_["last_poll_utc"])).total_seconds()
            rows.append({"cloud": c, "detector": "running" if age < 180 else f"silent {int(age // 60)} min",
                         "traffic": "DRIFT - retrain recommended" if s_.get("in_drift") else "normal",
                         "flows scored": s_.get("flows_total", 0), "alerts": s_.get("alerts_total", 0),
                         "drift alarms": s_.get("drift_alarms", 0), "model trained": s_.get("model_created"),
                         "last poll (UTC)": s_.get("last_poll_utc")})
        S = pd.DataFrame(rows)
        if S["traffic"].str.startswith("DRIFT").any():
            st.warning("Traffic drift detected on: " + ", ".join(S.loc[S["traffic"].str.startswith("DRIFT"), "cloud"])
                       + ". The traffic no longer looks like what the model was trained on: re-run federated "
                         "training (README, 'Retraining') - detectors pick up the new model automatically.")
        st.dataframe(S, hide_index=True, width="stretch")
    frames = []
    for f in glob.glob(os.path.join(ADIR, "*", "alerts.jsonl")):
        d = _read_jsonl(f, tail=200_000)
        if len(d):
            d["cloud"] = os.path.basename(os.path.dirname(f))
            frames.append(d)
    if not frames:
        st.success("Detectors are running; no alerts so far.")
        return
    A = pd.concat(frames, ignore_index=True)
    A["time_utc"] = pd.to_datetime(A["time_utc"], utc=True)
    span = {"last 15 min": "15min", "last hour": "1h", "last 24 h": "24h"}.get(WINDOW)
    if span:
        A = A[A["time_utc"] >= pd.Timestamp.now(tz="UTC") - pd.Timedelta(span)]
    k1, k2, k3, k4 = st.columns(4)
    k1.metric("Alerting flows", len(A))
    k2.metric("Known attacks", int((A["predicted"] != "Benign").sum()))
    k3.metric("Unknown / zero-day", int(((A["predicted"] == "Benign") & A["novel"]).sum()))
    k4.metric("Distinct sources", A["src_ip"].nunique())
    if A.empty:
        st.info(f"No alerts in the {WINDOW}.")
        return
    c1, c2 = st.columns([3, 1])
    clouds = c1.multiselect("Clouds", sorted(A["cloud"].unique()), default=sorted(A["cloud"].unique()), key="live_clouds")
    only_known = c2.checkbox("Hide 'unknown traffic'", value=False, key="live_known")
    V = A[A["cloud"].isin(clouds)]
    if only_known:
        V = V[V["predicted"] != "Benign"]
    tl = V.set_index("time_utc").groupby([pd.Grouper(freq="1min"), "reason"]).size().reset_index(name="flows")
    st.plotly_chart(px.bar(tl, x="time_utc", y="flows", color="reason", title="Alerts per minute"), width="stretch")
    inc = (V.groupby(["cloud", "src_ip", "dst_ip", "reason"])
           .agg(first_seen=("time_utc", "min"), last_seen=("time_utc", "max"), flows=("reason", "size"),
                max_confidence=("confidence", "max")).reset_index().sort_values("last_seen", ascending=False))
    st.subheader("Incidents (newest first)")
    st.dataframe(inc, hide_index=True, width="stretch")
    D = []
    for d in clouds_dirs:
        x = _read_jsonl(os.path.join(d, "drift.jsonl"), tail=2000)
        if len(x):
            x["cloud"] = os.path.basename(d)
            D.append(x)
    if D:
        D = pd.concat(D, ignore_index=True)
        D["time_utc"] = pd.to_datetime(D["time_utc"], utc=True)
        ycol = "unknown_share" if "unknown_share" in D.columns else "ks_stat"
        fig = px.line(D, x="time_utc", y=ycol, color="cloud", markers=True,
                      title="Drift test: share of normal-looking traffic that is unfamiliar (last ~600 flows); "
                            "alarm when 10 points above the training level, twice in a row")
        if ycol == "unknown_share" and "ref_unknown_share" in D.columns:
            fig.add_hline(y=float(D["ref_unknown_share"].median()) + 0.10, line_dash="dash")
        st.plotly_chart(fig, width="stretch")


@st.fragment(run_every=REFRESH or None)
def live_federation():
    stt = _read_json(os.path.join(FDIR, "status.json"))
    R = _read_jsonl(os.path.join(FDIR, "rounds.jsonl"))
    if stt is None and R.empty:
        st.info(f"No federation run has logged to `{FDIR}/` yet. Start the server "
                "(`python deploy/server.py --log-dir federation ...`) and the cloud clients.")
        return
    if stt:
        k1, k2, k3, k4 = st.columns(4)
        k1.metric("State", stt.get("state", "?"))
        k2.metric("Round", f"{stt.get('round', 0)} / {stt.get('total_rounds', '?')}")
        k3.metric("Clients this round", stt.get("clients", 0))
        k4.metric("Updated (UTC)", str(stt.get("updated_utc", ""))[11:19])
    if R.empty:
        return
    fit = R[R["phase"] == "fit"]
    if len(fit):
        rows = []
        for _, r in fit.iterrows():
            for cid, rep in r["reputation"].items():
                rows.append({"round": r["round"], "client": cid, "cloud": r["cloud"].get(cid, "?"),
                             "reputation": rep, "trust this round": r["trust"].get(cid)})
        F = pd.DataFrame(rows)
        fig = px.line(F, x="round", y="reputation", color="client", line_dash="cloud", markers=True,
                      title="CATA reputation per client (below 0.3 = excluded from aggregation)")
        fig.add_hline(y=0.3, line_dash="dash")
        st.plotly_chart(fig, width="stretch")
        last = fit.iloc[-1]
        if last["excluded"]:
            st.error(f"Excluded in round {last['round']}: {', '.join(last['excluded'])}")
    ev = R[R["phase"] == "eval"]
    if len(ev):
        M = pd.DataFrame([{"round": r["round"], **r["metrics"]} for _, r in ev.iterrows()])
        cols = [c for c in ("macro_f1", "attack_f1", "fpr") if c in M.columns]
        st.plotly_chart(px.line(M.melt(id_vars="round", value_vars=cols), x="round", y="value", color="variable",
                                markers=True, title="Federated model quality per round (weighted over clients)"),
                        width="stretch")
        pc = ev.iloc[-1]["per_client"]
        if pc:
            st.write(f"Per-client evaluation, round {ev.iloc[-1]['round']}:")
            st.dataframe(pd.DataFrame(pc).T.reset_index(names="client"), hide_index=True, width="stretch")


with tab_live:
    live_alerts()

with tab_fed:
    live_federation()

with tab_res:
    for name, title in [("table_main.csv", "Detection performance (no attack)"),
                        ("table_robust.csv", "Macro-F1 under poisoning"), ("table_ablation.csv", "Ablation"),
                        ("table_zeroday.csv", "Zero-day detection"), ("table_drift.csv", "Concept drift")]:
        p = os.path.join(REP, name)
        if os.path.exists(p):
            st.subheader(title)
            st.dataframe(pd.read_csv(p), width="stretch", hide_index=True)
    for fig in ["fig_robustness.png", "fig_cd_diagram.png", "fig_ablation.png", "fig_convergence.png"]:
        if os.path.exists(os.path.join(REP, fig)):
            st.image(os.path.join(REP, fig))
    if not os.path.exists(REP):
        st.info("Run `python scripts/analyze.py` first.")

with tab_trust:
    R = [r for r in load("robust") if r["config"]["aggregator"] == "cata" and r.get("trust_history")]
    if R:
        opts = {f"{r['config']['attack']} · {r['config']['n_malicious']} malicious · seed {r['config']['seed']}": r for r in R}
        r = opts[st.selectbox("Run", list(opts))]
        mal = set(map(str, r["malicious_ids"]))
        df = pd.DataFrame(r["trust_history"]).reset_index().melt(id_vars="index", var_name="client", value_name="reputation")
        df["role"] = np.where(df["client"].isin(mal), "malicious", "honest")
        st.plotly_chart(px.line(df, x="index", y="reputation", color="role", line_group="client",
                                labels={"index": "round"}, title="Client reputation per round (CATA)"),
                        width="stretch")
        last = pd.DataFrame({"client": list(r["trust_last"]), "reputation": list(r["trust_last"].values())})
        last["role"] = np.where(last["client"].isin(mal), "malicious", "honest")
        last["excluded"] = last["reputation"] < 0.3
        st.dataframe(last.sort_values("reputation"), hide_index=True)
    else:
        st.info("Run the `robust` suite to populate the trust monitor.")

with tab_drift:
    p = os.path.join(REP, "fig_drift.png")
    if os.path.exists(p):
        st.image(p)
    R = load("drift")
    if R:
        trig = R[0]["drift"]["fedguard"]["triggers"]
        st.write("Drift alarms raised by the label-free detector (seed 0):")
        st.dataframe(pd.DataFrame(trig), hide_index=True)

with tab_alerts:
    mp = os.path.join(RES, "models", "fedguard_mc.pt")
    if not os.path.exists(mp):
        st.info("Run `python scripts/train_demo_model.py` to enable the alert explorer.")
    else:
        @st.cache_resource
        def load_all():
            ck = torch.load(mp, weights_only=False)
            set_seed(ck["cfg"]["seed"])
            rng = np.random.default_rng(ck["cfg"]["seed"])
            clients, cdim, ndims, names = build_clients(ck["cfg"], rng)
            model = FedGuardNet(cdim, ndims, ck["cfg"]["hidden"], "gnn", "adapter")
            for c in clients:
                c.private = ck["private"][c.cid]
            return ck, clients, model, names

        ck, clients, model, names = load_all()
        c = clients[st.selectbox("Cloud client", range(len(clients)),
                                 format_func=lambda i: f"client {i} · {clients[i].cloud}")]
        wi = st.slider("Traffic window", 0, len(c.test) - 1, 0)
        w = c.test[wi]
        load_client_state(model, ck["global_shared"], c)
        model.eval()
        with torch.no_grad():
            lg = model(w, c.cloud)
        pred = lg.argmax(1).numpy()
        en = energy(lg).numpy()
        thr = ck.get("energy_thr") or np.inf
        df = pd.DataFrame({"flow": range(len(pred)), "predicted": [CLASSES[i] for i in pred],
                           "true": [CLASSES[i] for i in w["y"].numpy()],
                           "confidence": lg.softmax(1).max(1).values.numpy().round(3),
                           "unfamiliar (energy)": en > thr})
        alerts = df[(df.predicted != "Benign") | df["unfamiliar (energy)"]]
        a1, a2, a3 = st.columns(3)
        a1.metric("Flows in window", len(df))
        a2.metric("Alerts", len(alerts))
        a3.metric("Window accuracy", f"{(df.predicted == df.true).mean():.3f}")
        st.dataframe(alerts, hide_index=True, width="stretch", height=240)
        if len(alerts):
            fid = st.selectbox("Explain alert", alerts["flow"].tolist())
            cn, nn = names[c.cloud]
            ex = explain_alert(model, w, c.cloud, int(fid), cn, nn)
            st.markdown(f"**Predicted {ex['predicted']}** (confidence {ex['confidence']:.2f}) · ground truth "
                        f"{ex['true']} · nodes {ex['alert_edge']['src_node']} → {ex['alert_edge']['dst_node']}")
            fe = pd.DataFrame(ex["top_features"], columns=["feature", "attribution"])
            st.plotly_chart(px.bar(fe[::-1], x="attribution", y="feature", orientation="h",
                                   title="Why? Integrated-gradient feature attribution"), width="stretch")
            st.write("Related flows the GNN relied on (structural explanation):")
            st.dataframe(pd.DataFrame(ex["related_flows"]), hide_index=True)
