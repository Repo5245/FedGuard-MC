"""Turn results/*.jsonl into paper-ready tables, significance tests and figures (results/report/).

    python scripts/analyze.py [--config configs/default.yaml]
"""
import argparse
import json
import os

import matplotlib
import numpy as np
import pandas as pd
import yaml
from scipy.stats import friedmanchisquare, wilcoxon

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--config", default="configs/default.yaml")
a = ap.parse_args()
cfg = yaml.safe_load(open(a.config))
RES = cfg["results_dir"]
OUT = os.path.join(RES, "report")
os.makedirs(OUT, exist_ok=True)
md = ["# FedGuard-MC - experimental results\n",
      f"Config: `{a.config}`  |  datasets: {', '.join(cfg['datasets'])}  |  seeds: {cfg['seeds']}\n"]
if "synthetic" in cfg["raw_dir"]:
    md.insert(1, "> **SMOKE TEST ON SYNTHETIC DATA - these numbers are meaningless, do not report them.**\n")


def load(suite):
    p = os.path.join(RES, f"{suite}.jsonl")
    if not os.path.exists(p):
        return []
    out, seen = [], set()
    for l in open(p):                     # keep the first record per run key (ignore accidental duplicates)
        if l.strip():
            r = json.loads(l)
            if r.get("key") not in seen:
                seen.add(r.get("key"))
                out.append(r)
    return out


def ms(x, d=4):
    x = np.asarray(x, float)
    return f"{np.nanmean(x):.{d}f} ± {np.nanstd(x):.{d}f}" if len(x) else "-"


def to_md(df):
    return df.to_markdown(index=False)


AGG_NAME = {"fedavg": "FedAvg", "fedprox": "FedProx", "krum": "Krum", "median": "Median",
            "trimmed_mean": "Trimmed-mean", "cosine_filter": "Cosine-similarity filter",
            "cata": "CATA (ours)", "multikrum": "Multi-Krum"}

# ----------------------------------------------------------------------------- main
R = load("main")
if R:
    rows = []
    for name in dict.fromkeys(r["config"]["name"] for r in R):
        rr = [r for r in R if r["config"]["name"] == name]
        f = [r["final"] for r in rr]
        comm = [r.get("comm", {}).get("bytes_total", np.nan) / 1e6 for r in rr]
        rows.append({"Method": AGG_NAME.get(name, name), "Macro-F1": ms([x["macro_f1"] for x in f]),
                     "Attack-F1": ms([x["binary_f1"] for x in f]), "FPR": ms([x["fpr"] for x in f]),
                     "PR-AUC": ms([x["pr_auc"] for x in f]),
                     "Comm. (MB)": f"{np.nanmean(comm):.1f}" if not np.all(np.isnan(comm)) else
                     ("0 (nothing shared)" if rr[0]["config"]["method"] == "local" else "all raw data moved")})
    t = pd.DataFrame(rows)
    t.to_csv(os.path.join(OUT, "table_main.csv"), index=False)
    md += ["## Table 1 - Detection performance without attacks\n", to_md(t), ""]
    # per-cloud
    rows = []
    for name in dict.fromkeys(r["config"]["name"] for r in R):
        rr = [r for r in R if r["config"]["name"] == name]
        row = {"Method": AGG_NAME.get(name, name)}
        for c in sorted(rr[0]["final"]["per_cloud_macro_f1"]):
            row[c] = ms([r["final"]["per_cloud_macro_f1"][c] for r in rr], 3)
        rows.append(row)
    md += ["### Per-cloud macro-F1 (cloudA=UNSW-NB15/Argus, cloudB=CIC-IDS2017/CICFlowMeter, cloudC=ToN-IoT/Zeek)\n",
           to_md(pd.DataFrame(rows)), ""]
    # convergence
    plt.figure(figsize=(6, 4))
    for name in dict.fromkeys(r["config"]["name"] for r in R):
        rr = [r for r in R if r["config"]["name"] == name and r.get("curve")]
        if not rr:
            continue
        xs = [c["round"] for c in rr[0]["curve"]]
        ys = np.mean([[c["macro_f1"] for c in r["curve"]] for r in rr], 0)
        plt.plot(xs, ys, marker="o", lw=2.5 if "ours" in name else 1.2, label=AGG_NAME.get(name, name).replace("*", ""))
    plt.xlabel("Federated round"), plt.ylabel("Macro-F1 (test)"), plt.grid(alpha=.3), plt.legend(fontsize=7)
    plt.title("Convergence"), plt.tight_layout(), plt.savefig(os.path.join(OUT, "fig_convergence.png"), dpi=160)
    plt.close()
    md += ["![convergence](fig_convergence.png)\n"]

# ----------------------------------------------------------------------------- robust
R = load("robust")
clean = {r["config"]["aggregator"]: r for r in load("main") if r["config"].get("method") == "fl"
         and r["config"]["arch"] == "gnn" and r["config"]["schema_mode"] == "adapter"}
if R:
    df = pd.DataFrame([dict(agg=r["config"]["aggregator"], attack=r["config"]["attack"],
                            frac=r["config"]["mal_frac"], seed=r["config"]["seed"], f1=r["final"]["macro_f1"],
                            det=r["final"]["detection_rate"], fpr=r["final"]["fpr"]) for r in R])
    piv = df.groupby(["agg", "attack", "frac"])["f1"].agg(["mean", "std"]).reset_index()
    tab = piv.assign(v=piv["mean"].map("{:.4f}".format) + " ± " + piv["std"].fillna(0).map("{:.4f}".format)) \
        .pivot(index="agg", columns=["attack", "frac"], values="v")
    tab.columns = [f"{a} @{int(round(f * 100))}%" for a, f in tab.columns]
    tab = tab.reset_index().rename(columns={"agg": "Aggregator"})
    tab["Aggregator"] = tab["Aggregator"].map(lambda x: AGG_NAME.get(x, x))
    tab.to_csv(os.path.join(OUT, "table_robust.csv"), index=False)
    md += ["## Table 2 - Macro-F1 under poisoning (fraction of malicious clients)\n", to_md(tab), ""]

    # significance: CATA vs each baseline, paired over (attack, frac, seed)
    wide = df.pivot_table(index=["attack", "frac", "seed"], columns="agg", values="f1")
    lines = ["| Baseline | mean ΔF1 (CATA − baseline) | wins/ties/losses | Wilcoxon p (one-sided) |", "|---|---|---|---|"]
    for b in [c for c in wide.columns if c != "cata"]:
        d = (wide["cata"] - wide[b]).dropna()
        try:
            p = wilcoxon(d, alternative="greater").pvalue if (d != 0).any() else 1.0
        except ValueError:
            p = float("nan")
        lines.append(f"| {AGG_NAME.get(b, b)} | {d.mean():+.4f} | {(d > 1e-4).sum()}/{(d.abs() <= 1e-4).sum()}/"
                     f"{(d < -1e-4).sum()} | {p:.2e} |")
    md += ["### Statistical significance (paired over attack × fraction × seed)\n", *lines, ""]
    wide = wide.dropna()
    if wide.shape[1] >= 3 and len(wide) >= 3:
        fr = friedmanchisquare(*[wide[c] for c in wide.columns])
        ranks = wide.rank(axis=1, ascending=False).mean().sort_values()
        md += [f"Friedman test over {len(wide)} paired configurations: χ²={fr.statistic:.2f}, p={fr.pvalue:.2e}\n",
               "Average rank (1 = best): " + ", ".join(f"{AGG_NAME.get(k, k)} {v:.2f}" for k, v in ranks.items()), ""]
        try:
            import scikit_posthocs as sp
            ph = sp.posthoc_nemenyi_friedman(wide.to_numpy())
            ph.index = ph.columns = [AGG_NAME.get(c, c).replace("*", "") for c in wide.columns]
            ph.to_csv(os.path.join(OUT, "nemenyi_pvalues.csv"))
            md += ["Nemenyi post-hoc p-values: `nemenyi_pvalues.csv`\n"]
            plt.figure(figsize=(7, 2.6))
            sp.critical_difference_diagram(ranks.rename(lambda c: AGG_NAME.get(c, c).replace("*", "")),
                                           ph)
            plt.title("Critical-difference diagram (lower rank = better)")
            plt.tight_layout(), plt.savefig(os.path.join(OUT, "fig_cd_diagram.png"), dpi=160), plt.close()
            md += ["![cd](fig_cd_diagram.png)\n"]
        except Exception as e:  # noqa: BLE001
            md += [f"(Nemenyi/CD diagram skipped: {e})\n"]

    # figure: F1 vs malicious fraction
    attacks = sorted(df["attack"].unique())
    fig, axs = plt.subplots(1, len(attacks), figsize=(4.2 * len(attacks), 3.6), sharey=True)
    axs = np.atleast_1d(axs)
    for ax, at in zip(axs, attacks):
        for agg in sorted(df["agg"].unique()):
            s = df[(df.attack == at) & (df.agg == agg)].groupby("frac")["f1"].mean()
            x0 = [r["final"]["macro_f1"] for r in load("main") if r["config"].get("aggregator") == agg
                  and r["config"]["arch"] == "gnn" and r["config"]["schema_mode"] == "adapter"]
            xs, ys = [0.0] + list(s.index), [np.mean(x0) if x0 else np.nan] + list(s.values)
            ax.plot(np.array(xs) * 100, ys, marker="o", lw=2.8 if agg == "cata" else 1.2,
                    label=AGG_NAME.get(agg, agg).replace("*", ""))
        ax.set_title(at), ax.set_xlabel("% malicious clients"), ax.grid(alpha=.3)
    axs[0].set_ylabel("Macro-F1"), axs[-1].legend(fontsize=7)
    plt.tight_layout(), plt.savefig(os.path.join(OUT, "fig_robustness.png"), dpi=160), plt.close()
    md += ["![robustness](fig_robustness.png)\n"]

    # trust trajectories
    tr = [r for r in R if r["config"]["aggregator"] == "cata" and r.get("trust_history")]
    if tr:
        r = max(tr, key=lambda r: r["config"]["n_malicious"])
        H = r["trust_history"]
        mal = set(map(str, r["malicious_ids"]))
        plt.figure(figsize=(6, 3.6))
        for cid in H[0]:
            plt.plot([h.get(cid, np.nan) for h in H], color="tab:red" if cid in mal else "tab:green",
                     alpha=.8, lw=1.6 if cid in mal else .8)
        plt.axhline(0.3, ls="--", c="k", lw=.8)
        plt.xlabel("Round"), plt.ylabel("Reputation"), plt.title(
            f"CATA reputation - {r['config']['attack']}, red = malicious ({len(mal)} clients)")
        plt.tight_layout(), plt.savefig(os.path.join(OUT, "fig_trust.png"), dpi=160), plt.close()
        md += ["![trust](fig_trust.png)\n"]

# ----------------------------------------------------------------------------- ablation
R = load("ablation")
if R:
    rows = []
    for name in dict.fromkeys(r["config"]["name"] for r in R):
        row = {"Variant": name}
        for at in ["none", "alie"]:
            v = [r["final"]["macro_f1"] for r in R if r["config"]["name"] == name and r["config"]["attack"] == at]
            row["Clean macro-F1" if at == "none" else "Macro-F1 @20% ALIE"] = ms(v)
        rows.append(row)
    t = pd.DataFrame(rows)
    t.to_csv(os.path.join(OUT, "table_ablation.csv"), index=False)
    md += ["## Table 3 - Ablation: removing each contribution\n", to_md(t), ""]
    plt.figure(figsize=(7, 3.6))
    names = list(dict.fromkeys(r["config"]["name"] for r in R))
    for k, at in enumerate(["none", "alie"]):
        v = [np.mean([r["final"]["macro_f1"] for r in R if r["config"]["name"] == n and r["config"]["attack"] == at])
             for n in names]
        plt.bar(np.arange(len(names)) + k * .38, v, .38, label="clean" if at == "none" else "20% ALIE poisoning")
    plt.xticks(np.arange(len(names)) + .19, names, rotation=15, fontsize=7), plt.ylabel("Macro-F1")
    lo = min(r["final"]["macro_f1"] for r in R)
    plt.ylim(max(0, lo - .1), 1), plt.legend(), plt.tight_layout()
    plt.savefig(os.path.join(OUT, "fig_ablation.png"), dpi=160), plt.close()
    md += ["![ablation](fig_ablation.png)\n"]

# ----------------------------------------------------------------------------- zero-day
R = load("zeroday")
if R:
    rows = []
    for cls in dict.fromkeys(r["config"]["zero_day"] for r in R):
        for arch in ["mlp", "gnn"]:
            rr = [r["final"] for r in R if r["config"]["zero_day"] == cls and r["config"]["arch"] == arch]
            if rr:
                rows.append({"Unseen attack": cls, "Model": "GNN + energy (ours)" if arch == "gnn" else "Per-flow MLP + energy",
                             "Zero-day recall (classifier only)": ms([x.get("zero_day_recall_classifier_only", np.nan) for x in rr], 3),
                             "Zero-day recall (+ energy OOD)": ms([x.get("zero_day_recall", np.nan) for x in rr], 3),
                             "False-alarm rate": ms([x.get("open_set_fpr", np.nan) for x in rr], 3),
                             "Known-class macro-F1": ms([x["macro_f1"] for x in rr], 3)})
    t = pd.DataFrame(rows)
    t.to_csv(os.path.join(OUT, "table_zeroday.csv"), index=False)
    md += ["## Table 4 - Zero-day detection (attack family never seen in training)\n", to_md(t), ""]

# ----------------------------------------------------------------------------- drift
R = load("drift")
if R:
    strategies = ["static", "periodic", "fedguard"]
    label = {"static": "Static model", "periodic": "Periodic retraining (no replay)",
             "periodic_matched": "Periodic retraining, equal round budget (no replay)",
             "fedguard": "FedGuard drift-triggered + replay (ours)"}
    RM = {r["config"]["seed"]: r for r in load("drift_matched")}
    if RM and all(r["config"]["seed"] in RM for r in R):          # merge the equal-budget baseline (same seeds)
        for r in R:
            r["drift"]["periodic_matched"] = RM[r["config"]["seed"]]["drift"]["periodic_matched"]
        strategies = ["static", "periodic", "periodic_matched", "fedguard"]
    fig, axs = plt.subplots(1, 2, figsize=(10, 3.6))
    rows = []
    for s in strategies:
        TL = [r["drift"][s]["timeline"] for r in R]
        steps = [m["step"] for m in TL[0]]
        nf = np.array([[m["new_class_f1"] for m in tl] for tl in TL])
        of = np.array([[m["old_macro_f1"] for m in tl] for tl in TL])
        axs[0].plot(steps, nf.mean(0), marker="o", label=label[s], lw=2.5 if s == "fedguard" else 1.2)
        axs[1].plot(steps, of.mean(0), marker="o", label=label[s], lw=2.5 if s == "fedguard" else 1.2)
        rec_steps = []
        for tl in TL:
            after = [m for m in tl if m["step"] >= cfg["drift_step"]]
            hit = [m["step"] - cfg["drift_step"] for m in after if m["new_class_f1"] >= 0.8 * max(1e-9, max(x["new_class_f1"] for x in after))]
            rec_steps.append(hit[0] if hit and max(x["new_class_f1"] for x in after) > 0.05 else np.nan)
        rows.append({"Strategy": label[s], "New-attack F1 (final)": ms(nf[:, -1], 3),
                     "Old-classes macro-F1 (final)": ms(of[:, -1], 3),
                     "Min old-classes F1 (forgetting)": ms(of[:, cfg["drift_step"]:].min(1), 3),
                     "Steps to recover": ms(rec_steps, 1),
                     "Federated rounds used": ms([tl[-1]["comm_rounds"] for tl in TL], 1)})
    for ax, ttl in zip(axs, ["New attack (" + cfg["new_class"] + ") F1", "Previously known classes macro-F1"]):
        ax.axvline(cfg["drift_step"] - .5, ls="--", c="k", lw=.8), ax.set_title(ttl), ax.set_xlabel("Stream step"),
        ax.grid(alpha=.3)
    axs[0].legend(fontsize=7), plt.tight_layout(), plt.savefig(os.path.join(OUT, "fig_drift.png"), dpi=160), plt.close()
    t = pd.DataFrame(rows)
    t.to_csv(os.path.join(OUT, "table_drift.csv"), index=False)
    md += ["## Table 5 - Concept drift: a new attack family appears in the stream\n", to_md(t), "",
           "![drift](fig_drift.png)\n"]

# ----------------------------------------------------------------------------- personalisation (exp 1)
RP, RMAIN = load("personal"), load("main")
if RP and RMAIN:
    keep = {"Local-only (no collaboration)": "Local-only (no collaboration)", "fedavg": "FedAvg",
            "FedGuard-MC (ours)": "FedGuard-MC (ours)"}
    groups = {lab: [r for r in RMAIN if r["config"]["name"] == n] for n, lab in keep.items()}
    for n in dict.fromkeys(r["config"]["name"] for r in RP):
        groups[n] = [r for r in RP if r["config"]["name"] == n]
    rows = []
    clouds = sorted(RMAIN[0]["final"]["per_cloud_macro_f1"])
    for lab, rr in groups.items():
        f = [r["final"] for r in rr]
        row = {"Method": lab, "Macro-F1": ms([x["macro_f1"] for x in f]), "Attack-F1": ms([x["binary_f1"] for x in f]),
               "FPR": ms([x["fpr"] for x in f])}
        for c in clouds:
            row[c] = ms([x["per_cloud_macro_f1"][c] for x in f], 3)
        rows.append(row)
    t = pd.DataFrame(rows)
    t.to_csv(os.path.join(OUT, "table_personal.csv"), index=False)

    def per_cloud(rr):                      # (seed, cloud) -> macro-F1, the pairing unit for the tests
        return {(r["config"]["seed"], c): v for r in rr for c, v in r["final"]["per_cloud_macro_f1"].items()}
    lines = ["| Comparison | mean ΔF1 | wins/losses (cloud × seed) | Wilcoxon p (one-sided) |", "|---|---|---|---|"]
    for a_, b_ in [("FedGuard-MC + local fine-tuning", "Local-only (no collaboration)"),
                   ("FedGuard-MC + local fine-tuning", "FedGuard-MC (ours)"),
                   ("FedGuard-MC + local fine-tuning", "FedAvg + local fine-tuning"),
                   ("FedGuard-MC + private head", "Local-only (no collaboration)")]:
        if a_ not in groups or b_ not in groups or not groups[a_] or not groups[b_]:
            continue
        A, B = per_cloud(groups[a_]), per_cloud(groups[b_])
        ks = sorted(set(A) & set(B))
        d = np.array([A[k] - B[k] for k in ks])
        p = wilcoxon(d, alternative="greater").pvalue if np.any(np.abs(d) > 1e-9) else float("nan")
        lines.append(f"| {a_} vs {b_} | {d.mean():+.4f} | {(d > 1e-4).sum()}/{(d < -1e-4).sum()} | {p:.3g} |")
    md += ["## Table 6 - Personalisation after federation (no attack)\n",
           "Local-only, FedAvg and FedGuard-MC rows are the Table 1 runs (same seeds and splits). Fine-tuning: each "
           "client fine-tunes for up to 5 epochs and keeps the epoch with the best macro-F1 on its own validation "
           "data (epoch 0 = no fine-tuning).\n", to_md(t), "",
           "Paired tests over (cloud, seed) per-cloud macro-F1:\n", *lines, ""]

# ----------------------------------------------------------------------------- cross-cloud transfer (exp 2)
RT = load("transfer")
if RT:
    CLOUD_NAME = {"unsw": "cloudA (UNSW-NB15)", "cicids": "cloudB (CIC-IDS2017)", "toniot": "cloudC (ToN-IoT)"}
    rows = []
    for ho in dict.fromkeys((r["config"]["holdout_dataset"], r["config"]["holdout_class"]) for r in RT):
        for n in dict.fromkeys(r["config"]["name"] for r in RT):
            rr = [r["transfer"] for r in RT if r["config"]["name"] == n
                  and (r["config"]["holdout_dataset"], r["config"]["holdout_class"]) == ho]
            if not rr:
                continue
            rows.append({"Cloud missing the class": f"{CLOUD_NAME.get(ho[0], ho[0])}: {ho[1]}", "Method": n,
                         "Recall (exact class)": ms([x["recall_exact"] for x in rr], 3),
                         "F1 (exact class)": ms([x["f1_exact"] for x in rr], 3),
                         "Flagged as attack": ms([x["detect_as_attack"] for x in rr], 3),
                         "Flagged incl. energy": ms([x.get("detect_incl_energy", np.nan) for x in rr], 3),
                         "Cloud macro-F1": ms([x["target_macro_f1"] for x in rr], 3),
                         "Cloud FPR": ms([x["target_fpr"] for x in rr], 4)})
    t = pd.DataFrame(rows)
    t.to_csv(os.path.join(OUT, "table_transfer.csv"), index=False)
    md += ["## Table 7 - Cross-cloud transfer: one cloud never saw an attack class the other clouds have\n",
           "The class is removed from the training and validation data of every client in that cloud only. "
           "Metrics are on that cloud's test data.\n", to_md(t), ""]

open(os.path.join(OUT, "RESULTS.md"), "w").write("\n".join(md))
print("\n".join(md))
print(f"\nwritten to {OUT}/")
