# Team split (4 members, equal share)

| Member | Owns | Code to understand and present | Experiments they run and explain | Live demo moment |
|---|---|---|---|---|
| **M1 – Multi-cloud data & infrastructure** | **C1** schema harmonisation, datasets, real-cloud deployment | `fedguard/schema.py`, `fedguard/data.py`, `deploy/` (terraform, collectors, attacks, labelling) | ablation rows "− C1 (union / canonical)", per-cloud table | Attack hits the AWS/Azure/GCP VM → flow logs parsed into the canonical schema |
| **M2 – Graph detection model** | **C2** flow graphs, edge GNN, energy zero-day score | `fedguard/model.py`, windowing in `data.py` | `zeroday` suite (Table 4), ablation "− C2 (MLP)" | Show a scan as a star-shaped subgraph that the GNN flags; unseen attack flagged as "unfamiliar" |
| **M3 – Federated learning & security** | **C3** CATA aggregation, poisoning attacks, Flower server | `fedguard/fl.py`, `deploy/server.py`, `deploy/client.py` | `main` + `robust` suites (Tables 1–2), Wilcoxon / Friedman / CD diagram | Turn a client malicious → its reputation falls below 0.3 and it is excluded while F1 holds |
| **M4 – Adaptation, explainability & evaluation** | **C4** drift detection + replay, explanations, dashboard, statistics | `fedguard/drift.py`, `fedguard/explain.py`, `dashboard/app.py`, `scripts/analyze.py` | `drift` suite (Table 5), all figures | New attack appears → drift alarm → federation adapts; click an alert → "why" explanation |

## 3-day schedule
| | Day 1 | Day 2 | Day 3 |
|---|---|---|---|
| M1 | download datasets, `prepare_data.py`, start `run_suite.py --suite all` | create cloud accounts, `terraform apply`, run attacks, collect logs | live federation run, report §System & §Data |
| M2 | read model.py, sanity-check per-class results | zero-day analysis + figure of a detected scan subgraph | report §Model, slides |
| M3 | read fl.py, rehearse `deploy/rehearse_local.sh` | robustness tables + significance tests, TLS certs for live run | coordinate live run, report §Federation & §Security |
| M4 | read drift.py / explain.py, launch dashboard on smoke data | `analyze.py` on real results, drift + ablation figures, train demo model | dashboard demo, report §Evaluation, final slides |

Everyone: abstract, related work (one subsection each), limitations, rehearsal.
