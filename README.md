# FedGuard-MC
**A trust-aware, drift-adaptive federated graph intrusion detection system for multi-cloud networks**

Each cloud (AWS, Azure, GCP, or a benchmark dataset playing that role) keeps its raw traffic logs. Only the
*shared* part of a graph neural network travels to a coordinator, which aggregates it with a trust-aware rule.

```
          cloud A (AWS VPC logs / Argus)     cloud B (Azure flow logs / CICFlowMeter)    cloud C (GCP flow logs / Zeek)
          ┌──────────────────────────┐       ┌──────────────────────────┐                ┌──────────────────────────┐
 raw logs │ C1 parser → canonical +  │       │ C1 parser → canonical +  │                │ C1 parser → canonical +  │
          │    native features       │       │    native features       │                │    native features       │
          │ private native ADAPTER   │       │ private native ADAPTER   │                │ private native ADAPTER   │
          │ C2 flow graph + GNN      │       │ C2 flow graph + GNN      │                │ C2 flow graph + GNN      │
          │ C4 drift detector+replay │       │ C4 drift detector+replay │                │ C4 drift detector+replay │
          └───────────┬──────────────┘       └───────────┬──────────────┘                └───────────┬──────────────┘
                      │ shared weights only (gRPC/TLS)   │                                           │
                      └──────────────────────► C3 CATA server: per-cloud robust trust + reputation ◄─┘
```

## Contributions (one per team member)
| | Contribution | Where | Gap it closes (vs 2024–26 FL-IDS work) |
|---|---|---|---|
| **C1** | Cloud-agnostic schema harmonisation: canonical flow block + missing-value mask + **private per-cloud adapter** for native features | `fedguard/schema.py`, `model.py` | Prior FL-IDS assume every cloud exports identical features (zero-padded union schema) |
| **C2** | **Time-windowed flow graph** + E-GraphSAGE-style edge GNN + **energy-based zero-day** score | `fedguard/model.py`, `data.py` | Per-flow classifiers cannot see multi-host behaviour (scans, lateral movement) and cannot say "unknown" |
| **C3** | **CATA – Cloud-Aware Trust Aggregation**: outliers judged *inside* each cloud (robust z-score, direction check, norm clipping) + reputation memory | `fedguard/fl.py` | Krum / cosine-similarity filtering mistake honest-but-different clouds for attackers |
| **C4** | **Label-free drift detection** (KS test on energy) → drift-triggered federated adaptation with **replay** + **explainable alerts** (integrated gradients + structural saliency) + SOC dashboard | `fedguard/drift.py`, `explain.py`, `dashboard/` | Static FL-IDS forget or never learn new attack families; FL explanations are an open problem |

## 1. Setup
```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
```

## 2. Datasets (download in a browser – both sites require a form / SharePoint)
| Cloud role | Dataset | What to download | Put files in |
|---|---|---|---|
| cloudA | **UNSW-NB15** – https://research.unsw.edu.au/projects/unsw-nb15-dataset → "CSV Files" folder | `UNSW-NB15_1.csv … UNSW-NB15_4.csv` (the 4 big raw files, **not** the training/testing-set files – those lack IPs) | `data/raw/unsw/` |
| cloudB | **CIC-IDS2017** – https://www.unb.ca/cic/datasets/ids-2017.html → fill the form → `CSVs/GeneratedLabelledFlows.zip` | the 8 `*.pcap_ISCX.csv` files inside `TrafficLabelling/` (**not** MachineLearningCSV – it lacks IPs) | `data/raw/cicids/` |
| cloudC | **ToN-IoT** – https://research.unsw.edu.au/projects/toniot-datasets → "Train_Test_datasets / Train_Test_Network_dataset" | `train_test_network.csv` | `data/raw/toniot/` |

IP addresses are needed to build the flow graphs; they are **never** used as model features (shortcut learning, Arp et al. 2022).

## 3. Run everything
```bash
python scripts/prepare_data.py                 # ~10 min: harmonise + build graph windows
python scripts/run_suite.py --suite all        # ~4–6 h on 8 CPU cores (resumable – rerun to continue)
python scripts/analyze.py                      # tables + significance tests + figures -> results/report/RESULTS.md
python scripts/train_demo_model.py             # model for the alert explorer
streamlit run dashboard/app.py                 # SOC dashboard
```
Quick pipeline check without real data: `python scripts/make_synthetic.py && python scripts/prepare_data.py --config configs/smoke.yaml && python scripts/run_suite.py --config configs/smoke.yaml --suite all` (synthetic numbers are meaningless).

## 4. What each suite proves
| Suite | Question | Baselines |
|---|---|---|
| `main` | Is federated detection close to centralised, better than local-only and the typical FL-IDS? | Centralised, Local-only, union-schema+MLP+FedAvg, FedAvg, FedProx, Krum, Median, Trimmed-mean, cosine filter |
| `robust` | Does CATA stay accurate with 20 % / 33 % malicious clients (label flipping, sign flipping, ALIE)? | FedAvg, Krum, Median, Trimmed-mean, cosine filter – Wilcoxon + Friedman/Nemenyi tests |
| `ablation` | Does each contribution matter? | remove C1 (union / canonical-only), C2 (MLP), C3 (FedAvg) |
| `zeroday` | Are never-seen attack families flagged? | per-flow MLP vs GNN, with and without the energy score |
| `drift` | Does the system learn a new attack without forgetting, using less communication? | static model, periodic retraining without replay |

Evaluation hygiene: identifiers removed from features, TTL/shortcut features dropped, window-level splits, macro-F1 (not accuracy),
3 seeds with mean ± std, paired non-parametric tests.

## 5. Real multi-cloud deployment (AWS + Azure + GCP)
See `deploy/DEPLOY.md`. Same code: `deploy/server.py` (Flower + CATA) and `deploy/client.py` (provider flow-log parser → GNN).
Rehearse locally first: `python deploy/make_fake_cloud_logs.py && bash deploy/rehearse_local.sh`.

## 6. Limitations (state them in the report)
* Benchmark datasets stand in for clouds; the live deployment is small (3 VMs, low-rate attacks, no DoS – provider rules).
* Graph windows are formed from capped, class-balanced samples, which thins real communication graphs.
* CATA assumes an honest majority **inside each cloud**; a fully compromised cloud is out of scope.

## Readable model export
`results/models/fedguard_mc.pt` stores only learned weights (numbers), not code; all program logic is in the `.py` files.
To view the trained weights as plain text (architecture, JSON summary, one CSV per weight matrix):

    python scripts/export_model_readable.py      # -> results/models/readable/

## Running it live

### On one laptop, no cloud accounts (demo)
```bash
bash deploy/run_local_live.sh          # open http://localhost:8501 ; Ctrl+C stops everything
```
This one command:
1. writes 12 minutes of labelled training history per cloud (AWS, Azure, GCP log formats) with `scripts/simulate_traffic.py --backfill`;
2. runs federated training: `deploy/server.py` (CATA) + 6 `deploy/client.py` processes, 2 per cloud (`--shard`), 10 rounds;
3. each cloud's first client saves its detector to `models/<cloud>_detector.pt`;
4. `scripts/simulate_traffic.py` streams a new log batch per cloud every 5 s, looping normal → Recon → BruteForce → WebExploit → exfiltration (exfiltration is never in the training data: a zero-day);
5. `scripts/live_detect.py` per cloud scores each new file, writes alerts, runs the drift test, and reloads its model when it is retrained;
6. the dashboard refreshes by itself: **Live alerts** (detector status, alerts per minute, incidents, drift test) and **Live federation** (round, reputation per client, model quality per round).

Options: `ROUNDS`, `INTERVAL`, `FLOWS`, `CYCLE` (minutes per attack loop), `DASH_PORT`, `FL_PORT`, `DASHBOARD_PASSWORD`. Logs go to `logs/`.

Poisoning demo (C3): `MALICIOUS=azure-2 bash deploy/run_local_live.sh` makes client `azure-2` send sign-flipped updates; in **Live federation** its reputation falls below 0.3 and it is excluded while the other clients keep training.

### On the real clouds
See `deploy/DEPLOY.md`. Each cloud's site (log sync + detector) runs as its own process with that cloud's login:
```bash
PROVIDER=aws BUCKET=<bucket> bash deploy/run_cloud_site.sh
```
`scripts/sync_cloud_logs.py` pulls each new flow-log object into `data/live/<cloud>/` every minute.

### What the live detector flags
| Reason | Meaning |
|---|---|
| `known attack: <class>` | the federated classifier recognises a trained attack family |
| `unknown traffic (energy above threshold)` | energy score above the 95th percentile of normal validation traffic (about 5% of normal flows by design) |
| `unknown traffic (features outside training range)` | a flow feature is more than 1 standard deviation beyond anything seen in training (live detector only; not used in the reported experiments) |

A **drift alarm** is raised when, among the last ~600 flows the model calls normal, the share flagged as unknown traffic is more than 10 points above its training level (binomial test, p < 0.001), in two checks in a row. Known attacks don't count, so an attack in progress is not drift; traffic the model has never seen is. It means "retrain". (The offline drift experiments use the KS test on energy scores described in the report; the live detector logs that KS statistic too.)

### Retraining
Run the federated training again (server + clients with `--save-detector`, as in `deploy/run_local_live.sh` or `deploy/DEPLOY.md`) on recent logs. Each running detector notices its new `models/<cloud>_detector.pt` and switches to it without a restart.

### Live detection service (details)
After federated training each cloud client can save a *detector bundle* (shared model + its private adapter +
scaling statistics + zero-day threshold + drift reference) and run continuous detection on that cloud's own flow logs:

    python deploy/client.py ... --save-detector models/aws_detector.pt
    python scripts/live_detect.py --bundle models/aws_detector.pt --logs "data/live/aws/*.txt" --out alerts/aws

Outputs in `alerts/<cloud>/`: `alerts.jsonl`, `incidents_latest.csv`, `drift.jsonl`, `status.json`. Set `SLACK_WEBHOOK_URL`
to also post incidents and drift alarms to Slack/Teams.

## Running everything with Docker
    python deploy/make_fake_cloud_logs.py     # rehearsal logs in data/live_fake/
    cp .env.example .env                      # set DASHBOARD_PASSWORD
    docker compose up --build                 # server, 3 cloud clients, 3 detectors, dashboard
    # dashboard: http://localhost:8501  (login with DASHBOARD_PASSWORD)

On the real clouds, run the same image on each cloud VM with the client + detector commands from
`docker-compose.yml`, pointing `--logs` at that cloud's exported flow logs (see `deploy/DEPLOY.md`).

## Tests and CI
    pip install -r requirements-dev.txt
    python -m pytest -q tests

`tests/` covers label/schema harmonisation, CATA (sign-flip attackers excluded), the drift detector,
the model, and an end-to-end live-detection run. `.github/workflows/ci.yml` runs the tests, the synthetic
data pipeline and a full server + 3-client federation followed by live detection on every push.
