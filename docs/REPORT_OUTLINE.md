# Capstone report / paper outline (IEEE two-column, ~8 pages)

1. **Abstract** – problem, the four contributions, headline numbers from `results/report/RESULTS.md` (fill in only measured values).
2. **Introduction** – multi-cloud traffic cannot be pooled (privacy, sovereignty, egress cost); four gaps → C1–C4; contribution list.
3. **Related work** (one subsection per member)
   - FL-based IDS for cloud / multi-cloud: HMFLA-ADS (J. Cloud Computing 2025; metaheuristic + autoencoder, not a cosine filter), Jakkaraju IJCA 2025, Entente (arXiv 2503.14284), FedMon (arXiv 2510.10126) - verified 2026-11-25, see report References
   - Graph-based IDS: E-GraphSAGE (Lo et al., NOMS 2022), GraphFedAI (Sci. Reports 2025)
   - Byzantine-robust FL: Krum (Blanchard 2017), Median / Trimmed-mean (Yin 2018), FLTrust (Cao 2021), ALIE attack (Baruch 2019), AGAT-FL (PeerJ CS 2025), BRFID (arXiv 2609.28599)
   - Drift / continual learning / XAI for IDS: arXiv 2412.16264, arXiv 2603.10776, survey arXiv 2509.21389; energy OOD (Liu 2020); integrated gradients (Sundararajan 2017)
   - Evaluation pitfalls: Arp et al. USENIX Sec 2022; Engelen et al. 2021 (CIC-IDS2017 issues)
   *(Verify every 2024–26 citation on the publisher page before submitting.)*
4. **Threat model & system model** – honest-majority inside each cloud; poisoning attacker types; what leaves a cloud.
5. **FedGuard-MC design** – Fig. 1 architecture; §C1 canonical schema table + adapter; §C2 graph construction + GNN equations + energy score; §C3 CATA algorithm box (pseudo-code from `fl.py`); §C4 drift test + replay + explanation.
6. **Experimental setup** – datasets/clouds table (from `data/processed/*.json`), 15 clients, Dirichlet α=0.5, 25 rounds, metrics, 3 seeds, statistical tests, hardware.
7. **Results** – Table 1 (main), Table 2 + Fig (robustness) + CD diagram, Table 3 (ablation), Table 4 (zero-day), Table 5 + Fig (drift), trust trajectories, communication cost, example explanation from the dashboard.
8. **Live multi-cloud deployment** – what was deployed, attack schedule, per-round reputation, live F1.
9. **Discussion & limitations** – from README §6, plus anything the results show where FedGuard does *not* win.
10. **Conclusion & future work** – secure aggregation / DP, larger live testbed, temporal GNN over longer horizons.
