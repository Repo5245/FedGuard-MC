from lib import Doc

F = '/home/pranav/FedGuard-MC/report/figures/'
TITLE = 'FedGuard-MC: A Trust-Aware, Drift-Adaptive Federated Graph Intrusion Detection System for Multi-Cloud Networks'

ACK = [
    "We express our sincere gratitude to our project guide, [Prof./Dr. Guide Name], for the continuous guidance, "
    "critical feedback and encouragement provided throughout this capstone project. The suggestions on evaluation "
    "methodology and on presenting negative results honestly shaped this work considerably.",
    "We are thankful to Dr. Balaji M. Patil, Program Director, and to the faculty of the Department of Computer "
    "Engineering and Technology, MIT World Peace University, Pune, for providing the academic environment, "
    "computing facilities and review sessions that made this project possible.",
    "We also acknowledge the creators of the UNSW-NB15, CIC-IDS2017 and ToN-IoT datasets and the maintainers of the "
    "open-source projects PyTorch, Flower, scikit-learn and Streamlit, on which this work is built.",
    "Finally, we thank our families and friends for their constant support and patience during the course of this project.",
]

ABSTRACT = [
    "Organisations increasingly run workloads on several public clouds at once, but their network telemetry cannot "
    "simply be pooled for intrusion detection: flow logs contain sensitive information, are subject to data-sovereignty "
    "rules, incur egress cost, and are exported by each provider in a different format. Federated learning (FL) lets "
    "each cloud train locally and share only model parameters, yet existing FL-based intrusion detection systems (IDS) "
    "assume identical feature schemas, classify flows in isolation, treat honest-but-different clouds as attackers, "
    "and stay static after deployment.",
    "This project presents **FedGuard-MC**, a federated intrusion detection system for AWS, Azure and GCP networks with "
    "four contributions: (C1) cloud-agnostic schema harmonisation with a shared canonical flow block, a missing-value "
    "mask and a private per-cloud adapter for native features; (C2) time-windowed flow graphs classified by an "
    "E-GraphSAGE-style edge graph neural network with an energy-based zero-day score; (C3) Cloud-Aware Trust "
    "Aggregation (CATA), which judges client updates against peers of the same cloud using norm clipping, a robust "
    "z-score, a direction check and a reputation memory; and (C4) label-free drift detection with drift-triggered "
    "federated adaptation, experience replay and explainable alerts in a SOC dashboard.",
    "The system was evaluated on UNSW-NB15, CIC-IDS2017 and ToN-IoT, each playing the role of one cloud, with 15 "
    "non-IID clients, 25 rounds and 3 seeds. Without attacks FedGuard-MC reaches a macro-F1 of 0.892 ± 0.022, within "
    "0.007 of centralised training (0.899) and above a typical union-schema FL-IDS (0.868). Under poisoning by 20–33 % "
    "malicious clients CATA ranks first among six aggregators (average rank 1.56; Friedman p = 1.6 × 10^-6^) and keeps "
    "macro-F1 at 0.889 under 33 % sign-flipping, where FedAvg and cosine filtering collapse to about 0.02. The graph model "
    "with energy scoring raises zero-day recall from 0.43–0.62 (per-flow MLP) to 0.81–0.91, and drift-triggered "
    "adaptation with replay learns a new attack family to F1 0.693 compared with 0.501 for retraining with the same "
    "round budget. A live deployment on real AWS, Azure and GCP virtual machines reached an attack-F1 of 0.99.",
    "**Keywords:** federated learning, intrusion detection, multi-cloud security, graph neural networks, Byzantine "
    "robustness, concept drift, explainable AI.",
]

REFS = [
    "H. B. McMahan, E. Moore, D. Ramage, S. Hampson and B. A. y Arcas, \"Communication-efficient learning of deep networks from decentralized data,\" in *Proc. AISTATS*, 2017, pp. 1273–1282.",
    "T. Li, A. K. Sahu, M. Zaheer, M. Sanjabi, A. Talwalkar and V. Smith, \"Federated optimization in heterogeneous networks,\" in *Proc. MLSys*, 2020.",
    "P. Kairouz, H. B. McMahan et al., \"Advances and open problems in federated learning,\" *Foundations and Trends in Machine Learning*, vol. 14, no. 1–2, pp. 1–210, 2021.",
    "D. J. Beutel, T. Topal, A. Mathur, X. Qiu, T. Parcollet and N. D. Lane, \"Flower: A friendly federated learning research framework,\" arXiv:2007.14390, 2020.",
    "A. Jakkaraju, \"Adaptive federated learning with privacy preservation for robust anomaly detection in multi-cloud environments,\" *International Journal of Computer Applications*, vol. 187, no. 27, pp. 31–37, 2025, doi: 10.5120/ijca2025925479.",
    "J. Xu, C. Li, Y. Zheng and Z. Li, \"Entente: Cross-silo intrusion detection on network log graphs with federated learning,\" in *Proc. NDSS Symposium*, 2026; arXiv:2503.14284.",
    "S. Zehra, H. J. Syed and U. Faseeha, \"FedMon: Federated eBPF monitoring for distributed anomaly detection in multi-cluster cloud environments,\" arXiv:2510.10126, 2025.",
    "W. W. Lo, S. Layeghy, M. Sarhan, M. Gallagher and M. Portmann, \"E-GraphSAGE: A graph neural network based intrusion detection system for IoT,\" in *Proc. IEEE/IFIP NOMS*, 2022.",
    "W. L. Hamilton, R. Ying and J. Leskovec, \"Inductive representation learning on large graphs,\" in *Proc. NeurIPS*, 2017.",
    "M. Anjum, A. K. Dutta et al., \"GraphFedAI framework for DDoS attack detection in IoT systems using federated learning and graph based artificial intelligence,\" *Scientific Reports*, 2025, doi: 10.1038/s41598-025-10826-0.",
    "P. Blanchard, E. M. El Mhamdi, R. Guerraoui and J. Stainer, \"Machine learning with adversaries: Byzantine tolerant gradient descent,\" in *Proc. NeurIPS*, 2017.",
    "D. Yin, Y. Chen, K. Ramchandran and P. Bartlett, \"Byzantine-robust distributed learning: Towards optimal statistical rates,\" in *Proc. ICML*, 2018.",
    "X. Cao, M. Fang, J. Liu and N. Z. Gong, \"FLTrust: Byzantine-robust federated learning via trust bootstrapping,\" in *Proc. NDSS Symposium*, 2021.",
    "M. Baruch, G. Baruch and Y. Goldberg, \"A little is enough: Circumventing defenses for distributed learning,\" in *Proc. NeurIPS*, 2019.",
    "M. Fang, X. Cao, J. Jia and N. Z. Gong, \"Local model poisoning attacks to Byzantine-robust federated learning,\" in *Proc. USENIX Security Symposium*, 2020.",
    "\"Adaptive graph attention-based federated learning for IoT intrusion detection: mitigating poisoning attacks (AGAT-FL),\" *PeerJ Computer Science*, article cs-3281, 2025.",
    "\"BRFID: Toward Byzantine-robust federated intrusion detection,\" arXiv:2609.28599, 2026.",
    "X. Zhang, R. Zhao, Z. Jiang, H. Chen, Y. Ding, E. C. H. Ngai and S.-H. Yang, \"Continual learning with strategic selection and forgetting for network intrusion detection,\" in *Proc. IEEE INFOCOM*, 2025; arXiv:2412.16264.",
    "D. Chaudhary, S. Rajasegarar and S. R. Pokhrel, \"Towards adapting federated & quantum machine learning for network intrusion detection: A survey,\" arXiv:2509.21389, 2025.",
    "W. Liu, X. Wang, J. Owens and Y. Li, \"Energy-based out-of-distribution detection,\" in *Proc. NeurIPS*, 2020.",
    "M. Sundararajan, A. Taly and Q. Yan, \"Axiomatic attribution for deep networks,\" in *Proc. ICML*, 2017.",
    "R. Ying, D. Bourgeois, J. You, M. Zitnik and J. Leskovec, \"GNNExplainer: Generating explanations for graph neural networks,\" in *Proc. NeurIPS*, 2019.",
    "J. Gama, I. Žliobaitė, A. Bifet, M. Pechenizkiy and A. Bouchachia, \"A survey on concept drift adaptation,\" *ACM Computing Surveys*, vol. 46, no. 4, 2014.",
    "D. Rolnick, A. Ahuja, J. Schwarz, T. Lillicrap and G. Wayne, \"Experience replay for continual learning,\" in *Proc. NeurIPS*, 2019.",
    "J. S. Vitter, \"Random sampling with a reservoir,\" *ACM Transactions on Mathematical Software*, vol. 11, no. 1, pp. 37–57, 1985.",
    "D. Arp, E. Quiring, F. Pendlebury, A. Warnecke, F. Pierazzi, C. Wressnegger, L. Cavallaro and K. Rieck, \"Dos and don'ts of machine learning in computer security,\" in *Proc. USENIX Security Symposium*, 2022.",
    "G. Engelen, V. Rimmer and W. Joosen, \"Troubleshooting an intrusion detection dataset: the CICIDS2017 case study,\" in *Proc. IEEE Security and Privacy Workshops (SPW)*, 2021.",
    "N. Moustafa and J. Slay, \"UNSW-NB15: A comprehensive data set for network intrusion detection systems,\" in *Proc. Military Communications and Information Systems Conference (MilCIS)*, 2015.",
    "I. Sharafaldin, A. H. Lashkari and A. A. Ghorbani, \"Toward generating a new intrusion detection dataset and intrusion traffic characterization,\" in *Proc. ICISSP*, 2018.",
    "N. Moustafa, \"A new distributed architecture for evaluating AI-based security systems at the edge: Network TON_IoT datasets,\" *Sustainable Cities and Society*, vol. 72, 2021.",
    "T.-M. H. Hsu, H. Qi and M. Brown, \"Measuring the effects of non-identical data distribution for federated visual classification,\" arXiv:1909.06335, 2019.",
    "J. Demšar, \"Statistical comparisons of classifiers over multiple data sets,\" *Journal of Machine Learning Research*, vol. 7, pp. 1–30, 2006.",
    "M. G. Arivazhagan, V. Aggarwal, A. K. Singh and S. Choudhary, \"Federated learning with personalization layers,\" arXiv:1912.00818, 2019.",
    "K. Bonawitz et al., \"Practical secure aggregation for privacy-preserving machine learning,\" in *Proc. ACM CCS*, 2017.",
]


def build(d: Doc):
    # =================================================================== 1
    d.chapter('Introduction')
    d.para("Modern enterprises rarely depend on a single cloud provider. Applications are spread across Amazon Web "
           "Services (AWS), Microsoft Azure and Google Cloud Platform (GCP) to avoid lock-in, to meet regional "
           "regulations and to use each provider's strongest services. This multi-cloud strategy widens the attack "
           "surface: an adversary who scans, brute-forces or exploits a service in one cloud frequently repeats the "
           "same campaign against the others. Detecting such campaigns early requires learning from the network "
           "traffic of every cloud, yet that traffic is exactly the data an organisation is least able to move.")
    d.para("This project, **FedGuard-MC**, builds and evaluates an intrusion detection system (IDS) in which every "
           "cloud keeps its raw flow logs, trains a detector locally, and shares only model parameters with a "
           "coordinator that aggregates them in a trust-aware way. The resulting system detects known attacks, flags "
           "never-seen traffic as unfamiliar, resists poisoned updates from compromised clients, adapts when new "
           "attack families appear, and explains each alert to a security analyst.")
    d.h2('Background')
    d.h3('Network intrusion detection in the cloud')
    d.para("A network IDS inspects traffic metadata and decides whether it is benign or belongs to an attack class "
           "such as denial of service (DoS), reconnaissance, brute-force login, web exploitation or malware "
           "command-and-control. In public clouds packet capture is expensive and often unavailable, so the primary "
           "telemetry is the *flow log*: one record per connection (or per aggregation interval) with source and "
           "destination address, ports, protocol, byte and packet counts and timing. AWS exports VPC Flow Logs, "
           "Azure exports VNet flow logs and GCP exports VPC flow logs, and each uses different field names, "
           "aggregation intervals and optional fields.")
    d.h3('Federated learning')
    d.para("Federated learning (FL) [1] trains a shared model across many data holders (clients) without collecting "
           "their data. In each round the server sends the current global model, every client trains on its local "
           "data and returns an update, and the server aggregates the updates, classically with the size-weighted "
           "average FedAvg. FL fits multi-cloud security naturally: each cloud, region or tenant becomes a client and "
           "raw flow logs never leave their origin. It also introduces two difficulties that are central to this "
           "project: client data is *non-IID* (each cloud sees different traffic and different attacks), and a "
           "compromised client can send *poisoned* updates to sabotage the global model [11]–[15].")
    d.h3('Graph neural networks for traffic')
    d.para("Many attacks are visible only in the relationship between flows: a port scan is one host touching many "
           "ports or hosts within seconds, and lateral movement is a chain of connections. Representing a time window "
           "of flows as a graph (hosts as nodes, flows as edges) lets a graph neural network (GNN) classify each flow "
           "using its neighbourhood [8], [9].")
    d.h2('Motivation')
    d.para("Recent FL-based IDS work demonstrates that collaborative training improves detection over isolated "
           "models [5]–[7], [10]. While studying this literature and building early prototypes we identified four "
           "practical gaps that prevent such systems from being used across real clouds:")
    d.bullets([
        "**Heterogeneous schemas.** Most FL-IDS assume every participant exports the same feature vector, usually by "
        "zero-padding a union of all features. Real cloud flow logs do not share a schema.",
        "**Flow-by-flow classification.** Per-flow classifiers cannot see multi-host behaviour, and most cannot say "
        "\"this traffic is unlike anything I was trained on\".",
        "**Defences that confuse diversity with malice.** Byzantine-robust aggregators such as Krum [11] or cosine "
        "similarity filtering compare each update with the whole population; in multi-cloud FL an honest cloud with "
        "different traffic looks like an outlier and is suppressed.",
        "**Static models.** Attack families change after deployment. Retraining periodically forgets old classes or "
        "wastes communication, and alerts from a federated model are rarely explained to analysts.",
    ])
    d.h2('Problem Statement')
    d.para("*To design, implement and evaluate a privacy-preserving federated intrusion detection system for "
           "multi-cloud networks that (i) learns from heterogeneous cloud flow-log formats without sharing raw data, "
           "(ii) uses the graph structure of traffic to detect both known and previously unseen attacks, (iii) remains "
           "accurate when a fraction of federated clients are malicious, and (iv) detects concept drift without labels, "
           "adapts without forgetting, and explains its alerts.*")
    d.h2('Objectives')
    d.bullets([
        "Design a canonical flow schema and per-cloud adapters that map AWS, Azure and GCP flow logs (and the Argus, "
        "CICFlowMeter and Zeek formats of the benchmark datasets) into a common representation.",
        "Build time-windowed flow graphs and an edge-classifying GNN with an energy-based open-set (zero-day) score.",
        "Develop a cloud-aware, trust-based aggregation rule (CATA) and compare it with FedAvg, FedProx, Krum, Median, "
        "Trimmed-mean and a cosine-similarity filter under label-flipping, sign-flipping and ALIE attacks.",
        "Implement label-free drift detection, drift-triggered federated adaptation with replay, and alert explanations.",
        "Evaluate rigorously (macro-F1, false-positive rate, multiple seeds, non-parametric significance tests) and "
        "deploy the system live on real AWS, Azure and GCP virtual machines with a SOC dashboard.",
    ], numbered=True)
    d.h2('Contributions')
    d.table(['#', 'Contribution', 'Implementation', 'Gap addressed'], [
        ['C1', 'Cloud-agnostic schema harmonisation: canonical block + missing-value mask + private per-cloud adapter', 'fedguard/schema.py, model.py', 'Identical-feature assumption / zero-padded union schema'],
        ['C2', 'Time-windowed flow graph, E-GraphSAGE-style edge GNN, energy-based zero-day score', 'fedguard/model.py, data.py', 'Per-flow classifiers cannot see multi-host behaviour or say "unknown"'],
        ['C3', 'CATA: Cloud-Aware Trust Aggregation (per-cloud robust z-score, direction check, clipping, reputation)', 'fedguard/fl.py, deploy/server.py', 'Krum / cosine filters penalise honest-but-different clouds'],
        ['C4', 'Label-free drift detection, drift-triggered adaptation with replay, explainable alerts, SOC dashboard', 'fedguard/drift.py, explain.py, dashboard/', 'Static FL-IDS forget or never learn new attacks; unexplained alerts'],
    ], [500, 3600, 2200, 2700], 'Contributions of FedGuard-MC')
    d.h2('Scope and Organisation of the Report')
    d.para("The offline evaluation uses three public benchmark datasets, each standing in for one cloud's sensor "
           "format, with 15 federated clients. The live deployment uses one small virtual machine per provider and "
           "low-rate attacks generated from a dedicated attacker VM; volumetric DoS traffic was not generated, in "
           "line with the providers' acceptable-use policies.")
    d.para("Chapter 2 surveys related work. Chapter 3 specifies requirements, the threat model and the system "
           "architecture. Chapter 4 describes the design and implementation of each module. Chapter 5 presents the "
           "experimental setup and results, including the live multi-cloud deployment. Chapter 6 concludes, and "
           "Chapter 7 outlines future work.")

    # =================================================================== 2
    d.chapter('Literature Survey')
    d.para("This chapter reviews five bodies of work that FedGuard-MC builds on: federated intrusion and anomaly "
           "detection for cloud environments, graph-based intrusion detection, Byzantine-robust federated learning, "
           "drift adaptation and explainability for IDS, and evaluation methodology for security machine learning.")
    d.h2('Federated Intrusion and Anomaly Detection for Clouds')
    d.para("Jakkaraju [5] proposes an adaptive FL framework for privacy-preserving anomaly detection across "
           "heterogeneous cloud environments, motivated by fragmented visibility and regulatory limits on data "
           "sharing; differential privacy is used to protect updates, and non-IID data is identified as a key "
           "challenge. FedMon [7] combines eBPF kernel telemetry with a federated variational autoencoder and a local "
           "isolation forest across three Kubernetes clusters, reporting an F1-score of 0.92 and a 60 % bandwidth "
           "reduction over centralised collection; it uses Krum for robust aggregation. Entente [6] targets "
           "cross-silo intrusion detection on network-log graphs, adapting FedAvg with reference-graph synthesis, "
           "graph sketching and adaptive contribution scaling, and bounds the success of poisoning attacks tailored "
           "to its setting. A recent survey [19] covers federated (and quantum) learning for network intrusion "
           "detection and highlights heterogeneity and robustness as open problems.")
    d.para("Common to these works is the assumption that every participant produces the same feature set. None of "
           "them addresses providers that export *different* flow-log schemas, which is the normal case across AWS, "
           "Azure and GCP.")
    d.h2('Graph-Based Intrusion Detection')
    d.para("GraphSAGE [9] learns node embeddings by aggregating neighbour features and generalises inductively to "
           "unseen graphs. E-GraphSAGE [8] adapts it to network flows by placing flow features on edges and "
           "classifying each edge from the embeddings of its endpoints, outperforming per-flow models on NetFlow "
           "benchmarks. GraphFedAI [10] combines session-based graph modelling, correlation-based feature selection "
           "and GNN training inside federated learning for DDoS detection in IoT. AGAT-FL [16] couples graph "
           "attention networks with trust-aware aggregation for IoT intrusion detection under poisoning. "
           "FedGuard-MC adopts the edge-classification idea of [8] but adds per-cloud adapters and an energy-based "
           "open-set score so that the federated GNN can report unfamiliar traffic.")
    d.h2('Byzantine-Robust Federated Learning')
    d.para("Krum [11] selects the single update closest to its neighbours; coordinate-wise Median and Trimmed-mean [12] "
           "discard extreme values per parameter. FLTrust [13] bootstraps trust from a small clean root dataset held "
           "by the server. Attacks have kept pace: \"A Little Is Enough\" (ALIE) [14] crafts colluding updates that "
           "stay within the natural spread of honest updates, and local model poisoning [15] defeats several robust "
           "rules. BRFID [17] studies Byzantine robustness specifically for federated intrusion detection. These "
           "defences assume honest updates are similar to each other. In multi-cloud FL that assumption breaks: "
           "updates from different clouds differ because the traffic differs, so population-wide outlier tests "
           "suppress honest clouds. CATA instead compares a client only with peers of the same cloud and keeps a "
           "reputation memory across rounds, and it needs no server-side root dataset.")
    d.h2('Drift Adaptation and Explainability')
    d.para("Concept drift, a change in the data distribution after deployment, is well studied in stream mining [23]. "
           "For intrusion detection, Zhang et al. [18] propose strategic selection and forgetting (SSF) for continual "
           "learning, reporting state-of-the-art adaptation on NSL-KDD and UNSW-NB15. Experience replay [24] with a "
           "reservoir sample [25] is a simple and strong defence against catastrophic forgetting. Energy scores [20] "
           "provide a label-free measure of how familiar an input is to a classifier and outperform softmax "
           "confidence for out-of-distribution detection. For explanation, integrated gradients [21] attribute a "
           "prediction to input features with axiomatic guarantees, and GNNExplainer [22] identifies the subgraph a "
           "GNN relied on. FedGuard-MC combines these: the drift test runs on energy scores, adaptation is federated "
           "and uses replay, and every alert carries feature and structural attributions.")
    d.h2('Evaluation Pitfalls in Security ML')
    d.para("Arp et al. [26] catalogue pitfalls in machine learning for security, including sampling bias, data "
           "snooping, spurious correlations and inappropriate metrics. Engelen et al. [27] document labelling and "
           "feature-extraction errors in CIC-IDS2017. Following these works, FedGuard-MC removes identifiers (IP "
           "addresses, timestamps) and TTL-like shortcut features from the model input, splits data at the level of "
           "graph windows rather than flows, reports macro-F1 rather than accuracy, and uses three seeds with "
           "paired non-parametric tests [32].")
    d.h2('Summary of the Survey')
    d.table(['Work', 'Setting', 'Technique', 'Limitation relative to this project'], [
        ['Jakkaraju [5], 2025', 'Multi-cloud anomaly detection', 'Adaptive FL + differential privacy', 'Same features assumed at every cloud; no graph structure'],
        ['FedMon [7], 2025', 'Multi-cluster Kubernetes', 'eBPF telemetry, federated VAE, local isolation forest, Krum', 'Krum is population-wide; no zero-day or drift handling'],
        ['Entente [6], 2026', 'Cross-silo log graphs', 'FedAvg + graph sketching, adaptive contribution scaling', 'Homogeneous log schema; no explanations'],
        ['E-GraphSAGE [8], 2022', 'Centralised NIDS', 'Edge-feature GraphSAGE', 'Not federated; closed-set only'],
        ['GraphFedAI [10], 2025', 'IoT DDoS', 'Session graphs + GNN + FL', 'Single attack type; one data schema'],
        ['AGAT-FL [16], 2025', 'IoT IDS', 'Graph attention + trust-aware aggregation', 'IoT setting; trust not grouped by provider'],
        ['Krum / Median / FLTrust [11]–[13]', 'Generic FL', 'Robust aggregation', 'Penalise honest non-IID clients; FLTrust needs root data'],
        ['SSF [18], 2025', 'Centralised NIDS', 'Continual learning with selection and forgetting', 'Not federated; requires labels'],
        ['Energy OOD [20], 2020', 'Image classification', 'Free-energy score', 'Not applied to federated traffic graphs'],
    ], [1900, 1700, 2600, 2800], 'Summary of related work')
    d.h2('Research Gaps')
    d.para("The survey shows that no existing system jointly handles (a) heterogeneous provider schemas, (b) "
           "graph-structured and open-set detection, (c) robustness that distinguishes honest cloud diversity from "
           "malicious behaviour, and (d) label-free adaptation with explanations, in a federated multi-cloud "
           "setting. These four gaps map directly to contributions C1–C4.")

    # =================================================================== 3
    d.chapter('System Requirements and Design')
    d.para("This chapter states what the system must do, the assumptions about the adversary, and the architecture "
           "that satisfies these requirements.")
    d.h2('Functional Requirements')
    d.table(['ID', 'Requirement'], [
        ['FR1', 'Parse AWS VPC, Azure VNet and GCP VPC flow logs, and the Argus, CICFlowMeter and Zeek benchmark formats, into a canonical flow record.'],
        ['FR2', 'Harmonise dataset-specific attack labels into a shared seven-class taxonomy.'],
        ['FR3', 'Build graph windows of flows and train a federated edge-classification model without moving raw data.'],
        ['FR4', 'Aggregate client updates with a configurable rule (FedAvg, FedProx, Krum, Median, Trimmed-mean, cosine filter, CATA).'],
        ['FR5', 'Score every flow with a class prediction and an energy (unfamiliarity) score; raise alerts for known attacks and unknown traffic.'],
        ['FR6', 'Detect distribution drift without labels and trigger federated re-training with replay.'],
        ['FR7', 'Explain an alert by its most influential features and related flows.'],
        ['FR8', 'Provide a password-protected SOC dashboard with live alerts, federation status, results and explanations.'],
        ['FR9', 'Run continuous detection on newly synchronised cloud flow logs and hot-reload re-trained models.'],
    ], [800, 8200], 'Functional requirements')
    d.h2('Non-Functional Requirements')
    d.bullets([
        "**Privacy:** raw flow records and private adapter weights never leave a cloud; only shared model weights are transmitted.",
        "**Robustness:** detection quality must hold with up to one third of clients sending poisoned updates.",
        "**Reproducibility:** all experiments are driven by YAML configuration, fixed seeds and resumable result logs.",
        "**Portability:** the same code runs in simulation, on one laptop, in Docker Compose and on cloud VMs.",
        "**Cost:** the live testbed must run on student credits (small VMs, a few USD per day).",
        "**Maintainability:** unit and end-to-end tests run in continuous integration on every push.",
    ])
    d.h2('Hardware and Software Requirements')
    d.table(['Item', 'Specification used'], [
        ['Development / experiment machine', 'Intel Core i5-8265U (4 cores, 8 threads), 16 GB RAM, Ubuntu Linux, CPU only'],
        ['Cloud testbed', 'One small Linux VM per provider (AWS, Azure, GCP) with flow logging enabled, plus one attacker VM'],
        ['Language and runtime', 'Python 3.12'],
        ['Machine learning', 'PyTorch 2.15 (CPU), scikit-learn 1.9, NumPy, pandas, SciPy'],
        ['Federated learning', 'Flower 1.44 (gRPC)'],
        ['Statistics and plotting', 'scikit-posthocs, Matplotlib, Plotly'],
        ['Dashboard', 'Streamlit 1.67'],
        ['Infrastructure', 'Terraform, Docker / Docker Compose, GitHub Actions CI'],
    ], [3000, 6000], 'Hardware and software used')
    d.h2('Threat Model')
    d.para("**Assets.** The flow logs of each cloud and the integrity of the shared detection model. **Honest "
           "parties.** The aggregation server is honest-but-curious: it follows the protocol and learns only model "
           "updates and each client's cloud label. **Adversary.** A minority of federated clients may be "
           "compromised and send arbitrary updates. We evaluate three attacks: *label flipping* (training on "
           "corrupted labels), *sign flipping* (sending the negated, scaled update, −5Δ) and *ALIE* [14] (colluding, "
           "omniscient clients that send μ − 1.5σ of the honest updates, staying inside their natural spread). "
           "**Assumption.** An honest majority holds *inside each cloud*; a cloud whose clients are all compromised "
           "is out of scope. Network-level attackers target the workloads monitored by the IDS, not the FL protocol.")
    d.h2('System Architecture')
    d.para("Figure 3.1 shows the architecture. Each cloud runs a *site* consisting of a log synchroniser, a federated "
           "client and a live detector. The site parses its provider's flow logs (C1), builds graph windows and "
           "trains the GNN locally (C2), and monitors drift and explains alerts (C4). Only the shared part of the "
           "model travels to the CATA server (C3) over gRPC. The SOC dashboard reads detector outputs and "
           "federation logs.")
    d.figure(F + 'fig_architecture.png', 'FedGuard-MC system architecture', 6.3)
    d.h2('Data Flow')
    d.bullets([
        "Flow-log objects are pulled from each provider's storage bucket into a local folder every minute.",
        "The C1 parser converts each record into a canonical vector (30 values), a native vector (provider-specific) and metadata (time, endpoints, label if known).",
        "Records are grouped into windows of 512 flows; each window becomes a graph with hosts as nodes and flows as edges.",
        "During training, each client runs local epochs and sends its shared weights; the server aggregates with CATA and returns the new global model.",
        "During detection, the model outputs a class and an energy per flow; alerts, incidents, drift statistics and status are written as JSON/CSV and shown on the dashboard.",
    ], numbered=True)
    d.h2('Module Decomposition')
    d.table(['Module', 'Responsibility'], [
        ['fedguard/schema.py', 'Label taxonomy, canonical features, port buckets, provider parsers (C1)'],
        ['fedguard/data.py', 'Dataset loading, class caps, window/graph construction, Dirichlet client partitioning'],
        ['fedguard/model.py', 'FedGuardNet: canonical encoder, private adapters, edge GNN, classifier head, energy (C1, C2)'],
        ['fedguard/fl.py', 'Clients, local training, poisoning attacks, baseline aggregators, CATA (C3)'],
        ['fedguard/drift.py', 'Energy-based KS drift detector, reservoir replay, drift scenarios (C4)'],
        ['fedguard/explain.py', 'Integrated gradients and edge saliency explanations (C4)'],
        ['fedguard/live.py, scripts/live_detect.py', 'Continuous detection service, alerts, incidents, drift alarms, hot reload'],
        ['fedguard/experiment.py, scripts/run_suite.py, analyze.py', 'Experiment suites, metrics, statistical tests, figures'],
        ['deploy/server.py, client.py', 'Flower server with CATA and cloud clients that parse real flow logs'],
        ['dashboard/app.py', 'Streamlit SOC dashboard'],
    ], [3600, 5400], 'Software modules')

    # =================================================================== 4
    d.chapter('Design and Implementation')
    d.para("This chapter describes each contribution in detail, followed by the live detection service, the "
           "deployment and the testing strategy.")
    d.h2('C1: Cloud-Agnostic Schema Harmonisation')
    d.h3('Shared label taxonomy')
    d.para("Each dataset names attacks differently. All labels are mapped to seven classes: Benign, DoS, Recon, "
           "BruteForce, WebExploit, Malware and Other (Table 4.1). Unknown labels raise an error rather than being "
           "silently mapped, which caught several spelling variants in CIC-IDS2017.")
    d.table(['Class', 'CIC-IDS2017', 'UNSW-NB15', 'ToN-IoT'], [
        ['DoS', 'DoS Hulk, GoldenEye, Slowloris, Slowhttptest, DDoS', 'DoS', 'DoS, DDoS'],
        ['Recon', 'PortScan', 'Reconnaissance, Analysis', 'Scanning'],
        ['BruteForce', 'FTP-Patator, SSH-Patator, Web brute force', '—', 'Password'],
        ['WebExploit', 'XSS, SQL injection, Heartbleed', 'Exploits, Shellcode', 'Injection, XSS'],
        ['Malware', 'Bot, Infiltration', 'Backdoor, Worms', 'Ransomware'],
        ['Other', '—', 'Fuzzers, Generic', 'MITM'],
    ], [1400, 3200, 2200, 2200], 'Label harmonisation into the shared taxonomy')
    d.h3('Canonical flow block')
    d.para("The canonical block contains only quantities every flow sensor can at least partially report. For "
           "each of five numeric fields (duration, source/destination bytes, source/destination packets) it stores "
           "log(1 + x) and a binary *missing* flag, so that a provider that does not report a field is "
           "distinguishable from a true zero. Three derived features (log bytes per packet, byte ratio, log "
           "inter-arrival time per source), a one-hot protocol (TCP, UDP, ICMP, other) and a one-hot *port bucket* "
           "complete the 30-dimensional vector. Port buckets (web, ssh, ftp, dns, mail, smb/rpc, rdp, db, iot, other "
           "well-known, registered, ephemeral, unknown) encode service semantics instead of raw port numbers, which "
           "would otherwise be a shortcut feature.")
    d.h3('Private native adapter')
    d.para("Everything else a provider or sensor reports (55 native features for UNSW-NB15/Argus, 68 for "
           "CIC-IDS2017/CICFlowMeter, 36 for ToN-IoT/Zeek) forms the *native* block. A two-layer adapter per cloud "
           "maps it into the same hidden space as the canonical encoder. The canonical encoder is federated; the "
           "adapter is *never shared*, so a provider's extra features improve its own detector without imposing "
           "a common schema on others. The edge embedding is")
    d.eq('e = Dropout(ReLU(LayerNorm(W~c~ x~canon~ + A~cloud~(x~native~))))', '4.1')
    d.para("Two alternatives are evaluated in the ablation: *canonical-only* (native features discarded) and the "
           "*union schema* used by typical FL-IDS (all features zero-padded and fully federated).")
    d.h2('C2: Flow Graphs and the Edge GNN')
    d.h3('Window graphs')
    d.para("Flows are sorted by time and cut into windows of 512 flows. Within a window every distinct IP address "
           "becomes a node and every flow a directed edge carrying its embedding. Node input features are simple "
           "structural statistics (degree-based, three values). IP addresses are used only to connect edges and are "
           "never model features [26]. Train, validation and test splits (70/10/20) are made at window level so "
           "that flows of the same window never appear in different splits.")
    d.h3('Edge-SAGE layers')
    d.para("Two message-passing layers update node states from incident flows in both directions:")
    d.eq('m~u→v~ = W~m~ [ e~uv~ ‖ h~u~ ],   h′~v~ = ReLU( W~s~ [ h~v~ ‖ mean~(u,v)~ m~u→v~ ] )', '4.2')
    d.para("Each flow is then classified from the concatenation of its two endpoint states and its own embedding, "
           "z~uv~ = [h~u~ ‖ h~v~ ‖ e~uv~], passed through a two-layer head with seven outputs. The hidden size is 64. "
           "The *MLP* variant used for comparison classifies e~uv~ alone, as most FL-IDS do.")
    d.h3('Energy-based zero-day score')
    d.para("For logits f(x) the free energy [20] is")
    d.eq('E(x) = − log Σ~k~ exp f~k~(x)', '4.3')
    d.para("Higher energy means less familiar input. Each client sets a threshold at the 95th percentile of energy on "
           "its own benign validation flows, so about 5 % of normal flows exceed it by design. A flow is flagged "
           "as *unknown traffic* when its energy is above the threshold, even if the classifier predicts Benign.")
    d.h2('C3: Cloud-Aware Trust Aggregation (CATA)')
    d.para("CATA exploits a fact the server already knows: which cloud each client belongs to. Clouds legitimately "
           "differ, so outliers are judged only against peers of the same cloud (Figure 4.1).")
    d.figure(F + 'fig_cata.png', 'Steps of Cloud-Aware Trust Aggregation (CATA)', 6.3)
    d.para("For a cloud c with client updates Δ~i~ (flattened shared weights):")
    d.bullets([
        "**Clipping.** Each update is scaled down to at most the median norm of its cloud, limiting the influence of large (e.g., sign-flipped and scaled) updates.",
        "**Robust distance score.** With med~c~ the coordinate-wise median of the cloud's clipped updates and d~i~ = ‖Δ~i~ − med~c~‖, a robust z-score z~i~ = (d~i~ − median(d)) / (1.4826 · MAD(d)) is computed.",
        "**Instantaneous trust.** s~i~ = exp(−max(0, z~i~ − 1)² / (2τ²)) · 𝟙[cos(Δ~i~, med~c~) > 0] with τ = 2; updates pointing away from the cloud's median direction get zero trust.",
        "**Reputation memory.** r~i~ ← 0.7 r~i~ + 0.3 s~i~ (initially 1). A client whose reputation drops below 0.3 is excluded, so a stealthy attacker cannot reset its trust every round.",
        "**Two-level aggregation.** Within a cloud, updates are averaged with weights r~i~ · s~i~ · n~i~ (n~i~ = training size). The global model is the mean of cloud aggregates weighted by each cloud's trusted data mass.",
    ])
    d.para("With only one or two clients in a cloud, a median-absolute-deviation estimate is meaningless (with two "
           "clients the MAD is approximately zero). In that case CATA falls back to the direction test against the "
           "coordinate-wise median of *all* updates, which still catches sign-flipping. This case occurs in the "
           "live deployment, which runs two clients per cloud.")
    d.para("Pseudo-code of one aggregation round:")
    d.code([
        "for each cloud c:",
        "    V  <- clip(updates of c, to median norm of c)",
        "    if |V| >= 3:  med <- coord_median(V);  z <- robust_z(||V - med||)",
        "                  s <- exp(-relu(z-1)^2 / (2*tau^2)) * [cos(V, med) > 0]",
        "    else:         s <- [cos(V, coord_median(all updates)) > 0]",
        "    for client i in c:  r[i] <- 0.7*r[i] + 0.3*s[i];  w[i] <- 0 if r[i] < 0.3 else r[i]*s[i]*n[i]",
        "    agg[c] <- sum(w*V)/sum(w);  mass[c] <- sum(w)",
        "global <- sum(mass[c]*agg[c]) / sum(mass)",
    ])
    d.h2('C4: Drift Detection, Adaptation and Explanation')
    d.h3('Label-free drift detection')
    d.para("Labels are not available for live traffic, but energy scores are. Each client keeps a reference sample of "
           "energies and its alert rate from validation data. A batch of new traffic is declared drifted when a "
           "two-sample Kolmogorov–Smirnov test rejects equality (p < 10^-3^) with effect size D > 0.2, and either the "
           "alert rate moved by more than 5 points or D > 0.4. The live detector additionally applies a binomial "
           "test to the share of predicted-benign flows flagged as unknown over the last ~600 flows and raises a "
           "drift alarm after two consecutive positive checks; known attacks do not count as drift.")
    d.h3('Drift-triggered adaptation with replay')
    d.para("When drift is detected the federation runs a short adaptation phase (3 rounds of 3 local epochs). "
           "Each client trains on recent windows mixed with a reservoir buffer [25] of 40 past windows, which "
           "rehearses old classes and prevents catastrophic forgetting [24]. Two baselines are compared: periodic "
           "retraining on recent data only, and the same with an equal round budget.")
    d.h3('Explainable alerts')
    d.para("For an alerted flow the explainer computes (i) integrated gradients [21] (32 steps from a zero baseline) "
           "over the canonical and native features of that flow, giving signed feature attributions, and (ii) the "
           "gradient of the predicted-class score with respect to a soft mask on every flow of the window, a "
           "lightweight GNNExplainer-style [22] saliency. The top-ranked related flows typically reveal the "
           "structure behind the alert, for example the same source contacting many ports during a scan.")
    d.h2('Live Detection Service')
    d.para("After federated training each cloud client can save a *detector bundle* containing the shared model, "
           "its private adapter, scaling statistics, the energy threshold and the drift reference. The detector "
           "polls the cloud's synchronised log folder, scores each new file and writes alerts.jsonl, "
           "incidents_latest.csv (alerts grouped by source, destination and reason), drift.jsonl and status.json. "
           "Alerts carry one of three reasons: *known attack: <class>*, *unknown traffic (energy above threshold)*, "
           "or *unknown traffic (features outside training range)*. When a new bundle appears on disk the detector "
           "reloads it without restarting. Optionally incidents and drift alarms are posted to a Slack/Teams webhook.")
    d.h2('SOC Dashboard')
    d.para("The Streamlit dashboard (password protected) has six tabs: *Live alerts* (detector status, alerts per "
           "minute, incidents, drift test), *Live federation* (current round, per-client trust and reputation, "
           "model quality per round), *Results* (experiment tables and figures), *Trust* (CATA reputation "
           "trajectories), *Drift*, and an *Alert explorer* in which an analyst selects an alert and sees its "
           "feature attributions and related flows.")
    d.h2('Multi-Cloud Deployment')
    d.para("The testbed was provisioned with Terraform in each provider: one Linux VM with a small web application "
           "per cloud, flow logging to the provider's object storage (S3, Azure Storage, Cloud Logging export), and "
           "firewall rules admitting only the operators and a dedicated attacker VM. Attacks (Recon, BruteForce and "
           "WebExploit, no DoS) were launched from the attacker VM against each victim in recorded time windows, "
           "written to attack_schedule.csv; every flow between attacker and victim inside a window (padded by 60 s "
           "to account for log aggregation) is labelled with that class and all other flows are Benign. The "
           "federation ran with a Flower server using CATA and two clients per cloud (six in total) for 25 rounds. "
           "Because the testbed VMs had no permission to read their own flow-log storage, each cloud's site ran "
           "as a separate process on the operator machine, authenticated to that cloud only; in production the same "
           "code would run inside each cloud under a read-only role. A Docker Compose file runs the server, three "
           "clients, three detectors and the dashboard as containers.")
    d.h2('Testing and Continuous Integration')
    d.table(['Test file', 'What is verified'], [
        ['test_schema.py', 'Label harmonisation for all datasets, canonical feature construction, port buckets'],
        ['test_model.py', 'Forward pass shapes, shared vs private parameter split, energy computation'],
        ['test_cata.py', 'CATA excludes sign-flipping clients and keeps honest clients of every cloud'],
        ['test_drift.py', 'KS drift detector fires on shifted energies and not on matched ones'],
        ['test_personal.py', 'Private-head and local fine-tuning personalisation variants'],
        ['test_sync.py', 'Incremental cloud log synchronisation'],
        ['test_live.py', 'End-to-end live detection: bundle loading, alerts, incidents, hot reload'],
    ], [2400, 6600], 'Automated tests (26 tests, all passing)')
    d.para("All 26 tests pass. The GitHub Actions workflow additionally runs the synthetic-data pipeline and a full "
           "server-plus-three-client federation followed by live detection on every push.")

    # =================================================================== 5
    d.chapter('Results and Discussion')
    d.h2('Datasets')
    d.para("Three public datasets play the role of three clouds, each with a different flow sensor and therefore a "
           "different native schema (Table 5.1). Only the raw CSV files that contain IP addresses were used, since "
           "addresses are needed to build graphs. Classes were capped (60 000 benign and 12 000 per attack class) to "
           "keep training tractable on a CPU.")
    d.table(['Cloud role', 'Dataset (sensor)', 'Flows', 'Windows', 'Native dim.', 'Classes present (count)'], [
        ['cloudA', 'UNSW-NB15 [28] (Argus)', '110 503', '216', '55', 'Benign 60 000; DoS, Recon, WebExploit, Other 12 000 each; Malware 2 503'],
        ['cloudB', 'CIC-IDS2017 [29] (CICFlowMeter)', '98 686', '193', '68', 'Benign 60 000; DoS, Recon, BruteForce 12 000 each; Malware 2 002; WebExploit 684'],
        ['cloudC', 'ToN-IoT [30] (Zeek)', '111 043', '217', '36', 'Benign 50 000; DoS, Recon, BruteForce, WebExploit, Malware 12 000 each; Other 1 043'],
    ], [1000, 2100, 900, 900, 900, 3200], 'Datasets and their role as clouds (canonical dimension 30 for all)')
    d.h2('Experimental Setup')
    d.table(['Parameter', 'Value'], [
        ['Clients', '15 (5 per cloud), class distribution Dirichlet(α = 0.5) inside each cloud [31]'],
        ['Rounds / local epochs', '25 rounds, 1 local epoch, Adam, learning rate 0.002, FedProx μ = 0.01'],
        ['Model', 'Hidden size 64, two Edge-SAGE layers, dropout 0.1, window of 512 flows'],
        ['Seeds', '3 (0, 1, 2); results reported as mean ± standard deviation'],
        ['Metrics', 'Macro-F1 over 7 classes (primary), attack-vs-benign F1, false-positive rate (FPR), PR-AUC, communication'],
        ['Poisoning', '20 % and 33 % malicious clients; label flipping, sign flipping (×5), ALIE'],
        ['Statistics', 'One-sided Wilcoxon signed-rank, Friedman test with Nemenyi post-hoc [32]'],
        ['Drift scenario', 'BruteForce absent at start, appears at stream step 3 of 10; replay capacity 40 windows'],
    ], [2400, 6600], 'Experimental configuration')
    d.para("The experiment suites are *main* (detection without attacks), *robust* (poisoning), *ablation*, "
           "*zeroday*, *drift*, *personal* (personalisation) and *transfer* (a cloud missing an attack class). In "
           "total 30 main runs, 108 robustness runs, 30 ablation runs, 18 zero-day runs and the drift scenarios "
           "were executed.")
    d.h2('Detection Performance Without Attacks')
    d.table(['Method', 'Macro-F1', 'Attack-F1', 'FPR', 'PR-AUC', 'Comm. (MB)'], [
        ['Centralised (upper bound)', '0.8991 ± 0.0136', '0.9937 ± 0.0036', '0.0072 ± 0.0019', '0.9997', 'all raw data moved'],
        ['Local-only (no collaboration)', '0.8899 ± 0.0248', '0.9851 ± 0.0064', '0.0056 ± 0.0001', '0.9973', '0'],
        ['Typical FL-IDS (union + MLP + FedAvg)', '0.8683 ± 0.0099', '0.9742 ± 0.0078', '0.0194 ± 0.0018', '0.9966', '101.2'],
        ['FedAvg', '0.8924 ± 0.0236', '0.9873 ± 0.0070', '0.0087 ± 0.0013', '0.9993', '120.4'],
        ['FedProx', '0.8967 ± 0.0215', '0.9891 ± 0.0075', '0.0069 ± 0.0009', '0.9995', '120.4'],
        ['Krum', '0.7843 ± 0.1065', '0.9559 ± 0.0226', '0.0175 ± 0.0102', '0.9899', '120.4'],
        ['Median', '0.8898 ± 0.0247', '0.9873 ± 0.0062', '0.0079 ± 0.0008', '0.9993', '120.4'],
        ['Trimmed-mean', '0.8913 ± 0.0240', '0.9866 ± 0.0069', '0.0081 ± 0.0015', '0.9992', '120.4'],
        ['Cosine-similarity filter', '0.8929 ± 0.0224', '0.9880 ± 0.0058', '0.0074 ± 0.0007', '0.9991', '120.4'],
        ['FedGuard-MC (ours)', '0.8920 ± 0.0218', '0.9876 ± 0.0055', '0.0083 ± 0.0015', '0.9983', '120.4'],
    ], [2900, 1350, 1350, 1350, 850, 1200], 'Detection performance without attacks (mean ± std over 3 seeds)', bold_rows=(9,))
    d.para("Without attacks FedGuard-MC reaches a macro-F1 of 0.892, 0.007 below centralised training that moves all "
           "raw data, and 0.024 above the typical FL-IDS design (union schema, per-flow MLP, FedAvg), whose "
           "false-positive rate is more than twice as high (0.019 vs 0.008). Krum is clearly harmful in this "
           "heterogeneous setting (0.784), confirming the motivation for C3: selecting a single \"central\" update "
           "discards the information of the other clouds. FedAvg, FedProx, Median, Trimmed-mean and the cosine "
           "filter are statistically indistinguishable from FedGuard-MC when no client is malicious; CATA's "
           "purpose is to keep this level of accuracy under attack, which the next section shows. The convergence "
           "curves in Figure 5.1 show the same ordering from round 5 onward.")
    d.figure(F + 'fig_convergence.png', 'Test macro-F1 over federated rounds (no attack)', 5.2)
    d.h3('Per-cloud results')
    d.table(['Method', 'cloudA (UNSW-NB15)', 'cloudB (CIC-IDS2017)', 'cloudC (ToN-IoT)'], [
        ['Centralised', '0.653 ± 0.009', '0.845 ± 0.041', '0.965 ± 0.005'],
        ['Local-only', '0.675 ± 0.023', '0.869 ± 0.105', '0.963 ± 0.005'],
        ['Typical FL-IDS', '0.653 ± 0.018', '0.734 ± 0.024', '0.907 ± 0.006'],
        ['FedAvg', '0.656 ± 0.018', '0.858 ± 0.085', '0.949 ± 0.000'],
        ['Krum', '0.607 ± 0.035', '0.719 ± 0.177', '0.824 ± 0.139'],
        ['FedGuard-MC (ours)', '0.656 ± 0.019', '0.850 ± 0.077', '0.947 ± 0.006'],
        ['FedGuard-MC + local fine-tuning', '0.683 ± 0.014', '0.846 ± 0.085', '0.959 ± 0.001'],
    ], [3000, 2000, 2000, 2000], 'Per-cloud macro-F1')
    d.para("UNSW-NB15 is the hardest cloud for every method (≈0.65), largely because its *Other* class (Fuzzers, "
           "Generic) overlaps with benign and exploit traffic. On individual clouds, local-only training is "
           "competitive with federation for classes the cloud already has; the benefit of federation appears "
           "when a cloud lacks an attack class. In the *transfer* experiment, where CIC-IDS2017 had no BruteForce "
           "training data, local-only recall on BruteForce was 0.000, whereas FedGuard-MC recognised it with "
           "recall 0.463 ± 0.091 and flagged 86.6 % of those flows as an attack or unknown traffic, at a "
           "false-positive rate of 0.0026 (versus 0.0095 for local-only). Adding a short local fine-tuning step "
           "after federation raises overall macro-F1 to 0.8935 with an FPR of 0.0066 (personalisation suite), but "
           "it reduces this cross-cloud transfer, a trade-off a deployment must choose consciously.")
    d.h2('Robustness to Poisoning (C3)')
    d.table(['Aggregator', 'ALIE 20 %', 'ALIE 33 %', 'Label flip 20 %', 'Label flip 33 %', 'Sign flip 20 %', 'Sign flip 33 %'], [
        ['CATA (ours)', '0.890', '0.893', '0.837', '0.771', '0.892', '0.889'],
        ['Cosine filter', '0.893', '0.890', '0.816', '0.696', '0.347', '0.019'],
        ['FedAvg', '0.894', '0.891', '0.827', '0.673', '0.684', '0.021'],
        ['Krum', '0.774', '0.624', '0.725', '0.475', '0.716', '0.614'],
        ['Median', '0.889', '0.867', '0.825', '0.757', '0.890', '0.882'],
        ['Trimmed-mean', '0.890', '0.879', '0.825', '0.728', '0.888', '0.183'],
    ], [1800, 1200, 1200, 1200, 1200, 1200, 1200], 'Macro-F1 under poisoning (mean over 3 seeds)', bold_rows=(0,))
    d.figure(F + 'fig_robustness.png', 'Macro-F1 under poisoning for six aggregation rules', 6.3)
    d.para("Sign flipping is the most destructive attack: with a third of clients malicious, FedAvg and the cosine "
           "filter collapse to a macro-F1 of about 0.02 and Trimmed-mean to 0.18, while CATA stays at 0.889, "
           "essentially its clean accuracy. Under label flipping CATA has the best result at both fractions "
           "(0.837 and 0.771). ALIE is designed to stay within the spread of honest updates; at this strength it "
           "does little damage to most rules, and CATA is within 0.004 of the best. Krum is unstable across "
           "seeds in all settings.")
    d.table(['Baseline', 'Mean ΔF1 (CATA − baseline)', 'Wins / ties / losses', 'Wilcoxon p (one-sided)'], [
        ['Cosine-similarity filter', '+0.2521', '15 / 0 / 3', '1.64 × 10^-4^'],
        ['FedAvg', '+0.1973', '15 / 0 / 3', '3.36 × 10^-4^'],
        ['Krum', '+0.2073', '18 / 0 / 0', '3.81 × 10^-6^'],
        ['Median', '+0.0104', '16 / 0 / 2', '7.25 × 10^-5^'],
        ['Trimmed-mean', '+0.1299', '16 / 0 / 2', '3.81 × 10^-5^'],
    ], [2600, 2400, 2000, 2000], 'Paired significance tests of CATA against each baseline')
    d.para("Over the 18 paired configurations CATA wins against every baseline, and all one-sided Wilcoxon tests are "
           "significant at p < 0.001. The Friedman test rejects equal performance (χ² = 34.81, p = 1.64 × 10^-6^). "
           "The average ranks are CATA 1.56, Median 3.06, Trimmed-mean 3.61, FedAvg 3.67, cosine filter 4.06 and "
           "Krum 5.06 (Figure 5.3). Median is the strongest baseline; CATA's advantage over it is small in "
           "magnitude (+0.010) but consistent.")
    d.figure(F + 'fig_cd_diagram.png', 'Critical-difference diagram of average ranks under poisoning (lower is better)', 5.6)
    d.para("Figure 5.4 shows CATA reputations (red: malicious; dashed line: exclusion threshold 0.3) in a label-flipping run with five malicious clients. Honest clients "
           "(green) dip occasionally but recover towards 1. One malicious client falls below the 0.3 exclusion "
           "threshold after four rounds and stays excluded; the other malicious clients recover, because label "
           "flipping in a non-IID cloud produces updates that are hard to distinguish from honest ones by geometry "
           "alone. This explains why label flipping at 33 % remains the hardest case (0.771).")
    d.figure(F + 'fig_trust.png', 'CATA reputation trajectories under label flipping', 5.0)
    d.h2('Ablation Study')
    d.table(['Variant', 'Clean macro-F1', 'Macro-F1 @ 20 % ALIE'], [
        ['FedGuard-MC (full)', '0.8920 ± 0.0218', '0.8904 ± 0.0255'],
        ['− C1 (canonical only)', '0.8339 ± 0.0050', '0.8464 ± 0.0129'],
        ['− C1 (union schema)', '0.8917 ± 0.0142', '0.8919 ± 0.0125'],
        ['− C2 (MLP, no graph)', '0.8677 ± 0.0250', '0.8699 ± 0.0252'],
        ['− C3 (FedAvg)', '0.8924 ± 0.0236', '0.8936 ± 0.0224'],
    ], [3200, 2900, 2900], 'Ablation: removing each contribution', bold_rows=(0,))
    d.figure(F + 'fig_ablation.png', 'Ablation results, clean and under 20 % ALIE', 5.0)
    d.para("Removing the graph (C2) costs 0.024 macro-F1, the largest effect among components that keep native "
           "features. Discarding native features altogether (canonical only) costs 0.058, showing that "
           "provider-specific features matter. The private adapter matches the zero-padded union schema in "
           "accuracy (0.892 vs 0.892) while keeping each provider's native weights private and not requiring "
           "clouds to agree on a common feature list; its benefit is therefore privacy and deployability rather "
           "than accuracy. Removing CATA has no effect without attacks or under ALIE, which is expected: CATA's "
           "contribution is the robustness shown in Section 5.4, not clean accuracy.")
    d.h2('Zero-Day Detection (C2)')
    d.table(['Unseen attack', 'Model', 'Recall (classifier)', 'Recall (+ energy)', 'False-alarm rate', 'Known-class macro-F1'], [
        ['Recon', 'Per-flow MLP + energy', '0.408 ± 0.018', '0.425 ± 0.014', '0.067', '0.880'],
        ['Recon', 'GNN + energy (ours)', '0.548 ± 0.168', '0.812 ± 0.102', '0.065', '0.894'],
        ['BruteForce', 'Per-flow MLP + energy', '0.523 ± 0.086', '0.578 ± 0.133', '0.056', '0.860'],
        ['BruteForce', 'GNN + energy (ours)', '0.704 ± 0.126', '0.909 ± 0.064', '0.057', '0.878'],
        ['Malware', 'Per-flow MLP + energy', '0.578 ± 0.025', '0.623 ± 0.048', '0.064', '0.877'],
        ['Malware', 'GNN + energy (ours)', '0.685 ± 0.081', '0.829 ± 0.075', '0.054', '0.895'],
    ], [1300, 2000, 1500, 1500, 1300, 1400], 'Zero-day detection: one attack family removed from all training data', bold_rows=(1, 3, 5))
    d.figure(F + 'fig_zeroday.png', 'Recall on never-seen attack families', 5.0)
    d.para("When an attack family is removed from all training data, the GNN detects it far better than the "
           "per-flow MLP: with the energy score, recall rises from 0.43 to 0.81 for Recon, 0.58 to 0.91 for "
           "BruteForce and 0.62 to 0.83 for Malware, at the same false-alarm rate (5–7 %, close to the 5 % implied "
           "by the 95th-percentile threshold). The energy score adds much more on top of the GNN (+0.14 to +0.26) "
           "than on top of the MLP (+0.02 to +0.06), indicating that graph context makes unfamiliar traffic "
           "produce clearly higher energies. Known-class macro-F1 is also higher for the GNN in every case.")
    d.h2('Concept Drift and Adaptation (C4)')
    d.table(['Strategy', 'New-attack F1', 'Old-classes macro-F1', 'Min. old-classes F1', 'Rounds used'], [
        ['Static model', '0.000 ± 0.000', '0.886 ± 0.020', '0.886 ± 0.020', '0'],
        ['Periodic retraining (no replay)', '0.000 ± 0.000', '0.867 ± 0.018', '0.864 ± 0.016', '10'],
        ['Periodic retraining, equal budget (no replay)', '0.501 ± 0.081', '0.836 ± 0.030', '0.821 ± 0.041', '30'],
        ['Drift-triggered + replay (ours)', '0.693 ± 0.051', '0.859 ± 0.025', '0.853 ± 0.026', '30'],
    ], [3200, 1450, 1550, 1550, 1250], 'Concept drift: BruteForce appears at stream step 3', bold_rows=(3,))
    d.figure(F + 'fig_drift.png', 'New-attack F1 and old-class macro-F1 over the drift stream', 6.3)
    d.para("A static model never learns the new family (F1 0.000). Periodic retraining with one round per step "
           "does not learn it either within the stream. With the same budget of 30 rounds, drift-triggered "
           "adaptation with replay reaches a new-attack F1 of 0.693 versus 0.501 without replay, and forgets "
           "less: the worst old-class macro-F1 during the stream is 0.853 versus 0.821. Adaptation is not free: "
           "old-class macro-F1 drops from 0.886 (static) to 0.859, a cost of 0.027 for learning the new attack. "
           "Both adaptive strategies need about five steps to recover after the drift.")
    d.h2('Live Multi-Cloud Deployment')
    d.para("Attacks from the attacker VM were run against the AWS, Azure and GCP victims according to the recorded "
           "schedule (Recon, BruteForce and WebExploit against each cloud, followed by a 25-minute BruteForce "
           "session against all three). The six-client federation (two clients per cloud, CATA, 25 rounds) "
           "trained on the labelled flow logs. Figure 5.9 shows the global evaluation per round.")
    d.figure(F + 'fig_live.png', 'Live federated training on real AWS, Azure and GCP flow logs', 5.2)
    d.para("Attack-F1 exceeds 0.98 from round 2 onward and ends at 0.989; macro-F1 fluctuates between 0.75 and 0.88 "
           "(0.802 at round 25) because some clients hold very few flows of some classes. Per-client results at "
           "the last round show that the main weakness is one GCP client (gcp-1), whose small shard gave a "
           "false-positive rate of 0.52 and macro-F1 of 0.32, while aws-0 and gcp-0 reached macro-F1 above 0.99. "
           "All six clients were honest in this run and CATA correctly kept every reputation at 1.0, i.e., the "
           "two-client fallback did not exclude any honest participant.")
    d.table(['Cloud', 'Log files', 'Flows scored', 'Alerts', 'Main alert reasons', 'Drift alarms'], [
        ['AWS', '251', '25 965', '12 688', 'Recon, WebExploit, unknown traffic', '0'],
        ['Azure', '21', '33 817', '18 430', 'Recon, WebExploit, BruteForce, unknown traffic', '0'],
        ['GCP', '10', '3 987', '3 096', 'Unknown traffic, Recon', '0'],
    ], [900, 1000, 1300, 1100, 3500, 1200], 'Live detector summary after federated training (20 polling cycles)')
    d.para("The deployed detectors then scored new flow logs as they arrived. The attacker's scanning of each "
           "victim was grouped into incidents labelled *known attack: Recon* with confidence 1.0 in all three "
           "clouds, and the subsequent web attacks were labelled WebExploit on AWS and Azure. Of the 4 865 most recent "
           "alerts retained in the alert logs, 4 828 (99.2 %) involve the attacker VM's address, so false alerts on "
           "other traffic were rare in this period. On GCP, most attacker flows were reported as unknown traffic "
           "rather than as a named class, matching the weaker GCP client seen during training. No drift alarm "
"was raised because the attack families had all been seen in training.")
    d.h2('Discussion and Limitations')
    d.bullets([
        "**Benchmarks stand in for clouds.** The offline results use public datasets as proxies for providers. The live deployment is small (one VM per cloud, low-rate attacks, no DoS) and its labels come from an attack schedule, so its numbers are indicative rather than a benchmark.",
        "**Clean accuracy is not improved by CATA.** Without attackers, FedGuard-MC is on par with FedAvg, FedProx and the cosine filter; its advantages are robustness, zero-day detection, adaptation and privacy of native features.",
        "**Label flipping remains hard.** At 33 % label flippers macro-F1 drops to 0.771; geometric tests cannot always separate mislabelled-but-plausible updates in non-IID clouds.",
        "**Sampling.** Graph windows are built from capped, class-balanced samples, which thins real communication graphs compared with full traffic.",
        "**Honest majority per cloud.** CATA assumes that most clients inside each cloud are honest; a fully compromised cloud is out of scope.",
        "**Transport security.** The live run used gRPC without TLS on a firewalled testbed; production use requires TLS and client authentication.",
    ])

    # =================================================================== 6
    d.chapter('Conclusion')
    d.para("This project designed, implemented and evaluated FedGuard-MC, a federated intrusion detection system "
           "for multi-cloud networks in which raw flow logs never leave their cloud. Four contributions address "
           "the gaps identified in the literature. Schema harmonisation with private per-cloud adapters (C1) lets "
           "providers with different flow-log formats train one model while keeping their native features and "
           "adapter weights private, with the same accuracy as a zero-padded union schema and 0.058 macro-F1 more "
           "than using canonical features alone. The time-windowed flow graph and edge GNN (C2) improve macro-F1 "
           "by 0.024 over a per-flow model and, combined with the energy score, raise recall on never-seen attack "
           "families to 0.81–0.91 compared with 0.43–0.62. Cloud-Aware Trust Aggregation (C3) ranks first among six "
           "aggregators under label-flipping, sign-flipping and ALIE poisoning with 20–33 % malicious clients "
           "(all pairwise Wilcoxon p < 0.001) and keeps macro-F1 at 0.889 where FedAvg collapses to 0.02. "
           "Label-free drift detection with replay-based federated adaptation (C4) learns a new attack family to "
           "F1 0.693, versus 0.501 for retraining with the same budget, while forgetting less.")
    d.para("Without attacks the system reaches a macro-F1 of 0.892, within 0.007 of centralised training. It was "
           "deployed end to end on real AWS, Azure and GCP infrastructure with continuous detection, incident "
           "grouping, explanations and a SOC dashboard, and is accompanied by 26 automated tests and a CI pipeline. "
           "The evaluation also reports where the system does not win, namely clean accuracy against simple "
           "federated baselines and label flipping at high attacker fractions, so that the claims remain grounded "
           "in measured evidence.")

    # =================================================================== 7
    d.chapter('Future Prospects of the Project')
    d.bullets([
        "**Secure aggregation and differential privacy.** Combining CATA with secure aggregation [34] is non-trivial because CATA inspects individual updates; trust scoring inside a trusted execution environment, or on privately computed distances, is a promising direction.",
        "**Larger live testbed.** More VMs per cloud, real application workloads, multiple regions and longer observation periods would allow a statistically sound live evaluation and per-cloud CATA with three or more clients.",
        "**Temporal GNNs.** Modelling longer horizons with temporal graph networks could capture slow attacks such as low-and-slow scans and multi-stage intrusions.",
        "**Stronger poisoning defences.** Combining geometric trust with validation-based signals could address label flipping at high attacker fractions, and adaptive attackers aware of CATA should be studied.",
        "**Automated response.** Integrating incidents with cloud security-group APIs, after analyst approval, would close the loop from detection to containment.",
        "**Personalisation.** Federated personalisation (e.g., private heads [33]) per cloud, chosen to retain cross-cloud transfer of rare attack classes.",
    ])

    # =================================================================== refs etc.
    d.chapter('References', numbered=False)
    for k, r in enumerate(REFS, 1):
        d.body.append(__import__('lib').p(__import__('lib').rich(f'[{k}]\t' + r, sz=22), align='left', line=276, after=100,
                                          ind_left=567, hanging=567))
    d.chapter('Publication Details', numbered=False)
    d.para("[To be completed by the team: title of the paper based on this project, author list, name of the "
           "conference or journal, submission or acceptance status and date, and the paper ID / DOI. Attach the "
           "acceptance letter or submission acknowledgement if available.]")
    d.chapter('Appendices', numbered=False)
    d.body.append(__import__('lib').p(__import__('lib').run('A. Base Paper(s)', b=True, sz=28), align='left', before=120, after=120, outline=1))
    d.para("The following papers form the base of this project; copies are to be attached after this page:")
    d.bullets([
        "W. W. Lo et al., \"E-GraphSAGE: A graph neural network based intrusion detection system for IoT,\" IEEE/IFIP NOMS 2022 [8] (basis of C2).",
        "X. Cao et al., \"FLTrust: Byzantine-robust federated learning via trust bootstrapping,\" NDSS 2021 [13] (trust-based aggregation, basis of C3).",
        "J. Xu et al., \"Entente: Cross-silo intrusion detection on network log graphs with federated learning,\" NDSS 2026 [6] (closest federated graph IDS).",
    ])
    d.body.append(__import__('lib').p(__import__('lib').run('B. Plagiarism Report', b=True, sz=28), align='left', before=240, after=120, outline=1))
    d.para("[Attach the plagiarism report of this document generated with the tool prescribed by the department.]")
    d.body.append(__import__('lib').p(__import__('lib').run('C. Source Code and Reproduction', b=True, sz=28), align='left', before=240, after=120, outline=1))
    d.para("The complete source code, configuration and results are in the project repository (FedGuard-MC). The "
           "results in Chapter 5 are reproduced with:")
    d.code([
        "python scripts/prepare_data.py        # build graph windows",
        "python scripts/run_suite.py --suite all",
        "python scripts/analyze.py             # tables, tests, figures",
        "bash deploy/run_local_live.sh         # live demo + dashboard",
        "python -m pytest -q tests             # 26 automated tests",
    ])
